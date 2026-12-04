from datetime import timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from .auth import (
    ADMIN,
    MANAGER,
    Name,
    Username,
    audit,
    hasher,
    identity,
    issue_token,
    revoke,
    send_link,
)
from .db import db_session, engine, now, settings
from .events import iso, lock_ingestion
from .models import Audit, Event, LoginSession, RateLimit, Source, SystemSetting, Token, User
from .operations import source_dict

router = APIRouter(prefix="/api/admin", tags=["Administration"])
StaffRole = Literal["VIEWER", "SOC_ANALYST", "SOC_MANAGER", "SUPER_ADMIN"]


class StaffInput(BaseModel):
    name: Name
    username: Username
    email: EmailStr
    role: StaffRole = "SOC_ANALYST"


class UserUpdate(BaseModel):
    blocked: bool | None = None
    role: StaffRole | None = None


class RetentionInput(BaseModel):
    days: int = Field(ge=1, le=3650)


@router.get("/users")
def users(
    q: str = Query("", max_length=100),
    staff: bool = False,
    page: int = Query(1, ge=1, le=10000),
    role: StaffRole | None = None,
    user=MANAGER,
    db=Depends(db_session),
):
    if not staff and user.role != "SUPER_ADMIN":
        raise HTTPException(403, "User administration requires a super administrator")
    stmt = select(User)
    if staff:
        stmt = stmt.where(User.role != "VIEWER")
    if user.role != "SUPER_ADMIN":
        stmt = stmt.where(User.role == "SOC_ANALYST")
    if q:
        stmt = stmt.where(
            or_(*(column.icontains(q, autoescape=True) for column in (User.name, User.username, User.email)))
        )
    if role:
        stmt = stmt.where(User.role == role)
    return {
        "total": db.scalar(select(func.count()).select_from(stmt.subquery())),
        "items": [
            {**identity(row), "created": iso(row.created)}
            for row in db.scalars(stmt.order_by(User.id).offset((page - 1) * 25).limit(25))
        ],
    }


@router.post("/users", status_code=201)
def create_staff(data: StaffInput, user=MANAGER, db=Depends(db_session)):
    import secrets

    if data.role == "SUPER_ADMIN" or (user.role == "SOC_MANAGER" and data.role != "SOC_ANALYST"):
        raise HTTPException(403, "This staff role cannot be provisioned by your account")
    if not data.name.strip():
        raise HTTPException(422, "Enter a staff name")
    row = User(
        name=data.name.strip(),
        username=data.username.lower(),
        email=data.email.lower(),
        role=data.role,
        password=hasher.hash(secrets.token_urlsafe(48)),
        verified=False,
        must_change=True,
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        raise HTTPException(409, "Username or email is already registered") from None
    token = issue_token(db, row, "reset")
    send_link(row.email, "reset", token)
    audit(db, user.username, "staff.create", row.id, data.role)
    db.commit()
    return identity(row)


@router.patch("/users/{user_id}")
def update_user(user_id: int, data: UserUpdate, user=MANAGER, db=Depends(db_session)):
    row = db.scalar(select(User).where(User.id == user_id).with_for_update())
    if not row:
        raise HTTPException(404, "User not found")
    if row.role == "SUPER_ADMIN" or data.role == "SUPER_ADMIN" or row.id == user.id:
        raise HTTPException(403, "Administrator and self-account changes are restricted")
    if user.role != "SUPER_ADMIN" and (row.role != "SOC_ANALYST" or data.role not in (None, "SOC_ANALYST")):
        raise HTTPException(403, "Managers can only manage analyst accounts")
    if data.role:
        row.role = data.role
    if data.blocked is not None:
        row.blocked = data.blocked
    revoke(db, row.id)
    if row.blocked:
        db.execute(delete(Token).where(Token.user_id == row.id))
    audit(db, user.username, "staff.update", row.id, f"{row.role}, blocked={row.blocked}")
    db.commit()
    return identity(row)


@router.post("/users/{user_id}/reset")
def reset_user(user_id: int, user=ADMIN, db=Depends(db_session)):
    row = db.scalar(select(User).where(User.id == user_id).with_for_update())
    if not row or row.blocked or row.role == "SUPER_ADMIN":
        raise HTTPException(404, "Eligible account not found")
    token = issue_token(db, row, "reset" if row.verified or row.must_change else "verify")
    send_link(row.email, "reset" if row.verified or row.must_change else "verify", token)
    revoke(db, row.id)
    audit(db, user.username, "staff.reset_requested", row.id)
    db.commit()
    return {"ok": True}


@router.get("/audit")
def audit_log(
    page: int = Query(1, ge=1, le=10000),
    q: str = Query("", max_length=160),
    _user=ADMIN,
    db=Depends(db_session),
):
    stmt = select(Audit)
    if q:
        stmt = stmt.where(
            or_(Audit.action.icontains(q, autoescape=True), Audit.actor.icontains(q, autoescape=True))
        )
    rows = db.scalars(stmt.order_by(Audit.id.desc()).offset((page - 1) * 50).limit(50))
    return {
        "total": db.scalar(select(func.count()).select_from(stmt.subquery())),
        "items": [
            {
                **{key: getattr(row, key) for key in ("id", "actor", "action", "target", "detail")},
                "created": iso(row.created),
            }
            for row in rows
        ],
    }


def retention_days(db):
    row = db.get(SystemSetting, "retention_days")
    return int(row.value) if row else settings.event_retention_days


def cleanup(db):
    lock_ingestion(db)
    current = now()
    removed = db.execute(
        delete(Event).where(Event.timestamp < current - timedelta(days=retention_days(db)))
    ).rowcount
    db.execute(delete(LoginSession).where(LoginSession.expires < current))
    db.execute(delete(Token).where(Token.expires < current))
    db.execute(
        delete(RateLimit).where(
            RateLimit.window < int(current.replace(tzinfo=timezone.utc).timestamp()) - 86400
        )
    )
    return removed


@router.put("/retention")
def set_retention(data: RetentionInput, user=ADMIN, db=Depends(db_session)):
    lock_ingestion(db)
    db.merge(SystemSetting(name="retention_days", value=str(data.days)))
    audit(db, user.username, "retention.update", data.days)
    db.commit()
    return {"days": data.days}


@router.post("/retention/run")
def run_retention(user=ADMIN, db=Depends(db_session)):
    count = cleanup(db)
    audit(db, user.username, "retention.cleanup", count)
    db.commit()
    return {"removed": count}


@router.get("/health")
def health(_user=ADMIN, db=Depends(db_session)):
    try:
        db.execute(text("SELECT 1"))
        rate = db.scalar(select(func.count(Event.id)).where(Event.ingested >= now() - timedelta(minutes=1)))
        sources = [source_dict(row) for row in db.scalars(select(Source).order_by(Source.name).limit(100))]
        errors = db.scalars(
            select(Audit).where(Audit.action == "events.reject").order_by(Audit.id.desc()).limit(8)
        )
        size = (
            db.scalar(text("PRAGMA page_count")) * db.scalar(text("PRAGMA page_size"))
            if engine.dialect.name == "sqlite"
            else db.scalar(text("SELECT pg_database_size(current_database())"))
        )
        return {
            "api": "operational",
            "database": "operational",
            "database_engine": engine.dialect.name,
            "processing": "inline",
            "queue_depth": None,
            "events_per_minute": rate,
            "storage_bytes": size,
            "retention_days": retention_days(db),
            "sources": sources,
            "errors": [
                {"source_id": row.target, "detail": row.detail, "created": iso(row.created)} for row in errors
            ],
        }
    except SQLAlchemyError:
        raise HTTPException(503, "Database health check failed. Check the API database connection.") from None
