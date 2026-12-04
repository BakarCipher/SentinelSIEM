import secrets
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError

from .auth import ADMIN, ANALYST, READ, audit, digest
from .db import db_session, now
from .events import iso, lock_ingestion
from .models import Alert, Audit, Event, Incident, IncidentAlert, Note, RuleMatch, Source, User
from .rules import Severity

router = APIRouter(prefix="/api", tags=["SOC operations"])
AlertStatus = Literal["New", "Investigating", "Escalated", "Resolved", "False Positive"]
IncidentStatus = Literal["Open", "Triage", "Investigating", "Contained", "Resolved", "Closed"]


class SourceInput(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    kind: Literal["json", "csv", "windows", "linux", "syslog"] = "json"
    collector: bool = False


class SourceUpdate(BaseModel):
    enabled: bool
    rotate: bool = False


def source_dict(row):
    contact = row.collector_seen if row.token_hash else row.last_seen
    cutoff = now() - timedelta(minutes=5)
    return {
        "id": row.id,
        "name": row.name,
        "kind": row.kind,
        "enabled": row.enabled,
        "last_seen": iso(contact),
        "reader_health": row.reader_health if row.reader_checked and row.reader_checked > cutoff else "unknown",
        "collector": bool(row.token_hash),
        "active": bool(row.enabled and contact and contact > cutoff),
    }


@router.get("/sources")
def sources(_user=READ, db=Depends(db_session)):
    return [source_dict(row) for row in db.scalars(select(Source).order_by(Source.name).limit(500))]


@router.post("/sources", status_code=201)
def add_source(data: SourceInput, user=ADMIN, db=Depends(db_session)):
    token = secrets.token_urlsafe(32) if data.collector else None
    if not data.name.strip():
        raise HTTPException(422, "Enter a source name")
    row = Source(name=data.name.strip(), kind=data.kind, token_hash=digest(token) if token else None)
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        raise HTTPException(409, "Source name already exists") from None
    audit(db, user.username, "source.create", row.id)
    db.commit()
    return {**source_dict(row), "collector_token": token}


@router.patch("/sources/{source_id}")
def update_source(source_id: int, data: SourceUpdate, user=ADMIN, db=Depends(db_session)):
    lock_ingestion(db)
    row = db.get(Source, source_id)
    if not row:
        raise HTTPException(404, "Log source not found")
    if data.rotate and not row.token_hash:
        raise HTTPException(409, "Only collector sources have credentials to rotate")
    row.enabled = data.enabled
    token = secrets.token_urlsafe(32) if data.rotate else None
    if token:
        row.token_hash = digest(token)
        row.collector_seen = row.reader_health = row.reader_checked = None
    audit(db, user.username, "source.update", row.id, "token rotated" if token else str(data.enabled))
    db.commit()
    return {**source_dict(row), "collector_token": token}


def workflow_dict(row):
    keys = ("id", "title", "severity", "description", "status", "assigned_to")
    return {**{key: getattr(row, key) for key in keys}, "created": iso(row.created)}


def alert_dict(alert, match, event):
    return {
        **workflow_dict(alert),
        "rule_id": match.rule_id,
        "evidence": match.evidence,
        "confidence": alert.confidence,
        "hostname": event.hostname if event else "",
        "source_id": event.source_id if event else None,
        "username": event.username if event else "",
    }


def history(db, entity, key):
    notes = [
        {"kind": "note", "actor": row.actor, "text": row.text, "created": iso(row.created)}
        for row in db.scalars(
            select(Note)
            .where(Note.entity == entity, Note.entity_id == key)
            .order_by(Note.created.desc())
            .limit(100)
        )
    ]
    changes = [
        {"kind": "change", "actor": row.actor, "text": row.detail or row.action, "created": iso(row.created)}
        for row in db.scalars(
            select(Audit)
            .where(Audit.target == str(key), Audit.action.startswith(f"{entity}."))
            .order_by(Audit.created.desc())
            .limit(100)
        )
    ]
    return sorted(notes + changes, key=lambda item: item["created"])


def queue(db, stmt, model, q, status, severity, page):
    if q:
        stmt = stmt.where(
            or_(model.title.icontains(q, autoescape=True), model.description.icontains(q, autoescape=True))
        )
    if status:
        stmt = stmt.where(model.status == status)
    if severity:
        stmt = stmt.where(model.severity == severity)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    return total, db.execute(stmt.order_by(model.id.desc()).offset((page - 1) * 25).limit(25)).all()


ALERT_QUERY = (
    select(Alert, RuleMatch, Event)
    .select_from(Alert)
    .join(RuleMatch, RuleMatch.id == Alert.match_id)
    .outerjoin(Event, Event.id == RuleMatch.trigger_id)
)


@router.get("/alerts")
def alerts(
    q: str = Query("", max_length=160),
    status: AlertStatus | None = None,
    severity: Severity | None = None,
    page: int = Query(1, ge=1, le=10000),
    _user=READ,
    db=Depends(db_session),
):
    total, rows = queue(db, ALERT_QUERY, Alert, q, status, severity, page)
    return {"total": total, "items": [alert_dict(*row) for row in rows]}


@router.get("/alerts/{alert_id}")
def alert_detail(alert_id: int, _user=READ, db=Depends(db_session)):
    row = db.execute(ALERT_QUERY.where(Alert.id == alert_id)).first()
    if not row:
        raise HTTPException(404, "Alert not found")
    return {**alert_dict(*row), "timeline": history(db, "alert", alert_id)}


@router.get("/incidents")
def incidents(
    q: str = Query("", max_length=160),
    status: IncidentStatus | None = None,
    severity: Severity | None = None,
    page: int = Query(1, ge=1, le=10000),
    _user=READ,
    db=Depends(db_session),
):
    total, rows = queue(db, select(Incident), Incident, q, status, severity, page)
    return {"total": total, "items": [workflow_dict(row[0]) for row in rows]}


class IncidentInput(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=4000)
    severity: Severity = "medium"
    alert_ids: list[int] = Field(default_factory=list, max_length=50)


@router.post("/incidents", status_code=201)
def create_incident(data: IncidentInput, user=ANALYST, db=Depends(db_session)):
    ids = set(data.alert_ids)
    if ids != set(db.scalars(select(Alert.id).where(Alert.id.in_(ids)))):
        raise HTTPException(404, "One or more alerts were not found")
    row = Incident(
        title=data.title, description=data.description, severity=data.severity, assigned_to=user.id
    )
    db.add(row)
    db.flush()
    db.add_all(IncidentAlert(incident_id=row.id, alert_id=key) for key in ids)
    audit(db, user.username, "incident.create", row.id, "Incident opened")
    db.commit()
    return workflow_dict(row)


@router.get("/incidents/{incident_id}")
def incident_detail(incident_id: int, _user=READ, db=Depends(db_session)):
    row = db.get(Incident, incident_id)
    if not row:
        raise HTTPException(404, "Incident not found")
    linked = db.execute(
        ALERT_QUERY.join(IncidentAlert, IncidentAlert.alert_id == Alert.id).where(
            IncidentAlert.incident_id == row.id
        )
    ).all()
    return {
        **workflow_dict(row),
        "resolution": row.resolution,
        "alerts": [alert_dict(*alert) for alert in linked],
        "timeline": history(db, "incident", row.id),
    }


class AlertUpdate(BaseModel):
    status: AlertStatus | None = None
    assigned_to: int | None = None
    note: str = Field("", max_length=4000)


class IncidentUpdate(BaseModel):
    status: IncidentStatus | None = None
    assigned_to: int | None = None
    note: str = Field("", max_length=4000)
    resolution: str | None = Field(None, max_length=6000)


def change_workflow(db, model, entity, key, data, user):
    row = db.scalar(select(model).where(model.id == key).with_for_update())
    if not row:
        raise HTTPException(404, f"{entity.title()} not found")
    if user.role == "SOC_ANALYST" and row.assigned_to not in (None, user.id):
        raise HTTPException(403, "This item is assigned to another analyst")
    changes = []
    if "assigned_to" in data.model_fields_set:
        if user.role == "SOC_ANALYST" and data.assigned_to not in (user.id, None):
            raise HTTPException(403, "Analysts can only assign items to themselves")
        if data.assigned_to:
            assignee = db.get(User, data.assigned_to)
            if not assignee or assignee.blocked or assignee.role == "VIEWER" or not assignee.verified:
                raise HTTPException(422, "Choose an active staff member")
        row.assigned_to = data.assigned_to
        changes.append(f"Assigned to user {data.assigned_to}" if data.assigned_to else "Unassigned")
    if data.status and row.status != data.status:
        changes.append(f"{row.status} → {data.status}")
        row.status = data.status
    if isinstance(data, IncidentUpdate) and data.resolution is not None:
        row.resolution = data.resolution.strip()
        changes.append("Resolution notes updated")
    if data.note.strip():
        db.add(Note(entity=entity, entity_id=key, actor=user.username, text=data.note.strip()))
    if changes or data.note.strip():
        audit(db, user.username, f"{entity}.update", key, ", ".join(changes) or "Note added")
    db.commit()
    return workflow_dict(row)


@router.patch("/alerts/{alert_id}")
def update_alert(alert_id: int, data: AlertUpdate, user=ANALYST, db=Depends(db_session)):
    return change_workflow(db, Alert, "alert", alert_id, data, user)


@router.patch("/incidents/{incident_id}")
def update_incident(incident_id: int, data: IncidentUpdate, user=ANALYST, db=Depends(db_session)):
    return change_workflow(db, Incident, "incident", incident_id, data, user)


@router.get("/staff-options")
def staff_options(_user=ANALYST, db=Depends(db_session)):
    return [
        {"id": row.id, "name": row.name}
        for row in db.scalars(
            select(User)
            .where(User.role != "VIEWER", User.blocked.is_(False), User.verified.is_(True))
            .order_by(User.name)
            .limit(200)
        )
    ]
