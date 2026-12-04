import ipaddress
import re
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from .auth import ANALYST, READ, audit
from .db import db_session, now
from .events import iso, lock_ingestion, parse_time
from .models import Event, Indicator, IndicatorMatch

router = APIRouter(prefix="/api/intel", tags=["Threat intelligence"])


class IndicatorInput(BaseModel):
    kind: Literal["ip", "domain", "hash"]
    value: str = Field(min_length=1, max_length=253)
    source: str = Field(min_length=1, max_length=120)
    confidence: int = Field(ge=0, le=100)
    expires: datetime | None = None
    notes: str = Field("", max_length=2000)


def clean_indicator(kind, value):
    value = str(value).strip().lower().rstrip(".")
    if kind == "ip":
        return str(ipaddress.ip_address(value))
    if kind == "hash" and re.fullmatch(r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})", value):
        return value
    if (
        kind == "domain"
        and len(value) <= 253
        and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}", value)
    ):
        return value
    raise ValueError("Invalid indicator")


def match_event(db, event):
    data = event.metadata_json
    criteria = []
    for kind, value in (
        ("ip", event.source_ip),
        ("domain", data.get("domain")),
        ("hash", data.get("file_hash")),
    ):
        if value:
            try:
                criteria.append((Indicator.kind == kind) & (Indicator.value == clean_indicator(kind, value)))
            except ValueError:
                pass
    if not criteria:
        return
    active = or_(Indicator.expires.is_(None), Indicator.expires > now())
    for indicator_id in db.scalars(select(Indicator.id).where(active, or_(*criteria))):
        db.add(IndicatorMatch(indicator_id=indicator_id, event_id=event.id))


@router.get("")
def indicators(_user=READ, db=Depends(db_session)):
    return [
        {
            **{k: getattr(row, k) for k in ("id", "kind", "value", "source", "confidence", "notes")},
            "expires": iso(row.expires),
        }
        for row in db.scalars(select(Indicator).order_by(Indicator.id.desc()).limit(500))
    ]


@router.post("/import")
def import_indicators(data: list[IndicatorInput], user=ANALYST, db=Depends(db_session)):
    if not 1 <= len(data) <= 250:
        raise HTTPException(422, "Provide 1 to 250 indicators")
    lock_ingestion(db)
    insert = sqlite_insert if db.bind.dialect.name == "sqlite" else pg_insert
    for row in data:
        try:
            value = clean_indicator(row.kind, row.value)
        except ValueError:
            raise HTTPException(422, f"Invalid {row.kind} indicator") from None
        values = row.model_dump()
        values["value"] = value
        values["expires"] = parse_time(row.expires) if row.expires else None
        stmt = insert(Indicator).values(**values)
        db.execute(
            stmt.on_conflict_do_update(
                index_elements=[Indicator.kind, Indicator.value],
                set_={
                    key: getattr(stmt.excluded, key) for key in ("source", "confidence", "expires", "notes")
                },
            )
        )
    audit(db, user.username, "intel.import", len(data))
    db.commit()
    return {"imported": len(data)}


@router.get("/matches")
def matches(_user=READ, db=Depends(db_session)):
    rows = db.execute(
        select(IndicatorMatch, Indicator.value, Indicator.kind, Event.hostname)
        .join(Indicator)
        .join(Event)
        .order_by(IndicatorMatch.created.desc())
        .limit(200)
    )
    return [
        {
            "indicator_id": row.indicator_id,
            "event_id": row.event_id,
            "value": value,
            "kind": kind,
            "hostname": host,
            "created": iso(row.created),
        }
        for row, value, kind, host in rows
    ]
