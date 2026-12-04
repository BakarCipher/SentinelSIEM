import asyncio
import json
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import case, func, select

from .auth import READ, lookup
from .db import Session, db_session, now
from .events import event_dict, iso
from .models import Alert, Audit, Event, Incident, Rule, RuleMatch, Source

router = APIRouter(prefix="/api", tags=["Monitoring"])
streams = asyncio.Semaphore(24)
source_contact = case((Source.token_hash.is_not(None), Source.collector_seen), else_=Source.last_seen)


def count(db, model, *where):
    return db.scalar(select(func.count()).select_from(model).where(*where))


def breakdown(db, column, *where, join=None, limit=12):
    tally = func.count().label("value")
    stmt = select(column, tally).where(*where).group_by(column).order_by(tally.desc(), column).limit(limit)
    if join is not None:
        stmt = stmt.select_from(Event).join(Source)
    return [{"name": str(key or "Unknown"), "value": value} for key, value in db.execute(stmt)]


def overview(db, hours=24):
    current = now()
    start = current - timedelta(hours=hours)
    recent = Event.timestamp >= start
    today = current - timedelta(hours=24)
    open_alert = Alert.status.in_(["New", "Investigating", "Escalated"])
    open_incident = Incident.status.not_in(["Resolved", "Closed"])
    kpis = {
        "total": count(db, Event),
        "events_24h": count(db, Event, Event.timestamp >= today),
        "sources": count(
            db, Source, Source.enabled.is_(True), source_contact >= current - timedelta(minutes=5)
        ),
        "high_alerts": count(db, Alert, open_alert, Alert.severity.in_(["high", "critical"])),
        "open_incidents": count(db, Incident, open_incident),
        "rules": count(db, Rule, Rule.enabled.is_(True)),
        "per_minute": count(db, Event, Event.ingested >= current - timedelta(minutes=1)),
        "failed_auth": count(
            db,
            Event,
            Event.category == "authentication",
            Event.outcome == "failure",
            Event.timestamp >= today,
        ),
    }
    size = 6 if hours == 6 else 24 if hours == 24 else 14
    step = timedelta(hours=hours / size)

    # A single SQL aggregation produces bounded buckets on both supported databases.
    def bucket(column):
        return case(
            *[(column < start + step * (index + 1), index) for index in range(size - 1)], else_=size - 1
        )

    event_bucket = bucket(Event.timestamp)
    events = {
        row[0]: row[1:]
        for row in db.execute(
            select(
                event_bucket,
                func.count(),
                func.sum(
                    case(((Event.category == "authentication") & (Event.outcome == "success"), 1), else_=0)
                ),
                func.sum(
                    case(((Event.category == "authentication") & (Event.outcome == "failure"), 1), else_=0)
                ),
            )
            .where(recent, Event.timestamp <= current)
            .group_by(event_bucket)
        )
    }
    detection_bucket = bucket(RuleMatch.created)
    detections = dict(
        db.execute(
            select(detection_bucket, func.count())
            .where(RuleMatch.created >= start)
            .group_by(detection_bucket)
        ).all()
    )
    trend = [
        {
            "name": iso(start + step * index),
            "events": events.get(index, (0, 0, 0))[0],
            "success": events.get(index, (0, 0, 0))[1],
            "failure": events.get(index, (0, 0, 0))[2],
            "detections": detections.get(index, 0),
        }
        for index in range(size)
    ]
    activity = [
        event_dict(row, name)
        for row, name in db.execute(
            select(Event, Source.name).join(Source).order_by(Event.ingested.desc(), Event.id.desc()).limit(7)
        )
    ]
    return {
        "kpis": kpis,
        "trend": trend,
        "activity": activity,
        "severity": breakdown(db, Event.severity, recent),
        "sources": breakdown(db, Source.name, recent, join=True),
        "ips": breakdown(db, Event.source_ip, recent, Event.source_ip != ""),
        "alert_categories": breakdown(db, Alert.title, Alert.created >= start),
        "incident_status": breakdown(db, Incident.status),
        "updated": iso(current),
    }


@router.get("/overview")
def dashboard(hours: int = Query(24, ge=6, le=168), _user=READ, db=Depends(db_session)):
    return overview(db, hours)


def stream_snapshot(request):
    with Session() as db:
        user, _session = lookup(db, request)
        if not user or user.must_change:
            return None
        return {
            "event": db.scalar(select(func.max(Event.id))) or 0,
            "alert": db.scalar(select(func.max(Alert.id))) or 0,
            "change": db.scalar(select(func.max(Audit.id))) or 0,
            "sources": count(
                db, Source, Source.enabled.is_(True), source_contact >= now() - timedelta(minutes=5)
            ),
        }


@router.get("/live")
async def live(request: Request):
    def authorize():
        with Session() as db:
            user, _ = lookup(db, request)
            if not user:
                raise HTTPException(401, "Sign in to continue")
            if user.must_change:
                raise HTTPException(403, "Change your temporary password first")

    await asyncio.to_thread(authorize)
    # A shared per-process ceiling bounds open responses and their database polling.
    if streams.locked():
        raise HTTPException(503, "Live stream capacity reached", headers={"Retry-After": "10"})
    await streams.acquire()

    async def generate():
        previous = None
        try:
            yield "retry: 3500\n\n"
            while not await request.is_disconnected():
                state = await asyncio.to_thread(stream_snapshot, request)
                if state is None:
                    yield "event: session-ended\ndata: {}\n\n"
                    break
                if state != previous:
                    yield f"event: telemetry\ndata: {json.dumps(state)}\n\n"
                    previous = state
                else:
                    yield ": heartbeat\n\n"
                await asyncio.sleep(3)
        finally:
            streams.release()

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no"},
    )
