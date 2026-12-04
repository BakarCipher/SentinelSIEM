import csv
import io
import ipaddress
import json
import math
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from starlette.concurrency import run_in_threadpool

from .auth import ANALYST, READ, audit, digest
from .db import db_session, now, settings
from .models import Event, RawEvent, SavedSearch, Source, SystemSetting

router = APIRouter(prefix="/api", tags=["Telemetry"])
SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_BYTES = 2 * 1024 * 1024
MAX_ROWS = 500
PRIVATE = re.compile(r"password|passwd|authorization|credential|api[_-]?key|secret|token|cookie", re.I)
INLINE = re.compile(
    r"(?i)\b(bearer\s+\S+|(?:password|passwd|secret|token|api[_-]?key|cookie|authorization)\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|\S+))"
)
AUTH_HEADER = re.compile(r"(?im)\b(?:proxy-)?authorization\s*[:=][^\r\n]*(?:\r?\n[ \t][^\r\n]*)*")
SYSLOG = re.compile(
    r"^(?:<\d{1,3}>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+(\S+)\s+(.*)$"
)
RFC5424 = re.compile(r"^<\d{1,3}>[1-9]\d*\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+\S+\s+(.*)$")
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
PRIVILEGED_SIDS = {"544", "512", "518", "519", "520", "526", "527"}
SSH = re.compile(r"(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+)", re.I)
WINDOWS = {
    "4624": ("authentication", "login", "success", "info"),
    "4625": ("authentication", "login", "failure", "low"),
    "4728": ("privilege", "group_add", "success", "medium"),
    "4732": ("privilege", "group_add", "success", "medium"),
    "4756": ("privilege", "group_add", "success", "medium"),
    "4672": ("administration", "privileged_login", "success", "info"),
    "7045": ("service", "service_install", "success", "medium"),
    "7040": ("service", "service_change", "success", "medium"),
    "1102": ("audit", "logging_disabled", "success", "high"),
}


def iso(value):
    return value.isoformat(timespec="seconds") + "Z" if value else None


def parse_time(value):
    result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return result.astimezone(timezone.utc).replace(tzinfo=None) if result.tzinfo else result


def syslog_time(stamp):
    if stamp[0].isdigit():
        return stamp
    month, day, clock = stamp.split()
    offset = timedelta(minutes=settings.syslog_utc_offset_minutes)
    latest = now() + offset + timedelta(minutes=10)
    month_number = MONTHS.index(month) + 1
    hour, minute, second = map(int, clock.split(":"))
    for year in range(latest.year, latest.year - 9, -1):
        try:
            candidate = datetime(year, month_number, int(day), hour, minute, second)
        except ValueError:
            continue
        if candidate <= latest:
            return (candidate - offset).isoformat()
    raise ValueError("Invalid traditional syslog timestamp")


def redact_text(value):
    return INLINE.sub("[redacted]", AUTH_HEADER.sub("[redacted]", value))


def redact(value, depth=0):
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if depth > 10:
        return "[nested value omitted]"
    if isinstance(value, dict):
        return {
            str(key)[:160]: "[redacted]" if PRIVATE.search(str(key)) else redact(item, depth + 1)
            for key, item in list(value.items())[:100]
        }
    if isinstance(value, list):
        return [redact(item, depth + 1) for item in value[:100]]
    if isinstance(value, str):
        return redact_text(value.replace("\x00", ""))[:12000]
    return value if isinstance(value, (int, float, bool)) or value is None else str(value)


def clean(value, limit):
    return str(value if value is not None else "").strip()[:limit]


def normalize(record):
    wrapped = record if isinstance(record, dict) and isinstance(record.get("syslog_line"), str) else None
    if wrapped:
        record = wrapped["syslog_line"]
    if isinstance(record, str):
        text = record
        standard = RFC5424.match(text)
        match = SYSLOG.match(text)
        record = {"message": text, "hostname": ""}
        if standard:
            record.update(message=standard[3], hostname=standard[2] if standard[2] != "-" else "")
            if standard[1] != "-":
                record["timestamp"] = standard[1]
        elif match:
            record.update(message=match[3], hostname=match[2], timestamp=syslog_time(match[1]))
        if wrapped:
            record["record_id"] = wrapped.get("record_id")
        raw = redact(wrapped) if wrapped else {"line": redact(text)}
    elif isinstance(record, dict) and record:
        raw = redact(record)
    else:
        raise ValueError("Expected a nonempty object or syslog line")
    data = redact(record)
    win = {**(data.get("EventData") if isinstance(data.get("EventData"), dict) else {}), **data}
    event_id = clean(data.get("event_id") or data.get("Id") or data.get("EventID"), 160)
    message = clean(data.get("message") or data.get("Message"), 12000)
    if not message and not event_id:
        raise ValueError("Record needs a message or event ID")
    category, action, outcome, severity = WINDOWS.get(event_id, ("system", "observe", "unknown", "info"))
    if event_id in {"4728", "4732", "4756"}:
        sid = str(win.get("TargetSid", ""))
        rid = sid.rsplit("-", 1)[-1]
        privileged = sid == "S-1-5-32-544" or sid.startswith("S-1-5-21-") and rid in PRIVILEGED_SIDS - {"544"}
        if not privileged:
            category, action, severity = "identity", "group_membership_add", "info"
    username = win.get("username") or win.get("TargetUserName") or win.get("SubjectUserName")
    ip = win.get("source_ip") or win.get("IpAddress")
    ssh = SSH.search(message)
    if ssh:
        category, action = "authentication", "login"
        outcome = "success" if ssh[1].lower() == "accepted" else "failure"
        severity = "info" if outcome == "success" else "low"
        username, ip = ssh[2], ssh[3]
    try:
        ip = str(ipaddress.ip_address(str(ip)))
    except ValueError:
        ip = ""
    stamp = data.get("timestamp") or data.get("TimeCreated") or data.get("@timestamp")
    timestamp = parse_time(stamp) if stamp else now()
    if timestamp > now() + timedelta(minutes=10):
        raise ValueError("Timestamp is too far in the future")
    hostname = clean(data.get("hostname") or data.get("MachineName") or data.get("Computer"), 160).lower()
    severity = clean(data.get("severity") or severity, 16).lower()
    if severity not in SEVERITIES:
        raise ValueError("Invalid severity")
    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    for key in ("domain", "file_hash"):
        if key in data:
            metadata[key] = data[key]
    stable = clean(data.get("record_id") or data.get("RecordId") or data.get("EventRecordID"), 240)
    # Windows record IDs are scoped to host/channel and can reset after a log clear.
    fingerprint = digest(
        json.dumps(
            [hostname, data.get("LogName", ""), stable, stamp] if stable else raw,
            sort_keys=True,
            ensure_ascii=True,
            allow_nan=False,
        )
    )
    return {
        "event_id": event_id or "generic",
        "timestamp": timestamp,
        "hostname": hostname,
        "source_ip": ip,
        "username": clean(username, 160),
        "category": clean(data.get("category") or category, 60).lower(),
        "severity": severity,
        "action": clean(data.get("action") or action, 80).lower(),
        "outcome": clean(data.get("outcome") or outcome, 32).lower(),
        "message": message or f"Event {event_id}",
        "metadata_json": metadata,
        "fingerprint": fingerprint,
    }, raw


def lock_ingestion(db):
    # Both supported databases serialize writes through this row until commit.
    insert = sqlite_insert if db.bind.dialect.name == "sqlite" else pg_insert
    db.execute(
        insert(SystemSetting)
        .values(name="ingestion_lock", value="1")
        .on_conflict_do_nothing(index_elements=[SystemSetting.name])
    )
    db.execute(update(SystemSetting).where(SystemSetting.name == "ingestion_lock").values(value="1"))


async def bounded_body(request, limit=MAX_BYTES):
    chunks = bytearray()
    async for chunk in request.stream():
        chunks.extend(chunk)
        if len(chunks) > limit:
            raise HTTPException(413, "Upload exceeds 2 MiB")
    return chunks


def ingest(db, source, records, token_hash=None):
    from .intel import match_event
    from .rules import evaluate, install_defaults

    if not isinstance(records, list) or not 1 <= len(records) <= MAX_ROWS:
        raise HTTPException(422, f"Provide 1 to {MAX_ROWS} records per batch")
    lock_ingestion(db)
    db.refresh(source)
    if token_hash and (source.token_hash != token_hash or not source.enabled):
        raise HTTPException(401, "Invalid collector credentials")
    if not source.enabled:
        raise HTTPException(409, "Log source is disabled")
    if token_hash is None and source.token_hash:
        raise HTTPException(409, "Select a manual-import source for uploads")
    rules = install_defaults(db)
    inserted, duplicates, alerts, errors = 0, 0, 0, []
    events = []
    seen = set()
    occurrences = Counter()
    for position, record in enumerate(records, 1):
        try:
            values, raw = normalize(record)
        except (ValueError, TypeError, OverflowError, RecursionError):
            errors.append({"row": position, "error": "Invalid record, timestamp, or severity"})
            continue
        fingerprint = values["fingerprint"]
        if token_hash:
            # A legacy row may have been uploaded manually under a collector source.
            fingerprint = values["fingerprint"] = digest(f"collector:{fingerprint}")
        elif not (
            isinstance(record, dict) and any(record.get(key) for key in ("record_id", "RecordId", "EventRecordID"))
        ):
            occurrences[fingerprint] += 1
            if occurrences[fingerprint] > 1:
                fingerprint = values["fingerprint"] = digest(f"{fingerprint}:{occurrences[fingerprint]}")
        if fingerprint in seen or db.scalar(
            select(Event.id).where(Event.source_id == source.id, Event.fingerprint == fingerprint)
        ):
            duplicates += 1
            continue
        seen.add(fingerprint)
        events.append((values, raw))
    for values, raw in sorted(events, key=lambda item: item[0]["timestamp"]):
        event = Event(source_id=source.id, origin="collector" if token_hash else "manual", **values)
        db.add(event)
        db.flush()
        db.add(RawEvent(event_id=event.id, payload=raw))
        alerts += evaluate(db, event, rules)
        match_event(db, event)
        inserted += 1
    if token_hash:
        source.collector_seen = now()
    else:
        source.last_seen = now()
    return {"inserted": inserted, "duplicates": duplicates, "alerts": alerts, "errors": errors}


@router.post("/sources/{source_id}/import")
async def import_events(
    source_id: int, request: Request, format: str = "json", user=ANALYST, db=Depends(db_session)
):
    body = await bounded_body(request)
    try:
        text = body.decode("utf-8-sig")
        if format == "json":
            data = json.loads(text)
            data = data if isinstance(data, list) else [data]
        elif format == "csv":
            data = list(csv.DictReader(io.StringIO(text)))
        elif format == "syslog":
            data = [line for line in text.splitlines() if line.strip()]
        else:
            raise HTTPException(422, "Choose json, csv, or syslog")
    except (ValueError, csv.Error, RecursionError):
        raise HTTPException(422, "Invalid UTF-8 log file") from None
    return await run_in_threadpool(import_batch, db, source_id, data, user.username)


def import_batch(db, source_id, data, username):
    source = db.get(Source, source_id)
    if not source:
        raise HTTPException(404, "Log source not found")
    result = ingest(db, source, data)
    audit(db, username, "events.import", source.id, json.dumps(result))
    db.commit()
    return result


@router.post("/collector/ingest")
async def collector(request: Request, db=Depends(db_session)):
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer ") or not 40 <= len(auth) <= 150:
        raise HTTPException(401, "Collector authentication required")
    try:
        data = json.loads(await bounded_body(request))
    except (ValueError, RecursionError):
        raise HTTPException(422, "Invalid JSON batch") from None
    return await run_in_threadpool(collector_batch, db, digest(auth[7:]), data)


def collector_batch(db, token_hash, data):
    source = db.scalar(select(Source).where(Source.token_hash == token_hash, Source.enabled.is_(True)))
    if not source:
        raise HTTPException(401, "Invalid collector credentials")
    result = ingest(db, source, data, token_hash)
    if result["errors"]:
        audit(db, f"collector:{source.id}", "events.reject", source.id, json.dumps(result["errors"]))
    db.commit()
    return result


class CollectorHeartbeat(BaseModel):
    reader_health: Literal["ok", "error", "paused", "unknown"] | None = None


@router.post("/collector/heartbeat")
def collector_heartbeat(request: Request, data: CollectorHeartbeat | None = None, db=Depends(db_session)):
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer ") or not 40 <= len(auth) <= 150:
        raise HTTPException(401, "Collector authentication required")
    current = now()
    values = {"collector_seen": current}
    if data and data.reader_health:
        values.update(reader_health=data.reader_health, reader_checked=current)
    changed = db.execute(
        update(Source)
        .where(Source.token_hash == digest(auth[7:]), Source.enabled.is_(True))
        .values(**values)
    ).rowcount
    if not changed:
        raise HTTPException(401, "Invalid collector credentials")
    db.commit()
    return {"ok": True}


def event_dict(event, name=None):
    return {
        **{
            key: getattr(event, key)
            for key in (
                "id",
                "source_id",
                "origin",
                "event_id",
                "hostname",
                "source_ip",
                "username",
                "category",
                "severity",
                "action",
                "outcome",
            )
        },
        "timestamp": iso(event.timestamp),
        "ingested": iso(event.ingested),
        "source": name,
        "message": redact_text(event.message),
    }


class LogFilters(BaseModel):
    q: str = Field("", max_length=240)
    severity: str = Field("", max_length=16)
    hostname: str = Field("", max_length=160)
    username: str = Field("", max_length=160)
    category: str = Field("", max_length=60)
    source_id: int | None = None
    start: str = Field("", max_length=32)
    end: str = Field("", max_length=32)
    ascending: bool = False


def filtered(filters):
    stmt = select(Event, Source.name).join(Source)
    if filters.q:
        stmt = stmt.where(
            or_(
                *(
                    column.icontains(filters.q, autoescape=True)
                    for column in (
                        Event.message,
                        Event.event_id,
                        Event.hostname,
                        Event.source_ip,
                        Event.username,
                    )
                )
            )
        )
    for name in ("severity", "hostname", "username", "category", "source_id"):
        value = getattr(filters, name)
        if value:
            stmt = stmt.where(getattr(Event, name) == value)
    try:
        if filters.start:
            stmt = stmt.where(Event.timestamp >= parse_time(filters.start))
        if filters.end:
            stmt = stmt.where(Event.timestamp <= parse_time(filters.end))
    except ValueError:
        raise HTTPException(422, "Invalid date range") from None
    return stmt


@router.get("/events")
def list_events(
    filters: LogFilters = Depends(),
    page: int = Query(1, ge=1, le=10000),
    size: int = Query(25, ge=1, le=100),
    recent: bool = False,
    _user=READ,
    db=Depends(db_session),
):
    stmt = filtered(filters)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    time_column = Event.ingested if recent else Event.timestamp
    order = (
        (time_column.asc(), Event.id.asc()) if filters.ascending else (time_column.desc(), Event.id.desc())
    )
    rows = db.execute(stmt.order_by(*order).offset((page - 1) * size).limit(size))
    return {"total": total, "items": [event_dict(event, name) for event, name in rows]}


def csv_download(filename, keys, rows):
    def cell(value):
        text = "" if value is None else str(value)
        return (
            "'" + text
            if text.lstrip().startswith(("=", "+", "-", "@")) or text[:1] in ("\t", "\r", "\n")
            else text
        )

    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(keys)
    for item in rows:
        writer.writerow([cell(item.get(key)) for key in keys])
    return Response(
        stream.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/events/export.csv")
def export_events(filters: LogFilters = Depends(), user=ANALYST, db=Depends(db_session)):
    rows = db.execute(filtered(filters).order_by(Event.timestamp.desc(), Event.id.desc()).limit(5000))
    response = csv_download(
        "sentinelsiem-events.csv",
        (
            "id",
            "timestamp",
            "source",
            "origin",
            "hostname",
            "source_ip",
            "username",
            "category",
            "severity",
            "action",
            "outcome",
            "message",
        ),
        (event_dict(event, name) for event, name in rows),
    )
    audit(db, user.username, "events.export", "csv")
    db.commit()
    return response


@router.get("/events/{event_id}")
def event_detail(event_id: int, user=READ, db=Depends(db_session)):
    row = db.execute(select(Event, Source.name).join(Source).where(Event.id == event_id)).first()
    if not row:
        raise HTTPException(404, "Event not found or retained")
    event, name = row
    raw = db.get(RawEvent, event.id) if user.role != "VIEWER" else None
    if raw:
        audit(db, user.username, "events.raw_view", event_id)
        db.commit()
    return {
        **event_dict(event, name),
        "metadata": redact(event.metadata_json),
        "raw": redact(raw.payload) if raw else None,
    }


class SavedInput(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    filters: LogFilters


@router.get("/saved-searches")
def searches(user=READ, db=Depends(db_session)):
    return [
        {"id": row.id, "name": row.name, "filters": row.filters}
        for row in db.scalars(
            select(SavedSearch).where(SavedSearch.user_id == user.id).order_by(SavedSearch.name).limit(100)
        )
    ]


@router.put("/saved-searches")
def save_search(data: SavedInput, user=READ, db=Depends(db_session)):
    filtered(data.filters)
    insert = sqlite_insert if db.bind.dialect.name == "sqlite" else pg_insert
    stmt = insert(SavedSearch).values(user_id=user.id, name=data.name, filters=data.filters.model_dump())
    db.execute(
        stmt.on_conflict_do_update(
            index_elements=[SavedSearch.user_id, SavedSearch.name], set_={"filters": stmt.excluded.filters}
        )
    )
    db.commit()
    return {"ok": True}


@router.delete("/saved-searches/{search_id}")
def delete_search(search_id: int, user=READ, db=Depends(db_session)):
    row = db.get(SavedSearch, search_id)
    if not row or row.user_id != user.id:
        raise HTTPException(404, "Saved search not found")
    db.delete(row)
    db.commit()
    return {"ok": True}
