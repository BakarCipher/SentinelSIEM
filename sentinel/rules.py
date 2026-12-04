from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from .auth import ANALYST, MANAGER, READ, audit
from .db import db_session, now
from .events import iso, lock_ingestion
from .models import Alert, Event, Rule, RuleMatch, Source

router = APIRouter(prefix="/api/rules", tags=["Detection"])
Column = Literal[
    "event_id", "hostname", "source_ip", "username", "category", "severity", "action", "outcome", "message"
]
Grouping = Literal["hostname", "source_ip", "username", "source_id"]
Severity = Literal["info", "low", "medium", "high", "critical"]


class Condition(BaseModel):
    field: Column
    op: Literal["eq", "contains"] = "eq"
    value: str = Field(min_length=1, max_length=160)


class RuleInput(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(min_length=1, max_length=2000)
    severity: Severity = "medium"
    enabled: bool = True
    source_id: int | None = None
    conditions: list[Condition] = Field(min_length=1, max_length=10)
    followup: list[Condition] = Field(default_factory=list, max_length=10)
    threshold: int = Field(1, ge=1, le=500)
    window_seconds: int = Field(300, ge=1, le=86400)
    group_by: Grouping = "source_id"
    distinct_by: Literal["hostname", "source_ip", "username"] | None = None
    suppress_seconds: int = Field(900, ge=0, le=86400)
    mitre: str = Field("", max_length=40)

    @model_validator(mode="after")
    def validate_distinct(self):
        if self.distinct_by and self.threshold > 1 and self.group_by == self.distinct_by:
            raise ValueError("Grouping and distinct count must use different fields")
        return self


def base_rule(name, description, severity, conditions, **kwargs):
    return RuleInput(
        name=name,
        description=description,
        severity=severity,
        conditions=[Condition(field=field, value=value) for field, value in conditions.items()],
        **kwargs,
    )


FAIL = {"category": "authentication", "outcome": "failure"}
BUILTINS = [
    base_rule(
        "Repeated failed logins",
        "At least five failures from one source IP within five minutes.",
        "high",
        FAIL,
        threshold=5,
        group_by="source_ip",
        mitre="T1110",
    ),
    base_rule(
        "Login succeeds after failures",
        "A successful login follows three failures from the same IP and account.",
        "high",
        FAIL,
        threshold=3,
        group_by="source_ip",
        followup=[
            Condition(field="category", value="authentication"),
            Condition(field="outcome", value="success"),
        ],
    ),
    base_rule(
        "Failures across multiple accounts",
        "Failures from one IP affect at least three distinct accounts.",
        "high",
        FAIL,
        threshold=3,
        group_by="source_ip",
        distinct_by="username",
        mitre="T1110.003",
    ),
    base_rule(
        "Privileged group membership added",
        "An identity was added to a monitored privileged group.",
        "high",
        {"category": "privilege", "action": "group_add"},
        group_by="hostname",
    ),
    base_rule(
        "Administrative activity indicator",
        "A privileged logon was recorded. Review account and host context.",
        "medium",
        {"category": "administration", "action": "privileged_login"},
        group_by="hostname",
    ),
    base_rule(
        "Repeated firewall denies",
        "At least ten firewall denies share a source IP in five minutes.",
        "medium",
        {"category": "firewall", "action": "deny"},
        threshold=10,
        group_by="source_ip",
    ),
    base_rule(
        "Service configuration changed",
        "A service was installed or changed. Check the change record.",
        "medium",
        {"category": "service"},
        group_by="hostname",
    ),
    base_rule(
        "Security logging interrupted",
        "A security log clear or logging interruption was observed.",
        "critical",
        {"category": "audit", "action": "logging_disabled"},
        group_by="hostname",
    ),
    base_rule(
        "Authentication outside operating hours",
        "Successful authentication between 00:00 and 04:59 UTC.",
        "medium",
        {"category": "authentication", "outcome": "success"},
        group_by="username",
    ),
    base_rule(
        "High-volume log source",
        "A source produced at least 100 events in one minute.",
        "low",
        {"category": "system"},
        threshold=100,
        window_seconds=60,
    ),
    base_rule(
        "Privileged login followed by service change",
        "A privileged logon preceded a service change on the same host.",
        "high",
        {"category": "administration", "action": "privileged_login"},
        group_by="hostname",
        followup=[Condition(field="category", value="service")],
    ),
]


def install_defaults(db):
    if not db.get(Rule, 1) and not db.scalar(select(Rule.id).where(Rule.builtin.is_(True)).limit(1)):
        insert = sqlite_insert if db.bind.dialect.name == "sqlite" else pg_insert
        for config in BUILTINS:
            values = config.model_dump()
            db.execute(
                insert(Rule).values(**values, builtin=True).on_conflict_do_nothing(index_elements=[Rule.name])
            )
    return db.scalars(select(Rule).where(Rule.enabled.is_(True)).order_by(Rule.id)).all()


def qualifies(event, conditions):
    for condition in conditions:
        value = getattr(event, condition["field"]).lower()
        expected = condition["value"].lower()
        if (
            condition["op"] == "eq"
            and value != expected
            or condition["op"] == "contains"
            and expected not in value
        ):
            return False
    return True


def evidence_for(db, event, rule):
    if rule.source_id and rule.source_id != event.source_id:
        return None
    high_volume = rule.builtin and rule.name == "High-volume log source"
    if not high_volume and not qualifies(event, rule.followup or rule.conditions):
        return None
    group = getattr(event, rule.group_by)
    if not group:
        return None
    if rule.builtin and rule.name == "Authentication outside operating hours" and event.timestamp.hour >= 5:
        return None
    if rule.threshold == 1 and not rule.followup:
        return str(group), [event.id]
    query = select(Event.id).where(
        getattr(Event, rule.group_by) == group,
        Event.timestamp >= event.timestamp - timedelta(seconds=rule.window_seconds),
        Event.timestamp <= event.timestamp,
        Event.id <= event.id if not rule.followup else Event.id != event.id,
    )
    if rule.followup:
        query = query.where(Event.timestamp < event.timestamp)
    if rule.source_id:
        query = query.where(Event.source_id == rule.source_id)
    for condition in [] if high_volume else rule.conditions:
        column = getattr(Event, condition["field"])
        expected = condition["value"].lower()
        query = query.where(
            func.lower(column) == expected
            if condition["op"] == "eq"
            else column.icontains(expected, autoescape=True)
        )
    if rule.builtin and rule.name == "Login succeeds after failures":
        if not event.username:
            return None
        query = query.where(Event.username == event.username)
        group = f"{group}:{event.username}"[:180]
    if rule.distinct_by:
        column = getattr(Event, rule.distinct_by)
        rows = db.execute(
            query.add_columns(column)
            .where(column != "")
            .order_by(Event.timestamp.desc(), Event.id.desc())
            .limit(5000)
        )
        picked = {}
        for event_id, value in rows:
            picked.setdefault(value, event_id)
            if len(picked) >= rule.threshold:
                break
        ids = list(picked.values())
    else:
        ids = db.scalars(query.order_by(Event.timestamp.desc(), Event.id.desc()).limit(rule.threshold)).all()
    if len(ids) < rule.threshold:
        return None
    return str(group), sorted(set(ids) | {event.id})


def evaluate(db, event, rules):
    count = 0
    for rule in rules:
        match = evidence_for(db, event, rule)
        if not match:
            continue
        key, ids = match
        if rule.suppress_seconds and db.scalar(
            select(RuleMatch.id)
            .where(
                RuleMatch.rule_id == rule.id,
                RuleMatch.group_key == key,
                RuleMatch.created >= now() - timedelta(seconds=rule.suppress_seconds),
            )
            .limit(1)
        ):
            continue
        result = RuleMatch(rule_id=rule.id, group_key=key, trigger_id=event.id, evidence=ids)
        db.add(result)
        db.flush()
        db.add(
            Alert(match_id=result.id, title=rule.name, description=rule.description, severity=rule.severity)
        )
        count += 1
    return count


def rule_dict(row):
    return {key: getattr(row, key) for key in ("id", "builtin", *RuleInput.model_fields)}


@router.get("")
def rules(_user=READ, db=Depends(db_session)):
    return [rule_dict(row) for row in db.scalars(select(Rule).order_by(Rule.id).limit(250))]


@router.post("", status_code=201)
def create_rule(data: RuleInput, user=MANAGER, db=Depends(db_session)):
    lock_ingestion(db)
    install_defaults(db)
    if data.source_id and not db.get(Source, data.source_id):
        raise HTTPException(404, "Source not found")
    if db.scalar(select(Rule.id).where(Rule.name == data.name)):
        raise HTTPException(409, "Rule name already exists")
    rule = Rule(**data.model_dump(), builtin=False)
    db.add(rule)
    db.flush()
    audit(db, user.username, "rule.create", rule.id)
    db.commit()
    return rule_dict(rule)


@router.put("/{rule_id}")
def update_rule(rule_id: int, data: RuleInput, user=MANAGER, db=Depends(db_session)):
    lock_ingestion(db)
    rule = db.get(Rule, rule_id)
    if not rule:
        raise HTTPException(404, "Rule not found")
    if data.source_id and not db.get(Source, data.source_id):
        raise HTTPException(404, "Source not found")
    if db.scalar(select(Rule.id).where(Rule.name == data.name, Rule.id != rule_id)):
        raise HTTPException(409, "Rule name already exists")
    if rule.builtin:
        rule.enabled = data.enabled
    else:
        for key, value in data.model_dump().items():
            setattr(rule, key, value)
    audit(db, user.username, "rule.update", rule.id)
    db.commit()
    return rule_dict(rule)


@router.get("/{rule_id}/matches")
def matches(rule_id: int, _user=READ, db=Depends(db_session)):
    return [
        {
            "id": row.id,
            "group": row.group_key,
            "trigger": row.trigger_id,
            "evidence": row.evidence,
            "created": iso(row.created),
        }
        for row in db.scalars(
            select(RuleMatch).where(RuleMatch.rule_id == rule_id).order_by(RuleMatch.id.desc()).limit(100)
        )
    ]


@router.post("/{rule_id}/test")
def test_rule(rule_id: int, limit: int = Query(100, ge=1, le=500), user=ANALYST, db=Depends(db_session)):
    rule = db.get(Rule, rule_id)
    if not rule:
        raise HTTPException(404, "Rule not found")
    query = select(Event)
    if rule.source_id:
        query = query.where(Event.source_id == rule.source_id)
    candidates = db.scalars(query.order_by(Event.timestamp.desc(), Event.id.desc()).limit(limit))
    results = []
    scanned = 0
    for event in candidates:
        scanned += 1
        match = evidence_for(db, event, rule)
        if match:
            results.append({"trigger": event.id, "group": match[0], "evidence": match[1]})
    return {"scanned": scanned, "matches": results}
