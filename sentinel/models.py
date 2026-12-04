from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import mapped_column

from .db import Base, now


class User(Base):
    __tablename__ = "users"
    id = mapped_column(Integer, primary_key=True)
    name = mapped_column(String(120))
    username = mapped_column(String(40), unique=True)
    email = mapped_column(String(254), unique=True)
    password = mapped_column(Text)
    role = mapped_column(String(20), default="VIEWER")
    verified = mapped_column(Boolean, default=False)
    blocked = mapped_column(Boolean, default=False)
    must_change = mapped_column(Boolean, default=False)
    created = mapped_column(DateTime, default=now)


class LoginSession(Base):
    __tablename__ = "sessions"
    id = mapped_column(String(64), primary_key=True)
    user_id = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    csrf = mapped_column(String(64))
    expires = mapped_column(DateTime, index=True)


class Token(Base):
    __tablename__ = "tokens"
    id = mapped_column(String(64), primary_key=True)
    user_id = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind = mapped_column(String(20))
    expires = mapped_column(DateTime, index=True)


class Audit(Base):
    __tablename__ = "audit_logs"
    id = mapped_column(Integer, primary_key=True)
    actor = mapped_column(String(80))
    action = mapped_column(String(80), index=True)
    target = mapped_column(String(200))
    detail = mapped_column(Text, default="")
    created = mapped_column(DateTime, default=now, index=True)


class RateLimit(Base):
    __tablename__ = "rate_limits"
    key = mapped_column(String(64), primary_key=True)
    window = mapped_column(Integer, primary_key=True)
    count = mapped_column(Integer, nullable=False)


class Source(Base):
    __tablename__ = "sources"
    id = mapped_column(Integer, primary_key=True)
    name = mapped_column(String(80), unique=True)
    kind = mapped_column(String(24))
    token_hash = mapped_column(String(64), unique=True, nullable=True)
    created = mapped_column(DateTime, default=now)
    last_seen = mapped_column(DateTime, nullable=True)
    collector_seen = mapped_column(DateTime, nullable=True)
    reader_health = mapped_column(String(12), nullable=True)
    reader_checked = mapped_column(DateTime, nullable=True)
    enabled = mapped_column(Boolean, default=True)


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("source_id", "fingerprint", name="uq_event_source_fingerprint"),
        Index("ix_events_category_time", "category", "timestamp"),
        Index("ix_events_source_time", "source_id", "timestamp"),
        {"sqlite_autoincrement": True},
    )
    id = mapped_column(Integer, primary_key=True)
    source_id = mapped_column(ForeignKey("sources.id"), index=True)
    event_id = mapped_column(String(160))
    timestamp = mapped_column(DateTime, index=True)
    ingested = mapped_column(DateTime, default=now, index=True)
    fingerprint = mapped_column(String(64))
    origin = mapped_column(String(12), nullable=False, server_default="legacy")
    hostname = mapped_column(String(160), index=True)
    source_ip = mapped_column(String(45), index=True)
    username = mapped_column(String(160), index=True)
    category = mapped_column(String(60))
    severity = mapped_column(String(16), index=True)
    action = mapped_column(String(80))
    outcome = mapped_column(String(32))
    message = mapped_column(Text)
    metadata_json = mapped_column(JSON)


class RawEvent(Base):
    __tablename__ = "raw_events"
    event_id = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), primary_key=True)
    payload = mapped_column(JSON)


class Rule(Base):
    __tablename__ = "rules"
    id = mapped_column(Integer, primary_key=True)
    name = mapped_column(String(120), unique=True)
    description = mapped_column(Text)
    severity = mapped_column(String(16))
    enabled = mapped_column(Boolean, default=True)
    source_id = mapped_column(ForeignKey("sources.id"), nullable=True)
    conditions = mapped_column(JSON)
    followup = mapped_column(JSON)
    threshold = mapped_column(Integer)
    window_seconds = mapped_column(Integer)
    group_by = mapped_column(String(24))
    distinct_by = mapped_column(String(24), nullable=True)
    suppress_seconds = mapped_column(Integer)
    mitre = mapped_column(String(40))
    builtin = mapped_column(Boolean, default=False)


class RuleMatch(Base):
    __tablename__ = "rule_matches"
    id = mapped_column(Integer, primary_key=True)
    rule_id = mapped_column(ForeignKey("rules.id"), index=True)
    group_key = mapped_column(String(180))
    trigger_id = mapped_column(ForeignKey("events.id", ondelete="SET NULL"), nullable=True)
    evidence = mapped_column(JSON)
    created = mapped_column(DateTime, default=now, index=True)
    __table_args__ = (Index("ix_matches_rule_group_created", "rule_id", "group_key", "created"),)


class Alert(Base):
    __tablename__ = "alerts"
    id = mapped_column(Integer, primary_key=True)
    match_id = mapped_column(ForeignKey("rule_matches.id"), unique=True)
    title = mapped_column(String(120))
    description = mapped_column(Text)
    severity = mapped_column(String(16), index=True)
    confidence = mapped_column(Float, default=0.65)
    status = mapped_column(String(20), default="New", index=True)
    assigned_to = mapped_column(ForeignKey("users.id"), nullable=True)
    created = mapped_column(DateTime, default=now, index=True)


class Incident(Base):
    __tablename__ = "incidents"
    id = mapped_column(Integer, primary_key=True)
    title = mapped_column(String(160))
    severity = mapped_column(String(16))
    description = mapped_column(Text)
    assigned_to = mapped_column(ForeignKey("users.id"), nullable=True)
    status = mapped_column(String(20), default="Open", index=True)
    resolution = mapped_column(Text, default="")
    created = mapped_column(DateTime, default=now, index=True)


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"
    incident_id = mapped_column(ForeignKey("incidents.id"), primary_key=True)
    alert_id = mapped_column(ForeignKey("alerts.id"), primary_key=True)


class Note(Base):
    __tablename__ = "notes"
    id = mapped_column(Integer, primary_key=True)
    entity = mapped_column(String(16))
    entity_id = mapped_column(Integer)
    actor = mapped_column(String(40))
    text = mapped_column(Text)
    created = mapped_column(DateTime, default=now)
    __table_args__ = (Index("ix_notes_entity", "entity", "entity_id", "created"),)


class Indicator(Base):
    __tablename__ = "indicators"
    id = mapped_column(Integer, primary_key=True)
    kind = mapped_column(String(12))
    value = mapped_column(String(253))
    source = mapped_column(String(120))
    confidence = mapped_column(Integer)
    expires = mapped_column(DateTime, nullable=True)
    notes = mapped_column(Text)
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_indicator_kind_value"),)


class IndicatorMatch(Base):
    __tablename__ = "indicator_matches"
    indicator_id = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), primary_key=True)
    event_id = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), primary_key=True, index=True)
    created = mapped_column(DateTime, default=now, index=True)


class SavedSearch(Base):
    __tablename__ = "saved_searches"
    id = mapped_column(Integer, primary_key=True)
    user_id = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name = mapped_column(String(80))
    filters = mapped_column(JSON)
    __table_args__ = (UniqueConstraint("user_id", "name", name="uq_saved_search_user_name"),)


class Report(Base):
    __tablename__ = "reports"
    id = mapped_column(Integer, primary_key=True)
    user_id = mapped_column(ForeignKey("users.id"), index=True)
    kind = mapped_column(String(40))
    scope = mapped_column(JSON)
    created = mapped_column(DateTime, default=now, index=True)


class SystemSetting(Base):
    __tablename__ = "settings"
    name = mapped_column(String(80), primary_key=True)
    value = mapped_column(String(160))
