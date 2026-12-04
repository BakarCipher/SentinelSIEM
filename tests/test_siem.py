import json
import logging
import re
from datetime import datetime, timedelta

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select

from collector.agent import FileReader, spool
from sentinel.auth import hasher
from sentinel.db import Session, now, settings
from sentinel.events import normalize
from sentinel.main import app
from sentinel.models import Event, RawEvent, User

ORIGIN = settings.app_origin
PASSWORD = "synthetic-test-password"


@pytest.fixture(scope="module")
def clients():
    command.upgrade(Config("alembic.ini"), "head")
    for username, role in (
        ("test-admin", "SUPER_ADMIN"),
        ("test-analyst", "SOC_ANALYST"),
        ("test-manager", "SOC_MANAGER"),
        ("test-viewer", "VIEWER"),
    ):
        with Session.begin() as db:
            db.add(
                User(
                    name=username,
                    username=username,
                    email=username + "@example.org",
                    password=hasher.hash(PASSWORD),
                    verified=True,
                    role=role,
                )
            )
    with TestClient(app, headers={"origin": ORIGIN}) as control:
        result = {"anonymous": control}
        for name in ("admin", "analyst", "manager", "viewer"):
            client = TestClient(app, headers={"origin": ORIGIN})
            response = client.post("/api/auth/login", json={"login": "test-" + name, "password": PASSWORD})
            assert response.status_code == 200, response.text
            client.headers["x-csrf-token"] = response.json()["csrf"]
            result[name] = client
        yield result
        for key in ("admin", "analyst", "manager", "viewer"):
            result[key].close()


def event(index, stamp=None, **extra):
    return {
        "record_id": f"synthetic-{index}",
        "hostname": "test-host",
        "source_ip": "192.0.2.10",
        "username": "synthetic-user",
        "category": "authentication",
        "action": "login",
        "outcome": "failure",
        "message": f"Synthetic authentication event {index}",
        "timestamp": (stamp or now()).isoformat(),
        **extra,
    }


def test_normalization_and_redaction():
    normalized, raw = normalize(
        {
            "Id": 4625,
            "MachineName": "LAB",
            "Message": "password=private",
            "EventData": {"IpAddress": "192.0.2.10", "Token": "private"},
        }
    )
    assert normalized["category"] == "authentication" and normalized["outcome"] == "failure"
    assert normalized["hostname"] == "lab" and normalized["source_ip"] == "192.0.2.10"
    assert "private" not in repr(raw)
    linux, _ = normalize(
        "<34>2026-01-01T00:00:00Z lab sshd: Failed password for invalid user alice from 192.0.2.10 port 22 ssh2"
    )
    assert linux["username"] == "alice" and linux["outcome"] == "failure"
    with pytest.raises(ValueError):
        normalize({"severity": "broken", "message": "bad"})


def test_auth_registration_verification_and_reset(clients, caplog):
    client = clients["anonymous"]
    with caplog.at_level(logging.WARNING):
        response = client.post(
            "/api/auth/register",
            json={
                "name": "Test Viewer",
                "username": "test-register",
                "email": "test-register@example.org",
                "password": PASSWORD,
                "terms": True,
                "role": "SUPER_ADMIN",
            },
        )
        assert response.status_code == 201, response.text
        assert (
            client.post("/api/auth/login", json={"login": "test-register", "password": PASSWORD}).status_code
            == 403
        )
        token = re.findall(r"#token=([\w-]+)", caplog.text)[-1]
        assert client.post("/api/auth/verify", json={"token": token}).status_code == 200
        assert client.post("/api/auth/verify", json={"token": token}).status_code == 400
        response = client.post("/api/auth/login", json={"login": "test-register", "password": PASSWORD})
        assert response.json()["user"]["role"] == "VIEWER"
        assert "HttpOnly" in response.headers["set-cookie"]
        assert client.post("/api/auth/forgot", json={"email": "test-register@example.org"}).status_code == 200
        token = re.findall(r"#token=([\w-]+)", caplog.text)[-1]
        assert (
            client.post("/api/auth/reset", json={"token": token, "password": PASSWORD + "-new"}).status_code
            == 200
        )
        assert client.get("/api/auth/me").status_code == 401


def test_authorization_and_csrf(clients):
    assert clients["anonymous"].get("/api/live").status_code == 401
    assert clients["viewer"].get("/api/admin/health").status_code == 403
    assert clients["viewer"].post("/api/sources", json={"name": "Denied"}).status_code == 403
    assert (
        clients["admin"]
        .post("/api/sources", json={"name": "Denied"}, headers={"x-csrf-token": "bad"})
        .status_code
        == 403
    )
    assert (
        clients["admin"]
        .post("/api/sources", json={"name": "Denied"}, headers={"origin": "https://other.example"})
        .status_code
        == 403
    )
    assert clients["analyst"].get("/api/admin/users?staff=true").status_code == 403
    assert clients["manager"].get("/api/admin/users?staff=true").status_code == 200


def test_import_correlate_investigate_report(clients):
    admin, analyst, viewer = (clients[name] for name in ("admin", "analyst", "viewer"))
    created = admin.post("/api/sources", json={"name": "Synthetic source"})
    assert created.status_code == 201, created.text
    source = created.json()
    endpoint = f"/api/sources/{source['id']}/import"
    base = now() - timedelta(seconds=60)
    records = [event(index, base + timedelta(seconds=index)) for index in range(5)]
    records.append(event(6, base + timedelta(seconds=7), outcome="success"))
    records.append({"message": "bad", "severity": "unknown"})
    indicator = analyst.post(
        "/api/intel/import",
        json=[{"kind": "ip", "value": "192.0.2.10", "confidence": 90, "source": "Synthetic"}],
    )
    assert indicator.status_code == 200, indicator.text
    result = analyst.post(endpoint, json=records)
    assert result.status_code == 200, result.text
    assert result.json()["inserted"] == 6 and len(result.json()["errors"]) == 1
    assert result.json()["alerts"] >= 2
    assert analyst.post(endpoint, json=records).json()["duplicates"] == 6
    assert analyst.post(endpoint, content=b"x" * (2 * 1024 * 1024 + 1)).status_code == 413
    assert viewer.post(endpoint, json=records).status_code == 403
    assert len(analyst.get("/api/intel/matches").json()) == 6
    listing = analyst.get(
        "/api/events",
        params={"source_id": source["id"], "q": "synthetic", "category": "authentication", "size": 2},
    ).json()
    assert listing["total"] == 6 and len(listing["items"]) == 2
    event_id = listing["items"][0]["id"]
    assert viewer.get(f"/api/events/{event_id}").json()["raw"] is None
    assert analyst.get(f"/api/events/{event_id}").json()["raw"]
    assert "text/csv" in analyst.get("/api/events/export.csv").headers["content-type"]
    assert viewer.get("/api/events/export.csv").status_code == 403
    with Session() as other_session:
        assert len(other_session.scalars(select(Event).where(Event.source_id == source["id"])).all()) == 6
    overview = viewer.get("/api/overview").json()
    assert overview["kpis"]["events_24h"] >= 6
    assert sum(bucket["events"] for bucket in overview["trend"]) >= 6
    alerts = analyst.get("/api/alerts").json()["items"]
    repeated = next(row for row in alerts if row["title"] == "Repeated failed logins")
    correlated = next(row for row in alerts if row["title"] == "Login succeeds after failures")
    assert len(repeated["evidence"]) == 5 and len(correlated["evidence"]) == 4
    assert (
        analyst.patch(
            f"/api/alerts/{repeated['id']}", json={"status": "Investigating", "note": "Synthetic triage"}
        ).status_code
        == 200
    )
    case = analyst.post(
        "/api/incidents",
        json={"title": "Test case", "description": "Synthetic investigation", "alert_ids": [repeated["id"]]},
    ).json()
    assert (
        analyst.patch(
            f"/api/incidents/{case['id']}", json={"status": "Contained", "note": "Recorded decision"}
        ).status_code
        == 200
    )
    case_detail = analyst.get(f"/api/incidents/{case['id']}").json()
    assert case_detail["alerts"][0]["id"] == repeated["id"]
    assert any(row["text"] == "Recorded decision" for row in case_detail["timeline"])
    for kind in (
        "executive",
        "events",
        "detections",
        "incident",
        "authentication",
        "intelligence",
        "analyst",
    ):
        result = admin.post(
            "/api/reports/generate",
            json={"kind": kind, **({"incident_id": case["id"]} if kind == "incident" else {})},
        )
        assert result.status_code == 200, result.text[:100]
        assert result.content.startswith(b"%PDF")
    assert viewer.post("/api/reports/generate", json={"kind": "analyst"}).status_code == 403
    assert analyst.get("/api/collector/ingest").status_code == 405
    assert analyst.post("/api/collector/ingest", json=records).status_code == 401
    distant = [
        event(20 + index, base - timedelta(minutes=30 * index), source_ip="192.0.2.20") for index in range(5)
    ]
    assert analyst.post(endpoint, json=distant).json()["alerts"] == 0


def test_collector_provenance_and_contact(clients):
    admin, analyst = clients["admin"], clients["analyst"]
    source = admin.post("/api/sources", json={"name": "Collector provenance", "collector": True}).json()
    endpoint = f"/api/sources/{source['id']}/import"
    records = [{"record_id": "provenance", "message": "Synthetic provenance", "origin": "collector"}]
    assert analyst.post(endpoint, json=records).status_code == 409
    current = next(row for row in admin.get("/api/sources").json() if row["id"] == source["id"])
    assert not current["active"] and current["last_seen"] is None
    token = {"authorization": "Bearer " + source["collector_token"]}
    result = analyst.post("/api/collector/heartbeat", headers=token, json={"reader_health": "error"})
    assert result.status_code == 200
    result = analyst.post("/api/collector/ingest", headers=token, json=records)
    assert result.json()["inserted"] == 1
    assert analyst.post("/api/collector/ingest", headers=token, json=records).json()["duplicates"] == 1
    current = next(row for row in admin.get("/api/sources").json() if row["id"] == source["id"])
    assert current["active"] and current["reader_health"] == "error"
    collector_event = analyst.get("/api/events", params={"source_id": source["id"]}).json()["items"][0]
    assert collector_event["origin"] == "collector"

    manual = admin.post("/api/sources", json={"name": "Manual provenance"}).json()
    result = analyst.post(f"/api/sources/{manual['id']}/import", json=records)
    assert result.json()["inserted"] == 1
    manual_event = analyst.get("/api/events", params={"source_id": manual["id"]}).json()["items"][0]
    assert manual_event["origin"] == "manual"


def test_authorization_headers_are_removed_from_storage_and_exports(clients):
    admin, analyst = clients["admin"], clients["analyst"]
    source = admin.post("/api/sources", json={"name": "Header redaction"}).json()
    markers = ("synthetic-header-one", "synthetic-header-two", "synthetic-header-three")
    message = f"Request Authorization: Bearer {markers[0]}\r\n\t{markers[1]}\r\nX-Next: visible"
    record = {"message": message, "metadata": {"trace": f"Proxy-Authorization: Basic {markers[2]}"}}
    result = analyst.post(f"/api/sources/{source['id']}/import", json=[record])
    assert result.json()["inserted"] == 1
    with Session() as db:
        stored = db.scalar(select(Event).where(Event.source_id == source["id"]))
        raw = db.get(RawEvent, stored.id).payload
        event_id = stored.id
        serialized = repr((stored.message, stored.metadata_json, raw))
        assert not any(marker in serialized for marker in markers)
        assert "[redacted]" in stored.message and "X-Next: visible" in stored.message
    detail = analyst.get(f"/api/events/{event_id}").text
    export = analyst.get("/api/events/export.csv", params={"source_id": source["id"]})
    report = analyst.post("/api/reports/generate?format=csv", json={"kind": "events"})
    assert export.status_code == report.status_code == 200
    assert all("[redacted]" in output for output in (detail, export.text, report.text))
    assert not any(marker in output for marker in markers for output in (detail, export.text, report.text))


def test_traditional_syslog_time_and_repeated_upload_rows(clients, monkeypatch):
    monkeypatch.setattr("sentinel.events.now", lambda: datetime(2026, 1, 1, 0, 10))
    monkeypatch.setattr(settings, "syslog_utc_offset_minutes", 60)
    admin, analyst = clients["admin"], clients["analyst"]
    source = admin.post("/api/sources", json={"name": "Traditional syslog"}).json()
    line = "<13>Dec 31 23:59:00 example-host synthetic syslog message"
    endpoint = f"/api/sources/{source['id']}/import?format=syslog"
    first = analyst.post(endpoint, content=f"{line}\n{line}\n")
    assert first.json()["inserted"] == 2
    repeated = analyst.post(endpoint, content=f"{line}\n{line}\n")
    assert repeated.json()["duplicates"] == 2
    events = analyst.get("/api/events", params={"source_id": source["id"]}).json()["items"]
    assert [row["timestamp"] for row in events] == ["2025-12-31T22:59:00Z"] * 2


def test_file_reader_drains_renamed_file(tmp_path):
    path = tmp_path / "synthetic.log"
    path.write_text("first\nsecond\n", encoding="utf-8")
    db = spool(tmp_path / "spool.sqlite")
    reader = FileReader(path)
    try:
        reader.read(db, 1)
        # On Windows open file handles may prevent rename. Simulate the
        # pathname now resolving to a different existing file in that case.
        try:
            path.rename(tmp_path / "synthetic.log.1")
        except PermissionError:
            reader.path = tmp_path / "replacement.log"
        reader.path.write_text("third\n", encoding="utf-8")
        reader.read(db, 10)
        reader.read(db, 10)
        rows = db.execute("SELECT payload FROM queue ORDER BY id").fetchall()
        assert [json.loads(row[0])["syslog_line"] for row in rows] == ["first", "second", "third"]
    finally:
        reader.close()
        db.close()


def test_block_revokes_sessions(clients):
    admin, viewer = clients["admin"], clients["viewer"]
    viewer_id = viewer.get("/api/auth/me").json()["user"]["id"]
    assert admin.patch(f"/api/admin/users/{viewer_id}", json={"blocked": True}).status_code == 200
    assert viewer.get("/api/auth/me").status_code == 401
    assert (
        viewer.post("/api/auth/login", json={"login": "test-viewer", "password": PASSWORD}).status_code == 401
    )
    assert admin.patch(f"/api/admin/users/{viewer_id}", json={"blocked": False}).status_code == 200
    assert viewer.get("/api/auth/me").status_code == 401
