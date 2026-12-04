from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from sentinel.auth import password_matches
from sentinel.db import Base, db_session, settings
from sentinel.main import app
from sentinel.models import Audit, User
from sentinel.seed import seed_admin


def test_initial_admin_login_and_restart(monkeypatch):
    from pydantic import SecretStr

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(settings, "initial_admin_password", SecretStr("synthetic-seed-password"))
    monkeypatch.setattr(settings, "initial_admin_email", "seed@example.org")
    monkeypatch.setattr(settings, "initial_admin_username", "seed-admin")
    with sessions.begin() as db:
        assert seed_admin(db)
        assert not seed_admin(db)
        user = db.scalar(select(User))
        assert user.verified and not user.blocked and user.must_change
        assert user.password.startswith("$argon2id$")
        assert password_matches("synthetic-seed-password", user.password)
        original_hash = user.password
    monkeypatch.setattr(settings, "initial_admin_password", SecretStr("changed-seed-password"))
    with sessions.begin() as db:
        assert not seed_admin(db)
        assert db.scalar(select(func.count(User.id))) == 1
        assert db.scalar(select(func.count(Audit.id))) == 1
        assert db.scalar(select(User.password)) == original_hash

    def database():
        with sessions() as db:
            yield db

    app.dependency_overrides[db_session] = database
    try:
        client = TestClient(app, headers={"origin": settings.app_origin})
        login = client.post(
            "/api/auth/login",
            json={
                "login": "seed@example.org",
                "password": "synthetic-seed-password",
            },
        )
        assert login.status_code == 200
        assert login.json()["user"]["role"] == "SUPER_ADMIN"
        assert login.json()["user"]["must_change"]
        client.headers["x-csrf-token"] = login.json()["csrf"]
        assert client.get("/api/admin/health").status_code == 403
        changed = client.post(
            "/api/auth/password",
            json={
                "current": "synthetic-seed-password",
                "password": "replacement-password",
            },
        )
        assert changed.status_code == 200
        assert not changed.json()["user"]["must_change"]
        with sessions.begin() as db:
            assert not seed_admin(db)
            assert password_matches("replacement-password", db.scalar(select(User.password)))
        client.close()
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
