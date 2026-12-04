from datetime import datetime, timezone

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    database_url: str = "sqlite:///./sentinelsiem.sqlite"
    app_origin: str = "http://localhost:5173"
    secure_cookies: bool = False
    dev_email: bool = True
    public_registration: bool | None = None
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    event_retention_days: int = Field(90, ge=1, le=3650)
    syslog_utc_offset_minutes: int = Field(0, ge=-840, le=840)
    initial_admin_username: str = "example-admin"
    initial_admin_email: str = "admin@example.org"
    initial_admin_password: SecretStr = SecretStr("")

    @property
    def registration_enabled(self):
        return not self.secure_cookies if self.public_registration is None else self.public_registration


settings = Settings()
engine = create_engine(settings.database_url, pool_pre_ping=True)
if engine.dialect.name == "sqlite":

    @event.listens_for(engine, "connect")
    def configure_sqlite(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")


Session = sessionmaker(engine, expire_on_commit=False)


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


def db_session():
    with Session() as db:
        yield db
