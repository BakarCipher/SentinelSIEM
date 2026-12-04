import hashlib
import logging
import re
import secrets
import smtplib
import ssl
import time
from datetime import timedelta
from email.message import EmailMessage
from typing import Annotated
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError

from .db import db_session, now, settings
from .models import Audit, LoginSession, RateLimit, Token, User

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
hasher = PasswordHasher()
dummy_hash = hasher.hash(secrets.token_urlsafe(32))
COOKIE = "sentinel_session"
ROLES = ("VIEWER", "SOC_ANALYST", "SOC_MANAGER", "SUPER_ADMIN")
Password = Annotated[str, Field(min_length=12, max_length=128)]
Username = Annotated[str, Field(min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9_.-]+$")]
Name = Annotated[str, Field(min_length=1, max_length=120)]


class Register(BaseModel):
    name: Name
    username: Username
    email: EmailStr
    password: Password
    terms: bool


class Credentials(BaseModel):
    login: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class EmailRequest(BaseModel):
    email: EmailStr


class TokenRequest(BaseModel):
    token: str = Field(min_length=20, max_length=128)


class Reset(TokenRequest):
    password: Password


class ChangePassword(BaseModel):
    current: str = Field(min_length=1, max_length=128)
    password: Password


class Profile(BaseModel):
    name: Name


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def identity(user):
    return {
        key: getattr(user, key)
        for key in ("id", "name", "username", "email", "role", "verified", "blocked", "must_change")
    }


def audit(db, actor, action, target="", detail=""):
    db.add(Audit(actor=actor, action=action, target=str(target), detail=detail))


def check_origin(request):
    if request.headers.get("origin") != settings.app_origin:
        raise HTTPException(403, "Request origin rejected")


def limit(db, key, maximum=10, seconds=60):
    window = int(time.time()) // seconds * seconds
    insert = sqlite_insert if db.bind.dialect.name == "sqlite" else pg_insert
    statement = insert(RateLimit).values(key=digest(key), window=window, count=1)
    count = db.scalar(
        statement.on_conflict_do_update(
            index_elements=[RateLimit.key, RateLimit.window],
            set_={"count": RateLimit.count + 1},
            where=RateLimit.count < maximum,
        ).returning(RateLimit.count)
    )
    db.commit()
    if count is None:
        raise HTTPException(429, "Too many requests", headers={"Retry-After": str(seconds)})


def address(request):
    return request.client.host if request.client else "unknown"


def lookup(db, request):
    value = request.cookies.get(COOKIE, "")
    if not value or len(value) > 128:
        return None, None
    session = db.get(LoginSession, digest(value))
    if not session or session.expires <= now():
        return None, None
    user = db.get(User, session.user_id)
    return (user, session) if user and not user.blocked and user.verified else (None, None)


def authenticated(request: Request, db=Depends(db_session)):
    user, session = lookup(db, request)
    if not user:
        raise HTTPException(401, "Sign in to continue")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        check_origin(request)
        if not secrets.compare_digest(session.csrf, request.headers.get("x-csrf-token", "")):
            raise HTTPException(403, "Invalid CSRF token")
    return user, session


def require(min_role="VIEWER"):
    def enforce(auth=Depends(authenticated)):
        user, _ = auth
        if user.must_change:
            raise HTTPException(403, "Change your temporary password first")
        if ROLES.index(user.role) < ROLES.index(min_role):
            raise HTTPException(403, "Insufficient permission")
        return user

    return enforce


READ = Depends(require())
ANALYST = Depends(require("SOC_ANALYST"))
MANAGER = Depends(require("SOC_MANAGER"))
ADMIN = Depends(require("SUPER_ADMIN"))


def new_session(db, user, response):
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_hex(32)
    db.add(LoginSession(id=digest(token), user_id=user.id, csrf=csrf, expires=now() + timedelta(hours=12)))
    response.set_cookie(
        COOKIE, token, max_age=43200, httponly=True, secure=settings.secure_cookies, samesite="lax"
    )
    return csrf


def send_link(email, kind, token):
    page = "verify-email" if kind == "verify" else "reset-password"
    link = f"{settings.app_origin}/{page}#token={token}"
    if (
        settings.dev_email
        and not settings.secure_cookies
        and urlsplit(settings.app_origin).hostname in ("localhost", "127.0.0.1", "::1")
    ):
        logging.getLogger("uvicorn.error").warning("Development email to %s: %s", email, link)
        return
    if not settings.smtp_host or not settings.smtp_from:
        raise HTTPException(503, "Email delivery is unavailable")
    message = EmailMessage()
    message["From"], message["To"] = settings.smtp_from, email
    message["Subject"] = (
        "SentinelSIEM account verification" if kind == "verify" else "SentinelSIEM password reset"
    )
    message.set_content(f"Open this one-time link: {link}")
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=8) as connection:
            connection.starttls(context=ssl.create_default_context())
            if settings.smtp_user:
                connection.login(settings.smtp_user, settings.smtp_password)
            connection.send_message(message)
    except (OSError, smtplib.SMTPException):
        raise HTTPException(503, "Email delivery is unavailable") from None


def issue_token(db, user, kind):
    token = secrets.token_urlsafe(32)
    db.add(
        Token(
            id=digest(token),
            user_id=user.id,
            kind=kind,
            expires=now() + (timedelta(days=1) if kind == "verify" else timedelta(minutes=30)),
        )
    )
    return token


def consume(db, value, kind):
    user_id = db.scalar(
        delete(Token)
        .where(Token.id == digest(value), Token.kind == kind, Token.expires > now())
        .returning(Token.user_id)
    )
    user = db.get(User, user_id) if user_id else None
    if not user or user.blocked:
        raise HTTPException(400, "This link is invalid or expired")
    db.execute(delete(Token).where(Token.user_id == user.id, Token.kind == kind))
    return user


def revoke(db, user_id):
    db.execute(delete(LoginSession).where(LoginSession.user_id == user_id))


def password_matches(value, stored):
    try:
        return hasher.verify(stored, value)
    except VerificationError:
        return False


@router.post("/register", status_code=201)
def register(data: Register, request: Request, db=Depends(db_session)):
    check_origin(request)
    if not settings.registration_enabled:
        raise HTTPException(403, "Public registration is disabled for this workspace")
    limit(db, f"register:{address(request)}", 5, 900)
    if not data.terms or not data.name.strip():
        raise HTTPException(422, "Provide a name and accept the terms")
    user = User(
        name=data.name.strip(),
        username=data.username.lower(),
        email=data.email.lower(),
        password=hasher.hash(data.password),
        role="VIEWER",
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        raise HTTPException(409, "Username or email is already registered") from None
    token = issue_token(db, user, "verify")
    audit(db, user.username, "account.register", user.id)
    send_link(user.email, "verify", token)
    db.commit()
    return {"message": "Check your email for a verification link"}


@router.post("/verify")
def verify(data: TokenRequest, request: Request, db=Depends(db_session)):
    check_origin(request)
    limit(db, f"verify:{address(request)}")
    user = consume(db, data.token, "verify")
    user.verified = True
    audit(db, user.username, "account.verify", user.id)
    db.commit()
    return {"message": "Email verified. You can sign in."}


@router.post("/login")
def login(data: Credentials, request: Request, response: Response, db=Depends(db_session)):
    check_origin(request)
    login_id = data.login.strip().lower()
    limit(db, f"login-ip:{address(request)}", 24, 300)
    field = User.email if "@" in login_id else User.username
    user_id = db.scalar(select(User.id).where(field == login_id))
    db.rollback()
    bucket = f"user:{user_id}" if user_id is not None else f"unknown:{login_id}"
    limit(db, f"login-account:{bucket}", 10, 300)
    user = db.get(User, user_id, with_for_update=True) if user_id is not None else None
    valid = password_matches(data.password, user.password if user else dummy_hash)
    if not user or not valid or user.blocked:
        audit(db, user.username if user else "anonymous", "login.failure", address(request))
        db.commit()
        raise HTTPException(401, "Invalid credentials")
    if not user.verified:
        raise HTTPException(403, "Verify your email before signing in")
    old_user, old_session = lookup(db, request)
    if old_user and old_session:
        db.delete(old_session)
    csrf = new_session(db, user, response)
    audit(db, user.username, "login.success", address(request))
    db.commit()
    return {"user": identity(user), "csrf": csrf}


@router.get("/me")
def me(auth=Depends(authenticated)):
    user, session = auth
    return {"user": identity(user), "csrf": session.csrf}


@router.post("/logout")
def logout(response: Response, auth=Depends(authenticated), db=Depends(db_session)):
    user, session = auth
    db.delete(session)
    audit(db, user.username, "logout", user.id)
    db.commit()
    response.delete_cookie(COOKIE, secure=settings.secure_cookies, httponly=True)
    return {"ok": True}


@router.post("/forgot")
def forgot(data: EmailRequest, request: Request, db=Depends(db_session)):
    check_origin(request)
    limit(db, f"forgot:{address(request)}", 5, 900)
    user = db.scalar(select(User).where(User.email == data.email.lower(), User.blocked.is_(False)))
    if user:
        kind = "reset" if user.verified or user.must_change else "verify"
        token = issue_token(db, user, kind)
        send_link(user.email, kind, token)
        db.commit()
    return {"message": "If the address is eligible, a link will be sent."}


@router.post("/reset")
def reset(data: Reset, request: Request, db=Depends(db_session)):
    check_origin(request)
    limit(db, f"reset:{address(request)}")
    user = consume(db, data.token, "reset")
    user.password = hasher.hash(data.password)
    user.verified = True
    user.must_change = False
    revoke(db, user.id)
    audit(db, user.username, "password.reset", user.id)
    db.commit()
    return {"message": "Password updated. Sign in to continue."}


@router.post("/password")
def change_password(
    data: ChangePassword,
    request: Request,
    response: Response,
    auth=Depends(authenticated),
    db=Depends(db_session),
):
    user, _ = auth
    limit(db, f"password:{user.id}:{address(request)}", 5, 300)
    if not password_matches(data.current, user.password) or data.current == data.password:
        raise HTTPException(422, "Check your current password and choose a different new password")
    user.password = hasher.hash(data.password)
    user.must_change = False
    revoke(db, user.id)
    csrf = new_session(db, user, response)
    audit(db, user.username, "password.change", user.id)
    db.commit()
    return {"user": identity(user), "csrf": csrf}


@router.patch("/profile")
def profile(data: Profile, auth=Depends(authenticated), db=Depends(db_session)):
    user, _ = auth
    if not data.name.strip():
        raise HTTPException(422, "Enter a name")
    user.name = data.name.strip()
    audit(db, user.username, "profile.update", user.id)
    db.commit()
    return identity(user)


@router.post("/revoke")
def revoke_sessions(response: Response, auth=Depends(authenticated), db=Depends(db_session)):
    user, _ = auth
    revoke(db, user.id)
    audit(db, user.username, "session.revoke_all", user.id)
    db.commit()
    response.delete_cookie(COOKIE, secure=settings.secure_cookies, httponly=True)
    return {"ok": True}


def valid_username(value):
    return re.fullmatch(r"[a-zA-Z0-9_.-]{3,40}", value) is not None
