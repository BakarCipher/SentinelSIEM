from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from starlette.types import ASGIApp, Receive, Scope, Send

from . import admin, auth, events, intel, metrics, operations, reports, rules
from .db import Session, settings
from .seed import seed_admin


class RequestSizeLimit:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > events.MAX_BYTES:
                response = JSONResponse({"detail": "Request exceeds 2 MiB"}, status_code=413)
                await response(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body"):
                break

        async def replay():
            nonlocal body
            if body is None:
                return await receive()
            message = {"type": "http.request", "body": bytes(body), "more_body": False}
            body = None
            return message

        await self.app(scope, replay, send)


@asynccontextmanager
async def lifespan(_app):
    if settings.secure_cookies and not settings.app_origin.startswith("https://"):
        raise RuntimeError("APP_ORIGIN must be HTTPS when SECURE_COOKIES is enabled")
    with Session.begin() as db:
        events.lock_ingestion(db)
        seed_admin(db)
        rules.install_defaults(db)
    yield


app = FastAPI(
    title="BakarCipher SentinelSIEM",
    version="0.1.0",
    lifespan=lifespan,
    docs_url=None if settings.secure_cookies else "/api/docs",
    redoc_url=None,
    openapi_url=None if settings.secure_cookies else "/api/openapi.json",
)
app.add_middleware(RequestSizeLimit)
for module in (auth, events, operations, rules, intel, metrics, reports, admin):
    app.include_router(module.router)


@app.exception_handler(RequestValidationError)
async def invalid_request(_request: Request, error: RequestValidationError):
    details = [{"loc": list(item["loc"]), "msg": item["msg"]} for item in error.errors()]
    return JSONResponse({"detail": details}, status_code=422)


@app.middleware("http")
async def headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = response.headers.get("Cache-Control", "no-store")
    if settings.secure_cookies:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@app.get("/api/health")
def health():
    try:
        with Session() as db:
            db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return JSONResponse({"status": "degraded"}, status_code=503)
    return {"status": "ok"}
