"""Tayanch API — FastAPI application entrypoint.

Serves the exact contract the Android Compose client expects (drop-in for its
Ktor MockEngine) plus the interviewer web-portal API consumed by the React admin
panel. The security middleware stack realises several thesis pillars at the edge:
transport hardening headers (11), token-bucket rate limiting (18) and the
HMAC app-signature gate (13). Per-route pillars live in the routers/services.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from app.config import settings
from app.routers import (
    account, admin_fraud, admin_vacancies, arena, auth, career, interviewer, onboarding, profile, quiz,
    resume, roadmap, security_alerts, vacancies,
)
from app.security.app_signature import AppSignatureMiddleware
from app.security.rate_limit import RateLimitMiddleware
from app.services import erasure


@asynccontextmanager
async def _lifespan(_: FastAPI):
    cleaner = asyncio.create_task(erasure.run_forever())      # Pillar 28
    yield
    cleaner.cancel()


app = FastAPI(
    title="Tayanch API",
    version="1.0.0",
    description="Secure career-accelerator backend (Android candidate app + React interviewer portal).",
    lifespan=_lifespan,
)

_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Pillar 11 — transport/clickjacking hardening headers on every response."""

    async def dispatch(self, request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        # Strict CSP for the API; relaxed for the bundled Swagger/Redoc UIs.
        if not request.url.path.startswith(_DOCS_PATHS):
            resp.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        return resp


# Middleware added last = outermost. Desired order (outer→inner):
# CORS → RateLimit → AppSignature → SecurityHeaders → app.
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AppSignatureMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.admin_origin],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

for r in (auth, onboarding, profile, roadmap, quiz, career, arena, vacancies,
          interviewer, admin_vacancies, admin_fraud, resume, security_alerts, account):
    app.include_router(r.router)
app.include_router(admin_vacancies.applications)


@app.get("/", tags=["meta"])
def root() -> dict:
    """Friendly landing payload so hitting the bare host isn't a 404."""
    return {
        "service": "tayanch-api",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/health",
        "api_base": "/api/v1",
    }


@app.get("/health", tags=["meta"])
def health() -> dict:
    return {"status": "ok", "service": "tayanch-api", "version": "1.0.0"}
