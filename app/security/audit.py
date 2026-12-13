"""Pillar 23 — Authentication audit log and brute-force lockout.

Every login attempt (mobile app and interviewer portal, success or failure) is
written to the `login_events` table with the client IP, user agent, channel and
time. The phone number itself is never logged: the row carries only its keyed
blind index (field_crypto.phone_index), so the audit log is not a second copy of
personal data.

The same log drives the lockout: after `login_max_failures` failed attempts for
one phone within `login_lockout_min` minutes, further attempts are refused with
HTTP 429 until the window passes. This caps online password guessing even when
the attacker rotates IP addresses (which the per-IP rate limiter alone cannot).
"""
from __future__ import annotations

from typing import Optional

from fastapi import HTTPException, status
from starlette.requests import Request

from app.config import settings
from app.db.store import LoginEvent, store
from app.security.field_crypto import phone_index
from app.security.sanitizer import sanitize_text


def client_ip(request: Request) -> str:
    if settings.trust_proxy_headers:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[0].strip()[:45]
    return (request.client.host if request.client else "unknown")[:45]


def ensure_not_locked(phone: str) -> None:
    if store.recent_failures(phone_index(phone), settings.login_lockout_min) >= settings.login_max_failures:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"Juda ko'p noto'g'ri urinish. {settings.login_lockout_min} daqiqadan keyin qayta urinib ko'ring",
            headers={"Retry-After": str(settings.login_lockout_min * 60)},
        )


def record_login(request: Request, phone: str, success: bool, channel: str,
                 user_id: Optional[str] = None, reason: str = "") -> None:
    store.add_login_event(LoginEvent(
        phone_index=phone_index(phone),
        ip=client_ip(request),
        success=success,
        user_id=user_id,
        channel=channel,
        user_agent=sanitize_text(request.headers.get("user-agent", ""), max_len=200),
        reason=reason,
    ))
