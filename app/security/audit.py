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

import hashlib
import re
from typing import Optional

from fastapi import HTTPException, status
from starlette.requests import HTTPConnection, Request

from app.config import settings
from app.db.store import AuditEntry, LoginEvent, User, store
from app.security.field_crypto import phone_index
from app.security.sanitizer import sanitize_text

SYSTEM = "system"                  # actor of what the server decides by itself


def user_agent(request: HTTPConnection) -> str:
    return sanitize_text(request.headers.get("user-agent", ""), max_len=200)


def client_ip(request: HTTPConnection) -> str:
    if settings.trust_proxy_headers:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            # The last entry is the one our own proxy added; earlier ones come from the client.
            return fwd.split(",")[-1].strip()[:45]
    return (request.client.host if request.client else "unknown")[:45]


def device_id(request: HTTPConnection) -> str:
    """The app sends a random-looking id of its installation. A client without one is
    told apart by its user agent, which is coarser but never empty."""
    sent = request.headers.get("x-device-id", "")
    if re.fullmatch(r"[A-Za-z0-9-]{16,64}", sent):
        return sent
    return "ua-" + hashlib.sha256(request.headers.get("user-agent", "").encode()).hexdigest()[:24]


def ensure_not_locked(phone: str) -> None:
    if store.recent_failures(phone_index(phone), settings.login_lockout_min) >= settings.login_max_failures:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"Juda ko'p noto'g'ri urinish. {settings.login_lockout_min} daqiqadan keyin qayta urinib ko'ring",
            headers={"Retry-After": str(settings.login_lockout_min * 60)},
        )


def record_login(request: Request, phone: str, success: bool, channel: str,
                 user_id: Optional[str] = None, reason: str = "") -> LoginEvent:
    event = LoginEvent(
        phone_index=phone_index(phone),
        ip=client_ip(request),
        success=success,
        user_id=user_id,
        channel=channel,
        user_agent=user_agent(request),
        reason=reason,
        device_id=device_id(request),
    )
    store.add_login_event(event)
    return event


def record_change(request: HTTPConnection, actor: Optional[User], action: str, target: str, subject_id: Optional[str],
                  old: object, new: object) -> None:
    """Writes down who changed a score, a status or an account; without
    an actor it was the server itself. Nothing changed, nothing written."""
    if old != new:
        store.add_audit(AuditEntry(actor_id=actor.id if actor else SYSTEM, action=action, target=target, subject_id=subject_id,
                                   old="" if old is None else str(old)[:120], new=str(new)[:120],
                                   ip=client_ip(request)))
