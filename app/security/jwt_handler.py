"""Pillar 16 — Dual-token architecture with refresh-token rotation, and
Pillar 15 — single-session concurrency (anti-cheating device lock).

  access token : short-lived (15 min), carries identity + role + session_id
  refresh token: long-lived (7 days), single-use. Using it mints a new pair and
                 invalidates the old refresh jti (rotation → replay detection).

Every access token embeds the `sid` (session id). The store keeps exactly one
active sid per user, so logging in on a second device silently kills the first —
the cheating scenario the requirements call out (battling with a helper).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt

from app.config import settings


def _now() -> datetime:
    return datetime.now(timezone.utc)


def new_session_id() -> str:
    return f"sess-{uuid.uuid4().hex}"


def _bound(payload: dict, device_key: Optional[str]) -> dict:
    """Ties the token to the key of the phone (Pillar 26)."""
    return {**payload, "cnf": device_key} if device_key else payload


def issue_access(user_id: str, role: str, session_id: str, device_key: Optional[str] = None) -> str:
    payload = {
        "sub": user_id,
        "role": role,
        "sid": session_id,
        "typ": "access",
        "jti": uuid.uuid4().hex,  # unique per mint (no two tokens collide)
        "iat": _now(),
        "exp": _now() + timedelta(minutes=settings.access_ttl_min),
    }
    return jwt.encode(_bound(payload, device_key), settings.jwt_secret, algorithm=settings.jwt_algorithm)


def issue_refresh(user_id: str, session_id: str, device_key: Optional[str] = None) -> tuple[str, str]:
    """Returns (token, jti). The jti is tracked server-side for rotation."""
    jti = uuid.uuid4().hex
    payload = {
        "sub": user_id,
        "sid": session_id,
        "jti": jti,
        "typ": "refresh",
        "iat": _now(),
        "exp": _now() + timedelta(days=settings.refresh_ttl_days),
    }
    token = jwt.encode(_bound(payload, device_key), settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, jti


def decode(token: str, expected_typ: Optional[str] = None) -> dict:
    """Raises jwt.InvalidTokenError (or subclass) on any problem."""
    claims = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    if expected_typ and claims.get("typ") != expected_typ:
        raise jwt.InvalidTokenError("wrong token type")
    return claims
