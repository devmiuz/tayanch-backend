"""Pillar 24 — one-time SMS codes: password reset and phone check at registration.

A code is bound to its purpose, so one sent for registration cannot reset a password.
Both share the record of the number and therefore its sending limit. For a reset:

  request : the server generates a 6-digit code with `secrets` (CSPRNG), stores
            only HMAC-SHA256(otp_key, phone_index:code) with a 5-minute expiry,
            and sends the code by SMS. The answer is identical whether or not
            the number is registered, so the endpoint cannot be used to find out
            who has an account (no user enumeration). At most `otp_max_sends`
            codes per number per `otp_send_window_min` minutes (SMS flooding /
            cost abuse defence).
  confirm : at most `otp_max_attempts` guesses per code, after which the code is
            destroyed; the comparison is constant-time. On success the new
            password must pass the same entropy and breach checks as at
            registration, it is hashed with Argon2id, every existing session is
            revoked, and the code is deleted (single use).

The phone number is never stored here: records are keyed by its blind index.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from app.config import settings
from app.db.store import PasswordReset
from app.security.field_crypto import derive_key, phone_index

_OTP_KEY = derive_key(b"otp-hmac")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def new_code() -> str:
    return f"{secrets.randbelow(10 ** 6):06d}"


def code_hash(phone: str, code: str, purpose: str) -> str:
    return hmac.new(_OTP_KEY, f"{purpose}:{phone_index(phone)}:{code}".encode(), hashlib.sha256).hexdigest()


def may_send(rec: "PasswordReset | None") -> bool:
    if rec is None:
        return True
    if _now() - _aware(rec.window_start) > timedelta(minutes=settings.otp_send_window_min):
        return True
    return rec.sends < settings.otp_max_sends


def issue(rec: "PasswordReset | None", phone: str, purpose: str, usable: bool) -> tuple[PasswordReset, str]:
    """Return the updated record and the plaintext code (only for SMS sending). An
    unusable code is counted but never accepted."""
    now = _now()
    if rec is None or now - _aware(rec.window_start) > timedelta(minutes=settings.otp_send_window_min):
        rec = PasswordReset(phone_index=phone_index(phone), window_start=now, sends=0)
    code = new_code()
    rec.sends += 1
    rec.attempts = 0
    rec.code_hash = code_hash(phone, code, purpose) if usable else None
    rec.expires_at = now + timedelta(minutes=settings.otp_ttl_min)
    return rec, code


def check(rec: "PasswordReset | None", phone: str, code: str, purpose: str) -> str:
    """'ok' | 'invalid' | 'expired' | 'locked'. Increments attempts on misses."""
    if rec is None or rec.code_hash is None or rec.expires_at is None:
        return "invalid"
    if _now() > _aware(rec.expires_at):
        return "expired"
    if rec.attempts >= settings.otp_max_attempts:
        return "locked"
    rec.attempts += 1
    if hmac.compare_digest(rec.code_hash, code_hash(phone, code.strip(), purpose)):
        return "ok"
    return "locked" if rec.attempts >= settings.otp_max_attempts else "invalid"
