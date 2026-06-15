"""Pillar 14 — Cryptographic storage with Argon2id, and Pillar 21 — modern
password entropy (NIST SP 800-63B-4 / OWASP 2025 style: length & breach-driven,
not legacy composition rules).

Argon2id is memory-hard, so it resists cheap GPU/ASIC brute force in a way that
fast hashes (MD5, SHA-256, bcrypt) do not.
"""
from __future__ import annotations

import math
import re

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# Tuned for a server: ~64 MiB, 3 passes. Each hash embeds its own salt + params,
# so verification needs nothing else stored.
_ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)


def hash_password(plain: str) -> str:
    return _ph.hash(plain)


def verify_password(plain: str, stored_hash: str) -> bool:
    try:
        return _ph.verify(stored_hash, plain)
    except (VerifyMismatchError, Exception):
        return False


def needs_rehash(stored_hash: str) -> bool:
    """True if the stored hash used weaker params than the current policy."""
    return _ph.check_needs_rehash(stored_hash)


# --- Pillar 21: entropy gate (mirrors the Android zxcvbn-style meter) ---------

# A short deny-list of the passwords attackers try first. A production build
# would also do an online k-anonymity check against Have I Been Pwned.
_COMMON = {
    "password", "12345678", "qwerty123", "11111111", "iloveyou",
    "admin123", "tayanch123", "parol123", "spring2026", "welcome1",
}


def password_strength(password: str) -> dict:
    """Return {'score': 0..4, 'ok': bool, 'reason': str}. Registration requires
    score >= 3 — identical to the client-side rule in PasswordStrength.kt so the
    server is the authority and the client only previews."""
    if len(password) < 8:
        return {"score": 0, "ok": False, "reason": "Kamida 8 belgi bo'lishi kerak"}
    if password.lower() in _COMMON:
        return {"score": 0, "ok": False, "reason": "Bu parol juda keng tarqalgan"}

    # Estimate entropy from the character pool actually used × length.
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 33
    bits = len(password) * math.log2(pool or 1)

    score = 0 if bits < 28 else 1 if bits < 36 else 2 if bits < 60 else 3 if bits < 128 else 4
    return {
        "score": score,
        "ok": score >= 3,
        "reason": "Kuchli parol" if score >= 3 else "Parol yetarlicha kuchli emas",
    }
