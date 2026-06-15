"""Pillar 21 (completion) — breached-credential screening via k-anonymity.

NIST SP 800-63B says: reject passwords known to be compromised. We check Have I
Been Pwned's Pwned Passwords range API *without ever sending the password or its
full hash*:

  1. sha1 = SHA1(password).hex().upper()
  2. GET https://api.pwnedpasswords.com/range/<first 5 hex>   ← only the prefix
  3. the response lists every breached suffix in that bucket; we match locally.

So the server learns whether the password is breached while the API learns only
a 5-char hash prefix shared by ~thousands of passwords (k-anonymity).

stdlib-only (urllib) to keep the dependency surface minimal. The call is best-
effort: a network failure or timeout fails *open* (returns 0) so registration is
never blocked by an HIBP outage — the Argon2id + entropy gate still apply.
"""
from __future__ import annotations

import hashlib
import urllib.error
import urllib.request

_API = "https://api.pwnedpasswords.com/range/"
_TIMEOUT_SEC = 2.5


def breach_count(password: str) -> int:
    """Return how many times the password appears in known breaches (0 if clean
    or if HIBP is unreachable)."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    req = urllib.request.Request(
        _API + prefix,
        headers={"User-Agent": "Tayanch-Backend", "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT_SEC) as resp:
            body = resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0  # fail-open: never block registration on an HIBP outage
    for line in body.splitlines():
        hash_suffix, _, count = line.partition(":")
        if hash_suffix.strip() == suffix:
            return int(count.strip() or 0)
    return 0


def is_breached(password: str) -> bool:
    return breach_count(password) > 0
