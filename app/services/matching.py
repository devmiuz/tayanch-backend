"""Onboarding intelligence:

* Major deduplication — when a user types a custom major, compare it to existing
  majors with Levenshtein-ratio similarity. >= 0.85 means it is a typo/word-order
  variant, so map to the existing entry instead of creating a duplicate.
* AI interest generation — if a major has fewer than 5 mapped interests, Claude
  lists professional fields for it (services/learning.py). Without AI a fixed
  general list is served and ai_generated stays false.

All free-text passes through the sanitizer first (Pillar 1).
"""
from __future__ import annotations

from app.db import seed
from app.db.store import store
from app.security.sanitizer import sanitize_text
from app.services import learning
from app.services.ai import AiUnavailable


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _similarity(a: str, b: str) -> float:
    a, b = a.lower().strip(), b.lower().strip()
    longest = max(len(a), len(b)) or 1
    return 1.0 - _levenshtein(a, b) / longest


def resolve_major(raw_major: str, threshold: float = 0.85, register: bool = True) -> str:
    """Return the canonical major name, mapping near-duplicates onto existing
    entries and registering genuinely new majors (sanitized)."""
    clean = sanitize_text(raw_major, max_len=80)
    if not clean:
        return ""
    best_name, best_score = "", 0.0
    for m in store.majors():
        score = _similarity(clean, m["name"])
        if score > best_score:
            best_name, best_score = m["name"], score
    if best_score >= threshold:
        return best_name  # typo / variant → reuse canonical
    # New major: persist it so future users match against it.
    if register:
        store.add_major(clean)
    return clean


def interests_for_major(major: str, page: int) -> tuple[list[dict], bool, bool]:
    """Returns (page_items, has_more, ai_generated). A major with fewer than 5
    mapped interests gets a list from Claude, stored after the first request."""
    items = seed.INTERESTS_BY_MAJOR.get(major, [])
    ai_generated = False
    if len(items) < 5:
        try:
            items = learning.suggest_interests(major)
            ai_generated = True
        except AiUnavailable:
            items = learning.SAMPLE_INTERESTS

    size = seed.INTERESTS_PAGE_SIZE
    start = max(0, (page - 1) * size)
    chunk = items[start:start + size]
    has_more = start + size < len(items)
    return chunk, has_more, ai_generated
