"""Onboarding intelligence:

* Major deduplication — when a user types a custom major, compare it to existing
  majors with Levenshtein-ratio similarity. >= 0.85 means it is a typo/word-order
  variant, so map to the existing entry instead of creating a duplicate.
* AI interest generation — if a major has fewer than 5 mapped interests, a real
  build asks an LLM for professional spheres and persists them. Here that call is
  stubbed by a deterministic generator (clearly flagged ai_generated=true) so the
  flow is demonstrable offline; the seam where the LLM call goes is marked below.

All free-text passes through the sanitizer first (Pillar 1).
"""
from __future__ import annotations

import uuid

from app.db import seed
from app.db.store import store
from app.security.sanitizer import sanitize_text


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


def resolve_major(raw_major: str, threshold: float = 0.85) -> str:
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
    store.add_major(clean)
    return clean


def _generate_interests_via_llm(major: str) -> list[dict]:
    """STUB for the server-side LLM call. In production:

        prompt = ("List 10 professional job spheres / tech stacks for a graduate "
                  f"with a degree in '{major}'. Return a JSON array of strings.")
        spheres = anthropic_client.messages.create(model="claude-opus-4-8", ...)

    We return a deterministic, generic set so the offline demo still proves the
    'fewer than 5 → generate & persist' branch and the ai_generated flag.
    """
    base = ["Web Development", "Data Engineering", "Cloud", "Product Analytics",
            "QA Automation", "DevOps", "Mobile Development", "UI/UX Design"]
    return [{"id": f"ai-{uuid.uuid4().hex[:6]}", "name": n} for n in base]


def interests_for_major(major: str, page: int) -> tuple[list[dict], bool, bool]:
    """Returns (page_items, has_more, ai_generated)."""
    items = seed.INTERESTS_BY_MAJOR.get(major)
    ai_generated = False
    if not items or len(items) < 5:
        items = _generate_interests_via_llm(major)
        seed.INTERESTS_BY_MAJOR[major] = items  # persist (won't re-ask the LLM)
        ai_generated = True

    size = seed.INTERESTS_PAGE_SIZE
    start = max(0, (page - 1) * size)
    chunk = items[start:start + size]
    has_more = start + size < len(items)
    return chunk, has_more, ai_generated
