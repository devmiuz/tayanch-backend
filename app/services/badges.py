"""Profile badges. Nothing is stored about a badge itself: each one is worked out from
what the server already knows, so a client cannot award one to itself and a rule can
change without touching the data."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List

from app.db import seed
from app.db.store import LEVELS, User, store

EXPLORER_ARTICLES = 5        # different articles read to the end
FOCUSED_ARTICLES = 3         # ...without a single distraction

_ALWAYS = datetime(2000, 1, 1, tzinfo=timezone.utc)
_SAMPLE_QUIZZES = [{q["id"] for q in c["questions"]} for cid, c in seed.CONTENT.items()
                   if c.get("questions") and cid != "battle-deck"]


def _perfect_quiz(earned: Dict[str, int]) -> bool:
    """Is there a quiz whose every question was answered right, in time, at the first attempt?
    That is the only way a question brings XP."""
    if any(all(earned.get(qid) for qid in quiz) for quiz in _SAMPLE_QUIZZES):
        return True
    topics: Dict[str, List[str]] = {}
    for qid in earned:
        if qid.startswith("ai-"):
            topics.setdefault(qid[3:].rpartition("-q")[0], []).append(qid)
    for topic, answered in topics.items():
        if all(earned[qid] for qid in answered):
            doc = store.get_ai_doc(f"topic:{topic}")
            if doc and {q["id"] for q in doc["questions"]} <= set(answered):
                return True
    return False


def badges_of(user: User) -> List[dict]:
    finished = [r for r in store.readings_since(user.id, _ALWAYS) if r.completed]
    earned = store.xp_by_question(user.id)
    rules = (
        ("b1", "Birinchi qadam", "🩸", bool(finished) or any(earned.values())),
        ("b2", "Kashshof", "🛡️", len({r.content_id for r in finished}) >= EXPLORER_ARTICLES),
        ("b3", "Diqqat ustasi", "🎯",
         len({r.content_id for r in finished if r.distractions == 0}) >= FOCUSED_ARTICLES),
        ("b4", "Arena g'olibi", "⚔️", user.arena_wins > 0),
        ("b5", "Senior tafakkur", "🧠", user.level == LEVELS[-1][0]),
        ("b6", "Mukammal test", "💯", _perfect_quiz(earned)),
    )
    return [{"id": i, "title": title, "emoji": emoji, "earned": got} for i, title, emoji, got in rules]
