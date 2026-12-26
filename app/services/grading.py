"""Pillar 3 — Zero-Trust grading. The answer key lives only on the server
(seed.ANSWER_KEY); no client DTO ever carries `is_correct`. The client submits
its choice and the server returns the verdict + the authoritative new XP total
(Pillar 9). Flipping a flag in a decompiled APK cannot fabricate a pass.
Only the first attempt at a question can earn XP: the response reveals the right
answer, so a resubmission proves nothing and is graded for review only. When the
app sends the same attempt again because our reply got lost on the way, it gets
the verdict of the answer that counted, whatever this copy says.

Pillar 4 — Anti time-tampering: the server stamps the moment a question is opened
(/quiz/start) and measures the answer time with its own clock. The question text
is handed out only by that call, so nobody can read it off the clock. No duration sent
by the client is ever used, and reopening an unanswered question keeps the
original stamp. The app's own countdown is only for display.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from app.db import seed
from app.db.store import User, store
from app.security import fraud
from app.services import learning

# Grace added to each question's duration_sec for network jitter (ms).
_GRACE_MS = 4000


# Arena questions are graded only inside a battle (services/battle.py). Grading them
# here would hand the right option to a player in the middle of a round.
_ARENA_ONLY = {q["id"] for q in seed.CONTENT["battle-deck"]["questions"]}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def find_question(qid: str, user: Optional[User] = None) -> Optional[dict]:
    if user is not None and qid.startswith("ai-"):
        return learning.question(user, qid)
    for content in seed.CONTENT.values():
        for q in content.get("questions", []):
            if q["id"] == qid:
                return q
    return None


def is_quiz_question(qid: str, user: User) -> bool:
    return qid not in _ARENA_ONLY and find_question(qid, user) is not None


def _duration_ms_for(question: dict) -> int:
    return question.get("duration_sec", 30) * 1000 + _GRACE_MS


def _answer_key(question: Optional[dict]) -> Optional[tuple]:
    """(right option ids, accepted typed answers, explanation, XP)"""
    if question is None:
        return None
    if "correct" in question:      # written by Claude, stored with its key
        return set(question["correct"]), set(), question["explanation"], question["xp"]
    return seed.ANSWER_KEY.get(question["id"])


def start(user: User, qid: str) -> Optional[dict]:
    """Start the clock and reveal the question; None when it does not exist."""
    if not is_quiz_question(qid, user):
        return None
    question = find_question(qid, user)
    store.start_question(user.id, qid, _now())
    return question


def grade(user: User, qid: str, opts: Optional[str], input_answer: Optional[str]) -> dict:
    question = find_question(qid, user)
    spec = _answer_key(question)
    if spec is None:
        return {"error": "Unknown question"}
    correct_ids, correct_inputs, explanation, xp = spec

    started_at = store.question_started_at(user.id, qid)
    if started_at is None:
        return {"error": "Savol boshlanmagan"}

    # Server-side time check — too slow means the answer does not count.
    limit = timedelta(milliseconds=_duration_ms_for(question))
    timed_out = _now() - started_at > limit

    chosen = {c for c in (opts or "").split(",") if c}
    typed = (input_answer or "").strip().lower()
    if correct_inputs:
        is_correct = typed in correct_inputs
    else:
        is_correct = chosen == correct_ids
    awarded = xp if (is_correct and not timed_out) else 0

    new_total = store.record_attempt(user.id, qid, awarded)
    repeated = new_total is None
    if repeated:
        answered_at, first_xp = store.first_answer(user.id, qid)
        if answered_at >= started_at:       # not reopened since: our reply was lost
            repeated = False
            awarded, is_correct = first_xp, first_xp > 0
            timed_out = answered_at - started_at > limit
        else:
            awarded = 0
    else:
        user.current_xp = new_total
        fraud.after_answer(user)

    if timed_out:
        explanation += " Javobingiz vaqtida yetib kelmadi."
    elif repeated:
        explanation += " (Bu savolga avval javob berilgan — ball faqat birinchi urinishda beriladi.)"

    return {
        "question_id": qid,
        "is_correct": is_correct and not timed_out,
        "correct_option_ids": list(correct_ids),
        "explanation": explanation,
        "xp_earned": awarded,
        "new_total_xp": user.current_xp,
        "timed_out": timed_out,
    }
