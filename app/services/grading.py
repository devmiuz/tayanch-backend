"""Pillar 3 — Zero-Trust grading. The answer key lives only on the server
(seed.ANSWER_KEY); no client DTO ever carries `is_correct`. The client submits
its choice and the server returns the verdict + the authoritative new XP total
(Pillar 9). Flipping a flag in a decompiled APK cannot fabricate a pass.

Pillar 4 — Anti time-tampering: the client measures elapsed time with
SystemClock.elapsedRealtime() (immune to wall-clock changes) and the server
independently rejects submissions that exceed the question's allotted window.
"""
from __future__ import annotations

from typing import Optional

from app.db import seed
from app.db.store import User, store

# Grace added to each question's duration_sec for network jitter (ms).
_GRACE_MS = 4000


def _duration_ms_for(qid: str) -> int:
    for content in seed.CONTENT.values():
        for q in content.get("questions", []):
            if q["id"] == qid:
                return q.get("duration_sec", 30) * 1000 + _GRACE_MS
    return 60_000


def grade(user: User, qid: str, opts: Optional[str], input_answer: Optional[str], elapsed_ms: int) -> dict:
    spec = seed.ANSWER_KEY.get(qid)
    if spec is None:
        return {"error": "Unknown question"}
    correct_ids, correct_inputs, explanation, xp = spec

    # Server-side time check — too slow means the answer does not count.
    timed_out = elapsed_ms > _duration_ms_for(qid)

    chosen = {c for c in (opts or "").split(",") if c}
    typed = (input_answer or "").strip().lower()
    if correct_inputs:
        is_correct = typed in correct_inputs
    else:
        is_correct = chosen == correct_ids
    awarded = xp if (is_correct and not timed_out) else 0

    if awarded:
        user.current_xp += awarded
        store.save_user(user)

    return {
        "question_id": qid,
        "is_correct": is_correct and not timed_out,
        "correct_option_ids": list(correct_ids),
        "explanation": explanation if not timed_out else explanation + " (Vaqt tugadi — ball berilmadi.)",
        "xp_earned": awarded,
        "new_total_xp": user.current_xp,
    }
