"""AI-built learning roadmaps.

Claude plans one roadmap per (major, interest): three levels of three topics.
The article, flashcards and quiz of a topic are written when somebody first opens
it. Both are stored (Storage.put_ai_doc), so the model is asked once and everyone
with the same major and interest gets the same map.

What stays with the server: ids, XP, level locks and the answer key (Pillars 3, 9).
Without AI the built-in sample roadmap is returned and labelled as such.
"""
from __future__ import annotations

import hashlib
import html
import random
import re
import threading
from collections import defaultdict
from typing import List, Literal, Optional

from pydantic import BaseModel

from app.db import seed
from app.db.store import User, store
from app.services import ai

# (id, label, XP that opens the level, XP per right answer) — thresholds as in store.level_for_xp
LEVELS = (("junior", "Junior", 0, 10), ("middle", "Middle", 1500, 15), ("senior", "Senior", 4000, 20))
_TOPICS = 3
_ARTICLE_XP, _CARDS_XP = 20, 25

_CONTENT_ID = re.compile(r"^ai-([0-9a-f]{10})-([1-3])([1-3])-(md|fc|quiz)$")
_QUESTION_ID = re.compile(r"^ai-([0-9a-f]{10})-([1-3])([1-3])-q(\d{1,2})$")

_locks: dict[str, threading.Lock] = defaultdict(threading.Lock)


# ----------------------------- what Claude returns ----------------------------
class _Topic(BaseModel):
    title: str
    summary: str


class _Level(BaseModel):
    title: str
    topics: List[_Topic]
    assignment: str


class RoadmapPlan(BaseModel):
    levels: List[_Level]


class _Card(BaseModel):
    front: str
    back: str


class _Question(BaseModel):
    kind: Literal["SINGLE", "MULTI", "TRUE_FALSE"]
    text: str
    options: List[str]
    correct: List[int]
    explanation: str


class TopicMaterial(BaseModel):
    article_markdown: str
    flashcards: List[_Card]
    questions: List[_Question]


class InterestList(BaseModel):
    interests: List[str]


def _clean(text: str, max_len: int) -> str:
    """Stored text is shown natively (no HTML DOM); drop control characters and
    use the one apostrophe the app's copy uses."""
    text = re.sub(r"[\x00-\x08\x0b-\x1f]", "", text)
    return re.sub("[ʻʼ‘’´]", "'", text).strip()[:max_len]


def _once(key: str, build) -> dict:
    """The stored document, or build() stored under `key`. Parallel first requests
    for one document wait for a single generation."""
    doc = store.get_ai_doc(key)
    if doc is not None:
        return doc
    with _locks[key]:
        doc = store.get_ai_doc(key)
        if doc is None:
            doc = build()
            store.put_ai_doc(key, doc)
        return doc


# ---------------------------------- interests ---------------------------------
def _digest(*parts: str) -> str:
    return hashlib.sha256("\n".join(p.strip().lower() for p in parts).encode()).hexdigest()[:10]


def _as_interests(names: List[str]) -> List[dict]:
    return [{"id": f"ai-{_digest(n)}", "name": n} for n in names]


SAMPLE_INTERESTS = _as_interests([
    "Web Development", "Data Engineering", "Cloud", "Product Analytics",
    "QA Automation", "DevOps", "Mobile Development", "UI/UX Design"])

# The four fields offered by the app's own catalogue (Interests.kt).
_APP_INTERESTS = {"int-cyber": "Kiberxavfsizlik", "int-python": "Python dasturlash",
                  "int-design": "Grafik dizayn", "int-android": "Android dasturlash"}


def suggest_interests(major: str) -> List[dict]:
    """Ten professional fields for a major. Raises AiUnavailable."""
    def build() -> dict:
        found = ai.ask(
            f"<major>{html.unescape(major)}</major>\n"
            "List 10 distinct professional fields or technology areas in which a graduate of this major "
            "can start a career. Each name has at most 4 words.", InterestList).interests
        names = list(dict.fromkeys(n for n in (_clean(i, 60) for i in found) if n))[:10]
        if len(names) < 5:
            raise ai.AiUnavailable("too few interests")
        items = _as_interests(names)
        for item in items:
            store.put_ai_doc(f"interest:{item['id']}", {"name": item["name"]})
        return {"items": items}
    return _once(f"interests:{_digest(major)}", build)["items"]


def _interest_name(interest_id: str) -> Optional[str]:
    """Only known ids get a roadmap: free text here would let anyone run up the bill."""
    if interest_id in _APP_INTERESTS:
        return _APP_INTERESTS[interest_id]
    for items in (*seed.INTERESTS_BY_MAJOR.values(), SAMPLE_INTERESTS):
        for item in items:
            if item["id"] == interest_id:
                return item["name"]
    doc = store.get_ai_doc(f"interest:{interest_id}") if len(interest_id) <= 40 else None
    return doc["name"] if doc else None


# ----------------------------------- roadmap ----------------------------------
def _plan(major: str, interest: str) -> dict:
    plan = ai.ask(
        f"<major>{major}</major>\n<interest>{interest}</interest>\n"
        "Plan a learning roadmap that takes a graduate of this major to a job in this field of interest. "
        f"Give exactly 3 levels in this order: Junior, Middle, Senior. Each level has exactly {_TOPICS} topics, "
        "ordered so that every topic builds on the previous ones. "
        "Level title: 2-4 words. Topic title: at most 6 words, without a number. "
        "Topic summary: one sentence that names the skills covered. "
        "Assignment: the title of one practical project that proves the level, at most 10 words.", RoadmapPlan)
    if len(plan.levels) != len(LEVELS) or any(len(lv.topics) != _TOPICS for lv in plan.levels):
        raise ai.AiUnavailable("incomplete roadmap")
    return {"major": major, "interest": interest, "levels": [
        {"title": _clean(lv.title, 60), "assignment": _clean(lv.assignment, 120),
         "topics": [{"title": _clean(t.title, 80), "summary": _clean(t.summary, 300)} for t in lv.topics]}
        for lv in plan.levels]}


def roadmap_for(user: User, interest_id: str) -> dict:
    interest = _interest_name(interest_id)
    if interest is None:
        return {**seed.ROADMAP, "source": "SAMPLE"}
    major = html.unescape(user.major)
    map_id = _digest(major, interest)
    try:
        doc = _once(f"roadmap:{map_id}", lambda: _plan(major, interest))
    except ai.AiUnavailable:
        return {**seed.ROADMAP, "source": "SAMPLE"}

    levels = []
    for i, (level, (key, label, required_xp, question_xp)) in enumerate(zip(doc["levels"], LEVELS), 1):
        unlocked = user.current_xp >= required_xp

        def node(topic: int, suffix: str, type_: str, title: str, xp: int, minutes: int = 0) -> dict:
            cid = f"ai-{map_id}-{i}{topic}-{suffix}"
            return {"content_id": cid, "type": type_, "title": title, "reward_xp": xp, "estimated_minutes": minutes,
                    "is_completed": cid in user.completed_content, "is_locked": not unlocked}

        levels.append({
            "level_id": f"lvl-{key}", "title": level["title"], "rank_label": label,
            "required_xp": required_xp, "is_unlocked": unlocked,
            "topics": [{
                "topic_id": f"ai-{map_id}-{i}{n}", "title": f"{n}. {t['title']}", "order": n,
                "contents": [node(n, "md", "MARKDOWN", t["title"], _ARTICLE_XP, 5),
                             node(n, "fc", "FLASHCARD", t["title"], _CARDS_XP),
                             node(n, "quiz", "QUIZ", t["title"], 5 * question_xp)],
            } for n, t in enumerate(level["topics"], 1)],
            "assignment": {"level_id": f"lvl-{key}", "title": level["assignment"],
                           "state": "AVAILABLE" if unlocked else "LOCKED"},
        })
    return {"levels": levels, "source": "AI"}


# ------------------------------- topic material -------------------------------
def _question(q: _Question, qid: str, xp: int) -> Optional[dict]:
    """Server form of one question with its answer key, or None when it is unusable."""
    correct = set(q.correct)
    if q.kind == "TRUE_FALSE":
        if correct not in ({0}, {1}):
            return None
        options = [("T", "To'g'ri"), ("F", "Noto'g'ri")]
        right = ["T" if correct == {0} else "F"]
    else:
        texts = [_clean(o, 200) for o in q.options]
        if len(texts) != 4 or len(set(texts)) != 4 or not all(texts) or not correct <= set(range(4)):
            return None
        if len(correct) != 1 if q.kind == "SINGLE" else not 2 <= len(correct) <= 3:
            return None
        order = random.sample(range(4), 4)      # models tend to put the right answer in the same place
        options = [("ABCD"[pos], texts[src]) for pos, src in enumerate(order)]
        right = ["ABCD"[pos] for pos, src in enumerate(order) if src in correct]
    return {"id": qid, "type": q.kind, "text": _clean(q.text, 400),
            "options": [{"id": i, "text": t} for i, t in options],
            "duration_sec": {"SINGLE": 30, "MULTI": 40, "TRUE_FALSE": 20}[q.kind],
            "correct": right, "explanation": _clean(q.explanation, 400), "xp": xp}


def _write_topic(plan: dict, map_id: str, level: int, topic: int) -> dict:
    info = plan["levels"][level - 1]
    subject = info["topics"][topic - 1]
    covered = ", ".join(t["title"] for t in info["topics"][:topic - 1]) or "nothing yet"
    made = ai.ask(
        f"<major>{plan['major']}</major>\n<interest>{plan['interest']}</interest>\n"
        f"Level: {LEVELS[level - 1][1]}. Topic: {subject['title']}. It covers: {subject['summary']} "
        f"Already covered on this level: {covered}.\n"
        "Write the material for this topic:\n"
        "1. article_markdown: 500-700 words. Start with '# ' and the topic title, then '## ' sections, "
        "short lists and, where it helps, one fenced code block. No links, images, tables or HTML.\n"
        "2. flashcards: 6 cards that recall the key facts of the article.\n"
        "3. questions: exactly 5, answerable from the article: 3 SINGLE, 1 MULTI and 1 TRUE_FALSE. "
        "SINGLE and MULTI have exactly 4 different options of similar length. `correct` holds zero-based option "
        "indexes: one for SINGLE, two or three for MULTI. For TRUE_FALSE leave `options` empty and put 0 in "
        "`correct` when the statement is true, 1 when it is false. "
        "Explanation: one sentence on why the answer is right.", TopicMaterial)
    xp = LEVELS[level - 1][3]
    questions = [_question(q, f"ai-{map_id}-{level}{topic}-q{n}", xp) for n, q in enumerate(made.questions[:5], 1)]
    questions = [q for q in questions if q]
    cards = [{"id": f"c{n}", "front": _clean(c.front, 300), "back": _clean(c.back, 500)}
             for n, c in enumerate(made.flashcards[:10], 1)]
    article = _clean(made.article_markdown, 12_000)
    if len(questions) < 3 or len(cards) < 3 or len(article) < 300:
        raise ai.AiUnavailable("incomplete topic material")
    return {"title": subject["title"], "article": article, "flashcards": cards, "questions": questions}


class Locked(Exception):
    """The level of this content is not open to the user yet."""


def content_for(user: User, content_id: str) -> Optional[dict]:
    """ContentDetailDto fields for an AI content id, None when there is no such
    content. Raises Locked or AiUnavailable."""
    match = _CONTENT_ID.match(content_id)
    plan = store.get_ai_doc(f"roadmap:{match[1]}") if match else None
    if plan is None:
        return None
    map_id, level, topic, kind = match[1], int(match[2]), int(match[3]), match[4]
    if user.current_xp < LEVELS[level - 1][2]:
        raise Locked()
    doc = _once(f"topic:{map_id}-{level}{topic}", lambda: _write_topic(plan, map_id, level, topic))
    base = {"content_id": content_id, "title": doc["title"]}
    if kind == "md":
        return {**base, "type": "MARKDOWN", "reward_xp": _ARTICLE_XP, "estimated_minutes": 5,
                "markdown": doc["article"]}
    if kind == "fc":
        return {**base, "type": "FLASHCARD", "reward_xp": _CARDS_XP, "flashcards": doc["flashcards"]}
    return {**base, "type": "QUIZ", "reward_xp": sum(q["xp"] for q in doc["questions"]),
            "question_ids": [q["id"] for q in doc["questions"]]}


def question(user: User, qid: str) -> Optional[dict]:
    """A stored AI question together with its answer key — for grading.py only."""
    match = _QUESTION_ID.match(qid)
    if match is None or user.current_xp < LEVELS[int(match[2]) - 1][2]:
        return None
    doc = store.get_ai_doc(f"topic:{match[1]}-{match[2]}{match[3]}")
    return next((q for q in doc["questions"] if q["id"] == qid), None) if doc else None
