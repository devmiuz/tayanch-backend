"""Data layer with an environment-selected backend.

  Local / dev  (no DATABASE_URL)  → in-memory store, zero setup.
  Server       (DATABASE_URL set) → PostgreSQL via SQLAlchemy (see app/db/pg.py).

Both back ends implement the same `Storage` interface, so every router and
service is identical regardless of where the code runs. State mutations are
persisted through explicit `save_user` / `save_request` calls — a no-op for the
in-memory store (it hands out live objects) and an UPDATE for the SQL store.

The backend is chosen once at import time by `_select_storage()`.
"""
from __future__ import annotations

import os
import threading
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from app.db import seed
from app.security.passwords import hash_password


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")


def level_for_xp(xp: int) -> str:
    if xp >= 4000:
        return "Senior"
    if xp >= 1500:
        return "Middle"
    if xp >= 900:
        return "Strong Junior"
    return "Junior"


# ------------------------------- entities ------------------------------------
@dataclass
class User:
    id: str
    phone: str
    full_name: str
    password_hash: str
    role: str = "CANDIDATE"            # CANDIDATE | INTERVIEWER
    age: int = 0
    onboarded: bool = False
    major: str = ""
    interest_ids: List[str] = field(default_factory=list)
    expected_salary: int = 0
    current_xp: int = 0                # learning score (server authority, Pillar 9)
    interview_score: int = 0          # peer-interview feedback score
    completed_content: set = field(default_factory=set)
    active_sid: Optional[str] = None   # single live session (Pillar 15)
    refresh_jti: Optional[str] = None  # current valid refresh token id (rotation)

    @property
    def level(self) -> str:
        return level_for_xp(self.current_xp)

    @property
    def aggregate_score(self) -> int:
        return self.current_xp + self.interview_score


@dataclass
class InterviewRequest:
    request_id: str
    candidate_id: str
    status: str = "PENDING"            # PENDING | ACCEPTED | REJECTED | COMPLETED
    interviewer_id: Optional[str] = None
    channel: Optional[str] = None
    requested_at: str = field(default_factory=_now_iso)
    interview_score: Optional[int] = None
    notes: str = ""


@dataclass
class Application:
    """A job application. The resume is a snapshot taken when applying (`blob` is
    AES-256-GCM ciphertext bound to the candidate id), so the employer sees exactly
    what was sent even if the candidate later replaces the original."""
    id: str
    vacancy_id: str
    candidate_id: str
    resume_filename: str
    resume_blob: bytes = b""           # left empty in listings
    status: str = "PENDING"            # PENDING | ACCEPTED | REJECTED
    applied_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class LoginEvent:
    """One row of the authentication audit log (who, from where, when, outcome)."""
    phone_index: str                   # blind index — the log never holds the raw number
    ip: str
    success: bool
    user_id: Optional[str] = None      # None when the phone is not registered
    channel: str = "app"               # app | portal | reset
    user_agent: str = ""
    reason: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    id: str = field(default_factory=lambda: uuid.uuid4().hex)


@dataclass
class Resume:
    """A candidate's CV. `blob` is AES-256-GCM ciphertext (security/field_crypto)."""
    user_id: str
    filename: str
    content_type: str
    size: int
    sha256: str
    blob: bytes
    uploaded_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class PasswordReset:
    """Pending SMS reset for one phone (keyed by blind index, never the number)."""
    phone_index: str
    window_start: datetime
    sends: int = 0
    code_hash: Optional[str] = None    # HMAC of the code; None for unknown numbers
    expires_at: Optional[datetime] = None
    attempts: int = 0


# ------------------------------- interface -----------------------------------
class Storage(ABC):
    """The contract both back ends honour. Shared, backend-agnostic helpers
    (create_candidate, create_request, majors, pending_count_for) are built on
    the abstract primitives below."""

    # users
    @abstractmethod
    def by_phone(self, phone: str) -> Optional[User]: ...
    @abstractmethod
    def by_id(self, user_id: str) -> Optional[User]: ...
    @abstractmethod
    def add_user(self, user: User) -> None: ...
    @abstractmethod
    def save_user(self, user: User) -> None: ...

    def create_candidate(self, phone: str, full_name: str, age: int, password_hash: str) -> User:
        user = User(id=str(uuid.uuid4()), phone=phone, full_name=full_name,
                    password_hash=password_hash, age=age, role="CANDIDATE")
        self.add_user(user)
        return user

    # quiz attempts (one timed, scored attempt per user and question)
    @abstractmethod
    def start_question(self, user_id: str, question_id: str, now: datetime) -> None:
        """Stamp when the question was opened. An unanswered question keeps its first
        stamp, so reopening it buys no time."""
    @abstractmethod
    def question_started_at(self, user_id: str, question_id: str) -> Optional[datetime]: ...
    @abstractmethod
    def record_attempt(self, user_id: str, question_id: str, xp: int) -> Optional[int]:
        """Atomically close a started question and add its XP. Returns the new XP
        total, or None when it was already answered (nothing changes)."""

    # majors (seed list + dynamically registered custom ones)
    @abstractmethod
    def add_major(self, name: str) -> dict: ...
    @abstractmethod
    def _dynamic_majors(self) -> List[dict]: ...

    def majors(self) -> List[dict]:
        return seed.MAJORS + self._dynamic_majors()

    # interview requests
    @abstractmethod
    def add_request(self, req: InterviewRequest) -> None: ...
    @abstractmethod
    def get_request(self, request_id: str) -> Optional[InterviewRequest]: ...
    @abstractmethod
    def list_requests(self) -> List[InterviewRequest]: ...
    @abstractmethod
    def save_request(self, req: InterviewRequest) -> None: ...

    def create_request(self, candidate_id: str) -> InterviewRequest:
        req = InterviewRequest(request_id=f"req-{uuid.uuid4().hex[:8]}", candidate_id=candidate_id)
        self.add_request(req)
        return req

    def latest_request_for(self, candidate_id: str) -> Optional[InterviewRequest]:
        mine = [r for r in self.list_requests() if r.candidate_id == candidate_id]
        return max(mine, key=lambda r: r.requested_at, default=None)

    def pending_count_for(self, candidate_id: str) -> int:
        return sum(1 for r in self.list_requests()
                   if r.candidate_id == candidate_id and r.status == "PENDING")

    # vacancies (stored as plain dicts — the shape the DTO/clients expect)
    @abstractmethod
    def list_vacancies(self) -> List[dict]: ...
    @abstractmethod
    def get_vacancy(self, vacancy_id: str) -> Optional[dict]: ...
    @abstractmethod
    def upsert_vacancy(self, vacancy_id: str, data: dict) -> None: ...
    @abstractmethod
    def delete_vacancy(self, vacancy_id: str) -> bool:
        """Also removes the vacancy's logo and applications (ON DELETE CASCADE)."""
    @abstractmethod
    def put_logo(self, vacancy_id: str, png: bytes) -> None: ...
    @abstractmethod
    def get_logo(self, vacancy_id: str) -> Optional[bytes]: ...

    # job applications (one per vacancy and candidate)
    @abstractmethod
    def add_application(self, app: Application) -> bool:
        """False when this candidate has already applied (or the vacancy is gone)."""
    @abstractmethod
    def get_application(self, application_id: str) -> Optional[Application]: ...
    @abstractmethod
    def list_applications(self, candidate_id: Optional[str] = None) -> List[Application]:
        """Newest first, without the resume bytes."""
    @abstractmethod
    def set_application_status(self, application_id: str, status: str) -> None: ...

    # login audit log
    @abstractmethod
    def add_login_event(self, event: LoginEvent) -> None: ...
    @abstractmethod
    def login_events_for(self, user_id: str, limit: int = 10) -> List[LoginEvent]: ...
    @abstractmethod
    def failed_logins_since(self, phone_index: str, since: datetime) -> int: ...

    def recent_failures(self, phone_index: str, minutes: int) -> int:
        return self.failed_logins_since(phone_index, datetime.now(timezone.utc) - timedelta(minutes=minutes))

    # password resets (SMS one-time codes)
    @abstractmethod
    def get_reset(self, phone_index: str) -> Optional[PasswordReset]: ...
    @abstractmethod
    def put_reset(self, reset: PasswordReset) -> None: ...
    @abstractmethod
    def delete_reset(self, phone_index: str) -> None: ...

    # resumes (encrypted files)
    @abstractmethod
    def put_resume(self, resume: Resume) -> None: ...
    @abstractmethod
    def get_resume(self, user_id: str) -> Optional[Resume]: ...
    @abstractmethod
    def delete_resume(self, user_id: str) -> bool: ...


# --------------------------- shared seeding ----------------------------------
def seed_initial(storage: Storage) -> None:
    """Populate the demo dataset once (idempotent — skips if already present).
    Used by both back ends so local and server start from the same state."""
    if storage.by_phone("+998901234567") is not None:
        return

    candidate = User(
        id="550e8400-e29b-41d4-a716-446655440000",
        phone="+998901234567", full_name="Jasur Abdullaev",
        password_hash=hash_password("Tayanch2026!"), role="CANDIDATE", age=23,
        onboarded=True, major="Kiberxavfsizlikni boshqarish",
        interest_ids=["i1", "i2", "i3"], expected_salary=1200, current_xp=1180,
        completed_content={"md-auth", "web-auth", "vid-auth", "fc-auth"},
    )
    storage.add_user(candidate)
    storage.add_user(User(
        id="int-0001", phone="+998900000000", full_name="Aziz Tekshiruvchi",
        password_hash=hash_password("Interview2026!"), role="INTERVIEWER", age=34, onboarded=True,
    ))
    storage.create_request(candidate.id)

    for phone, name, major, age, xp in [
        ("+998901112233", "Diyora Karimova", "Frontend dasturlash", 23, 720),
        ("+998902223344", "Sardor Aliyev", "Backend dasturlash", 25, 1640),
        ("+998903334455", "Nodira Yusupova", "Kiberxavfsizlikni boshqarish", 23, 1180),
    ]:
        u = User(id=str(uuid.uuid4()), phone=phone, full_name=name,
                 password_hash=hash_password("Tayanch2026!"), role="CANDIDATE",
                 age=age, onboarded=True, major=major, current_xp=xp)
        storage.add_user(u)
        storage.create_request(u.id)

    for vid, data in seed.VACANCIES.items():
        storage.upsert_vacancy(vid, dict(data))


# --------------------------- in-memory backend -------------------------------
class InMemoryStorage(Storage):
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._users: dict[str, User] = {}
        self._phone_index: dict[str, str] = {}
        self._requests: dict[str, InterviewRequest] = {}
        self._vacancies: dict[str, dict] = {}
        self._logos: dict[str, bytes] = {}
        self._applications: dict[str, Application] = {}
        self._majors: List[dict] = []
        self._logins: List[LoginEvent] = []
        self._resumes: dict[str, Resume] = {}
        self._resets: dict[str, PasswordReset] = {}
        self._started: dict[tuple[str, str], datetime] = {}
        self._answered: set[tuple[str, str]] = set()
        seed_initial(self)

    def by_phone(self, phone):
        uid = self._phone_index.get(phone)
        return self._users.get(uid) if uid else None

    def by_id(self, user_id):
        return self._users.get(user_id)

    def add_user(self, user):
        with self._lock:
            self._users[user.id] = user
            self._phone_index[user.phone] = user.id

    def save_user(self, user):  # live object already in the map; keep idempotent
        self._users[user.id] = user
        self._phone_index[user.phone] = user.id

    def start_question(self, user_id, question_id, now):
        key = (user_id, question_id)
        with self._lock:
            if key in self._answered or key not in self._started:
                self._started[key] = now

    def question_started_at(self, user_id, question_id):
        return self._started.get((user_id, question_id))

    def record_attempt(self, user_id, question_id, xp):
        with self._lock:
            if (user_id, question_id) in self._answered:
                return None
            self._answered.add((user_id, question_id))
            user = self._users[user_id]
            user.current_xp += xp
            return user.current_xp

    def add_major(self, name):
        m = {"id": f"m-{uuid.uuid4().hex[:6]}", "name": name}
        self._majors.append(m)
        return m

    def _dynamic_majors(self):
        return self._majors

    def add_request(self, req):
        with self._lock:
            self._requests[req.request_id] = req

    def get_request(self, request_id):
        return self._requests.get(request_id)

    def list_requests(self):
        return list(self._requests.values())

    def save_request(self, req):
        self._requests[req.request_id] = req

    def list_vacancies(self):
        return list(self._vacancies.values())

    def get_vacancy(self, vacancy_id):
        return self._vacancies.get(vacancy_id)

    def upsert_vacancy(self, vacancy_id, data):
        self._vacancies[vacancy_id] = data

    def delete_vacancy(self, vacancy_id):
        with self._lock:
            self._logos.pop(vacancy_id, None)
            self._applications = {k: a for k, a in self._applications.items() if a.vacancy_id != vacancy_id}
            return self._vacancies.pop(vacancy_id, None) is not None

    def put_logo(self, vacancy_id, png):
        self._logos[vacancy_id] = png

    def get_logo(self, vacancy_id):
        return self._logos.get(vacancy_id)

    def add_application(self, app):
        with self._lock:
            if app.vacancy_id not in self._vacancies or any(
                    a.vacancy_id == app.vacancy_id and a.candidate_id == app.candidate_id
                    for a in self._applications.values()):
                return False
            self._applications[app.id] = app
            return True

    def get_application(self, application_id):
        return self._applications.get(application_id)

    def list_applications(self, candidate_id=None):
        rows = [a for a in self._applications.values() if candidate_id in (None, a.candidate_id)]
        return sorted(rows, key=lambda a: a.applied_at, reverse=True)

    def set_application_status(self, application_id, status):
        self._applications[application_id].status = status

    def add_login_event(self, event):
        with self._lock:
            self._logins.append(event)

    def login_events_for(self, user_id, limit=10):
        rows = [e for e in self._logins if e.user_id == user_id]
        return sorted(rows, key=lambda e: e.created_at, reverse=True)[:limit]

    def failed_logins_since(self, phone_index, since):
        return sum(1 for e in self._logins
                   if e.phone_index == phone_index and not e.success
                   and e.channel != "reset" and e.created_at >= since)

    def get_reset(self, phone_index):
        return self._resets.get(phone_index)

    def put_reset(self, reset):
        self._resets[reset.phone_index] = reset

    def delete_reset(self, phone_index):
        self._resets.pop(phone_index, None)

    def put_resume(self, resume):
        self._resumes[resume.user_id] = resume

    def get_resume(self, user_id):
        return self._resumes.get(user_id)

    def delete_resume(self, user_id):
        return self._resumes.pop(user_id, None) is not None


# ------------------------------- selection -----------------------------------
def _select_storage() -> Storage:
    url = os.getenv("DATABASE_URL", "").strip()
    if url:
        from app.db.pg import PostgresStorage  # lazy: SQLAlchemy only needed on the server
        return PostgresStorage(url)
    return InMemoryStorage()


# Process-wide singleton, chosen by environment.
store: Storage = _select_storage()
