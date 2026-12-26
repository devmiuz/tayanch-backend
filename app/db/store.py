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

import logging
import os
import threading
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from app.db import seed
from app.config import settings
from app.security.passwords import hash_password, password_strength


log = logging.getLogger("tayanch.store")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")


LEVELS = (("Junior", 0), ("Strong Junior", 900), ("Middle", 1500), ("Senior", 4000))     # name, first XP


def level_for_xp(xp: int) -> str:
    return next(name for name, start in reversed(LEVELS) if xp >= start or start == 0)


def next_level(xp: int) -> Optional[Tuple[str, int]]:
    """(name, XP still missing) of the level above, or None at the top."""
    return next(((name, start - xp) for name, start in LEVELS if start > xp), None)


# ------------------------------- entities ------------------------------------
@dataclass
class User:
    id: str
    phone: str
    full_name: str
    password_hash: str
    role: str = "CANDIDATE"            # CANDIDATE | INTERVIEWER | ADMIN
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
    arena_wins: int = 0                # changed only by Storage.add_arena_win
    blocked: bool = False              # changed only by Storage.set_blocked, never by save_user
    block_reason: str = ""             # fraud.TOKEN_THEFT when the server did it; set with it
    deleted_at: Optional[datetime] = None      # changed only by Storage.close_account
    erased_at: Optional[datetime] = None       # changed only by Storage.erase_account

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
    channel: str = "app"               # app | portal | register | reset
    user_agent: str = ""
    reason: str = ""
    device_id: str = ""                # which installation; empty in rows older than the column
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
    """Pending one-time code for one phone (keyed by blind index, never the number)."""
    phone_index: str
    window_start: datetime
    sends: int = 0
    code_hash: Optional[str] = None    # HMAC of the code; None for unknown numbers
    expires_at: Optional[datetime] = None
    attempts: int = 0


@dataclass
class FraudEvent:
    """Something suspicious found by security/fraud.py, waiting for a person to judge."""
    rule: str
    score: int                         # 0-100
    detail: str
    subject: str                       # what it is about; one event per rule and subject a day
    user_id: Optional[str] = None      # None: no single account, e.g. password guessing from one IP
    ip: str = ""
    device_id: str = ""
    device_name: str = ""
    owner_answer: str = ""             # MINE | NOT_MINE, from the account's owner
    status: str = "NEW"                # NEW | CONFIRMED | DISMISSED
    reviewed_by: Optional[str] = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    id: str = field(default_factory=lambda: uuid.uuid4().hex)


@dataclass
class Submission:
    """A capstone repository. `repo` is "owner/name" in lower case, for comparison."""
    user_id: str
    level_id: str
    github_url: str
    repo: str
    state: str = "PENDING"
    submitted_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    # What services/github.py found out; `checked` stays False while GitHub is unreachable.
    checked: bool = False
    root_id: Optional[int] = None
    forked_from: str = ""
    files: List[str] = field(default_factory=list)


@dataclass
class ReadingSession:
    """One visit to an article, as measured by the app. It earns nothing; it only feeds
    the candidate's own profile, so there is no reason to forge it."""
    user_id: str
    content_id: str
    focused_sec: int
    distractions: int                  # left the app or stopped reacting
    completed: bool
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    id: str = field(default_factory=lambda: uuid.uuid4().hex)


@dataclass
class AuditEntry:
    """Who changed what. Entries are only ever added: Storage has no way to edit or
    remove one, and they stay when the account or the application is deleted."""
    actor_id: str
    action: str                        # see ACTIONS in routers/admin_fraud.py
    target: str                        # id of the interview, application, account...
    subject_id: Optional[str]          # the user it concerns
    old: str
    new: str
    ip: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    id: str = field(default_factory=lambda: uuid.uuid4().hex)


@dataclass
class QuestionReport:
    user_id: str
    question_id: str
    reason: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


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
    def save_user(self, user: User) -> None:
        """Never touches the session, the block or the deletion: a slow request that read
        the user earlier would otherwise bring an ended session back to life."""

    # The session: the only live tokens are the ones that name this sid and jti
    @abstractmethod
    def open_session(self, user_id: str, sid: str, jti: str) -> None:
        """Ends the previous session, if any."""
    @abstractmethod
    def rotate_refresh(self, user_id: str, sid: str, old_jti: str, new_jti: str) -> bool:
        """False when the session has ended or the old token was used up meanwhile."""
    @abstractmethod
    def end_session(self, user_id: str, sid: Optional[str] = None) -> None:
        """Without a `sid` any session is ended; with one, nothing happens when the user
        has signed in again since."""

    # Closing an account (soft delete), then erasing its personal data
    @abstractmethod
    def close_account(self, user_id: str, now: datetime) -> bool:
        """Marks the row as deleted, ends the session and frees the phone number. From then
        on no other method returns the user or what belongs to them. False when it was
        closed already."""
    @abstractmethod
    def accounts_to_erase(self, closed_before: datetime) -> List[str]: ...
    @abstractmethod
    def erase_account(self, user_id: str, now: datetime) -> None:
        """Destroys the personal data of a closed account. The row itself stays, empty."""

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
    @abstractmethod
    def first_answer(self, user_id: str, question_id: str) -> Optional[Tuple[datetime, int]]:
        """(when it was answered, XP it earned) of the answer that counted."""

    @abstractmethod
    def xp_by_question(self, user_id: str) -> dict:
        """question id -> XP its first answer earned (0: wrong or late)."""

    @abstractmethod
    def close_test(self, entry: AuditEntry, question_ids: List[str], revoke_since: Optional[datetime]) -> bool:
        """Atomically ends a test of `entry.subject_id`: open questions are closed with
        0 XP and what the others earned since `revoke_since` (None: nothing) is taken
        back; XP from anywhere else stays. `entry` is kept in the change log with both totals. False when that entry exists already."""

    @abstractmethod
    def count_audit(self, subject_id: str, action: str, since: datetime) -> int: ...

    @abstractmethod
    def add_arena_win(self, user_id: str) -> None: ...

    # Rankings: candidates who finished the profile setup and are not blocked;
    # `major` None means every major.
    @abstractmethod
    def top_candidates(self, major: Optional[str], limit: int, without: str) -> List[Tuple[str, int]]:
        """(full name, XP) of the best ones, best first, leaving out the user `without`."""

    @abstractmethod
    def candidates_above(self, xp: int, major: Optional[str] = None) -> int:
        """How many of them have more XP than this."""

    @abstractmethod
    def answer_times(self, user_id: str, limit: int) -> List[Tuple[float, int]]:
        """(seconds taken, XP earned) of the latest answers, newest first."""

    @abstractmethod
    def xp_since(self, user_id: str, since: datetime) -> int:
        """XP earned with answers given since then."""

    def average_answer_sec(self, user_id: str) -> Optional[int]:
        times = [sec for sec, _ in self.answer_times(user_id, 200)]
        return round(sum(times) / len(times)) if times else None

    # reading sessions
    @abstractmethod
    def add_reading(self, session: ReadingSession) -> None: ...
    @abstractmethod
    def readings_since(self, user_id: str, since: datetime) -> List[ReadingSession]: ...

    # reports about questions (one per user and question)
    @abstractmethod
    def put_report(self, report: QuestionReport) -> None: ...
    @abstractmethod
    def list_reports(self, limit: int = 200) -> List[QuestionReport]: ...

    # capstone submissions (one per user and level)
    @abstractmethod
    def put_submission(self, submission: Submission) -> None: ...
    @abstractmethod
    def submissions_of(self, user_id: str) -> List[Submission]: ...
    @abstractmethod
    def all_submissions(self) -> List[Submission]: ...

    # majors (seed list + dynamically registered custom ones)
    @abstractmethod
    def add_major(self, name: str) -> dict: ...
    @abstractmethod
    def _dynamic_majors(self) -> List[dict]: ...

    def majors(self) -> List[dict]:
        return seed.MAJORS + self._dynamic_majors()

    # AI-made documents (roadmaps, topic material, interests), written once
    @abstractmethod
    def get_ai_doc(self, key: str) -> Optional[dict]: ...
    @abstractmethod
    def put_ai_doc(self, key: str, data: dict) -> None:
        """Keeps the first version: ids of its questions may already be in use."""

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
    @abstractmethod
    def login_events(self, since: datetime, **where) -> List[LoginEvent]:
        """Events since then whose fields equal `where`, e.g. ip="…", success=True."""

    # change log
    @abstractmethod
    def add_audit(self, entry: AuditEntry) -> None: ...
    @abstractmethod
    def audit_log(self, limit: int = 200) -> List[AuditEntry]:
        """Newest first."""

    # fraud events
    @abstractmethod
    def add_fraud_event(self, event: FraudEvent) -> None: ...
    @abstractmethod
    def get_fraud_event(self, event_id: str) -> Optional[FraudEvent]: ...
    @abstractmethod
    def save_fraud_event(self, event: FraudEvent) -> None: ...
    @abstractmethod
    def fraud_events(self, since: datetime, **where) -> List[FraudEvent]:
        """Newest first; `where` as in login_events."""
    @abstractmethod
    def set_blocked(self, user_id: str, blocked: bool, reason: str = "") -> None:
        """Blocking also ends the user's session."""

    def recent_failures(self, phone_index: str, minutes: int) -> int:
        return self.failed_logins_since(phone_index, datetime.now(timezone.utc) - timedelta(minutes=minutes))

    # One-time codes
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
    if storage.by_phone("+998900000000") is not None:      # staff cannot close their account, the demo candidate can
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


def seed_admin(storage: Storage) -> None:
    """Creates the administrator from TAYANCH_ADMIN_PHONE / _PASSWORD. There is no
    default one: a published password would open every fraud event."""
    phone, password = settings.admin_phone.strip(), settings.admin_password
    if not phone or not password:
        return
    existing = storage.by_phone(phone)
    if existing is not None:
        if existing.role != "ADMIN":
            log.error("TAYANCH_ADMIN_PHONE belongs to a %s account; no administrator was created", existing.role)
        return
    if not password_strength(password)["ok"]:
        log.error("TAYANCH_ADMIN_PASSWORD is too weak; no administrator was created")
        return
    storage.add_user(User(id=str(uuid.uuid4()), phone=phone, full_name="Administrator",
                          password_hash=hash_password(password), role="ADMIN", onboarded=True))


def without_name(detail: str, name: str, repo: str) -> str:
    """A copied project is reported with the name of its first author, in an event that
    belongs to somebody else and stays after that author's data is erased."""
    return detail.replace(f"{name} avval topshirgan {repo}", f"o'chirilgan hisob avval topshirgan {repo}")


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
        self._ai_docs: dict[str, dict] = {}
        self._logins: List[LoginEvent] = []
        self._resumes: dict[str, Resume] = {}
        self._resets: dict[str, PasswordReset] = {}
        self._started: dict[tuple[str, str], datetime] = {}
        self._answered: dict[tuple[str, str], tuple[datetime, int]] = {}      # when, XP
        self._reports: dict[tuple[str, str], QuestionReport] = {}
        self._submissions: dict[tuple[str, str], Submission] = {}
        self._fraud: dict[str, FraudEvent] = {}
        self._readings: List[ReadingSession] = []
        self._audit: List[AuditEntry] = []
        seed_initial(self)
        seed_admin(self)

    def by_phone(self, phone):
        uid = self._phone_index.get(phone)
        return self._users.get(uid) if uid else None

    def by_id(self, user_id):
        user = self._users.get(user_id)
        return user if user is not None and user.deleted_at is None else None

    def add_user(self, user):
        with self._lock:
            self._users[user.id] = user
            self._phone_index[user.phone] = user.id

    def save_user(self, user):  # the object in the map is the live one, so there is nothing to do
        pass

    def open_session(self, user_id, sid, jti):
        with self._lock:
            user = self.by_id(user_id)
            if user is not None and not user.blocked:
                user.active_sid, user.refresh_jti = sid, jti

    def rotate_refresh(self, user_id, sid, old_jti, new_jti):
        with self._lock:
            user = self.by_id(user_id)
            if user is None or (user.active_sid, user.refresh_jti) != (sid, old_jti):
                return False
            user.refresh_jti = new_jti
            return True

    def end_session(self, user_id, sid=None):
        with self._lock:
            user = self._users.get(user_id)
            if user is not None and sid in (None, user.active_sid):
                user.active_sid = user.refresh_jti = None

    def _closed(self, user_id):
        return self.by_id(user_id) is None

    def close_account(self, user_id, now):
        with self._lock:
            user = self.by_id(user_id)
            if user is None:
                return False
            user.deleted_at = now
            user.active_sid = user.refresh_jti = None
            self._phone_index.pop(user.phone, None)
            return True

    def accounts_to_erase(self, closed_before):
        return [u.id for u in list(self._users.values())
                if u.deleted_at is not None and u.erased_at is None and u.deleted_at < closed_before]

    def erase_account(self, user_id, now):
        with self._lock:
            old = self._users[user_id]
            if old.deleted_at is None:
                return
            for event in self._fraud.values():
                for s in self._submissions.values():
                    if s.user_id == user_id:
                        event.detail = without_name(event.detail, old.full_name, s.repo)
            for table in (self._started, self._answered, self._reports, self._submissions):
                for key in [k for k in table if k[0] == user_id]:
                    del table[key]
            for table, owner in ((self._requests, "candidate_id"), (self._applications, "candidate_id"),
                                 (self._fraud, "user_id")):
                for key in [k for k, row in table.items() if getattr(row, owner) == user_id]:
                    del table[key]
            self._resumes.pop(user_id, None)
            self._readings = [r for r in self._readings if r.user_id != user_id]
            numbers = {e.phone_index for e in self._logins if e.user_id == user_id}
            self._logins = [e for e in self._logins if e.user_id != user_id
                            and not (e.user_id is None and e.phone_index in numbers)]
            for entry in self._audit:
                if entry.actor_id == user_id:
                    entry.ip = ""
            self._users[user_id] = User(id=user_id, phone="", full_name="", password_hash="", role=old.role,
                                        deleted_at=old.deleted_at, erased_at=now)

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
            self._answered[(user_id, question_id)] = (datetime.now(timezone.utc), xp)
            user = self._users[user_id]
            user.current_xp += xp
            return user.current_xp

    def first_answer(self, user_id, question_id):
        return self._answered.get((user_id, question_id))

    def xp_by_question(self, user_id):
        return {qid: xp for (uid, qid), (_, xp) in list(self._answered.items()) if uid == user_id}

    def close_test(self, entry, question_ids, revoke_since):
        user = self._users[entry.subject_id]
        with self._lock:
            if any(e.id == entry.id for e in self._audit):
                return False
            now, revoked = datetime.now(timezone.utc), 0
            for qid in question_ids:
                key = (user.id, qid)
                if key not in self._answered:
                    self._started.setdefault(key, now)
                    self._answered[key] = (now, 0)
                elif revoke_since is not None and self._answered[key][0] >= revoke_since:
                    at, xp = self._answered[key]
                    revoked += xp
                    self._answered[key] = (at, 0)
            old, user.current_xp = user.current_xp, max(0, user.current_xp - revoked)
            entry.old, entry.new = f"{old} XP", f"{user.current_xp} XP"
            self._audit.append(entry)
            return True

    def count_audit(self, subject_id, action, since):
        return sum(e.subject_id == subject_id and e.action == action and e.created_at >= since for e in list(self._audit))

    def add_arena_win(self, user_id):
        with self._lock:
            self._users[user_id].arena_wins += 1

    def _ranked_users(self, major):
        return [u for u in list(self._users.values()) if u.role == "CANDIDATE" and u.onboarded
                and not u.blocked and u.deleted_at is None and major in (None, u.major)]

    def top_candidates(self, major, limit, without):
        best = sorted((u for u in self._ranked_users(major) if u.id != without),
                      key=lambda u: (-u.current_xp, u.full_name))
        return [(u.full_name, u.current_xp) for u in best[:limit]]

    def candidates_above(self, xp, major=None):
        return sum(u.current_xp > xp for u in self._ranked_users(major))

    def answer_times(self, user_id, limit):
        done = [(at, (at - self._started[key]).total_seconds(), xp)
                for key, (at, xp) in list(self._answered.items()) if key[0] == user_id]
        return [(sec, xp) for _, sec, xp in sorted(done, reverse=True)[:limit]]

    def xp_since(self, user_id, since):
        return sum(xp for (uid, _), (at, xp) in list(self._answered.items()) if uid == user_id and at >= since)

    def add_reading(self, session):
        self._readings.append(session)

    def readings_since(self, user_id, since):
        return [r for r in list(self._readings) if r.user_id == user_id and r.created_at >= since]

    def put_report(self, report):
        self._reports[(report.user_id, report.question_id)] = report

    def list_reports(self, limit=200):
        rows = [r for r in list(self._reports.values()) if not self._closed(r.user_id)]
        return sorted(rows, key=lambda r: r.created_at, reverse=True)[:limit]

    def put_submission(self, submission):
        self._submissions[(submission.user_id, submission.level_id)] = submission

    def submissions_of(self, user_id):
        return [s for s in list(self._submissions.values()) if s.user_id == user_id]

    def all_submissions(self):
        return [s for s in list(self._submissions.values()) if not self._closed(s.user_id)]

    def add_major(self, name):
        m = {"id": f"m-{uuid.uuid4().hex[:6]}", "name": name}
        self._majors.append(m)
        return m

    def _dynamic_majors(self):
        return self._majors

    def get_ai_doc(self, key):
        return self._ai_docs.get(key)

    def put_ai_doc(self, key, data):
        self._ai_docs.setdefault(key, data)

    def add_request(self, req):
        with self._lock:
            self._requests[req.request_id] = req

    def get_request(self, request_id):
        req = self._requests.get(request_id)
        return None if req is None or self._closed(req.candidate_id) else req

    def list_requests(self):
        return [r for r in list(self._requests.values()) if not self._closed(r.candidate_id)]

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
        a = self._applications.get(application_id)
        return None if a is None or self._closed(a.candidate_id) else a

    def list_applications(self, candidate_id=None):
        rows = [a for a in list(self._applications.values())
                if candidate_id in (None, a.candidate_id) and not self._closed(a.candidate_id)]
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
                   and e.channel in ("app", "portal") and e.created_at >= since)

    def login_events(self, since, **where):
        return [e for e in list(self._logins)
                if e.created_at >= since and all(getattr(e, k) == v for k, v in where.items())]

    def add_audit(self, entry):
        self._audit.append(entry)

    def audit_log(self, limit=200):
        return self._audit[::-1][:limit]

    def add_fraud_event(self, event):
        self._fraud[event.id] = event

    def get_fraud_event(self, event_id):
        return self._fraud.get(event_id)

    def save_fraud_event(self, event):
        self._fraud[event.id] = event

    def fraud_events(self, since, **where):
        rows = [e for e in list(self._fraud.values())
                if e.created_at >= since and all(getattr(e, k) == v for k, v in where.items())]
        return sorted(rows, key=lambda e: e.created_at, reverse=True)

    def set_blocked(self, user_id, blocked, reason=""):
        user = self.by_id(user_id)
        if user is None:                       # closed meanwhile
            return
        user.blocked, user.block_reason = blocked, reason
        if blocked:
            user.active_sid = user.refresh_jti = None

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
def ensure_private_link(url: str) -> None:
    """In production the database is on another continent than the API. Without `verify-full`
    the driver would silently fall back to an open connection, or trust any server, and the
    queries carry personal data and the pgcrypto key. A name without a dot is a container
    or this computer."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    local = host in ("127.0.0.1", "::1") or ("." not in host and ":" not in host)
    if parts.scheme.startswith("postgres") and not local \
            and parse_qs(parts.query).get("sslmode") != ["verify-full"]:
        raise RuntimeError("DATABASE_URL points to another server: add ?sslmode=verify-full&sslrootcert=...")


def _select_storage() -> Storage:
    url = os.getenv("DATABASE_URL", "").strip()
    if url:
        ensure_private_link(url)
        from app.db.pg import PostgresStorage  # lazy: SQLAlchemy only needed on the server
        return PostgresStorage(url)
    return InMemoryStorage()


# Process-wide singleton, chosen by environment.
store: Storage = _select_storage()
