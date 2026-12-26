"""PostgreSQL backend (SQLAlchemy Core, synchronous — matching the sync routers).

Activated only when DATABASE_URL is set, so SQLAlchemy/psycopg are never imported
for local in-memory runs. Column types are dialect-portable, so the same code
runs on PostgreSQL in production and can be exercised against SQLite in tests.
List/set fields ride in JSON columns.

Pillar 22 — personal data is encrypted twice before it is stored:
  1. in FastAPI with AES-256-GCM (security/field_crypto.encrypt_field), then
  2. inside PostgreSQL with pgcrypto: pgp_sym_encrypt(layer1, db_key, 'cipher-algo=aes256').
On SQLite (tests) pgcrypto does not exist, so only layer 1 is applied there.
The phone number is located through a keyed blind index (phone_index), never
through the plaintext. All SQL is parameterised by SQLAlchemy, including the key.

Each method takes a connection from the engine pool for a moment, so the store stays
stateless and thread-safe under uvicorn's worker threadpool.

The database is on another server, where every message costs a trip over the network.
A method with a single statement therefore uses `self.auto`: PostgreSQL runs one statement
completely or not at all by itself, and BEGIN and COMMIT would only add two trips. A method
with several statements that belong together must use `self.engine.begin()`.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import List, Optional

import sqlalchemy as sa

from app.db.store import (
    Application, AuditEntry, FraudEvent, InterviewRequest, LoginEvent, PasswordReset, QuestionReport, ReadingSession, Resume,
    Storage, Submission, User, seed_admin, seed_initial, without_name,
)
from app.security import field_crypto as fc

_metadata = sa.MetaData()

# Encrypted PII columns: (dataclass attribute, column name, AAD label)
_PII = (("phone", "phone_enc", "users.phone"),
        ("expected_salary", "expected_salary_enc", "users.expected_salary"))

users_t = sa.Table(
    "users", _metadata,
    sa.Column("id", sa.String, primary_key=True),
    sa.Column("phone_index", sa.String(64), unique=True, nullable=False),  # HMAC blind index
    sa.Column("phone_enc", sa.LargeBinary, nullable=False),                # AES-256-GCM + pgcrypto
    sa.Column("full_name", sa.String, nullable=False),
    sa.Column("password_hash", sa.String, nullable=False),                  # Argon2id
    sa.Column("role", sa.String, nullable=False, default="CANDIDATE"),
    sa.Column("age", sa.Integer, default=0),
    sa.Column("onboarded", sa.Boolean, default=False),
    sa.Column("major", sa.String, default=""),
    sa.Column("interest_ids", sa.JSON, default=list),
    sa.Column("expected_salary_enc", sa.LargeBinary, nullable=True),       # AES-256-GCM + pgcrypto
    sa.Column("current_xp", sa.Integer, default=0),
    sa.Column("interview_score", sa.Integer, default=0),
    sa.Column("completed_content", sa.JSON, default=list),
    sa.Column("active_sid", sa.String, nullable=True),
    sa.Column("refresh_jti", sa.String, nullable=True),
    sa.Column("arena_wins", sa.Integer, nullable=False, default=0, server_default="0"),
    sa.Column("blocked", sa.Boolean, nullable=False, default=False, server_default=sa.false()),
    sa.Column("block_reason", sa.String(30), nullable=False, default="", server_default=""),
    sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),     # soft delete: the row stays
    sa.Column("erased_at", sa.DateTime(timezone=True), nullable=True),      # its personal data is gone
)

_LIVE = users_t.c.deleted_at.is_(None)


def _of_live(owner):
    """Rows of a closed account are as good as gone, although they are erased later."""
    return owner.in_(sa.select(users_t.c.id).where(_LIVE))

requests_t = sa.Table(
    "interview_requests", _metadata,
    sa.Column("request_id", sa.String, primary_key=True),
    sa.Column("candidate_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    sa.Column("status", sa.String, nullable=False, default="PENDING"),
    sa.Column("interviewer_id", sa.String, nullable=True),
    sa.Column("channel", sa.String, nullable=True),
    sa.Column("requested_at", sa.String, nullable=False),
    sa.Column("interview_score", sa.Integer, nullable=True),
    sa.Column("notes", sa.Text, default=""),
)

vacancies_t = sa.Table(
    "vacancies", _metadata,
    sa.Column("seq", sa.Integer, primary_key=True, autoincrement=True),  # stable ordering
    sa.Column("id", sa.String, unique=True, nullable=False),
    sa.Column("data", sa.JSON, nullable=False),
)

vacancy_logos_t = sa.Table(
    "vacancy_logos", _metadata,
    sa.Column("vacancy_id", sa.String, sa.ForeignKey("vacancies.id", ondelete="CASCADE"), primary_key=True),
    sa.Column("png", sa.LargeBinary, nullable=False),        # re-encoded by security/images
)

applications_t = sa.Table(
    "applications", _metadata,
    sa.Column("id", sa.String, primary_key=True),
    sa.Column("vacancy_id", sa.String, sa.ForeignKey("vacancies.id", ondelete="CASCADE"), nullable=False),
    sa.Column("candidate_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
    sa.Column("status", sa.String(10), nullable=False, default="PENDING"),
    sa.Column("resume_filename", sa.String(120), nullable=False),
    sa.Column("resume_blob", sa.LargeBinary, nullable=False),        # AES-256-GCM ciphertext
    sa.Column("applied_at", sa.DateTime(timezone=True), nullable=False),
    sa.UniqueConstraint("vacancy_id", "candidate_id"),
)

majors_t = sa.Table(
    "majors", _metadata,
    sa.Column("id", sa.String, primary_key=True),
    sa.Column("name", sa.String, nullable=False),
)

ai_documents_t = sa.Table(
    "ai_documents", _metadata,
    sa.Column("key", sa.String(80), primary_key=True),       # roadmap:… | topic:… | interests:… | interest:…
    sa.Column("data", sa.JSON, nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
)

login_events_t = sa.Table(
    "login_events", _metadata,
    sa.Column("id", sa.String, primary_key=True),
    sa.Column("user_id", sa.String, nullable=True, index=True),
    sa.Column("phone_index", sa.String(64), nullable=False, index=True),
    sa.Column("ip", sa.String(45), nullable=False),          # fits IPv6
    sa.Column("user_agent", sa.String(200), default=""),
    sa.Column("channel", sa.String(10), nullable=False),     # app | portal | register | reset
    sa.Column("success", sa.Boolean, nullable=False),
    sa.Column("reason", sa.String(40), default=""),
    sa.Column("device_id", sa.String(64), nullable=False, default="", server_default=""),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, index=True),
)

fraud_events_t = sa.Table(
    "fraud_events", _metadata,
    sa.Column("id", sa.String, primary_key=True),
    sa.Column("rule", sa.String(20), nullable=False),
    sa.Column("score", sa.Integer, nullable=False),
    sa.Column("detail", sa.String(400), nullable=False),
    sa.Column("subject", sa.String(120), nullable=False, index=True),
    sa.Column("user_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True),
    sa.Column("ip", sa.String(45), nullable=False, default=""),
    sa.Column("device_id", sa.String(64), nullable=False, default=""),
    sa.Column("device_name", sa.String(200), nullable=False, default=""),
    sa.Column("owner_answer", sa.String(10), nullable=False, default=""),
    sa.Column("status", sa.String(10), nullable=False, default="NEW"),
    sa.Column("reviewed_by", sa.String, nullable=True),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, index=True),
)

question_reports_t = sa.Table(
    "question_reports", _metadata,
    sa.Column("user_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    sa.Column("question_id", sa.String(60), primary_key=True),
    sa.Column("reason", sa.String(300), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
)

submissions_t = sa.Table(
    "submissions", _metadata,
    sa.Column("user_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    sa.Column("level_id", sa.String(40), primary_key=True),
    sa.Column("github_url", sa.String(200), nullable=False),
    sa.Column("repo", sa.String(150), nullable=False, index=True),       # owner/name, lower case
    sa.Column("state", sa.String(10), nullable=False),
    sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("checked", sa.Boolean, nullable=False, default=False, server_default=sa.false()),
    sa.Column("root_id", sa.BigInteger, nullable=True),                  # GitHub id, same for all forks
    sa.Column("forked_from", sa.String(150), nullable=False, default="", server_default=""),
    sa.Column("files", sa.JSON, nullable=False, default=list, server_default="[]"),     # git hashes
)

reading_sessions_t = sa.Table(
    "reading_sessions", _metadata,
    sa.Column("id", sa.String, primary_key=True),
    sa.Column("user_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
    sa.Column("content_id", sa.String(60), nullable=False),
    sa.Column("focused_sec", sa.Integer, nullable=False),
    sa.Column("distractions", sa.Integer, nullable=False),
    sa.Column("completed", sa.Boolean, nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
)

# No foreign keys: the record of a decision outlives the account it is about.
audit_log_t = sa.Table(
    "audit_log", _metadata,
    sa.Column("id", sa.String, primary_key=True),
    sa.Column("actor_id", sa.String, nullable=False, index=True),
    sa.Column("action", sa.String(30), nullable=False),
    sa.Column("target", sa.String(60), nullable=False),
    sa.Column("subject_id", sa.String, nullable=True, index=True),
    sa.Column("old", sa.String(120), nullable=False),
    sa.Column("new", sa.String(120), nullable=False),
    sa.Column("ip", sa.String(45), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, index=True),
)

password_resets_t = sa.Table(
    "password_resets", _metadata,
    sa.Column("phone_index", sa.String(64), primary_key=True),   # blind index, not the number
    sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
    sa.Column("sends", sa.Integer, nullable=False, default=0),
    sa.Column("code_hash", sa.String(64), nullable=True),         # HMAC-SHA256 of the code
    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("attempts", sa.Integer, nullable=False, default=0),
)

# One row per user and question. `answered_at` is set exactly once, which is what
# guarantees "one scored attempt": a repeated or parallel submission updates no row.
quiz_attempts_t = sa.Table(
    "quiz_attempts", _metadata,
    sa.Column("user_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    sa.Column("question_id", sa.String(60), primary_key=True),
    sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),   # server clock
    sa.Column("answered_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("xp", sa.Integer, nullable=False, default=0),
)

resumes_t = sa.Table(
    "resumes", _metadata,
    sa.Column("user_id", sa.String, sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    sa.Column("filename", sa.String(120), nullable=False),
    sa.Column("content_type", sa.String(60), nullable=False),
    sa.Column("size", sa.Integer, nullable=False),
    sa.Column("sha256", sa.String(64), nullable=False),
    sa.Column("blob", sa.LargeBinary, nullable=False),       # AES-256-GCM ciphertext
    sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
)


# Columns added after a table was first released: create_all does not alter tables.
_ADDED = ((users_t, "blocked", "BOOLEAN NOT NULL DEFAULT FALSE"),
          (users_t, "block_reason", "VARCHAR(30) NOT NULL DEFAULT ''"),
          (users_t, "deleted_at", "TIMESTAMP WITH TIME ZONE"),
          (users_t, "erased_at", "TIMESTAMP WITH TIME ZONE"),
          (users_t, "arena_wins", "INTEGER NOT NULL DEFAULT 0"),
          (login_events_t, "device_id", "VARCHAR(64) NOT NULL DEFAULT ''"),
          (submissions_t, "checked", "BOOLEAN NOT NULL DEFAULT FALSE"),
          (submissions_t, "root_id", "BIGINT"),
          (submissions_t, "forked_from", "VARCHAR(150) NOT NULL DEFAULT ''"),
          (submissions_t, "files", "JSON NOT NULL DEFAULT '[]'"))


def _aware(row) -> dict:
    """SQLite drops the time zone; everything is stored in UTC."""
    return {k: v.replace(tzinfo=timezone.utc) if isinstance(v, datetime) and v.tzinfo is None else v
            for k, v in dict(row).items()}


def _normalize(url: str) -> str:
    """Use the psycopg (v3) driver for Postgres URLs; leave others untouched."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def _user_values(u: User, enc, update: bool = False) -> dict:
    """`enc` applies layer 2 (pgcrypto) on PostgreSQL, identity elsewhere. An update leaves
    the session alone, see Storage.save_user."""
    v = dict(
        id=u.id, phone_index=fc.phone_index(u.phone), full_name=u.full_name,
        password_hash=u.password_hash, role=u.role, age=u.age, onboarded=u.onboarded,
        major=u.major, interest_ids=list(u.interest_ids),
        current_xp=u.current_xp, interview_score=u.interview_score,
        completed_content=sorted(u.completed_content),
        active_sid=u.active_sid, refresh_jti=u.refresh_jti,
    )
    for attr, col, aad in _PII:
        layer1 = fc.encrypt_field(str(getattr(u, attr)), aad)   # layer 1: AES-256-GCM
        v[col] = enc(layer1)                                     # layer 2: pgcrypto
    if update:
        for name in ("id", "active_sid", "refresh_jti"):
            v.pop(name)
    return v


def _row_to_user(r) -> User:
    phone = fc.decrypt_field(r["phone_l1"], "users.phone")
    salary = fc.decrypt_field(r["expected_salary_l1"], "users.expected_salary")
    return User(
        id=r["id"], phone=phone, full_name=r["full_name"], password_hash=r["password_hash"],
        role=r["role"], age=r["age"] or 0, onboarded=bool(r["onboarded"]), major=r["major"] or "",
        interest_ids=list(r["interest_ids"] or []), expected_salary=int(salary or 0),
        current_xp=r["current_xp"] or 0, interview_score=r["interview_score"] or 0,
        completed_content=set(r["completed_content"] or []),
        active_sid=r["active_sid"], refresh_jti=r["refresh_jti"], blocked=bool(r["blocked"]),
        block_reason=r["block_reason"],
        arena_wins=r["arena_wins"],
    )


def _req_values(r: InterviewRequest, exclude_id: bool = False) -> dict:
    v = dict(
        request_id=r.request_id, candidate_id=r.candidate_id, status=r.status,
        interviewer_id=r.interviewer_id, channel=r.channel, requested_at=r.requested_at,
        interview_score=r.interview_score, notes=r.notes,
    )
    if exclude_id:
        v.pop("request_id")
    return v


def _row_to_req(r) -> InterviewRequest:
    return InterviewRequest(
        request_id=r["request_id"], candidate_id=r["candidate_id"], status=r["status"],
        interviewer_id=r["interviewer_id"], channel=r["channel"], requested_at=r["requested_at"],
        interview_score=r["interview_score"], notes=r["notes"] or "",
    )


IDLE_CHECK_SEC = 30      # a connection unused for longer is checked before it is used again


def _check_idle(engine: sa.Engine) -> None:
    """`pool_pre_ping` asks "are you alive?" before every use, one more trip each time. Only a
    connection that has been idle is worth the question: a firewall may have dropped it."""
    @sa.event.listens_for(engine, "checkin")
    def _returned(_, record):
        record.info["used_at"] = time.monotonic()

    @sa.event.listens_for(engine, "checkout")
    def _taken(connection, record, _):
        if time.monotonic() - record.info.get("used_at", time.monotonic()) < IDLE_CHECK_SEC:
            return
        try:
            engine.dialect.do_ping(connection)
        except engine.dialect.dbapi.Error as e:
            raise sa.exc.InvalidatePoolError() from e      # the pool opens a new one and tries again


def _connect(url: str) -> sa.Engine:
    # hide_parameters: otherwise an error message carries the values of the query, the pgcrypto
    # key among them, into the log of the API server.
    if url.startswith("sqlite"):
        return sa.create_engine(url, hide_parameters=True, connect_args={"check_same_thread": False})
    engine = sa.create_engine(
        _normalize(url), hide_parameters=True,
        pool_size=15, max_overflow=5, pool_use_lifo=True,       # opening one takes many trips: keep them
        connect_args={"connect_timeout": 10, "keepalives_idle": 30, "keepalives_interval": 10,
                      "keepalives_count": 3, "tcp_user_timeout": 15000})
    _check_idle(engine)
    return engine


class PostgresStorage(Storage):
    def __init__(self, url: str) -> None:
        self.engine = _connect(url)
        self.auto = self.engine.execution_options(isolation_level="AUTOCOMMIT")     # same pool
        self.pg = self.engine.dialect.name == "postgresql"
        if self.engine.dialect.name == "sqlite":     # off by default there; needed for ON DELETE CASCADE
            sa.event.listen(self.engine, "connect", lambda conn, _: conn.execute("PRAGMA foreign_keys=ON"))
        if self.pg:
            with self.engine.begin() as c:
                c.execute(sa.text("CREATE EXTENSION IF NOT EXISTS pgcrypto"))
        self._migrate_plain_pii()
        _metadata.create_all(self.engine)
        self._add_columns()
        seed_initial(self)
        seed_admin(self)

    def _add_columns(self) -> None:
        insp = sa.inspect(self.engine)
        for table, name, ddl in _ADDED:
            if name not in {c["name"] for c in insp.get_columns(table.name)}:
                with self.engine.begin() as c:
                    c.execute(sa.text(f"ALTER TABLE {table.name} ADD COLUMN {name} {ddl}"))

    def _rows(self, query, entity):
        with self.auto.connect() as c:
            return [entity(**_aware(r)) for r in c.execute(query).mappings().all()]

    def _upsert(self, table, key: tuple, values: dict) -> None:
        match = sa.and_(*(table.c[k] == values[k] for k in key))
        with self.engine.begin() as c:
            if c.execute(sa.update(table).where(match).values(**values)).rowcount == 0:
                c.execute(sa.insert(table).values(**values))

    # ---- layer 2 (pgcrypto) helpers ----------------------------------------
    def _enc(self, layer1: Optional[str]):
        if layer1 is None:
            return None
        if self.pg:
            return sa.func.pgp_sym_encrypt(layer1, sa.literal(fc.db_key()), "cipher-algo=aes256")
        return layer1.encode()

    def _dec(self, col):
        if self.pg:
            return sa.func.pgp_sym_decrypt(col, sa.literal(fc.db_key()))
        return sa.cast(col, sa.String)

    def _user_select(self):
        cols = [c for c in users_t.c if c.name not in ("phone_enc", "expected_salary_enc")]
        return sa.select(*cols,
                         self._dec(users_t.c.phone_enc).label("phone_l1"),
                         self._dec(users_t.c.expected_salary_enc).label("expected_salary_l1"))

    def _migrate_plain_pii(self) -> None:
        """One-time upgrade of a database created before Pillar 22: move the
        plaintext phone / expected_salary columns into their encrypted form."""
        insp = sa.inspect(self.engine)
        if "users" not in insp.get_table_names():
            return
        cols = {c["name"] for c in insp.get_columns("users")}
        if "phone" not in cols:
            return
        if not self.pg:
            self._rebuild_users_sqlite()
            return
        with self.engine.begin() as c:
            for name, typ in (("phone_index", "VARCHAR(64)"), ("phone_enc", "BYTEA"), ("expected_salary_enc", "BYTEA")):
                if name not in cols:
                    c.execute(sa.text(f"ALTER TABLE users ADD COLUMN {name} {typ}"))
            legacy = sa.table("users", sa.column("id"), sa.column("phone"), sa.column("expected_salary"),
                              sa.column("phone_index"), sa.column("phone_enc"), sa.column("expected_salary_enc"))
            for r in c.execute(sa.select(legacy.c.id, legacy.c.phone, legacy.c.expected_salary)).mappings().all():
                c.execute(sa.update(legacy).where(legacy.c.id == r["id"]).values(
                    phone_index=fc.phone_index(r["phone"]),
                    phone_enc=self._enc(fc.encrypt_field(r["phone"], "users.phone")),
                    expected_salary_enc=self._enc(fc.encrypt_field(str(r["expected_salary"] or 0), "users.expected_salary")),
                ))
            c.execute(sa.text("ALTER TABLE users DROP COLUMN phone"))           # also drops its UNIQUE constraint
            c.execute(sa.text("ALTER TABLE users DROP COLUMN expected_salary"))
            c.execute(sa.text("ALTER TABLE users ALTER COLUMN phone_index SET NOT NULL"))
            c.execute(sa.text("ALTER TABLE users ALTER COLUMN phone_enc SET NOT NULL"))
            c.execute(sa.text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_phone_index ON users (phone_index)"))

    def _rebuild_users_sqlite(self) -> None:
        """SQLite cannot drop a UNIQUE column, so the test database is rebuilt."""
        with self.engine.begin() as c:
            rows = [dict(r) for r in c.execute(sa.text("SELECT * FROM users")).mappings().all()]
            c.execute(sa.text("DROP TABLE users"))
        users_t.create(self.engine)
        for r in rows:
            for k in ("interest_ids", "completed_content"):
                if isinstance(r.get(k), str):
                    r[k] = json.loads(r[k])
            self.add_user(User(
                id=r["id"], phone=r["phone"], full_name=r["full_name"], password_hash=r["password_hash"],
                role=r["role"], age=r["age"] or 0, onboarded=bool(r["onboarded"]), major=r["major"] or "",
                interest_ids=list(r["interest_ids"] or []), expected_salary=r["expected_salary"] or 0,
                current_xp=r["current_xp"] or 0, interview_score=r["interview_score"] or 0,
                completed_content=set(r["completed_content"] or []),
                active_sid=r["active_sid"], refresh_jti=r["refresh_jti"],
            ))

    # users
    def by_phone(self, phone):
        with self.auto.connect() as c:
            row = c.execute(self._user_select().where(users_t.c.phone_index == fc.phone_index(phone), _LIVE)).mappings().first()
        return _row_to_user(row) if row else None

    def by_id(self, user_id):
        with self.auto.connect() as c:
            row = c.execute(self._user_select().where(users_t.c.id == user_id, _LIVE)).mappings().first()
        return _row_to_user(row) if row else None

    def add_user(self, user):
        with self.auto.begin() as c:
            c.execute(sa.insert(users_t).values(**_user_values(user, self._enc)))

    def save_user(self, user):
        with self.auto.begin() as c:
            c.execute(sa.update(users_t).where(users_t.c.id == user.id, _LIVE)
                      .values(**_user_values(user, self._enc, update=True)))

    def open_session(self, user_id, sid, jti):
        with self.auto.begin() as c:
            c.execute(sa.update(users_t).where(users_t.c.id == user_id, _LIVE, users_t.c.blocked.is_(False))
                      .values(active_sid=sid, refresh_jti=jti))

    def rotate_refresh(self, user_id, sid, old_jti, new_jti):
        u = users_t.c
        with self.auto.begin() as c:
            return c.execute(sa.update(users_t)
                             .where(u.id == user_id, u.active_sid == sid, u.refresh_jti == old_jti)
                             .values(refresh_jti=new_jti)).rowcount == 1

    def end_session(self, user_id, sid=None):
        this = [] if sid is None else [users_t.c.active_sid == sid]
        with self.auto.begin() as c:
            c.execute(sa.update(users_t).where(users_t.c.id == user_id, *this)
                      .values(active_sid=None, refresh_jti=None))

    def close_account(self, user_id, now):
        with self.auto.begin() as c:
            return c.execute(sa.update(users_t).where(users_t.c.id == user_id, _LIVE).values(
                deleted_at=now, active_sid=None, refresh_jti=None,
                phone_index=f"deleted:{user_id}")).rowcount == 1          # the number may register again

    def accounts_to_erase(self, closed_before):
        u = users_t.c
        with self.auto.connect() as c:
            return list(c.execute(sa.select(u.id).where(u.erased_at.is_(None), u.deleted_at < closed_before)).scalars())

    def erase_account(self, user_id, now):
        e, log = fraud_events_t.c, login_events_t.c
        with self.engine.begin() as c:                    # everything or nothing
            name = c.execute(sa.select(users_t.c.full_name)
                             .where(users_t.c.id == user_id, sa.not_(_LIVE))).scalar_one_or_none()
            if name is None:
                return
            for repo in c.execute(sa.select(submissions_t.c.repo).where(submissions_t.c.user_id == user_id)).scalars().all():
                for event_id, detail in c.execute(sa.select(e.id, e.detail).where(
                        e.rule == "DUPLICATE_REPO", e.detail.contains(repo, autoescape=True))).all():
                    c.execute(sa.update(fraud_events_t).where(e.id == event_id)
                              .values(detail=without_name(detail, name, repo)[:400]))
            for table, column in ((resumes_t, "user_id"), (applications_t, "candidate_id"), (requests_t, "candidate_id"),
                                  (quiz_attempts_t, "user_id"), (submissions_t, "user_id"), (reading_sessions_t, "user_id"),
                                  (question_reports_t, "user_id"), (fraud_events_t, "user_id")):
                c.execute(sa.delete(table).where(table.c[column] == user_id))
            numbers = c.execute(sa.select(log.phone_index).where(log.user_id == user_id).distinct()).scalars().all()
            c.execute(sa.delete(login_events_t).where(sa.or_(
                log.user_id == user_id, sa.and_(log.user_id.is_(None), log.phone_index.in_(numbers)))))
            c.execute(sa.update(audit_log_t).where(audit_log_t.c.actor_id == user_id).values(ip=""))
            c.execute(sa.update(users_t).where(users_t.c.id == user_id).values(
                phone_enc=b"", expected_salary_enc=None, full_name="", password_hash="", age=0, major="",
                interest_ids=[], completed_content=[], current_xp=0, interview_score=0, arena_wins=0,
                onboarded=False, erased_at=now))

    # quiz attempts
    @staticmethod
    def _attempt(user_id, question_id):
        return sa.and_(quiz_attempts_t.c.user_id == user_id, quiz_attempts_t.c.question_id == question_id)

    def start_question(self, user_id, question_id, now):
        try:
            with self.auto.begin() as c:
                c.execute(sa.insert(quiz_attempts_t).values(user_id=user_id, question_id=question_id, started_at=now))
        except sa.exc.IntegrityError:           # opened before
            with self.auto.begin() as c:
                c.execute(sa.update(quiz_attempts_t)
                          .where(self._attempt(user_id, question_id), quiz_attempts_t.c.answered_at.is_not(None))
                          .values(started_at=now))

    def question_started_at(self, user_id, question_id):
        with self.auto.connect() as c:
            at = c.execute(sa.select(quiz_attempts_t.c.started_at)
                           .where(self._attempt(user_id, question_id))).scalar_one_or_none()
        return at.replace(tzinfo=timezone.utc) if at is not None and at.tzinfo is None else at   # SQLite drops the zone

    def record_attempt(self, user_id, question_id, xp):
        with self.engine.begin() as c:          # attempt + XP commit together or not at all
            closed = c.execute(sa.update(quiz_attempts_t)
                               .where(self._attempt(user_id, question_id), quiz_attempts_t.c.answered_at.is_(None))
                               .values(answered_at=datetime.now(timezone.utc), xp=xp))
            if closed.rowcount == 0:
                return None
            c.execute(sa.update(users_t).where(users_t.c.id == user_id)
                      .values(current_xp=sa.func.coalesce(users_t.c.current_xp, 0) + xp))
            return c.execute(sa.select(users_t.c.current_xp).where(users_t.c.id == user_id)).scalar_one()

    def first_answer(self, user_id, question_id):
        t = quiz_attempts_t.c
        with self.auto.connect() as c:
            row = c.execute(sa.select(t.answered_at, t.xp)
                            .where(self._attempt(user_id, question_id), t.answered_at.is_not(None))).first()
        if row is None:
            return None
        at, xp = row
        return (at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at), xp or 0   # SQLite drops the zone

    def xp_by_question(self, user_id):
        t = quiz_attempts_t.c
        with self.auto.connect() as c:
            return dict(c.execute(sa.select(t.question_id, t.xp)
                                  .where(t.user_id == user_id, t.answered_at.is_not(None))).tuples().all())

    def close_test(self, entry, question_ids, revoke_since):
        t, u = quiz_attempts_t.c, users_t.c
        with self.engine.begin() as c:          # all of it or nothing
            # The row lock makes two reports of one test wait for each other.
            old = c.execute(sa.select(u.current_xp).where(u.id == entry.subject_id).with_for_update()).scalar_one() or 0
            if c.execute(sa.select(audit_log_t.c.id).where(audit_log_t.c.id == entry.id)).first():
                return False
            now = datetime.now(timezone.utc)
            mine = sa.and_(t.user_id == entry.subject_id, t.question_id.in_(question_ids))
            known = set(c.execute(sa.select(t.question_id).where(mine)).scalars())
            c.execute(sa.update(quiz_attempts_t).where(mine, t.answered_at.is_(None)).values(answered_at=now, xp=0))
            unopened = [q for q in question_ids if q not in known]
            if unopened:
                c.execute(sa.insert(quiz_attempts_t), [
                    {"user_id": entry.subject_id, "question_id": q, "started_at": now, "answered_at": now, "xp": 0}
                    for q in unopened])
            revoked = 0
            if revoke_since is not None:
                recent = sa.and_(mine, t.answered_at >= revoke_since)
                revoked = c.execute(sa.select(sa.func.coalesce(sa.func.sum(t.xp), 0)).where(recent)).scalar_one()
                c.execute(sa.update(quiz_attempts_t).where(recent).values(xp=0))
            new = max(0, old - revoked)
            c.execute(sa.update(users_t).where(u.id == entry.subject_id).values(current_xp=new))
            entry.old, entry.new = f"{old} XP", f"{new} XP"
            c.execute(sa.insert(audit_log_t).values(**vars(entry)))
            return True

    def count_audit(self, subject_id, action, since):
        t = audit_log_t.c
        with self.auto.connect() as c:
            return c.execute(sa.select(sa.func.count()).select_from(audit_log_t)
                             .where(t.subject_id == subject_id, t.action == action, t.created_at >= since)).scalar_one()

    def add_arena_win(self, user_id):
        with self.auto.begin() as c:
            c.execute(sa.update(users_t).where(users_t.c.id == user_id).values(arena_wins=users_t.c.arena_wins + 1))

    @staticmethod
    def _ranked_users(major):
        u = users_t.c
        rules = [u.role == "CANDIDATE", u.onboarded.is_(True), u.blocked.is_(False), _LIVE]
        return rules if major is None else [*rules, u.major == major]

    def top_candidates(self, major, limit, without):
        u = users_t.c
        with self.auto.connect() as c:
            rows = c.execute(sa.select(u.full_name, u.current_xp)
                             .where(*self._ranked_users(major), u.id != without)
                             .order_by(u.current_xp.desc(), u.full_name).limit(limit)).all()
        return [(name, xp) for name, xp in rows]

    def candidates_above(self, xp, major=None):
        with self.auto.connect() as c:
            return c.execute(sa.select(sa.func.count()).select_from(users_t)
                             .where(*self._ranked_users(major), users_t.c.current_xp > xp)).scalar_one()

    def answer_times(self, user_id, limit):
        t = quiz_attempts_t.c
        with self.auto.connect() as c:
            rows = c.execute(sa.select(t.started_at, t.answered_at, t.xp)
                             .where(t.user_id == user_id, t.answered_at.is_not(None))
                             .order_by(t.answered_at.desc()).limit(limit)).all()
        return [((done - start).total_seconds(), xp) for start, done, xp in rows]

    def xp_since(self, user_id, since):
        t = quiz_attempts_t.c
        with self.auto.connect() as c:
            return int(c.execute(sa.select(sa.func.coalesce(sa.func.sum(t.xp), 0))
                                 .where(t.user_id == user_id, t.answered_at >= since)).scalar_one())

    # reading sessions
    def add_reading(self, session):
        with self.auto.begin() as c:
            c.execute(sa.insert(reading_sessions_t).values(**vars(session)))

    def readings_since(self, user_id, since):
        t = reading_sessions_t.c
        return self._rows(sa.select(reading_sessions_t).where(t.user_id == user_id, t.created_at >= since),
                          ReadingSession)

    # reports and submissions
    def put_report(self, report):
        self._upsert(question_reports_t, ("user_id", "question_id"), vars(report))

    def list_reports(self, limit=200):
        return self._rows(sa.select(question_reports_t).where(_of_live(question_reports_t.c.user_id))
                          .order_by(question_reports_t.c.created_at.desc()).limit(limit), QuestionReport)

    def put_submission(self, submission):
        self._upsert(submissions_t, ("user_id", "level_id"), vars(submission))

    def submissions_of(self, user_id):
        return self._rows(sa.select(submissions_t).where(submissions_t.c.user_id == user_id), Submission)

    def all_submissions(self):
        return self._rows(sa.select(submissions_t).where(_of_live(submissions_t.c.user_id)), Submission)

    # majors
    def add_major(self, name):
        m = {"id": f"m-{uuid.uuid4().hex[:6]}", "name": name}
        with self.auto.begin() as c:
            c.execute(sa.insert(majors_t).values(**m))
        return m

    def _dynamic_majors(self) -> List[dict]:
        with self.auto.connect() as c:
            rows = c.execute(sa.select(majors_t)).mappings().all()
        return [{"id": r["id"], "name": r["name"]} for r in rows]

    # AI-made documents
    def get_ai_doc(self, key):
        with self.auto.connect() as c:
            return c.execute(sa.select(ai_documents_t.c.data).where(ai_documents_t.c.key == key)).scalar_one_or_none()

    def put_ai_doc(self, key, data):
        try:
            with self.auto.begin() as c:
                c.execute(sa.insert(ai_documents_t).values(key=key, data=data, created_at=datetime.now(timezone.utc)))
        except sa.exc.IntegrityError:
            pass    # already stored: the first version stays

    # interview requests
    def add_request(self, req):
        with self.auto.begin() as c:
            c.execute(sa.insert(requests_t).values(**_req_values(req)))

    def get_request(self, request_id):
        with self.auto.connect() as c:
            row = c.execute(sa.select(requests_t).where(requests_t.c.request_id == request_id,
                                                        _of_live(requests_t.c.candidate_id))).mappings().first()
        return _row_to_req(row) if row else None

    def list_requests(self):
        with self.auto.connect() as c:
            rows = c.execute(sa.select(requests_t).where(_of_live(requests_t.c.candidate_id))).mappings().all()
        return [_row_to_req(r) for r in rows]

    def save_request(self, req):
        with self.auto.begin() as c:
            c.execute(sa.update(requests_t).where(requests_t.c.request_id == req.request_id)
                      .values(**_req_values(req, exclude_id=True)))

    def pending_count_for(self, candidate_id):
        with self.auto.connect() as c:
            n = c.execute(
                sa.select(sa.func.count()).select_from(requests_t)
                .where(sa.and_(requests_t.c.candidate_id == candidate_id, requests_t.c.status == "PENDING"))
            ).scalar()
        return int(n or 0)

    # vacancies
    def list_vacancies(self):
        with self.auto.connect() as c:
            rows = c.execute(sa.select(vacancies_t).order_by(vacancies_t.c.seq)).mappings().all()
        return [r["data"] for r in rows]

    def get_vacancy(self, vacancy_id):
        with self.auto.connect() as c:
            row = c.execute(sa.select(vacancies_t).where(vacancies_t.c.id == vacancy_id)).mappings().first()
        return row["data"] if row else None

    def upsert_vacancy(self, vacancy_id, data):
        with self.engine.begin() as c:
            updated = c.execute(sa.update(vacancies_t).where(vacancies_t.c.id == vacancy_id).values(data=data))
            if updated.rowcount == 0:
                c.execute(sa.insert(vacancies_t).values(id=vacancy_id, data=data))

    def delete_vacancy(self, vacancy_id):
        with self.auto.begin() as c:
            deleted = c.execute(sa.delete(vacancies_t).where(vacancies_t.c.id == vacancy_id))
        return deleted.rowcount > 0

    def put_logo(self, vacancy_id, png):
        with self.engine.begin() as c:
            updated = c.execute(sa.update(vacancy_logos_t).where(vacancy_logos_t.c.vacancy_id == vacancy_id).values(png=png))
            if updated.rowcount == 0:
                c.execute(sa.insert(vacancy_logos_t).values(vacancy_id=vacancy_id, png=png))

    def get_logo(self, vacancy_id):
        with self.auto.connect() as c:
            return c.execute(sa.select(vacancy_logos_t.c.png).where(vacancy_logos_t.c.vacancy_id == vacancy_id)).scalar()

    # job applications
    def add_application(self, a):
        try:
            with self.auto.begin() as c:
                c.execute(sa.insert(applications_t).values(**vars(a)))
            return True
        except sa.exc.IntegrityError:           # UNIQUE(vacancy, candidate), or the vacancy was just deleted
            return False

    def get_application(self, application_id):
        with self.auto.connect() as c:
            row = c.execute(sa.select(applications_t).where(
                applications_t.c.id == application_id, _of_live(applications_t.c.candidate_id))).mappings().first()
        return Application(**dict(row)) if row else None

    def list_applications(self, candidate_id=None):
        query = sa.select(*(col for col in applications_t.c if col.name != "resume_blob")).where(
            _of_live(applications_t.c.candidate_id))
        if candidate_id is not None:
            query = query.where(applications_t.c.candidate_id == candidate_id)
        with self.auto.connect() as c:
            rows = c.execute(query.order_by(applications_t.c.applied_at.desc())).mappings().all()
        return [Application(**dict(r)) for r in rows]

    def set_application_status(self, application_id, status):
        with self.auto.begin() as c:
            c.execute(sa.update(applications_t).where(applications_t.c.id == application_id).values(status=status))

    # change log
    def add_audit(self, entry):
        with self.auto.begin() as c:
            c.execute(sa.insert(audit_log_t).values(**vars(entry)))

    def audit_log(self, limit=200):
        return self._rows(sa.select(audit_log_t).order_by(audit_log_t.c.created_at.desc()).limit(limit), AuditEntry)

    # login audit log
    def add_login_event(self, e):
        with self.auto.begin() as c:
            c.execute(sa.insert(login_events_t).values(
                id=e.id, user_id=e.user_id, phone_index=e.phone_index, ip=e.ip,
                user_agent=e.user_agent, channel=e.channel, success=e.success,
                reason=e.reason, device_id=e.device_id, created_at=e.created_at))

    def login_events_for(self, user_id, limit=10):
        with self.auto.connect() as c:
            rows = c.execute(sa.select(login_events_t).where(login_events_t.c.user_id == user_id)
                             .order_by(login_events_t.c.created_at.desc()).limit(limit)).mappings().all()
        return [LoginEvent(**dict(r)) for r in rows]

    def failed_logins_since(self, phone_index, since):
        with self.auto.connect() as c:
            n = c.execute(sa.select(sa.func.count()).select_from(login_events_t).where(sa.and_(
                login_events_t.c.phone_index == phone_index,
                login_events_t.c.success.is_(False),
                login_events_t.c.channel.in_(("app", "portal")),
                login_events_t.c.created_at >= since))).scalar()
        return int(n or 0)

    def login_events(self, since, **where):
        return self._rows(sa.select(login_events_t).where(
            login_events_t.c.created_at >= since, *(login_events_t.c[k] == v for k, v in where.items())), LoginEvent)

    # fraud events
    def add_fraud_event(self, event):
        with self.auto.begin() as c:
            c.execute(sa.insert(fraud_events_t).values(**vars(event)))

    def get_fraud_event(self, event_id):
        return next(iter(self._rows(sa.select(fraud_events_t).where(fraud_events_t.c.id == event_id), FraudEvent)), None)

    def save_fraud_event(self, event):
        with self.auto.begin() as c:
            c.execute(sa.update(fraud_events_t).where(fraud_events_t.c.id == event.id).values(**vars(event)))

    def fraud_events(self, since, **where):
        return self._rows(sa.select(fraud_events_t).where(
            fraud_events_t.c.created_at >= since, *(fraud_events_t.c[k] == v for k, v in where.items()))
            .order_by(fraud_events_t.c.created_at.desc()), FraudEvent)

    def set_blocked(self, user_id, blocked, reason=""):
        ended = {"active_sid": None, "refresh_jti": None} if blocked else {}
        with self.auto.begin() as c:
            c.execute(sa.update(users_t).where(users_t.c.id == user_id, _LIVE).values(blocked=blocked, block_reason=reason, **ended))

    # resumes
    def put_resume(self, r):
        values = dict(filename=r.filename, content_type=r.content_type, size=r.size,
                      sha256=r.sha256, blob=r.blob, uploaded_at=r.uploaded_at)
        with self.engine.begin() as c:
            updated = c.execute(sa.update(resumes_t).where(resumes_t.c.user_id == r.user_id).values(**values))
            if updated.rowcount == 0:
                c.execute(sa.insert(resumes_t).values(user_id=r.user_id, **values))

    def get_resume(self, user_id):
        with self.auto.connect() as c:
            row = c.execute(sa.select(resumes_t).where(resumes_t.c.user_id == user_id)).mappings().first()
        return Resume(**dict(row)) if row else None

    def delete_resume(self, user_id):
        with self.auto.begin() as c:
            deleted = c.execute(sa.delete(resumes_t).where(resumes_t.c.user_id == user_id))
        return deleted.rowcount > 0

    # password resets
    def get_reset(self, phone_index):
        with self.auto.connect() as c:
            row = c.execute(sa.select(password_resets_t)
                            .where(password_resets_t.c.phone_index == phone_index)).mappings().first()
        return PasswordReset(**dict(row)) if row else None

    def put_reset(self, r):
        values = dict(window_start=r.window_start, sends=r.sends, code_hash=r.code_hash,
                      expires_at=r.expires_at, attempts=r.attempts)
        with self.engine.begin() as c:
            updated = c.execute(sa.update(password_resets_t)
                                .where(password_resets_t.c.phone_index == r.phone_index).values(**values))
            if updated.rowcount == 0:
                c.execute(sa.insert(password_resets_t).values(phone_index=r.phone_index, **values))

    def delete_reset(self, phone_index):
        with self.auto.begin() as c:
            c.execute(sa.delete(password_resets_t).where(password_resets_t.c.phone_index == phone_index))
