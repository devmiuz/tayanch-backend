"""PostgreSQL backend (SQLAlchemy Core, synchronous — matching the sync routers).

Activated only when DATABASE_URL is set, so SQLAlchemy/psycopg are never imported
for local in-memory runs. Column types are dialect-portable (String/Integer/
Boolean/JSON/Text), so the same code runs on PostgreSQL in production and can be
exercised against SQLite in tests. List/set fields ride in JSON columns.

Each method uses a short connection/transaction from the engine pool, so the
store stays stateless and thread-safe under uvicorn's worker threadpool.
"""
from __future__ import annotations

import uuid
from typing import List, Optional

import sqlalchemy as sa

from app.db.store import InterviewRequest, Storage, User, seed_initial

_metadata = sa.MetaData()

users_t = sa.Table(
    "users", _metadata,
    sa.Column("id", sa.String, primary_key=True),
    sa.Column("phone", sa.String, unique=True, nullable=False),
    sa.Column("full_name", sa.String, nullable=False),
    sa.Column("password_hash", sa.String, nullable=False),
    sa.Column("role", sa.String, nullable=False, default="CANDIDATE"),
    sa.Column("age", sa.Integer, default=0),
    sa.Column("onboarded", sa.Boolean, default=False),
    sa.Column("major", sa.String, default=""),
    sa.Column("interest_ids", sa.JSON, default=list),
    sa.Column("expected_salary", sa.Integer, default=0),
    sa.Column("current_xp", sa.Integer, default=0),
    sa.Column("interview_score", sa.Integer, default=0),
    sa.Column("completed_content", sa.JSON, default=list),
    sa.Column("applied_vacancies", sa.JSON, default=list),
    sa.Column("active_sid", sa.String, nullable=True),
    sa.Column("refresh_jti", sa.String, nullable=True),
)

requests_t = sa.Table(
    "interview_requests", _metadata,
    sa.Column("request_id", sa.String, primary_key=True),
    sa.Column("candidate_id", sa.String, nullable=False),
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

majors_t = sa.Table(
    "majors", _metadata,
    sa.Column("id", sa.String, primary_key=True),
    sa.Column("name", sa.String, nullable=False),
)


def _normalize(url: str) -> str:
    """Use the psycopg (v3) driver for Postgres URLs; leave others untouched."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def _user_values(u: User, exclude_id: bool = False) -> dict:
    v = dict(
        id=u.id, phone=u.phone, full_name=u.full_name, password_hash=u.password_hash,
        role=u.role, age=u.age, onboarded=u.onboarded, major=u.major,
        interest_ids=list(u.interest_ids), expected_salary=u.expected_salary,
        current_xp=u.current_xp, interview_score=u.interview_score,
        completed_content=sorted(u.completed_content), applied_vacancies=sorted(u.applied_vacancies),
        active_sid=u.active_sid, refresh_jti=u.refresh_jti,
    )
    if exclude_id:
        v.pop("id")
    return v


def _row_to_user(r) -> User:
    return User(
        id=r["id"], phone=r["phone"], full_name=r["full_name"], password_hash=r["password_hash"],
        role=r["role"], age=r["age"] or 0, onboarded=bool(r["onboarded"]), major=r["major"] or "",
        interest_ids=list(r["interest_ids"] or []), expected_salary=r["expected_salary"] or 0,
        current_xp=r["current_xp"] or 0, interview_score=r["interview_score"] or 0,
        completed_content=set(r["completed_content"] or []),
        applied_vacancies=set(r["applied_vacancies"] or []),
        active_sid=r["active_sid"], refresh_jti=r["refresh_jti"],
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


class PostgresStorage(Storage):
    def __init__(self, url: str) -> None:
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        self.engine = sa.create_engine(_normalize(url), pool_pre_ping=True, connect_args=connect_args)
        _metadata.create_all(self.engine)
        seed_initial(self)

    # users
    def by_phone(self, phone):
        with self.engine.connect() as c:
            row = c.execute(sa.select(users_t).where(users_t.c.phone == phone)).mappings().first()
        return _row_to_user(row) if row else None

    def by_id(self, user_id):
        with self.engine.connect() as c:
            row = c.execute(sa.select(users_t).where(users_t.c.id == user_id)).mappings().first()
        return _row_to_user(row) if row else None

    def add_user(self, user):
        with self.engine.begin() as c:
            c.execute(sa.insert(users_t).values(**_user_values(user)))

    def save_user(self, user):
        with self.engine.begin() as c:
            c.execute(sa.update(users_t).where(users_t.c.id == user.id)
                      .values(**_user_values(user, exclude_id=True)))

    # majors
    def add_major(self, name):
        m = {"id": f"m-{uuid.uuid4().hex[:6]}", "name": name}
        with self.engine.begin() as c:
            c.execute(sa.insert(majors_t).values(**m))
        return m

    def _dynamic_majors(self) -> List[dict]:
        with self.engine.connect() as c:
            rows = c.execute(sa.select(majors_t)).mappings().all()
        return [{"id": r["id"], "name": r["name"]} for r in rows]

    # interview requests
    def add_request(self, req):
        with self.engine.begin() as c:
            c.execute(sa.insert(requests_t).values(**_req_values(req)))

    def get_request(self, request_id):
        with self.engine.connect() as c:
            row = c.execute(sa.select(requests_t).where(requests_t.c.request_id == request_id)).mappings().first()
        return _row_to_req(row) if row else None

    def list_requests(self):
        with self.engine.connect() as c:
            rows = c.execute(sa.select(requests_t)).mappings().all()
        return [_row_to_req(r) for r in rows]

    def save_request(self, req):
        with self.engine.begin() as c:
            c.execute(sa.update(requests_t).where(requests_t.c.request_id == req.request_id)
                      .values(**_req_values(req, exclude_id=True)))

    def pending_count_for(self, candidate_id):
        with self.engine.connect() as c:
            n = c.execute(
                sa.select(sa.func.count()).select_from(requests_t)
                .where(sa.and_(requests_t.c.candidate_id == candidate_id, requests_t.c.status == "PENDING"))
            ).scalar()
        return int(n or 0)

    # vacancies
    def list_vacancies(self):
        with self.engine.connect() as c:
            rows = c.execute(sa.select(vacancies_t).order_by(vacancies_t.c.seq)).mappings().all()
        return [r["data"] for r in rows]

    def get_vacancy(self, vacancy_id):
        with self.engine.connect() as c:
            row = c.execute(sa.select(vacancies_t).where(vacancies_t.c.id == vacancy_id)).mappings().first()
        return row["data"] if row else None

    def upsert_vacancy(self, vacancy_id, data):
        with self.engine.begin() as c:
            updated = c.execute(sa.update(vacancies_t).where(vacancies_t.c.id == vacancy_id).values(data=data))
            if updated.rowcount == 0:
                c.execute(sa.insert(vacancies_t).values(id=vacancy_id, data=data))

    def delete_vacancy(self, vacancy_id):
        with self.engine.begin() as c:
            deleted = c.execute(sa.delete(vacancies_t).where(vacancies_t.c.id == vacancy_id))
        return deleted.rowcount > 0
