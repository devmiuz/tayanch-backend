"""Fraud detection: phone check at registration, rules, owner alerts, administrator."""
import uuid
from datetime import timedelta

import pytest

from app.config import settings
from app.db.store import User, store
from app.security import fraud
from app.security.passwords import hash_password
from app.security.rate_limit import RateLimitMiddleware
from app.services import grading
from tests.test_security import (
    INTERVIEWER, PASSWORD, bearer, login, new_phone, portal, raw_rows, register, sign_up, reg_code, sql_only,
)

BLOCK = "/api/v1/admin/users/{}/block"


def device(ip=None):
    headers = {"X-Device-Id": uuid.uuid4().hex, "User-Agent": "Tayanch/1.0 (Sinov; Android 16)"}
    return {**headers, "X-Forwarded-For": ip} if ip else headers


@pytest.fixture
def behind_proxy(monkeypatch):
    monkeypatch.setattr(settings, "trust_proxy_headers", True)


@pytest.fixture
def admin(client):
    phone = new_phone()
    store.add_user(User(id=f"adm-{phone}", phone=phone, full_name="Administrator",
                        password_hash=hash_password(PASSWORD), role="ADMIN"))
    return bearer(client.post("/api/v1/interviewer/login", json={"phone_number": phone, "password": PASSWORD}))


def sign_in(client, phone, headers):
    resp = client.post("/api/v1/auth/login", headers=headers, json={"phone_number": phone, "password": PASSWORD})
    return {**bearer(resp), **headers}


def events(phone, rule):
    return store.fraud_events(fraud.now() - timedelta(days=1), user_id=store.by_phone(phone).id, rule=rule)


def new_ip():
    n = uuid.uuid4().int
    return f"10.{n % 250}.{n // 250 % 250}.{n // 62500 % 250}"


# ------------------------------- registration --------------------------------
def test_registration_needs_the_code(client):
    phone = new_phone()
    code = reg_code(client, phone)
    wrong = f"{(int(code) + 1) % 10 ** 6:06d}"
    assert sign_up(client, phone, wrong).status_code == 400
    assert store.by_phone(phone) is None
    assert sign_up(client, phone, code).status_code == 200
    assert sign_up(client, phone, code).status_code == 400          # single use


def test_registration_code_burns_after_five_guesses(client):
    phone = new_phone()
    code = reg_code(client, phone)
    wrong = f"{(int(code) + 1) % 10 ** 6:06d}"
    assert [sign_up(client, phone, wrong).status_code for _ in range(5)] == [400] * 4 + [429]
    assert sign_up(client, phone, code).status_code == 400


def test_only_the_owner_learns_that_a_number_has_an_account(client, codes):
    phone, _ = register(client)
    known = client.post("/api/v1/auth/register/code", json={"phone_number": phone})
    unknown = client.post("/api/v1/auth/register/code", json={"phone_number": new_phone()})
    assert (known.status_code, known.json()) == (unknown.status_code, unknown.json())
    code = next(c for p, c in codes if p == phone)
    wrong = f"{(int(code) + 1) % 10 ** 6:06d}"
    assert sign_up(client, phone, wrong).status_code == 400
    assert sign_up(client, phone, code).status_code == 409


def test_a_registration_code_cannot_reset_a_password(client):
    phone = new_phone()
    code = reg_code(client, phone)
    store.create_candidate(phone, "Sinov", 22, hash_password(PASSWORD))
    assert client.post("/api/v1/auth/password-reset/confirm", json={
        "phone_number": phone, "code": code, "new_password": PASSWORD + "x"}).status_code == 400


def test_one_address_cannot_order_endless_codes(client, monkeypatch, behind_proxy):
    monkeypatch.setattr(settings, "otp_max_sends_per_ip", 3)
    ip = {"X-Forwarded-For": new_ip()}
    codes = [client.post("/api/v1/auth/register/code", headers=ip, json={"phone_number": new_phone()}).status_code
             for _ in range(4)]
    assert codes == [200, 200, 200, 429]


# ----------------------------------- rules -----------------------------------
def test_new_device_is_flagged_and_known_one_is_not(client, behind_proxy):
    ip = new_ip()
    old = device(ip)
    phone, _ = register(client, old)
    sign_in(client, phone, old)
    assert events(phone, "NEW_DEVICE") == []
    sign_in(client, phone, device(ip))
    sign_in(client, phone, device(new_ip()))
    assert sorted(e.score for e in events(phone, "NEW_DEVICE")) == [20, 50]


def test_new_device_after_a_password_reset_scores_high(client, codes):
    phone, _ = register(client, device())
    thief = device()
    client.post("/api/v1/auth/password-reset/request", headers=thief, json={"phone_number": phone})
    code = next(c for p, c in codes if p == phone)
    assert client.post("/api/v1/auth/password-reset/confirm", headers=thief, json={
        "phone_number": phone, "code": code, "new_password": PASSWORD}).status_code == 200
    sign_in(client, phone, thief)
    assert [e.score for e in events(phone, "NEW_DEVICE")] == [80]


def test_many_accounts_on_one_device(client):
    shared = device()
    phones = [register(client, shared)[0] for _ in range(3)]
    assert [len(events(p, "SHARED_DEVICE")) for p in phones] == [0, 0, 1]


def test_many_registrations_from_one_address(client, behind_proxy, monkeypatch):
    monkeypatch.setattr(settings, "fraud_ip_accounts", 5)
    ip = new_ip()
    phones = [register(client, device(ip))[0] for _ in range(5)]
    assert [len(events(p, "SHARED_IP")) for p in phones] == [0, 0, 0, 0, 1]


def test_password_spraying_and_forged_forwarded_header(client, behind_proxy):
    """The address our proxy appended counts, not the one the client made up."""
    ip = new_ip()
    for _ in range(5):
        client.post("/api/v1/auth/login", headers={"X-Forwarded-For": f"{new_ip()}, {ip}"},
                    json={"phone_number": new_phone(), "password": "notogri"})
    found = store.fraud_events(fraud.now() - timedelta(days=1), rule="PASSWORD_SPRAY", subject=ip)
    assert len(found) == 1 and found[0].user_id is None


def answer_all(client, auth, count):
    quiz = next(q for k, q in grading.seed.CONTENT.items() if k != "battle-deck" and len(q.get("questions", [])) >= 1)
    ids = [q["id"] for c, d in grading.seed.CONTENT.items() if c != "battle-deck" for q in d.get("questions", [])]
    assert quiz and len(set(ids)) >= count
    for qid in list(dict.fromkeys(ids))[:count]:
        right, typed, _, _ = grading.seed.ANSWER_KEY[qid]
        assert client.post(f"/api/v1/quiz/start?qid={qid}", headers=auth).status_code == 200
        reply = client.get("/api/v1/quiz/grade", headers=auth, params={
            "qid": qid, "opts": ",".join(right), "input": next(iter(typed), "")}).json()
        assert reply["is_correct"]


def test_impossibly_fast_answers(client, monkeypatch):
    monkeypatch.setattr(settings, "fraud_fast_answers", 3)
    phone, auth = register(client)
    answer_all(client, auth, 2)
    assert events(phone, "FAST_ANSWERS") == []
    answer_all(client, auth, 3)
    assert len(events(phone, "FAST_ANSWERS")) == 1


def test_human_speed_is_not_flagged(client, monkeypatch):
    monkeypatch.setattr(settings, "fraud_fast_answers", 3)
    monkeypatch.setattr(settings, "fraud_fast_answer_sec", 0.0)
    phone, auth = register(client)
    answer_all(client, auth, 3)
    assert events(phone, "FAST_ANSWERS") == []


def submit(client, auth, url, level="lvl-junior"):
    return client.post("/api/v1/career/assignment/submit", headers=auth, json={"level_id": level, "github_url": url})


def test_same_repository_from_two_candidates(client):
    repo = f"Sinov/Loyiha-{uuid.uuid4().hex[:8]}"
    first, a = register(client)
    second, b = register(client)
    assert submit(client, a, f"https://github.com/{repo}").status_code == 200
    assert submit(client, a, f"https://github.com/{repo}/").status_code == 200      # own resubmission
    assert submit(client, b, f"http://www.github.com/{repo.lower()}.git").status_code == 200
    assert events(first, "DUPLICATE_REPO") == [] and len(events(second, "DUPLICATE_REPO")) == 1
    hub = client.get("/api/v1/career/hub", headers=a).json()["assignments"]
    assert [x["state"] for x in hub] == ["PENDING", "LOCKED"]


@pytest.mark.parametrize("url", ["https://evil.uz/github.com/a/b", "https://github.com.evil.uz/a/b",
                                 "https://github.com/faqat-profil", "github.com/a/..", "javascript:github.com/a/b"])
def test_not_a_github_repository(client, url):
    _, auth = register(client)
    assert submit(client, auth, url).status_code == 400


def test_a_broken_rule_does_not_break_sign_in(client, monkeypatch):
    phone, _ = register(client)
    monkeypatch.setattr(fraud, "known_devices", lambda *_: 1 / 0)
    assert login(client, phone, PASSWORD).status_code == 200


# ----------------------------------- owner -----------------------------------
def test_owner_is_asked_on_the_old_device_only(client):
    old, new = device(), device()
    phone, _ = register(client, old)
    intruder = sign_in(client, phone, new)
    event = events(phone, "NEW_DEVICE")[0]
    assert client.get("/api/v1/users/me/alerts", headers=intruder).json() == []
    assert client.post(f"/api/v1/users/me/alerts/{event.id}", headers=intruder, json={"mine": True}).status_code == 404

    owner = sign_in(client, phone, old)
    assert [a["id"] for a in client.get("/api/v1/users/me/alerts", headers=owner).json()] == [event.id]
    client.post(f"/api/v1/users/me/alerts/{event.id}", headers=owner, json={"mine": False})
    assert client.get("/api/v1/users/me/alerts", headers=owner).json() == []
    event = store.get_fraud_event(event.id)
    assert (event.score, event.owner_answer, event.status) == (100, "NOT_MINE", "NEW")
    history = client.get("/api/v1/users/me/logins", headers=owner).json()
    assert [e["this_device"] for e in history] == [True, False, True]


def test_owner_confirms_a_new_phone(client):
    old = device()
    phone, _ = register(client, old)
    sign_in(client, phone, device())
    event = events(phone, "NEW_DEVICE")[0]
    owner = sign_in(client, phone, old)
    client.post(f"/api/v1/users/me/alerts/{event.id}", headers=owner, json={"mine": True})
    assert store.get_fraud_event(event.id).status == "DISMISSED"
    assert fraud.risk(event.user_id) == 0


def test_nobody_answers_for_another_account(client):
    phone, _ = register(client, device())
    sign_in(client, phone, device())
    event = events(phone, "NEW_DEVICE")[0]
    _, stranger = register(client)
    assert client.post(f"/api/v1/users/me/alerts/{event.id}", headers=stranger, json={"mine": True}).status_code == 404


# ------------------------------- administrator -------------------------------
def test_only_the_administrator_sees_fraud_events(client, admin):
    _, candidate = register(client)
    for path in ("fraud", "reports"):
        assert client.get(f"/api/v1/admin/{path}", headers=candidate).status_code == 403
        assert client.get(f"/api/v1/admin/{path}", headers=portal(client)).status_code == 403
        assert client.get(f"/api/v1/admin/{path}", headers=admin).status_code == 200
    assert client.get("/api/v1/interviewer/requests", headers=admin).status_code == 403


def test_administrator_reviews_and_blocks(client, admin):
    phone, _ = register(client, device())
    session = sign_in(client, phone, device())
    row = next(e for e in client.get("/api/v1/admin/fraud", headers=admin).json()
               if e["user_id"] == store.by_phone(phone).id)
    assert row["status"] == "NEW" and row["user_risk"] == row["score"] == 20 and not row["blocked"]
    client.post(f"/api/v1/admin/fraud/{row['id']}/confirm", headers=admin)
    assert store.get_fraud_event(row["id"]).status == "CONFIRMED"

    assert client.post(BLOCK.format(row["user_id"]), headers=admin).status_code == 200
    assert client.get("/api/v1/users/me", headers=session).status_code == 401
    assert login(client, phone, "notogri").status_code == 401       # a guesser learns nothing
    assert login(client, phone, PASSWORD).status_code == 403
    client.post(BLOCK.format(row["user_id"]).replace("block", "unblock"), headers=admin)
    assert login(client, phone, PASSWORD).status_code == 200


def test_saving_a_stale_user_does_not_lift_a_block(client):
    phone, _ = register(client)
    stale = store.by_phone(phone)
    stale = User(**vars(stale))
    store.set_blocked(stale.id, True)
    if stale is not store.by_id(stale.id) and hasattr(store, "engine"):
        store.save_user(stale)
    assert store.by_id(stale.id).blocked


def test_admin_account_comes_only_from_the_environment(monkeypatch):
    from app.db.store import InMemoryStorage
    phone = new_phone()
    monkeypatch.setattr(settings, "admin_phone", phone)
    monkeypatch.setattr(settings, "admin_password", "12345678")
    assert InMemoryStorage().by_phone(phone) is None                # too weak
    monkeypatch.setattr(settings, "admin_password", PASSWORD)
    assert InMemoryStorage().by_phone(phone).role == "ADMIN"
    monkeypatch.setattr(settings, "admin_phone", INTERVIEWER[0])
    assert InMemoryStorage().by_phone(INTERVIEWER[0]).role == "INTERVIEWER"      # no promotion


def test_question_reports_reach_the_administrator(client, admin):
    phone, auth = register(client)
    qid = next(q["id"] for q in grading.seed.CONTENT["quiz-auth"]["questions"])
    post = lambda q, r: client.post("/api/v1/quiz/report", headers=auth, json={"question_id": q, "reason": r})
    assert post("yoq", "x").status_code == 404
    assert post(qid, "Imloviy xato").status_code == post(qid, "Javob <b>kaliti</b>").status_code == 200
    rows = [r for r in client.get("/api/v1/admin/reports", headers=admin).json() if r["question_id"] == qid]
    assert rows[0]["question"] and "<b>" not in rows[0]["reason"]


def test_interviewer_sees_the_measured_answer_time(client):
    phone, auth = register(client)
    store.create_request(store.by_phone(phone).id)
    mine = lambda: client.get("/api/v1/interviewer/requests", headers=portal(client)).json()[0]
    assert store.average_answer_sec(store.by_phone(phone).id) is None
    answer_all(client, auth, 1)
    assert store.average_answer_sec(store.by_phone(phone).id) == 0
    assert "average_answer_sec" in mine()


# -------------------------------- rate limit ---------------------------------
def test_each_user_has_an_own_bucket_and_forged_tokens_share_the_address(client):
    from starlette.requests import Request
    limiter = RateLimitMiddleware(lambda *_: None)
    key = lambda auth: limiter._client_key(Request({
        "type": "http", "client": ("10.0.0.1", 1), "headers": [(b"authorization", auth.encode())]}))
    (_, a), (_, b) = register(client), register(client)
    assert key(a["Authorization"]) != key(b["Authorization"])
    assert key("Bearer x.y.z") == key("Bearer q.w.e") == key("") == "ip:10.0.0.1"


@sql_only
def test_old_database_gets_the_new_columns():
    import sqlalchemy as sa
    from app.db.pg import _ADDED
    with store.engine.begin() as c:
        c.execute(sa.text("DELETE FROM users WHERE deleted_at IS NOT NULL"))     # losing the mark would reopen them
        for table, column, _ in _ADDED:
            c.execute(sa.text(f"ALTER TABLE {table.name} DROP COLUMN {column}"))
    store._add_columns()
    assert all(not r["blocked"] for r in raw_rows("users"))
    assert all(r["device_id"] == "" for r in raw_rows("login_events"))
