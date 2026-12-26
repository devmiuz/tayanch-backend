"""Security scenarios T-1 ... T-17 (table 3.2 of the thesis)."""
import base64
import itertools
import os
import re
import struct
import uuid
import zlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

from app.db.store import store
from app.routers import auth as auth_router
from app.services import agora, grading

PASSWORD = "Kuchli-Parol-2026!"
PDF = b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF"
CANDIDATE = ("+998901234567", "Tayanch2026!")
INTERVIEWER = ("+998900000000", "Interview2026!")

_numbers = itertools.count(uuid.uuid4().int % 9_000_000)
sql_only = pytest.mark.skipif(not os.getenv("DATABASE_URL"), reason="needs a SQL database")


def new_phone():
    return f"+99893{next(_numbers):07d}"


def bearer(resp):
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def login(client, phone, password):
    return client.post("/api/v1/auth/login", json={"phone_number": phone, "password": password})


def sms_code(client, phone):
    """Asks for a registration code and reads it from the outgoing SMS."""
    sent = []
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(auth_router, "send_sms", lambda _, text: sent.append(text))
        resp = client.post("/api/v1/auth/register/code", json={"phone_number": phone})
    assert resp.status_code == 200, resp.text
    return re.search(r"\d{6}", sent[0])[0]


def sign_up(client, phone, code, headers=None):
    return client.post("/api/v1/auth/register", headers=headers, json={
        "phone_number": phone, "full_name": "Sinov Nomzod", "age": 22, "password": PASSWORD, "code": code})


def register(client, headers=None):
    phone = new_phone()
    return phone, bearer(sign_up(client, phone, sms_code(client, phone), headers))


def upload(client, auth, data=PDF, name="cv.pdf"):
    return client.post("/api/v1/users/me/resume", headers=auth,
                       files={"file": (name, data, "application/pdf")})


def portal(client):
    return bearer(client.post("/api/v1/interviewer/login", json={
        "phone_number": INTERVIEWER[0], "password": INTERVIEWER[1]}))


def raw_rows(table, where=""):
    with store.engine.connect() as c:
        return c.execute(sa.text(f"SELECT * FROM {table} {where}")).mappings().all()


def test_t01_login_returns_tokens(client):
    body = login(client, *CANDIDATE).json()
    assert body["access_token"] and body["refresh_token"]


def test_t02_wrong_password(client):
    phone, _ = register(client)
    assert login(client, phone, "notogri").status_code == 401


def test_t03_lockout_after_five_failures(client):
    phone, _ = register(client)
    for _ in range(5):
        assert login(client, phone, "notogri").status_code == 401
    resp = login(client, phone, PASSWORD)
    assert resp.status_code == 429
    assert resp.headers["Retry-After"] == "900"


def test_t04_login_history(client):
    phone, _ = register(client)
    auth = bearer(login(client, phone, PASSWORD))
    event = client.get("/api/v1/users/me/logins", headers=auth).json()[0]
    assert event["ip"] and event["channel"] == "app" and event["created_at"] and event["success"]


def test_t05_t08_resume_roundtrip(client):
    _, auth = register(client)
    assert upload(client, auth).status_code == 200
    assert client.get("/api/v1/users/me/resume", headers=auth).content == PDF


def test_t06_not_a_pdf(client):
    _, auth = register(client)
    assert upload(client, auth, b"MZ\x90\x00 exe").status_code == 415


def test_t07_pdf_with_javascript(client):
    _, auth = register(client)
    assert upload(client, auth, PDF + b"/JavaScript (app.alert(1))").status_code == 400


def test_t09_resume_stored_encrypted(client):
    phone, auth = register(client)
    upload(client, auth)
    blob = bytes(store.get_resume(store.by_phone(phone).id).blob)
    assert b"%PDF" not in blob and PDF not in blob


def test_t10_t11_resume_only_for_assigned_interviewer(client):
    auth = bearer(login(client, *CANDIDATE))
    upload(client, auth)
    request = store.create_request(store.by_phone(CANDIDATE[0]).id)
    staff = portal(client)
    url = f"/api/v1/interviewer/sessions/{request.request_id}/resume"
    assert client.get(url, headers=staff).status_code == 404          # T-10: not accepted yet
    client.post(f"/api/v1/interviewer/requests/{request.request_id}/accept", headers=staff)
    assert client.get(url, headers=staff).content == PDF              # T-11


def test_t12_candidate_cannot_use_interviewer_api(client):
    _, auth = register(client)
    assert client.get("/api/v1/interviewer/requests", headers=auth).status_code == 403


@sql_only
def test_t13_no_plain_pii_in_database(client):
    phone, _ = register(client)
    rows = raw_rows("users")
    assert {"phone", "expected_salary"}.isdisjoint(rows[0].keys())
    assert all(phone.encode() not in bytes(r["phone_enc"]) for r in rows)


def test_t14_salary_decrypted_for_owner(client):
    auth = bearer(login(client, *CANDIDATE))
    profile = client.get("/api/v1/users/me", headers=auth).json()
    assert profile["velocity"]["target_salary"] == 1200


def reset(client, phone, code, password="Yangi-Parol-2027!"):
    return client.post("/api/v1/auth/password-reset/confirm", json={
        "phone_number": phone, "code": code, "new_password": password})


def ask_code(client, phone):
    return client.post("/api/v1/auth/password-reset/request", json={"phone_number": phone})


def test_t15_wrong_code_burns_after_five_attempts(client, sms):
    phone, _ = register(client)
    ask_code(client, phone)
    code = re.search(r"\d{6}", sms[-1][1]).group()
    wrong = "000000" if code != "000000" else "111111"
    assert [reset(client, phone, wrong).status_code for _ in range(5)] == [400] * 4 + [429]
    assert reset(client, phone, code).status_code == 400              # even the right code is dead


def test_t16_unknown_number_gets_same_answer(client, sms):
    phone, _ = register(client)
    known, unknown = ask_code(client, phone), ask_code(client, new_phone())
    assert (known.status_code, known.json()) == (unknown.status_code, unknown.json())
    assert [p for p, _ in sms] == [phone]


def test_t17_reset_revokes_old_password_and_sessions(client, sms):
    phone, auth = register(client)
    ask_code(client, phone)
    code = re.search(r"\d{6}", sms[-1][1]).group()
    assert reset(client, phone, code).status_code == 200
    assert client.get("/api/v1/users/me", headers=auth).status_code == 401
    assert login(client, phone, PASSWORD).status_code == 401
    assert login(client, phone, "Yangi-Parol-2027!").status_code == 200


# ---- quiz XP: only the first attempt at a question counts ----
def start(client, auth, qid):
    assert client.post("/api/v1/quiz/start", headers=auth, params={"qid": qid}).status_code == 200


def grade(client, auth, qid, begin=True, **params):
    if begin:
        start(client, auth, qid)
    resp = client.get("/api/v1/quiz/grade", headers=auth, params={"qid": qid, **params})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_t18_repeated_correct_answer_earns_xp_once(client):
    _, auth = register(client)
    first = grade(client, auth, "q-auth-1", opts="C")
    assert (first["xp_earned"], first["new_total_xp"]) == (12, 12)
    for _ in range(3):
        again = grade(client, auth, "q-auth-1", opts="C")
        assert (again["is_correct"], again["xp_earned"], again["new_total_xp"]) == (True, 0, 12)
    assert grade(client, auth, "q-auth-3", opts="F")["new_total_xp"] == 22   # other questions still count


def test_t19_no_xp_after_wrong_answer_revealed_the_key(client):
    _, auth = register(client)
    wrong = grade(client, auth, "q-auth-1", opts="A")
    assert wrong["correct_option_ids"] == ["C"]
    assert grade(client, auth, "q-auth-1", opts="C")["new_total_xp"] == 0


def test_t20_parallel_submissions_earn_xp_once(client):
    phone, _ = register(client)
    uid = store.by_phone(phone).id
    grading.start(store.by_id(uid), "q-auth-1")
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: store.record_attempt(uid, "q-auth-1", 12), range(24)))
    assert [r for r in results if r is not None] == [12]
    assert store.by_id(uid).current_xp == 12


def test_t21_attempts_are_per_user(client):
    (_, a), (_, b) = register(client), register(client)
    assert grade(client, a, "q-auth-1", opts="C")["xp_earned"] == 12
    assert grade(client, b, "q-auth-1", opts="C")["xp_earned"] == 12


# ---- quiz time is measured by the server ----
def later(monkeypatch, seconds):
    now = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    monkeypatch.setattr(grading, "_now", lambda: now)


def test_t22_late_answer_earns_nothing_whatever_the_client_claims(client, monkeypatch):
    _, auth = register(client)
    start(client, auth, "q-auth-1")                                           # 25 s + 4 s grace
    later(monkeypatch, 60)
    late = grade(client, auth, "q-auth-1", begin=False, opts="C", ms=1000)    # forged duration
    assert (late["is_correct"], late["xp_earned"], late["new_total_xp"], late["timed_out"]) == (False, 0, 0, True)


def test_t23_reopening_a_question_does_not_reset_the_timer(client, monkeypatch):
    _, auth = register(client)
    start(client, auth, "q-auth-1")
    later(monkeypatch, 60)
    assert grade(client, auth, "q-auth-1", opts="C")["xp_earned"] == 0


def test_t24_answer_within_time_counts(client, monkeypatch):
    _, auth = register(client)
    start(client, auth, "q-auth-1")
    later(monkeypatch, 20)
    assert grade(client, auth, "q-auth-1", begin=False, opts="C")["xp_earned"] == 12


def test_resent_answer_gets_the_first_verdict(client, monkeypatch):
    """The reply was lost, so the app sends the answer again, perhaps after the time is up."""
    _, auth = register(client)
    first = grade(client, auth, "q-auth-1", opts="C")
    later(monkeypatch, 600)
    assert grade(client, auth, "q-auth-1", begin=False, opts="C") == first
    assert grade(client, auth, "q-auth-1", begin=False, opts="A") == first     # the first answer counts


def test_resending_does_not_repair_a_wrong_answer(client):
    _, auth = register(client)
    wrong = grade(client, auth, "q-auth-1", opts="A")
    assert (wrong["is_correct"], wrong["xp_earned"]) == (False, 0)
    assert grade(client, auth, "q-auth-1", begin=False, opts="C") == wrong
    again = grade(client, auth, "q-auth-1", opts="C")                          # reopened: review only
    assert (again["is_correct"], again["xp_earned"], again["new_total_xp"]) == (True, 0, 0)


def test_t25_question_must_be_started(client):
    _, auth = register(client)
    params = {"qid": "q-auth-1", "opts": "C"}
    assert client.get("/api/v1/quiz/grade", headers=auth, params=params).status_code == 400
    assert client.post("/api/v1/quiz/start", headers=auth, params={"qid": "yoq"}).status_code == 404
    assert client.post("/api/v1/quiz/start", params={"qid": "q-auth-1"}).status_code == 401
    assert grade(client, auth, "q-auth-1", opts="C")["xp_earned"] == 12       # the refusal cost nothing



def test_t26_arena_questions_are_hidden_outside_a_battle(client):
    _, auth = register(client)
    assert client.get("/api/v1/content/battle-deck", headers=auth).status_code == 404
    assert client.post("/api/v1/quiz/start", headers=auth, params={"qid": "q-bat-1"}).status_code == 404
    assert client.get("/api/v1/quiz/grade", headers=auth, params={"qid": "q-bat-1", "opts": "A"}).status_code == 400


def test_t27_question_text_is_revealed_only_when_it_starts(client):
    _, auth = register(client)
    for quiz in ("quiz-auth", "quiz-xss", "quiz-global"):
        body = client.get(f"/api/v1/content/{quiz}", headers=auth).json()
        assert body["question_ids"] and "questions" not in body
        for qid in body["question_ids"]:
            text = grading.find_question(qid)["text"]
            assert text not in str(body)
            shown = client.post("/api/v1/quiz/start", headers=auth, params={"qid": qid}).json()
            assert shown["text"] == text and "correct" not in str(shown)


def _interview(client):
    """A fresh candidate with an open interview request."""
    phone, auth = register(client)
    user = store.by_phone(phone)
    user.current_xp = 1200
    store.save_user(user)
    assert client.post("/api/v1/career/mock-interview/request", headers=auth).status_code == 200
    return auth, store.latest_request_for(user.id).request_id


def _session(client, auth):
    return client.get("/api/v1/career/mock-interview/session", headers=auth).json()


def test_t28_candidate_gets_a_video_token_only_after_accept(client):
    auth, rid = _interview(client)
    _, stranger = register(client)
    waiting = _session(client, auth)
    assert waiting["status"] == "PENDING" and waiting["agora_token"] is None

    staff = portal(client)
    room = client.post(f"/api/v1/interviewer/requests/{rid}/accept", headers=staff).json()
    mine = _session(client, auth)
    assert (mine["status"], mine["channel"]) == ("ACCEPTED", room["channel"])
    assert mine["agora_token"] and mine["uid"] != room["uid"]        # same room, separate legs
    assert _session(client, stranger) == {**dict.fromkeys(mine), "status": "NONE"}

    client.post(f"/api/v1/interviewer/sessions/{rid}/score", headers=staff,
                json={"interview_score": 80, "notes": ""})
    done = _session(client, auth)
    assert (done["status"], done["score"], done["agora_token"]) == ("COMPLETED", 80, None)


def test_t29_repeated_requests_do_not_flood_the_queue(client):
    auth, rid = _interview(client)
    client.post("/api/v1/career/mock-interview/request", headers=auth)
    mine = [r for r in store.list_requests() if r.candidate_id == store.get_request(rid).candidate_id]
    assert len(mine) == 1


def test_t30_agora_token_lifetime_is_relative(monkeypatch):
    monkeypatch.setattr(agora.settings, "agora_app_id", "a" * 32)
    monkeypatch.setattr(agora.settings, "agora_app_certificate", "b" * 32)
    token = agora.issue_rtc_token("room", agora.CANDIDATE_UID)["token"]
    raw = zlib.decompress(base64.b64decode(token[3:]))
    body = raw[2 + 32:]                                # after the signature
    expire = struct.unpack_from("<I", body, 2 + 32 + 4)[0]
    count, = struct.unpack_from("<H", body, 2 + 32 + 12 + 2 + 2)
    privileges = struct.unpack_from("<" + "HI" * count, body, 2 + 32 + 12 + 2 + 2 + 2)
    assert expire == agora.settings.agora_token_ttl_sec
    assert set(privileges[1::2]) == {expire}
