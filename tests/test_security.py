"""Security scenarios T-1 ... T-17 (table 3.2 of the thesis)."""
import itertools
import os
import re
import uuid

import pytest
import sqlalchemy as sa

from app.db.store import store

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


def register(client):
    phone = new_phone()
    resp = client.post("/api/v1/auth/register", json={
        "phone_number": phone, "full_name": "Sinov Nomzod", "age": 22, "password": PASSWORD})
    return phone, bearer(resp)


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
