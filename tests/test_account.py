"""Closing an account (soft delete, then erasure) and the end of a session's tokens."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.db.store import Application, LoginEvent, QuestionReport, ReadingSession, Submission, User, store
from app.security import fraud
from app.security.field_crypto import encrypt_file, phone_index
from app.services import erasure
from tests.test_fraud import admin  # noqa: F401 (fixture)
from tests.test_security import PASSWORD, bearer, login, new_phone, portal, raw_rows, register, reg_code, sign_up, upload

ME = "/api/v1/users/me"
CLOSE = ME + "/close"
WEB = "/api/v1/account-deletion"


def alive(client, headers):
    return client.get(ME, headers=headers).status_code == 200


def refresh(client, token):
    return client.post("/api/v1/auth/refresh", json={"refresh_token": token})


def close(client, headers, password=PASSWORD):
    return client.post(CLOSE, headers=headers, json={"password": password})


def new_user(client):
    """phone, id, the whole sign-in answer, headers"""
    phone = new_phone()
    answer = sign_up(client, phone, reg_code(client, phone))
    return phone, store.by_phone(phone).id, answer.json(), bearer(answer)


def copy(user):
    return User(**{k: set(v) if isinstance(v, set) else v for k, v in vars(user).items()})


# ----------------------------------- tokens ----------------------------------
@pytest.mark.parametrize("which", ["access_token", "refresh_token"])
def test_signing_out_kills_both_tokens_at_once(client, which):
    _, _, tokens, headers = new_user(client)
    assert alive(client, headers)
    client.post("/api/v1/auth/logout", json={"token": tokens[which]})
    assert not alive(client, headers)
    assert refresh(client, tokens["refresh_token"]).status_code == 401


def test_a_new_sign_in_kills_the_old_tokens(client):
    phone, _, tokens, headers = new_user(client)
    newer = bearer(login(client, phone, PASSWORD))
    assert not alive(client, headers)
    client.post("/api/v1/auth/logout", json={"token": tokens["refresh_token"]})      # a late sign-out of the old one
    assert alive(client, newer)


def test_a_slow_request_does_not_revive_an_ended_session(client):
    _, uid, tokens, headers = new_user(client)
    stale = copy(store.by_id(uid))
    client.post("/api/v1/auth/logout", json={"token": tokens["access_token"]})
    store.save_user(stale)
    assert not alive(client, headers)
    assert not store.rotate_refresh(uid, stale.active_sid, stale.refresh_jti, "next")     # nor does a refresh
    assert store.by_id(uid).active_sid is None


def test_a_refresh_token_is_rotated_only_once(client):
    _, uid, _, _ = new_user(client)
    u = copy(store.by_id(uid))
    assert store.rotate_refresh(uid, u.active_sid, u.refresh_jti, "a")
    assert not store.rotate_refresh(uid, u.active_sid, u.refresh_jti, "b")


# ----------------------------------- closing ---------------------------------
def test_closing_needs_the_password(client):
    phone, _, _, headers = new_user(client)
    assert close(client, headers, "notogri").status_code == 400
    assert alive(client, headers)
    for _ in range(4):
        close(client, headers, "notogri")
    assert close(client, headers).status_code == 429           # guesses are limited as at sign-in
    assert store.by_phone(phone)


def test_a_closed_account_is_gone_at_once_but_the_row_stays(client):
    phone, uid, tokens, headers = new_user(client)
    stale = copy(store.by_id(uid))
    assert close(client, headers).json()["status"] == "CLOSED"
    assert not alive(client, headers)
    assert refresh(client, tokens["refresh_token"]).status_code == 401
    assert login(client, phone, PASSWORD).status_code == 401
    store.save_user(stale)
    store.open_session(uid, "sid", "jti")
    assert store.by_id(uid) is None and store.by_phone(phone) is None
    assert not store.close_account(uid, datetime.now(timezone.utc))
    if hasattr(store, "engine"):
        row, = raw_rows("users", f"WHERE id = '{uid}'")
        assert row["deleted_at"] and row["full_name"] and row["active_sid"] is None


def test_the_number_can_register_again_and_starts_from_zero(client):
    phone, uid, _, headers = new_user(client)
    store.start_question(uid, "t-1", datetime.now(timezone.utc))
    store.record_attempt(uid, "t-1", 40)
    close(client, headers)
    again = bearer(sign_up(client, phone, reg_code(client, phone)))
    assert client.get(ME, headers=again).json()["current_xp"] == 0
    assert store.by_phone(phone).id != uid
    assert close(client, again).status_code == 200             # and may close that one as well


def test_staff_accounts_cannot_be_closed_here(client, codes):
    assert close(client, portal(client)).status_code == 403
    client.post(WEB + "/request", json={"phone_number": "+998900000000"})
    assert codes == []


def fill(client, headers, uid):
    """One row of everything a candidate leaves behind."""
    now = datetime.now(timezone.utc)
    upload(client, headers)
    user = store.by_id(uid)
    user.onboarded, user.current_xp, user.full_name = True, 987654, f"Yopiq Hisob{uid[:6]}"
    store.save_user(user)
    request = store.create_request(uid)
    vacancy = store.list_vacancies()[0]["id"]
    application = Application(id=uuid.uuid4().hex, vacancy_id=vacancy, candidate_id=uid, resume_filename="cv.pdf",
                              resume_blob=encrypt_file(b"%PDF", uid), applied_at=now)
    assert store.add_application(application)
    store.start_question(uid, "t-1", now)
    store.record_attempt(uid, "t-1", 5)
    repo = f"egasi/{uid[:8]}"
    store.put_submission(Submission(user_id=uid, level_id="l1", github_url=f"https://github.com/{repo}", repo=repo,
                                    state="PASSED", submitted_at=now))
    store.put_report(QuestionReport(user_id=uid, question_id="t-1", reason="xato", created_at=now))
    store.add_reading(ReadingSession(user_id=uid, content_id="c", focused_sec=5, distractions=0, completed=True))
    return request.request_id, application.id, repo


def test_nobody_sees_a_closed_account(client):
    _, uid, _, headers = new_user(client)
    request_id, application_id, _ = fill(client, headers, uid)
    name = store.by_id(uid).full_name
    assert (name, 987659) in store.top_candidates(None, 10, "")
    close(client, headers)
    assert (name, 987659) not in store.top_candidates(None, 10, "")
    assert store.candidates_above(987650) == 0
    assert store.get_request(request_id) is None and store.get_application(application_id) is None
    assert uid not in {r.candidate_id for r in store.list_requests()} | {a.candidate_id for a in store.list_applications()}
    assert uid not in {s.user_id for s in store.all_submissions()} | {r.user_id for r in store.list_reports()}
    staff = portal(client)
    assert client.get("/api/v1/interviewer/requests", headers=staff).status_code == 200
    assert client.post(f"/api/v1/interviewer/requests/{request_id}/accept", headers=staff).status_code == 404


def test_personal_data_is_erased_after_the_promised_days(client):
    phone, uid, _, headers = new_user(client)
    _, other, _, _ = new_user(client)
    _, _, repo = fill(client, headers, uid)
    name = store.by_id(uid).full_name
    fraud._flag("DUPLICATE_REPO", 60, f"boshqa/repo: {name} avval topshirgan {repo} bilan aynan shu havola.",
                f"{other}:boshqa/repo", store.by_id(other))
    store.add_login_event(LoginEvent(phone_index=phone_index(phone), ip="1.2.3.4", success=False, user_id=None,
                                     channel="app"))
    close(client, headers)
    closed = datetime.now(timezone.utc)

    erasure.erase_due(closed + timedelta(days=erasure.KEEP_DAYS, hours=-1))
    assert store.get_resume(uid) is not None
    assert erasure.erase_due(closed + timedelta(days=erasure.KEEP_DAYS, minutes=1)) >= 1
    assert erasure.erase_due(closed + timedelta(days=erasure.KEEP_DAYS, minutes=1)) == 0

    long_ago = closed - timedelta(days=400)
    assert store.get_resume(uid) is None and store.submissions_of(uid) == [] and store.first_answer(uid, "t-1") is None
    assert store.readings_since(uid, long_ago) == [] and store.login_events_for(uid) == []
    assert store.login_events(long_ago, phone_index=phone_index(phone)) == []
    event, = store.fraud_events(long_ago, user_id=other, rule="DUPLICATE_REPO")
    assert name not in event.detail and "o'chirilgan hisob avval topshirgan" in event.detail
    assert store.by_id(other).full_name                       # the others are left alone
    own = [e for e in store.audit_log() if e.subject_id == uid]
    assert {e.action for e in own} >= {"ACCOUNT_CLOSE", "ACCOUNT_ERASE"}
    assert all(e.ip == "" for e in own if e.actor_id == uid)
    if hasattr(store, "engine"):
        row, = raw_rows("users", f"WHERE id = '{uid}'")
        assert (row["full_name"], row["password_hash"], bytes(row["phone_enc"]), row["expected_salary_enc"]) == ("", "", b"", None)
        for table, column in (("applications", "candidate_id"), ("interview_requests", "candidate_id"),
                              ("quiz_attempts", "user_id"), ("question_reports", "user_id")):
            assert raw_rows(table, f"WHERE {column} = '{uid}'") == []


def test_an_open_account_is_never_erased(client):
    _, uid, _, headers = new_user(client)
    store.erase_account(uid, datetime.now(timezone.utc))
    erasure.erase_due(datetime.now(timezone.utc) + timedelta(days=4000))
    assert alive(client, headers)


def test_the_change_log_names_no_one(client, admin):  # noqa: F811
    _, uid, _, headers = new_user(client)
    close(client, headers)
    row = next(r for r in client.get("/api/v1/admin/audit", headers=admin).json() if r["target"] == uid)
    assert row["actor"] == "o'chirilgan hisob" and row["new"] == "CLOSED"


# ----------------------------------- the web ---------------------------------
def test_closing_from_the_web_with_a_code(client, codes):
    phone, uid, _, headers = new_user(client)
    unknown = client.post(WEB + "/request", json={"phone_number": new_phone()})
    known = client.post(WEB + "/request", json={"phone_number": phone})
    assert known.json() == unknown.json() and [p for p, _ in codes] == [phone]
    code = codes[0][1]
    wrong = f"{(int(code) + 1) % 10 ** 6:06d}"
    assert client.post(WEB + "/confirm", json={"phone_number": phone, "code": wrong}).status_code == 400
    assert alive(client, headers)
    assert client.post(WEB + "/confirm", json={"phone_number": phone, "code": code}).status_code == 200
    assert not alive(client, headers) and store.by_id(uid) is None
    assert client.post(WEB + "/confirm", json={"phone_number": phone, "code": code}).status_code == 400


def test_a_code_for_another_purpose_does_not_close_the_account(client, codes):
    phone, _, _, headers = new_user(client)
    client.post("/api/v1/auth/password-reset/request", json={"phone_number": phone})
    assert client.post(WEB + "/confirm", json={"phone_number": phone, "code": codes[0][1]}).status_code == 400
    assert alive(client, headers)


@pytest.mark.parametrize("reason, answer", [("", 403), (fraud.TOKEN_THEFT, 200)])
def test_a_block_by_the_administrator_is_not_escaped(client, codes, reason, answer):
    phone, uid, _, _ = new_user(client)
    store.set_blocked(uid, True, reason)
    client.post(WEB + "/request", json={"phone_number": phone})
    assert client.post(WEB + "/confirm", json={"phone_number": phone, "code": codes[0][1]}).status_code == answer


def test_the_web_page_works_without_the_app_signature(client, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "require_app_signature", True)
    assert client.post(WEB + "/request", json={"phone_number": new_phone()}).status_code == 200
    assert client.post("/api/v1/auth/password-reset/request", json={"phone_number": new_phone()}).status_code != 200


def test_a_restart_does_not_bring_the_demo_candidate_back():
    from app.db.store import InMemoryStorage, seed_initial
    fresh = InMemoryStorage()
    fresh.close_account(fresh.by_phone("+998901234567").id, datetime.now(timezone.utc))
    seed_initial(fresh)
    assert fresh.by_phone("+998901234567") is None
