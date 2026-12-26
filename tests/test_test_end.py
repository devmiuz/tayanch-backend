"""Pillar 9 — a test that was left, interrupted by a call, covered by a window..."""
import uuid
from datetime import datetime, timezone

from app.config import settings
from app.db.store import store
from tests.test_fraud import admin, events  # noqa: F401 (admin is a fixture)
from tests.test_security import grade, register, start

QUIZ = ["q-auth-1", "q-auth-2", "q-auth-3"]


def end(client, auth, reason="LEFT_APP", place="QUIZ", ids=QUIZ, id_=None):
    return client.post("/api/v1/quiz/end", headers=auth, json={
        "id": id_ or uuid.uuid4().hex, "place": place, "reason": reason, "question_ids": ids})


def give(phone, xp, qid="t-old"):
    uid = store.by_phone(phone).id
    store.start_question(uid, qid, datetime.now(timezone.utc))
    store.record_attempt(uid, qid, xp)
    return uid


def total(phone):
    return store.by_phone(phone).current_xp


def test_breaking_the_rules_costs_only_this_test(client):
    phone, auth = register(client)
    give(phone, 100)
    assert grade(client, auth, QUIZ[0], opts="C")["new_total_xp"] == 112
    start(client, auth, QUIZ[1])
    assert end(client, auth).json() == {"xp_lost": 12, "new_total_xp": 100}
    for qid in QUIZ:                                        # answered, open and unseen ones alike
        assert grade(client, auth, qid, opts="C")["xp_earned"] == 0
    assert total(phone) == 100


def test_an_answer_on_its_way_earns_nothing_after_the_end(client):
    phone, auth = register(client)
    start(client, auth, QUIZ[0])
    end(client, auth)
    late = grade(client, auth, QUIZ[0], begin=False, opts="C")
    assert (late["is_correct"], late["xp_earned"], total(phone)) == (False, 0, 0)


def test_a_resent_report_counts_once(client):
    phone, auth = register(client)
    grade(client, auth, QUIZ[0], opts="C")
    id_ = uuid.uuid4().hex
    assert end(client, auth, id_=id_).json() == {"xp_lost": 12, "new_total_xp": 0}
    assert end(client, auth, id_=id_).json() == {"xp_lost": 0, "new_total_xp": 0}
    assert store.count_audit(store.by_phone(phone).id, "TEST_BROKEN", datetime(2020, 1, 1, tzinfo=timezone.utc)) == 1


def test_arena_and_flashcards_cost_nothing(client):
    phone, auth = register(client)
    give(phone, 5)
    for place in ("ARENA", "FLASHCARDS"):
        assert end(client, auth, place=place, ids=[]).json() == {"xp_lost": 0, "new_total_xp": 5}


def test_a_finished_test_opened_again_keeps_its_xp(client):
    phone, auth = register(client)
    grade(client, auth, QUIZ[0], opts="C")
    grade(client, auth, QUIZ[1], opts="A")
    before = total(phone)
    assert before >= 12
    start(client, auth, QUIZ[0])                            # a new sitting of the same test
    assert end(client, auth).json() == {"xp_lost": 0, "new_total_xp": before}


def test_quitting_only_closes_the_rest(client):
    phone, auth = register(client)
    grade(client, auth, QUIZ[0], opts="C")
    assert end(client, auth, "QUIT").json() == {"xp_lost": 0, "new_total_xp": 12}
    assert grade(client, auth, QUIZ[1], opts="A,B,C,D")["xp_earned"] == 0
    assert store.xp_by_question(store.by_phone(phone).id)[QUIZ[1]] == 0


def test_repeated_breaches_reach_the_administrator(client, admin):  # noqa: F811
    phone, auth = register(client)
    for i in range(settings.fraud_exam_exits):
        assert not events(phone, "TEST_EXITS")
        end(client, auth, "CALL")
    assert len(events(phone, "TEST_EXITS")) == 1
    row = client.get("/api/v1/admin/audit", headers=admin).json()[0]
    assert (row["action"], row["target"]) == ("Sinov qoidasi buzildi", "Test: telefonda gaplashildi")
    assert client.get("/api/v1/admin/fraud", headers=admin).status_code == 200


def test_bad_reports_are_refused(client):
    _, auth = register(client)
    assert end(client, auth, "SLEPT").status_code == 422
    assert end(client, auth, id_="x").status_code == 422
    assert end(client, auth, ids=["q"] * 61).status_code == 422
    assert end(client, {}).status_code == 401
    assert end(client, auth, ids=["yoq", "q-battle-1"]).json()["xp_lost"] == 0
