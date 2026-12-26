"""1v1 Arena: two real sockets against the server-run battle."""
import json
import time
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.db import seed
from app.db.store import store
from app.main import app
from app.security import ws_security
from app.services import battle
from tests.test_security import INTERVIEWER, bearer, login, register

WS = "/api/v1/arena/ws"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(battle, "PAUSE_SEC", 0)
    with TestClient(app) as c:          # one event loop shared by both sockets
        yield c


met = []


def fighter(client, xp=600):
    phone, auth = register(client)
    met.append(phone)
    user = store.by_phone(phone)
    user.current_xp = xp
    store.save_user(user)
    return auth


class Peer:
    """A well-behaved client: verifies what it receives, signs what it sends."""

    def __init__(self, ws):
        self.ws, self.seq, self.seen = ws, 0, 0
        self.session = ws.receive_json()["session"]

    def get(self, type_):
        f = self.ws.receive_json()
        assert f["sig"] == ws_security.sign_frame(self.session, f["seq"], f["payload"])
        assert f["seq"] == self.seen + 1
        self.seen = f["seq"]
        msg = json.loads(f["payload"])
        assert msg["type"] == type_, msg
        return msg

    def frame(self, **msg):
        self.seq += 1
        payload = json.dumps(msg)
        return {"seq": self.seq, "payload": payload, "sig": ws_security.sign_frame(self.session, self.seq, payload)}

    def answer(self, round_, option):
        self.ws.send_json(self.frame(type="answer", round=round_, option=option))


@contextmanager
def match(client):
    with client.websocket_connect(WS, headers=fighter(client)) as w1:
        a = Peer(w1)
        a.get("waiting")
        with client.websocket_connect(WS, headers=fighter(client)) as w2:
            b = Peer(w2)
            assert a.get("matched")["opponent"]["name"] == b.get("matched")["opponent"]["name"] == "Sinov N."
            yield a, b


def right(q):
    return next(iter(seed.ANSWER_KEY[q["id"]][0]))


def wrong(q):
    return next(o["id"] for o in q["options"] if o["id"] != right(q))


def play(a, b, choose_a, choose_b):
    for i in range(5):
        qa, qb = a.get("round"), b.get("round")
        assert qa == qb and qa["index"] == i and "correct" not in json.dumps(qa)
        a.answer(i, choose_a(qa["question"]))
        b.answer(i, choose_b(qb["question"]))
        ra, rb = a.get("round_result"), b.get("round_result")
        assert (ra["you_correct"], ra["opponent_correct"]) == (rb["opponent_correct"], rb["you_correct"])
    return a.get("end"), b.get("end")


def refused(client, headers):
    with pytest.raises(WebSocketDisconnect) as e:
        with client.websocket_connect(WS, headers=headers):
            pass
    return e.value.code


def wins():
    return {p: store.by_phone(p).arena_wins for p in met}


def test_better_score_wins(client):
    before = sum(wins().values())
    with match(client) as (a, b):
        ea, eb = play(a, b, right, wrong)
    assert sum(wins().values()) - before == 1
    assert (ea["winner"], ea["reason"], ea["your_score"], ea["opponent_score"]) == ("YOU", "score", 5, 0)
    assert (eb["winner"], eb["your_score"], eb["opponent_score"]) == ("OPPONENT", 0, 5)


def test_equal_score_is_decided_by_speed(client):
    with match(client) as (a, b):
        ea, eb = play(a, b, right, right)      # a always answers first
    assert (ea["winner"], eb["winner"], ea["reason"]) == ("YOU", "OPPONENT", "speed")


def test_nobody_scores_is_a_draw(client):
    with match(client) as (a, b):
        ea, eb = play(a, b, wrong, lambda q: None)
    assert (ea["winner"], eb["winner"]) == ("DRAW", "DRAW")


def test_only_the_first_answer_of_the_open_round_counts(client):
    with match(client) as (a, b):
        q = a.get("round")["question"]
        a.answer(3, right(q))                   # another round
        a.answer(0, wrong(q))
        a.answer(0, right(q))                   # changed my mind
        b.answer(0, wrong(q))
        assert a.get("round_result")["your_score"] == 0


def test_silence_loses_the_round(client, monkeypatch):
    monkeypatch.setattr(battle, "GRACE_SEC", -14.7)      # 15 s question → 0.3 s
    with match(client) as (a, b):
        a.answer(0, right(a.get("round")["question"]))
        res = a.get("round_result")
    assert (res["you_correct"], res["opponent_correct"]) == (True, False)


def test_forged_and_replayed_frames_are_dropped(client):
    with match(client) as (a, b):
        q = a.get("round")["question"]
        good = a.frame(type="answer", round=0, option=wrong(q))
        a.ws.send_json({**good, "payload": good["payload"].replace(wrong(q), right(q))})   # forged
        a.ws.send_json({"seq": 1})                                                         # malformed
        a.ws.send_json(good)
        b.answer(0, right(q))
        assert a.get("round_result")["your_score"] == 0
        a.get("round")
        a.ws.send_json(good)                                                               # replayed
        a.answer(1, None)


def test_frames_of_the_opponent_cannot_be_reused(client):
    with match(client) as (a, b):
        q = a.get("round")["question"]
        a.ws.send_json(b.frame(type="answer", round=0, option=right(q)))    # signed for another session
        a.answer(0, wrong(q))
        b.answer(0, wrong(q))
        assert a.get("round_result")["your_score"] == 0


def test_leaving_gives_the_opponent_a_technical_win(client):
    with match(client) as (a, b):
        b.get("round")
        b.ws.close()
        a.get("round")
        end = a.get("end")
    assert (end["winner"], end["reason"]) == ("YOU", "forfeit")


def test_no_opponent_found(client, monkeypatch):
    monkeypatch.setattr(battle, "WAIT_SEC", 0.2)
    with client.websocket_connect(WS, headers=fighter(client)) as ws:
        a = Peer(ws)
        a.get("waiting")
        a.get("no_opponent")


def test_a_user_cannot_fight_themselves(client):
    auth = fighter(client)
    with client.websocket_connect(WS, headers=auth) as w1:
        Peer(w1).get("waiting")
        with client.websocket_connect(WS, headers=auth) as w2:
            assert w2.receive_json()["type"] == "hello"
            with pytest.raises(WebSocketDisconnect) as e:
                w2.receive_json()
            assert e.value.code == battle.CLOSE_REPLACED


def test_a_player_who_stops_waiting_is_not_matched(client):
    with client.websocket_connect(WS, headers=fighter(client)) as ws:
        Peer(ws).get("waiting")
    with match(client):                                   # pairs two others, not the one who left
        pass


def test_handshake_refusals(client):
    good = fighter(client)
    assert refused(client, {}) == 4401
    assert refused(client, {"Authorization": "Bearer x"}) == 4401
    assert refused(client, {**good, "Origin": "https://evil.example"}) == 4403
    assert refused(client, fighter(client, xp=499)) == 4403
    interviewer = bearer(client.post("/api/v1/interviewer/login", json={
        "phone_number": INTERVIEWER[0], "password": INTERVIEWER[1]}))
    assert refused(client, interviewer) == 4403
    phone, old = register(client)
    login(client, phone, "Kuchli-Parol-2026!")            # a second login ends the first session
    assert refused(client, old) == 4401


def test_entry_check(client):
    assert client.post("/api/v1/arena/find", headers=fighter(client)).status_code == 200
    assert client.post("/api/v1/arena/find", headers=fighter(client, xp=499)).status_code == 403


def test_a_silent_connection_loses_while_a_live_one_stays(client, monkeypatch):
    monkeypatch.setattr(battle, "IDLE_SEC", 0.6)
    with match(client) as (a, b):
        a.get("round")
        for _ in range(5):                                # b says nothing, not even "alive"
            time.sleep(0.2)
            a.ws.send_json(a.frame(type="alive"))
        end = a.get("end")
    assert (end["winner"], end["reason"]) == ("YOU", "forfeit")
