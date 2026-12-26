"""1v1 Arena engine. The server runs the whole battle: it pairs two candidates,
sends each question only when its round opens, times and grades the answers, keeps
the score and declares the winner. A client can only ever say which option it chose.

Frames. The first message on a socket is a plain {"type": "hello", "session": id}.
Everything after it, in both directions, is {"seq", "payload", "sig"}: `payload` is
a JSON string and `sig` its HMAC bound to that session id and seq (ws_security).

  server → client  waiting | no_opponent | matched | round | round_result | end
  client → server  answer {round, option} | alive      (option null = no answer)

State lives in this process, so the API must run with a single worker. The client
sends `alive` every 2 s; a socket silent for IDLE_SEC has lost its network and is
treated exactly like one that closed.
"""
from __future__ import annotations

import asyncio
import json
import logging
import random
import uuid
from typing import Optional

from fastapi import WebSocket

from app.db import seed
from app.db.store import store
from app.security import ws_security

WAIT_SEC = 60          # how long to look for an opponent
GRACE_SEC = 2          # network jitter added to each question's duration
PAUSE_SEC = 3          # time to read the round result
IDLE_SEC = 8           # silence after which a player counts as disconnected
SEND_TIMEOUT_SEC = 5   # a peer that cannot take a frame must not stall the battle

CLOSE_REPLACED = 4409  # the same user is already waiting or fighting elsewhere


log = logging.getLogger("tayanch")


def short_name(full_name: str) -> str:
    """'Jasur Abdullaev' → 'Jasur A.' — strangers never see the full name."""
    parts = full_name.split()
    return " ".join([parts[0], *(f"{p[0]}." for p in parts[1:2])]) if parts else "Nomzod"


class Player:
    def __init__(self, ws: WebSocket, user_id: str, name: str, level: str) -> None:
        self.ws, self.user_id, self.name, self.level = ws, user_id, name, level
        self.session = uuid.uuid4().hex
        self.sent_seq = 0
        self.seen_seq = 0
        self.battle: Optional[Battle] = None
        self.wait_task: Optional[asyncio.Task] = None
        self.score = 0
        self.correct_sec = 0.0       # total time of correct answers, breaks ties
        self.answered = False        # in the current round
        self.correct = False

    async def _raw(self, text: str) -> None:
        try:
            await asyncio.wait_for(self.ws.send_text(text), SEND_TIMEOUT_SEC)
        except Exception:            # gone or stalled: its reader reports the disconnect
            pass

    async def hello(self) -> None:
        await self._raw(json.dumps({"type": "hello", "session": self.session}))

    async def send(self, type_: str, **data) -> None:
        self.sent_seq += 1
        seq, payload = self.sent_seq, json.dumps({"type": type_, **data}, ensure_ascii=False)
        await self._raw(json.dumps({"seq": seq, "payload": payload,
                                    "sig": ws_security.sign_frame(self.session, seq, payload)}, ensure_ascii=False))

    async def close(self, code: int = 1000) -> None:
        try:
            await self.ws.close(code=code)
        except Exception:            # already closed
            pass

    def open_frame(self, raw: str) -> Optional[dict]:
        """Verify and unpack a client frame; None if forged, replayed or malformed."""
        try:
            frame = json.loads(raw)
            seq, payload, sig = int(frame["seq"]), str(frame["payload"]), str(frame["sig"])
            if not ws_security.verify_frame(self.session, seq, payload, sig) or seq <= self.seen_seq:
                return None
            self.seen_seq = seq
            msg = json.loads(payload)
            return msg if isinstance(msg, dict) else None
        except (ValueError, KeyError, TypeError):
            return None


class Battle:
    def __init__(self, a: Player, b: Player) -> None:
        self.players = (a, b)
        a.battle = b.battle = self
        questions = seed.CONTENT["battle-deck"]["questions"]
        self.questions = random.sample(questions, len(questions))
        self.round = -1              # index of the open round, -1 between rounds
        self.opened_at = 0.0
        self.all_answered = asyncio.Event()
        self.over = False
        self.task = asyncio.create_task(self._run())

    def other(self, p: Player) -> Player:
        return self.players[1] if p is self.players[0] else self.players[0]

    async def _each(self, make) -> None:
        await asyncio.gather(*(make(p) for p in self.players))

    async def _run(self) -> None:
        total = len(self.questions)
        await self._each(lambda p: p.send("matched", total=total, opponent={
            "name": self.other(p).name, "level": self.other(p).level}))
        for i, q in enumerate(self.questions):
            for p in self.players:
                p.answered = p.correct = False
            self.all_answered.clear()
            self.round, self.opened_at = i, asyncio.get_running_loop().time()
            await self._each(lambda p: p.send("round", index=i, question=q))
            try:
                await asyncio.wait_for(self.all_answered.wait(), q["duration_sec"] + GRACE_SEC)
            except asyncio.TimeoutError:
                pass                 # whoever is silent simply scores nothing
            self.round = -1
            await self._each(lambda p: p.send(
                "round_result", index=i, you_correct=p.correct, opponent_correct=self.other(p).correct,
                your_score=p.score, opponent_score=self.other(p).score))
            await asyncio.sleep(PAUSE_SEC)
        await self._finish()

    def answer(self, p: Player, round_: object, option: object) -> None:
        """First answer of the open round only; anything late or repeated is ignored."""
        if self.over or self.round < 0 or round_ != self.round or p.answered:
            return
        p.answered = True
        if {option} == seed.ANSWER_KEY[self.questions[self.round]["id"]][0]:
            p.correct = True
            p.score += 1
            p.correct_sec += asyncio.get_running_loop().time() - self.opened_at
        if all(x.answered for x in self.players):
            self.all_answered.set()

    async def _finish(self) -> None:
        self.over = True
        a, b = self.players
        reason, winner = "score", None
        if a.score != b.score:
            winner = a if a.score > b.score else b
        elif a.correct_sec != b.correct_sec:
            reason, winner = "speed", a if a.correct_sec < b.correct_sec else b
        if winner is not None:
            await self._record_win(winner)
        await self._each(lambda p: self._send_end(p, winner, reason))

    @staticmethod
    async def _record_win(p: Player) -> None:
        """For the badge in the profile; a database error must not spoil the end of a battle."""
        try:
            await asyncio.to_thread(store.add_arena_win, p.user_id)
        except Exception:
            log.exception("The Arena win was not saved")

    async def _send_end(self, p: Player, winner: Optional[Player], reason: str) -> None:
        o = self.other(p)
        await p.send("end", winner="DRAW" if winner is None else "YOU" if winner is p else "OPPONENT", reason=reason,
                     your_score=p.score, opponent_score=o.score,
                     time_diff_sec=round(abs(p.correct_sec - o.correct_sec), 1))
        await p.close()

    async def leave(self, p: Player) -> None:
        """A player disconnected: the one who stayed wins on the spot."""
        if self.over:
            return
        self.over = True
        self.task.cancel()
        stayed = self.other(p)
        await self._record_win(stayed)
        await self._send_end(stayed, stayed, "forfeit")


class Lobby:
    """Pairs candidates in arrival order. No await happens between reading and
    changing the state, so the single event loop needs no lock."""

    def __init__(self) -> None:
        self._waiting: Optional[Player] = None
        self._online: dict[str, Player] = {}      # user_id -> waiting or fighting player

    async def join(self, p: Player) -> bool:
        if p.user_id in self._online:             # nobody plays against themselves
            return False
        self._online[p.user_id] = p
        rival, self._waiting = self._waiting, None
        if rival is not None:
            rival.wait_task.cancel()
            Battle(rival, p)
        else:
            self._waiting = p
            p.wait_task = asyncio.create_task(self._give_up(p))
            await p.send("waiting")
        return True

    async def _give_up(self, p: Player) -> None:
        await asyncio.sleep(WAIT_SEC)
        if self._waiting is p:
            self._waiting = None
            await p.send("no_opponent")
            await p.close()

    async def leave(self, p: Player) -> None:
        if self._online.get(p.user_id) is p:
            del self._online[p.user_id]
        if self._waiting is p:
            self._waiting = None
        if p.wait_task is not None:
            p.wait_task.cancel()
        if p.battle is not None:
            await p.battle.leave(p)


lobby = Lobby()
