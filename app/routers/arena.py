"""1v1 Arena — opponent matchmaking, the shared battle deck, and the real-time
battle WebSocket.

The WebSocket implements the requirements' "WebSocket security masterclass"
(>4 principles):
  1. Handshake auth   — a valid access JWT in the query string, verified BEFORE
                        accept(); anonymous sockets are refused.
  2. Origin check     — foreign origins are rejected (ws_security.origin_allowed).
  3. Room access      — a socket is only ever joined to the battle it was paired
                        into; it cannot address another room.
  4. Per-frame HMAC   — every score frame is HMAC-SHA256 signed; a forged frame
                        fails verify_frame and is dropped.
  5. Replay defense   — a strictly increasing per-sender seq rejects duplicated
                        or out-of-order frames.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from typing import Optional

import jwt
from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect, status

from app.db.store import User, store
from app.models.schemas import ContentDetailDto, OpponentDto
from app.security import jwt_handler, ws_security
from app.security.deps import require_candidate
from app.db import seed

router = APIRouter(prefix="/api/v1/arena", tags=["arena"])

ARENA_MIN_XP = 500


@router.post("/find", response_model=OpponentDto)
def find_opponent(user: User = Depends(require_candidate)) -> OpponentDto:
    if user.current_xp < ARENA_MIN_XP:
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            f"Arena uchun kamida {ARENA_MIN_XP} XP kerak")
    return OpponentDto(name="Timur B.", level="Middle", rank=2)


@router.get("/deck", response_model=ContentDetailDto)
def battle_deck(_: User = Depends(require_candidate)) -> ContentDetailDto:
    return ContentDetailDto(**seed.CONTENT["battle-deck"])


# ------------------------------- WebSocket -----------------------------------
class _BattleManager:
    """Pairs the first two authenticated sockets into a battle room and relays
    signed score frames between them."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._waiting: Optional[tuple[WebSocket, str]] = None
        # battle_id -> {"players": {uid: ws}, "seq": {uid: int}}
        self._rooms: dict[str, dict] = {}
        self._ws_room: dict[int, str] = {}  # id(ws) -> battle_id

    async def join(self, ws: WebSocket, uid: str) -> tuple[str, bool]:
        async with self._lock:
            if self._waiting is None or self._waiting[1] == uid:
                self._waiting = (ws, uid)
                return "", False  # waiting for an opponent
            peer_ws, peer_uid = self._waiting
            self._waiting = None
            battle_id = f"battle-{uuid.uuid4().hex[:8]}"
            self._rooms[battle_id] = {
                "players": {uid: ws, peer_uid: peer_ws},
                "seq": {uid: 0, peer_uid: 0},
            }
            self._ws_room[id(ws)] = battle_id
            self._ws_room[id(peer_ws)] = battle_id
            # Notify the already-waiting peer that it now has an opponent.
            await peer_ws.send_text(json.dumps({"type": "matched", "battle_id": battle_id}))
            return battle_id, True

    def room_of(self, ws: WebSocket) -> Optional[str]:
        return self._ws_room.get(id(ws))

    def room(self, battle_id: str) -> Optional[dict]:
        return self._rooms.get(battle_id)

    async def relay_score(self, battle_id: str, sender_uid: str, seq: int, payload: str) -> bool:
        room = self._rooms.get(battle_id)
        if room is None or sender_uid not in room["players"]:
            return False
        if seq <= room["seq"][sender_uid]:        # replay / out-of-order
            return False
        room["seq"][sender_uid] = seq
        for uid, peer in room["players"].items():
            if uid == sender_uid:
                continue
            out_seq = room["seq"][uid] + 0
            frame = {
                "type": "opponent_score",
                "seq": out_seq,
                "payload": payload,
                "sig": ws_security.sign_frame(battle_id, out_seq, payload),
            }
            await peer.send_text(json.dumps(frame))
        return True

    def drop(self, ws: WebSocket) -> None:
        if self._waiting and self._waiting[0] is ws:
            self._waiting = None
        battle_id = self._ws_room.pop(id(ws), None)
        if battle_id and battle_id in self._rooms:
            room = self._rooms[battle_id]
            room["players"] = {u: w for u, w in room["players"].items() if w is not ws}
            if not room["players"]:
                self._rooms.pop(battle_id, None)


_manager = _BattleManager()


@router.websocket("/ws")
async def battle_ws(ws: WebSocket) -> None:
    # Principle 1 — handshake auth: verify the JWT BEFORE accepting the socket.
    token = ws.query_params.get("token", "")
    try:
        claims = jwt_handler.decode(token, expected_typ="access")
    except jwt.InvalidTokenError:
        await ws.close(code=4401)  # policy violation: bad/no token
        return
    uid = claims.get("sub", "")
    user_obj = store.by_id(uid)
    if user_obj is None or claims.get("sid") != user_obj.active_sid:
        await ws.close(code=4401)
        return
    # Principle 2 — origin check.
    if not ws_security.origin_allowed(ws.headers.get("origin")):
        await ws.close(code=4403)
        return

    await ws.accept()
    battle_id, paired = await _manager.join(ws, uid)
    await ws.send_text(json.dumps({"type": "matched" if paired else "waiting", "battle_id": battle_id}))

    try:
        while True:
            raw = await ws.receive_text()
            msg = json.loads(raw)
            room_id = _manager.room_of(ws)          # Principle 3 — bound room only
            if not room_id:
                await ws.send_text(json.dumps({"type": "error", "reason": "no_room"}))
                continue
            seq = int(msg.get("seq", 0))
            payload = str(msg.get("payload", ""))
            sig = str(msg.get("sig", ""))
            # Principle 4 — per-frame HMAC verification.
            if not ws_security.verify_frame(room_id, seq, payload, sig):
                await ws.send_text(json.dumps({"type": "error", "reason": "bad_signature"}))
                continue
            # Principle 5 — replay/order enforced inside relay_score.
            if not await _manager.relay_score(room_id, uid, seq, payload):
                await ws.send_text(json.dumps({"type": "error", "reason": "stale_frame"}))
    except WebSocketDisconnect:
        pass
    finally:
        _manager.drop(ws)
