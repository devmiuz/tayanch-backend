"""1v1 Arena — the entry check and the battle WebSocket (engine: services/battle.py).

The WebSocket implements the requirements' "WebSocket security masterclass"
(>4 principles):
  1. Handshake auth   — a valid access JWT of the live session in the Authorization
                        header, verified BEFORE accept(); never in the URL, where it
                        would end up in access logs.
  2. Origin check     — foreign origins are rejected (ws_security.origin_allowed).
  3. Room access      — a socket only ever acts in the battle it was paired into; it
                        cannot name another one.
  4. Per-frame HMAC   — every frame is HMAC-SHA256 signed for this connection; a
                        forged frame is dropped.
  5. Replay defense   — a strictly increasing seq rejects duplicated or out-of-order
                        frames.
On top of these the client never reports a score: the server grades and times.
"""
from __future__ import annotations

import asyncio

import jwt
from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect, status
from fastapi.concurrency import run_in_threadpool
from starlette.websockets import WebSocketState

from app.db.store import User, store
from app.models.schemas import SimpleStatusResponse
from app.security import device_proof, fraud, jwt_handler, ws_security
from app.security.deps import require_candidate
from app.services import battle

router = APIRouter(prefix="/api/v1/arena", tags=["arena"])

ARENA_MIN_XP = 500
MAX_BAD_FRAMES = 5


@router.post("/find", response_model=SimpleStatusResponse)
def check_entry(user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    """Called right before the socket opens: explains a refusal in plain words and
    lets the client rotate an expired access token first."""
    if user.current_xp < ARENA_MIN_XP:
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            f"Arena uchun kamida {ARENA_MIN_XP} XP kerak")
    return SimpleStatusResponse(status="READY", message="Arenaga ulanishingiz mumkin")


def _refusal(ws: WebSocket, user: User | None, sid: str | None) -> int:
    """Close code for a socket that may not enter, 0 when it may."""
    if user is None or user.blocked or user.active_sid is None or sid != user.active_sid:
        return 4401
    if not ws_security.origin_allowed(ws.headers.get("origin")):
        return 4403
    if user.role != "CANDIDATE" or user.current_xp < ARENA_MIN_XP:
        return 4403
    return 0


@router.websocket("/ws")
async def battle_ws(ws: WebSocket) -> None:
    # Principles 1 and 2 — verified BEFORE accepting the socket.
    scheme, _, token = ws.headers.get("authorization", "").partition(" ")
    try:
        claims = jwt_handler.decode(token if scheme == "Bearer" else "", expected_typ="access")
    except jwt.InvalidTokenError:
        await ws.close(code=4401)
        return
    user = await run_in_threadpool(store.by_id, claims.get("sub", ""))
    if code := _refusal(ws, user, claims.get("sid")):
        await ws.close(code=code)
        return
    try:
        owner = device_proof.is_owner(ws, claims)               # Pillar 26
    except HTTPException:
        await ws.close(code=4403)
        return
    if not owner:
        await run_in_threadpool(fraud.token_stolen, user, ws)
        await ws.close(code=4401)
        return

    await ws.accept()
    player = battle.Player(ws, user.id, battle.short_name(user.full_name), user.level)
    await player.hello()
    try:
        if not await battle.lobby.join(player):
            await player.close(battle.CLOSE_REPLACED)
            return
        bad = 0
        # The battle closes the socket itself; a frame still in flight must not reopen the loop.
        while bad < MAX_BAD_FRAMES and ws.application_state is WebSocketState.CONNECTED:
            msg = player.open_frame(                             # Principles 4 and 5
                await asyncio.wait_for(ws.receive_text(), battle.IDLE_SEC))
            if msg is None:
                bad += 1
            elif msg.get("type") == "answer" and player.battle is not None:   # Principle 3
                option = msg.get("option")
                player.battle.answer(player, msg.get("round"), option if isinstance(option, str) else None)
        await player.close(4400)
    except (WebSocketDisconnect, asyncio.TimeoutError, KeyError):  # gone, silent, binary frame
        pass
    finally:
        await battle.lobby.leave(player)
