"""FastAPI auth dependencies. Auth is enforced on every /api/v1 route (the
'going-live' posture chosen for this build).

Identity always comes from the verified token, never from a URL parameter or
request body — that is IDOR-safe identity (Pillar 10). The access token also
carries the session id, which must match the user's single active session
(Pillar 15): a second login elsewhere rotates `active_sid` and instantly
invalidates every token minted for the old device.
"""
from __future__ import annotations

from typing import Optional

import jwt
from fastapi import Depends, Header, HTTPException, Request, status

from app.db.store import User, store
from app.security import device_proof, fraud, jwt_handler

_UNAUTH = HTTPException(status.HTTP_401_UNAUTHORIZED, "Avtorizatsiya talab qilinadi",
                        headers={"WWW-Authenticate": "Bearer"})

BLOCKED = "Hisobingiz bloklangan. Qo'llab-quvvatlash xizmatiga murojaat qiling"
LOCKED = ("Hisobingizga boshqa qurilmadan ruxsatsiz kirishga urinildi, shuning uchun u bloklandi. "
          "Blokdan chiqarish uchun parolni tiklang")


def blocked_message(user: User) -> str:
    return LOCKED if user.block_reason == fraud.TOKEN_THEFT else BLOCKED


def _bearer(authorization: Optional[str]) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise _UNAUTH
    return authorization[7:]


def current_user(request: Request, authorization: Optional[str] = Header(default=None)) -> User:
    token = _bearer(authorization)
    try:
        claims = jwt_handler.decode(token, expected_typ="access")
    except jwt.ExpiredSignatureError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Token muddati tugagan",
                            headers={"WWW-Authenticate": "Bearer"})
    except jwt.InvalidTokenError:
        raise _UNAUTH

    user = store.by_id(claims.get("sub", ""))
    if user is None:
        raise _UNAUTH
    if user.blocked:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, blocked_message(user))
    # Single-session concurrency: the token's sid must be the live one.
    if user.active_sid is None or claims.get("sid") != user.active_sid:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED,
                            "Sessiya boshqa qurilmada ochilgan",
                            headers={"WWW-Authenticate": "Bearer"})
    if not device_proof.is_owner(request, claims):          # Pillar 26
        fraud.token_stolen(user, request)
        raise _UNAUTH
    return user


def require_candidate(user: User = Depends(current_user)) -> User:
    if user.role != "CANDIDATE":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Faqat nomzodlar uchun")
    return user


def require_interviewer(user: User = Depends(current_user)) -> User:
    if user.role != "INTERVIEWER":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Faqat tekshiruvchilar uchun")
    return user


def require_admin(user: User = Depends(current_user)) -> User:
    if user.role != "ADMIN":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Faqat administrator uchun")
    return user
