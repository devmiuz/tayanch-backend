"""Pillar 28 — closing an account, from the app or from the web.

The app asks for the password once more, so a phone left unlocked is not enough. The
web page exists because Google Play wants a way that works without the app: it proves
the owner with a one-time code instead. Only candidates close their own account; the
interviewers and the administrator are staff.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status

from app.db.store import User, store
from app.models.schemas import AccountCloseConfirm, AccountCloseRequest, PhoneRequest, SimpleStatusResponse
from app.routers import auth
from app.security import audit, fraud
from app.security.deps import BLOCKED, require_candidate
from app.security.field_crypto import phone_index
from app.security.passwords import verify_password
from app.services.erasure import KEEP_DAYS

router = APIRouter(prefix="/api/v1", tags=["account"])


def _close(user: User, request: Request) -> SimpleStatusResponse:
    if store.close_account(user.id, datetime.now(timezone.utc)):
        audit.record_change(request, user, "ACCOUNT_CLOSE", user.id, user.id, "ACTIVE", "CLOSED")
    return SimpleStatusResponse(
        status="CLOSED", message=f"Hisob o'chirildi. Shaxsiy ma'lumotlar {KEEP_DAYS} kun ichida butunlay yo'q qilinadi")


@router.post("/users/me/close", response_model=SimpleStatusResponse)
def close(req: AccountCloseRequest, request: Request, user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    audit.ensure_not_locked(user.phone)                          # Pillar 23: guesses count as sign-ins do
    # 400, not 401: the session is fine, only the password is not.
    wrong = HTTPException(status.HTTP_400_BAD_REQUEST, "Parol noto'g'ri")
    try:
        password = auth._plain_password(req.password, req.enc)   # Pillar 7
    except HTTPException:
        raise wrong
    if not verify_password(password, user.password_hash):
        audit.record_login(request, user.phone, False, "app", user.id, "close_password")
        raise wrong
    return _close(user, request)


# --------------------------------- from the web ---------------------------------
@router.post("/account-deletion/request", response_model=SimpleStatusResponse)
def request_code(req: PhoneRequest, request: Request, later: BackgroundTasks) -> SimpleStatusResponse:
    phone = auth._valid_phone(req.phone_number)
    user = store.by_phone(phone)
    auth._issue_code(request, later, phone, "delete", user, usable=user is not None and user.role == "CANDIDATE")
    return auth._RESET_SENT                        # identical answer either way (no enumeration)


@router.post("/account-deletion/confirm", response_model=SimpleStatusResponse)
def confirm(req: AccountCloseConfirm, request: Request) -> SimpleStatusResponse:
    phone = req.phone_number.strip()
    auth._check_code(phone, req.code, "delete")
    user = store.by_phone(phone)
    if user is None or user.role != "CANDIDATE":   # closed while the code was on its way
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Kod noto'g'ri")
    # Whom the administrator blocked could otherwise register the number anew and go on.
    if user.blocked and user.block_reason != fraud.TOKEN_THEFT:
        raise HTTPException(status.HTTP_403_FORBIDDEN, BLOCKED)
    store.delete_reset(phone_index(phone))         # single use
    return _close(user, request)
