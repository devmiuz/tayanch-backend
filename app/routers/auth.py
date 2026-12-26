"""Auth routes — registration, login, and refresh-token rotation.

Pillars exercised here: 14 (Argon2id), 16 (dual-token + rotation),
15 (single active session), 21 (password entropy + breach gate),
7 (RSA-OAEP password decryption), 1 (name sanitization).

TLS protects the wire; the password field is *additionally* RSA-sealed by the
client (Pillar 7) and opened by `_plain_password` at the top of each handler,
before it ever touches Argon2id.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request, status

from app.config import settings
from app.db.store import store
from app.models.schemas import (
    AuthResponse, LoginRequest, LogoutRequest, PasswordResetConfirm, PhoneRequest,
    PublicKeyResponse, RefreshRequest, RegisterRequest, SimpleStatusResponse,
)
from app.security import audit, crypto_transit, fraud, jwt_handler, otp
from app.security.deps import BLOCKED
from app.security.field_crypto import phone_index
from app.services.sms import send_sms
from app.security.breach import breach_count
from app.security.passwords import hash_password, password_strength, verify_password
from app.security.sanitizer import sanitize_text

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

_BAD_CREDS = HTTPException(status.HTTP_401_UNAUTHORIZED, "Telefon yoki parol noto'g'ri")


def _plain_password(password: str, enc: str | None) -> str:
    """Pillar 7 — unseal the password if the client RSA-encrypted it. A decrypt
    failure collapses to the generic credentials error (no padding-oracle hint)."""
    if not enc:
        return password
    if enc != "rsa-oaep-sha256":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Qo'llab-quvvatlanmaydigan shifrlash")
    try:
        return crypto_transit.decrypt_password(password)
    except ValueError:
        raise _BAD_CREDS


@router.get("/public-key", response_model=PublicKeyResponse)
def public_key() -> PublicKeyResponse:
    """Pillar 7 — the client fetches and caches this to seal the password field."""
    return PublicKeyResponse(public_key=crypto_transit.public_key_pem(), key_id=crypto_transit.key_id())


def _login_user(user) -> AuthResponse:
    """Open a fresh single session (rotating any existing one) and mint tokens."""
    sid = jwt_handler.new_session_id()
    user.active_sid = sid                       # Pillar 15: invalidates other device
    access = jwt_handler.issue_access(user.id, user.role, sid)
    refresh, jti = jwt_handler.issue_refresh(user.id, sid)
    user.refresh_jti = jti
    store.save_user(user)
    return AuthResponse(access_token=access, refresh_token=refresh,
                        session_id=sid, onboarded=user.onboarded)


# --------------------------------- SMS codes ---------------------------------
def _valid_phone(raw: str) -> str:
    phone = raw.strip()
    if len([c for c in phone if c.isdigit()]) < 12:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Telefon raqami noto'g'ri")
    return phone


def _send_code(request: Request, phone: str, purpose: str, user, usable: bool, sms: "str | None") -> None:
    """Issue a code within the limits per number and per address. `sms` is the text,
    with {code} in it, or None when nothing may be sent."""
    rec = store.get_reset(phone_index(phone))
    window = datetime.now(timezone.utc) - timedelta(minutes=settings.otp_send_window_min)
    asked = [e for e in store.login_events(window, ip=audit.client_ip(request), success=False)
             if e.reason in ("reset_requested", "code_requested")]
    if not otp.may_send(rec) or len(asked) >= settings.otp_max_sends_per_ip:      # SMS flooding / cost abuse
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            "Juda ko'p so'rov. Birozdan keyin qayta urinib ko'ring")
    rec, code = otp.issue(rec, phone, purpose, usable)
    store.put_reset(rec)
    if sms:
        send_sms(phone, sms.format(code=code))
    audit.record_login(request, phone, False, purpose, user.id if user else None,
                       "reset_requested" if purpose == "reset" else "code_requested")


def _check_code(phone: str, code: str, purpose: str) -> None:
    """Raises unless the code is right. A right code stays valid until it is deleted."""
    idx = phone_index(phone)
    rec = store.get_reset(idx)
    verdict = otp.check(rec, phone, code, purpose)
    if verdict == "locked":
        store.delete_reset(idx)                    # code burned after too many guesses
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Urinishlar tugadi, yangi kod so'rang")
    if rec is not None:
        store.put_reset(rec)                       # persist the attempt counter
    if verdict == "expired":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Kod muddati tugagan, yangisini so'rang")
    if verdict != "ok":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Kod noto'g'ri")


@router.post("/register/code", response_model=SimpleStatusResponse)
def register_code(req: PhoneRequest, request: Request) -> SimpleStatusResponse:
    """Step 1 of registration. The answer is the same for a number that already has an
    account; its owner learns that from the SMS instead of a code."""
    phone = _valid_phone(req.phone_number)
    owner = store.by_phone(phone)
    _send_code(request, phone, "register", owner, usable=owner is None, sms=(
        "Tayanch: ro'yxatdan o'tish kodi {code}. Kod 5 daqiqa amal qiladi. Uni hech kimga bermang." if owner is None
        else "Tayanch: bu raqamda hisob bor. Ilovaga kiring yoki parolni tiklang."))
    return SimpleStatusResponse(status="SENT", message="Telefon raqamingizga SMS yuborildi")


@router.post("/register", response_model=AuthResponse)
def register(req: RegisterRequest, request: Request) -> AuthResponse:
    phone = _valid_phone(req.phone_number)
    if not (14 <= req.age <= 70):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Yosh 14 dan 70 gacha bo'lishi kerak")

    password = _plain_password(req.password, req.enc)  # Pillar 7
    strength = password_strength(password)
    if not strength["ok"]:                      # Pillar 21 — server is the authority
        raise HTTPException(status.HTTP_400_BAD_REQUEST, strength["reason"])
    if breach_count(password) > 0:              # Pillar 21 — HIBP k-anonymity gate
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Bu parol ma'lumotlar sizib chiqishida topilgan, boshqasini tanlang")

    _check_code(phone, req.code, "register")    # the number belongs to whoever registers
    if store.by_phone(phone):
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu raqam allaqachon ro'yxatdan o'tgan")
    store.delete_reset(phone_index(phone))      # single use

    full_name = sanitize_text(req.full_name, max_len=60)
    user = store.create_candidate(phone, full_name, req.age, hash_password(password))
    fraud.after_login(user, audit.record_login(request, phone, True, "register", user.id))
    return _login_user(user)


@router.post("/login", response_model=AuthResponse)
def login(req: LoginRequest, request: Request) -> AuthResponse:
    phone = req.phone_number.strip()
    audit.ensure_not_locked(phone)                     # Pillar 23 — brute-force lockout
    password = _plain_password(req.password, req.enc)  # Pillar 7
    user = store.by_phone(phone)
    # Generic message below avoids user enumeration, so verifying a missing user
    # adds nothing here.
    if user is None or not verify_password(password, user.password_hash):
        fraud.after_failed_login(
            audit.record_login(request, phone, False, "app", user.id if user else None, "bad_credentials"))
        raise _BAD_CREDS
    if user.blocked:                                   # told only to who knows the password
        raise HTTPException(status.HTTP_403_FORBIDDEN, BLOCKED)
    fraud.after_login(user, audit.record_login(request, phone, True, "app", user.id))  # Pillars 23, 30
    return _login_user(user)


@router.post("/refresh", response_model=AuthResponse)
def refresh(req: RefreshRequest) -> AuthResponse:
    import jwt as _jwt
    try:
        claims = jwt_handler.decode(req.refresh_token, expected_typ="refresh")
    except _jwt.InvalidTokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token yaroqsiz")

    user = store.by_id(claims.get("sub", ""))
    if user is None or user.blocked:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Foydalanuvchi topilmadi")
    # Rotation + replay detection: the presented jti must be the live one, and the
    # session must still match. A reused/old refresh token fails both checks.
    if claims.get("jti") != user.refresh_jti or claims.get("sid") != user.active_sid:
        user.active_sid = None                  # treat reuse as compromise → force re-login
        user.refresh_jti = None
        store.save_user(user)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token qayta ishlatilgan")

    # Mint a new pair on the SAME session and rotate the jti.
    access = jwt_handler.issue_access(user.id, user.role, user.active_sid)
    new_refresh, new_jti = jwt_handler.issue_refresh(user.id, user.active_sid)
    user.refresh_jti = new_jti
    store.save_user(user)
    return AuthResponse(access_token=access, refresh_token=new_refresh,
                        session_id=user.active_sid, onboarded=user.onboarded)


@router.post("/logout", response_model=SimpleStatusResponse)
def logout(req: LogoutRequest) -> SimpleStatusResponse:
    """Ends the session the token belongs to. Takes the access or the refresh token in the
    body, so signing out works after the 15 minutes of the access token too. The answer
    is always the same: a dead token means that the session is over already."""
    import jwt as _jwt
    for kind in ("refresh", "access"):
        try:
            claims = jwt_handler.decode(req.token, expected_typ=kind)
        except _jwt.InvalidTokenError:
            continue
        store.end_session(claims["sub"], claims["sid"])
    return SimpleStatusResponse(status="SIGNED_OUT", message="Sessiya yopildi")


# ------------------------- Pillar 24: password reset by SMS -------------------------
_RESET_SENT = SimpleStatusResponse(
    status="SENT",
    message="Agar raqam ro'yxatdan o'tgan bo'lsa, unga tasdiqlash kodi yuborildi",
)


@router.post("/password-reset/request", response_model=SimpleStatusResponse)
def password_reset_request(req: PhoneRequest, request: Request) -> SimpleStatusResponse:
    phone = _valid_phone(req.phone_number)
    user = store.by_phone(phone)
    _send_code(request, phone, "reset", user, usable=user is not None, sms=(
        "Tayanch: parolni tiklash kodi {code}. Kod 5 daqiqa amal qiladi. Uni hech kimga bermang." if user else None))
    return _RESET_SENT                             # identical answer either way (no enumeration)


@router.post("/password-reset/confirm", response_model=SimpleStatusResponse)
def password_reset_confirm(req: PasswordResetConfirm, request: Request) -> SimpleStatusResponse:
    phone = req.phone_number.strip()
    _check_code(phone, req.code, "reset")
    user = store.by_phone(phone)
    if user is None:                               # cannot happen with a valid code
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Kod noto'g'ri")
    password = _plain_password(req.new_password, req.enc)      # Pillar 7
    strength = password_strength(password)                       # Pillar 21
    if not strength["ok"]:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, strength["reason"])
    if breach_count(password) > 0:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Bu parol ma'lumotlar sizib chiqishida topilgan, boshqasini tanlang")

    user.password_hash = hash_password(password)   # Argon2id
    user.active_sid = None                         # revoke every session on every device
    user.refresh_jti = None
    store.save_user(user)
    store.delete_reset(phone_index(phone))         # single use
    audit.record_login(request, phone, True, "reset", user.id, "password_reset")
    return SimpleStatusResponse(status="RESET", message="Parol yangilandi. Yangi parol bilan kiring")
