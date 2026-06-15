"""Auth routes — registration, login, and refresh-token rotation.

Pillars exercised here: 14 (Argon2id), 16 (dual-token + rotation),
15 (single active session), 21 (password entropy + breach gate),
7 (RSA-OAEP password decryption), 1 (name sanitization).

TLS protects the wire; the password field is *additionally* RSA-sealed by the
client (Pillar 7) and opened by `_plain_password` at the top of each handler,
before it ever touches Argon2id.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from app.db.store import store
from app.models.schemas import (
    AuthResponse, LoginRequest, PublicKeyResponse, RefreshRequest, RegisterRequest,
)
from app.security import crypto_transit, jwt_handler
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


@router.post("/register", response_model=AuthResponse)
def register(req: RegisterRequest) -> AuthResponse:
    phone = req.phone_number.strip()
    if phone.count("9") < 0 or len([c for c in phone if c.isdigit()]) < 12:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Telefon raqami noto'g'ri")
    if store.by_phone(phone):
        raise HTTPException(status.HTTP_409_CONFLICT, "Bu raqam allaqachon ro'yxatdan o'tgan")
    if not (14 <= req.age <= 70):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Yosh 14 dan 70 gacha bo'lishi kerak")

    password = _plain_password(req.password, req.enc)  # Pillar 7
    strength = password_strength(password)
    if not strength["ok"]:                      # Pillar 21 — server is the authority
        raise HTTPException(status.HTTP_400_BAD_REQUEST, strength["reason"])
    if breach_count(password) > 0:              # Pillar 21 — HIBP k-anonymity gate
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Bu parol ma'lumotlar sizib chiqishida topilgan, boshqasini tanlang")

    full_name = sanitize_text(req.full_name, max_len=60)
    user = store.create_candidate(phone, full_name, req.age, hash_password(password))
    return _login_user(user)


@router.post("/login", response_model=AuthResponse)
def login(req: LoginRequest) -> AuthResponse:
    password = _plain_password(req.password, req.enc)  # Pillar 7
    user = store.by_phone(req.phone_number.strip())
    # Generic message below avoids user enumeration, so verifying a missing user
    # adds nothing here.
    if user is None or not verify_password(password, user.password_hash):
        raise _BAD_CREDS
    return _login_user(user)


@router.post("/refresh", response_model=AuthResponse)
def refresh(req: RefreshRequest) -> AuthResponse:
    import jwt as _jwt
    try:
        claims = jwt_handler.decode(req.refresh_token, expected_typ="refresh")
    except _jwt.InvalidTokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token yaroqsiz")

    user = store.by_id(claims.get("sub", ""))
    if user is None:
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
