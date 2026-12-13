"""Pillar 22 — Data-at-Rest protection: two independent encryption layers for
personal data (PII), plus encrypted file storage for resumes.

  Layer 1 (application, this module)
      AES-256-GCM with a 96-bit random nonce, done in FastAPI *before* the value
      leaves the process. The field name is bound in as associated data (AAD), so
      a ciphertext copied from one column/row into another fails authentication.

  Layer 2 (database, app/db/pg.py)
      The layer-1 ciphertext is encrypted again inside PostgreSQL with the
      pgcrypto extension: pgp_sym_encrypt(..., 'cipher-algo=aes256') under a
      separate key (TAYANCH_DB_KEY). A database dump therefore holds data that is
      sealed twice with two unrelated keys.

  Blind index
      An encrypted phone number cannot be searched, so login looks users up by
      HMAC-SHA256(index_key, normalised phone) instead. The HMAC is one-way and
      keyed, so the index alone does not reveal the number.

Keys come from the environment in production. For local/dev runs, a random key
is generated once and cached in a gitignored file next to the RSA key, so data
written in one run stays readable in the next.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_KEY_DIR = Path(__file__).resolve().parent.parent.parent / ".keys"
_VERSION = b"v1"
_NONCE_LEN = 12


def _load_secret(env_name: str, file_name: str) -> bytes:
    """32-byte secret from env (base64) or, in dev, from a cached random file."""
    raw = os.getenv(env_name, "").strip()
    if raw:
        key = base64.b64decode(raw)
        if len(key) != 32:
            raise RuntimeError(f"{env_name} must be 32 bytes, base64-encoded")
        return key
    path = _KEY_DIR / file_name
    if path.exists():
        return path.read_bytes()
    _KEY_DIR.mkdir(mode=0o700, exist_ok=True)
    key = secrets.token_bytes(32)
    path.write_bytes(key)
    os.chmod(path, 0o600)
    return key


def _derive(master: bytes, label: bytes) -> bytes:
    """HKDF-SHA256: one master key → independent sub-keys per purpose."""
    return HKDF(algorithm=SHA256(), length=32, salt=None, info=b"tayanch/" + label).derive(master)


_MASTER = _load_secret("TAYANCH_MASTER_KEY", "master.key")
_FIELD_KEY = _derive(_MASTER, b"field-aes-256-gcm")   # layer 1 for PII columns
_FILE_KEY = _derive(_MASTER, b"file-aes-256-gcm")     # resume files
_INDEX_KEY = _derive(_MASTER, b"blind-index-hmac")    # searchable phone index
# Layer 2 uses an unrelated key so that one leaked key never opens both layers.
_DB_KEY = base64.b64encode(_load_secret("TAYANCH_DB_KEY", "db.key")).decode()


def derive_key(label: bytes) -> bytes:
    """Independent 32-byte sub-key for another purpose (e.g. OTP hashing)."""
    return _derive(_MASTER, label)


def db_key() -> str:
    """Passphrase handed to pgcrypto as a bound parameter (never in SQL text)."""
    return _DB_KEY


# ------------------------------- layer 1 -------------------------------------
def _seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = secrets.token_bytes(_NONCE_LEN)
    return _VERSION + nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def _open(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if not blob.startswith(_VERSION):
        raise ValueError("unknown ciphertext version")
    body = blob[len(_VERSION):]
    nonce, ct = body[:_NONCE_LEN], body[_NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, ct, aad)  # raises InvalidTag if tampered


def encrypt_field(value: Optional[str], field: str) -> Optional[str]:
    """Layer 1: AES-256-GCM, returned as base64 text (pgcrypto's input type)."""
    if value is None:
        return None
    return base64.b64encode(_seal(_FIELD_KEY, value.encode("utf-8"), field.encode())).decode()


def decrypt_field(token: Optional[str], field: str) -> Optional[str]:
    if token is None:
        return None
    return _open(_FIELD_KEY, base64.b64decode(token), field.encode()).decode("utf-8")


# ------------------------------- blind index ---------------------------------
def normalize_phone(phone: str) -> str:
    digits = "".join(c for c in phone if c.isdigit())
    return "+" + digits


def phone_index(phone: str) -> str:
    return hmac.new(_INDEX_KEY, normalize_phone(phone).encode(), hashlib.sha256).hexdigest()


# ------------------------------- files ---------------------------------------
def encrypt_file(data: bytes, owner_id: str) -> bytes:
    """AES-256-GCM for an uploaded file; the owner id is the AAD, so a file blob
    moved under another user's record will not decrypt."""
    return _seal(_FILE_KEY, data, b"resume:" + owner_id.encode())


def decrypt_file(blob: bytes, owner_id: str) -> bytes:
    return _open(_FILE_KEY, blob, b"resume:" + owner_id.encode())
