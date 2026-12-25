"""Pillar 7 — Application-layer encryption in transit (zero-trust network).

TLS already protects the wire, but the password field is additionally sealed with
the server's RSA public key on the client and only opened here. So even a TLS-
terminating proxy, a mis-issued corporate root CA, or a logged request body never
sees the plaintext credential — only the server's private key (which never leaves
this process) can recover it.

  client : ciphertext = base64( RSA-OAEP(SHA-256).encrypt(public_key, password) )
           sent as the `password` field, flagged by `enc: "rsa-oaep-sha256"`.
  server : decrypt_password(ciphertext) -> plaintext, fed straight into Argon2id.

The 2048-bit keypair is generated once and cached to a gitignored PEM so the
public key is stable across reloads (the Android client caches it by key_id).
"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

# In Docker the key lives on a volume so it survives image rebuilds.
_KEY_PATH = Path(os.getenv("TAYANCH_RSA_KEY_PATH", "").strip()
                 or Path(__file__).resolve().parent.parent.parent / "rsa_private_key.pem")
_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def _load_or_create_key() -> RSAPrivateKey:
    if _KEY_PATH.exists():
        return serialization.load_pem_private_key(_KEY_PATH.read_bytes(), password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _KEY_PATH.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return key


_private_key = _load_or_create_key()
_public_pem = _private_key.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
).decode()
# Stable identifier the client uses to cache the key (first 16 hex of its SHA-256).
_key_id = hashlib.sha256(_public_pem.encode()).hexdigest()[:16]


def public_key_pem() -> str:
    return _public_pem


def key_id() -> str:
    return _key_id


def decrypt_password(ciphertext_b64: str) -> str:
    """Reverse the client's RSA-OAEP sealing. Raises ValueError on any failure
    so the caller returns a generic auth error (no padding-oracle leakage)."""
    try:
        raw = base64.b64decode(ciphertext_b64, validate=True)
        return _private_key.decrypt(raw, _OAEP).decode("utf-8")
    except Exception as exc:  # noqa: BLE001 - collapse all crypto errors to one
        raise ValueError("password decryption failed") from exc
