"""Pillar 27 — only the original app may sign in (Android Key Attestation).

A patched APK has to be signed again, with somebody else's certificate. The check for that
cannot live in the app, because whoever patches it removes the check too. So the phone
itself vouches: when the app makes its key (Pillar 26), the secure hardware issues a
certificate for it, chained to Google's root, which names

  - our challenge, so an old certificate cannot be shown again;
  - the package and the certificate the running app was signed with;
  - whether the bootloader is locked and the system is original. Only then can the
    line about the app be believed: it is filled in by the system, not by the hardware.

Off while TAYANCH_APP_CERT_SHA256 is empty: a debug build and an emulator cannot pass.

https://developer.android.com/privacy-and-security/security-key-attestation
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import threading
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import HTTPException, status

from app.config import settings

log = logging.getLogger("tayanch.attestation")

# SHA-256 of the public keys of Google's roots, https://android.googleapis.com/attestation/root
RSA_ROOT = "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae"
EC_ROOT = "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec"
ROOTS = {RSA_ROOT, EC_ROOT}

ATTESTATION = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
PROVISIONING = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30")   # the phone got its key online
MAX_CHAIN = 8

CHALLENGE_TTL_SEC = 300

# ---------------------------------- refusals ----------------------------------
FOREIGN_APP = "Bu Tayanchning asl ilovasi emas. Rasmiy ilovani o'rnating"
UNPROVEN = ("Telefon ilovaning asl ekanini tasdiqlamadi. Tizimi o'zgartirilgan yoki juda eski "
            "telefonda ilovaga kirib bo'lmaydi")
EXPIRED = "So'rov eskirdi. Qaytadan urinib ko'ring"


class Refused(Exception):
    def __init__(self, message: str, reason: str):
        super().__init__(reason)
        self.message = message


# ---------------------------------- challenge ---------------------------------
def _mac(body: bytes) -> bytes:
    return hmac.new(settings.jwt_secret.encode(), b"attestation" + body, hashlib.sha256).digest()[:16]


def new_challenge() -> str:
    """Signed, so the server need not remember it. It may be used twice within its five
    minutes: that only ties a session to the same key of the same phone again."""
    body = int(time.time()).to_bytes(8, "big") + os.urandom(16)
    return base64.b64encode(body + _mac(body)).decode()


def _is_our_challenge(value: bytes) -> bool:
    body, mac = value[:24], value[24:]
    return (len(value) == 40 and hmac.compare_digest(mac, _mac(body))
            and 0 <= time.time() - int.from_bytes(body[:8], "big") <= CHALLENGE_TTL_SEC)


# ------------------------------------- DER ------------------------------------
def _items(data: bytes) -> Iterator[tuple[int, bytes]]:
    """(tag number, content) of every element in `data`. ValueError when malformed."""
    pos = 0

    def byte() -> int:
        nonlocal pos
        if pos >= len(data):
            raise ValueError("truncated DER")
        pos += 1
        return data[pos - 1]

    while pos < len(data):
        tag = byte() & 0x1F
        if tag == 0x1F:                              # long form: 7 bits per byte
            tag, more = 0, True
            while more:
                b = byte()
                tag, more = tag << 7 | b & 0x7F, bool(b & 0x80)
        size = byte()
        if size & 0x80:
            size = int.from_bytes(bytes(byte() for _ in range(size & 0x7F)), "big")
        if pos + size > len(data):
            raise ValueError("truncated DER")
        yield tag, data[pos:pos + size]
        pos += size


def _values(data: bytes) -> list[bytes]:
    return [content for _, content in _items(data)]


def _inside(data: bytes) -> bytes:
    """Content of the one element in `data`."""
    (content,) = _values(data)
    return content


def _tagged(data: bytes) -> dict[int, bytes]:
    fields: dict[int, bytes] = {}
    for tag, content in _items(data):
        if tag in fields:
            raise ValueError("repeated tag")
        fields[tag] = content
    return fields


# --------------------------------- certificate --------------------------------
@dataclass
class Statement:
    """What the phone says about the key and the app that made it."""
    challenge: bytes
    in_hardware: bool
    made_there: bool                    # not imported from outside
    system_original: bool               # bootloader locked, verified boot passed
    packages: set[str]
    signers: set[str]                   # SHA-256 of the signing certificates, hex


def read_statement(extension: bytes) -> Statement:
    _, level, _, _, challenge, _, software, hardware = _values(_inside(extension))[:8]
    system, hard = _tagged(software), _tagged(hardware)
    locked = boot = None
    if 704 in hard:
        _, locked, boot = _values(_inside(hard[704]))[:3]
    packages: set[str] = set()
    signers: set[str] = set()
    if 709 in system:
        infos, digests = _values(_inside(_inside(system[709])))
        packages = {_values(info)[0].decode() for info in _values(infos)}
        signers = {d.hex() for d in _values(digests)}
    return Statement(challenge=challenge, in_hardware=level in (b"\1", b"\2"),
                     made_there=702 in hard and _inside(hard[702]) == b"\0",
                     system_original=locked == b"\xff" and boot == b"\0",
                     packages=packages, signers=signers)


def _public(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _extension(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> Optional[bytes]:
    try:
        return cert.extensions.get_extension_for_oid(oid).value.public_bytes()
    except x509.ExtensionNotFound:
        return None


def load_leaf(chain: list[str]) -> bytes:
    """Public key (SPKI) of the key the chain was issued for."""
    return _public(x509.load_der_x509_certificate(base64.b64decode(chain[0], validate=True)))


def verified_statement(chain: list[str], now: Optional[datetime] = None) -> Statement:
    """Checks the chain up to Google's root. ValueError or InvalidSignature when it is not one."""
    now = now or datetime.now(timezone.utc)
    if not 2 <= len(chain) <= MAX_CHAIN:
        raise ValueError(f"a chain of {len(chain)}")
    certs = [x509.load_der_x509_certificate(base64.b64decode(c, validate=True)) for c in chain]
    root = hashlib.sha256(_public(certs[-1])).hexdigest()
    if root not in ROOTS:
        raise ValueError("not Google's root")
    for cert, issuer in zip(certs, certs[1:]):
        cert.verify_directly_issued_by(issuer)
    # The phone's own key could sign further certificates with any text in them. So only
    # the statement nearest to the root counts, and it has to be about the leaf itself.
    if any(_extension(c, ATTESTATION) is not None for c in certs[1:]):
        raise ValueError("issued by an attested key")
    # Certificates put in at the factory have run out on many phones and stay valid by
    # Google's rules; the ones a phone gets online must be in date.
    if root != RSA_ROOT or any(_extension(c, PROVISIONING) is not None for c in certs):
        for cert in certs[1:]:
            if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
                raise ValueError("certificate out of date")
    revoked = _revoked()
    if any(f"{c.serial_number:x}" in revoked for c in certs):
        raise ValueError("revoked certificate")
    extension = _extension(certs[0], ATTESTATION)
    if extension is None:
        raise ValueError("no statement")
    return read_statement(extension)


# ------------------------------- revoked phones --------------------------------
_STATUS_URL = "https://android.googleapis.com/attestation/status"
_REFRESH_SEC, _RETRY_SEC = 24 * 3600, 600
_list: frozenset[str] = frozenset()
_next_fetch = 0.0
_lock = threading.Lock()


def _download() -> frozenset[str]:
    with urllib.request.urlopen(_STATUS_URL, timeout=5) as resp:
        return frozenset(json.load(resp)["entries"])


def _revoked() -> frozenset[str]:
    """Serial numbers of leaked keys. When Google cannot be reached the last copy is used:
    an outage there must not close the app for everyone."""
    global _list, _next_fetch
    with _lock:
        if time.time() >= _next_fetch:
            try:
                _list, _next_fetch = _download(), time.time() + _REFRESH_SEC
            except (OSError, ValueError, KeyError) as e:
                log.warning("the list of revoked keys is not available: %s", e)
                _next_fetch = time.time() + _RETRY_SEC
        return _list


# ------------------------------------ gate -------------------------------------
def _signers() -> set[str]:
    return {s.replace(":", "").strip().lower() for s in settings.app_cert_sha256.split(",") if s.strip()}


def _check(chain: list[str], expected: set[str]) -> None:
    try:
        said = verified_statement(chain)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.DuplicateExtension) as e:
        raise Refused(UNPROVEN, str(e) or type(e).__name__)
    if not _is_our_challenge(said.challenge):
        raise Refused(EXPIRED, "challenge")
    if not (said.in_hardware and said.made_there and said.system_original):
        raise Refused(UNPROVEN, "software key or changed system")
    if said.packages != {settings.app_package} or not said.signers or not said.signers <= expected:
        raise Refused(FOREIGN_APP, f"{sorted(said.packages)} signed by {sorted(said.signers)}")


def ensure_original_app(chain: Optional[list[str]]) -> None:
    """Called before anything else at sign-in and registration."""
    expected = _signers()
    if not expected:
        return
    try:
        _check(chain or [], expected)
    except Refused as e:
        log.warning("sign-in refused: %s", e)
        raise HTTPException(status.HTTP_403_FORBIDDEN, e.message)
