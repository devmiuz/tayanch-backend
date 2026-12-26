"""Pillar 26: a token works only with the key of its phone; a copy blocks the account."""
import base64
import time
from datetime import datetime, timedelta, timezone
import uuid

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.db.store import store
from app.security import device_proof
from test_fraud import admin, behind_proxy, events  # noqa: F401
from test_security import PASSWORD, bearer, login, new_phone, reg_code

ME = "/api/v1/users/me"


def certificate(key, name, issuer_key, issuer, *extensions, days=(-1, 30)):
    """`key` certified by `issuer_key`; an extension is (oid, bytes)."""
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().public_key(key).serial_number(x509.random_serial_number())
               .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)]))
               .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, issuer)]))
               .not_valid_before(now + timedelta(days=days[0])).not_valid_after(now + timedelta(days=days[1])))
    for oid, value in extensions:
        builder = builder.add_extension(x509.UnrecognizedExtension(oid, value), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def encoded(cert):
    return base64.b64encode(cert.public_bytes(Encoding.DER)).decode()


class Phone:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        der = self.key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self.public = base64.b64encode(der).decode()
        self.chain = [encoded(certificate(self.key.public_key(), "phone", self.key, "phone"))]

    def sign(self, method, target, auth=None, at=None):
        ts, nonce = str(int(at or time.time())), uuid.uuid4().hex
        proof = self.key.sign(device_proof.message(method, target, ts, nonce), ec.ECDSA(hashes.SHA256()))
        return {**(auth or {}), "X-Device-Key": self.public, "X-App-Timestamp": ts, "X-App-Nonce": nonce,
                "X-Device-Proof": base64.b64encode(proof).decode()}


@pytest.fixture
def owner(client):
    """(phone number, phone, answer of the registration)"""
    number, phone = new_phone(), Phone()
    answer = client.post("/api/v1/auth/register", json={"device_chain": phone.chain,
        "phone_number": number, "full_name": "Sinov Nomzod", "age": 22, "password": PASSWORD,
        "code": reg_code(client, number)})
    assert answer.status_code == 200, answer.text
    return number, phone, answer


def blocked(number):
    return store.by_phone(number).blocked


def test_the_phone_itself_works_from_any_address(client, owner, behind_proxy):  # noqa: F811
    number, phone, answer = owner
    for ip in ("10.1.1.1", "185.2.3.4"):
        headers = {**phone.sign("GET", ME, bearer(answer)), "X-Forwarded-For": ip}
        assert client.get(ME, headers=headers).status_code == 200
    query = "/api/v1/interests?page=1&major=a%20b"
    assert client.get(query, headers=phone.sign("GET", query, bearer(answer))).status_code == 200
    assert not blocked(number)


@pytest.mark.parametrize("thief", ["bare token", "own key", "victim's public key", "proof of another address"])
def test_a_copied_token_opens_nothing_and_blocks_the_account(client, owner, thief):
    number, phone, answer = owner
    headers = {
        "bare token": bearer(answer),
        "own key": Phone().sign("GET", ME, bearer(answer)),
        "victim's public key": {**Phone().sign("GET", ME, bearer(answer)), "X-Device-Key": phone.public},
        "proof of another address": phone.sign("GET", "/api/v1/roadmap", bearer(answer)),
    }[thief]
    assert client.get(ME, headers=headers).status_code == 401
    assert blocked(number)
    assert [e.score for e in events(number, "TOKEN_THEFT")] == [90]
    assert client.get(ME, headers=phone.sign("GET", ME, bearer(answer))).status_code == 401     # session is over


def test_a_copied_refresh_token_blocks_too(client, owner):
    number, phone, answer = owner
    body = {"refresh_token": answer.json()["refresh_token"]}
    url = "/api/v1/auth/refresh"
    renewed = client.post(url, json=body, headers=phone.sign("POST", url))
    assert renewed.status_code == 200
    assert client.get(ME, headers=phone.sign("GET", ME, bearer(renewed))).status_code == 200    # still tied to the key
    assert client.post(url, json={"refresh_token": renewed.json()["refresh_token"]}).status_code == 401
    assert blocked(number)


def test_an_old_or_repeated_request_is_refused_without_a_block(client, owner):
    number, phone, answer = owner
    once = phone.sign("GET", ME, bearer(answer))
    assert client.get(ME, headers=once).status_code == 200
    wrong_clock = phone.sign("GET", ME, bearer(answer), at=time.time() - 3600)
    for headers in (once, wrong_clock):
        again = client.get(ME, headers=headers)
        assert again.status_code == 403 and again.headers["X-Proof-Retry"] == "1"
    assert not blocked(number)


def test_a_token_of_a_finished_session_does_not_block(client, owner):
    number, phone, answer = owner
    login(client, number, PASSWORD)
    assert client.get(ME, headers=bearer(answer)).status_code == 401
    assert not blocked(number)


def test_the_owner_returns_with_a_password_reset(client, owner, codes, admin):  # noqa: F811
    number, _, answer = owner
    client.get(ME, headers=bearer(answer))
    told = login(client, number, PASSWORD)
    assert told.status_code == 403 and "parolni tiklang" in told.json()["detail"]

    def reset():
        client.post("/api/v1/auth/password-reset/request", json={"phone_number": number})
        return client.post("/api/v1/auth/password-reset/confirm", json={
            "phone_number": number, "code": codes[-1][1], "new_password": "Yangi-Parol-2027!"})
    assert reset().status_code == 200
    assert login(client, number, "Yangi-Parol-2027!").status_code == 200
    log = [r for r in client.get("/api/v1/admin/audit", headers=admin).json() if r["target"] == store.by_phone(number).id]
    assert [(r["actor"], r["new"]) for r in log] == [("Sinov Nomzod", "ACTIVE"), ("Tizim", "BLOCKED")]

    store.set_blocked(store.by_phone(number).id, True)          # by the administrator
    assert reset().status_code == 200
    assert blocked(number)


def test_the_arena_checks_the_phone(client, owner):
    number, phone, answer = owner
    user = store.by_phone(number)
    user.current_xp = 5000
    store.save_user(user)
    ws = "/api/v1/arena/ws"
    with client.websocket_connect(ws, headers=phone.sign("GET", ws, bearer(answer))) as socket:
        assert "session" in socket.receive_text()
    assert not blocked(number)
    with pytest.raises(Exception):
        with client.websocket_connect(ws, headers=bearer(answer)):
            pass
    assert blocked(number)
