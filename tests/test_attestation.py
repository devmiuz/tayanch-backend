"""Pillar 27: only the original app on an unmodified phone may sign in."""
import base64
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from app.config import settings
from app.db.store import store
from app.security import attestation
from test_device_proof import ME, certificate, encoded
from test_security import PASSWORD, bearer, new_phone, reg_code

OURS, FOREIGN = "11" * 32, "22" * 32
ROOT, FACTORY, STRANGER = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))


def der(tag, *parts):
    """`tag` is an identifier byte, or a number above 30 for the long context form."""
    body = b"".join(parts)
    head = bytes([tag]) if tag < 256 else bytes([0xBF, 0x80 | tag >> 7, tag & 0x7F])
    size = bytes([len(body)]) if len(body) < 128 else bytes([0x82]) + len(body).to_bytes(2, "big")
    return head + size + body


def statement(challenge, package="uz.tayanch.app", signer=OURS, level=1, locked=b"\xff", boot=0, origin=0):
    num = lambda n, tag=0x02: der(tag, bytes([n]))  # noqa: E731
    app = der(0x30, der(0x31, der(0x30, der(0x04, package.encode()), num(1))),
              der(0x31, der(0x04, bytes.fromhex(signer))))
    system = der(0x30, der(0x04, b"\0" * 32), der(0x01, locked), num(boot, 0x0A), der(0x04, b"\0" * 32))
    return der(0x30, num(4), num(level, 0x0A), num(4), num(level, 0x0A), der(0x04, challenge), der(0x04),
               der(0x30, der(709, der(0x04, app))), der(0x30, der(702, num(origin)), der(704, system)))


class Phone:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())

    def chain(self, challenge, root=ROOT, factory_days=(-1, 30), **said):
        ext = (attestation.ATTESTATION, statement(challenge, **said))
        return [encoded(c) for c in (
            certificate(self.key.public_key(), "app key", FACTORY, "factory", ext),
            certificate(FACTORY.public_key(), "factory", root, "root", days=factory_days),
            certificate(root.public_key(), "root", root, "root"))]


@pytest.fixture(autouse=True)
def gate(monkeypatch):
    def pin(key):
        return hashlib.sha256(key.public_key().public_bytes(
            attestation.Encoding.DER, attestation.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
    monkeypatch.setattr(attestation, "ROOTS", {pin(ROOT)})
    monkeypatch.setattr(settings, "app_cert_sha256", ":".join(["11"] * 32))


@pytest.fixture
def challenge(client):
    return base64.b64decode(client.get("/api/v1/auth/public-key").json()["challenge"])


def register(client, chain):
    number = new_phone()
    return number, client.post("/api/v1/auth/register", json={
        "phone_number": number, "full_name": "Sinov Nomzod", "age": 22, "password": PASSWORD,
        "code": reg_code(client, number), "device_chain": chain})


def login(client, number, chain):
    return client.post("/api/v1/auth/login",
                       json={"phone_number": number, "password": PASSWORD, "device_chain": chain})


def test_the_original_app_signs_in_and_its_tokens_are_tied(client, challenge):
    chain = Phone().chain(challenge)
    number, answer = register(client, chain)
    assert answer.status_code == 200, answer.text
    assert login(client, number, chain).status_code == 200
    assert client.get(ME, headers=bearer(login(client, number, chain))).status_code == 401      # no proof
    assert store.by_phone(number).blocked


@pytest.mark.parametrize("said, message", [
    (dict(signer=FOREIGN), attestation.FOREIGN_APP),                    # patched and signed again
    (dict(package="uz.tayanch.copy"), attestation.FOREIGN_APP),
    (dict(level=0), attestation.UNPROVEN),
    (dict(locked=b"\0"), attestation.UNPROVEN),
    (dict(boot=1), attestation.UNPROVEN),
    (dict(boot=2), attestation.UNPROVEN),
    (dict(origin=2), attestation.UNPROVEN),                             # imported key
    (dict(root=STRANGER), attestation.UNPROVEN),
    (dict(factory_days=(-30, -1)), attestation.UNPROVEN),
])
def test_other_apps_and_phones_are_refused(client, challenge, said, message):
    number, answer = register(client, Phone().chain(challenge, **said))
    assert (answer.status_code, answer.json()["detail"]) == (403, message)
    assert store.by_phone(number) is None


def test_nothing_or_nonsense_instead_of_certificates(client, challenge):
    good = Phone().chain(challenge)
    for chain in (None, [], ["AAAA"], ["%%"], good[:1], good[:2], [good[1], good[0], good[2]], good * 4):
        assert login(client, "+998901234567", chain).status_code in (403, 422)


def test_a_challenge_must_be_ours_and_fresh(client, challenge, monkeypatch):
    for bad in (b"", b"\0" * 40, challenge[:-1] + bytes([challenge[-1] ^ 1])):
        assert login(client, "+998901234567", Phone().chain(bad)).json()["detail"] == attestation.EXPIRED
    chain, now = Phone().chain(challenge), attestation.time.time()
    monkeypatch.setattr(attestation.time, "time", lambda: now + attestation.CHALLENGE_TTL_SEC + 5)
    assert login(client, "+998901234567", chain).json()["detail"] == attestation.EXPIRED


def test_a_key_of_another_app_cannot_vouch_for_us(client, challenge):
    """The attacker's own attested key signs a certificate that claims to be our app."""
    theirs, ours = Phone(), ec.generate_private_key(ec.SECP256R1())
    fake = certificate(ours.public_key(), "app key", theirs.key, "app key",
                       (attestation.ATTESTATION, statement(challenge)))
    answer = login(client, "+998901234567", [encoded(fake)] + theirs.chain(challenge, signer=FOREIGN))
    assert answer.json()["detail"] == attestation.UNPROVEN


def test_a_revoked_key_is_refused(client, challenge, monkeypatch):
    chain = Phone().chain(challenge)
    serial = attestation.x509.load_der_x509_certificate(base64.b64decode(chain[1])).serial_number
    monkeypatch.setattr(attestation, "_revoked", lambda: {f"{serial:x}"})
    assert login(client, "+998901234567", chain).json()["detail"] == attestation.UNPROVEN


def test_google_being_unreachable_closes_nothing(monkeypatch):
    def down():
        raise OSError("offline")
    monkeypatch.setattr(attestation, "_list", frozenset({"abc"}))
    monkeypatch.setattr(attestation, "_next_fetch", 0.0)
    monkeypatch.setattr(attestation, "_download", down)
    assert attestation._revoked() == {"abc"}


def test_without_a_setting_nothing_is_checked(client, monkeypatch):
    monkeypatch.setattr(settings, "app_cert_sha256", "")
    assert register(client, None)[1].status_code == 200


def test_the_portal_is_not_affected(client):
    answer = client.post("/api/v1/interviewer/login", json={"phone_number": "+998900000000", "password": "x"})
    assert answer.status_code == 401
