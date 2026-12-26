"""Test environment. Runs on whichever storage DATABASE_URL selects: unset =
in-memory, sqlite:///... or postgresql://... (use a throw-away database)."""
import base64
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Set before app import: keys are read at import time. Never touches dev keys.
os.environ["TAYANCH_MASTER_KEY"] = base64.b64encode(b"m" * 32).decode()
os.environ["TAYANCH_DB_KEY"] = base64.b64encode(b"d" * 32).decode()
os.environ["TAYANCH_RSA_KEY_PATH"] = os.path.join(tempfile.mkdtemp(), "rsa.pem")
os.environ["TAYANCH_JWT_SECRET"] = "test-secret-" * 6
os.environ["TAYANCH_RATE_CAPACITY"] = "100000"
os.environ["TAYANCH_OTP_MAX_SENDS_PER_IP"] = "100000"
os.environ["TAYANCH_FRAUD_IP_ACCOUNTS"] = "100000"      # every test signs up from one address
os.environ["TAYANCH_CODE_PROVIDER"] = "console"
os.environ["TAYANCH_REQUIRE_APP_SIGNATURE"] = "false"
os.environ["TAYANCH_ANTHROPIC_API_KEY"] = ""      # tests never call the real model
os.environ["TAYANCH_AI_ENABLED"] = "false"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from app.routers import auth  # noqa: E402
from app.security import attestation  # noqa: E402
from app.services import github  # noqa: E402


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def codes(monkeypatch):
    """Captures outgoing codes as (phone, code) instead of sending them."""
    sent = []
    monkeypatch.setattr(auth, "send_code", lambda phone, code: sent.append((phone, code)))
    return sent


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """The HIBP, Google and GitHub lookups would make the tests depend on the internet."""
    monkeypatch.setattr(auth, "breach_count", lambda password: 0)

    monkeypatch.setattr(attestation, "_download", frozenset)

    def offline(repo):
        raise github.Unavailable("test")
    monkeypatch.setattr(github, "inspect", offline)
