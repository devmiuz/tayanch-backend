"""The API and the database are on different servers: the link between them must be TLS."""
import pytest

from app.db.store import ensure_private_link

REMOTE = "postgresql://tayanch:secret@db.example.uz:5432/tayanch"


@pytest.mark.parametrize("url", [
    REMOTE, REMOTE + "?sslmode=require", REMOTE + "?sslmode=prefer",
    "postgres://u:p@203.0.113.7/tayanch", "postgresql+psycopg://u:p@[2001:db8::1]/tayanch",
    REMOTE + "?sslmode=verify-full&sslmode=disable",
])
def test_an_open_or_unchecked_link_is_refused(url):
    with pytest.raises(RuntimeError, match="verify-full") as e:
        ensure_private_link(url)
    assert "secret" not in str(e.value)


@pytest.mark.parametrize("url", [
    REMOTE + "?sslmode=verify-full&sslrootcert=/run/db-ca/db.crt",
    "postgresql://tayanch:x@db:5432/tayanch", "postgresql://u@localhost/t", "postgresql://u@127.0.0.1:5499/t",
    "postgresql://u@[::1]/t", "sqlite:///./test.db",
])
def test_checked_tls_and_local_databases_are_accepted(url):
    ensure_private_link(url)
