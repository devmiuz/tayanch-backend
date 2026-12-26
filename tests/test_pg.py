"""The SQL store when the database is on another server: few trips, no values in the log,
a dropped connection is replaced."""
import pytest
import sqlalchemy as sa

from app.db import pg
from app.db.store import InMemoryStorage, store
from app.security import field_crypto as fc

pytestmark = pytest.mark.skipif(isinstance(store, InMemoryStorage), reason="needs DATABASE_URL")


def on_postgres():
    if not store.pg:
        pytest.skip("needs PostgreSQL")


def test_a_database_error_does_not_carry_the_values_of_the_query():
    with pytest.raises(sa.exc.DBAPIError) as e, store.auto.connect() as c:
        c.execute(sa.text("SELECT :key FROM no_such_table"), {"key": fc.db_key()})
    assert "no_such_table" in str(e.value) and fc.db_key() not in str(e.value)


def test_one_statement_opens_no_transaction_and_several_do():
    on_postgres()
    with store.auto.connect() as c:
        c.execute(sa.text("SELECT 1"))
        assert c.connection.dbapi_connection.info.transaction_status.name == "IDLE"
    with store.engine.begin() as c:           # the mode of the previous user of the connection is gone
        c.execute(sa.text("SELECT 1"))
        assert c.connection.dbapi_connection.info.transaction_status.name == "INTRANS"


def test_an_error_undoes_every_statement_of_a_transaction():
    count = sa.select(sa.func.count()).select_from(pg.majors_t)
    with store.auto.connect() as c:
        before = c.execute(count).scalar_one()
    with pytest.raises(RuntimeError), store.engine.begin() as c:
        c.execute(sa.insert(pg.majors_t).values(id="m-undone", name="Undone"))
        raise RuntimeError
    with store.auto.connect() as c:
        assert c.execute(count).scalar_one() == before


def test_connections_dropped_while_idle_are_replaced(monkeypatch):
    on_postgres()
    held = [store.auto.connect() for _ in range(6)]
    pids = [c.execute(sa.text("SELECT pg_backend_pid()")).scalar_one() for c in held]
    for c in held:
        c.close()
    monkeypatch.setattr(pg, "IDLE_CHECK_SEC", 0)
    with pg.sa.create_engine(store.engine.url, isolation_level="AUTOCOMMIT").connect() as other:
        for pid in pids:
            other.execute(sa.text("SELECT pg_terminate_backend(:p)"), {"p": pid})
    assert store.by_id("nobody") is None
    with store.engine.begin() as c:
        assert c.execute(sa.text("SELECT pg_backend_pid()")).scalar_one() not in pids
