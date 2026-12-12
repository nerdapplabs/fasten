"""StreamStore behaviour on SQLite and PostgresStreamStore.

Postgres cases are skipped unless FASTEN_TEST_POSTGRES_DSN is set:

    FASTEN_TEST_POSTGRES_DSN=postgresql://fasten:fasten@localhost:5432/fasten_test pytest
"""
import os
import uuid

import pytest

from fasten.store.stream import StreamStore


def _sqlite():
    return StreamStore(":memory:", table="s_" + uuid.uuid4().hex[:10], stream="sys")


def _postgres():
    dsn = os.getenv("FASTEN_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("FASTEN_TEST_POSTGRES_DSN not set")
    from fasten.store.stream_postgres import PostgresStreamStore
    return PostgresStreamStore(dsn=dsn, table="sst_" + uuid.uuid4().hex[:10], stream="sys")


@pytest.fixture(params=["sqlite", "postgres"])
def store(request):
    return _sqlite() if request.param == "sqlite" else _postgres()


def _seed(store):
    store.insert({"level": "error", "event": "db.timeout", "service_id": "svc",
                  "message": "connection reset by peer",
                  "timestamp": "2026-08-01T00:00:00Z", "request_id": "r-1"})
    store.insert({"level": "info", "event": "ok", "service_id": "svc",
                  "timestamp": "2026-08-01T00:00:01Z", "request_id": "r-2"})


def test_insert_query_newest_first(store):
    _seed(store)
    assert [r["request_id"] for r in store.query()] == ["r-2", "r-1"]  # seq DESC


def test_structured_filter_exact_match(store):
    _seed(store)
    assert {r["request_id"] for r in store.query(level="error")} == {"r-1"}
    assert {r["request_id"] for r in store.query(event="ok")} == {"r-2"}
    assert {r["request_id"] for r in store.query(request_id="r-1")} == {"r-1"}
    assert store.query(level="ERROR") == []  # exact-match, not case-folded


def test_time_window(store):
    _seed(store)
    assert {r["request_id"] for r in store.query(since="2026-08-01T00:00:01Z")} == {"r-2"}


def test_count_matching_and_count(store):
    _seed(store)
    assert store.count() == 2
    assert store.count_matching(level="error") == 1


def test_purge(store):
    _seed(store)
    store.insert({"event": "old", "timestamp": "2026-01-01T00:00:00Z", "request_id": "r-old"})
    assert store.purge(before="2026-06-01T00:00:00Z") == 1
    assert "r-old" not in {r["request_id"] for r in store.query()}


def test_search_case_insensitive_and_escape(store):
    _seed(store)
    store.insert({"event": "100%done", "timestamp": "2026-08-01T00:00:05Z", "request_id": "r-w"})
    store.insert({"event": "100XYZdone", "timestamp": "2026-08-01T00:00:06Z", "request_id": "r-x"})
    hits = store.search(q="RESET BY PEER", since="2026-01-01T00:00:00Z")
    assert {r["request_id"] for r in hits} == {"r-1"}  # case-insensitive
    esc = store.search(q="100%done", since="2026-01-01T00:00:00Z")
    assert {r["request_id"] for r in esc} == {"r-w"}  # literal %, not a wildcard


def test_search_escapes_underscore_and_backslash(store):
    """LIKE treats _ as a single-char wildcard and \\ as the escape
    character, so both must be escaped to match literally."""
    store.insert({"event": "a_b", "timestamp": "2026-08-01T00:00:07Z", "request_id": "r-u1"})
    store.insert({"event": "aXb", "timestamp": "2026-08-01T00:00:08Z", "request_id": "r-u2"})
    uh = store.search(q="a_b", since="2026-01-01T00:00:00Z")
    assert {r["request_id"] for r in uh} == {"r-u1"}, (
        f"underscore must be a literal, not a single-char wildcard; got {uh}"
    )
    # The event c\d (one backslash) is stored in the JSON payload as "c\\d",
    # so the query is "c\\\\d" in Python source (two backslashes).
    store.insert({"event": "c\\d", "timestamp": "2026-08-01T00:00:09Z", "request_id": "r-bs"})
    store.insert({"event": "cXd", "timestamp": "2026-08-01T00:00:10Z", "request_id": "r-bs2"})
    bh = store.search(q="c\\\\d", since="2026-01-01T00:00:00Z")
    assert {r["request_id"] for r in bh} == {"r-bs"}, (
        f"backslash must be a literal, not consume the next char; got {bh}"
    )


def test_degraded_flag(store):
    assert store.degraded is False
    store.note_write_failure()
    assert store.degraded is True


def test_a_sys_table_has_no_api_columns(store):
    store.insert({"event": "e", "method": "GET", "status": 200, "request_id": "r"})
    assert store.query(limit=10)[0]["status"] == 200
    for f in ({"status": 200}, {"method": "GET"}, {"path": "/"}):
        with pytest.raises(RuntimeError, match="has no"):
            store.query(limit=10, **f)
        with pytest.raises(RuntimeError, match="has no"):
            store.count_matching(**f)


def test_a_new_sys_table_has_its_columns(tmp_path):
    import sqlite3
    path = tmp_path / "s.db"
    StreamStore(path, "syslog", stream="sys").close()
    cols = [r[1] for r in sqlite3.connect(path).execute("PRAGMA table_info(syslog)")]
    assert cols == ["seq", "request_id", "timestamp", "level", "service_id", "event",
                    "tenant_id", "payload"]


def test_upgrade_tenant_column_upgrades_the_table_a_postgres_dsn_names():
    """fasten.upgrade_tenant_column takes the table from the DSN's ?table=."""
    dsn = os.getenv("FASTEN_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("FASTEN_TEST_POSTGRES_DSN not set")
    import psycopg

    import fasten
    table = "upgrade_api_" + uuid.uuid4().hex[:10]
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(
            f"CREATE TABLE {table} (seq BIGSERIAL PRIMARY KEY, request_id TEXT, timestamp TEXT,"
            " level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER,"
            " payload TEXT NOT NULL)")
        conn.execute(f"""INSERT INTO {table} (payload) VALUES ('{{"tenant_id": "t1"}}')""")
    try:
        named = f"{dsn}{'&' if '?' in dsn else '?'}table={table}"
        assert fasten.upgrade_tenant_column(named, None, "api") == {
            "filled": 1, "skipped": 0, "index_built": True}
        assert fasten.upgrade_tenant_column(named, None, "api")["index_built"] is False
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(f"DROP TABLE IF EXISTS {table}")
