"""Optional persistence for the api and sys streams.

With a StreamStore attached, writes go to the ring and through to the store,
reads come from the store, and completeness is "store". Without one, the
stream is ring-only.
"""
import pytest

import fasten
from fasten.store import TenantUpgradePendingError
from fasten.store.sqlite import SQLiteStore
from fasten.store.stream import StreamStore


def _client():
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from fasten.reader.router import router as build_router

    app = FastAPI()
    app.include_router(build_router(dependencies=[]), prefix="/api/v1/logs")
    return TestClient(app)


def _init_with_streams(**stores):
    fasten.init(
        service_id="test-svc", node_id="test-node",
        audit_store=SQLiteStore(":memory:"),
        audit_store_failure_strategy="raise",
        **stores,
    )


# StreamStore

def test_streamstore_roundtrip_and_filter():
    s = StreamStore(":memory:", table="api_log", stream="api")
    s.insert({"method": "POST", "path": "/v1/checkout", "status": 502, "request_id": "r-A"})
    s.insert({"method": "GET", "path": "/v1/health", "status": 200, "request_id": "r-B"})

    # newest first
    allrows = s.query()
    assert [r["request_id"] for r in allrows] == ["r-B", "r-A"]
    assert [r["path"] for r in s.query(request_id="r-A")] == ["/v1/checkout"]
    # method and path are exact match, same as the ring
    assert len(s.query(method="POST")) == 1
    assert len(s.query(method="post")) == 0          # not case-folded
    assert len(s.query(path="/v1/checkout")) == 1
    assert len(s.query(path="checkout")) == 0        # not substring


def test_streamstore_survives_beyond_ring_capacity():
    """The ring drops old rows; the store keeps them."""
    s = StreamStore(":memory:", table="syslog", stream="sys")
    for i in range(5000):
        s.insert({"level": "info", "event": f"e{i}", "request_id": f"r-{i}"})
    assert s.count() == 5000
    # r-0 would have left a 2000-row ring long ago
    assert len(s.query(request_id="r-0")) == 1


# Through init and the reader

def test_api_persisted_reports_store_and_serves_from_store():
    _init_with_streams(api_store=StreamStore(":memory:", table="api_log", stream="api"))
    assert fasten.persisted_streams() == frozenset({"audit", "api"})

    t = fasten.transport()
    t.push_api({"method": "POST", "path": "/v1/checkout", "status": 502, "request_id": "r-1"})

    body = _client().get("/api/v1/logs/api?request_id=r-1").json()
    assert body["completeness"] == {"api": "store"}
    assert [r["path"] for r in body["rows"]] == ["/v1/checkout"]


def test_sys_persisted_depth_beyond_ring():
    """sys persisted: a request_id older than the ring window is still found."""
    _init_with_streams(syslog_store=StreamStore(":memory:", table="syslog", stream="sys"))
    t = fasten.transport()
    for i in range(3000):  # > default ring maxlen (2000)
        t.push_syslog({"level": "error", "event": "db.timeout", "request_id": f"r-{i}"})

    body = _client().get("/api/v1/logs/sys?request_id=r-0").json()
    assert body["completeness"] == {"sys": "store"}
    assert len(body["rows"]) == 1                              # survived ring churn


def test_unpersisted_streams_stay_ring():
    """With no stream store, reads come from the ring and completeness is 'ring'."""
    _init_with_streams()  # audit only
    assert fasten.persisted_streams() == frozenset({"audit"})

    t = fasten.transport()
    t.push_api({"method": "GET", "path": "/x", "request_id": "r-9"})
    body = _client().get("/api/v1/logs/api").json()
    assert body["completeness"] == {"api": "ring"}
    assert len(body["rows"]) == 1                              # served from ring


def test_write_through_keeps_ring_and_store_in_sync():
    """A push lands in both the ring and the store."""
    store = StreamStore(":memory:", table="api_log", stream="api")
    _init_with_streams(api_store=store)
    t = fasten.transport()
    t.push_api({"method": "GET", "path": "/y", "request_id": "r-7"})

    assert store.count() == 1
    assert len(t._api) == 1


def test_drainer_self_reports_persist_like_any_syslog_push(capsys):
    """Drainer events are persisted like any syslog push. With a syslog store
    attached, reads come only from the store, so they would otherwise be
    missing from the reader API."""
    _init_with_streams(syslog_store=StreamStore(":memory:", table="syslog", stream="sys"))
    t = fasten.transport()

    t.write_drainer_syslog({"level": "error", "event": "audit_enqueue_failed"})
    capsys.readouterr()  # the drainer path also writes the row to stderr

    rows = t.query_syslog(event="audit_enqueue_failed")  # served from the store
    assert len(rows) == 1
    assert rows[0]["request_id"]  # gets a sentinel id


_OLD_API = """CREATE TABLE api_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT,
    timestamp TEXT, level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT,
    status INTEGER, payload TEXT NOT NULL);
INSERT INTO api_log (payload) VALUES ('{"tenant_id": "t1"}');"""


def test_upgrade_tenant_column_fills_an_old_table(tmp_path):
    """Until the upgrade, a tenant-scoped count refuses; the upgrade, given
    the DSN, fills the table, and the store already open then serves it."""
    from ._sqlite_tool import sqlite_script

    path = tmp_path / "old.db"
    sqlite_script(path, _OLD_API)
    store = StreamStore(path, "api_log", "api")
    try:
        with pytest.raises(TenantUpgradePendingError) as refused:
            store.count_matching(tenant_id="t1")
        assert refused.value.table == "api_log"
        with pytest.raises(TenantUpgradePendingError):
            store.query(tenant_id="t1")
        got = fasten.upgrade_tenant_column(f"sqlite:///{path}", None, "api")
        assert got == {"filled": 1, "skipped": 0, "index_built": True}
        assert store.count_matching(tenant_id="t1") == 1
    finally:
        store.close()
    with pytest.raises(RuntimeError, match="table syslog does not exist"):
        fasten.upgrade_tenant_column(str(path), None, "sys")


def test_upgrade_tenant_column_takes_the_table_and_stream(tmp_path):
    """dsn, table and stream are all required, as in Go, JS and Rust."""
    with pytest.raises(TypeError):
        fasten.upgrade_tenant_column(f"sqlite:///{tmp_path / 'x.db'}")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        fasten.upgrade_tenant_column(f"sqlite:///{tmp_path / 'x.db'}", None)  # type: ignore[call-arg]
    assert not (tmp_path / "x.db").exists()


def test_the_cli_upgrades_the_table_a_dsn_names(tmp_path, capsys, monkeypatch):
    import json

    from fasten.cli import main as cli_main

    from ._sqlite_tool import sqlite_script

    monkeypatch.delenv("FASTEN_API_DSN", raising=False)
    monkeypatch.delenv("FASTEN_SYSLOG_DSN", raising=False)
    path = tmp_path / "old.db"
    sqlite_script(path, _OLD_API)
    argv = ["upgrade-tenant-column", "--stream", "api", "--dsn", f"sqlite:///{path}", "--json"]
    assert cli_main(argv) == 0
    assert json.loads(capsys.readouterr().out) == {"filled": 1, "skipped": 0, "index_built": True}
    assert cli_main(argv[:-1]) == 0
    assert capsys.readouterr().out == "filled 0 rows, skipped 0; tenant_id index already there\n"

    assert cli_main(["upgrade-tenant-column", "--stream", "sys"]) == 1
    assert capsys.readouterr().err == "fasten upgrade-tenant-column: pass --dsn or set FASTEN_SYSLOG_DSN\n"

    # --stream sys reads FASTEN_SYSLOG_DSN and the syslog table, which this
    # file lacks: the failure is one line on stderr, exit 1.
    monkeypatch.setenv("FASTEN_SYSLOG_DSN", f"sqlite:///{path}")
    assert cli_main(["upgrade-tenant-column", "--stream", "sys"]) == 1
    captured = capsys.readouterr()
    assert captured.err == "fasten upgrade-tenant-column: table syslog does not exist\n"
    assert "Traceback" not in captured.err + captured.out
    sqlite_script(path, _OLD_API.replace("api_log", "syslog"))
    assert cli_main(["upgrade-tenant-column", "--stream", "sys", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["filled"] == 1
