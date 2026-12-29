"""sys and api rows carry the engine's configured tenant_id (persistent-streams
§2.1), so a tenant-scoped reader returns them: the configured tenant wins over
one a row carries, and with none configured a row keeps its own."""
from __future__ import annotations

import json
import logging

import pytest

import fasten
from fasten.shim.stdlib import LoggingHandler
from fasten.store.stream import StreamStore
from fasten.transport.stdout import StdoutTransport


def _transport(tenant_id):
    lines: list[str] = []
    api = StreamStore(":memory:", table="api_t", stream="api")
    sys_s = StreamStore(":memory:", table="sys_t", stream="sys")
    t = StdoutTransport(api_store=api, syslog_store=sys_s, tenant_id=tenant_id,
                        output=lines.append)
    return t, api, sys_s, lines


@pytest.mark.parametrize("own", [None, "tenant-b"])
def test_the_configured_tenant_is_on_every_copy_of_a_row(own):
    t, api, sys_s, lines = _transport("tenant-a")
    extra = {} if own is None else {"tenant_id": own}
    t.write_syslog({"event": "e", "request_id": "r1", **extra})
    t.push_syslog({"event": "e", "request_id": "r1", **extra})
    t.write_drainer_syslog({"event": "e", "request_id": "r1", **extra})
    t.write_api({"method": "GET", "path": "/x", "status": 200, "request_id": "r1", **extra})
    t.push_api({"method": "GET", "path": "/x", "status": 200, "request_id": "r1", **extra})
    # Rings and stores hold every row; stdout has the two written lines (the
    # drainer's goes to stderr).
    copies = (t._syslog.query(limit=10) + t._api.query(limit=10)
              + sys_s.query(limit=10) + api.query(limit=10)
              + [json.loads(line) for line in lines])
    assert len(copies) == 3 + 2 + 3 + 2 + 2
    assert {r.get("tenant_id") for r in copies} == {"tenant-a"}


def test_with_no_tenant_configured_a_row_keeps_its_own_and_gets_none():
    t, api, sys_s, lines = _transport(None)
    t.write_syslog({"event": "e", "request_id": "r1", "tenant_id": "tenant-b"})
    t.write_api({"method": "GET", "path": "/x", "status": 200, "request_id": "r2"})
    assert [r["tenant_id"] for r in sys_s.query(limit=10)] == ["tenant-b"]
    assert "tenant_id" not in api.query(limit=10)[0]
    assert [json.loads(line).get("tenant_id") for line in lines] == ["tenant-b", None]


def _client(tenant):
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from fasten.reader.router import router as build_router
    from fasten.shim.http import APILogger, RequestIDMiddleware

    app = FastAPI()

    @app.get("/work")
    def work() -> dict[str, bool]:
        fasten.log.info("work_done", note="tenant-marker")
        logging.getLogger("app.work").warning("stdlib tenant-marker")
        return {"ok": True}

    app.include_router(build_router(dependencies=[], tenant_scope=lambda _req: tenant),
                       prefix="/logs")
    return TestClient(RequestIDMiddleware(APILogger(app)))


def test_a_scoped_reader_returns_the_rows_its_tenant_wrote():
    fasten.init(service_id="svc", node_id="n", tenant_id="tenant-a",
                api_store=StreamStore(":memory:", table="api_t", stream="api"),
                syslog_store=StreamStore(":memory:", table="sys_t", stream="sys"),
                search_enabled=True)
    handler = LoggingHandler()
    logging.getLogger("app.work").addHandler(handler)
    try:
        own = _client("tenant-a")
        assert own.get("/work", headers={"X-Request-ID": "req-tenant-1"}).status_code == 200

        sys_rows = own.get("/logs/sys", params={"request_id": "req-tenant-1"}).json()["rows"]
        assert {r["event"] for r in sys_rows} >= {"work_done"}
        assert len(sys_rows) >= 2  # fasten.log and the stdlib handler
        api_rows = own.get("/logs/api", params={"request_id": "req-tenant-1"}).json()["rows"]
        assert [r["path"] for r in api_rows] == ["/work"]
        counts = own.get("/logs/correlate", params={"request_id": "req-tenant-1"}).json()["counts"]
        assert counts["sys"] >= 2 and counts["api"] == 1
        found = own.get("/logs/search", params={
            "q": "tenant-marker", "since": "2026-01-01T00:00:00Z", "streams": "sys"}).json()
        assert found["counts"]["sys"] >= 2
        found = own.get("/logs/search", params={
            "q": "/work", "since": "2026-01-01T00:00:00Z", "streams": "api"}).json()
        assert found["counts"]["api"] >= 1

        other = _client("tenant-b")
        counts = other.get("/logs/correlate",
                           params={"request_id": "req-tenant-1"}).json()["counts"]
        assert counts["sys"] == 0 and counts["api"] == 0
    finally:
        logging.getLogger("app.work").removeHandler(handler)
