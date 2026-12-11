"""Cross-tenant isolation on reader endpoints.

Pins the enforcement contract: when ``router(tenant_scope=...)`` is
wired, every reader endpoint (`/audit`, `/correlate`, `/search`,
`/sys`, `/api`, `/topology`) IGNORES any caller-supplied ``?tenant_id=``
AND scopes the result to the resolved tenant. Tenant B cannot see
tenant A's rows via any known attack:

- passing ``?tenant_id=A``
- passing ``X-Request-ID: <known-A-request-id>`` to /correlate
- searching for a substring that only exists in A's rows
- topology enumeration of A's service_id / node_id values

The single-tenant baseline (``tenant_scope=None``) is untouched.
"""
from __future__ import annotations

import pytest

import fasten
from fasten.context import with_request_id
from fasten.store import TenantUpgradePendingError
from fasten.store.sqlite import SQLiteStore
from fasten.store.stream import StreamStore
from ._sqlite_tool import sqlite_exec


def _client(*, tenant_scope=None, enforce=False, raise_server_exceptions=True):
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from fasten.reader.router import router as build_router

    app = FastAPI()
    app.include_router(
        build_router(dependencies=[], tenant_scope=tenant_scope,
                     enforce_tenant_isolation=enforce),
        prefix="/api/v1/logs",
    )
    return TestClient(app, raise_server_exceptions=raise_server_exceptions)


def _init_shared_store(path: str = ":memory:"):
    """Init fasten with one shared audit store + stream stores, then emit
    rows for two different tenants A and B by re-initing the Engine per
    tenant (keeping the same store). Mirrors a hosted multi-tenant
    deployment where each tenant's process has its own Engine.tenant_id
    but all write into the shared physical store."""
    audit = SQLiteStore(path)
    api_s = StreamStore(":memory:", table="api_shared", stream="api")
    sys_s = StreamStore(":memory:", table="sys_shared", stream="sys")
    for tid, rid, marker in (("tenant-a", "req-a1", "aliceA@corp"),
                             ("tenant-b", "req-b1", "bobB@corp")):
        fasten.init(
            service_id="svc", node_id="n", tenant_id=tid,
            audit_store=audit,
            api_store=api_s, syslog_store=sys_s,
            audit_store_failure_strategy="raise",
            search_enabled=True,
        )
        with with_request_id(rid):
            fasten.emit(
                code="USER_CREATED", target=f"u-{tid}", actor="op",
                detail={"marker": marker},
            )
        t = fasten.transport()
        t.push_syslog({"event": "auth", "message": marker, "tenant_id": tid,
                       "request_id": rid,
                       "timestamp": "2026-08-22T10:00:00.000000Z"})
        t.push_api({"method": "GET", "path": f"/{tid}", "status": 200,
                    "tenant_id": tid, "request_id": rid,
                    "timestamp": "2026-08-22T10:00:00.000000Z"})
    # Re-init once more without a tenant_id so /audit/doctor and helpers
    # that read `_default._tenant_id` don't stick on tenant-b — the shared
    # store already holds tagged rows for both.
    fasten.init(
        service_id="svc", node_id="n",
        audit_store=audit,
        api_store=api_s, syslog_store=sys_s,
        audit_store_failure_strategy="raise",
        search_enabled=True,
    )
    return audit


# No scope hook

def test_no_scope_hook_keeps_current_behaviour():
    _init_shared_store()
    body = _client().get("/api/v1/logs/audit?limit=10").json()
    # Sees both tenants' rows — single-tenant / legacy baseline.
    tenants = {r["tenant_id"] for r in body["rows"]}
    assert tenants == {"tenant-a", "tenant-b"}


# enforce_tenant_isolation without a hook

def test_enforce_without_hook_refuses_construction():
    pytest.importorskip("fastapi")
    from fasten.reader.router import router as build_router
    with pytest.raises(RuntimeError, match="tenant_scope"):
        build_router(dependencies=[], enforce_tenant_isolation=True)


# /audit

def test_audit_endpoint_scopes_to_resolved_tenant():
    _init_shared_store()
    c = _client(tenant_scope=lambda _req: "tenant-a")
    body = c.get("/api/v1/logs/audit?limit=10").json()
    assert body["rows"]
    for r in body["rows"]:
        assert r["tenant_id"] == "tenant-a"


def test_audit_endpoint_ignores_caller_tenant_id_override():
    """Attack: tenant A caller passes ?tenant_id=tenant-b hoping to
    read B's rows. Scope hook must OVERRIDE the query param."""
    _init_shared_store()
    c = _client(tenant_scope=lambda _req: "tenant-a")
    body = c.get("/api/v1/logs/audit?tenant_id=tenant-b&limit=10").json()
    for r in body["rows"]:
        assert r["tenant_id"] == "tenant-a", (
            "?tenant_id= must not override the resolved scope"
        )


def test_audit_endpoint_401s_when_scope_returns_none():
    _init_shared_store()
    c = _client(tenant_scope=lambda _req: None)
    resp = c.get("/api/v1/logs/audit?limit=10")
    assert resp.status_code == 401


# /correlate

def test_correlate_cannot_pivot_across_tenants_via_request_id():
    """The known attack: tenant B knows tenant A's request_id (leaked
    log, header sniff), calls /correlate?request_id=<A's id>. Result
    must be empty for B — scope filter blocks cross-tenant read."""
    _init_shared_store()
    c = _client(tenant_scope=lambda _req: "tenant-b")
    body = c.get("/api/v1/logs/correlate?request_id=req-a1&limit=10").json()
    # audit block empty for B when the scope filter fires
    assert body["audit"] == []
    # api/sys post-filter drops any A-tenant rows
    for r in body["api"] + body["sys"]:
        assert r["tenant_id"] == "tenant-b"


def test_correlate_scoped_returns_own_tenant_rows():
    _init_shared_store()
    c = _client(tenant_scope=lambda _req: "tenant-a")
    body = c.get("/api/v1/logs/correlate?request_id=req-a1&limit=10").json()
    assert len(body["audit"]) >= 1
    for r in body["audit"] + body["api"] + body["sys"]:
        assert r["tenant_id"] == "tenant-a"


# /search

def test_search_audit_stream_scoped_to_tenant():
    _init_shared_store()
    # A's audit row contains "aliceA@corp"; B searching for it must
    # get zero even though the substring exists in the store.
    c = _client(tenant_scope=lambda _req: "tenant-b")
    body = c.get(
        "/api/v1/logs/search",
        params={"q": "aliceA@corp", "since": "2026-01-01T00:00:00Z",
                "streams": "audit"},
    ).json()
    assert body["counts"]["audit"] == 0


def test_search_sys_stream_scoped_to_tenant():
    _init_shared_store()
    c = _client(tenant_scope=lambda _req: "tenant-b")
    body = c.get(
        "/api/v1/logs/search",
        params={"q": "aliceA@corp", "since": "2026-01-01T00:00:00Z",
                "streams": "sys"},
    ).json()
    assert body["counts"]["sys"] == 0


# /sys and /api

def test_sys_endpoint_scoped_post_filter():
    _init_shared_store()
    c = _client(tenant_scope=lambda _req: "tenant-a")
    body = c.get("/api/v1/logs/sys?limit=10").json()
    for r in body["rows"]:
        assert r["tenant_id"] == "tenant-a"


def test_api_endpoint_scoped_post_filter():
    _init_shared_store()
    c = _client(tenant_scope=lambda _req: "tenant-a")
    body = c.get("/api/v1/logs/api?limit=10").json()
    for r in body["rows"]:
        assert r["tenant_id"] == "tenant-a"


# /topology

def test_topology_scoped_to_tenant():
    _init_shared_store()
    c = _client(tenant_scope=lambda _req: "tenant-a")
    body = c.get("/api/v1/logs/topology").json()
    for src in body["sources"]:
        assert src["tenant_id"] == "tenant-a"
    # tenants count must be 1 for a scoped read.
    assert body["tenants"] <= 1


# ── /audit/doctor ────────────────────────────────────────────────────────

def test_doctor_hides_host_tenant_id_from_a_scoped_caller():
    audit = _init_shared_store()
    fasten.init(service_id="svc", node_id="n", tenant_id="tenant-b",
                audit_store=audit, audit_store_failure_strategy="raise")
    body = _client().get("/api/v1/logs/audit/doctor").json()
    assert body["init"]["tenant_id"] == "tenant-b"
    assert body["store"]["rows"] == 2

    body = _client(tenant_scope=lambda r: "tenant-a").get(
        "/api/v1/logs/audit/doctor").json()
    assert body["init"]["tenant_id"] is None
    assert body["store"]["rows"] == 1
    assert body["chain"]["verified"] is True, body["chain"]
    assert body["chain"]["reason"] is None


def test_doctor_hides_the_broken_row_from_a_scoped_caller(tmp_path):
    path = str(tmp_path / "audit.db")
    _init_shared_store(path)
    [(row_id,)] = sqlite_exec(path, "SELECT id FROM audit_log WHERE tenant_id = 'tenant-b'")
    sqlite_exec(path, "UPDATE audit_log SET hash = 'x' WHERE id = ?", (row_id,))

    chain = _client().get("/api/v1/logs/audit/doctor").json()["chain"]
    assert row_id in chain["reason"]

    chain = _client(tenant_scope=lambda r: "tenant-a").get(
        "/api/v1/logs/audit/doctor").json()["chain"]
    assert chain["verified"] is False
    assert chain["breaks"] == 1
    assert row_id not in chain["reason"]
    assert chain["first_break_at"] is None


def test_a_scoped_stream_read_filters_before_its_limit():
    """The tenant filter runs on the tenant_id column before the limit, so
    another tenant's newer rows do not crowd the caller's out, and the
    correlate totals count the caller's rows."""
    _init_shared_store()
    t = fasten.transport()
    for _ in range(3):
        t.push_syslog({"event": "auth", "tenant_id": "tenant-b", "request_id": "req-a1",
                       "timestamp": "2026-08-22T11:00:00.000000Z"})
        t.push_api({"method": "GET", "path": "/b", "status": 200, "tenant_id": "tenant-b",
                    "request_id": "req-a1", "timestamp": "2026-08-22T11:00:00.000000Z"})
    c = _client(tenant_scope=lambda _r: "tenant-a")
    for path in ("/api/v1/logs/api?limit=1", "/api/v1/logs/sys?limit=1"):
        rows = c.get(path).json()["rows"]
        assert [r["tenant_id"] for r in rows] == ["tenant-a"], path
    body = c.get("/api/v1/logs/correlate?request_id=req-a1&limit=1").json()
    assert body["totals"]["api"] == 1 and body["totals"]["sys"] == 1
    assert [r["tenant_id"] for r in body["api"]] == ["tenant-a"]
    assert [r["tenant_id"] for r in body["sys"]] == ["tenant-a"]


class _UntenantedStore:
    """A stream store of the app's own whose query and count take no
    ``tenant_id``, as written before the filter existed."""

    def __init__(self, rows):
        self.rows = rows

    def query(self, *, limit=100, method=None, path=None, request_id=None, status=None,
              level=None, service_id=None, event=None, since=None, until=None):
        return [r for r in self.rows if request_id in (None, r.get("request_id"))][:limit]

    def count_matching(self, *, method=None, path=None, request_id=None, status=None,
                       level=None, service_id=None, event=None, since=None, until=None):
        return len(self.query(limit=10**9, request_id=request_id))


def test_a_store_without_tenant_id_serves_unscoped_reads():
    from fasten.transport.stdout import StdoutTransport
    rows = [{"request_id": "r1", "tenant_id": "tenant-a"}, {"request_id": "r2"}]
    store = _UntenantedStore(rows)
    t = StdoutTransport(api_store=store, syslog_store=store, output=lambda _l: None)
    assert t.query_api(request_id="r1") == rows[:1]
    assert t.query_syslog(request_id="r1", tenant_id=None) == rows[:1]
    assert t.count_api(request_id="r1", tenant_id=None) == 1
    assert t.count_syslog() == 2
    with pytest.raises(TypeError):
        t.query_api(request_id="r1", tenant_id="tenant-a")
    with pytest.raises(TypeError):
        t.count_syslog(tenant_id="tenant-a")


class _LooseStore(StreamStore):
    """A stream store of the app's own that takes ``tenant_id`` and ignores
    it."""

    def query(self, **kw):
        kw.pop("tenant_id", None)
        return super().query(**kw)

    def count_matching(self, **kw):
        kw.pop("tenant_id", None)
        return super().count_matching(**kw)


def _push_shared(t, a: int, b: int) -> None:
    """``a`` api and sys rows of tenant-a, then ``b`` of tenant-b, all with
    request_id shared."""
    for tid, n in (("tenant-a", a), ("tenant-b", b)):
        for _ in range(n):
            t.push_syslog({"event": "e", "tenant_id": tid, "request_id": "shared"})
            t.push_api({"method": "GET", "path": "/", "tenant_id": tid, "request_id": "shared"})


def test_correlate_totals_from_an_app_store_are_null_under_a_scope():
    """A store of the app's own may count every tenant's rows, so under a
    scope the api and sys totals, and their truncated, are None; the rows
    stay scoped. Unscoped totals are the store's counts."""
    fasten.init(service_id="svc", node_id="n",
                api_store=_LooseStore(":memory:", table="api_loose", stream="api"),
                syslog_store=_LooseStore(":memory:", table="sys_loose", stream="sys"))
    _push_shared(fasten.transport(), 2, 3)
    c = _client(tenant_scope=lambda _r: "tenant-a")
    for limit, kept in ((1, 0), (4, 1), (10, 2)):
        body = c.get(f"/api/v1/logs/correlate?request_id=shared&limit={limit}").json()
        for k in ("api", "sys"):
            assert body["counts"][k] == kept, (limit, k, body)
            assert body["totals"][k] is None, (limit, k, body)
            assert body["truncated"][k] is None, (limit, k, body)
    unscoped = _client().get("/api/v1/logs/correlate?request_id=shared&limit=1").json()
    assert unscoped["totals"]["api"] == 5


def test_correlate_totals_are_null_when_count_matching_is_set_on_the_instance():
    """An app that sets ``count_matching`` on fasten's own store, here to
    drop ``tenant_id``, gets null scoped totals, as with a store of its own."""
    stores = {k: StreamStore(":memory:", table=f"{k}_inst", stream=k) for k in ("api", "sys")}
    for s in stores.values():
        own = s.count_matching

        def loose(own=own, **kw):
            kw.pop("tenant_id", None)
            return own(**kw)

        s.count_matching = loose  # type: ignore[method-assign]
    fasten.init(service_id="svc", node_id="n", api_store=stores["api"], syslog_store=stores["sys"])
    _push_shared(fasten.transport(), 1, 1)
    body = _client(tenant_scope=lambda _r: "tenant-a").get(
        "/api/v1/logs/correlate?request_id=shared&limit=10").json()
    for k in ("api", "sys"):
        assert body["totals"][k] is None, body
        assert body["truncated"][k] is None, body


def test_correlate_totals_from_fasten_stores_are_exact():
    """fasten's own stores count by tenant, so the scoped totals are exact
    even when another tenant is named fasten.no-such-tenant."""
    fasten.init(service_id="svc", node_id="n",
                api_store=StreamStore(":memory:", table="api_exact", stream="api"),
                syslog_store=StreamStore(":memory:", table="sys_exact", stream="sys"))
    t = fasten.transport()
    t.push_syslog({"event": "e", "tenant_id": "fasten.no-such-tenant", "request_id": "shared"})
    t.push_api({"method": "GET", "path": "/", "tenant_id": "fasten.no-such-tenant", "request_id": "shared"})
    _push_shared(t, 2, 3)
    body = _client(tenant_scope=lambda _r: "tenant-a").get(
        "/api/v1/logs/correlate?request_id=shared&limit=1").json()
    for k in ("api", "sys"):
        assert body["counts"][k] == 1 and body["totals"][k] == 2, body
        assert body["truncated"][k] is True, body


def test_ring_only_correlate_totals_count_the_callers_rows():
    fasten.init(service_id="svc", node_id="n")
    _push_shared(fasten.transport(), 2, 3)
    body = _client(tenant_scope=lambda _r: "tenant-a").get(
        "/api/v1/logs/correlate?request_id=shared&limit=1").json()
    for k in ("api", "sys"):
        assert body["counts"][k] == 1 and body["totals"][k] == 2, body
        assert body["truncated"][k] is True, body


class _LooseAuditStore(SQLiteStore):
    """An audit store of the app's own that takes ``tenant_id`` and ignores
    it."""

    def query(self, **kw):
        kw.pop("tenant_id", None)
        return super().query(**kw)

    def count(self, **kw):
        kw.pop("tenant_id", None)
        return super().count(**kw)

    def search(self, **kw):
        kw.pop("tenant_id", None)
        return super().search(**kw)


def _init_audit_shared(audit, na: int = 2, nb: int = 3) -> None:
    """``na`` audit rows of tenant-a, then ``nb`` newer ones of tenant-b,
    all with request_id shared and detail note shared."""
    for tid, n in (("tenant-a", na), ("tenant-b", nb)):
        fasten.init(service_id="svc", node_id="n", tenant_id=tid, audit_store=audit,
                    audit_store_failure_strategy="raise")
        with with_request_id("shared"):
            for _ in range(n):
                fasten.emit(code="USER_CREATED", target="u", actor="op",
                            detail={"note": "shared"})
    fasten.init(service_id="svc", node_id="n", audit_store=audit,
                audit_store_failure_strategy="raise", search_enabled=True)


def _audit_reads(client):
    """/audit, /correlate (limit 1) and /audit/doctor for request_id shared."""
    audit = client.get("/api/v1/logs/audit?request_id=shared&limit=10").json()
    corr = client.get("/api/v1/logs/correlate?request_id=shared&limit=1").json()
    doctor = client.get("/api/v1/logs/audit/doctor").json()
    tenants = {r["tenant_id"] for r in audit["rows"] + corr["audit"]}
    if audit["rows"]:
        assert audit["next_after"] == audit["rows"][-1]["monotonic_seq"], audit
    totals = {"audit": audit["total"], "correlate": corr["totals"]["audit"],
              "truncated": corr["truncated"]["audit"], "doctor": doctor["store"]["rows"]}
    return audit["rows"], corr["audit"], tenants, totals


def test_audit_totals_from_an_app_store_are_null_under_a_scope():
    """An audit store of the app's own may count every tenant's rows, so
    under a scope its rows are scoped here and the /audit, /correlate and
    doctor totals are None. Unscoped totals are the store's counts."""
    _init_audit_shared(_LooseAuditStore(":memory:"))
    rows, _, tenants, totals = _audit_reads(_client(tenant_scope=lambda _r: "tenant-a"))
    assert len(rows) == 2 and tenants == {"tenant-a"}, (rows, tenants)
    assert totals == {"audit": None, "correlate": None, "truncated": None, "doctor": None}
    _, _, _, totals = _audit_reads(_client())
    assert (totals["audit"], totals["correlate"], totals["doctor"]) == (5, 5, 5), totals


def test_audit_totals_from_fasten_stores_are_exact():
    """fasten's own audit stores count by tenant, so the scoped totals are
    exact."""
    _init_audit_shared(SQLiteStore(":memory:"))
    rows, corr, tenants, totals = _audit_reads(_client(tenant_scope=lambda _r: "tenant-a"))
    assert len(rows) == 2 and len(corr) == 1 and tenants == {"tenant-a"}, (rows, corr)
    assert totals == {"audit": 2, "correlate": 2, "truncated": True, "doctor": 2}


def _walk_audit(client, limit: int) -> list[int]:
    """Follow /audit next_after until it is None; every row's seq."""
    seqs: list[int] = []
    params: dict = {"request_id": "shared", "limit": limit}
    for _ in range(100):
        resp = client.get("/api/v1/logs/audit", params=params)
        assert "tenant-b" not in resp.text, (limit, resp.text)
        body = resp.json()
        assert body["total"] is None, body
        seqs += [r["monotonic_seq"] for r in body["rows"]]
        if body["next_after"] is None:
            return seqs
        params["after"] = body["next_after"]
    raise AssertionError(f"limit {limit}: next_after never None")


@pytest.mark.parametrize("limit", [1, 2, 5, 20])
def test_audit_cursor_walks_past_other_tenants_pages(limit):
    """A store of the app's own that ignores tenant_id hands back pages of
    other tenants' rows; the scoped reader drops them but keeps the cursor,
    so a caller walking next_after gets each of its rows once, through
    empty pages."""
    _init_audit_shared(_LooseAuditStore(":memory:"), na=3, nb=10)
    seqs = _walk_audit(_client(tenant_scope=lambda _r: "tenant-a"), limit)
    assert len(seqs) == 3 and len(set(seqs)) == 3, seqs


def test_audit_totals_from_a_store_whose_instance_count_is_replaced_are_null():
    """A count replaced on one of fasten's own stores' instance may span
    every tenant, so under a scope the totals are None."""
    store = SQLiteStore(":memory:")
    _init_audit_shared(store)
    store.count = lambda **kw: SQLiteStore.count(store, **{**kw, "tenant_id": None})
    _, _, tenants, totals = _audit_reads(_client(tenant_scope=lambda _r: "tenant-a"))
    assert tenants == {"tenant-a"}
    assert totals == {"audit": None, "correlate": None, "truncated": None, "doctor": None}


@pytest.mark.parametrize("limit", [1, 2, 5, 20])
def test_search_and_correlate_from_a_store_that_ignores_the_tenant_are_scoped(limit):
    """A store of the app's own whose search and query ignore tenant_id
    still gives a scoped caller only its own audit rows."""
    _init_audit_shared(_LooseAuditStore(":memory:"), na=3, nb=10)
    c = _client(tenant_scope=lambda _r: "tenant-a")
    search = c.get("/api/v1/logs/search", params={
        "q": "shared", "since": "2000-01-01T00:00:00Z", "streams": "audit", "limit": limit})
    corr = c.get("/api/v1/logs/correlate", params={"request_id": "shared", "limit": limit})
    for resp in (search, corr):
        assert "tenant-b" not in resp.text, resp.text
    search_rows = [m["row"] for m in search.json()["matches"]]
    corr_rows = corr.json()["audit"]
    assert search.json()["counts"]["audit"] == len(search_rows)
    assert {r["tenant_id"] for r in search_rows + corr_rows} <= {"tenant-a"}
    assert corr.json()["totals"]["audit"] is None and corr.json()["truncated"]["audit"] is None
    if limit == 20:
        assert len(search_rows) == len(corr_rows) == 3, (search_rows, corr_rows)


def test_stream_reads_before_the_tenant_upgrade_are_503(tmp_path):
    """Before a stream table's tenant upgrade, a tenant-scoped /api, /sys
    or /correlate answers 503 naming the table and saying to run it, and
    logs reader_tenant_upgrade_pending with the same text; an unscoped read
    is served."""
    from unittest.mock import patch

    from ._sqlite_tool import sqlite_script

    path = tmp_path / "old.db"
    cols = ("seq INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT, timestamp TEXT, level TEXT, "
            "service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL")
    sqlite_script(path, f"CREATE TABLE api_old ({cols}); CREATE TABLE sys_old ({cols});")
    api_s = StreamStore(path, table="api_old", stream="api")
    sys_s = StreamStore(path, table="sys_old", stream="sys")
    try:
        fasten.init(service_id="svc", node_id="n", api_store=api_s, syslog_store=sys_s)
        c = _client(tenant_scope=lambda _r: "tenant-a")
        with patch.object(fasten.emitter._default, "_drainer_sys_log") as log:
            for p, params in (("api", {}), ("sys", {}), ("correlate", {"request_id": "r1"})):
                resp = c.get(f"/api/v1/logs/{p}", params=params)
                assert resp.status_code == 503, (p, resp.text)
                tables = {"api": ["api_old"], "sys": ["sys_old"]}.get(p, ["api_old", "sys_old"])
                assert resp.json()["detail"] in [str(TenantUpgradePendingError(t)) for t in tables]
        logged = [a for a in (call.args for call in log.call_args_list)
                  if a[1] == "reader_tenant_upgrade_pending"]
        assert len(logged) == 3, logged
        assert "run the tenant upgrade" in logged[0][2]["error"]
        assert _client().get("/api/v1/logs/api").status_code == 200
    finally:
        api_s.close()
        sys_s.close()


class _LookalikeStore(StreamStore):
    """A stream store of the app's own whose reads fail with text that reads
    like the tenant upgrade refusal."""

    def query(self, **kw):
        raise RuntimeError("password=hunter2: run the tenant upgrade")

    def count_matching(self, **kw):
        raise RuntimeError("password=hunter2: run the tenant upgrade")


def test_only_the_store_refusal_is_503():
    """Only a fasten store's TenantUpgradePendingError is a 503: another
    error whose text reads like it is a 500, and its text is in neither the
    body nor a reader_tenant_upgrade_pending sys line."""
    from unittest.mock import patch

    store = _LookalikeStore(":memory:", table="api_lookalike", stream="api")
    try:
        fasten.init(service_id="svc", node_id="n", api_store=store)
        c = _client(tenant_scope=lambda _r: "tenant-a", raise_server_exceptions=False)
        with patch.object(fasten.emitter._default, "_drainer_sys_log") as log:
            resp = c.get("/api/v1/logs/api")
        assert resp.status_code == 500, resp.text
        assert "hunter2" not in resp.text
        assert not [a for a in (call.args for call in log.call_args_list)
                    if a[1] == "reader_tenant_upgrade_pending" or "hunter2" in str(a)]
    finally:
        store.close()
