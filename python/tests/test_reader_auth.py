"""Reader auth defaults.

1) router() without ``dependencies=`` raises RuntimeError when it is built.
2) require_bearer() is a ready-made dependency for apps without their own
   auth: 401 on a missing, malformed or wrong token, 200 on a match.
"""
from __future__ import annotations

import pytest

import fasten


def _init_engine():
    from fasten.store.sqlite import SQLiteStore
    fasten.init(
        service_id="svc", node_id="n",
        audit_store=SQLiteStore(":memory:"),
        audit_store_failure_strategy="raise",
    )


# router() requires dependencies=

def test_router_without_dependencies_raises():
    pytest.importorskip("fastapi")
    from fasten.reader.router import router

    with pytest.raises(RuntimeError, match=r"dependencies=.*required"):
        router()


def test_router_with_explicit_empty_deps_is_the_opt_in_no_auth():
    pytest.importorskip("fastapi")
    from fasten.reader.router import router
    r = router(dependencies=[])
    assert r is not None


# require_bearer()

def test_require_bearer_unset_env_raises_at_wire_time(monkeypatch):
    pytest.importorskip("fastapi")
    from fasten.reader import require_bearer

    monkeypatch.delenv("FASTEN_READER_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match=r"FASTEN_READER_TOKEN.*unset"):
        require_bearer()


def _client_with_bearer(monkeypatch, token: str):
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient
    from fasten.reader import require_bearer
    from fasten.reader.router import router

    _init_engine()
    monkeypatch.setenv("FASTEN_READER_TOKEN", token)
    app = FastAPI()
    app.include_router(
        router(dependencies=[Depends(require_bearer())]),
        prefix="/api/v1/logs",
    )
    return TestClient(app)


def test_require_bearer_missing_header_returns_401(monkeypatch):
    pytest.importorskip("fastapi")
    c = _client_with_bearer(monkeypatch, "s3cret")
    r = c.get("/api/v1/logs/audit")
    assert r.status_code == 401


def test_require_bearer_wrong_scheme_returns_401(monkeypatch):
    pytest.importorskip("fastapi")
    c = _client_with_bearer(monkeypatch, "s3cret")
    r = c.get("/api/v1/logs/audit", headers={"Authorization": "Basic s3cret"})
    assert r.status_code == 401


def test_require_bearer_wrong_token_returns_401(monkeypatch):
    pytest.importorskip("fastapi")
    c = _client_with_bearer(monkeypatch, "s3cret")
    r = c.get("/api/v1/logs/audit", headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401


def test_require_bearer_matching_token_passes_through(monkeypatch):
    pytest.importorskip("fastapi")
    c = _client_with_bearer(monkeypatch, "s3cret")
    r = c.get("/api/v1/logs/audit", headers={"Authorization": "Bearer s3cret"})
    assert r.status_code == 200


# reader_no_auth_exposed

def _exposed_warnings(base_url: str, dependencies, capsys) -> list[dict]:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from fasten.reader.router import router

    _init_engine()
    app = FastAPI()
    app.include_router(router(dependencies=dependencies), prefix="/logs")
    client = TestClient(app, base_url=base_url)
    for _ in range(2):
        client.get("/logs/topology")
    rows = fasten.transport()._syslog.query(limit=1000, event="reader_no_auth_exposed")
    err = [line for line in capsys.readouterr().err.splitlines() if "reader_no_auth_exposed" in line]
    assert len(err) == len(rows)
    return rows


def test_no_auth_router_warns_once_on_a_non_loopback_address(capsys):
    pytest.importorskip("fastapi")
    rows = _exposed_warnings("http://10.1.2.3:8000", [], capsys)
    assert len(rows) == 1
    assert rows[0]["level"] == "warn" and rows[0]["addr"] == "10.1.2.3:8000"


@pytest.mark.parametrize("base_url", ["http://127.0.0.1:8000", "http://127.9.9.9:8000",
                                      "http://localhost:8000"])
def test_no_auth_router_on_loopback_does_not_warn(base_url, capsys):
    pytest.importorskip("fastapi")
    assert _exposed_warnings(base_url, [], capsys) == []


def test_router_with_auth_on_a_non_loopback_address_does_not_warn(capsys):
    pytest.importorskip("fastapi")
    from fastapi import Depends
    assert _exposed_warnings("http://10.1.2.3:8000", [Depends(lambda: None)], capsys) == []


def _standalone_warnings(transport, capsys) -> list[str]:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from fasten.reader.router import router
    from fasten.store.sqlite import SQLiteStore

    app = FastAPI()
    app.include_router(router(dependencies=[], store=SQLiteStore(":memory:"), transport=transport),
                       prefix="/logs")
    client = TestClient(app, base_url="http://10.1.2.3:8000")
    for _ in range(2):
        client.get("/logs/topology")
    return [line for line in capsys.readouterr().err.splitlines() if "reader_no_auth_exposed" in line]


def test_standalone_no_auth_router_warns_through_its_own_transport(capsys):
    pytest.importorskip("fastapi")
    from fasten.transport.stdout import StdoutTransport

    assert fasten.transport() is None
    tr = StdoutTransport(service_id="svc")
    err = _standalone_warnings(tr, capsys)
    rows = tr._syslog.query(limit=1000, event="reader_no_auth_exposed")
    assert len(err) == 1 and len(rows) == 1
    assert rows[0]["level"] == "warn" and rows[0]["addr"] == "10.1.2.3:8000"
    assert rows[0]["service_id"] == "svc"


def test_no_auth_router_with_no_transport_warns_on_stderr(capsys):
    pytest.importorskip("fastapi")
    import json

    assert fasten.transport() is None
    err = _standalone_warnings(None, capsys)
    assert len(err) == 1
    line = json.loads(err[0])
    assert line["level"] == "warn" and line["addr"] == "10.1.2.3:8000"


def test_served_on_reads_ipv6_and_unix_sockets():
    pytest.importorskip("fastapi")
    from fasten.reader.router import _served_on
    assert _served_on({"server": ("::1", 8000)}) == ("[::1]:8000", False)
    assert _served_on({"server": ("::ffff:127.0.0.1", 8000)}) == ("[::ffff:127.0.0.1]:8000", False)
    assert _served_on({"server": ("2001:db8::1", 8000)}) == ("[2001:db8::1]:8000", True)
    assert _served_on({"server": ("/run/app.sock", None)}) == ("", False)


# reader_tenant_unscoped

class _FailingStore:
    """An audit store whose query fails for request_id "boom"."""

    def __init__(self, inner):
        self._inner = inner

    def query(self, **kw):
        if kw.get("request_id") == "boom":
            raise RuntimeError("store down")
        return self._inner.query(**kw)

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _tenant_warnings(tenant_scope, requests: list[tuple[str, int]], *, store=True,
                     failing=False) -> list[dict]:
    from fastapi import Depends, FastAPI, Header, HTTPException
    from fastapi.testclient import TestClient
    from fasten.reader.router import router
    from fasten.transport.stdout import StdoutTransport

    def auth(x_ok: str = Header(default="")) -> None:
        if x_ok != "1":
            raise HTTPException(status_code=401)

    if store:
        _init_engine()
        tr = fasten.transport()
    else:
        tr = StdoutTransport(service_id="svc")
    app = FastAPI()
    own = _FailingStore(fasten.audit_store()) if failing else None
    app.include_router(router(dependencies=[Depends(auth)], tenant_scope=tenant_scope,
                              transport=tr, store=own), prefix="/logs")
    client = TestClient(app, raise_server_exceptions=False)
    for target, status in requests:
        headers = {} if status == 401 else {"x-ok": "1"}
        assert client.get("/logs" + target, headers=headers).status_code == status, target
    return tr._syslog.query(limit=1000, event="reader_tenant_unscoped")


def test_unscoped_router_warns_once_on_a_request_naming_a_tenant():
    pytest.importorskip("fastapi")
    rows = _tenant_warnings(None, [
        ("/audit", 200), ("/audit?tenant_id=", 200), ("/sys?tenant_id=acme", 200),
        ("/audit?tenant_id=acme", 401), ("/audit?tenant_id=acme&limit=0", 422),
    ])
    assert rows == []
    rows = _tenant_warnings(None, [
        ("/audit?tenant_id=acme", 401), ("/audit?tenant_id=acme", 200), ("/audit?tenant_id=beta", 200),
    ])
    assert len(rows) == 1
    assert rows[0]["level"] == "warn" and rows[0]["path"] == "/logs/audit"


def test_unscoped_router_does_not_warn_when_the_store_fails():
    pytest.importorskip("fastapi")
    assert _tenant_warnings(None, [("/audit?tenant_id=acme&request_id=boom", 500)], failing=True) == []
    rows = _tenant_warnings(None, [
        ("/audit?tenant_id=acme&request_id=boom", 500), ("/audit?tenant_id=acme", 200),
    ], failing=True)
    assert len(rows) == 1


def test_unscoped_router_without_a_store_does_not_warn():
    pytest.importorskip("fastapi")
    assert _tenant_warnings(None, [("/audit?tenant_id=acme", 200)], store=False) == []


def test_scoped_router_does_not_warn():
    pytest.importorskip("fastapi")
    assert _tenant_warnings(lambda request: "acme",
                            [("/audit?tenant_id=beta", 200), ("/audit?tenant_id=acme", 200)]) == []


def test_a_failed_warning_write_does_not_fail_the_request(monkeypatch):
    pytest.importorskip("fastapi")
    from fasten.transport.stdout import StdoutTransport

    def fail(self, payload):
        raise OSError("closed")

    monkeypatch.setattr(StdoutTransport, "write_drainer_syslog", fail)
    assert _tenant_warnings(None, [("/audit?tenant_id=acme", 200)]) == []
