"""Size and depth caps:

  1) Per-row byte cap (FASTEN_MAX_DETAIL_BYTES, default 64 KiB). Oversize
     payloads are replaced with a `_truncated: true` marker.
  2) A detail nested deeper than its row holds does not crash emit(); it is
     stored as `<unredactable>`.
  3) `q=` max_length on /sys, /api, /search: 422 above 1024 chars.
"""
from __future__ import annotations

import pytest

import fasten
from fasten.redact import Redactor


# 1) byte cap

def test_redact_returns_truncated_marker_for_oversize_dict():
    r = Redactor()
    big = {"blob": "x" * 100_000}  # > 64 KiB default
    out = r.redact(big)
    assert out.get("_truncated") is True
    assert out.get("_max_detail_bytes") == 64 * 1024
    assert "blob" not in out  # original PII-suspect payload dropped


def test_redact_respects_env_override(monkeypatch):
    monkeypatch.setenv("FASTEN_MAX_DETAIL_BYTES", "256")
    r = Redactor()
    out = r.redact({"x": "y" * 500})
    assert out["_truncated"] is True
    assert out["_max_detail_bytes"] == 256


def test_redact_leaves_small_payload_alone():
    r = Redactor()
    out = r.redact({"user": "alice", "action": "login"})
    assert out.get("_truncated") is not True
    assert out == {"user": "alice", "action": "login"}


# 2) deep nesting

def _nested(depth: int) -> dict:
    root = {}
    cur = root
    for _ in range(depth):
        nxt = {}
        cur["n"] = nxt
        cur = nxt
    cur["leaf"] = True
    return root


def test_redact_returns_unredactable_on_deep_nesting():
    r = Redactor()
    # 200 > serde_json's 128 recursion limit, so fasten-core returns an error.
    out = r.redact(_nested(200))
    assert out.get("_redact_failed") is True
    assert out.get("_summary") == "<unredactable>"


def test_emit_survives_deep_nesting_and_stores_marker():
    from fasten.store.sqlite import SQLiteStore
    store = SQLiteStore(":memory:")
    fasten.init(
        service_id="svc", node_id="n",
        audit_store=store,
        audit_store_failure_strategy="raise",
    )
    row = fasten.emit(
        code="USER_CREATED", target="u-1", actor="op",
        detail=_nested(200),
    )
    # emit does not raise, and the row carries the marker instead of the payload.
    assert row.detail.get("_redact_failed") is True


def test_detail_redaction_stops_where_its_row_does():
    r = Redactor()
    # _nested(126) is 127 objects, as deep as a row's detail may be.
    assert r.redact(_nested(126), detail=True) == _nested(126)
    assert r.redact(_nested(127), detail=True)["_redact_failed"] is True
    assert r.redact(_nested(127)) == _nested(127)
    native = {1: _nested(125)}
    assert r.redact(native, detail=True) == native
    assert r.redact({1: _nested(126)}, detail=True)["_redact_failed"] is True


@pytest.mark.parametrize("strategy", ["raise", "queue"])
def test_emit_stores_a_detail_at_the_row_limit(strategy):
    from fasten.store.sqlite import SQLiteStore
    store = SQLiteStore(":memory:")
    fasten.init(
        service_id="svc", node_id="n",
        audit_store=store,
        audit_store_failure_strategy=strategy,
    )
    kept = fasten.emit(code="USER_CREATED", target="u-1", actor="op", detail=_nested(126))
    marked = fasten.emit(code="USER_CREATED", target="u-2", actor="op", detail=_nested(127))
    assert kept.detail == _nested(126)
    assert marked.detail.get("_redact_failed") is True
    assert fasten.flush(timeout=5.0)
    stored = {r.target: r.detail for r in store.query()}
    assert stored == {"u-1": _nested(126), "u-2": marked.detail}


def test_an_oversize_sys_line_keeps_its_envelope(capsys):
    """Over the cap the fields become the marker, but the line still says
    when, where and what."""
    import json

    fasten.init(service_id="svc", node_id="n")
    capsys.readouterr()
    with fasten.with_request_id("req-big"):
        fasten.log.warn("big.payload", blob="x" * 100_000)
    line = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert line["_truncated"] is True and "blob" not in line
    assert (line["shape"], line["level"], line["event"]) == ("sys", "warning", "big.payload")
    assert (line["request_id"], line["service_id"]) == ("req-big", "svc")
    assert line["timestamp"]


def test_an_oversize_event_is_not_printed(capsys):
    import json

    fasten.init(service_id="svc", node_id="n")
    capsys.readouterr()
    fasten.log.info("e" * 100_000)
    line = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert (line["_truncated"], line["event"], line["level"]) == (True, "<truncated>", "info")


def test_a_secret_in_the_event_of_an_oversize_line_is_still_redacted(capsys):
    import json

    fasten.init(service_id="svc", node_id="n")
    capsys.readouterr()
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl"
    fasten.log.info(f"login token {jwt}", blob="x" * 100_000)
    out = capsys.readouterr().out
    assert jwt not in out
    assert json.loads(out.splitlines()[-1])["_truncated"] is True


def test_an_oversize_api_row_keeps_its_envelope(capsys):
    import json

    fasten.init(service_id="svc", node_id="n")
    capsys.readouterr()
    fasten.transport().write_api({"method": "GET", "path": "/x", "status": 200,
                                  "duration_ms": 3, "request_id": "r-1",
                                  "timestamp": "2026-01-01T00:00:00.000000Z",
                                  "extra": "y" * 100_000})
    line = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert line["_truncated"] is True and "extra" not in line
    assert (line["shape"], line["method"], line["path"], line["status"]) == ("api", "GET", "/x", 200)


# 3) q= max_length on reader endpoints

def _client_search_enabled():
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from fasten.store.sqlite import SQLiteStore
    from fasten.store.stream import StreamStore
    from fasten.reader.router import router as build_router

    fasten.init(
        service_id="svc", node_id="n",
        audit_store=SQLiteStore(":memory:"),
        api_store=StreamStore(":memory:", table="api_dos", stream="api"),
        syslog_store=StreamStore(":memory:", table="sys_dos", stream="sys"),
        audit_store_failure_strategy="raise",
        search_enabled=True,
    )
    app = FastAPI()
    app.include_router(build_router(dependencies=[]), prefix="/api/v1/logs")
    return TestClient(app)


def test_sys_q_over_1024_returns_422():
    c = _client_search_enabled()
    q = "x" * 1025
    r = c.get(f"/api/v1/logs/sys?q={q}&since=2020-01-01T00:00:00Z")
    assert r.status_code == 422


def test_search_q_over_1024_returns_422():
    c = _client_search_enabled()
    q = "x" * 1025
    r = c.get(f"/api/v1/logs/search?q={q}&since=2020-01-01T00:00:00Z")
    assert r.status_code == 422


def test_api_q_over_1024_returns_422():
    # /api rejects any q= with 400, but FastAPI's query validation runs
    # first, so an oversized q gets 422.
    c = _client_search_enabled()
    q = "x" * 1025
    r = c.get(f"/api/v1/logs/api?q={q}")
    assert r.status_code == 422


def test_sys_q_at_limit_accepted():
    c = _client_search_enabled()
    q = "x" * 1024
    r = c.get(f"/api/v1/logs/sys?q={q}&since=2020-01-01T00:00:00Z")
    # 200 with no matches. The cap includes 1024.
    assert r.status_code == 200


def test_an_oversize_line_from_the_logging_bridge_keeps_its_envelope():
    """The stdlib handler redacts the row itself: it keeps the envelope, and
    the request id it read, rather than the marker alone and an orphan id."""
    import logging

    from fasten.shim.stdlib import LoggingHandler

    fasten.init(service_id="svc", node_id="n")
    log = logging.getLogger("app.big")
    log.propagate = False
    handler = LoggingHandler()
    log.addHandler(handler)
    try:
        with fasten.with_request_id("req-real"):
            log.warning("big.line", extra={"blob": "x" * 100_000})
    finally:
        log.removeHandler(handler)
    row = fasten.transport().query_syslog()[-1]
    assert row["_truncated"] is True and "blob" not in row
    assert (row["event"], row["level"], row["logger"], row["request_id"]) == (
        "big.line", "warning", "app.big", "req-real")
    assert row["timestamp"]


def test_a_logging_handler_with_a_redactor_of_its_own_keeps_the_envelope():
    import logging

    from fasten.shim.stdlib import LoggingHandler

    class Own:
        def __init__(self):
            self._inner = Redactor(extra_keys=["note"])

        def redact(self, value):
            return self._inner.redact(value)

    fasten.init(service_id="svc", node_id="n")
    log = logging.getLogger("app.own")
    log.propagate = False
    handler = LoggingHandler(redactor=Own())
    log.addHandler(handler)
    try:
        with fasten.with_request_id("req-own"):
            log.warning("big.line", extra={"blob": "x" * 100_000, "note": "n"})
            log.warning("e" * 1000, extra={"blob": "x" * 100_000})
            log.warning("e" * 100_000)
    finally:
        log.removeHandler(handler)
    # Newest first.
    huge_event, long_event, row = fasten.transport().query_syslog()[:3]
    assert row["_truncated"] is True and "blob" not in row
    assert (row["event"], row["level"], row["logger"], row["request_id"]) == (
        "big.line", "warning", "app.own", "req-own")
    assert row["timestamp"]
    assert long_event["_truncated"] is True
    assert long_event["event"] == "e" * 256
    assert huge_event["_truncated"] is True and huge_event["event"] == "<truncated>"


def test_only_scalar_envelope_values_are_put_back(capsys):
    """A list or dict in an envelope field would carry the line past the cap
    again, or not fit its column: it is left out."""
    import json

    fasten.init(service_id="svc", node_id="n")
    capsys.readouterr()
    fasten.log.warn("e", service_id=["s" * 60_000], node_id={"k": "v"}, blob="x" * 100_000)
    out = capsys.readouterr().out.splitlines()[-1]
    line = json.loads(out)
    assert line["_truncated"] is True
    assert "service_id" not in line and "node_id" not in line
    assert len(out) < 2_000
