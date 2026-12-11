"""`fasten doctor`: read-only checks of env, stores, catalog and correlation.

It opens stores read-only and creates or alters nothing. Exits 1 if any
check fails. It does not emit a test row, since that would land in the
real audit log.
"""
from __future__ import annotations

import importlib
import json
import os
import re
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote_plus, unquote, urlencode, urlsplit, urlunsplit

from ..store.sqlite import dsn_scheme, is_keyword_dsn, sqlite_dsn_path


@dataclass
class CheckResult:
    name: str
    status: str       # "ok" | "warn" | "fail"
    message: str
    detail: dict[str, Any] | None = None


# A libpq key=value DSN ("host=db password=..."): init refuses it, and
# doctor neither prints nor opens it.
_KEYWORD_DSN = "unrecognised DSN (not shown; use a postgres:// URL)"
_TABLE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?")


def _describe(dsn: str, is_postgres: bool) -> str:
    """Backend and, for SQLite, the file path. Never the DSN itself."""
    if is_postgres:
        return "postgres"
    if "@" in dsn:
        return "sqlite (path hidden: the DSN has credentials)"
    return f"sqlite {sqlite_dsn_path(dsn) or '(no path)'}"


def _error_text(e: Exception, dsn: str) -> str:
    """``type: message``, unless the message may contain a DSN secret."""
    try:
        u = urlsplit(dsn)
        secrets = [u.password or ""] + [
            v for k, vs in parse_qs(u.query).items()
            if k.lower() in ("password", "sslpassword") for v in vs]
    except ValueError:
        u, secrets = None, []
    rest = dsn.partition("://")[2]
    # With no password or a raw @ in it, drivers may split it differently.
    unknown = u is None or (not u.password and "@" in rest) or rest.count("@") > 1
    text = f"{type(e).__name__}: {e}"
    forms = {f for s in secrets if s
             for f in (s, unquote(s), quote_plus(s), repr(s)[1:-1])}
    if unknown or any(f in text for f in forms):
        return f"{type(e).__name__} (details hidden: they may include the DSN password)"
    return text.replace(dsn, "<dsn>")


def _probe(dsn: str, is_postgres: bool, sqlite_path: str, default_table: str,
           audit: bool = False) -> int:
    """Rows a one-row sample of the table returns. Unlike the store
    constructors, it creates no file and no table and alters nothing. A
    Postgres table is opened read-only in fasten-core, which parses the DSN
    and connects as ``fasten.init`` will."""
    u = urlsplit(dsn)
    query = parse_qs(u.query)
    table = query.pop("table", [default_table])[0]
    if not _TABLE_RE.fullmatch(table):
        raise ValueError("invalid table name")
    if is_postgres:
        from .. import core_ffi
        query.setdefault("connect_timeout", ["5"])
        conninfo = urlunsplit(u._replace(query=urlencode(query, doseq=True)))
        if audit:
            handle = core_ffi.store_open_readonly("postgres", conninfo, table)
            try:
                return len(json.loads(
                    core_ffi.call_json("fasten_store_read", handle, b'{"limit":1}')))
            finally:
                core_ffi.store_close(handle)
        stream = "api" if default_table == "api_log" else "sys"
        handle = core_ffi.stream_open_readonly("postgres", conninfo, table, stream)
        try:
            return len(json.loads(core_ffi.call_json("fasten_stream_query", handle, b"{}", 1)))
        finally:
            core_ffi.stream_close(handle)
    if not sqlite_path or not os.path.isfile(sqlite_path):
        raise FileNotFoundError("SQLite file not found")
    lite = sqlite3.connect(Path(sqlite_path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        return len(lite.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchall())
    finally:
        lite.close()


def _check_store(name: str, dsn: str, is_postgres: bool, sqlite_path: str,
                 default_table: str, audit: bool = False) -> CheckResult:
    backend = _describe(dsn, is_postgres)
    try:
        rows = _probe(dsn, is_postgres, sqlite_path, default_table, audit)
    except Exception as e:  # noqa: BLE001 — diagnostic context, all failures relevant
        return CheckResult(name=name, status="fail", message=f"{backend}: {_error_text(e, dsn)}")
    return CheckResult(
        name=name, status="ok",
        message=f"{backend} (connected, sample query returned {rows} row[s])",
        detail={"backend": backend, "sample_rows": rows},
    )


def _glyph(status: str) -> str:
    return {"ok": "✓", "warn": "⚠", "fail": "✗"}[status]


def _check_env() -> CheckResult:
    sid = os.environ.get("FASTEN_SERVICE_ID")
    nid = os.environ.get("FASTEN_NODE_ID")
    tid = os.environ.get("FASTEN_TENANT_ID")
    if not sid or not nid:
        missing = [v for v, k in [("FASTEN_SERVICE_ID", sid), ("FASTEN_NODE_ID", nid)] if not k]
        return CheckResult(
            name="env",
            status="fail",
            message=f"missing required env: {', '.join(missing)}",
        )
    return CheckResult(
        name="env",
        status="ok",
        message=f"service_id={sid}, node_id={nid}" + (f", tenant_id={tid}" if tid else ""),
        detail={"service_id": sid, "node_id": nid, "tenant_id": tid},
    )


def _scheme_failure(name: str, dsn: str) -> CheckResult | None:
    """A failed check for a DSN init refuses for its scheme or form. The
    message names the scheme only when the DSN has one."""
    if is_keyword_dsn(dsn):
        return CheckResult(name=name, status="fail", message=_KEYWORD_DSN)
    scheme = dsn_scheme(dsn)
    try:
        if scheme:
            urlsplit(dsn)
    except ValueError:
        return CheckResult(name=name, status="fail", message="unparseable DSN")
    if scheme is None:
        return CheckResult(name=name, status="fail", message="DSN form not recognised")
    if scheme not in ("sqlite", "postgres", "postgresql", ""):
        return CheckResult(name=name, status="fail",
                           message=f"unsupported DSN scheme {scheme!r}")
    return None


def _check_audit_dsn() -> CheckResult:
    dsn = os.environ.get("FASTEN_AUDIT_DSN")
    if not dsn:
        return CheckResult(
            name="audit_dsn",
            status="fail",
            message=("not set: audit rows go to stdout only. "
                     "Set FASTEN_AUDIT_DSN for durable storage."),
        )
    # Same scheme test and SQLite path as the engine's audit store.
    failed = _scheme_failure("audit_dsn", dsn)
    if failed:
        return failed
    return _check_store("audit_dsn", dsn, dsn_scheme(dsn) in ("postgres", "postgresql"),
                        sqlite_dsn_path(dsn), "audit_log", audit=True)


def _check_api_dsn() -> CheckResult:
    dsn = os.environ.get("FASTEN_API_DSN")
    if not dsn:
        return CheckResult(
            name="api_dsn",
            status="ok",
            message=("not configured — ring-buffer only "
                     "(default; persist via FASTEN_API_DSN if needed)"),
        )
    # Same scheme test and SQLite path as the engine's stream store.
    failed = _scheme_failure("api_dsn", dsn)
    if failed:
        return failed
    return _check_store("api_dsn", dsn, dsn_scheme(dsn) in ("postgres", "postgresql"),
                        sqlite_dsn_path(dsn), "api_log")


def _check_catalog() -> CheckResult:
    from ..codes import registry
    reg = registry()
    if not reg:
        return CheckResult(
            name="catalog",
            status="warn",
            message="no codes registered — call fasten.codes.register(...) before emit()",
        )
    domains = sorted({m.domain for m in reg.values()})
    return CheckResult(
        name="catalog",
        status="ok",
        message=f"{len(reg)} codes across {len(domains)} domains: {', '.join(domains)}",
        detail={"codes": len(reg), "domains": domains},
    )


def _check_shim_http() -> CheckResult:
    try:
        importlib.import_module("fasten.shim.http")
        return CheckResult(
            name="shim_http",
            status="ok",
            message="fasten.shim.http importable (X-Request-ID correlation available)",
        )
    except ImportError as e:
        return CheckResult(
            name="shim_http",
            status="warn",
            message=(f"fasten.shim.http not importable: {e} "
                     "(HTTP correlation will not auto-propagate)"),
        )


def _check_correlation() -> CheckResult:
    from ..context import current_request_id
    rid = current_request_id()
    if rid is None:
        return CheckResult(
            name="correlation",
            status="ok",
            message=("current_request_id() = None "
                     "(no active request scope — expected for CLI invocation)"),
        )
    return CheckResult(
        name="correlation",
        status="ok",
        message=f"current_request_id() = {rid}",
        detail={"request_id": rid},
    )


_CHECKS = (
    _check_env,
    _check_audit_dsn,
    _check_api_dsn,
    _check_catalog,
    _check_shim_http,
    _check_correlation,
)


def run(as_json: bool = False) -> int:
    results = [check() for check in _CHECKS]
    failures = sum(1 for r in results if r.status == "fail")

    if as_json:
        print(json.dumps(
            {
                "results": [
                    {"name": r.name, "status": r.status, "message": r.message, "detail": r.detail}
                    for r in results
                ],
                "failures": failures,
            },
            indent=2,
        ))
    else:
        sys.stdout.write("fasten doctor\n")
        for r in results:
            sys.stdout.write(f"  {_glyph(r.status)} {r.name:13s} {r.message}\n")
        sys.stdout.write(
            f"\n{len(results) - failures}/{len(results)} checks passed"
            + (f" — {failures} failure(s)" if failures else "")
            + "\n"
        )

    return 1 if failures else 0
