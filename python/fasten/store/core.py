"""The audit stores are fasten-core's: SQLiteStore and PostgresStore open a
store in libfasten_core and call it over the C ABI, so every SDK numbers,
seals, reads and purges rows the same way."""
from __future__ import annotations

import dataclasses
import json
import logging
import os
import threading
import weakref
from datetime import datetime
from typing import TYPE_CHECKING, Any, Callable, NamedTuple, Optional, TypeVar

from .. import core_ffi as _ffi
from ..attrs import AuditRow
from ..canonical_ts import canonical_ts
from ._limit import read_limit

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .repo import IngestResult

logger = logging.getLogger(__name__)

_T = TypeVar("_T")


class ChainTip(NamedTuple):
    """A node's sealed row with the highest seq: what a checkpoint records."""
    source_node_id: str
    monotonic_seq: int
    hash: str


def _row_json(row: AuditRow) -> str:
    return json.dumps(row.to_dict(), default=str)


def _row(d: dict[str, Any]) -> AuditRow:
    # A stored row without a form was hashed, if at all, as form "1".
    return AuditRow.from_wire({**d, "canonical_form_id": d.get("canonical_form_id") or "1"})


def _rows(text: str) -> list[AuditRow]:
    return [_row(d) for d in json.loads(text)]


# Serialises the reopen in a forked child (see _CoreHandle._h). New in each
# child, since another thread may have held it at the fork.
_reopen_lock = threading.Lock()


def _new_reopen_lock() -> None:
    global _reopen_lock
    _reopen_lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_new_reopen_lock)


def _close_if_owner(export: str, handle: Any, pid: int) -> None:
    """Close ``handle`` only in the process that opened it. A forked child
    closing the copy it inherited would end the parent's PostgreSQL sessions,
    and could wait forever for calls the parent had running at the fork."""
    if os.getpid() == pid:
        _ffi.close_handle(export, handle)


class _CoreHandle:
    """A fasten-core store handle. ``_prefix`` names its exports
    (``fasten_store_`` or ``fasten_stream_``) and ``_open`` the one that
    opens it. Thread-safe: core serialises what must not overlap, and
    ``close`` waits for calls running here."""

    _prefix: str
    _open: str

    def __init__(self, backend: str, connstr: str, table: str,
                 options: Optional[dict[str, Any]] = None,
                 stream: Optional[str] = None) -> None:
        self._table = table
        # Failed inserts the caller dropped (see note_write_failure). Any
        # makes the reader report "store-degraded"; it never resets.
        self._write_failures = 0
        self._open_args = (backend, connstr, table, options, stream)
        self._closed = False
        self._calls = 0     # calls inside core; close waits for them
        self._idle = threading.Condition()
        try:
            self._adopt(_ffi.open_handle(self._open, *self._open_args))
        except RuntimeError as e:
            if getattr(e, "rc", None) == _ffi.ERR_BAD_TABLE:
                raise ValueError(str(e)) from None
            raise

    def _adopt(self, handle: Any) -> None:
        self._handle: Any = handle
        self._pid = os.getpid()
        self._close = weakref.finalize(
            self, _close_if_owner, f"{self._prefix}close", handle, self._pid)
        # Not at exit: close waits for calls still running, such as one
        # Engine.close gave up on, and the OS frees the handle anyway.
        # typeshed's weakref.finalize leaves the settable atexit out of
        # its __slots__.
        self._close.atexit = False  # type: ignore[misc]

    def _forked(self, reopen: bool) -> None:
        """In a forked child, drop the call state copied from the parent and,
        with ``reopen``, open a handle of its own: the parent's may have been
        in a call at the fork, and its SQLite locks stay with the parent.
        ``:memory:`` keeps the copy the child inherited."""
        if self._pid != os.getpid():
            with _reopen_lock:
                if self._pid != os.getpid():
                    # Another thread may have held these at the fork.
                    self._idle, self._calls = threading.Condition(), 0
                    if not reopen or self._closed or self._open_args[1] == ":memory:":
                        self._pid = os.getpid()
                    else:
                        self._adopt(_ffi.open_handle(self._open, *self._open_args))

    def _enter(self) -> Any:
        """The handle for a call, counted until ``_leave``. A forked child
        opens its own on first use."""
        self._forked(reopen=True)
        with self._idle:
            if self._closed:
                raise RuntimeError("fasten: the store is closed")
            self._calls += 1
            return self._handle

    def _leave(self) -> None:
        with self._idle:
            self._calls -= 1
            if not self._calls:
                self._idle.notify_all()

    def _using(self, fn: Callable[[Any], _T]) -> _T:
        handle = self._enter()
        try:
            return fn(handle)
        finally:
            self._leave()

    def close(self) -> None:
        """Close the store, once the calls running on other threads return.
        A call after it raises RuntimeError. In a forked child that has not
        used the store, it closes nothing and waits for nothing: the handle
        and the calls on it are the parent's."""
        self._forked(reopen=False)
        with self._idle:
            if self._closed:
                return
            self._closed = True
            self._idle.wait_for(lambda: not self._calls)
        self._close()

    def _call(self, name: str, *args: Any) -> str:
        return self._using(lambda h: _ffi.call_json(self._prefix + name, h, *args))

    def _count(self, name: str, *args: Any) -> int:
        return self._using(lambda h: _ffi.call_count(self._prefix + name, h, *args))

    def _do(self, name: str, *args: Any) -> None:
        self._using(lambda h: _ffi.call(self._prefix + name, h, *args))

    def note_write_failure(self) -> None:
        """Record an insert failure the caller dropped instead of raising."""
        self._write_failures += 1

    @property
    def write_failures(self) -> int:
        return self._write_failures

    @property
    def degraded(self) -> bool:
        """True once any write failure has been recorded."""
        return self._write_failures > 0


class CoreAuditStore(_CoreHandle):
    """An AuditRepository over a fasten-core audit store."""

    _prefix = "fasten_store_"
    _open = "fasten_store_connect"

    # Writes

    def _insert(self, row: AuditRow) -> AuditRow:
        return _row(json.loads(self._call("insert_returning", _row_json(row).encode())))

    def allocate_and_insert_originated(
        self, row: AuditRow, seal: Optional[Callable[[str, int], AuditRow]] = None,
    ) -> AuditRow:
        """Number, seal and store a row this node originated, in one
        transaction (spec 2.1); returns it as stored. Any seq the row carries
        is replaced. The same row again returns the stored one. fasten-core
        seals the row inside the insert, so ``seal`` is not called."""
        return self._insert(dataclasses.replace(row, monotonic_seq=0))

    def insert_originated(self, row: AuditRow) -> None:
        """Store a row this node originated: at seq 0 numbered and sealed,
        else as given at its own seq, which no other row on the node may hold."""
        self._insert(row)

    def insert(self, row: AuditRow) -> None:
        """Same as insert_originated()."""
        self.insert_originated(row)

    def insert_replicated(self, row: AuditRow) -> None:
        """Store a row sealed on another node, as it was sealed."""
        self._do("insert_replicated", _row_json(row).encode())

    def ingest_replicated(
        self, rows: list[AuditRow], local_node_id: str | None = None,
    ) -> "IngestResult":
        """Verify a replicated batch and store its verified prefix in one
        transaction. A break is reported in ``rejected_from_seq``, not
        raised. With ``local_node_id``, a row from that node stops the batch."""
        from .repo import IngestResult
        text = "[" + ",".join(_row_json(r) for r in rows) + "]"
        node = local_node_id.encode() if local_node_id else None
        res = json.loads(self._call("ingest_replicated", text.encode(), node))
        return IngestResult(inserted=res["inserted"], rejected_from_seq=res["rejected_from_seq"],
                            reason=res["reason"] or None)

    # Shipping and retention

    def list_unshipped(self, limit: int = 100, service_id: str | None = None,
                       source_node_id: str | None = None) -> list[AuditRow]:
        """Unshipped rows, oldest first. With both ``service_id`` and
        ``source_node_id``, only the rows that identity originated, so rows
        it ingested are not shipped again."""
        if limit <= 0:
            return []
        if service_id is not None and source_node_id is not None:
            return _rows(self._call("list_unshipped_sealed", limit, service_id.encode(),
                                    source_node_id.encode()))
        return _rows(self._call("list_unshipped", limit))

    def mark_shipped(self, ids: list[str]) -> None:
        self._do("mark_shipped", json.dumps(ids).encode())

    def purge(self, *, before: datetime, respect_unshipped: bool = True) -> int:
        """Delete rows older than ``before``, per node only below the oldest
        row kept, so what is left still verifies (spec 2.3)."""
        return self._count("purge", canonical_ts(before).encode(), int(respect_unshipped))

    def list_redaction_candidates(
        self, *, before: datetime, codes: "Sequence[str]",
    ) -> "list[tuple[str, int]]":
        """``(id, monotonic_seq)`` of the rows redact_rows() should destroy,
        so the caller can record each redaction first (spec 7.2). Sealed
        form-"1" rows are left out, since their detail is hashed; they are
        logged, since the personal data in them survives."""
        if not codes:
            return []
        text, skipped = self._using(lambda h: _ffi.store_redaction_candidates(
            h, canonical_ts(before), list(codes)))
        if skipped:
            logger.warning(
                "fasten redact_expired: %d row(s) past the PII horizon were "
                "NOT redacted because they are sealed under form '1': "
                "their detail is inside the hash, so redacting would break the "
                "chain. Personal data in these rows still exists. "
                "Re-seal under form '2' or erase the chain segment.",
                skipped,
            )
        return [(c["id"], c["monotonic_seq"]) for c in json.loads(text)]

    def redact_rows(self, *, ids: "Sequence[str]") -> "list[str]":
        """Destroy ``detail`` on the given rows whose detail no hash covers.
        Returns ``ids`` as given, so a retry returns the same list."""
        if not ids:
            return []
        self._call("redact_rows", json.dumps(list(ids)).encode())
        return list(ids)

    def redact_expired(self, *, before: datetime, codes: "Sequence[str]") -> "list[str]":
        """Destroy ``detail`` on rows of ``codes`` older than ``before`` (spec
        7.1). Writes no AUDIT_ROW_REDACTED records; ``Engine.redact_expired``
        does (spec 7.2)."""
        candidates = self.list_redaction_candidates(before=before, codes=codes)
        return self.redact_rows(ids=[cid for cid, _ in candidates])

    # Reads

    def _query(self, **f: Any) -> bytes:
        for k in ("since", "until"):
            if isinstance(f.get(k), datetime):
                f[k] = canonical_ts(f[k])
        return json.dumps({k: v for k, v in f.items() if v is not None}).encode()

    def query(
        self, *, request_id: str | None = None, code: str | None = None,
        domain: str | None = None, source_node_id: str | None = None,
        tenant_id: str | None = None, actor: str | None = None, target: str | None = None,
        since: datetime | None = None, until: datetime | None = None,
        limit: int = 100, offset: int = 0, after_seq: int = 0,
    ) -> list[AuditRow]:
        """Rows newest first. ``tenant_id=""`` matches only rows stored with
        an empty tenant, never every tenant; ``after_seq`` pages by seq,
        ``offset`` by position. A ``limit`` below 1 raises ValueError."""
        read_limit(limit)
        q = self._query(request_id=request_id, code=code, domain=domain,
                        source_node_id=source_node_id, tenant_id=tenant_id, actor=actor,
                        target=target, since=since, until=until, limit=limit,
                        offset=offset, after_seq=after_seq)
        return _rows(self._call("read", q))

    def count(
        self, *, request_id: str | None = None, code: str | None = None,
        domain: str | None = None, source_node_id: str | None = None,
        tenant_id: str | None = None, actor: str | None = None, target: str | None = None,
        since: datetime | None = None, until: datetime | None = None,
    ) -> int:
        q = self._query(request_id=request_id, code=code, domain=domain,
                        source_node_id=source_node_id, tenant_id=tenant_id, actor=actor,
                        target=target, since=since, until=until)
        return self._count("read_count", q)

    def search(self, *, q: str, since: str, until: str | None = None, limit: int = 50,
               tenant_id: str | None = None) -> list[AuditRow]:
        """Rows whose detail holds ``q``, ignoring case, newest first. A
        ``limit`` below 1 raises ValueError."""
        read_limit(limit)
        s = {"q": q, "since": since, "until": until, "limit": limit, "tenant_id": tenant_id}
        return _rows(self._call("search", json.dumps(
            {k: v for k, v in s.items() if v is not None}).encode()))

    def sources(self, *, since: datetime | None = None,
                until: datetime | None = None) -> list[dict[str, Any]]:
        """Row count and first/last seen time per ``(source_node_id,
        service_id, tenant_id)``, busiest first."""
        def bound(dt: Optional[datetime]) -> Optional[bytes]:
            return canonical_ts(dt).encode() if dt is not None else None
        out: list[dict[str, Any]] = json.loads(self._call("sources", bound(since), bound(until)))
        return out

    def max_monotonic_seq(self) -> int:
        """The highest seq in the table, over every node."""
        return self._count("max_monotonic_seq")

    def chain_tail(self, source_node_id: str, limit: int) -> list[AuditRow]:
        """The node's newest ``limit`` rows by seq, oldest first: the doctor's
        chain sample, ordered by seq so a clock step back is not a break."""
        if limit <= 0:
            return []
        return _rows(self._call("chain_tail", source_node_id.encode(), limit))

    def chain_tips(self) -> list[ChainTip]:
        """Each node's sealed row with the highest seq, by node id."""
        return [ChainTip(t["source_node_id"], t["monotonic_seq"], t["hash"])
                for t in json.loads(self._call("chain_tips"))]


class CoreStreamStore(_CoreHandle):
    """An api or sys stream table in a fasten-core stream store. A row is
    stored with its JSON text as given and read back unchanged. ``stream``,
    ``"api"`` or ``"sys"``, decides the table's columns: a sys table has no
    ``method``, ``path`` or ``status``, and a filter on one raises."""

    _prefix = "fasten_stream_"
    _open = "fasten_stream_open"

    def __init__(self, backend: str, connstr: str, table: str, stream: str,
                 options: Optional[dict[str, Any]] = None) -> None:
        super().__init__(backend, connstr, table, options, stream)

    def insert(self, row: dict[str, Any]) -> None:
        """Store one row."""
        # Non-ASCII text unescaped, so search() matches it as written.
        self._do("insert", json.dumps(row, default=str, ensure_ascii=False).encode())

    @staticmethod
    def _filter(f: dict[str, Any]) -> bytes:
        return json.dumps({k: v for k, v in f.items() if v is not None and v != ""}).encode()

    def query(
        self, *, limit: int = 100, level: str | None = None, request_id: str | None = None,
        service_id: str | None = None, method: str | None = None, path: str | None = None,
        event: str | None = None, status: int | None = None, tenant_id: str | None = None,
        since: str | None = None, until: str | None = None,
    ) -> list[dict[str, Any]]:
        """Up to ``limit`` rows, newest first. Every filter but ``since`` and
        ``until`` is an exact match; those bound the timestamp, inclusive. A
        ``limit`` below 1 raises ValueError."""
        read_limit(limit)
        f = self._filter(dict(level=level, request_id=request_id, service_id=service_id,
                              method=method, path=path, event=event, status=status,
                              tenant_id=tenant_id, since=since, until=until))
        out: list[dict[str, Any]] = json.loads(self._read(lambda: self._call("query", f, limit)))
        return out

    def _read(self, run: Callable[[], _T]) -> _T:
        """``run()``, with core's ERR_TENANT_UPGRADE_PENDING raised as
        TenantUpgradePendingError for this table."""
        try:
            return run()
        except RuntimeError as e:
            if getattr(e, "rc", None) == _ffi.ERR_TENANT_UPGRADE_PENDING:
                raise _ffi.TenantUpgradePendingError(self._table) from None
            raise

    def count_matching(
        self, *, level: str | None = None, request_id: str | None = None,
        service_id: str | None = None, method: str | None = None, path: str | None = None,
        event: str | None = None, status: int | None = None, tenant_id: str | None = None,
        since: str | None = None, until: str | None = None,
    ) -> int:
        """Number of rows matching the same filters as query(), with no limit."""
        f = self._filter(dict(
            level=level, request_id=request_id, service_id=service_id, method=method,
            path=path, event=event, status=status, tenant_id=tenant_id, since=since,
            until=until))
        return self._read(lambda: self._count("count", f))

    def count(self) -> int:
        return self._count("count", None)

    def purge(self, *, before: "datetime | str") -> int:
        """Delete rows older than ``before`` (a datetime or a canonical
        timestamp) and return how many. Rows without a timestamp are kept."""
        if not isinstance(before, str):
            before = canonical_ts(before)
        return self._count("purge", before.encode())

    def search(self, *, q: str, since: str, until: str | None = None,
               limit: int = 50) -> list[dict[str, Any]]:
        """Rows whose stored JSON holds ``q``, ignoring case, within
        ``[since, until]``, newest first. ``%``, ``_`` and ``\\`` match
        literally. A ``limit`` below 1 raises ValueError."""
        read_limit(limit)
        out: list[dict[str, Any]] = json.loads(self._call(
            "search", q.encode(), since.encode(), until.encode() if until else None, limit))
        return out


def upgrade_tenant_column(dsn: str, table: Optional[str],
                          stream: str) -> dict[str, Any]:
    """Upgrade a table of ``stream`` (``"api"`` or ``"sys"``) created before
    ``tenant_id``: add the column if the table lacks it, fill it from each
    row's payload in batches that each commit, until a pass fills nothing,
    then build its index. ``dsn`` takes the forms of ``FASTEN_API_DSN``;
    ``table`` names the table, or when None the DSN's ``?table=`` does, else
    ``api_log`` or ``syslog``. It runs on a connection of its own, never a
    store's; a missing table or SQLite file raises RuntimeError and nothing
    is created. Until it has built the index, a store refuses a
    tenant-scoped query or count of the table, since rows not yet filled
    would be missed. Upgrade every writer of the table first. It blocks
    until done; running it again is safe.

    On PostgreSQL the index is built with CREATE INDEX CONCURRENTLY, and
    upgrades of one table wait for each other up to 60 s on a session lock,
    so use a direct connection rather than a pooler in transaction mode. A
    run that adds the column or builds or rebuilds the index needs the
    table's owner; once both exist, SELECT and UPDATE suffice. On SQLite the
    index build holds off writers in every process while it runs.

    Returns ``{"filled": n, "skipped": n, "index_built": bool}``: rows
    filled, rows left without a tenant (not JSON or no string
    ``tenant_id``, rows that never named one included), and whether it
    built the index."""
    from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

    from ..engine import _check_dsn_scheme
    from .sqlite import sqlite_dsn_params, sqlite_dsn_path

    if stream not in ("api", "sys"):
        raise ValueError(f'fasten: stream must be "api" or "sys", not {stream!r}')
    default = "api_log" if stream == "api" else "syslog"
    if _check_dsn_scheme(dsn, "stream", "streams.db") in ("postgres", "postgresql"):
        u = urlparse(dsn)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        named = q.pop("table", default)
        backend, connstr = "postgres", urlunparse(u._replace(query=urlencode(q)))
    else:
        named = sqlite_dsn_params(dsn).get("table", default)
        backend, connstr = "sqlite", sqlite_dsn_path(dsn)
        if not connstr:
            raise ValueError("fasten: the stream DSN has no path. Use sqlite:///./streams.db")
    out: dict[str, Any] = json.loads(_ffi.stream_upgrade(backend, connstr, table or named, stream))
    return out
