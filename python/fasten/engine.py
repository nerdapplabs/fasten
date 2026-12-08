"""Engine holds all fasten runtime state.

``fasten.init``, ``fasten.emit`` and the other module functions use a default
Engine. Construct more when one process needs separate configurations:

    tenant_a = fasten.Engine()
    tenant_a.init(tenant_id="tenant-a", audit_store=store_a, ...)
    tenant_a.emit(code="ORDER_PLACED", ...)

    tenant_b = fasten.Engine()
    tenant_b.init(tenant_id="tenant-b", audit_store=store_b, ...)
    tenant_b.emit(code="ORDER_PLACED", ...)
"""
from __future__ import annotations

import atexit
import contextlib
import dataclasses
import json
import logging
import math
import os
import queue
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Iterator, Optional

from . import core_ffi as _ffi
from .attrs import AuditRow
from .canonical_ts import canonical_now
from .chain import ChainInputError, ChainVerifyResult, seal, verify_chain
from .codes import Meta, Severity, _meta_to_dict, meta_of
from .context import current_request_id
from .redact import (
    EqualTextKeys,
    Redactor,
    describe_error,
    encode_detail,
    equal_text_key,
    redacted_json,
)
from .transport.stdout import StdoutTransport

# The chain helpers live in fasten.chain; re-exported here for existing imports.
__all__ = [
    "AuditStoreError",
    "ChainVerifyResult",
    "Engine",
    "FastenConfig",
    "verify_chain",
    "seal",
]


class AuditStoreError(RuntimeError):
    """Raised by ``emit()`` in ``raise`` mode when the store insert fails."""


@dataclasses.dataclass
class FastenConfig:
    """Resolved fasten runtime configuration. Build via init_config(); apply via Engine.start()."""
    service_id: str
    node_id: str
    tenant_id: Optional[str]
    audit_store: Any
    api_store: Any
    syslog_store: Any
    redact_replacement: str
    extra_redact_keys: Optional[list[str]]
    extra_value_redact_patterns: Optional[list[tuple[str, str, str]]]
    audit_store_failure_strategy: str
    queue_capacity: int
    queue_retry_initial_ms: int
    queue_retry_max_ms: int
    queue_retry_jitter: bool
    queue_drain_max_attempts: int
    search_enabled: bool
    # Age-based purge of the api/sys stream stores, as duration strings
    # ("7d", "24h"). None disables.
    retention_api: Optional[str]
    retention_syslog: Optional[str]
    # Audit rows of pii codes older than this have detail and detail_salt
    # destroyed. Audit rows are never deleted, since that would break the
    # chain (spec 7.1).
    retention_pii: Optional[str]
    # Streams ("api", "sys") expected to have a store. If set, start() fails
    # unless it matches the attached stores exactly. None means "whatever has
    # a store". Audit persistence is controlled by audit_store alone.
    persist_streams: Optional[frozenset[str]]
    # Numbers with no fractional part get the card rule (off by default).
    redact_numbers: bool = False
    # Receives each NDJSON line instead of stdout: audit rows and the sys and
    # api lines written through fasten. SDK self-reports stay on stderr.
    output: Optional[Callable[[str], None]] = None


_DSN_SCHEMES = ("sqlite", "postgres", "postgresql", "")


def _pick(arg: Optional[str], env_name: str, default: str = "") -> str:
    if arg is not None:
        return arg
    v = os.environ.get(env_name)
    return v if v is not None else default


def _check_dsn_scheme(dsn: str, kind: str, file: str) -> str:
    """The DSN's scheme (see dsn_scheme). Raises ValueError for any other
    scheme or form; the message names the scheme only when the DSN has one."""
    from urllib.parse import urlsplit

    from .store.sqlite import dsn_scheme, is_keyword_dsn

    if is_keyword_dsn(dsn):
        raise ValueError(
            f"fasten: {kind} DSN in libpq keyword form not supported. "
            f"Use postgres://user@host/db, sqlite:///./{file}, or a bare filesystem path."
        )
    scheme = dsn_scheme(dsn)
    try:
        # urlparse, which the Postgres stores use, refuses some netlocs.
        if scheme:
            urlsplit(dsn)
        parsed = True
    except ValueError:
        # Raised below, outside this handler, so the parser's error, which
        # can quote the DSN, is not attached to it.
        scheme, parsed = None, False
    if not parsed:
        raise ValueError(
            f"fasten: {kind} DSN could not be parsed. "
            f"Use postgres://..., sqlite:///./{file}, or a bare filesystem path."
        )
    if scheme is None:
        raise ValueError(
            f"fasten: {kind} DSN form not recognised. "
            f"Use postgres://..., sqlite:///./{file}, or a bare filesystem path."
        )
    if scheme not in _DSN_SCHEMES:
        raise ValueError(
            f"fasten: {kind} DSN scheme {scheme!r} not supported. "
            f"Use sqlite:///./{file}, postgres://..., or a "
            "bare filesystem path."
        )
    return scheme


def _store_from_dsn(dsn: str) -> Any:
    """Return the correct store implementation for a given DSN."""
    scheme = _check_dsn_scheme(dsn, "audit", "audit.db")
    if scheme in ("postgres", "postgresql"):
        from .store.postgres import PostgresStore
        # from_dsn rebuilds the URL with urlunparse, which writes the scheme
        # in lowercase: fasten-core reads a URL only in that case.
        return PostgresStore.from_dsn(dsn)
    from .store.sqlite import SQLiteStore
    return SQLiteStore.from_dsn(dsn)


def _store_key(store: Any) -> Any:
    """What ``store`` writes to: a store built again from the same DSN (as
    FASTEN_AUDIT_DSN does on every init) is the same store."""
    path = getattr(store, "_path", None)
    if isinstance(path, str) and path != ":memory:":
        return ("sqlite", os.path.realpath(path), getattr(store, "_table", None))
    dsn = getattr(store, "_dsn", None)
    if isinstance(dsn, str):
        return ("postgres", dsn, getattr(store, "_table", None))
    return ("object", id(store))


def _stream_store_from_dsn(dsn: str, default_table: str) -> Any:
    """Build an api/sys stream store from a DSN.

    ``postgres://`` and ``postgresql://`` give a PostgresStreamStore;
    ``sqlite:///path`` or a bare path gives a SQLite StreamStore. Any other
    scheme (e.g. ``postgresql+psycopg://``) raises ValueError rather than
    quietly becoming a local SQLite file.
    """
    scheme = _check_dsn_scheme(dsn, "stream", "streams.db")
    if scheme in ("postgres", "postgresql"):
        from .store.stream_postgres import PostgresStreamStore
        return PostgresStreamStore.from_dsn(dsn, default_table)
    from .store.sqlite import sqlite_dsn_params, sqlite_dsn_path
    from .store.stream import StreamStore

    q = sqlite_dsn_params(dsn)
    path = sqlite_dsn_path(dsn)
    if not path:
        raise ValueError(
            "fasten: the stream DSN has no path. Use sqlite:///./streams.db"
        )
    return StreamStore(path=path, table=q.get("table", default_table),
                       wal=q.get("wal", "true") != "false")


@dataclasses.dataclass(eq=False)
class _QueueDrainer:
    """An installed fasten-core drainer and the rows it holds."""

    handle: Any                 # FastenStore* (ctypes void ptr)
    callback: Any               # keep the ctypes callbacks alive until close
    # Rows waiting in the drainer, by id. The callback stores this row, not
    # fasten-core's JSON copy, so the store seals what was emitted (spec §2.1).
    pending: dict[str, list[Any]]
    store: Any
    sys_callback: Any = None
    users: int = 0              # calls using the handle; close waits for 0
    # Captured at install: the drainer's rows and events keep the config they
    # were emitted under, and init can change the engine's while it drains.
    stdout: Any = None
    service_id: str = ""
    redactor: Optional[Redactor] = None
    gen: int = 0                # engine store generation it writes to
    install: dict[str, Any] = dataclasses.field(default_factory=dict)  # to reinstall after fork
    deadline: Optional[float] = None    # time.monotonic(); close starts no insert after it
    lost: int = 0                       # rows dead-lettered or lost at stop
    reported: set[str] = dataclasses.field(default_factory=set)   # rows reported lost at stop
    reporting: int = 0                  # rows counted lost whose report isn't written yet
    lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    # Held around the store call and across fork(), so a child never
    # inherits a store (or SQLite's global mutex) mid-insert.
    insert_lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    # The store thread's calls; see call_on_worker.
    calls: queue.SimpleQueue = dataclasses.field(default_factory=queue.SimpleQueue)
    inflight: Optional[_StoreCall] = None
    abandoned: bool = False             # close gave up: no more waiting on the store
    worker: Optional[threading.Thread] = None
    drain_ident: Optional[int] = None   # fasten-core's drain thread
    retire_ident: Optional[int] = None  # the thread stopping it
    drain_stopped: threading.Event = dataclasses.field(default_factory=threading.Event)
    retired: threading.Event = dataclasses.field(default_factory=threading.Event)  # or given up
    reported_out: threading.Condition = dataclasses.field(init=False)   # reporting hit 0

    def __post_init__(self) -> None:
        self.reported_out = threading.Condition(self.lock)

    def past_deadline(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def cut_deadline(self, deadline: float) -> None:
        if self.deadline is None or deadline < self.deadline:
            self.deadline = deadline

    def call_on_worker(self, fn: Callable[..., Any], *args: Any) -> Any:
        """Run ``fn`` on the store thread and wait for its result; None once
        close has given up on this drainer.

        For fasten-core's drain thread. On CPython before 3.14 a thread that
        takes the GIL after finalization has begun is ended with
        pthread_exit, and the unwind aborts the process when it reaches the
        drain thread's Rust frames. So the store call, which may hang, runs
        on a Python thread, and the drain thread waits in a lock acquire
        with no timeout. Only the store thread or close giving up wakes it,
        and the exit hook gives up before finalization."""
        call = _StoreCall(fn, args)
        with self.lock:
            if self.abandoned:
                return None
            self.inflight = call
        self.calls.put(call)
        call.done.acquire()
        return call.result

    def settle(self, call: _StoreCall, result: Any) -> None:
        with self.lock:
            if call.result is not _UNSET:
                return
            call.result = result
            if self.inflight is call:
                self.inflight = None
        call.done.release()

    def abandon(self) -> None:
        """Fail the store call in flight now and later ones without making them."""
        with self.lock:
            self.abandoned = True
            call = self.inflight
        if call is not None:
            self.settle(call, 1)

    def run_store_calls(self) -> None:
        while True:
            call = self.calls.get()
            if call is None:
                return
            try:
                result = call.fn(*call.args)
            except BaseException as e:  # noqa: BLE001 — the drain thread is waiting on it
                logging.getLogger("fasten").error("drainer store call failed: %s",
                                                  describe_error(e, self.redactor))
                result = 1
            self.settle(call, result)


# SQLSTATE classes that mean the statement can never succeed for this row:
# 22 data exception, 23 integrity constraint violation, 54 program limit
# exceeded (for example a value too long for an index). Class 42 is retried:
# a revoked grant or a renamed table is the deploy, not the row. Same list
# as fasten-core's sqlstate_rejects_row.
_REJECTING_SQLSTATE_CLASSES = ("22", "23", "54")

_LOST_LINE_REPORT_INTERVAL_S = 60.0


def _rejects_row(exc: BaseException) -> bool:
    """The store refused the row itself, so retrying cannot help. fasten-core's
    stores say so with ERR_ROW_REJECTED. A store of the caller's own over
    sqlite3 or psycopg raises the DB-API DataError / IntegrityError; psycopg
    also gives the SQLSTATE, which covers errors it files under
    OperationalError, such as a value too long for an index."""
    if isinstance(exc, ChainInputError):
        return True  # core cannot seal the row as it is
    if getattr(exc, "rc", None) == _ffi.ERR_ROW_REJECTED:
        return True
    sqlstate = getattr(exc, "sqlstate", None)
    if isinstance(sqlstate, str) and sqlstate[:2] in _REJECTING_SQLSTATE_CLASSES:
        return True
    return any(c.__name__ in ("DataError", "IntegrityError") for c in type(exc).__mro__)


_UNSET: Any = object()


class _StoreCall:
    __slots__ = ("fn", "args", "result", "done")

    def __init__(self, fn: Callable[..., Any], args: tuple[Any, ...]) -> None:
        self.fn, self.args, self.result = fn, args, _UNSET
        self.done = threading.Lock()
        self.done.acquire()


def _well_formed(text: str) -> str:
    """``text`` with each lone surrogate (os.fsdecode makes them) as U+FFFD,
    since core refuses a row whose text fields have no UTF-8 form."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    return text


class Engine:
    """One fasten runtime: service identity, redactor, stores, transport and
    the audit queue drainer."""

    # How long re-init and reset_for_tests wait for the drainer they replace,
    # as close(timeout) does; re-init flushes for the first half.
    _reinit_timeout = 10.0
    _reset_timeout = 5.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._boot_request_id: Optional[str] = None

        self._service_id: str = ""
        self._node_id: str = ""
        self._tenant_id: Optional[str] = None
        self._audit_store: Any = None
        self._api_store: Any = None
        self._syslog_store: Any = None
        self._stdout: Optional[StdoutTransport] = None
        self._redactor: Redactor = Redactor()
        self._failure_strategy: str = "queue"
        self._search_enabled: bool = False
        self._stdlib_logger = logging.getLogger("fasten")
        self._lost_line_lock = threading.Lock()
        self._lost_lines_unreported = 0
        self._lost_line_reported_at: Optional[float] = None

        self._unchained_store_logged: bool = False
        self._audit_chain_unavailable: bool = False
        self._drainer: Optional[_QueueDrainer] = None
        self._store_gen = 0         # bumped when init switches to another store
        self._drainer_lock = threading.Lock()
        self._drainer_idle = threading.Condition(self._drainer_lock)
        # The drainers' insert locks each forking thread holds across
        # fork(), and whether it gave up waiting for one.
        self._fork_locks: dict[int, tuple[list[threading.Lock], bool]] = {}
        self._closed = False    # close() has run and init has not since
        self._atexit_registered = False
        self._retiring: list[_QueueDrainer] = []
        self._last_init_at: Optional[datetime] = None

        # Set when an audit insert failed and was dropped. Kept here as well
        # as on the store because AuditRepository does not require
        # note_write_failure(). Stays set until the next start().
        self._audit_write_swallowed: bool = False

        # One purger thread per configured stream; see retention.start_purger.
        self._retention_stop: threading.Event = threading.Event()
        self._retention_threads: list[threading.Thread] = []

        self.log: _Logger = _Logger(self)

    def init_config(
        self,
        service_id: Optional[str] = None,
        node_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        audit_store: Any = None,
        api_store: Any = None,
        syslog_store: Any = None,
        extra_redact_keys: Optional[list[str]] = None,
        redact_replacement: Optional[str] = None,
        extra_value_redact_patterns: Optional[list[tuple[str, str, str]]] = None,
        audit_store_failure_strategy: str = "queue",
        queue_capacity: int = 100,
        queue_retry_initial_ms: int = 100,
        queue_retry_max_ms: int = 60_000,
        queue_retry_jitter: bool = True,
        queue_drain_max_attempts: int = 50,
        search_enabled: bool = False,
        retention_api: Optional[str] = None,
        retention_syslog: Optional[str] = None,
        retention_pii: Optional[str] = None,
        persist_streams: Optional[list[str] | set[str] | frozenset[str]] = None,
        redact_numbers: Optional[bool] = None,
        output: Optional[Callable[[str], None]] = None,
    ) -> FastenConfig:
        """Resolve arguments and environment variables into a FastenConfig.

        Starts no threads, so it is safe to call before the event loop
        exists. If a DSN comes from the environment, the store is built here,
        which opens a connection and creates the table.
        """
        svc = _pick(service_id, "FASTEN_SERVICE_ID")
        node = _pick(node_id, "FASTEN_NODE_ID")
        if not svc or not node:
            raise RuntimeError(
                "fasten.init_config: FASTEN_SERVICE_ID and FASTEN_NODE_ID are required")

        if output is not None and not callable(output):
            raise TypeError("fasten.init_config: output must be a function taking one line")
        # Checked before a DSN store opens a connection, so a bad pattern
        # does not leave one open when start() refuses it.
        if extra_value_redact_patterns:
            Redactor(extra_value_patterns=extra_value_redact_patterns)

        env_tid = os.environ.get("FASTEN_TENANT_ID")
        tid = tenant_id if tenant_id is not None else (env_tid or None)

        resolved_store = audit_store
        if resolved_store is None:
            dsn = os.environ.get("FASTEN_AUDIT_DSN")
            if dsn:
                resolved_store = _store_from_dsn(dsn)
            # With neither, rows only go to stdout.

        # Without a store the api/sys streams are kept in memory only.
        resolved_api_store = api_store
        if resolved_api_store is None:
            dsn = os.environ.get("FASTEN_API_DSN")
            if dsn:
                resolved_api_store = _stream_store_from_dsn(dsn, "api_log")

        resolved_syslog_store = syslog_store
        if resolved_syslog_store is None:
            dsn = os.environ.get("FASTEN_SYSLOG_DSN")
            if dsn:
                resolved_syslog_store = _stream_store_from_dsn(dsn, "syslog")

        raw_keys = extra_redact_keys or (
            os.environ.get("FASTEN_REDACT_KEYS", "").split(",")
            if os.environ.get("FASTEN_REDACT_KEYS") else None
        )
        replacement = _pick(redact_replacement, "FASTEN_REDACT_REPLACEMENT", "***")
        if redact_numbers is None:
            env_numbers = os.environ.get("FASTEN_REDACT_NUMBERS", "")
            redact_numbers = env_numbers.strip().lower() in ("1", "true", "yes", "on")

        env_strategy = os.environ.get("FASTEN_AUDIT_STORE_FAILURE_STRATEGY")
        strategy = (env_strategy or audit_store_failure_strategy or "queue").lower()
        if strategy not in ("queue", "raise"):
            raise RuntimeError(
                f"fasten.init_config: audit_store_failure_strategy must be 'queue' or 'raise' "
                f"(got {strategy!r})"
            )
        for name, value, limit in (
            ("queue_capacity", queue_capacity, 2**64 - 1),
            ("queue_retry_initial_ms", queue_retry_initial_ms, 2**64 - 1),
            ("queue_retry_max_ms", queue_retry_max_ms, 2**64 - 1),
            ("queue_drain_max_attempts", queue_drain_max_attempts, 2**32 - 1),
        ):
            if not 0 <= value <= limit:
                raise RuntimeError(f"fasten.init_config: {name} must be 0..{limit} (got {value!r})")

        # Search also needs a syslog store; without one, reads report
        # "search requires sys persistence".
        env_search = os.environ.get("FASTEN_SEARCH_ENABLED")
        search_on = search_enabled or (env_search or "").lower() in ("1", "true", "yes")

        # The environment is used only when the argument is None; an empty
        # value counts as unset.
        def _env_or(value: Optional[str], var: str) -> Optional[str]:
            return value if value is not None else (os.environ.get(var) or None)
        ret_api = _env_or(retention_api, "FASTEN_RETENTION_API")
        ret_sys = _env_or(retention_syslog, "FASTEN_RETENTION_SYSLOG")
        ret_pii = _env_or(retention_pii, "FASTEN_RETENTION_PII")

        # Checked against the attached stores in start(), not here.
        env_ps = os.environ.get("FASTEN_PERSIST_STREAMS")
        if persist_streams is not None:
            ps: Optional[frozenset[str]] = frozenset(persist_streams)
        elif env_ps:
            ps = frozenset(s.strip() for s in env_ps.split(",") if s.strip())
        else:
            ps = None
        if ps is not None:
            allowed = {"api", "sys"}
            unknown = ps - allowed
            if unknown:
                raise RuntimeError(
                    f"fasten.init_config: persist_streams={sorted(ps)}: "
                    f"unknown stream(s) {sorted(unknown)}. "
                    f"Only {sorted(allowed)} are valid (audit persistence is "
                    "driven by audit_store, not persist_streams)."
                )

        return FastenConfig(
            service_id=svc,
            node_id=node,
            tenant_id=tid,
            audit_store=resolved_store,
            api_store=resolved_api_store,
            syslog_store=resolved_syslog_store,
            redact_replacement=replacement,
            redact_numbers=redact_numbers,
            output=output,
            extra_redact_keys=[k.strip() for k in raw_keys if k.strip()] if raw_keys else None,
            extra_value_redact_patterns=extra_value_redact_patterns,
            audit_store_failure_strategy=strategy,
            queue_capacity=queue_capacity,
            queue_retry_initial_ms=queue_retry_initial_ms,
            queue_retry_max_ms=queue_retry_max_ms,
            queue_retry_jitter=queue_retry_jitter,
            queue_drain_max_attempts=queue_drain_max_attempts,
            search_enabled=search_on,
            retention_api=ret_api,
            retention_syslog=ret_sys,
            retention_pii=ret_pii,
            persist_streams=ps,
        )

    def start(self, cfg: FastenConfig) -> None:
        """Apply a FastenConfig. Can be called again to reconfigure; the
        previous drainer and purger threads are stopped first."""
        # Redaction runs in libfasten_core. Without it every log line would
        # be replaced by the unredactable marker, so refuse to start.
        _ffi.get_lib()
        # Built before anything changes: it raises on a value pattern the core
        # cannot compile, and the running config must survive that.
        redactor = Redactor(
            extra_keys=cfg.extra_redact_keys,
            replacement=cfg.redact_replacement,
            extra_value_patterns=cfg.extra_value_redact_patterns,
            check_numbers=cfg.redact_numbers,
        )

        # Old purgers would otherwise keep running against the old store.
        self._stop_retention_threads()

        # Every named stream needs a store and every attached store must be
        # named.
        if cfg.persist_streams is not None:
            have = {name for name, store in
                    (("api", cfg.api_store), ("sys", cfg.syslog_store))
                    if store is not None}
            named = set(cfg.persist_streams)
            missing_store = named - have
            unlisted_store = have - named
            if missing_store or unlisted_store:
                bits = []
                if missing_store:
                    bits.append(
                        f"named in persist_streams but no store attached: "
                        f"{sorted(missing_store)}"
                    )
                if unlisted_store:
                    bits.append(
                        f"store attached but not in persist_streams: "
                        f"{sorted(unlisted_store)}"
                    )
                raise RuntimeError(
                    "fasten.init: persist_streams / stores mismatch: " + "; ".join(bits)
                )

        self._service_id = cfg.service_id
        self._node_id    = cfg.node_id
        self._tenant_id  = cfg.tenant_id
        prev_store, self._audit_store = self._audit_store, cfg.audit_store
        self._api_store   = cfg.api_store
        self._syslog_store = cfg.syslog_store
        # A gap in the previous store's history says nothing about another
        # store, so only re-init on a different store clears the flag.
        if _store_key(cfg.audit_store) != _store_key(prev_store):
            self._store_gen += 1
            self._audit_write_swallowed = False
        # The unchained-store flags describe the old store. A store without
        # allocate_and_insert_originated can't be verified, so /audit/doctor
        # says so from init, before the first emit logs it.
        self._unchained_store_logged = False
        self._audit_chain_unavailable = cfg.audit_store is not None and not callable(
            getattr(cfg.audit_store, "allocate_and_insert_originated", None)
        )

        # No chain state lives in the engine: the store allocates seq and
        # prev_hash inside the insert transaction (spec 2.1).

        self._redactor = redactor
        # Stamped on context-less stream rows until the first real request.
        from .context import mint_sentinel
        self._boot_request_id = mint_sentinel("boot", cfg.service_id)
        self._stdout = StdoutTransport(
            api_store=self._api_store,
            syslog_store=self._syslog_store,
            service_id=cfg.service_id,
            boot_request_id=self._boot_request_id,
            redactor=self._redactor,
            output=cfg.output,
        )
        self._failure_strategy = cfg.audit_store_failure_strategy
        self._search_enabled = cfg.search_enabled
        self._closed = False

        # Swap in the new drainer, then retire the old one: emits keep being
        # queued while it drains, and its rows and events keep its own config.
        if cfg.audit_store_failure_strategy == "queue" and cfg.audit_store is not None:
            old_drainer = self._install_drainer(
                store=cfg.audit_store,
                capacity=cfg.queue_capacity,
                retry_initial_ms=cfg.queue_retry_initial_ms,
                retry_max_ms=cfg.queue_retry_max_ms,
                retry_jitter=cfg.queue_retry_jitter,
                max_attempts=cfg.queue_drain_max_attempts,
            )
        else:
            old_drainer = self._take_drainer()
        if old_drainer is not None:
            self._retire(old_drainer, time.monotonic() + self._reinit_timeout, flush=True)

        self._start_retention_threads(
            api_ret=cfg.retention_api, sys_ret=cfg.retention_syslog,
            pii_ret=cfg.retention_pii,
        )
        self._last_init_at = datetime.now(timezone.utc)

    def _start_retention_threads(
        self, *, api_ret: Optional[str], sys_ret: Optional[str],
        pii_ret: Optional[str] = None,
    ) -> None:
        """Start one purger thread per stream that has both a store and a
        retention. The previous threads must already be stopped."""
        from .retention import parse_duration, start_purger

        # New event per generation. Old threads may outlive the 2s join, and
        # clearing a shared event would let them keep running.
        self._retention_stop = threading.Event()

        def _log_err(stream: str, e: Exception) -> None:
            # Type-only — the exception message can carry the offending
            # row value (Postgres NotNullViolation cites the column) and
            # the sys stream is redacted key-pattern only.
            self._drainer_sys_log("error", "retention_purge_failed", {
                "stream": stream, "error_type": type(e).__name__,
            })

        for stream, store, dur_s in (
            ("api", self._api_store, api_ret),
            ("sys", self._syslog_store, sys_ret),
        ):
            if store is None or not dur_s:
                continue
            retention = parse_duration(dur_s)
            t = start_purger(
                store=store, stream=stream, retention=retention,
                stop_event=self._retention_stop, on_error=_log_err,
                redactor=self._redactor,
            )
            self._retention_threads.append(t)

        # Audit rows are only redacted, never deleted. redact_fn goes through
        # redact_expired() so the AUDIT_ROW_REDACTED row is written (spec 7.2).
        if pii_ret and self._audit_store is not None:
            pii_retention = parse_duration(pii_ret)
            self._retention_threads.append(start_purger(
                store=self._audit_store, stream="audit",
                retention=None, pii_retention=pii_retention,
                redact_fn=self.redact_expired,
                stop_event=self._retention_stop, on_error=_log_err,
                redactor=self._redactor,
            ))

    def _stop_retention_threads(self) -> None:
        """Stop and join the purger threads."""
        if not self._retention_threads:
            return
        self._retention_stop.set()
        for t in self._retention_threads:
            t.join(timeout=2.0)
        self._retention_threads = []

    def init(
        self,
        service_id: str | None = None,
        node_id: str | None = None,
        tenant_id: str | None = None,
        audit_store: Any | None = None,
        api_store: Any | None = None,
        syslog_store: Any | None = None,
        extra_redact_keys: list[str] | None = None,
        redact_replacement: str | None = None,
        extra_value_redact_patterns: list[Any] | None = None,
        audit_store_failure_strategy: str = "queue",
        queue_capacity: int = 100,
        queue_retry_initial_ms: int = 100,
        queue_retry_max_ms: int = 60_000,
        queue_retry_jitter: bool = True,
        queue_drain_max_attempts: int = 50,
        search_enabled: bool = False,
        retention_api: str | None = None,
        retention_syslog: str | None = None,
        retention_pii: str | None = None,
        persist_streams: list[str] | set[str] | frozenset[str] | None = None,
        redact_numbers: bool | None = None,
        output: Callable[[str], None] | None = None,
    ) -> None:
        """Initialise this Engine. Equivalent to start(init_config(...))."""
        self.start(self.init_config(
            service_id=service_id, node_id=node_id, tenant_id=tenant_id,
            audit_store=audit_store, api_store=api_store, syslog_store=syslog_store,
            extra_redact_keys=extra_redact_keys, redact_replacement=redact_replacement,
            extra_value_redact_patterns=extra_value_redact_patterns,
            audit_store_failure_strategy=audit_store_failure_strategy,
            queue_capacity=queue_capacity, queue_retry_initial_ms=queue_retry_initial_ms,
            queue_retry_max_ms=queue_retry_max_ms, queue_retry_jitter=queue_retry_jitter,
            queue_drain_max_attempts=queue_drain_max_attempts,
            search_enabled=search_enabled,
            retention_api=retention_api, retention_syslog=retention_syslog,
            retention_pii=retention_pii,
            persist_streams=persist_streams,
            redact_numbers=redact_numbers,
            output=output,
        ))

    def emit(
        self,
        code: str,
        target: str,
        actor: str = "system",
        actor_kind: str = "service",
        detail: Optional[dict[str, Any]] = None,
        severity: Optional[str | Severity] = None,
        method: Optional[str] = None,
        _durable: bool = False,
    ) -> AuditRow:
        """Emit an audit row for a registered ``code``.

        ``_durable=True`` stores the row synchronously and raises if that
        fails, even in queue mode.

        Raises RuntimeError before init(); ValueError for an unknown code, a
        ``severity`` outside debug, info, warn, error, critical, a
        ``detail`` that is not a dict, or one with two keys that are the same
        as text (``1`` and ``"1"``); and TypeError when ``target``,
        ``actor``, ``actor_kind`` or ``method`` is not a string.
        """
        if not self._service_id:
            raise RuntimeError("fasten.init() must be called before emit()")

        meta = meta_of(code)
        if meta is None:
            raise ValueError(f"unknown audit code: {code!r}")
        # Here, not in the drainer: core cannot seal a non-string field, and
        # in queue mode the row would be dropped after emit returned. A UUID
        # is taken as its text, as a Postgres text column stored it before.
        def text(name: str, value: Any) -> str:
            if isinstance(value, uuid.UUID):
                return str(value)
            if not isinstance(value, str):
                raise TypeError(f"emit: {name} must be a str, got {type(value).__name__}")
            return value

        target = text("target", target)
        actor = text("actor", actor)
        actor_kind = text("actor_kind", actor_kind)
        method = text("method", "sdk" if method is None else method) or "sdk"
        row = self._build_row(code, meta, target=target, actor=actor, actor_kind=actor_kind,
                              method=method, severity=severity,
                              detail={} if detail is None else detail)

        # monotonic_seq, prev_hash and hash are set by the store inside the
        # insert transaction (spec 2.1), so several engines on one node share
        # one chain.
        #
        # Write the unsealed row to stdout first so it is logged even if the
        # store blocks or fails; the sealed row follows (spec 8).
        if self._stdout is not None:
            try:
                self._stdout.write_audit(row.to_dict())
            except Exception as e:  # noqa: BLE001  a lost line must not stop the row being stored (spec 4)
                self._note_lost_stdout_line("unsealed", row.id, e)

        if self._audit_store is not None:
            if self._failure_strategy == "queue":
                # The drainer retries the insert; the store seals the row when
                # it lands (spec §2.1, §8). A durable emit must not return
                # before the row is persisted, so it takes the synchronous path.
                queued = refused = False
                store, gen = self._audit_store, self._store_gen
                if _durable:
                    row = self._store_inline(row, store, gen, durable=True)
                else:
                    with self._using_drainer() as d:
                        if d is None and self._closed:
                            pass    # after close, rows are stored inline
                        elif d is None:
                            # No drainer to take the row (spec §7 V-12).
                            refused = True
                            self._drainer_sys_log("error", "audit_drain_abandoned", {
                                "reason": "no_drainer", "row_id": row.id,
                            })
                        elif d.gen != gen:
                            # init is switching stores: store it inline in the one read above
                            pass
                        else:
                            store = d.store
                            with d.lock:
                                d.pending[row.id] = [row, 0]
                            try:
                                _ffi.drainer_enqueue(
                                    d.handle, json.dumps(row.to_dict(), default=str))
                                queued = True
                            except Exception as e:  # noqa: BLE001 — enqueue refused; store it inline
                                with d.lock:
                                    d.pending.pop(row.id, None)
                                refused = True
                                if getattr(e, "rc", None) != _ffi.ERR_DRAINER_STOPPED:
                                    # fasten-core reports only the rows it refused at stop.
                                    self._drainer_sys_log("error", "audit_drain_abandoned", {
                                        "reason": "enqueue_refused", "row_id": row.id,
                                    })
                        if not queued:
                            # Still using d, so retire waits for this and
                            # close counts the row if it is lost.
                            row = self._store_inline(row, store, gen, refused=refused, d=d)
            else:
                try:
                    row = self._allocate_and_store(row, self._audit_store, self._stdout)
                except Exception as e:  # noqa: BLE001
                    raise AuditStoreError(f"{type(e).__name__}: {e}") from e
        return row

    def _build_row(self, code: str, meta: Meta, *, target: str, actor: str, actor_kind: str,
                   method: str, severity: Optional[str | Severity],
                   detail: Any) -> AuditRow:
        """The unsealed row for an emit, built by fasten-core: ids, timestamp,
        the PII passthrough and its markers, and the detail redacted with the
        size cap. Raises ValueError for input core refuses: a severity
        outside the spec's set, or a detail that is not an object; and for a
        detail with two keys that are the same as text."""
        fields: dict[str, Any] = {
            "code": code, "target": target, "actor": actor, "actor_kind": actor_kind,
            "method": method, "service_id": self._service_id,
            "source_node_id": self._node_id, "tenant_id": self._tenant_id,
            "meta": _meta_to_dict(code, meta),
            "redact": self._redactor.core_options(detail=True),
        }
        if severity is not None:
            fields["severity"] = str(severity)
        request_id = current_request_id()
        if request_id:
            fields["request_id"] = request_id
        for name, value in fields.items():
            if isinstance(value, str):
                fields[name] = _well_formed(value)
        try:
            detail_json = encode_detail(detail)
        except EqualTextKeys as e:
            key: Optional[str] = e.key
        else:
            key = equal_text_key(detail, detail_json)
        if key is not None:
            raise ValueError(f"emit: detail has two keys that are both {key!r} as text")
        # Spliced in as text: core reads the detail as written.
        built = json.dumps(fields)[:-1] + ',"detail":' + detail_json + "}"
        try:
            row_json = _ffi.row_build(built)
        except RuntimeError as e:
            if getattr(e, "rc", None) == _ffi.ERR_BAD_JSON:
                # Core shares the catalog's message for a bad severity.
                msg = str(e).removeprefix(f"register: code {json.dumps(code)}: ")
                raise ValueError(f"emit: {msg}") from None
            raise
        return AuditRow.from_wire(json.loads(row_json))

    def flush(self, timeout: float = 5.0) -> bool:
        """Block until pending audit rows drain (or timeout), including the
        rows of a drainer re-init is still retiring. Returns True iff drained."""
        deadline = time.monotonic() + timeout
        with self._using_drainer() as d:
            # Taken after d: a drainer swapped out before is on the list.
            with self._drainer_lock:
                retiring = [r for r in self._retiring if r is not d and not r.abandoned]
            drained = d is None or self._flush_drainer(d, timeout)
        for r in retiring:
            drained = (r.retired.wait(max(0.0, deadline - time.monotonic()))
                       and not r.abandoned and drained)
        return drained

    def _flush_drainer(self, d: _QueueDrainer, timeout: float) -> bool:
        try:
            # Round up: fasten-core reads 0 ms as no timeout.
            return _ffi.drainer_flush(d.handle, max(1, math.ceil(timeout * 1000)))
        except RuntimeError as e:
            self._drainer_sys_log("error", "audit_drain_flush_failed", {"error": str(e)}, via=d)
            return False

    def close(self, timeout: float = 5.0) -> bool:
        """Flush pending audit rows for up to half of ``timeout``, then stop
        the drainer and store any row it still holds. Returns within about
        ``timeout``: a row not stored by then is reported lost
        (audit_drain_lost_at_stop), and a store call still running is left
        behind (audit_drain_recovered_at_stop if it later stores its row
        before the process exits, so a lost report can be a false alarm).
        Every row counted lost is reported before close returns, which can
        take up to 1 s past ``timeout`` if another thread is writing a
        report. Emits after close are stored inline. A drainer a concurrent
        re-init is still retiring is waited for in the same way. Returns
        False if a row was lost. The exit hook calls ``close(5.0)``."""
        deadline = time.monotonic() + timeout
        with self._drainer_lock:
            self._closed = True
            d = self._drainer
            retiring = [r for r in self._retiring if not r.abandoned]
        drainers = ([d] if d is not None else []) + retiring
        if not drainers:
            return True
        lost = sum(x.lost for x in drainers)
        for x in drainers:
            x.cut_deadline(deadline)
        self.flush(timeout / 2)
        old = self._take_drainer()
        if old is not None:
            self._retire(old, deadline)
        # d too, if a re-init has swapped it out since.
        for r in drainers:
            if r is not old and not r.retired.wait(max(0.0, deadline - time.monotonic())):
                self._give_up(r)
        self._wait_reported(drainers, deadline + 1.0)
        return sum(x.lost for x in drainers) == lost

    def queue_stats(self) -> Optional[dict[str, Any]]:
        """Drainer health snapshot. Returns None in raise mode."""
        with self._using_drainer() as d:
            if d is None:
                return None
            raw = _ffi.drainer_stats_json(d.handle)
        if raw is None:
            return None
        return json.loads(raw)

    def transport(self) -> Optional[StdoutTransport]:
        """Active StdoutTransport, or None if init() has not been called."""
        return self._stdout

    def redactor(self) -> Redactor:
        """Active Redactor. Always returns a usable instance (default pre-init)."""
        return self._redactor

    def audit_store(self) -> Any:
        """Active AuditRepository, or None if init() has not been called."""
        return self._audit_store

    def audit_write_swallowed(self) -> bool:
        """True if an audit row failed to reach the current store: a failed
        synchronous fallback, a drainer dead-letter, or a row left when a
        drainer stopped. Stays set until re-init. Used by the reader's
        completeness reporting."""
        return self._audit_write_swallowed

    def persisted_streams(self) -> frozenset[str]:
        """Streams that have a store attached ("audit", "api", "sys"). The
        others are read from the in-memory ring."""
        streams: set[str] = set()
        if self._audit_store is not None:
            streams.add("audit")
        if self._api_store is not None:
            streams.add("api")
        if self._syslog_store is not None:
            streams.add("sys")
        return frozenset(streams)

    def search_enabled(self) -> bool:
        """Whether free-text search (``/logs/search`` and ``q=``) is enabled.
        Off by default because it is a linear scan."""
        return self._search_enabled

    def _require_store(self, op: str) -> Any:
        store = self._audit_store
        if store is None:
            raise RuntimeError(
                f"fasten.{op}() requires an audit store: call init() with "
                "audit_store= or FASTEN_AUDIT_DSN first (stdout-only mode has "
                "no store to read/write)."
            )
        return store

    def list_unshipped(self, limit: int = 100) -> "list[AuditRow]":
        """Rows this engine originated that are not yet shipped, oldest first.
        Rows ingested from another node are excluded so they are not shipped
        twice."""
        return self._require_store("list_unshipped").list_unshipped(
            limit=limit,
            service_id=self._service_id,
            source_node_id=self._node_id,
        )

    def mark_shipped(self, ids: "list[str]") -> None:
        """Mark rows shipped upstream by id. Delegates to the store."""
        self._require_store("mark_shipped").mark_shipped(ids)

    def ingest_replicated(self, rows: "list[AuditRow]") -> Any:
        """Verify a replicated batch and insert its verified prefix in one
        transaction. Does not raise on a chain break. Ingest stops at the
        first row from this engine's node_id and reports it as the break."""
        from .replication import ingest
        store = self._require_store("ingest_replicated")
        if not self._node_id:
            raise RuntimeError(
                "fasten.ingest_replicated() requires a node_id: without it, "
                "rows from this node can't be told apart")
        return ingest(store, rows, self._node_id)

    def last_init_at(self) -> Optional[datetime]:
        """Timestamp of the most recent init() call, or None."""
        return self._last_init_at

    def reset_for_tests(self) -> None:
        """Reset to the pre-init state. For test fixtures only."""
        self._uninstall_drainer()
        self._closed = False
        # A PII purger would otherwise keep redacting the previous test's store.
        self._stop_retention_threads()
        self._service_id    = ""
        self._node_id       = ""
        self._tenant_id     = None
        self._audit_store   = None
        self._api_store     = None
        self._syslog_store  = None
        self._stdout        = None
        self._redactor      = Redactor()
        self._failure_strategy = "queue"
        self._lost_lines_unreported = 0
        self._lost_line_reported_at = None
        self._search_enabled = False
        self._last_init_at  = None

    # Code for the redaction record (spec 7.2). Registered on first use so it
    # only appears in catalogs that need it.
    _REDACTION_DOMAIN = "fasten"
    _REDACTION_CODE = "AUDIT_ROW_REDACTED"

    def _ensure_redaction_code(self) -> None:
        from .codes import Meta, RetentionClass, Severity, meta_of, register
        if meta_of(self._REDACTION_CODE) is not None:
            return
        register(self._REDACTION_DOMAIN, {self._REDACTION_CODE: Meta(
            domain=self._REDACTION_DOMAIN, category="retention", action="redact",
            severity=Severity.WARN,
            description="Audit row detail destroyed under a retention policy",
            emitter="fasten",
            retention_class=RetentionClass.LONG,
        )})

    def redact_expired(
        self,
        *,
        before: datetime,
        codes: "list[str]",
        reason: str = "retention",
    ) -> list[str]:
        """Destroy ``detail`` on expired rows, writing an AUDIT_ROW_REDACTED
        row for each first (spec 7.2).

        Returns the ids of the rows redacted.
        """
        store = self._audit_store
        if store is None or not hasattr(store, "list_redaction_candidates"):
            raise AuditStoreError(
                "fasten.redact_expired: the audit store does not implement "
                "list_redaction_candidates / redact_rows (spec §7.1)"
            )
        # Record before destroying: if the record fails nothing is destroyed,
        # and if the destroy fails the next run retries it.
        self._ensure_redaction_code()
        candidates = list(store.list_redaction_candidates(
            before=before, codes=codes))
        if not candidates:
            return []
        # One row at a time, so a failure can duplicate at most one record.
        redacted: list[str] = []
        for row_id, seq in candidates:
            self.emit(
                code=self._REDACTION_CODE,
                target=row_id,
                # The record must be stored before the destroy.
                _durable=True,
                # redacted_id as well, since seq is only unique per node.
                detail={"redacted_seq": seq, "reason": reason,
                        "redacted_id": row_id},
            )
            redacted.extend(store.redact_rows(ids=[row_id]))
        return redacted

    def _store_inline(self, row: AuditRow, store: Any, gen: int, *, durable: bool = False,
                      refused: bool = False, d: Optional[_QueueDrainer] = None) -> AuditRow:
        """Store a queue-mode row synchronously; ``refused`` if drainer ``d``
        (or a missing one) would not take it."""
        try:
            row = self._allocate_and_store(row, store, self._stdout)
        except Exception as e:  # noqa: BLE001
            if durable:
                raise
            if refused and d is not None:
                with d.lock:
                    d.lost += 1
            # The stored history now has a gap; record it so
            # completeness is reported as degraded.
            self._mark_write_lost(store, gen)
            self._drainer_sys_log("error", "audit_sync_fallback_failed", {
                # Type-only — see retention_purge_failed comment.
                "error_type": type(e).__name__,
                "row_id": row.id,
            })
            return row
        if refused:  # follows the abandoned event
            self._drainer_sys_log("info", "audit_drain_stored_inline", {"row_id": row.id})
            # close gave up meanwhile and reported it lost
            if d is not None and row.id in d.reported:
                self._drainer_sys_log("info", "audit_drain_recovered_at_stop",
                                      {"row_ids": [row.id]}, via=d)
        return row

    def _allocate_and_store(self, row: AuditRow, store: Any, stdout: Any) -> AuditRow:
        """Insert through the store's allocating method and write the sealed
        row to stdout. Stores without allocate_and_insert_originated get a
        plain insert, unsealed."""
        allocate = getattr(store, "allocate_and_insert_originated", None)
        if not callable(allocate):
            # This store predates spec §2.1, so rows go in UNSEALED: no seq, no
            # hash. verify_chain SKIPS hashless rows, so /audit/doctor would
            # otherwise report verified=true over a completely unchained table.
            # Say it once, loudly, and set the degrade flag.
            if not self._unchained_store_logged:
                self._unchained_store_logged = True
                self._audit_chain_unavailable = True
                self._drainer_sys_log("error", "audit_chain_unavailable", {
                    "store": type(store).__name__,
                    "reason": "store has no allocate_and_insert_originated "
                              "(spec 2.1); rows are written unsealed",
                })
            store.insert(row)
            return row
        sealed = allocate(row)
        self._write_sealed(sealed, stdout)
        return sealed

    def _write_sealed(self, sealed: AuditRow, stdout: Any) -> None:
        if stdout is not None and sealed.hash:
            try:
                stdout.write_audit(sealed.to_dict())
            except Exception as e:  # noqa: BLE001 — the row is stored; don't report it as failed
                self._note_lost_stdout_line("sealed", sealed.id, e)

    def _note_lost_stdout_line(self, which: str, row_id: str, exc: BaseException) -> None:
        """Log a lost audit stdout line at most once per interval: with stdout
        gone every emit loses two lines, and one error each would bury the
        log. Each report names a row and counts the lines lost since the last."""
        now = time.monotonic()
        with self._lost_line_lock:
            last = self._lost_line_reported_at
            if last is not None and now - last < _LOST_LINE_REPORT_INTERVAL_S:
                self._lost_lines_unreported += 1
                return
            skipped, self._lost_lines_unreported = self._lost_lines_unreported, 0
            self._lost_line_reported_at = now
        more = f" ({skipped} more audit lines lost since the last report)" if skipped else ""
        logging.getLogger("fasten").error("%s stdout line failed for %s%s: %s", which, row_id, more,
                                          describe_error(exc, self._redactor))

    def _mark_write_lost(self, store: Any, gen: int) -> None:
        """A row didn't reach ``store``, of store generation ``gen``: durable
        history has a hole. The engine flag only covers its current store;
        re-init onto another store clears it, onto the same store keeps it."""
        if gen == self._store_gen:
            self._audit_write_swallowed = True
        note = getattr(store, "note_write_failure", None)
        if callable(note):
            note()

    @contextlib.contextmanager
    def _using_drainer(self) -> Iterator[Optional[_QueueDrainer]]:
        """The installed drainer, kept open until the block exits."""
        with self._drainer_lock:
            d = self._drainer
            if d is not None:
                d.users += 1
        try:
            yield d
        finally:
            if d is not None:
                with self._drainer_lock:
                    d.users -= 1
                    self._drainer_idle.notify_all()

    def _drainer_sys_log(self, level: str, event: str, fields: dict[str, Any],
                         via: Optional[_QueueDrainer] = None, persist: bool = True,
                         background: bool = False) -> None:
        """Write an internal sys event to stderr, so stdout backpressure
        cannot block the drainer. ``via`` sends a drainer's own events to its
        transport.
        ``persist=False`` skips the syslog store; ``background=True`` writes
        to it from another thread."""
        if via:
            stdout, service_id = via.stdout, via.service_id
        else:
            stdout, service_id = self._stdout, self._service_id
        if stdout is None:
            return
        payload: dict[str, Any] = {
            "level": level,
            "event": event,
            "request_id": current_request_id(),
            "service_id": service_id or None,
            "timestamp": canonical_now(),
            **fields,
        }
        stdout.write_drainer_syslog(payload, persist=persist, background=background)

    def _install_drainer(
        self,
        *,
        store: Any,
        capacity: int,
        retry_initial_ms: int,
        retry_max_ms: int,
        retry_jitter: bool,
        max_attempts: int,
    ) -> Optional[_QueueDrainer]:
        """Install a new drainer and return the one it replaced, for the
        caller to retire."""
        cb_logger = logging.getLogger("fasten")
        max_attempts = max_attempts or 50   # fasten-core's default for 0
        pending: dict[str, list[Any]] = {}
        d = _QueueDrainer(None, None, pending, store, stdout=self._stdout,
                          service_id=self._service_id, redactor=self._redactor,
                          gen=self._store_gen)
        d.install = dict(store=store, capacity=capacity, retry_initial_ms=retry_initial_ms,
                         retry_max_ms=retry_max_ms, retry_jitter=retry_jitter,
                         max_attempts=max_attempts)

        def _insert_cb(row_json: bytes, _userdata: int) -> int:
            try:
                d.drain_ident = threading.get_ident()
                if d.past_deadline():
                    return 1    # close reports it lost
                rc = d.call_on_worker(_insert, row_json)
                return 1 if rc is None else rc
            except BaseException:  # noqa: BLE001 — must not escape: ctypes would return 0, "stored"
                return 1

        def _insert(row_json: bytes) -> int:
            if d.past_deadline():
                return 1
            row_id = "<unparsed>"
            try:
                row_id = json.loads(row_json.decode("utf-8"))["id"]
                entry = pending.get(row_id)
                if entry is None:   # already settled here; nothing to store
                    self._drainer_sys_log("error", "audit_drain_row_not_pending",
                                          {"row_id": row_id}, via=d)
                    return 0
                entry[1] += 1
                with d.insert_lock:
                    sealed = self._allocate_and_store(entry[0], store, None)
                # After the lock: the output may block, or fork.
                self._write_sealed(sealed, d.stdout)
                with d.lock:
                    pending.pop(row_id, None)
                    # close() gave up on this call and reported the row lost.
                    recovered = row_id in d.reported
                if recovered:
                    self._drainer_sys_log("info", "audit_drain_recovered_at_stop",
                                          {"row_ids": [row_id]}, via=d)
                return 0
            except BaseException as e:  # noqa: BLE001 — a failed insert, never "stored"
                cb_logger.error("insert_cb failed for row %s: %s", row_id,
                                describe_error(e, d.redactor))
                rejected = _rejects_row(e)
                with d.lock:
                    failed = pending.get(row_id)
                    dead = failed is not None and (rejected or failed[1] >= max_attempts)
                    if dead:
                        pending.pop(row_id, None)  # the drainer dead-letters it now
                        d.lost += 1
                if dead:
                    self._mark_write_lost(store, d.gen)
                return _ffi.INSERT_REJECTED if rejected else 1

        def _sys_cb(event_json: bytes, _userdata: int) -> None:
            # fasten-core's drainer events join the sys stream (spec §4). The
            # drain thread's go through the store thread too: the syslog
            # store can hang like the audit store.
            try:
                if (threading.get_ident() == d.drain_ident and not d.past_deadline()
                        and d.call_on_worker(_sys_event, event_json) is not None):
                    return
                # Stop-time events come on the retire thread, inside
                # drainer_close: a hung syslog store would keep it in
                # Python above fasten-core's frames into exit.
                _sys_event(event_json, persist=threading.get_ident() != d.retire_ident)
            except BaseException as e:  # noqa: BLE001 — a sys event must not fail the drainer
                cb_logger.error("drainer sys event failed: %s: %s",
                                redacted_json(event_json, d.redactor),
                                describe_error(e, d.redactor))

        def _sys_event(event_json: bytes, persist: bool = True) -> int:
            fields = json.loads(event_json.decode("utf-8"))
            # A row still pending failed its one try at stop; retire then
            # stores it or reports it lost, so this would count it twice.
            if fields.get("event") in ("audit_drain_dead_letter", "audit_drain_lost_at_stop"):
                with d.lock:
                    if fields.get("row_id") in d.reported or fields.get("row_id") in pending:
                        return 0
            fields.pop("shape", None)
            fields.pop("timestamp", None)
            self._drainer_sys_log(fields.pop("level", "info"), fields.pop("event", ""), fields,
                                  via=d, persist=persist and not d.past_deadline())
            return 0

        cb = _ffi.InsertCallbackFn(_insert_cb)
        sys_cb = _ffi.SysLogCallbackFn(_sys_cb)
        d.worker = threading.Thread(target=d.run_store_calls, name="fasten-store", daemon=True)
        d.worker.start()
        try:
            new_handle = _ffi.store_from_callback(cb)
            _ffi.drainer_install(
                new_handle,
                capacity=capacity,
                retry_initial_ms=retry_initial_ms,
                retry_max_ms=retry_max_ms,
                retry_jitter=retry_jitter,
                max_attempts=max_attempts,
                sys_log=sys_cb,
            )
        except BaseException:
            d.calls.put(None)
            raise
        d.handle, d.callback, d.sys_callback = new_handle, cb, sys_cb
        with self._drainer_lock:
            old, self._drainer = self._drainer, d
            if old is not None:
                self._retiring.append(old)
        if not self._atexit_registered:
            atexit.register(self._atexit_close)
            if hasattr(os, "register_at_fork"):
                os.register_at_fork(before=self._insert_lock_before_fork,
                                    after_in_parent=self._insert_lock_after_fork,
                                    after_in_child=self._reinstall_after_fork)
            self._atexit_registered = True
        return old

    def _insert_lock_before_fork(self) -> None:
        # An insert stuck on a database lock must not hold up fork(); the
        # child installs a new drainer either way, and the parent reports it.
        # A drainer close gave up on keeps its stuck call's lock.
        with self._drainer_lock:
            drainers = [d for d in [self._drainer, *self._retiring]
                        if d is not None and not d.abandoned]
        deadline = time.monotonic() + 1.0
        held, gave_up = [], False
        for d in drainers:
            if d.insert_lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
                held.append(d.insert_lock)
            else:
                gave_up = True
        self._fork_locks[threading.get_ident()] = (held, gave_up)

    def _insert_lock_after_fork(self) -> None:
        held, gave_up = self._fork_locks.pop(threading.get_ident(), ([], False))
        for lock in held:
            lock.release()
        if gave_up:
            # The syslog store may be stalled with the audit store, and
            # fork() returns only after this hook.
            self._drainer_sys_log("warn", "audit_drain_fork_during_insert", {"waited_seconds": 1.0},
                                  background=True)

    def _reinstall_after_fork(self) -> None:
        """A forked child (gunicorn --preload, Celery prefork) inherits the
        drainer but not its thread, so nothing it queued would be stored.
        Drop it without closing it, since there is no thread to join and its
        rows belong to the parent, and install a fresh one."""
        # Another thread may have held these at the fork.
        self._drainer_lock = threading.Lock()
        self._drainer_idle = threading.Condition(self._drainer_lock)
        self._fork_locks = {}
        self._retiring = []     # their threads are the parent's
        old, self._drainer = self._drainer, None
        if old is not None:
            try:
                self._install_drainer(**old.install)
            except Exception as e:  # noqa: BLE001 — emits then store inline (no drainer)
                logging.getLogger("fasten").error("drainer reinstall after fork failed: %s",
                                                  describe_error(e, self._redactor))
                self._drainer_sys_log("error", "audit_drain_reinstall_failed",
                                      {"error_type": type(e).__name__})

    def _take_drainer(self) -> Optional[_QueueDrainer]:
        """Uninstall the drainer, for the caller to retire."""
        with self._drainer_lock:
            old, self._drainer = self._drainer, None
            if old is not None:
                self._retiring.append(old)
        return old

    def _uninstall_drainer(self) -> None:
        old = self._take_drainer()
        if old is not None:
            self._retire(old, time.monotonic() + self._reset_timeout)

    def _retire(self, d: _QueueDrainer, deadline: float, flush: bool = False) -> None:
        """Retire ``d`` on a thread, flushing it first for half the time
        left if ``flush``. Waits until ``deadline``, then gives up on it: the
        rows it still holds are reported lost and the thread is left behind.
        After a flush, rows not flushed or not stored are reported with
        audit_drain_install_incomplete (spec §10)."""
        d.cut_deadline(deadline)
        lost, flushed = d.lost, True
        if flush:
            flushed = self._flush_drainer(d, max(0.0, deadline - time.monotonic()) / 2)
        t = threading.Thread(target=self._retire_drainer, args=(d,),
                             name="fasten-retire", daemon=True)
        t.start()
        t.join(max(0.0, deadline - time.monotonic()))
        if t.is_alive():
            self._give_up(d)
        if flush and (not flushed or d.lost > lost):
            self._drainer_sys_log("warn", "audit_drain_install_incomplete", {
                "flushed": flushed, "unstored": d.lost - lost,
            }, via=d, persist=not d.past_deadline())

    def _retire_drainer(self, d: _QueueDrainer) -> None:
        """Stop a drainer that is no longer installed and store what it didn't."""
        d.retire_ident = threading.get_ident()
        try:
            self._stop_drainer(d)
        finally:
            d.calls.put(None)       # ends the store thread once it is free
            with self._drainer_lock:
                if d in self._retiring:
                    self._retiring.remove(d)
            d.retired.set()

    def _stop_drainer(self, d: _QueueDrainer) -> None:
        # Close refuses new rows and waits for the drain thread, so the
        # callback is not called after it returns. Calls still using the
        # handle get an error and store their row inline.
        _ffi.drainer_close(d.handle)
        d.drain_stopped.set()
        with self._drainer_lock:
            self._drainer_idle.wait_for(lambda: d.users == 0)
        _ffi.store_close(d.handle)
        # Rows still pending were not stored: the drainer abandoned them or
        # gave them one try at shutdown, and may have reported them lost.
        # Past close's deadline they are reported lost without a try.
        recovered = []
        try:
            for row, _ in list(d.pending.values()):
                if d.past_deadline():
                    break
                try:
                    self._allocate_and_store(row, d.store, d.stdout)
                except Exception as e:  # noqa: BLE001
                    with d.lock:
                        lost = row.id not in d.reported
                        if lost:
                            d.pending.pop(row.id, None)
                            d.reported.add(row.id)
                            d.lost += 1
                            d.reporting += 1
                    if lost:
                        self._lose_at_stop(d, [row.id], type(e).__name__)
                else:
                    # Stored, whether or not close has reported it lost meanwhile.
                    with d.lock:
                        d.pending.pop(row.id, None)
                    recovered.append(row.id)
            if recovered:
                self._drainer_sys_log("info", "audit_drain_recovered_at_stop",
                                      {"row_ids": recovered}, via=d)
        finally:
            self._report_unstored(d)

    def _give_up(self, d: _QueueDrainer) -> None:
        """Past the deadline: report the rows ``d`` still holds as lost and
        wake its drain thread from a store call still running."""
        self._report_unstored(d)
        d.abandon()
        d.retired.set()

    def _report_unstored(self, d: _QueueDrainer) -> None:
        """Report the rows a retiring drainer still holds as lost."""
        with d.lock:
            row_ids = list(d.pending)
            d.reported.update(row_ids)
            d.pending.clear()
            d.lost += len(row_ids)
            d.reporting += len(row_ids)
        self._lose_at_stop(d, row_ids, "TimeoutError")

    def _lose_at_stop(self, d: _QueueDrainer, row_ids: list[str], error_type: str) -> None:
        """Report rows already counted in ``d.lost`` and ``d.reporting``.
        Called without ``d.lock``: the syslog store may be stalled too."""
        if not row_ids:
            return
        log = logging.getLogger("fasten")
        try:
            try:
                self._mark_write_lost(d.store, d.gen)
            except Exception as e:  # noqa: BLE001 — still report the rows
                log.error("marking the audit store degraded failed: %s",
                          describe_error(e, d.redactor))
            for row_id in row_ids:
                try:
                    # close() waits for these, so the syslog store, which
                    # may be as stuck as the audit store, is written from
                    # another thread.
                    self._drainer_sys_log("error", "audit_drain_lost_at_stop", {
                        "error_type": error_type,
                        "row_id": row_id,
                    }, via=d, persist=not d.past_deadline(), background=True)
                except Exception as e:  # noqa: BLE001 — report the rest
                    log.error("lost_at_stop event failed for %s: %s", row_id,
                              describe_error(e, d.redactor))
        finally:
            with d.lock:
                d.reporting -= len(row_ids)
                d.reported_out.notify_all()

    def _wait_reported(self, drainers: list[_QueueDrainer], deadline: float) -> None:
        """Wait for the loss reports another thread is still writing, so an
        exit right after close() does not drop them. Writing one never
        waits on a store, so this is short."""
        for d in drainers:
            with d.lock:
                # wait_for runs the lambda before this iteration ends.
                d.reported_out.wait_for(lambda: d.reporting == 0,  # noqa: B023
                                        max(0.0, deadline - time.monotonic()))

    def _atexit_close(self) -> None:
        deadline = time.monotonic() + 5.0
        self.close(5.0)
        self._stop_retention_threads()
        # Every drain thread must be gone before finalization (see
        # call_on_worker). Give up on drainers still retiring by the
        # deadline, which lets their drain threads finish.
        with self._drainer_lock:
            retiring = list(self._retiring)
        for d in retiring:
            if not d.drain_stopped.wait(max(0.0, deadline - time.monotonic())):
                self._give_up(d)
        grace = time.monotonic() + 2.0
        for d in retiring:
            d.drain_stopped.wait(max(0.0, grace - time.monotonic()))


class _Logger:
    """Structured sys log writer for an Engine.

    ``bound()`` returns a logger with a name and extra fields attached:

        log = fasten.log.bound("buffer-manager")
        log.info("flush_complete", batch=42)
    """

    def __init__(
        self,
        engine: Engine,
        name: Optional[str] = None,
        bound: Optional[dict[str, Any]] = None,
    ) -> None:
        self._engine = engine
        self._name = name
        self._bound = dict(bound or {})

    def bound(self, name: Optional[str] = None, **fields: Any) -> "_Logger":
        new_name = name if name is not None else self._name
        new_bound = {**self._bound, **fields}
        return _Logger(engine=self._engine, name=new_name, bound=new_bound)

    def _emit(self, level: int, event: str, **fields: Any) -> None:
        eng = self._engine
        payload: dict[str, Any] = {
            "event": event,
            "request_id": current_request_id(),
            "service_id": eng._service_id or None,
            "timestamp": canonical_now(),
            **self._bound,
            **fields,
        }
        if self._name is not None:
            payload["logger"] = self._name

        if eng._stdout is not None:
            eng._stdout.write_syslog({"level": logging.getLevelName(level).lower(), **payload})
        else:
            # No transport before init(), so redact here. If the core can't
            # load, the redactor drops the values and warns once on stderr.
            # The event is redacted on its own, so an oversize field doesn't
            # drop it.
            rest = {k: v for k, v in payload.items() if k != "event"}
            ev = eng._redactor._redact_for_log([event])
            line = {"event": ev[0] if isinstance(ev, list) else ev,
                    **eng._redactor._redact_for_log(json.loads(json.dumps(rest, default=str)))}
            eng._stdlib_logger.log(
                level,
                json.dumps(line, default=str),
                extra={"_fasten_internal": True},
            )

    def debug(self, event: str, **fields: Any) -> None:
        self._emit(logging.DEBUG, event, **fields)

    def info(self, event: str, **fields: Any) -> None:
        self._emit(logging.INFO, event, **fields)

    def warn(self, event: str, **fields: Any) -> None:
        self._emit(logging.WARNING, event, **fields)

    def warning(self, event: str, **fields: Any) -> None:
        self._emit(logging.WARNING, event, **fields)

    def error(self, event: str, **fields: Any) -> None:
        self._emit(logging.ERROR, event, **fields)
