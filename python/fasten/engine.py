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
import copy
import dataclasses
import json
import logging
import math
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from . import core_ffi as _ffi
from .attrs import AuditRow
from .canonical_ts import canonical_now
from .chain import ChainInputError, ChainVerifyResult, _seal, verify_chain
from .codes import Severity, meta_of
from .context import current_request_id
from .errors import describe_error
from .redact import EqualTextKeys, Redactor, encode_detail, equal_text_key
from .transport.stdout import StdoutTransport

# The chain helpers live in fasten.chain; re-exported here for existing imports.
__all__ = [
    "AuditStoreError",
    "ChainVerifyResult",
    "Engine",
    "FastenConfig",
    "verify_chain",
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


def _stream_store_from_dsn(dsn: str, default_table: str, stream: str) -> Any:
    """Build the store of ``stream`` from a DSN.

    ``postgres://`` and ``postgresql://`` give a PostgresStreamStore;
    ``sqlite:///path`` or a bare path gives a SQLite StreamStore. Any other
    scheme (e.g. ``postgresql+psycopg://``) raises ValueError rather than
    quietly becoming a local SQLite file.
    """
    scheme = _check_dsn_scheme(dsn, "stream", "streams.db")
    if scheme in ("postgres", "postgresql"):
        from .store.stream_postgres import PostgresStreamStore
        return PostgresStreamStore.from_dsn(dsn, default_table, stream)
    from .store.sqlite import sqlite_dsn_params, sqlite_dsn_path
    from .store.stream import StreamStore

    q = sqlite_dsn_params(dsn)
    path = sqlite_dsn_path(dsn)
    if not path:
        raise ValueError(
            "fasten: the stream DSN has no path. Use sqlite:///./streams.db"
        )
    return StreamStore(path=path, table=q.get("table", default_table), stream=stream,
                       wal=q.get("wal", "true") != "false")


class _ChainNotice:
    """Whether audit_chain_unavailable was logged for the store one init
    attached. Rows carry the notice of the init their store was read with."""

    __slots__ = ("_lock", "_logged")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._logged = False

    def take(self) -> bool:
        """True the first time only."""
        with self._lock:
            first, self._logged = not self._logged, True
            return first


@dataclasses.dataclass(eq=False)
class _Queue:
    """A fasten-core queue in pull mode (spec/drainer-conformance.md section
    11) and the pump thread that stores its rows in the Python store."""

    id: int
    store: Any
    # Captured at open: the queue's rows and events keep the config they
    # were emitted under, and init can change the engine's while it drains.
    stdout: Any
    service_id: str
    redactor: Redactor
    gen: int                    # engine store generation it writes to
    install: dict[str, Any]     # to open again after fork
    notice: Optional[_ChainNotice] = None   # of the init that attached store
    deadline: Optional[float] = None    # time.monotonic(); close's deadline
    unstored: int = 0           # core's unstored_total, as last read
    failed_inline: int = 0      # refused rows the inline store did not store
    reporting: int = 0          # sys items taken and not yet written
    # Core's finished_total as of the latest take that found no item
    # waiting: every event of those rows has been taken.
    empty_done: int = -1
    # The thread fasten-core counts as the pump: the last one in
    # fasten_queue_next.
    next_thread: Optional[int] = None
    done: bool = False          # the pump has been handed "closed"
    pump: Optional[threading.Thread] = None
    lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    # One fasten_queue_next at a time: the pump's, or a closer's taking the
    # events while the pump is held up in a store call.
    taking: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    # Held around the store call and across fork(), so a child never
    # inherits a store (or SQLite's global mutex) mid-insert.
    insert_lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    finished: threading.Event = dataclasses.field(default_factory=threading.Event)
    reported: threading.Condition = dataclasses.field(init=False)   # reporting hit 0

    def __post_init__(self) -> None:
        self.reported = threading.Condition(self.lock)

    def past_deadline(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def cut_deadline(self, deadline: float) -> None:
        if self.deadline is None or deadline < self.deadline:
            self.deadline = deadline

    def lost(self) -> int:
        return self.unstored + self.failed_inline


_LOST_LINE_REPORT_INTERVAL_S = 60.0

# How long the pump waits in fasten_queue_next. Core returns early for every
# item and as each row finishes (spec drainer-conformance §11, Wakes).
_PUMP_WAIT_MS = 60_000

# How long the pump waits after a failure before it takes again, and how
# often it logs a run of failures.
_PUMP_RETRY_WAIT_S = 0.1
_PUMP_REPORT_EVERY_S = 10.0


def _rejects_row(exc: BaseException) -> bool:
    """The store refused the row itself, as only its Python type says:
    fasten-core's stores with ERR_ROW_REJECTED, a row core cannot seal, or
    the DB-API DataError / IntegrityError of a store over sqlite3 or
    psycopg. A SQLSTATE or SQLite code is handed to core to classify."""
    if isinstance(exc, ChainInputError):
        return True
    if getattr(exc, "rc", None) == _ffi.ERR_ROW_REJECTED:
        return True
    return any(c.__name__ in ("DataError", "IntegrityError") for c in type(exc).__mro__)


def _utf8(text: str) -> bool:
    """Whether ``text`` is valid UTF-8, as core reads a settle's fields."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _settle_failure(exc: BaseException) -> dict[str, Any]:
    """A failed insert as fasten_queue_settle takes it. The message is left
    out: a driver message can quote row values."""
    result: dict[str, Any] = {"ok": False}
    if _utf8(type(exc).__name__):
        result["error_type"] = type(exc).__name__
    sqlstate = getattr(exc, "sqlstate", None)
    if isinstance(sqlstate, str) and _utf8(sqlstate):
        result["sqlstate"] = sqlstate
    code = getattr(exc, "sqlite_errorcode", None)
    if isinstance(code, int) and not isinstance(code, bool):
        result["sqlite_code"] = code
    if _rejects_row(exc):
        result["rejected"] = True
    return result


def _ms(seconds: float) -> int:
    # Rounded up: fasten-core reads 0 ms as no timeout.
    return max(1, math.ceil(seconds * 1000))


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
    the audit queue."""

    # How long re-init and reset_for_tests wait for the queue they replace,
    # as close(timeout) does; it is flushed for the first half.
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

        # The audit_chain_unavailable notice of the last init. The audit
        # store, its generation and this notice change together, under
        # _store_lock.
        self._unchained: Optional[_ChainNotice] = None
        self._store_lock = threading.Lock()
        self._audit_chain_unavailable: bool = False
        self._queue: Optional[_Queue] = None
        # Every queue whose pump has not been handed "closed": the installed
        # one and those it replaced.
        self._queues: list[_Queue] = []
        self._store_gen = 0         # bumped when init switches to another store
        self._queue_lock = threading.Lock()
        # The queues' insert locks each forking thread holds across fork(),
        # and whether it gave up waiting for one.
        self._fork_locks: dict[int, tuple[list[threading.Lock], bool]] = {}
        self._closed = False    # close() has run and init has not since
        self._atexit_registered = False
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
                resolved_api_store = _stream_store_from_dsn(dsn, "api_log", "api")

        resolved_syslog_store = syslog_store
        if resolved_syslog_store is None:
            dsn = os.environ.get("FASTEN_SYSLOG_DSN")
            if dsn:
                resolved_syslog_store = _stream_store_from_dsn(dsn, "syslog", "sys")

        # fasten-core resolves the redaction settings over the environment.
        overrides: dict[str, Any] = {}
        if extra_redact_keys:
            overrides["extra_keys"] = list(extra_redact_keys)
        if redact_replacement is not None:
            overrides["replacement"] = redact_replacement
        if redact_numbers is not None:
            overrides["check_numbers"] = redact_numbers
        redaction = json.loads(_ffi.redact_config(overrides))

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
            redact_replacement=redaction["replacement"],
            redact_numbers=redaction["check_numbers"],
            output=output,
            extra_redact_keys=redaction["extra_keys"] or None,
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
        self._api_store   = cfg.api_store
        self._syslog_store = cfg.syslog_store
        # audit_chain_unavailable is logged once per init (spec 8.2), on the
        # first row written to the store this init attached.
        notice = _ChainNotice()
        with self._store_lock:
            prev_store, self._audit_store = self._audit_store, cfg.audit_store
            # A gap in the previous store's history says nothing about another
            # store, so only re-init on a different store clears the flag.
            if _store_key(cfg.audit_store) != _store_key(prev_store):
                self._store_gen += 1
                self._audit_write_swallowed = False
            self._unchained = notice
            gen = self._store_gen
        # A store without allocate_and_insert_originated can't be verified,
        # so /audit/doctor says so from init, before the first emit logs it.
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

        # Swap in the new queue, which retires the old one: emits keep being
        # queued while it drains, and its rows and events keep its own config.
        deadline = time.monotonic() + self._reinit_timeout
        replaced = cfg.audit_store_failure_strategy == "queue" and cfg.audit_store is not None
        if replaced:
            old = self._open_queue(
                store=cfg.audit_store, gen=gen, notice=notice,
                capacity=cfg.queue_capacity,
                retry_initial_ms=cfg.queue_retry_initial_ms,
                retry_max_ms=cfg.queue_retry_max_ms,
                retry_jitter=cfg.queue_retry_jitter,
                max_attempts=cfg.queue_drain_max_attempts,
            )
        else:
            old = self._take_queue()
        if old is not None:
            self._retire(old, deadline, replaced=replaced)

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

        if meta_of(code) is None:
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
        row = self._build_row(code, target=target, actor=actor, actor_kind=actor_kind,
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
                # The queue retries the insert; the store seals the row when
                # it lands (spec §2.1, §8). A durable emit must not return
                # before the row is persisted, so it takes the synchronous path.
                with self._store_lock:
                    store, gen, notice = self._audit_store, self._store_gen, self._unchained
                with self._queue_lock:
                    q = self._queue
                if _durable:
                    row = self._store_inline(row, store, gen, notice, durable=True)
                elif q is None or q.gen != gen:
                    # Closed, or init is switching stores: store it inline in
                    # the one read above.
                    row = self._store_inline(row, store, gen, notice)
                else:
                    row = self._submit(q, row)
            else:
                with self._store_lock:
                    store, notice = self._audit_store, self._unchained
                try:
                    row = self._allocate_and_store(row, store, notice, self._stdout)
                except Exception as e:  # noqa: BLE001
                    raise AuditStoreError(f"{type(e).__name__}: {e}") from e
        return row

    def _submit(self, q: _Queue, row: AuditRow) -> AuditRow:
        """Queue ``row``; a row the queue refuses is stored here, in its store."""
        row_json = json.dumps(row.to_dict(), default=str)
        try:
            if threading.current_thread() is q.pump:
                # Core refuses a full queue's row on the pump thread, which
                # the drainer waits on, rather than wait for a slot. It knows
                # that thread as the last one in fasten_queue_next, and a
                # flush or close may have taken items since: then core would
                # wait for a slot only this thread can free.
                with q.taking:
                    known = q.next_thread == threading.get_ident()
                    if known:
                        result = _ffi.queue_submit(q.id, row_json)
                if not known:
                    return self._store_inline(row, q.store, q.gen, q.notice)
            else:
                result = _ffi.queue_submit(q.id, row_json)
        except RuntimeError:
            # The queue has closed, or cannot take the row; core reports
            # nothing, so the inline store reports its own failure.
            return self._store_inline(row, q.store, q.gen, q.notice)
        token = result.get("insert_token")
        if token is None:
            return row
        # Refused while closing: core sent the abandoned event, and the
        # settle sends the one for how the inline store went. Settled before
        # the sealed line is written (spec §11).
        try:
            sealed = self._allocate_and_store(row, q.store, q.notice, None)
        except Exception as e:  # noqa: BLE001
            with q.lock:
                q.failed_inline += 1
            self._mark_write_lost(q.store, q.gen)
            self._settle(q, token, _settle_failure(e))
            return row
        self._settle(q, token, {"ok": True})
        self._write_sealed(sealed, self._stdout)
        return sealed

    def _build_row(self, code: str, *, target: str, actor: str, actor_kind: str,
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
        rows of a queue re-init is still retiring. Returns True iff drained."""
        deadline = time.monotonic() + timeout
        with self._queue_lock:
            q = self._queue
            others = [x for x in self._queues if x is not q]
        if q is None:
            return all(x.finished.wait(max(0.0, deadline - time.monotonic())) for x in others)
        # Covers the queues it replaced.
        return self._flush_queue(q, timeout) and self._await_events(q, deadline)

    def _await_events(self, q: _Queue, deadline: float) -> bool:
        """Wait, until ``deadline``, for the events of the rows stored or
        unstored so far, such as a recovery, and their sealed lines to be
        written. Core counts a row in ``finished_total`` once its events are
        queued. They are taken here only while the pump is held up in a
        store call: taken beside the pump, they could be written out of
        order. False if the deadline passed first."""
        done = self._done_count(q)
        if done is None or threading.current_thread() is q.pump:
            return True
        while True:
            left = deadline - time.monotonic()
            with q.lock:
                if (q.done or q.empty_done >= done) and q.reporting == 0:
                    return True
                if left <= 0:
                    return False
            if q.insert_lock.locked():
                item = self._take(q, 0, lock_timeout=0)
                if item is not None and item["kind"] not in ("timeout", "closed"):
                    self._handle(q, item, background=q.deadline is not None)
                    continue
            with q.lock:
                q.reported.wait(min(left, 0.05))

    @staticmethod
    def _done_count(q: _Queue) -> Optional[int]:
        try:
            stats = _ffi.queue_stats(q.id)
        except RuntimeError:
            return None
        return int(stats.get("finished_total", 0))

    def _flush_queue(self, q: _Queue, timeout: float) -> bool:
        try:
            return _ffi.queue_flush(q.id, _ms(timeout))
        except RuntimeError as e:
            if getattr(e, "rc", None) == _ffi.ERR_DRAINER_STOPPED:
                return True     # closed: every row is stored or reported lost
            self._stdlib_logger.error("audit queue flush failed: %s",
                                      describe_error(e, q.redactor))
            return False

    def close(self, timeout: float = 5.0) -> bool:
        """Flush pending audit rows for up to half of ``timeout``, then close
        the queue: each row still queued gets one more try. Returns within
        about ``timeout``: a row not stored by then is reported lost at stop,
        and a store call still running is left behind (reported recovered at
        stop if it later stores its row before the process exits, so a lost
        report can be a false alarm).
        Every row reported lost is written before close returns, which can
        take up to 1 s past ``timeout`` if the pump thread is writing a
        report. Emits after close are stored inline. A queue a concurrent
        re-init is still retiring is closed within the same deadline.
        Returns False if a row was lost. The exit hook calls ``close(5.0)``."""
        deadline = time.monotonic() + timeout
        with self._queue_lock:
            self._closed = True
            queues = list(self._queues)
        if not queues:
            return True
        lost = sum(x.lost() for x in queues)
        for x in queues:
            x.cut_deadline(deadline)
        self.flush(timeout / 2)
        with self._queue_lock:
            self._queue = None
            # Installed by a re-init during the flush.
            late = [x for x in self._queues if x not in queues]
        for x in late:
            lost += x.lost()
            x.cut_deadline(deadline)
        queues += late
        reported = False
        for x in queues:
            reported |= bool(self._close_queue(x, deadline).get("lost_row_ids"))
        for x in queues:
            self._drain(x, deadline)
        return not reported and sum(x.lost() for x in queues) == lost

    def _close_queue(self, q: _Queue, deadline: float) -> dict[str, Any]:
        """fasten_queue_close by ``deadline``; its report, or {} once closed."""
        try:
            return _ffi.queue_close(q.id, _ms(max(0.0, deadline - time.monotonic())))
        except RuntimeError:
            return {}

    def queue_stats(self) -> Optional[dict[str, Any]]:
        """Queue health snapshot. Returns None in raise mode."""
        with self._queue_lock:
            q = self._queue
        if q is None:
            return None
        try:
            return _ffi.queue_stats(q.id)
        except RuntimeError:
            return None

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
        self._uninstall_queue()
        self._closed = False
        # A PII purger would otherwise keep redacting the previous test's store.
        self._stop_retention_threads()
        self._service_id    = ""
        self._node_id       = ""
        self._tenant_id     = None
        with self._store_lock:
            self._audit_store = None
            self._unchained   = None
        self._audit_chain_unavailable = False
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

    def _store_inline(self, row: AuditRow, store: Any, gen: int,
                      notice: Optional[_ChainNotice], *,
                      durable: bool = False) -> AuditRow:
        """Store a queue-mode row synchronously, with no queue to take it."""
        try:
            return self._allocate_and_store(row, store, notice, self._stdout)
        except Exception as e:  # noqa: BLE001
            if durable:
                raise
            # The stored history now has a gap; record it so
            # completeness is reported as degraded.
            self._mark_write_lost(store, gen)
            # No queue reports this row, so it is reported here.
            self._drainer_sys_log("error", "audit_sync_fallback_failed", {
                # Type-only — see retention_purge_failed comment.
                "error_type": type(e).__name__,
                "row_id": row.id,
            })
            return row

    def _allocate_and_store(self, row: AuditRow, store: Any,
                            notice: Optional[_ChainNotice], stdout: Any) -> AuditRow:
        """Insert through the store's allocating method, handing it a seal
        callable bound to ``row``, and write the sealed row to stdout.
        Stores without allocate_and_insert_originated get a plain insert,
        unsealed. ``notice`` is that of the init that attached ``store``."""
        allocate = getattr(store, "allocate_and_insert_originated", None)
        if not callable(allocate):
            # This store does not allocate (spec §2.1), so rows go in
            # unsealed: no seq, no hash, and none of them is covered by the
            # chain. Say it once per init, loudly, for the init that
            # attached this store.
            if notice is not None and notice.take():
                self._drainer_sys_log("error", "audit_chain_unavailable", {
                    "store": type(store).__name__,
                    "reason": "store has no allocate_and_insert_originated "
                              "(spec 2.1); rows are written unsealed",
                })
            store.insert(row)
            return row
        # A copy taken before the store sees the row, so a store that changes
        # it, its detail included, cannot have the change sealed.
        own = copy.deepcopy(row)

        def seal(prev_hash: str, monotonic_seq: int) -> AuditRow:
            return _seal(prev_hash, dataclasses.replace(own, monotonic_seq=monotonic_seq))

        sealed = allocate(row, seal)
        self._write_sealed(sealed, stdout)
        return sealed

    def _write_sealed(self, sealed: AuditRow, stdout: Any) -> None:
        if stdout is not None and sealed.hash:
            try:
                stdout.write_audit(sealed.to_dict())
            except Exception as e:  # noqa: BLE001  # the row is stored; don't report it as failed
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

    def _drainer_sys_log(self, level: str, event: str, fields: dict[str, Any],
                         via: Optional[_Queue] = None, persist: bool = True,
                         background: bool = False) -> None:
        """Write an internal sys event to stderr, so stdout backpressure
        cannot block the queue's pump. ``via`` sends a queue's own events to
        its transport.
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

    def _open_queue(
        self,
        *,
        store: Any,
        capacity: int,
        retry_initial_ms: int,
        retry_max_ms: int,
        retry_jitter: bool,
        max_attempts: int,
        gen: int,
        notice: Optional[_ChainNotice],
    ) -> Optional[_Queue]:
        """Open a queue over ``store`` that replaces the installed one, and
        return that one for the caller to wait on."""
        install = dict(store=store, capacity=capacity, retry_initial_ms=retry_initial_ms,
                       retry_max_ms=retry_max_ms, retry_jitter=retry_jitter,
                       max_attempts=max_attempts)
        # 0 means the default, as fasten.init_config documents: left out.
        settings = {"capacity": capacity, "retry_initial_ms": retry_initial_ms,
                    "retry_max_ms": retry_max_ms, "max_attempts": max_attempts}
        config = {**{k: v for k, v in settings.items() if v}, "retry_jitter": bool(retry_jitter)}
        # Under the lock, so concurrent inits each replace the queue the
        # previous one installed and none is left open.
        with self._queue_lock:
            old = self._queue
            qid = _ffi.queue_open_pull(config, old.id if old is not None else 0)
            q = _Queue(qid, store, self._stdout, self._service_id, self._redactor,
                       gen, install, notice)
            q.pump = threading.Thread(target=self._pump, args=(q,), name="fasten-queue",
                                      daemon=True)
            try:
                q.pump.start()
            except BaseException:
                _ffi.queue_close(qid, 1)
                raise
            self._queue = q
            self._queues.append(q)
        if not self._atexit_registered:
            atexit.register(self._atexit_close)
            if hasattr(os, "register_at_fork"):
                os.register_at_fork(before=self._insert_lock_before_fork,
                                    after_in_parent=self._insert_lock_after_fork,
                                    after_in_child=self._reopen_after_fork)
            self._atexit_registered = True
        return old

    def _pump(self, q: _Queue) -> None:
        """The queue's pump: store each row it hands out, write its events,
        until it is closed. Only Python code runs on this thread, so a store
        call can hang through interpreter exit without a Rust frame on it."""
        wait_ms = 0
        last_report: Optional[float] = None
        try:
            while True:
                try:
                    item = self._take(q, wait_ms)
                    if item is None:
                        continue
                    if item["kind"] == "timeout":
                        # An empty take notes the rows whose events are all
                        # taken, counted before it began, which a flush waits
                        # on: after a row finished during the take, one more
                        # notes that row too.
                        settled = self._done_count(q) == q.empty_done
                        wait_ms = _PUMP_WAIT_MS if settled else 0
                        continue
                    wait_ms = 0
                    if item["kind"] == "closed":
                        return
                    self._handle(q, item, background=q.deadline is not None)
                except Exception as e:  # noqa: BLE001  # the pump must keep pumping
                    now = time.monotonic()
                    if last_report is None or now - last_report >= _PUMP_REPORT_EVERY_S:
                        last_report = now
                        self._stdlib_logger.error("audit queue pump failed: %s",
                                                  describe_error(e, q.redactor))
                    time.sleep(_PUMP_RETRY_WAIT_S)
        finally:
            with self._queue_lock:
                if q in self._queues:
                    self._queues.remove(q)
            q.finished.set()

    def _take(self, q: _Queue, wait_ms: int, lock_timeout: float = -1) -> Optional[dict[str, Any]]:
        """The queue's next item, or None if another thread is taking one."""
        if not q.taking.acquire(timeout=lock_timeout):
            return None
        try:
            if q.done:
                return {"kind": "closed"}
            # Read before the take: the events of the rows counted here are
            # queued already, so a take that finds none has taken them all.
            done = self._done_count(q)
            try:
                item = _ffi.queue_next(q.id, wait_ms)
            except RuntimeError as e:
                if getattr(e, "rc", None) != _ffi.ERR_DRAINER_STOPPED:
                    raise
                item = {"kind": "closed"}
            q.next_thread = threading.get_ident()
            if item["kind"] == "timeout" and done is not None:
                with q.lock:
                    if done > q.empty_done:
                        q.empty_done = done
                        q.reported.notify_all()
            elif item["kind"] == "closed":
                q.done = True
            elif item["kind"] == "sys":
                with q.lock:
                    q.reporting += 1
                # Read while the id is sure to be valid: only a thread
                # holding ``taking`` can be handed "closed".
                self._read_unstored(q)
            return item
        finally:
            q.taking.release()

    def _read_unstored(self, q: _Queue) -> None:
        try:
            unstored = int(_ffi.queue_stats(q.id).get("unstored_total", 0))
        except RuntimeError:
            return
        if unstored > q.unstored:
            q.unstored = unstored
            # A row was dead-lettered or lost: durable history has a hole.
            self._mark_write_lost(q.store, q.gen)

    def _handle(self, q: _Queue, item: dict[str, Any], *, background: bool) -> None:
        kind = item["kind"]
        if kind == "insert":
            self._pump_insert(q, int(item["token"]), item["row"])
        elif kind == "sys":
            try:
                self._pump_sys(q, item["line"], background)
            finally:
                with q.lock:
                    q.reporting -= 1
                    q.reported.notify_all()

    def _pump_insert(self, q: _Queue, token: int, wire: dict[str, Any]) -> None:
        try:
            row = AuditRow.from_wire(wire)
            with q.insert_lock:
                sealed = self._allocate_and_store(row, q.store, q.notice, None)
        except BaseException as e:  # noqa: BLE001  # a failed insert, never "stored"
            self._stdlib_logger.error("audit insert failed for row %s: %s", wire.get("id"),
                                      describe_error(e, q.redactor))
            self._settle(q, token, _settle_failure(e))
            return
        # Settled first: until then the row holds its queue slot, and an
        # output that emits would wait for it (spec §11). After the lock:
        # the output may block, or fork.
        self._settle(q, token, {"ok": True})
        self._write_sealed(sealed, q.stdout)

    def _settle(self, q: _Queue, token: int, result: dict[str, Any]) -> None:
        try:
            _ffi.queue_settle(q.id, token, result)
        except RuntimeError as e:
            # Core settles a token whose result it cannot read, keeping
            # "rejected", so there is nothing to settle again.
            self._stdlib_logger.error("audit queue settle failed: %s",
                                      describe_error(e, q.redactor))

    def _pump_sys(self, q: _Queue, line: dict[str, Any], background: bool) -> None:
        """Write one of the queue's sys events (spec §4) to its transport.
        Past close's deadline it skips the syslog store, which may be as
        stuck as the audit store."""
        try:
            fields = dict(line)
            fields.pop("shape", None)
            fields.pop("timestamp", None)
            self._drainer_sys_log(fields.pop("level", "info"), fields.pop("event", ""), fields,
                                  via=q, persist=not q.past_deadline(), background=background)
        except Exception as e:  # noqa: BLE001  # an event must not stop the pump
            self._stdlib_logger.error(
                "audit queue sys event failed: %s: %s",
                json.dumps(q.redactor._redact_for_log(line), default=str),
                describe_error(e, q.redactor))

    def _drain(self, q: _Queue, deadline: float, *, grace: float = 1.0,
               background: bool = True) -> None:
        """Take the queue's waiting items on this thread while its pump is
        held up, as in a store call, and wait for the events the pump is
        writing, until none is left or ``grace`` past ``deadline``. With
        ``background`` the syslog store is written from another thread, so
        a stuck one does not hold this up."""
        hard = deadline + grace
        while True:
            left = hard - time.monotonic()
            if left <= 0 or q.finished.is_set():
                return
            if not q.done:
                item = self._take(q, 10, lock_timeout=min(left, 0.05))
                if item is None:
                    continue
                if item["kind"] not in ("timeout", "closed"):
                    self._handle(q, item, background=background)
                    continue
            with q.lock:
                if q.reporting == 0:
                    return
                q.reported.wait(min(left, 0.05))

    def _insert_lock_before_fork(self) -> None:
        # An insert stuck on a database lock must not hold up fork(); the
        # child opens a new queue either way, and the parent reports it.
        with self._queue_lock:
            queues = [q for q in self._queues if not q.done]
        deadline = time.monotonic() + 1.0
        held, gave_up = [], False
        for q in queues:
            if q.insert_lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
                held.append(q.insert_lock)
            else:
                gave_up = True
        self._fork_locks[threading.get_ident()] = (held, gave_up)

    def _insert_lock_after_fork(self) -> None:
        held, gave_up = self._fork_locks.pop(threading.get_ident(), ([], False))
        for lock in held:
            lock.release()
        if gave_up:
            # The syslog store may be stalled with the audit store, and
            # fork() returns only after this hook. fasten-core does not
            # report a fork, so this event is the SDK's.
            self._drainer_sys_log("warn", "audit_drain_fork_during_insert", {"waited_seconds": 1.0},
                                  background=True)

    def _reopen_after_fork(self) -> None:
        """A forked child (gunicorn --preload, Celery prefork) inherits the
        queue but not its threads, so nothing it queued would be stored.
        Drop it without closing it, since its rows belong to the parent, and
        open a fresh one."""
        # Another thread may have held these at the fork.
        self._queue_lock = threading.Lock()
        self._store_lock = threading.Lock()
        self._fork_locks = {}
        self._queues = []       # their threads are the parent's
        old, self._queue = self._queue, None
        if old is not None:
            try:
                self._open_queue(**old.install, gen=old.gen, notice=old.notice)
            except Exception as e:  # noqa: BLE001  # emits then store inline (no queue)
                self._stdlib_logger.error("audit queue reopen after fork failed: %s",
                                          describe_error(e, self._redactor))
                # Core has no queue in this process to report it, so the SDK does.
                self._drainer_sys_log("error", "audit_drain_reinstall_failed",
                                      {"error_type": type(e).__name__})

    def _take_queue(self) -> Optional[_Queue]:
        """Uninstall the queue, for the caller to retire."""
        with self._queue_lock:
            old, self._queue = self._queue, None
        return old

    def _uninstall_queue(self) -> None:
        old = self._take_queue()
        if old is not None:
            self._retire(old, time.monotonic() + self._reset_timeout, replaced=False)

    def _retire(self, q: _Queue, deadline: float, *, replaced: bool) -> None:
        """Wait for a queue no longer installed to finish, for up to half the
        time left: a replaced one is flushed by fasten-core, any other here.
        Then close it by ``deadline``, which reports the rows it still holds
        lost, and take its events if its pump is held up."""
        q.cut_deadline(deadline)
        half = max(0.0, deadline - time.monotonic()) / 2
        if replaced:
            q.finished.wait(half)
        else:
            self._flush_queue(q, half)
        if q.finished.is_set():
            return
        self._close_queue(q, deadline)
        self._drain(q, deadline)

    def _atexit_close(self) -> None:
        self.close(5.0)
        self._stop_retention_threads()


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
