"""ctypes bindings to libfasten_core (redaction, code catalog, audit queue).

The library is looked up in this order: FASTEN_CORE_LIB, next to this file
(wheel), ctypes.util.find_library("fasten_core"), then
fasten-core/target/release/ in a source checkout.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import json
import os
import sys
from pathlib import Path
from typing import Any, Optional, cast


def _find_lib() -> str:
    if (env := os.environ.get("FASTEN_CORE_LIB")):
        return env

    here = Path(__file__).parent
    suffix = ".dylib" if sys.platform == "darwin" else ".dll" if sys.platform == "win32" else ".so"
    bundled = here / f"libfasten_core{suffix}"
    if bundled.exists():
        return str(bundled)

    if (found := ctypes.util.find_library("fasten_core")):
        return found

    # find_library needs ld or gcc, which a slim image doesn't have. Let the
    # loader search LD_LIBRARY_PATH and the system paths for the bare name.
    bare = f"libfasten_core{suffix}"
    try:
        ctypes.CDLL(bare)
        return bare
    except OSError:
        pass

    # Source checkout: python/fasten/ next to fasten-core/.
    dev = here.parent.parent / "fasten-core" / "target" / "release" / f"libfasten_core{suffix}"
    if dev.exists():
        return str(dev)

    raise OSError(
        "libfasten_core not found. "
        "Install a fasten-sdk wheel built for this platform, or build it with "
        "`cargo build --release --features all` in fasten-core/ and set "
        "FASTEN_CORE_LIB=/path/to/libfasten_core.so."
    )


# Declared here so _configure() can reference it at library-load time.
InsertCallbackFn = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_char_p, ctypes.c_void_p)
# Insert callback result: the store rejected the row; dead-letter it, no retry.
INSERT_REJECTED = -1


class EnqueueError(RuntimeError):
    """fasten_drainer_enqueue refused the row; ``rc`` is the error code."""

    def __init__(self, rc: int, msg: str) -> None:
        super().__init__(f"fasten_drainer_enqueue: {msg}")
        self.rc = rc


# Receives one drainer sys event as a JSON line.
SysLogCallbackFn = ctypes.CFUNCTYPE(None, ctypes.c_char_p, ctypes.c_void_p)
# Receives each row the drainer stored, as JSON.
StoredRowCallbackFn = ctypes.CFUNCTYPE(None, ctypes.c_char_p, ctypes.c_void_p)


def _configure(lib: ctypes.CDLL) -> None:
    c_char_p = ctypes.c_char_p
    c_int    = ctypes.c_int
    vp       = ctypes.c_void_p

    lib.fasten_redact_opts.restype  = c_int
    lib.fasten_redact_opts.argtypes = [
        c_char_p, c_char_p, ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p),
    ]

    lib.fasten_mint_id.restype  = c_int
    lib.fasten_mint_id.argtypes = [
        c_char_p, c_char_p, ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p),
    ]

    lib.fasten_row_build.restype  = c_int
    lib.fasten_row_build.argtypes = [c_char_p, ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p)]

    lib.fasten_register_codes.restype  = c_int
    lib.fasten_register_codes.argtypes = [c_char_p, c_char_p, ctypes.POINTER(c_char_p)]

    lib.fasten_registry_clear.restype  = None
    lib.fasten_registry_clear.argtypes = []

    lib.fasten_store_free_str.restype  = None
    lib.fasten_store_free_str.argtypes = [c_char_p]

    lib.fasten_store_from_callback.restype  = vp
    lib.fasten_store_from_callback.argtypes = [InsertCallbackFn, vp, ctypes.POINTER(c_char_p)]

    lib.fasten_drainer_start.restype  = c_int
    lib.fasten_drainer_start.argtypes = [
        vp, c_char_p, SysLogCallbackFn, vp, StoredRowCallbackFn, vp, ctypes.POINTER(c_char_p),
    ]

    lib.fasten_drainer_enqueue.restype  = c_int
    lib.fasten_drainer_enqueue.argtypes = [vp, c_char_p, ctypes.POINTER(c_char_p)]

    lib.fasten_drainer_flush.restype  = c_int
    lib.fasten_drainer_flush.argtypes = [
        vp, ctypes.c_uint64, ctypes.POINTER(c_int), ctypes.POINTER(c_char_p),
    ]

    lib.fasten_drainer_stats_json.restype  = c_int
    lib.fasten_drainer_stats_json.argtypes = [
        vp, ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p)]

    lib.fasten_drainer_close.restype  = None
    lib.fasten_drainer_close.argtypes = [vp]

    lib.fasten_store_close.restype  = None
    lib.fasten_store_close.argtypes = [vp]
    lib.fasten_stream_close.restype  = None
    lib.fasten_stream_close.argtypes = [vp]

    lib.fasten_chain_seal.restype  = c_int
    lib.fasten_chain_seal.argtypes = [
        c_char_p, c_char_p, ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p)]

    lib.fasten_chain_verify.restype  = c_int
    lib.fasten_chain_verify.argtypes = [
        c_char_p, c_char_p, c_int, ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p)]

    u32, u64 = ctypes.c_uint32, ctypes.c_uint64
    out, err = ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p)
    for name, args in (
        ("fasten_redact_config", [c_char_p, out, err]),
        ("fasten_redact_opts_marked",
         [c_char_p, c_char_p, out, ctypes.POINTER(ctypes.c_int32), err]),
        ("fasten_redact_marker", [c_char_p, out, err]),
        ("fasten_register_codes_ex", [c_char_p, c_char_p, c_char_p, out, err]),
        ("fasten_catalog_load_doc", [c_char_p, c_char_p, out, err]),
        ("fasten_catalog_reload", [c_char_p, out, err]),
        ("fasten_registry_pii_codes", [out, err]),
        ("fasten_queue_open_pull", [c_char_p, u64, ctypes.POINTER(u64), err]),
        ("fasten_queue_submit", [u64, c_char_p, out, err]),
        ("fasten_queue_next", [u64, u64, out, err]),
        ("fasten_queue_settle", [u64, u64, c_char_p, err]),
        ("fasten_queue_flush", [u64, u64, ctypes.POINTER(c_int), err]),
        ("fasten_queue_stats_json", [u64, out, err]),
        ("fasten_queue_close", [u64, u64, out, err]),
        ("fasten_store_connect", [c_char_p, c_char_p, c_char_p, c_char_p, ctypes.POINTER(vp), err]),
        ("fasten_store_insert_returning", [vp, c_char_p, out, err]),
        ("fasten_store_insert_replicated", [vp, c_char_p, err]),
        ("fasten_store_ingest_replicated", [vp, c_char_p, c_char_p, out, err]),
        ("fasten_store_list_unshipped", [vp, u32, out, err]),
        ("fasten_store_list_unshipped_sealed", [vp, u32, c_char_p, c_char_p, out, err]),
        ("fasten_store_mark_shipped", [vp, c_char_p, err]),
        ("fasten_store_purge", [vp, c_char_p, c_int, ctypes.POINTER(u64), err]),
        ("fasten_store_max_monotonic_seq", [vp, ctypes.POINTER(u64), err]),
        ("fasten_store_list_redaction_candidates",
         [vp, c_char_p, c_char_p, out, ctypes.POINTER(u64), err]),
        ("fasten_store_redact_rows", [vp, c_char_p, out, err]),
        ("fasten_store_read", [vp, c_char_p, out, err]),
        ("fasten_store_read_count", [vp, c_char_p, ctypes.POINTER(u64), err]),
        ("fasten_store_search", [vp, c_char_p, out, err]),
        ("fasten_store_sources", [vp, c_char_p, c_char_p, out, err]),
        ("fasten_store_chain_tail", [vp, c_char_p, u32, out, err]),
        ("fasten_store_chain_tips", [vp, out, err]),
        ("fasten_stream_open", [c_char_p, c_char_p, c_char_p, c_char_p, ctypes.POINTER(vp), err]),
        ("fasten_stream_insert", [vp, c_char_p, err]),
        ("fasten_stream_query", [vp, c_char_p, u32, out, err]),
        ("fasten_stream_count", [vp, c_char_p, ctypes.POINTER(u64), err]),
        ("fasten_stream_search", [vp, c_char_p, c_char_p, c_char_p, u32, out, err]),
        ("fasten_stream_purge", [vp, c_char_p, ctypes.POINTER(u64), err]),
    ):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = c_int, args

    lib.fasten_store_connect_readonly.restype  = c_int
    lib.fasten_store_connect_readonly.argtypes = [
        c_char_p, c_char_p, c_char_p, ctypes.POINTER(vp), ctypes.POINTER(c_char_p)]

    lib.fasten_stream_open_readonly.restype  = c_int
    lib.fasten_stream_open_readonly.argtypes = [
        c_char_p, c_char_p, c_char_p, ctypes.POINTER(vp), ctypes.POINTER(c_char_p)]

    lib.fasten_store_chain_rows.restype  = c_int
    lib.fasten_store_chain_rows.argtypes = [
        vp, c_char_p, ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p)]

    lib.fasten_store_chain_nodes.restype  = c_int
    lib.fasten_store_chain_nodes.argtypes = [vp, ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p)]

    lib.fasten_store_verify_node.restype  = c_int
    lib.fasten_store_verify_node.argtypes = [
        vp, c_char_p, c_char_p, c_int, ctypes.c_uint32,
        ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p)]

    lib.fasten_chain_verifier_new.restype  = c_int
    lib.fasten_chain_verifier_new.argtypes = [
        c_char_p, c_char_p, c_int, ctypes.POINTER(vp), ctypes.POINTER(c_char_p)]
    lib.fasten_chain_verifier_feed.restype  = c_int
    lib.fasten_chain_verifier_feed.argtypes = [vp, c_char_p, ctypes.POINTER(c_char_p)]
    lib.fasten_chain_verifier_finish.restype  = c_int
    lib.fasten_chain_verifier_finish.argtypes = [
        vp, ctypes.POINTER(c_char_p), ctypes.POINTER(c_char_p)]
    lib.fasten_chain_verifier_free.restype  = None
    lib.fasten_chain_verifier_free.argtypes = [vp]


_lib: Optional[ctypes.CDLL] = None


def get_lib() -> ctypes.CDLL:
    global _lib
    if _lib is None:
        path = _find_lib()
        try:
            lib = ctypes.CDLL(path)
            # An older build lacks a symbol: AttributeError.
            _configure(lib)
        except (OSError, AttributeError) as e:
            raise OSError(f"could not load libfasten_core from {path}: {e}") from e
        _lib = lib
    return _lib




def _call_out_str(fn: Any, *args: Any) -> str:
    """Call a function whose last two arguments are ``*out_str, *out_err``
    and return the output string. Raises on a nonzero return code."""
    lib  = get_lib()
    out  = ctypes.c_char_p(None)
    err  = ctypes.c_char_p(None)
    rc   = fn(*args, ctypes.byref(out), ctypes.byref(err))
    if rc != OK:
        msg = (err.value.decode("utf-8", errors="replace") if err.value
               else f"fasten error code {rc}")
        if err.value:
            lib.fasten_store_free_str(err)
        raise _rc_to_error(rc, msg)
    result = out.value.decode("utf-8") if out.value else ""
    if out.value:
        lib.fasten_store_free_str(out)
    return result


def _call_no_out(fn: Any, *args: Any) -> None:
    """Call an FFI function that returns only an error code + *out_err."""
    lib = get_lib()
    err = ctypes.c_char_p(None)
    rc  = fn(*args, ctypes.byref(err))
    if rc != OK:
        msg = (err.value.decode("utf-8", errors="replace") if err.value
               else f"fasten error code {rc}")
        if err.value:
            lib.fasten_store_free_str(err)
        raise _rc_to_error(rc, msg)


# ── FASTEN GENERATED ─ source: fasten-core/src/error.rs ─ run: python spec/codegen.py ──
# FastenErrorCode in fasten-core/src/error.rs.
OK                  = 0
ERR_BACKEND         = 1
ERR_BAD_TABLE       = 2
ERR_BAD_JSON        = 3
ERR_NULL_ARG        = 4
ERR_BAD_BACKEND     = 5
ERR_INVALID_KEY     = 6
ERR_ID_MISMATCH     = 7
ERR_DOMAIN_MISMATCH = 8
ERR_DUPLICATE_CODE  = 9
ERR_DRAINER_STOPPED = 10
ERR_ROW_REJECTED    = 11
ERR_UNKNOWN         = 99
# Raised by fasten_register_codes; they map to AuditCatalogError.
_CATALOG_CODES = frozenset({
    ERR_INVALID_KEY,
    ERR_ID_MISMATCH,
    ERR_DOMAIN_MISMATCH,
    ERR_DUPLICATE_CODE,
})
# ── END FASTEN GENERATED ──────────────────────────────────────────────────


class RowRejectedError(ValueError):
    """The store refused the row itself (ERR_ROW_REJECTED): sending it again
    cannot succeed."""


def _rc_to_error(rc: int, msg: str) -> Exception:
    """The exception for a nonzero return code, with the code as ``rc`` so a
    caller can tell the causes apart."""
    from .codes import AuditCatalogError
    err: Exception
    if rc in _CATALOG_CODES:
        err = AuditCatalogError(msg)
    elif rc == ERR_ROW_REJECTED:
        err = RowRejectedError(msg)
    else:
        err = RuntimeError(msg)
    cast(Any, err).rc = rc
    return err


def redact_opts(in_json: str, options: str) -> tuple[str, int]:
    """Redact JSON text with ``fasten_redact_opts`` options (JSON text);
    returns the output and which marker, if any, it is (REDACT_MARKER_*)."""
    lib, out, err = get_lib(), ctypes.c_char_p(None), ctypes.c_char_p(None)
    marker = ctypes.c_int32(0)
    rc = lib.fasten_redact_opts_marked(in_json.encode(), options.encode(), ctypes.byref(out),
                                       ctypes.byref(marker), ctypes.byref(err))
    if rc != OK:
        msg = (err.value.decode("utf-8", errors="replace") if err.value
               else f"fasten error code {rc}")
        if err.value:
            lib.fasten_store_free_str(err)
        raise _rc_to_error(rc, msg)
    text = out.value.decode("utf-8") if out.value else ""
    if out.value:
        lib.fasten_store_free_str(out)
    return text, marker.value


REDACT_MARKER_NONE = 0


def redact_config(overrides: dict[str, Any]) -> str:
    """The ``fasten_redact_opts`` options for these settings, the rest read
    from the environment by core."""
    return _call_out_str(get_lib().fasten_redact_config, json.dumps(overrides).encode())


def redact_marker(kind: str) -> str:
    """The JSON of core's ``kind`` marker ("unredactable" or "truncated")."""
    return _call_out_str(get_lib().fasten_redact_marker, kind.encode())


def mint_id(kind: str, service_id: Optional[str] = "") -> str:
    """An event id (``kind`` "event") or a sentinel request id."""
    return _call_out_str(get_lib().fasten_mint_id, kind.encode(), (service_id or "").encode())


def row_build(input_json: str) -> str:
    """The unsealed audit row for an emit, as JSON (``fasten_row_build``)."""
    return _call_out_str(get_lib().fasten_row_build, input_json.encode())


def register_codes(domain: str, codes_json: str, source: Optional[str] = None) -> dict[str, Any]:
    """Register a JSON dict of codes in fasten-core's registry; returns
    ``{"codes", "warnings", "removed"}``."""
    return cast(dict[str, Any], json.loads(_call_out_str(
        get_lib().fasten_register_codes_ex, domain.encode(), codes_json.encode(),
        source.encode() if source is not None else None)))


def catalog_load_doc(source: str, doc_json: str) -> dict[str, Any]:
    """Load one parsed catalog document; returns ``{"codes", "warnings",
    "removed"}``."""
    return cast(dict[str, Any], json.loads(_call_out_str(
        get_lib().fasten_catalog_load_doc, source.encode(), doc_json.encode())))


def catalog_reload(docs_json: str) -> dict[str, Any]:
    """Replace every document code at once; returns ``{"codes", "warnings",
    "removed"}``."""
    return cast(dict[str, Any], json.loads(_call_out_str(
        get_lib().fasten_catalog_reload, docs_json.encode())))


def registry_pii_codes() -> list[str]:
    return cast(list[str], json.loads(_call_out_str(get_lib().fasten_registry_pii_codes)))


def registry_clear() -> None:
    """Clear fasten-core's registry. For tests."""
    get_lib().fasten_registry_clear()


# Audit queue drainer

def store_from_callback(cb: "ctypes._FuncPointer") -> ctypes.c_void_p:
    """Create a FastenStore* backed by a Python insert callback."""
    lib = get_lib()
    err = ctypes.c_char_p(None)
    ptr = lib.fasten_store_from_callback(cb, None, ctypes.byref(err))
    if ptr is None:
        msg = err.value.decode("utf-8", errors="replace") if err.value else "unknown"
        raise RuntimeError(f"fasten_store_from_callback: {msg}")
    return ptr


def drainer_install(
    handle: ctypes.c_void_p,
    capacity: int,
    retry_initial_ms: int,
    retry_max_ms: int,
    retry_jitter: bool,
    max_attempts: int,
    sys_log: Any = None,
) -> None:
    """``sys_log``, a SysLogCallbackFn, receives the drainer's sys events
    instead of stderr. The caller keeps it alive until drainer_close."""
    # 0 means the default, as fasten.init_config documents: left out.
    settings = {"capacity": capacity, "retry_initial_ms": retry_initial_ms,
                "retry_max_ms": retry_max_ms, "max_attempts": max_attempts}
    config = json.dumps({**{k: v for k, v in settings.items() if v},
                         "retry_jitter": bool(retry_jitter)})
    # A function-pointer argument takes a NULL instance of its type, not None.
    _call_no_out(get_lib().fasten_drainer_start,
                 handle, config.encode(), sys_log or SysLogCallbackFn(), None,
                 StoredRowCallbackFn(), None)


def drainer_enqueue(handle: ctypes.c_void_p, row_json: str) -> None:
    lib = get_lib()
    err = ctypes.c_char_p(None)
    rc  = lib.fasten_drainer_enqueue(handle, row_json.encode("utf-8"), ctypes.byref(err))
    if rc != 0:
        msg = err.value.decode("utf-8", errors="replace") if err.value else f"rc={rc}"
        if err.value:
            lib.fasten_store_free_str(err)
        raise EnqueueError(rc, msg)
    if err.value:
        lib.fasten_store_free_str(err)


def drainer_flush(handle: ctypes.c_void_p, timeout_ms: int) -> bool:
    lib = get_lib()
    drained = ctypes.c_int(0)
    err     = ctypes.c_char_p(None)
    rc = lib.fasten_drainer_flush(handle, timeout_ms, ctypes.byref(drained), ctypes.byref(err))
    msg = err.value.decode("utf-8", errors="replace") if err.value else f"rc={rc}"
    if err.value:
        lib.fasten_store_free_str(err)
    if rc != 0:
        raise RuntimeError(f"fasten_drainer_flush: {msg}")
    return bool(drained.value)


def drainer_stats_json(handle: ctypes.c_void_p) -> Optional[str]:
    lib  = get_lib()
    out  = ctypes.c_char_p(None)
    err  = ctypes.c_char_p(None)
    rc   = lib.fasten_drainer_stats_json(handle, ctypes.byref(out), ctypes.byref(err))
    if err.value:
        lib.fasten_store_free_str(err)
    if rc != 0 or out.value is None:
        return None
    result = out.value.decode("utf-8")
    lib.fasten_store_free_str(out)
    return result


def drainer_close(handle: ctypes.c_void_p) -> None:
    get_lib().fasten_drainer_close(handle)


def store_close(handle: ctypes.c_void_p) -> None:
    get_lib().fasten_store_close(handle)


def open_handle(export: str, backend: str, connstr: str, table: str,
                options: Optional[dict[str, Any]] = None) -> ctypes.c_void_p:
    """A handle from ``fasten_store_connect`` or ``fasten_stream_open``. The
    error's ``rc`` tells a refused table name (ERR_BAD_TABLE) from a failed
    open."""
    handle = ctypes.c_void_p(None)
    opts = json.dumps(options).encode() if options else None
    _call_no_out(getattr(get_lib(), export), backend.encode(), connstr.encode(),
                 table.encode(), opts, ctypes.byref(handle))
    return handle


def close_handle(export: str, handle: ctypes.c_void_p) -> None:
    getattr(get_lib(), export)(handle)


def call_json(export: str, *args: Any) -> str:
    """Call an export whose last two arguments are ``*out_json, *out_err``;
    return the JSON text."""
    return _call_out_str(getattr(get_lib(), export), *args)


def call_count(export: str, *args: Any) -> int:
    """Call an export whose last two arguments are ``*out_u64, *out_err``;
    return the number."""
    n = ctypes.c_uint64(0)
    _call_no_out(getattr(get_lib(), export), *args, ctypes.byref(n))
    return n.value


def call(export: str, *args: Any) -> None:
    """Call an export that returns only an error."""
    _call_no_out(getattr(get_lib(), export), *args)


def store_redaction_candidates(handle: ctypes.c_void_p, before: str,
                               codes: list[str]) -> tuple[str, int]:
    """The candidates as a JSON array, and how many sealed rows were left out."""
    lib, out, err = get_lib(), ctypes.c_char_p(None), ctypes.c_char_p(None)
    skipped = ctypes.c_uint64(0)
    rc = lib.fasten_store_list_redaction_candidates(
        handle, before.encode(), json.dumps(codes).encode(), ctypes.byref(out),
        ctypes.byref(skipped), ctypes.byref(err))
    if rc != OK:
        msg = (err.value.decode("utf-8", errors="replace") if err.value
               else f"fasten error code {rc}")
        if err.value:
            lib.fasten_store_free_str(err)
        raise _rc_to_error(rc, msg)
    text = out.value.decode("utf-8") if out.value else "[]"
    if out.value:
        lib.fasten_store_free_str(out)
    return text, skipped.value


def chain_seal(prev_hash: str, row_json: str) -> str:
    """The row in ``row_json`` sealed after ``prev_hash``, as JSON."""
    lib = get_lib()
    return _call_out_str(lib.fasten_chain_seal, prev_hash.encode(), row_json.encode())


def chain_verify(rows_json: str, checkpoints_json: Optional[str], partial: bool) -> str:
    """The verify result for a JSON array of rows, as a JSON object."""
    lib = get_lib()
    cps = checkpoints_json.encode() if checkpoints_json is not None else None
    return _call_out_str(lib.fasten_chain_verify, rows_json.encode(), cps, int(partial))


def store_open_readonly(backend: str, connstr: str, table: str) -> ctypes.c_void_p:
    """A read-only handle on an existing audit table; close it with
    store_close. Raises RuntimeError when it cannot be opened."""
    handle = ctypes.c_void_p(None)
    _call_no_out(get_lib().fasten_store_connect_readonly,
                 backend.encode(), connstr.encode(), table.encode(), ctypes.byref(handle))
    return handle


def stream_open_readonly(backend: str, connstr: str, table: str) -> ctypes.c_void_p:
    """A read-only handle on an existing stream table; close it with
    stream_close. Raises RuntimeError when it cannot be opened."""
    handle = ctypes.c_void_p(None)
    _call_no_out(get_lib().fasten_stream_open_readonly,
                 backend.encode(), connstr.encode(), table.encode(), ctypes.byref(handle))
    return handle


def stream_close(handle: ctypes.c_void_p) -> None:
    get_lib().fasten_stream_close(handle)


def store_chain_rows(handle: ctypes.c_void_p, filter_json: Optional[str]) -> str:
    """The rows matching ``filter_json`` (None for all), each with its detail
    as the stored text that was hashed, ordered by node and seq, as a JSON
    array."""
    lib = get_lib()
    f = filter_json.encode() if filter_json is not None else None
    return _call_out_str(lib.fasten_store_chain_rows, handle, f)


def store_chain_nodes(handle: ctypes.c_void_p) -> str:
    """Every source_node_id with a row, in order, as a JSON array."""
    return _call_out_str(get_lib().fasten_store_chain_nodes, handle)


def store_verify_node(handle: ctypes.c_void_p, node: str, checkpoints_json: Optional[str],
                      partial: bool, page_rows: int = 0) -> str:
    """One node's verify result, read from the store a page at a time, as a
    JSON object (see fasten_store_verify_node in fasten_core.h)."""
    cps = checkpoints_json.encode() if checkpoints_json is not None else None
    return _call_out_str(get_lib().fasten_store_verify_node, handle, node.encode(), cps,
                         int(partial), page_rows)


class ChainVerifier:
    """One node's chain verified as its rows are fed, a page at a time, so
    core never holds the whole node. Use as a context manager."""

    def __init__(self, node: str, checkpoints_json: Optional[str], partial: bool) -> None:
        cps = checkpoints_json.encode() if checkpoints_json is not None else None
        ptr = ctypes.c_void_p(None)
        self._ptr: Optional[ctypes.c_void_p] = None
        _call_no_out(get_lib().fasten_chain_verifier_new, node.encode(), cps, int(partial),
                     ctypes.byref(ptr))
        self._ptr = ptr

    def feed(self, rows_json: str) -> None:
        """The next page: the node's rows in seq order, every row of each seq."""
        _call_no_out(get_lib().fasten_chain_verifier_feed, self._ptr, rows_json.encode())

    def finish(self) -> str:
        """The node's result as a JSON object."""
        return _call_out_str(get_lib().fasten_chain_verifier_finish, self._ptr)

    def close(self) -> None:
        if self._ptr is not None:
            get_lib().fasten_chain_verifier_free(self._ptr)
            self._ptr = None

    def __enter__(self) -> "ChainVerifier":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()
