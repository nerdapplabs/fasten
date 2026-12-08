"""Redaction of secrets in log and audit payloads.

Values are serialised to compact JSON and redacted by fasten-core
(``fasten_redact_opts``), which also applies the size cap and returns the
truncation and unredactable markers. What stays here is what core cannot
see: Python values JSON cannot encode. A dict with keys JSON cannot encode
keeps those keys, and each of its values is handed to core with the same
settings; a value such as datetime is converted with str() first.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import traceback
from typing import Any, Callable, Optional

from . import core_ffi
from .codes import _REDACT_REPLACEMENT

# Per-value size cap. 64 KiB fits the largest real audit rows and keeps 2000
# ring slots under 128 MiB. Override with FASTEN_MAX_DETAIL_BYTES.
_MAX_DETAIL_BYTES_DEFAULT = 64 * 1024


# Go reads the variable as an int64; a value past it is malformed there too.
_MAX_DETAIL_BYTES_LIMIT = 2**63 - 1


def _max_detail_bytes() -> int:
    """FASTEN_MAX_DETAIL_BYTES. A missing, malformed, non-positive or out
    of range value gives the default, so there is always a cap."""
    raw = os.environ.get("FASTEN_MAX_DETAIL_BYTES", "").strip()
    if not raw:
        return _MAX_DETAIL_BYTES_DEFAULT
    try:
        n = int(raw)
    except ValueError:
        return _MAX_DETAIL_BYTES_DEFAULT
    return n if 0 < n <= _MAX_DETAIL_BYTES_LIMIT else _MAX_DETAIL_BYTES_DEFAULT


_noted_redact_failures: set[str] = set()


def _note_redact_failure(exc: BaseException) -> None:
    """Log the first redaction failure of each error type, so a bug in the
    redaction path is seen instead of silently blanking every detail. The
    message is left out: it can hold the value being redacted."""
    name = type(exc).__name__
    if name in _noted_redact_failures:
        return
    # Added before logging: a handler that redacts must not log it again.
    _noted_redact_failures.add(name)
    logging.getLogger("fasten").error(
        "redaction failed (%s); the detail was replaced by the unredactable marker\n%s",
        name, "\n".join(_frames(exc)))


def _unredactable_marker(value: Any) -> Any:
    """fasten-core's unredactable marker, for a value core never sees (one
    that cannot be encoded at all, or any value when core cannot be loaded)
    and for a value whose redaction failed."""
    marker = {
        "_redact_failed": True,
        "_summary": "<unredactable>",
    }
    if isinstance(value, dict):
        return marker
    return marker["_summary"]


_MARKER_KEYS = (
    frozenset({"_truncated", "_truncated_bytes", "_max_detail_bytes", "_summary"}),
    frozenset({"_redact_failed", "_summary"}),
)


def _is_marker(out: Any) -> bool:
    """Whether ``out``, core's result for a dict or list, is a marker rather
    than the redacted value."""
    if isinstance(out, dict):
        return frozenset(out) in _MARKER_KEYS
    return isinstance(out, str)


def _safe_str(value: Any) -> str:
    """str() for json.dumps's default: a value whose __str__ raises becomes
    a fixed marker, so encoding never raises from it."""
    try:
        return str(value)
    except Exception:  # noqa: BLE001
        return "<str failed>"


class EqualTextKeys(Exception):
    """Two keys of one dict in a detail are the same as text (``1`` and
    ``"1"`` are both ``"1"``)."""

    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


def _str_keys(value: Any, *, unique: bool = False) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            text = _safe_str(k)
            if unique and text in out:
                raise EqualTextKeys(text)
            out[text] = _str_keys(v, unique=unique)
        return out
    if isinstance(value, (list, tuple)):
        return [_str_keys(v, unique=unique) for v in value]
    return value


def _compact(value: Any, **kw: Any) -> str:
    """Compact JSON with non-ASCII text as it is, the form core sizes a
    value by."""
    text = json.dumps(value, separators=(",", ":"), ensure_ascii=False, **kw)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate has no UTF-8 form; escaped, core keeps it as written.
        text = json.dumps(value, separators=(",", ":"), **kw)
    return text


def _compact_lenient(value: Any) -> str:
    """Compact JSON of a value json.dumps refused as it is: keys and values
    it cannot encode go through str()."""
    try:
        return _compact(value, default=_safe_str)
    except (TypeError, ValueError):
        return _compact(_str_keys(value), default=_safe_str)


def encode_detail(value: Any) -> str:
    """``value`` as JSON text for core, with keys and values JSON cannot
    encode taken through str(). A value that cannot be encoded at all (it
    contains itself, or is nested too deep to encode) is the unredactable
    marker. Raises EqualTextKeys when str() makes two keys of one dict the
    same."""
    try:
        return json.dumps(value)
    except RecursionError:
        pass
    except (TypeError, ValueError):
        try:
            return json.dumps(_str_keys(value, unique=True), default=_safe_str)
        except (TypeError, ValueError, RecursionError):
            pass
    return json.dumps(_unredactable_marker(value))


def _has_non_str_key(value: Any) -> bool:
    if isinstance(value, dict):
        return any(not isinstance(k, str) or _has_non_str_key(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(_has_non_str_key(v) for v in value)
    return False


def _no_equal_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise EqualTextKeys(k)
        out[k] = v
    return out


def equal_text_key(value: Any, text: str) -> Optional[str]:
    """A key of ``text``, ``value`` encoded by encode_detail(), that two
    keys of one dict in ``value`` both became (``1`` and ``"1"`` are both
    ``"1"``), or None."""
    try:
        if not _has_non_str_key(value):
            return None
        json.loads(text, object_pairs_hook=_no_equal_keys)
    except EqualTextKeys as e:
        return e.key
    except RecursionError:
        # Deeper than core takes a detail, so it is the unredactable marker.
        pass
    return None


_warned_no_core = False


def _warn_no_core(exc: OSError) -> None:
    """One line on stderr, once per process. A log call must not raise, so
    a closed or missing stderr is ignored."""
    global _warned_no_core
    if _warned_no_core:
        return
    _warned_no_core = True
    try:
        sys.stderr.write(
            f"fasten: {exc}; log values are replaced by <unredactable> until it loads\n")
    except Exception:  # noqa: BLE001  stderr is None under pythonw, or closed
        pass


# Structlog internals that are never redacted regardless of key name. Not
# "event": it is the message, and a secret can be in it, so the processor
# redacts it on its own.
_STRUCTLOG_SKIP = frozenset({
    "timestamp", "level", "logger", "_record", "_from_structlog",
})


class Redactor:
    def __init__(
        self,
        extra_keys: list[str] | None = None,
        replacement: str = _REDACT_REPLACEMENT,
        extra_value_patterns: Optional[list[tuple[str, str, str]]] = None,
        check_numbers: bool = False,
    ) -> None:
        self._extra_keys  = extra_keys or []
        # Numbers with no fractional part get the card rule too.
        self._check_numbers = check_numbers
        self._replacement = replacement or _REDACT_REPLACEMENT
        # (name, pattern, repl) to (pattern, repl); the name is only a label.
        self._extra_vp: list[tuple[str, str]] = [
            (pat, repl) for (_name, pat, repl) in (extra_value_patterns or [])
        ]
        opts: dict[str, Any] = {}
        if self._extra_keys:
            opts["extra_keys"] = self._extra_keys
        if self._replacement != _REDACT_REPLACEMENT:
            opts["replacement"] = self._replacement
        if self._extra_vp:
            opts["extra_value_patterns"] = [
                {"pattern": p, "replacement": r} for (p, r) in self._extra_vp]
        if self._check_numbers:
            opts["check_numbers"] = True
        self._opts = opts
        # The core compiles the patterns (Rust regex syntax, not Python's), so
        # it checks them here. Otherwise a bad one surfaces in redact(), whose
        # catch-all turns every detail into the unredactable marker unnoticed.
        if self._extra_vp:
            try:
                core_ffi.redact_opts("{}", opts)
            except RuntimeError as e:
                raise ValueError(f"fasten: extra_value_redact_patterns: {e}") from None

    def core_options(self, *, detail: bool = False) -> dict[str, Any]:
        """This Redactor's settings as ``fasten_redact_opts`` options, with
        the size cap and the unredactable marker. ``detail`` is for an audit
        row's detail."""
        return {**self._opts, "max_bytes": _max_detail_bytes(),
                "unredactable_marker": True, "detail": detail}

    def _core(self, in_json: str, options: Optional[dict[str, Any]] = None) -> Any:
        return json.loads(core_ffi.redact_opts(in_json, self._opts if options is None else options))

    def _redact_native(self, value: Any) -> Any:
        """Redact a value json.dumps cannot encode as it is: a dict with keys
        such as tuples, or a value such as datetime. Keys are kept; every
        part JSON can encode, with str() as the fallback, goes through the
        core with the same settings as redact()."""
        if isinstance(value, dict):
            if all(isinstance(k, str) for k in value):
                try:
                    in_json = _compact(value, default=_safe_str)
                except TypeError:  # a nested dict has a key JSON cannot encode
                    pass
                else:
                    return self._core(in_json)
            # Core matches the text keys: under each one it redacts, the
            # probe value 0 becomes the replacement.
            probe = self._core(_compact({k: 0 for k in value if isinstance(k, str)}))
            return {k: self._replacement if isinstance(k, str) and probe[k] != 0
                    else self._redact_native(v)
                    for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._redact_native(v) for v in value]
        # In a list, which has no keys, so only value shapes apply.
        return self._core(_compact([value], default=_safe_str))[0]

    def redact(self, value: Any, *, detail: bool = False) -> Any:
        """Return a redacted copy of a dict, list or scalar.

        Values over FASTEN_MAX_DETAIL_BYTES (default 64 KiB) as compact JSON
        are replaced by a truncation marker, and values the core cannot
        redact (e.g. nesting deeper than 128, or than 127 with ``detail``)
        by an ``<unredactable>`` marker, rather than raising. The original
        value is never returned in either case. ``detail`` is for
        an audit row's detail, which sits one level down inside its row.

        Raises OSError when libfasten_core can't be loaded.
        """
        try:
            in_json = _compact(value)
            # json.dumps turns int keys into strings; keep them as they are.
            native = isinstance(value, dict) and any(not isinstance(k, str) for k in value)
        except RecursionError:  # nesting too deep to encode
            return _unredactable_marker(value)
        except (TypeError, ValueError):
            try:
                in_json = _compact_lenient(value)
            except (TypeError, ValueError, RecursionError):  # e.g. a circular reference
                return _unredactable_marker(value)
            native = True
        try:
            out = self._core(in_json, self.core_options(detail=detail))
            # Core sized and checked the value as JSON text; a value within
            # the cap and the depth is redacted again with its keys kept.
            if native and isinstance(value, (dict, list, tuple)) and not _is_marker(out):
                return self._redact_native(value)
            return out
        except OSError:  # libfasten_core didn't load
            raise
        except Exception as e:  # noqa: BLE001  a bug on the redaction path
            _note_redact_failure(e)
            return _unredactable_marker(value)

    def _redact_for_log(self, value: Any) -> Any:
        """redact() for a log line, which must not raise: when
        libfasten_core can't be loaded, the value becomes the unredactable
        marker and stderr gets one warning."""
        try:
            return self.redact(value)
        except OSError as exc:
            _warn_no_core(exc)
            return _unredactable_marker(value)

    def with_extra_keys(self, keys: Optional[list[str]]) -> "Redactor":
        """Copy of this Redactor with ``keys`` added to the key patterns."""
        if not keys:
            return self
        return Redactor(
            extra_keys=[*self._extra_keys, *keys],
            replacement=self._replacement,
            extra_value_patterns=[("", pat, repl) for pat, repl in self._extra_vp],
            check_numbers=self._check_numbers,
        )

    def as_structlog_processor(self) -> Callable[..., Any]:
        """Return a structlog processor that redacts event_dict, leaving
        structlog's own keys (timestamp, level, logger, ...) alone. The event
        gets the value-shape pass on its own, so an oversize payload does not
        drop it."""
        def _processor(logger_: Any, method: str, event_dict: dict[str, Any]) -> dict[str, Any]:
            internals = {k: v for k, v in event_dict.items() if k in _STRUCTLOG_SKIP}
            payload   = {k: v for k, v in event_dict.items()
                         if k not in _STRUCTLOG_SKIP and k != "event"}
            if "event" in event_dict:
                # A list has no keys, so only value shapes apply.
                ev = self._redact_for_log([event_dict["event"]])
                internals["event"] = ev[0] if isinstance(ev, list) else ev
            redacted  = self._redact_for_log(payload)
            return {**internals, **redacted}
        return _processor


# Exceptions in a chain that describe_error() prints.
_MAX_CHAIN = 5


def _redact_text(exc: BaseException, redactor: Optional[Redactor]) -> str:
    try:
        text = str(exc)
    except Exception:  # noqa: BLE001
        return "<str failed>"
    try:
        out = (redactor or Redactor()).redact([text])
        msg = out[0] if isinstance(out, list) else out
    except Exception:  # noqa: BLE001
        msg = None
    return msg if isinstance(msg, str) else "<unredactable>"


def _frames(exc: BaseException) -> list[str]:
    try:
        return [f"  {f.filename}:{f.lineno} in {f.name}"
                for f in traceback.extract_tb(exc.__traceback__)]
    except Exception:  # noqa: BLE001
        return ["  <traceback failed>"]


def describe_error(exc: BaseException, redactor: Optional[Redactor] = None) -> str:
    """``type: message`` with the message redacted, then the traceback
    frames as ``file:line in function``, for ``exc`` and the exceptions it
    was raised from or during. No source lines or locals. A message the
    core can't redact is the unredactable marker. Never raises."""
    lines: list[str] = []
    seen: set[int] = set()
    cur: Optional[BaseException] = exc
    while cur is not None and id(cur) not in seen and len(seen) < _MAX_CHAIN:
        seen.add(id(cur))
        lines.append(f"{type(cur).__name__}: {_redact_text(cur, redactor)}")
        lines.extend(_frames(cur))
        if cur.__cause__ is not None:
            cur, link = cur.__cause__, "caused by"
        elif cur.__context__ is not None and not cur.__suppress_context__:
            cur, link = cur.__context__, "during handling of"
        else:
            cur = None
        if cur is not None:
            lines.append(link + ":")
    if cur is not None:
        lines.pop()     # the link to an exception not printed
        if id(cur) not in seen:
            lines.append(f"  ... (chain cut at {_MAX_CHAIN})")
    return "\n".join(lines)


def redacted_json(raw: Any, redactor: Optional[Redactor] = None) -> str:
    """A JSON payload, redacted, for a log line. Not JSON, or not
    redactable: a placeholder. Never raises."""
    try:
        value = json.loads(raw)
    except Exception:  # noqa: BLE001  not JSON, or nested too deep
        return "<not json>"
    try:
        return json.dumps((redactor or Redactor()).redact(value), default=str)
    except Exception:  # noqa: BLE001
        return "<unredactable>"
