"""Send stdlib ``logging`` records to fasten's sys stream, redacted.

``fasten.shim.structlog.configure()`` installs this. To use it on its own:

    import logging
    from fasten.shim.stdlib import LoggingHandler

    logging.getLogger().addHandler(LoggingHandler())

Go's equivalent is ``fasten.NewSlogHandler``.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Callable

from ..canonical_ts import canonical_ts

# Records originating from fasten itself are tagged with this attribute on
# the LogRecord so the handler can skip them and avoid recursion. fasten's
# own ``log._emit`` falls back to stdlib logging pre-init().
_FASTEN_RECORD_TAG = "_fasten_internal"


# fasten-core's longest envelope text, in code points.
_ENVELOPE_TEXT_MAX = 256


def _is_marker(value: Any) -> bool:
    return isinstance(value, dict) and (value.get("_truncated") is True
                                        or value.get("_redact_failed") is True)


def _keep_envelope(redact: Callable[[Any], Any], row: dict[str, Any]) -> Any:
    """``redact(row)``; when that is a marker, the sys envelope fields go
    back beside it, each redacted on its own, as fasten-core keeps them for
    a ``fasten.Redactor``: a scalar, text cut to 256 code points, and an
    event that cannot be kept as ``"<truncated>"``."""
    out = redact(row)
    if not _is_marker(out):
        return out
    from .. import core_ffi
    from ..transport.stdout import SYS_ENVELOPE
    head: dict[str, Any] = {}
    for key in SYS_ENVELOPE:
        if key not in row or key in out:
            continue
        value = redact({key: row[key]})
        v = value.get(key, ()) if isinstance(value, dict) and not _is_marker(value) else ()
        if isinstance(v, str):
            head[key] = v[:_ENVELOPE_TEXT_MAX]
        elif v is None or isinstance(v, (bool, int, float)):
            head[key] = v
        elif key == "event":
            head[key] = json.loads(core_ffi.redact_marker("truncated"))
    return {**head, **out}


class LoggingHandler(logging.Handler):
    """Push stdlib log records to fasten's sys stream. Writes nothing to
    stdout; other handlers keep doing that. Does nothing before init().
    Records are redacted with ``redactor``, or ``fasten.redactor()`` when
    none is given. A record over the size cap keeps its sys envelope beside
    the marker with either."""

    def __init__(self, level: int = logging.NOTSET, redactor: Any = None) -> None:
        super().__init__(level)
        self._redactor = redactor

    def emit(self, record: logging.LogRecord) -> None:  # noqa: A003
        try:
            # Recursion guard: skip records emitted by fasten itself
            # (its ``log._emit`` falls back to stdlib pre-init).
            if getattr(record, _FASTEN_RECORD_TAG, False):
                return

            from fasten import redactor as _redactor
            from fasten import transport as _transport

            transport = _transport()
            if transport is None:
                return

            # Format the message and pull a flat row out of the record.
            # Skip stdlib internals; carry adopter-supplied ``extra`` fields.
            try:
                message = record.getMessage()
            except Exception:
                message = str(record.msg)

            row: dict[str, Any] = {
                "level": record.levelname.lower(),
                "event": message,
                "logger": record.name,
                "timestamp": canonical_ts(
                    datetime.fromtimestamp(record.created, tz=timezone.utc)
                ),
            }

            # Pull the ambient request_id if any.
            try:
                from fasten import current_request_id
                rid = current_request_id()
                if rid:
                    row["request_id"] = rid
            except Exception:
                pass

            # Adopter-supplied extras (logger.info("msg", extra={"k": "v"}))
            # are scattered across LogRecord attributes; copy the ones that
            # aren't stdlib-reserved.
            _stdlib_attrs = {
                "name", "msg", "args", "levelname", "levelno", "pathname",
                "filename", "module", "exc_info", "exc_text", "stack_info",
                "lineno", "funcName", "created", "msecs", "relativeCreated",
                "thread", "threadName", "processName", "process",
                "getMessage", "asctime",
            }
            for k, v in record.__dict__.items():
                if k in _stdlib_attrs or k.startswith("_") or k in row:
                    continue
                row[k] = v

            # Apply redaction to scrub secrets from any extras, keeping the
            # line's envelope when the row is over the size cap.
            redactor = self._redactor or _redactor()
            if hasattr(redactor, "_redact"):
                row = redactor._redact(row, "sys")
            else:   # a redactor of the caller's own
                row = _keep_envelope(redactor.redact, row)

            transport.push_syslog(row)
        except Exception:
            # Never let observability break the app.
            pass
