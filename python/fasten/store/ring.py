"""Fixed-size in-memory buffer for the sys and api streams.

The oldest rows are dropped while it holds more than ``maxlen`` rows or more
than ``max_bytes`` of their JSON (``FASTEN_RING_MAX_BYTES``, 64 MiB unset),
and it is empty after a restart.
Filters are exact matches, as in the stream stores. since/until compare
timestamps as strings, which only works for the canonical format.
"""
from __future__ import annotations

import json
import threading
from collections import deque
from typing import Any, Optional

from .. import core_ffi
from ._limit import read_limit


def _row_ts(row: dict[str, Any]) -> str:
    """The row's timestamp as a string, "" if missing or None, like the
    stores' ``COALESCE(timestamp, '')``."""
    t = row.get("timestamp")
    return "" if t is None else str(t)


def _size(row: dict[str, Any]) -> int:
    return len(json.dumps(row, default=str, ensure_ascii=False,
                          separators=(",", ":")).encode("utf-8", "surrogatepass"))


class RingBuffer:
    def __init__(self, maxlen: int = 2000, max_bytes: Optional[int] = None) -> None:
        self._max = maxlen
        if max_bytes is None:
            try:
                max_bytes = core_ffi.ring_max_bytes()
            except OSError:
                # Without libfasten_core every row is the unredactable
                # marker, so core's default stands in.
                max_bytes = 64 << 20
        self._max_bytes = max_bytes
        self._buf: deque[dict[str, Any]] = deque()
        self._sizes: deque[int] = deque()
        self._bytes = 0
        self._lock = threading.Lock()

    def push(self, row: dict[str, Any]) -> None:
        size = _size(row)
        with self._lock:
            self._buf.appendleft(row)
            self._sizes.appendleft(size)
            self._bytes += size
            while self._buf and (len(self._buf) > self._max or self._bytes > self._max_bytes):
                self._buf.pop()
                self._bytes -= self._sizes.pop()

    def _matching(
        self,
        *,
        level: str | None = None,
        request_id: str | None = None,
        service_id: str | None = None,
        method: str | None = None,
        path: str | None = None,
        event: str | None = None,
        status: int | None = None,
        tenant_id: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            rows: list[dict[str, Any]] = list(self._buf)
        if level:
            rows = [r for r in rows if r.get("level") == level]
        if request_id:
            rows = [r for r in rows if r.get("request_id") == request_id]
        if service_id:
            rows = [r for r in rows if r.get("service_id") == service_id]
        if method:
            rows = [r for r in rows if r.get("method") == method]
        if path:
            rows = [r for r in rows if r.get("path") == path]
        if event:
            rows = [r for r in rows if r.get("event") == event]
        if status is not None:
            rows = [r for r in rows if r.get("status") == status]
        if tenant_id:
            rows = [r for r in rows if r.get("tenant_id") == tenant_id]
        if since:
            rows = [r for r in rows if _row_ts(r) >= since]
        if until:
            rows = [r for r in rows if _row_ts(r) <= until]
        return rows

    def query(self, *, limit: int = 100, **filters: Any) -> list[dict[str, Any]]:
        """Up to ``limit`` matching rows, newest first. A ``limit`` below 1
        raises ValueError (persistent-streams §4)."""
        read_limit(limit)
        return self._matching(**filters)[:limit]

    def count(self, **filters: Any) -> int:
        """Number of rows matching the filters, with no limit."""
        return len(self._matching(**filters))

    def __len__(self) -> int:
        with self._lock:
            return len(self._buf)
