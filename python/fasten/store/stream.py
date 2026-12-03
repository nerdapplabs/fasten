"""SQLite store for the api or sys stream, fasten-core's, one table per
stream (spec persistent-streams.md §2).

Each row is stored whole as JSON in ``payload``, with the filterable fields
copied into indexed columns. Reads return the payloads newest first, like
the ring. Values that are not JSON types are stored as their ``str()``.
A new database file is created owner-only (0600).
"""
from __future__ import annotations

import os

from .core import CoreStreamStore
from .sqlite import _create_owner_only


class StreamStore(CoreStreamStore):
    """SQLite table backing one stream."""

    def __init__(self, path: "str | os.PathLike[str]", table: str, wal: bool = True) -> None:
        path = os.fspath(path)
        # Read by the engine and the doctor: the file this store writes.
        self._path = path
        _create_owner_only(path)
        super().__init__("sqlite", path, table, None if wal else {"wal": False})
