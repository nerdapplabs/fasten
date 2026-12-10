"""SQLite AuditRepository, fasten-core's. DSN: ``sqlite:///path?table=X&wal=true``.
The table is created on first use; WAL is on by default. A new database file
is created owner-only (0600)."""
from __future__ import annotations

import os
import re
from urllib.parse import parse_qs

from .core import CoreAuditStore

_KEYWORD_FORM = re.compile(r"\s*[A-Za-z_]+\s*=")


def is_keyword_dsn(dsn: str) -> bool:
    """True for libpq's keyword form (host=db dbname=app), which no store
    reads."""
    return _KEYWORD_FORM.match(dsn) is not None


# A scheme only at the very start, as the JS, Go and Rust SDKs read it.
# urlparse would strip leading spaces and tabs first, and on Python 3.10
# take digits (2026:a.db) for a scheme.
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")


def _split_dsn(dsn: str) -> tuple[str, str, str]:
    """A store DSN's lowercased scheme ("" for a bare path), path and query
    string, split as the JS SDK splits it."""
    m = _SCHEME.match(dsn)
    scheme = m[0][:-1].lower() if m else ""
    rest = dsn[m.end():] if m else dsn
    rest = rest.partition("#")[0]
    rest, _, query = rest.partition("?")
    if m and rest.startswith("//"):
        slash = rest.find("/", 2)
        rest = rest[slash:] if slash >= 0 else ""
    return scheme, rest, query


def dsn_scheme(dsn: str) -> str | None:
    """The scheme of a store DSN, lowercased, or "" for a bare path. None
    when the text before the colon is none of the store schemes and "//"
    does not follow it, as in host:5432/db or user:password@host/db: that
    text is not a scheme, and errors must not name it."""
    scheme = _split_dsn(dsn)[0]
    if scheme in ("", "sqlite", "postgres", "postgresql"):
        return scheme
    return scheme if dsn[len(scheme) + 1:].startswith("//") else None


def sqlite_dsn_path(dsn: str) -> str:
    """File path of a SQLite DSN. Strips only the URL-separator slash, as the
    stream store does: sqlite:///rel.db is relative, sqlite:////abs/path.db
    and a bare /abs/path.db are absolute."""
    scheme, path, _ = _split_dsn(dsn)
    if scheme and path.startswith("/"):
        path = path[1:]
    return path


def sqlite_dsn_params(dsn: str) -> dict[str, str]:
    """The query parameters of a SQLite DSN, first value of each."""
    return {k: v[0] for k, v in parse_qs(_split_dsn(dsn)[2]).items()}


class SQLiteStore(CoreAuditStore):
    """fasten-core's SQLite audit store. A file database for anything but
    tests: ``:memory:`` lives only as long as the store."""

    def __init__(self, path: str, table: str = "audit_log", wal: bool = True) -> None:
        # Absolute, so an os.chdir() later does not move the database.
        path = path if path == ":memory:" else os.path.abspath(path)
        # Read by the engine: a store built again on this file is the same store.
        self._path = path
        super().__init__("sqlite", path, table, None if wal else {"wal": False})

    @classmethod
    def from_dsn(cls, dsn: str) -> "SQLiteStore":
        q = sqlite_dsn_params(dsn)
        path = sqlite_dsn_path(dsn)
        if not path:
            raise ValueError(
                "fasten SQLiteStore: the DSN has no path. "
                "Audit storage must be durable: use sqlite:///./audit.db or similar."
            )
        return cls(
            path=path,
            table=q.get("table", "audit_log"),
            wal=q.get("wal", "true") != "false",
        )
