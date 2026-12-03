"""PostgreSQL AuditRepository, fasten-core's.

DSN: ``postgres[ql]://user:pass@host/db?table=X``. The table is created on
first use.
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from .core import CoreAuditStore


def _connection_lost(exc: BaseException) -> bool:
    """Whether a psycopg error means the connection is gone, so a reconnect
    can help. An error the server answered with a SQLSTATE outside class 08
    (connection exception) and 57 (operator intervention, such as a
    shutdown) came over a working connection."""
    sqlstate = getattr(exc, "sqlstate", None)
    return not isinstance(sqlstate, str) or sqlstate[:2] in ("08", "57")


def check_conninfo(dsn: str) -> None:
    """Raise ValueError if libpq can't parse ``dsn``. The error names no part
    of the string."""
    try:
        from psycopg import conninfo
    except ImportError:  # the postgres extra isn't installed; connect fails later
        return
    try:
        conninfo.conninfo_to_dict(dsn)
    except Exception:
        raise ValueError("fasten: invalid Postgres connection string") from None


class PostgresStore(CoreAuditStore):
    """fasten-core's PostgreSQL audit store. It holds up to ``pool_size``
    connections (fasten-core's default, 4, when None), opened as calls
    overlap; writes on one node still make one chain."""

    def __init__(self, dsn: str, table: str = "audit_log",
                 pool_size: Optional[int] = None) -> None:
        # Read by the engine: a store built again on this DSN is the same store.
        self._dsn = dsn
        super().__init__("postgres", dsn, table,
                         {"pool_size": pool_size} if pool_size is not None else None)

    @classmethod
    def from_dsn(cls, dsn: str) -> "PostgresStore":
        """Build a store from a ``postgres[ql]://...?table=X`` DSN. ``table`` is
        removed before connecting, since libpq rejects unknown parameters."""
        u = urlparse(dsn)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        table = q.pop("table", "audit_log")
        pg_dsn = urlunparse(u._replace(query=urlencode(q)))
        return cls(dsn=pg_dsn, table=table)
