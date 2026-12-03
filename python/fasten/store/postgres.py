"""PostgreSQL AuditRepository, fasten-core's.

DSN: ``postgres[ql]://user:pass@host/db?table=X``. The table is created on
first use.
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from .core import CoreAuditStore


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
        removed before connecting, since fasten-core's DSN parser rejects unknown
        parameters."""
        u = urlparse(dsn)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        table = q.pop("table", "audit_log")
        pg_dsn = urlunparse(u._replace(query=urlencode(q)))
        return cls(dsn=pg_dsn, table=table)
