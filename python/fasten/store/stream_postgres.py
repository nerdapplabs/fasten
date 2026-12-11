"""Postgres store for the api or sys stream, fasten-core's: the same table
and query behaviour as :class:`fasten.store.stream.StreamStore`, for streams
too busy for SQLite's single writer.
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from .core import CoreStreamStore


class PostgresStreamStore(CoreStreamStore):
    """One stream's table, ``stream`` being ``"api"`` or ``"sys"``. It holds
    up to ``pool_size`` connections (fasten-core's default, 4, when None)."""

    def __init__(self, dsn: str, table: str, stream: str,
                 pool_size: Optional[int] = None) -> None:
        # No default table, so api rows can't end up in the syslog table by
        # accident.
        if not table:
            raise ValueError(
                "fasten PostgresStreamStore: table name is required "
                "(no default: pass \"api_log\" / \"syslog\" explicitly to "
                "avoid api rows landing in the syslog table)."
            )
        super().__init__("postgres", dsn, table, stream,
                         {"pool_size": pool_size} if pool_size is not None else None)

    @classmethod
    def from_dsn(cls, dsn: str, default_table: str, stream: str) -> "PostgresStreamStore":
        """Build a store from ``postgres[ql]://...?table=X``. ``table`` is
        removed before connecting, since fasten-core's DSN parser rejects unknown
        parameters;
        ``default_table`` is used when it is absent."""
        u = urlparse(dsn)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        table = q.pop("table", default_table)
        pg_dsn = urlunparse(u._replace(query=urlencode(q)))
        return cls(dsn=pg_dsn, table=table, stream=stream)
