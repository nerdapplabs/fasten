"""Storage protocols (AuditRepository, AuditOutboxRepository) and the shared
replication ingest helpers."""
from __future__ import annotations

import dataclasses
from datetime import datetime
from typing import Callable, Protocol, runtime_checkable

from ..attrs import AuditRow
from ..chain import ChainInputError, ChainVerifyResult, verify_chain


@dataclasses.dataclass
class IngestResult:
    """Result of ingest_replicated().

    ingest_replicated inserts the longest VERIFIED prefix of the batch (from the
    chain start up to, but not including, the first break) and never raises on a
    chain break. ``inserted`` counts the rows offered to the idempotent insert.

    When the chain breaks partway, ``rejected_from_seq`` carries the
    ``monotonic_seq`` of the first broken row (the rows at/after it are NOT
    inserted) and ``reason`` explains where it diverged, so the sender can resync
    from that point instead of re-shipping the poison-pilled batch forever. A row
    from the local node (``local_node_id``) is reported the same way. On a
    fully-verified batch ``rejected_from_seq`` is None and ``reason`` is None.
    """
    inserted: int
    rejected_from_seq: int | None = None
    reason: str | None = None


@runtime_checkable
class AuditRepository(Protocol):
    """Audit store protocol, implemented by SQLiteStore and PostgresStore."""

    def insert(self, row: AuditRow) -> None:
        """Same as insert_originated(). Used by the drainer."""
        ...

    def insert_originated(self, row: AuditRow) -> None:
        """Insert a row this node ORIGINATED (origin_id == id)."""
        ...

    def allocate_and_insert_originated(
        self, row: AuditRow, seal: Callable[[str, int], AuditRow] | None = None,
    ) -> AuditRow:
        """Allocate monotonic_seq + prev_hash and insert atomically (spec §2.1).

        Returns the sealed row. Implementations must serialise concurrent
        allocations for the same source_node_id, so that N writers on one node
        produce ONE verifiable chain rather than N rows claiming seq 1.

        A store of your own seals with ``seal``, which the engine binds to
        ``row``: in one transaction it takes a lock per source_node_id that
        every writer on the node shares, returns the stored row when
        ``row.id`` is already stored, reads the node's highest monotonic_seq
        (counting unsealed rows) and the hash of its last sealed row
        ("genesis" when there is none), calls ``seal(prev_hash, highest + 1)``,
        which fasten-core seals, stores the row it returns and returns that
        row. ``seal`` seals only ``row``, so a store cannot mint a hash over
        content of its own.
        """
        ...

    def insert_replicated(self, row: AuditRow) -> None:
        """Insert a sealed row replicated from another origin (after the chain
        verifies in ingest_replicated)."""
        ...

    def query(
        self,
        *,
        request_id: str | None = None,
        code: str | None = None,
        domain: str | None = None,
        source_node_id: str | None = None,
        actor: str | None = None,
        target: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
        # The reader always passes tenant_id.
        tenant_id: str | None = None,
    ) -> list[AuditRow]: ...

    def search(
        self,
        *,
        q: str,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 100,
        tenant_id: str | None = None,
    ) -> list[AuditRow]:
        """Free-text search, used by /search."""
        ...

    def count(
        self,
        *,
        request_id: str | None = None,
        code: str | None = None,
        domain: str | None = None,
        source_node_id: str | None = None,
        actor: str | None = None,
        target: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        # Declared because the reader passes it unconditionally
        # (router.py /audit, /search, /audit/doctor). A store built
        # to this Protocol without it raises TypeError per request.
        tenant_id: str | None = None,
    ) -> int:
        """Number of rows matching the same filters as query(). Under a
        tenant scope the reader trusts only fasten's own stores' counts: for
        a store of your own the scoped /audit and /correlate audit totals
        and the /audit/doctor rows are None, and its rows are scoped by the
        reader."""
        ...

    def sources(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[dict[str, object]]:
        """One entry per ``(source_node_id, service_id, tenant_id)`` with
        ``rows``, ``first_seen`` and ``last_seen``. Optional; /topology
        reports an error without it."""
        ...

    def list_unshipped(self, limit: int = 100) -> list[AuditRow]: ...
    def mark_shipped(self, ids: list[str]) -> None: ...
    def purge(self, *, before: datetime, respect_unshipped: bool = True) -> int:
        """Delete rows older than ``before``, per node only a seq prefix
        (spec §2.3), so the rows left still verify."""
        ...

    def ingest_replicated(
        self, rows: list[AuditRow], local_node_id: str | None = None,
    ) -> "IngestResult":
        """Verify the chain of replicated rows, then insert the verified prefix.

        Verifies the per-row hash chain first. If it is intact, every row is
        inserted in a single transaction (so a crash mid-batch leaves nothing
        partially committed) via the idempotent insert(), making re-delivery a
        no-op. If the chain breaks partway, only the verified prefix (rows before
        the first break) is inserted — never raises — and the returned
        IngestResult carries ``rejected_from_seq`` so the sender resyncs from the
        break instead of re-shipping a poison-pilled batch forever. Used by
        replication sinks — an upstream aggregator receiving rows reverse-synced
        from a node. With ``local_node_id``, a row from that node is a break
        (spec §4); without it, no such check is made.
        """
        ...


class AuditChainError(RuntimeError):
    """A replicated chain that failed verification, with the monotonic_seq of
    the first broken row. ingest_replicated() does not raise it; it reports
    the break in IngestResult."""

    def __init__(self, message: str, first_break_at: int | None) -> None:
        super().__init__(message)
        self.first_break_at = first_break_at


def verified_prefix(
    rows: list[AuditRow],
) -> tuple[list[AuditRow], int | None, str]:
    """Pure helper: the longest VERIFIED run of ``rows`` from the chain start.

    Sorts ``rows`` by ``monotonic_seq`` and verifies the per-row hash chain.

    - Chain intact → ``(sealed_rows_sorted, None, "")``.
    - Chain broken → ``(sealed rows with monotonic_seq < first_break_at,
      first_break_at, reason)``: the prefix stops before the first broken row,
      so the verified portion can be inserted while the break and everything
      after it is rejected.

    Unsealed rows, which replication does not insert, are left out, and
    identical copies of a row on a node (a re-delivery, spec §4) appear once.
    The batch is verified as partial, since it may hold only rows below a
    node's first sealed row.

    A row core cannot read at all (a field of the wrong type, a negative seq)
    is a break at its seq like any other, so one bad row from a peer does not
    raise and keep the batch from ever being stored.

    No I/O — callers insert the prefix and report ``first_break_at`` as
    ``rejected_from_seq`` so the sender resyncs from the break.
    """
    sorted_rows = sorted(rows, key=lambda r: r.monotonic_seq)
    result = _verify_readable(sorted_rows)
    break_at = result.first_break_at
    if not result.ok:
        # verify_chain always sets first_break_at when ok is False; the `is not
        # None` keeps the comparison type-safe (mypy) without assuming it.
        sorted_rows = [r for r in sorted_rows
                       if break_at is not None and r.monotonic_seq < break_at]
    prefix, seen = [], set()
    for r in sorted_rows:
        if r.hash and (r.id, r.source_node_id, r.hash) not in seen:
            seen.add((r.id, r.source_node_id, r.hash))
            prefix.append(r)
    return prefix, break_at, result.reason or ""


def _verify_readable(rows: list[AuditRow]) -> ChainVerifyResult:
    """verify_chain over rows sorted by seq, with the first row core cannot
    read reported as the break unless the rows below it break first."""
    try:
        return verify_chain(rows, partial=True)
    except ChainInputError as e:
        refused = e
    for i, row in enumerate(rows):
        try:
            verify_chain([row])
        except ChainInputError as e:
            below = _verify_readable(rows[:i])
            if not below.ok:
                return below
            return ChainVerifyResult(
                ok=False, total_rows=len(rows), first_break_at=row.monotonic_seq,
                reason=f"row {row.id}: {e}", first_break_node=row.source_node_id)
    raise refused  # no single row is to blame


def ingest_without_local_node(
    ingest: Callable[[list[AuditRow]], IngestResult],
    rows: list[AuditRow],
    local_node_id: str | None,
) -> IngestResult:
    """Run ``ingest`` on the rows before the lowest-seq one whose
    source_node_id is ``local_node_id``, and report that row as the break
    unless ``ingest`` finds an earlier one. A node's own rows come from its
    emit path, never from replication. As with a stored conflict, other
    nodes' rows from that seq on are left for the sender to resend. An empty
    ``local_node_id`` skips the check."""
    own = [r for r in rows if local_node_id and r.source_node_id == local_node_id]
    if not own:
        return ingest(rows)
    first = min(own, key=lambda r: r.monotonic_seq)
    result = ingest([r for r in rows if r.monotonic_seq < first.monotonic_seq])
    if result.rejected_from_seq is not None:
        return result
    return dataclasses.replace(
        result,
        rejected_from_seq=first.monotonic_seq,
        reason=f"row {first.id}: source_node_id {local_node_id!r} is this node",
    )


_MAX_SEQ = 9223372036854775807


def _insert_one_replicated(store: "AuditRepository", row: AuditRow) -> None:
    """Route one replicated row through insert_replicated when available.

    Replicated rows keep their origin's identity (origin_id may differ from id),
    so insert_replicated — which asserts the row is sealed rather than asserting
    origin_id == id — is preferred. Falls back to insert() for adopter stores
    that predate the originated/replicated split.
    """
    insert_replicated = getattr(store, "insert_replicated", None)
    if callable(insert_replicated):
        insert_replicated(row)
    else:
        store.insert(row)


def ingest_replicated_into(
    store: "AuditRepository", rows: list[AuditRow], local_node_id: str | None = None,
) -> IngestResult:
    """Shared ingest_replicated fallback for stores without a transactional path.

    Computes the verified prefix and inserts it row-by-row via the idempotent
    insert. SQLiteStore and PostgresStore override this with a single-transaction
    implementation (real atomicity); this loop-insert variant is the safe default
    for adopter stores that don't expose a transaction. It cannot look up what
    the store already holds, so it does not check for stored conflicts (spec
    §4); SQLiteStore and PostgresStore do. Never raises on a chain break —
    rejected rows surface via ``rejected_from_seq``. ``local_node_id`` is as
    in ingest_without_local_node.
    """
    if local_node_id:
        return ingest_without_local_node(
            lambda rs: ingest_replicated_into(store, rs), rows, local_node_id)
    prefix, rejected_from_seq, reason = verified_prefix(rows)
    inserted = 0
    for row in prefix:
        _insert_one_replicated(store, row)
        inserted += 1
    return IngestResult(
        inserted=inserted,
        rejected_from_seq=rejected_from_seq,
        reason=reason or None,
    )


@runtime_checkable
class AuditOutboxRepository(Protocol):
    """Queue of rows waiting to be sent to another store."""

    def enqueue(self, row: AuditRow) -> None: ...
    def next_batch(self, n: int = 100) -> list[AuditRow]: ...
    def ack(self, ids: list[str]) -> None: ...
    def requeue(self, ids: list[str]) -> None: ...
    def depth(self) -> int: ...
