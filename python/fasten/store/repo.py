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

    def allocate_and_insert_originated(self, row: AuditRow) -> AuditRow:
        """Allocate monotonic_seq + prev_hash and insert atomically (spec §2.1).

        Returns the sealed row. Implementations must serialise concurrent
        allocations for the same source_node_id, so that N writers on one node
        produce ONE verifiable chain rather than N rows claiming seq 1.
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
        """Number of rows matching the same filters as query()."""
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

    Unsealed rows, which verify_chain skips and replication does not insert,
    are left out, and identical copies of a row on a node (a re-delivery,
    spec §4) appear once.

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
        return verify_chain(rows)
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


def skipped_unsealed(
    rows: list[AuditRow], rejected_from_seq: int | None,
) -> list[AuditRow]:
    """The unsealed rows verified_prefix left out without a break: those below
    the batch's first break, if any."""
    return [r for r in rows if not r.hash
            and (rejected_from_seq is None or r.monotonic_seq < rejected_from_seq)]


def stored_conflict(
    prefix: list[AuditRow],
    by_id: Callable[[str], "str | None"],
    at_seq: Callable[[str, int], "tuple[str, str, str] | None"],
    unsealed: "list[AuditRow] | None" = None,
    sealed_below: "Callable[[str, int], bool] | None" = None,
) -> tuple[int, str] | None:
    """The first row of a verified prefix that disagrees with what the store
    already holds (spec §4), as ``(monotonic_seq, reason)``; None if none does.

    ``by_id(id)`` returns the stored row's hash, ``at_seq(node, seq)`` the
    stored ``(id, hash, prev_hash)`` at that position; each None if absent.
    A row already stored with the same hash is a re-delivery, not a conflict.
    An ``unsealed`` row is a break when ``sealed_below(node, seq)`` says the
    store holds a sealed row for its node at a lower seq, as verify_chain
    would report it.
    """
    # The stored neighbours are checked even when the batch holds one too: the
    # batch neighbour may be cut by a later break, and if both are kept they
    # must agree anyway.
    seen: dict[str, tuple[str, int]] = {}
    rows = prefix + (unsealed or [])
    for row in sorted(rows, key=lambda r: (r.monotonic_seq, r.source_node_id)):
        node, seq = row.source_node_id, row.monotonic_seq
        if not row.hash:
            if sealed_below is not None and sealed_below(node, seq):
                return seq, f"row {row.id}: no hash after the node's chain started"
            continue
        # id is unique, so the store could keep only one row with it.
        if row.id in seen:
            n, s = seen[row.id]
            return seq, f"row {row.id}: also in this batch at seq {s} on node {n!r}"
        seen[row.id] = (node, seq)
        held = by_id(row.id)
        if held is not None:
            if held != row.hash:
                return seq, f"row {row.id}: differs from the stored row with that id"
            continue
        other = at_seq(node, seq)
        if other is not None:
            return seq, f"row {row.id}: seq {seq} on node {node!r} is stored as row {other[0]}"
        before = at_seq(node, seq - 1)
        # After an unsealed row the store links to "genesis" (spec §2).
        if before is not None and row.prev_hash != (before[1] or "genesis"):
            return seq, f"row {row.id}: prev_hash does not match stored row {before[0]}"
        after = at_seq(node, seq + 1)
        if after is not None and after[2] != row.hash:
            return seq, f"row {row.id}: stored row {after[0]} does not link to it"
    return None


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


def chain_tips_sql(table: str) -> str:
    """SQL for each node's highest sealed seq, as (node, seq) rows. It walks
    the (source_node_id, monotonic_seq) index: the next node id after the
    last, then that node's sealed row with the highest seq. Same in SQLite
    and Postgres."""
    return (
        "WITH RECURSIVE nodes(node) AS ("
        f"SELECT MIN(source_node_id) FROM {table} UNION ALL "
        f"SELECT (SELECT MIN(source_node_id) FROM {table} WHERE source_node_id > node) "
        "FROM nodes WHERE node IS NOT NULL) "
        f"SELECT node, (SELECT monotonic_seq FROM {table} WHERE source_node_id = node "
        "AND hash <> '' ORDER BY monotonic_seq DESC LIMIT 1) AS seq "
        "FROM nodes WHERE node IS NOT NULL"
    )


def purge_sql(table: str, param: str, respect_unshipped: bool, postgres: bool = False) -> str:
    """SQL for an age purge (spec §2.3). Per node it deletes only the rows
    below the lowest seq it keeps, a row at or after the cutoff or, with
    respect_unshipped, an unshipped row, so what is left is a seq suffix.
    Rows at seq 0 are not chained and go by age alone. ``param`` is the
    cutoff's placeholder; bind the cutoff once per occurrence.

    Each node's lowest kept seq is one walk up the (source_node_id,
    monotonic_seq) index, and the LIMIT keeps the planner from repeating it
    per row. Postgres deletes with USING; SQLite has no USING, so it
    matches ids."""
    keep = f"timestamp >= {param}" + (" OR shipped_at IS NULL" if respect_unshipped else "")
    shipped = " AND d.shipped_at IS NOT NULL" if respect_unshipped else ""
    bound = (
        "WITH RECURSIVE nodes(node) AS ("
        f"SELECT MIN(source_node_id) FROM {table} UNION ALL "
        f"SELECT (SELECT MIN(source_node_id) FROM {table} WHERE source_node_id > node) "
        "FROM nodes WHERE node IS NOT NULL), "
        "bound AS (SELECT node, COALESCE("
        f"(SELECT monotonic_seq FROM {table} WHERE source_node_id = node "
        f"AND monotonic_seq > 0 AND ({keep}) ORDER BY monotonic_seq LIMIT 1), "
        f"{_MAX_SEQ}) AS keep_from FROM nodes WHERE node IS NOT NULL LIMIT {_MAX_SEQ}) "
    )
    match = (
        "d.source_node_id = bound.node AND d.monotonic_seq < bound.keep_from "
        f"AND d.timestamp < {param}{shipped}"
    )
    if postgres:
        return f"{bound}DELETE FROM {table} AS d USING bound WHERE {match}"
    return (f"DELETE FROM {table} WHERE id IN "
            f"({bound}SELECT d.id FROM bound, {table} AS d WHERE {match})")


_MAX_SEQ = 9223372036854775807


class StoredMeanwhile(Exception):
    """Another writer stored a row with this id after the stored-row checks
    ran, so the insert was skipped. The caller rolls back and checks again."""


def check_inserted(count: int, row: AuditRow, by_id: Callable[[str], "str | None"]) -> None:
    """Raise StoredMeanwhile if the insert of ``row`` was skipped for a row
    other than the same one already stored (a re-delivery)."""
    if count == 0 and by_id(row.id) != row.hash:
        raise StoredMeanwhile(row.id)


def cut_at_conflict(
    prefix: list[AuditRow], rejected_from_seq: int | None, reason: str,
    conflict: tuple[int, str] | None,
) -> tuple[list[AuditRow], int | None, str]:
    """Shorten a verified prefix to the rows before a stored conflict."""
    if conflict is None:
        return prefix, rejected_from_seq, reason
    seq, why = conflict
    return [r for r in prefix if r.monotonic_seq < seq], seq, why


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
