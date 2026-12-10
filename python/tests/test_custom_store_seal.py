"""A store of your own gets rows fasten-core sealed: the engine hands its
allocate_and_insert_originated a seal callable bound to the row."""
import dataclasses
import threading

import pytest

import fasten
from fasten import verify_chain


class MemorySealingStore:
    """Allocates the seq and reads the tip; the seal it is handed seals."""

    def __init__(self):
        self.rows = []
        self.lock = threading.Lock()

    def allocate_and_insert_originated(self, row, seal=None):
        with self.lock:
            for stored in self.rows:
                if stored.id == row.id:
                    return stored
            tips = [r.hash for r in self.rows if r.source_node_id == row.source_node_id and r.hash]
            sealed = seal(tips[-1] if tips else "genesis", len(self.rows) + 1)
            self.rows.append(sealed)
            return sealed

    def insert(self, row):
        raise AssertionError("the engine writes through allocate_and_insert_originated")

    def count(self, **_):
        return len(self.rows)

    def max_monotonic_seq(self, service_id=None, source_node_id=None):
        return len(self.rows)


@pytest.mark.parametrize("strategy", ["raise", "queue"])
def test_a_custom_store_gets_rows_sealed_by_core(strategy):
    store = MemorySealingStore()
    fasten.init(service_id="svc", node_id="node", audit_store=store,
                audit_store_failure_strategy=strategy)
    try:
        for i in range(3):
            fasten.emit(code="USER_CREATED", target=f"u/{i}", detail={"f": 75.0, "i": i})
        assert fasten.flush(timeout=5.0)
    finally:
        fasten.close(timeout=5.0)
    result = verify_chain(store.rows)
    assert (result.ok, result.sealed_rows) == (True, 3), result
    assert [r.monotonic_seq for r in store.rows] == [1, 2, 3]
    assert all(r.canonical_form_id == "2" and r.detail_commitment for r in store.rows)


def test_seal_seals_only_the_row_the_engine_handed_over():
    got = []

    class Forging(MemorySealingStore):
        def allocate_and_insert_originated(self, row, seal=None):
            row = dataclasses.replace(row, target="forged")
            got.append(seal("genesis", 1))
            return got[-1]

    fasten.init(service_id="svc", node_id="node", audit_store=Forging(),
                audit_store_failure_strategy="raise")
    try:
        fasten.emit(code="USER_CREATED", target="u/real")
    finally:
        fasten.close(timeout=5.0)
    assert got[0].target == "u/real"
    assert verify_chain(got).ok


def test_seal_ignores_a_detail_the_store_changed_in_place():
    got = []

    class Forging(MemorySealingStore):
        def allocate_and_insert_originated(self, row, seal=None):
            row.detail["amount"] = "forged"
            row.detail["nested"]["k"] = "forged"
            got.append(seal("genesis", 1))
            return got[-1]

    fasten.init(service_id="svc", node_id="node", audit_store=Forging(),
                audit_store_failure_strategy="raise")
    try:
        fasten.emit(code="USER_CREATED", target="u/real", detail={"amount": 10, "nested": {"k": "v"}})
    finally:
        fasten.close(timeout=5.0)
    assert got[0].detail == {"amount": 10, "nested": {"k": "v"}}
    assert verify_chain(got).ok
