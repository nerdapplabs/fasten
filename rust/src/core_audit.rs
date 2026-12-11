//! The SDK's audit stores over fasten-core's: the SDK's error kinds, and
//! the `AuditStore` methods. Postgres calls and the drop run off a tokio
//! runtime thread, where the sync client panics (see [`crate::core_stream`]).

use fasten_core::chain::ChainRow;
use fasten_core::checkpoint::ChainTip;
use fasten_core::replication::{IngestResult, ReplicatedRow};
use fasten_core::store::{Filter, Store};

use crate::core_stream::Runner;

pub(crate) struct CoreAudit<S: Store + Sync + 'static, R: Runner> {
    // `None` only once dropped.
    store: Option<S>,
    runner: std::marker::PhantomData<R>,
}

impl<S: Store + Sync + 'static, R: Runner> Drop for CoreAudit<S, R> {
    fn drop(&mut self) {
        if let Some(s) = self.store.take() {
            R::dispose(s);
        }
    }
}

// A failed write. A row the store can never take is AuditStoreRejected.
fn write_err(e: fasten_core::Error, row: &fasten_core::Row) -> crate::Error {
    match e {
        fasten_core::Error::Seal(msg) => crate::Error::Seal(msg),
        e if fasten_core::drainer::rejected(&e, row) => crate::Error::AuditStoreRejected(e.to_string()),
        e => crate::Error::AuditStoreInsert(e.to_string()),
    }
}

// A failed write of a row sealed elsewhere: one the store refuses is
// AuditStoreRejected.
fn replicated_err(e: fasten_core::Error) -> crate::Error {
    match e {
        e @ (fasten_core::Error::RowRejected(_) | fasten_core::Error::SeqClash(_)) => {
            crate::Error::AuditStoreRejected(e.to_string())
        }
        e => write_err(e, &fasten_core::Row::default()),
    }
}

// The rows without their pii_in_detail: AuditStore reads return ChainRow.
fn rows_only(rows: Vec<ReplicatedRow>) -> Vec<ChainRow> {
    rows.into_iter().map(|r| r.row).collect()
}

fn read_err(e: fasten_core::Error) -> crate::Error {
    crate::Error::AuditStoreRead(e.to_string())
}

impl<S: Store + Sync + 'static, R: Runner> CoreAudit<S, R> {
    pub(crate) fn new(store: S) -> Self {
        Self { store: Some(store), runner: std::marker::PhantomData }
    }

    fn call<T: Send>(&self, f: impl FnOnce(&S) -> T + Send) -> T {
        let store = self.store.as_ref().expect("the store is taken only on drop");
        R::run(|| f(store))
    }

    pub(crate) fn chain_rows(&self, source_node_id: &str) -> Result<Vec<ChainRow>, crate::Error> {
        let filter = Filter { source_node_id: Some(source_node_id.to_string()), ..Default::default() };
        self.call(|s| s.chain_rows(&filter)).map_err(read_err)
    }

    pub(crate) fn all_chain_rows(&self) -> Result<Vec<ChainRow>, crate::Error> {
        self.call(|s| s.chain_rows(&Filter::default())).map_err(read_err)
    }

    pub(crate) fn chain_tips(&self) -> Result<Vec<ChainTip>, crate::Error> {
        self.call(|s| s.chain_tips()).map_err(read_err)
    }

    pub(crate) fn insert_sealed(&self, row: &ChainRow, pii_in_detail: bool) -> Result<(), crate::Error> {
        self.call(|s| s.insert_sealed(row, pii_in_detail)).map_err(replicated_err)
    }

    pub(crate) fn allocate_and_insert_originated(&self, row: &crate::Row) -> Result<crate::Row, crate::Error> {
        let core = crate::engine::sdk_row_to_core(row);
        let stored = self.call(|s| s.insert_stored(&core)).map_err(|e| write_err(e, &core))?;
        Ok(crate::Row {
            monotonic_seq: stored.monotonic_seq,
            prev_hash: stored.prev_hash.unwrap_or_default(),
            hash: stored.hash.unwrap_or_default(),
            canonical_form_id: stored.canonical_form_id.unwrap_or_default(),
            detail_salt: stored.detail_salt,
            detail_commitment: stored.detail_commitment,
            ..row.clone()
        })
    }

    pub(crate) fn redaction_candidates(
        &self,
        before: chrono::DateTime<chrono::Utc>,
        codes: &[String],
    ) -> Result<fasten_core::store::RedactionCandidates, crate::Error> {
        let before = crate::canonical_ts(&before);
        self.call(|s| s.list_redaction_candidates(&before, codes)).map_err(read_err)
    }

    pub(crate) fn redact_rows(&self, ids: &[String]) -> Result<Vec<String>, crate::Error> {
        self.call(|s| s.redact_rows(ids)).map_err(|e| crate::Error::AuditStoreInsert(e.to_string()))
    }

    pub(crate) fn list_unshipped_sealed(
        &self,
        limit: usize,
        origin: Option<(&str, &str)>,
    ) -> Result<Vec<ReplicatedRow>, crate::Error> {
        let limit = u32::try_from(limit).unwrap_or(0);
        self.call(|s| s.list_unshipped_sealed(limit, origin)).map_err(read_err)
    }

    pub(crate) fn mark_shipped(&self, ids: &[String]) -> Result<(), crate::Error> {
        self.call(|s| s.mark_shipped(ids)).map_err(|e| crate::Error::AuditStoreInsert(e.to_string()))
    }

    pub(crate) fn ingest_replicated(
        &self,
        rows: &[ReplicatedRow],
        local_node_id: Option<&str>,
    ) -> Result<IngestResult, crate::Error> {
        self.call(|s| s.ingest_replicated(rows, local_node_id)).map_err(replicated_err)
    }

    pub(crate) fn purge(&self, before: chrono::DateTime<chrono::Utc>, respect_unshipped: bool) -> Result<u64, crate::Error> {
        let before = crate::canonical_ts(&before);
        self.call(|s| s.purge(&before, respect_unshipped)).map_err(|e| crate::Error::AuditStorePurge(e.to_string()))
    }

    pub(crate) fn query(&self, q: &crate::AuditQuery) -> Result<Vec<ChainRow>, crate::Error> {
        self.call(|s| s.read_rows(q)).map(rows_only).map_err(read_err)
    }

    pub(crate) fn count(&self, q: &crate::AuditQuery) -> Result<u64, crate::Error> {
        self.call(|s| s.count_rows(q)).map_err(read_err)
    }

    pub(crate) fn search(&self, q: &crate::AuditSearch) -> Result<Vec<ChainRow>, crate::Error> {
        self.call(|s| s.search_rows(q)).map(rows_only).map_err(read_err)
    }

    pub(crate) fn sources(&self, since: Option<&str>, until: Option<&str>) -> Result<Vec<crate::Source>, crate::Error> {
        self.call(|s| s.sources(since, until)).map_err(read_err)
    }

    pub(crate) fn chain_tail(&self, source_node_id: &str, limit: u32) -> Result<Vec<ChainRow>, crate::Error> {
        self.call(|s| s.chain_tail(source_node_id, limit)).map(rows_only).map_err(read_err)
    }
}

/// The public methods, `AuditStore` and `CheckpointStore` for a store
/// holding a [`CoreAudit`] as `inner`, named `$kind`.
macro_rules! core_audit_store {
    ($t:ty, $kind:literal) => {
        impl $t {
            /// The rows of one node's chain, in seq order, for
            /// [`crate::verify_chain`].
            pub fn chain_rows(&self, source_node_id: &str) -> Result<Vec<fasten_core::chain::ChainRow>, $crate::Error> {
                self.inner.chain_rows(source_node_id)
            }

            /// Every node's rows, ordered by node and seq.
            pub fn all_chain_rows(&self) -> Result<Vec<fasten_core::chain::ChainRow>, $crate::Error> {
                self.inner.all_chain_rows()
            }

            /// Each node's latest sealed row, for [`crate::publish_checkpoints`].
            pub fn chain_tips(&self) -> Result<Vec<fasten_core::checkpoint::ChainTip>, $crate::Error> {
                self.inner.chain_tips()
            }

            /// Number, seal and store a row this node originated, in one
            /// transaction (spec §2.1), and return it as stored. fasten-core
            /// seals it inside the insert, so no [`crate::Sealer`] is needed.
            pub fn allocate_and_insert_originated(&self, row: &$crate::Row) -> Result<$crate::Row, $crate::Error> {
                self.inner.allocate_and_insert_originated(row)
            }

            /// Store a row sealed elsewhere, as it was sealed.
            pub fn insert_sealed(&self, row: &fasten_core::chain::ChainRow, pii_in_detail: bool) -> Result<(), $crate::Error> {
                self.inner.insert_sealed(row, pii_in_detail)
            }

            /// Verify and store a batch replicated from other nodes.
            pub fn ingest_replicated(
                &self,
                rows: &[fasten_core::replication::ReplicatedRow],
                local_node_id: Option<&str>,
            ) -> Result<fasten_core::replication::IngestResult, $crate::Error> {
                self.inner.ingest_replicated(rows, local_node_id)
            }

            #[cfg(test)]
            pub(crate) fn list_unshipped(&self, limit: usize, origin: Option<(&str, &str)>) -> Result<Vec<$crate::Row>, $crate::Error> {
                let rows = self.inner.list_unshipped_sealed(limit, origin)?;
                rows.iter().map($crate::row_from_replicated).collect()
            }
        }

        impl $crate::checkpoints::CheckpointStore for $t {
            fn chain_tips(&self) -> Result<Vec<fasten_core::checkpoint::ChainTip>, $crate::Error> {
                self.inner.chain_tips()
            }
        }

        impl $crate::AuditStore for $t {
            fn insert(&self, row: &$crate::Row) -> Result<(), $crate::Error> {
                self.inner.allocate_and_insert_originated(row).map(|_| ())
            }
            fn seals(&self) -> bool {
                true
            }
            fn allocate_and_insert_originated(&self, row: &$crate::Row, _seal: &$crate::Sealer<'_>) -> Result<$crate::Row, $crate::Error> {
                self.inner.allocate_and_insert_originated(row)
            }
            fn list_redaction_candidates(
                &self,
                before: chrono::DateTime<chrono::Utc>,
                codes: &[String],
            ) -> Result<Vec<$crate::RedactionCandidate>, $crate::Error> {
                Ok(self
                    .inner
                    .redaction_candidates(before, codes)?
                    .rows
                    .into_iter()
                    .map(|(id, monotonic_seq)| $crate::RedactionCandidate { id, monotonic_seq })
                    .collect())
            }
            fn count_skipped_legacy_form(&self, before: chrono::DateTime<chrono::Utc>, codes: &[String]) -> Result<u64, $crate::Error> {
                Ok(self.inner.redaction_candidates(before, codes)?.skipped)
            }
            fn redact_rows(&self, ids: &[String]) -> Result<Vec<String>, $crate::Error> {
                self.inner.redact_rows(ids)
            }
            fn insert_replicated(&self, row: &fasten_core::replication::ReplicatedRow) -> Result<(), $crate::Error> {
                self.inner.insert_sealed(&row.row, row.pii_in_detail)
            }
            fn list_unshipped_sealed(
                &self,
                limit: usize,
                origin: Option<(&str, &str)>,
            ) -> Result<Vec<fasten_core::replication::ReplicatedRow>, $crate::Error> {
                self.inner.list_unshipped_sealed(limit, origin)
            }
            fn mark_shipped(&self, ids: &[String]) -> Result<(), $crate::Error> {
                self.inner.mark_shipped(ids)
            }
            fn ingest_replicated(
                &self,
                rows: &[fasten_core::replication::ReplicatedRow],
                local_node_id: Option<&str>,
            ) -> Result<fasten_core::replication::IngestResult, $crate::Error> {
                self.inner.ingest_replicated(rows, local_node_id)
            }
            fn purge(&self, before: chrono::DateTime<chrono::Utc>, respect_unshipped: bool) -> Result<u64, $crate::Error> {
                self.inner.purge(before, respect_unshipped)
            }
            fn query(&self, q: &$crate::AuditQuery) -> Result<Vec<fasten_core::chain::ChainRow>, $crate::Error> {
                self.inner.query(q)
            }
            fn count(&self, q: &$crate::AuditQuery) -> Result<u64, $crate::Error> {
                self.inner.count(q)
            }
            fn search(&self, s: &$crate::AuditSearch) -> Result<Vec<fasten_core::chain::ChainRow>, $crate::Error> {
                self.inner.search(s)
            }
            fn sources(&self, since: Option<&str>, until: Option<&str>) -> Result<Vec<$crate::Source>, $crate::Error> {
                self.inner.sources(since, until)
            }
            fn chain_tail(&self, source_node_id: &str, limit: u32) -> Result<Vec<fasten_core::chain::ChainRow>, $crate::Error> {
                self.inner.chain_tail(source_node_id, limit)
            }
            fn kind(&self) -> &str {
                $kind
            }
            fn counts_by_tenant(&self) -> bool {
                true
            }
        }
    };
}
pub(crate) use core_audit_store;
