//! PostgreSQL-backed AuditStore: fasten-core's `PostgresStore`, with
//! PostgreSQL compiled in.
//! Enable with: fasten-sdk = { features = ["store-postgres"] }

use crate::core_audit::{core_audit_store, CoreAudit};
use crate::core_stream::OffTokio;
use crate::pg_runtime::off_runtime;

/// Synchronous PostgreSQL audit store backed by the `postgres` crate.
///
/// Obtain one via [`PostgresStore::new`] and wrap it in an `Arc` before
/// passing to [`crate::Config::audit_store`].
///
/// A row with `monotonic_seq` 0 (what `emit` builds) gets the node's next
/// seq and is sealed into the node's hash chain in the insert transaction,
/// under the same per-node advisory lock as the Python, Go and JS stores
/// (spec §2.1), so Rust, Python and Go writers on one table share one chain
/// per node. A row with a seq of its own is stored as given: unsealed
/// unless it already carries a hash. An unsealed row at or above a node's
/// sealed rows makes [`crate::verify_chain`] fail for that node, so do not
/// write rows with their own seqs on a node id this store seals for.
///
/// [`PostgresStore::chain_rows`] reads a node's rows back for
/// [`crate::verify_chain`], and [`PostgresStore::chain_tips`] each node's
/// latest sealed row for [`crate::publish_checkpoints`].
///
/// `sslmode` in the DSN works as in libpq, except that `require` also checks
/// the certificate and host name, like `verify-full`. The default, `prefer`,
/// uses TLS
/// when the server offers it, without checking the certificate, and
/// plaintext when it doesn't. `sslmode=verify-full` and `sslmode=require`
/// use TLS and check the certificate and host name; `sslmode=verify-ca`
/// checks the certificate but not the host name; `sslmode=disable` uses
/// plaintext.
///
/// The store is fasten-core's and holds up to four connections, opened as
/// calls overlap. When one is lost (a socket error, a closed client, or
/// SQLSTATE class 08 or 57 other than 57014, a statement timeout), the call
/// connects again and runs once more: a read, a statement whose second run
/// does what one run does, or a whole transaction, which the lost
/// connection rolled back. An insert run again first reads the row stored
/// under its id, under the node's lock, and returns it as stored when it is
/// the same event, so a retry never stores it twice. When the server is still down the call fails and the
/// next one tries again. [`crate::AuditStore::purge`] is not run again:
/// its count is what operators act on, and a second DELETE would count only
/// what the first left. It returns [`crate::Error::AuditStorePurge`] saying
/// the outcome is unknown, and the next call connects again.
///
/// ```no_run
/// use std::sync::Arc;
/// use fasten::{Config, PostgresStore};
///
/// let store = PostgresStore::new(
///     "host=localhost user=myapp dbname=audit",
///     "audit_logs",
/// ).expect("connect");
///
/// fasten::init(Config {
///     service_id: "my-service".into(),
///     node_id: "node-1".into(),
///     audit_store: Some(Arc::new(store)),
///     ..Default::default()
/// }).expect("init");
/// ```
pub struct PostgresStore {
    inner: CoreAudit<fasten_core::PostgresStore, OffTokio>,
}

impl std::fmt::Debug for PostgresStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresStore").finish_non_exhaustive()
    }
}

impl PostgresStore {
    /// Connect to `dsn`, create the schema/table/indexes if absent, and
    /// return a ready-to-use store.
    ///
    /// `table` may be a plain name (`"audit_logs"`) or schema-qualified
    /// (`"audit.audit_logs"`).  Either form must match
    /// `^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`.
    ///
    /// When a connection is lost later (a server restart, a failover, an
    /// idle connection cut), the next call connects again; see the type's
    /// documentation.
    pub fn new(dsn: &str, table: impl Into<String>) -> Result<Self, crate::Error> {
        Self::with_pool_size(dsn, table, fasten_core::store::postgres::DEFAULT_POOL_SIZE)
    }

    /// [`PostgresStore::new`], holding up to `pool_size` connections (1 to
    /// 64) instead of four.
    pub fn with_pool_size(dsn: &str, table: impl Into<String>, pool_size: usize) -> Result<Self, crate::Error> {
        let table = table.into();
        let inner = off_runtime(|| fasten_core::PostgresStore::connect_pooled(dsn, &table, pool_size)).map_err(|e| match e {
            fasten_core::Error::InvalidTableName(_) => crate::Error::AuditStoreInsert(format!(
                "fasten: invalid table name {table:?}; must match ^[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)?$"
            )),
            e => crate::Error::AuditStoreInsert(e.to_string()),
        })?;
        Ok(Self { inner: CoreAudit::new(inner) })
    }
}

core_audit_store!(PostgresStore, "PostgresStore");

#[cfg(test)]
mod tests {
    /// A connection string that can't be parsed fails before connecting,
    /// with an error that quotes none of it.
    #[test]
    fn unparsable_dsn_error_quotes_none_of_it() {
        let err = super::PostgresStore::new("host=db password=s3cret port=notaport", "audit_logs")
            .err()
            .expect("must fail")
            .to_string();
        assert!(!err.contains("s3cret"), "{err}");
    }

    /// A pool size above the cap fails before connecting, not on allocating
    /// a slot per unit.
    #[test]
    fn pool_size_above_the_cap_is_refused() {
        let err = super::PostgresStore::with_pool_size("postgres://nobody@127.0.0.1:1/none", "audit_logs", usize::MAX)
            .err()
            .expect("must fail")
            .to_string();
        assert!(err.ends_with("open options: pool_size must be 1 to 64"), "{err}");
    }

    use super::*;
    use fasten_core::chain::{ChainRow, GENESIS};
    use std::collections::HashMap;

    /// A connection of the test's own, beside the store's.
    fn raw(dsn: &str) -> pg::Client {
        pg::Client::connect(dsn, pg::NoTls).expect("connect")
    }

    // The DSN of the test database. Without one the Postgres tests return
    // early, unless FASTEN_REQUIRE_POSTGRES=1 says they must run.
    fn dsn() -> Option<String> {
        let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok();
        assert!(
            dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
            "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
        );
        dsn
    }

    fn make_row(id: &str, code: &str) -> crate::Row {
        use chrono::Utc;
        crate::Row {
            wire_version: "1".into(),
            id: id.into(),
            origin_id: id.into(),
            monotonic_seq: 1,
            timestamp: Utc::now(),
            code: code.into(),
            action: "test_action".into(),
            severity: crate::Severity::Info,
            service_id: "test-svc".into(),
            // A node of its own: the shared tables keep rows at seq 1 from
            // other tests and earlier runs, and a second row there is refused.
            source_node_id: uniq("node"),
            tenant_id: None,
            actor: "test-user".into(),
            actor_kind: "user".into(),
            target: "resource-42".into(),
            category: "test".into(),
            domain: "test".into(),
            method: "sdk".into(),
            request_id: "req-test-001".into(),
            detail: {
                let mut m = HashMap::new();
                m.insert("key".into(), serde_json::json!("value"));
                m
            },
            pii_in_detail: false,
            prev_hash: String::new(),
            hash: String::new(),
            canonical_form_id: String::new(),
            detail_salt: None,
            detail_commitment: None,
            shipped_at: None,
        }
    }

    /// Opened, written, read, purged and dropped on a tokio runtime thread,
    /// where the sync client panics if it runs there. The drop closes the
    /// connection on another thread, so this shows only that the runtime
    /// thread does not panic.
    #[tokio::test]
    async fn works_from_a_tokio_runtime() {
        let Some(dsn) = dsn() else { return };
        let table = format!("audit_tokio_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let store = PostgresStore::new(&dsn, table.as_str()).expect("open on a runtime thread");
        let row = make_row(&uniq("evt"), "TOKIO_TEST");
        crate::AuditStore::insert(&store, &row).expect("insert on a runtime thread");
        let rows = store.chain_rows(&row.source_node_id).expect("read on a runtime thread");
        assert_eq!(rows.len(), 1);
        let cutoff = chrono::Utc::now() - chrono::Duration::days(1);
        crate::AuditStore::purge(&store, cutoff, false).expect("purge on a runtime thread");
        drop(store);
        tokio::task::spawn_blocking(move || {
            let mut c = pg::Client::connect(&dsn, pg::NoTls).expect("connect");
            c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).expect("drop");
        })
        .await
        .expect("cleanup");
    }

    fn fresh_store(dsn: &str, table: &str) -> PostgresStore {
        let mut c = pg::Client::connect(dsn, pg::NoTls).expect("connect");
        c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).expect("drop");
        PostgresStore::new(dsn, table).expect("PostgresStore::new")
    }

    fn uniq(prefix: &str) -> String {
        format!("{prefix}-{}", &uuid::Uuid::new_v4().simple().to_string()[..12])
    }

    #[test]
    fn test_insert_and_query() {
        let Some(dsn) = dsn() else { return };

        let store = PostgresStore::new(&dsn, "fasten_pg_test")
            .expect("PostgresStore::new");

        let row = make_row(&uniq("evt-insert-test"), "TEST_INSERT");

        crate::AuditStore::insert(&store, &row).expect("first insert");

        // Same id again: ON CONFLICT DO NOTHING.
        crate::AuditStore::insert(&store, &row).expect("idempotent insert");

        let mut guard = raw(&dsn);
        let rows = guard
            .query(
                "SELECT id, code FROM fasten_pg_test WHERE id = $1",
                &[&row.id],
            )
            .expect("query");
        assert_eq!(rows.len(), 1, "expected exactly one row after upsert");
        let returned_id: &str = rows[0].get(0);
        let returned_code: &str = rows[0].get(1);
        assert_eq!(returned_id, row.id);
        assert_eq!(returned_code, row.code);
    }

    #[test]
    fn test_schema_qualified_table() {
        let Some(dsn) = dsn() else { return };

        let store = PostgresStore::new(&dsn, "fasten_test_schema.audit_rows")
            .expect("PostgresStore::new with schema");

        let row = make_row(&uniq("evt-schema-test"), "TEST_SCHEMA");
        crate::AuditStore::insert(&store, &row).expect("insert into schema-qualified table");

        let mut guard = raw(&dsn);
        let rows = guard
            .query(
                "SELECT id FROM fasten_test_schema.audit_rows WHERE id = $1",
                &[&row.id],
            )
            .expect("query schema table");
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn test_nullable_columns() {
        let Some(dsn) = dsn() else { return };

        let store = PostgresStore::new(&dsn, "fasten_pg_test")
            .expect("PostgresStore::new");

        let mut row = make_row(&uniq("evt-nullable-test"), "TEST_NULLABLE");
        row.tenant_id = Some("tenant-abc".into());
        row.shipped_at = Some(chrono::Utc::now());

        crate::AuditStore::insert(&store, &row).expect("insert with nullable columns set");

        let mut guard = raw(&dsn);
        let rows = guard
            .query(
                "SELECT tenant_id, shipped_at FROM fasten_pg_test WHERE id = $1",
                &[&row.id],
            )
            .expect("query");
        assert_eq!(rows.len(), 1);
        let tid: Option<&str> = rows[0].get(0);
        assert_eq!(tid, Some("tenant-abc"));
        let sat: Option<&str> = rows[0].get(1);
        assert!(sat.is_some(), "shipped_at should be present");
    }

    #[test]
    fn test_pii_in_detail_flag() {
        let Some(dsn) = dsn() else { return };

        let store = PostgresStore::new(&dsn, "fasten_pg_test")
            .expect("PostgresStore::new");

        let mut row = make_row(&uniq("evt-pii-test"), "TEST_PII");
        row.pii_in_detail = true;

        crate::AuditStore::insert(&store, &row).expect("insert pii row");

        let mut guard = raw(&dsn);
        let rows = guard
            .query(
                "SELECT pii_in_detail FROM fasten_pg_test WHERE id = $1",
                &[&row.id],
            )
            .expect("query");
        assert_eq!(rows.len(), 1);
        let flag: i16 = rows[0].get(0);
        assert_eq!(flag, 1i16);
    }

    // Two stores on one table, one node, writing at the same time: seqs must
    // be exactly 1..N, with no duplicates or gaps, in one unbroken chain.
    #[test]
    fn test_two_stores_allocate_unique_seq() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_alloc_test";
        let a = std::sync::Arc::new(fresh_store(&dsn, table));
        let b = std::sync::Arc::new(PostgresStore::new(&dsn, table).expect("second store"));
        let node = uniq("node");
        const PER: usize = 25;

        // Both threads start inserting at once.
        let start = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = [a, b]
            .into_iter()
            .map(|store| {
                let node = node.clone();
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    for _ in 0..PER {
                        let mut row = make_row(&uniq("evt"), "TEST_ALLOC");
                        row.origin_id = row.id.clone();
                        row.monotonic_seq = 0;
                        row.source_node_id = node.clone();
                        crate::AuditStore::insert(&*store, &row).expect("insert");
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("writer thread");
        }

        let mut c = pg::Client::connect(&dsn, pg::NoTls).expect("connect");
        let rows = c
            .query(
                &format!(
                    "SELECT monotonic_seq, hash, prev_hash FROM {table}                      WHERE source_node_id = $1 ORDER BY monotonic_seq"
                ),
                &[&node],
            )
            .expect("query");
        let seqs: Vec<i64> = rows.iter().map(|r| r.get(0)).collect();
        assert_eq!(seqs, (1..=(2 * PER) as i64).collect::<Vec<_>>());
        let mut prev = "genesis".to_string();
        for r in &rows {
            assert_eq!(r.get::<_, &str>(2), prev);
            prev = r.get(1);
            assert_eq!(prev.len(), 64);
        }
        assert_verifies(&PostgresStore::new(&dsn, table).expect("reader"), &node, 2 * PER);
    }

    fn assert_verifies(store: &PostgresStore, node: &str, rows: usize) {
        let chain = store.chain_rows(node).expect("chain_rows");
        assert_eq!(chain.len(), rows);
        let result = crate::verify_chain(&chain);
        assert!(result.ok, "{result:?}");
    }

    fn emit_row(node: &str, code: &str) -> crate::Row {
        let mut row = make_row(&uniq("evt"), code);
        row.monotonic_seq = 0;
        row.source_node_id = node.into();
        // Numbers the hash must render as Python does.
        row.detail.insert("setpoint".into(), serde_json::json!(75.0));
        row.detail.insert("small".into(), serde_json::json!(1e-7));
        row.detail.insert("big".into(), serde_json::json!(u64::MAX));
        row
    }

    // Two engines on one node, one in raise mode and one draining a queue,
    // each with its own connection, write one unbroken chain.
    #[test]
    fn test_two_engines_write_one_chain() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_chain_engines";
        drop(fresh_store(&dsn, table));
        crate::register(
            "pg_chain".into(),
            [("PG_CHAIN_EVENT".to_string(), crate::Meta { domain: "pg_chain".into(), ..Default::default() })],
        )
        .expect("register");
        let node = uniq("node");
        const PER: usize = 40;

        let engines: Vec<_> = ["raise", "queue"]
            .into_iter()
            .map(|strategy| {
                let engine = crate::Engine::new();
                engine
                    .init(crate::Config {
                        service_id: format!("svc-chain-{strategy}"),
                        node_id: node.clone(),
                        audit_store: Some(std::sync::Arc::new(
                            PostgresStore::new(&dsn, table).expect("PostgresStore::new"),
                        )),
                        audit_store_failure_strategy: Some(strategy.into()),
                        ..Default::default()
                    })
                    .expect("init");
                std::sync::Arc::new(engine)
            })
            .collect();
        // Both engines start emitting at once.
        let start = std::sync::Arc::new(std::sync::Barrier::new(engines.len()));
        let handles: Vec<_> = engines
            .iter()
            .map(|engine| {
                let engine = engine.clone();
                let start = start.clone();
                std::thread::spawn(move || {
                    let mut detail = HashMap::new();
                    detail.insert("setpoint".to_string(), serde_json::json!(75.0));
                    start.wait();
                    (0..PER)
                        .map(|_| {
                            crate::EmitBuilder::new("PG_CHAIN_EVENT", "t")
                                .detail(detail.clone())
                                .submit_to(&engine)
                                .expect("submit")
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let emitted: Vec<Vec<crate::Row>> =
            handles.into_iter().map(|h| h.join().expect("emitter thread")).collect();
        for engine in &engines {
            assert!(engine.flush(std::time::Duration::from_secs(20)));
            engine.reset_for_tests();
        }

        let reader = PostgresStore::new(&dsn, table).expect("reader");
        let chain = reader.chain_rows(&node).expect("chain_rows");
        let seqs: Vec<u64> = chain.iter().map(|r| r.monotonic_seq).collect();
        assert_eq!(seqs, (1..=(2 * PER) as u64).collect::<Vec<_>>());
        let mut prev = "genesis";
        for r in &chain {
            assert_eq!(r.prev_hash, prev, "seq {}", r.monotonic_seq);
            prev = &r.hash;
        }
        let result = crate::verify_chain(&chain);
        assert!(result.ok, "{result:?}");

        // Raise mode returned each row as stored; queue mode as built.
        for row in &emitted[0] {
            let stored = chain.iter().find(|r| r.id == row.id).expect("stored");
            assert_eq!((row.monotonic_seq, &row.hash), (stored.monotonic_seq, &stored.hash));
        }
        assert!(emitted[1].iter().all(|r| r.monotonic_seq == 0 && r.hash.is_empty()));
        // Each stored row went to stdout twice, the sealed line second.
        let stdout = crate::engine::AUDIT_STDOUT.lock().unwrap();
        for row in emitted.iter().flatten() {
            let lines: Vec<_> = stdout.iter().filter(|l| l["id"] == row.id.as_str()).collect();
            assert_eq!(lines.len(), 2, "{}", row.id);
            assert_eq!(lines[0]["hash"], "");
            let stored = chain.iter().find(|r| r.id == row.id).expect("stored");
            assert_eq!(lines[1]["hash"], stored.hash.as_str());
        }
    }

    // A new store on the table picks the chain up from the stored tip.
    #[test]
    fn test_restart_continues_the_chain() {
        use crate::AuditStore;
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_chain_restart";
        let node = uniq("node");
        let store = fresh_store(&dsn, table);
        let mut last = String::new();
        for _ in 0..3 {
            last = store.allocate_and_insert_originated(&emit_row(&node, "TEST_CHAIN")).expect("insert").hash;
        }
        drop(store);
        let store = PostgresStore::new(&dsn, table).expect("reopen");
        let next = store.allocate_and_insert_originated(&emit_row(&node, "TEST_CHAIN")).expect("insert");
        assert_eq!((next.monotonic_seq, &next.prev_hash), (4, &last));
        for _ in 0..2 {
            store.insert(&emit_row(&node, "TEST_CHAIN")).expect("insert");
        }
        assert_verifies(&store, &node, 6);
    }

    // A retried row comes back as it was stored, not sealed again.
    #[test]
    fn test_retry_returns_the_stored_seal() {
        use crate::AuditStore;
        let Some(dsn) = dsn() else { return };
        let store = fresh_store(&dsn, "fasten_pg_chain_retry");
        let node = uniq("node");
        let row = emit_row(&node, "TEST_CHAIN");
        let first = store.allocate_and_insert_originated(&row).expect("insert");
        let again = store.allocate_and_insert_originated(&row).expect("retry");
        assert_eq!(first.canonical_form_id, "2");
        assert_eq!(
            (again.monotonic_seq, &again.prev_hash, &again.hash, &again.detail_salt, &again.detail_commitment),
            (1, &first.prev_hash, &first.hash, &first.detail_salt, &first.detail_commitment)
        );
        assert_verifies(&store, &node, 1);
    }

    // Another row under a stored id is refused, not handed that row's seal.
    #[test]
    fn test_a_different_row_at_a_stored_id_is_refused() {
        use crate::AuditStore;
        let Some(dsn) = dsn() else { return };
        let store = fresh_store(&dsn, "fasten_pg_chain_differs");
        let node = uniq("node");
        let row = emit_row(&node, "TEST_CHAIN");
        let first = store.allocate_and_insert_originated(&row).expect("insert");
        let other = crate::Row { target: "resource-43".into(), ..row.clone() };
        let err = store.allocate_and_insert_originated(&other).unwrap_err();
        assert!(matches!(&err, crate::Error::AuditStoreRejected(m) if m.contains("differs")), "{err:?}");

        // A row with its own seq: the same row again is returned as stored,
        // and the id at another seq is refused. Nothing is written twice.
        let own = crate::Row { monotonic_seq: 9, ..emit_row(&node, "TEST_CHAIN") };
        let stored = store.allocate_and_insert_originated(&own).expect("own seq");
        assert_eq!((stored.monotonic_seq, stored.hash.as_str()), (9, ""));
        let again = store.allocate_and_insert_originated(&own).expect("same row again");
        assert_eq!((again.monotonic_seq, again.hash.as_str()), (9, ""));
        let moved = crate::Row { monotonic_seq: 10, ..own.clone() };
        let err = store.allocate_and_insert_originated(&moved).unwrap_err();
        assert!(matches!(err, crate::Error::AuditStoreRejected(_)), "{err:?}");
        // The stored id is not a new row for seq 0 either: no seq is taken.
        let as_new = crate::Row { monotonic_seq: 0, target: "resource-44".into(), ..own };
        assert!(store.allocate_and_insert_originated(&as_new).is_err());

        let chain = store.chain_rows(&node).expect("chain_rows");
        assert_eq!(chain.iter().map(|r| r.monotonic_seq).collect::<Vec<_>>(), [1, 9]);
        assert_eq!(chain[0].hash, first.hash);
    }

    // A replicated row with a new id at a stored node and seq is refused,
    // with its own seq or through insert_sealed, and nothing is written. The
    // stored row again is accepted.
    #[test]
    fn test_a_different_row_at_a_taken_seq_is_refused() {
        use crate::AuditStore;
        let Some(dsn) = dsn() else { return };
        let store = fresh_store(&dsn, "fasten_pg_chain_seq_taken");
        let node = uniq("node");
        let first = store.allocate_and_insert_originated(&emit_row(&node, "TEST_CHAIN")).expect("insert");
        let other = crate::seal_row(GENESIS, &emit_row(&node, "TEST_CHAIN"), 1).expect("seal");
        let want = format!("row {}: seq 1 on node \"{node}\" is stored as row {}", other.id, first.id);
        let err = store.allocate_and_insert_originated(&other).unwrap_err();
        assert!(matches!(&err, crate::Error::AuditStoreRejected(m) if m.contains(&want)), "{err:?}");
        let as_chain = |r: &crate::Row| ChainRow::from_json(&serde_json::to_string(r).expect("json")).expect("row");
        let err = store.insert_sealed(&as_chain(&other), false).unwrap_err();
        assert!(matches!(&err, crate::Error::AuditStoreRejected(m) if m.contains(&want)), "{err:?}");

        let again = store.allocate_and_insert_originated(&first).expect("the stored row again");
        assert_eq!(again.hash, first.hash);
        store.insert_sealed(&as_chain(&first), false).expect("the stored row again");
        let chain = store.chain_rows(&node).expect("chain_rows");
        assert_eq!(chain.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), [first.id.as_str()]);
        let result = crate::verify_chain(&chain);
        assert!(result.ok && result.sealed_rows == 1, "{result:?}");
    }

    // A row sealed here must be one this node originated, as in the Python
    // and Go stores. The refused row takes no seq.
    #[test]
    fn test_rejects_foreign_origin() {
        use crate::AuditStore;
        let Some(dsn) = dsn() else { return };
        let store = fresh_store(&dsn, "fasten_pg_chain_origin");
        let node = uniq("node");
        store.insert(&emit_row(&node, "TEST_CHAIN")).expect("insert");
        let foreign = crate::Row { origin_id: "evt-somewhere-else".into(), ..emit_row(&node, "TEST_CHAIN") };
        let err = store.allocate_and_insert_originated(&foreign).unwrap_err();
        assert!(matches!(&err, crate::Error::AuditStoreRejected(m) if m.contains("origin_id == id")), "{err:?}");
        let next = store.allocate_and_insert_originated(&emit_row(&node, "TEST_CHAIN")).expect("insert");
        assert_eq!(next.monotonic_seq, 2);
        assert_verifies(&store, &node, 2);
    }

    /// The rows of a vector file, as another SDK sealed them.
    fn vector_rows(file: &str, label: Option<&str>) -> Vec<ChainRow> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec").join(file);
        let file = crate::Json::parse(&std::fs::read_to_string(path).expect("vector")).expect("json");
        let rows: Vec<crate::Json> = match file.get("cases") {
            Some(cases) => cases
                .as_array()
                .expect("cases")
                .iter()
                .filter(|c| label.is_none() || c.get("label").and_then(crate::Json::as_str) == label)
                .map(|c| c.get("row").expect("row").clone())
                .collect(),
            None => file.as_array().expect("rows").to_vec(),
        };
        rows.iter().map(|r| ChainRow::from_value(r).expect("row")).collect()
    }

    /// Insert vector rows with plain SQL, as the SDK that sealed them would:
    /// `detail` is the text in the file. `ts_cast` is "::timestamptz" for a
    /// Go-shaped table.
    fn sql_insert(c: &mut pg::Client, table: &str, ts_cast: &str, rows: &[ChainRow]) {
        let sql = format!(
            "INSERT INTO {table} (id, wire_version, origin_id, monotonic_seq, timestamp, code, action, \
             severity, service_id, source_node_id, tenant_id, actor, actor_kind, target, category, domain, \
             method, request_id, detail, prev_hash, hash, canonical_form_id, detail_salt, detail_commitment) \
             VALUES ($1, $2, $3, $4, $5::text{ts_cast}, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
             $17, $18, $19, $20, $21, $22, $23, $24)"
        );
        for r in rows {
            let seq = r.monotonic_seq as i64;
            let detail = r.detail.to_string();
            let salt = r.detail_salt.clone().unwrap_or_default();
            let commitment = r.detail_commitment.clone().unwrap_or_default();
            c.execute(
                sql.as_str(),
                &[
                    &r.id, &r.wire_version, &r.origin_id, &seq, &r.timestamp, &r.code, &r.action,
                    &r.severity, &r.service_id, &r.source_node_id, &r.tenant_id, &r.actor, &r.actor_kind,
                    &r.target, &r.category, &r.domain, &r.method, &r.request_id, &detail, &r.prev_hash,
                    &r.hash, &r.canonical_form_id, &salt, &commitment,
                ],
            )
            .expect("insert vector row");
        }
    }

    /// Go's rows on node-1 and a Python row with numeric detail, then a row
    /// of ours: it takes the next seq and links to the Go tip.
    fn assert_extends_other_sdks(dsn: &str, store: &PostgresStore, table: &str, ts_cast: &str) {
        use crate::AuditStore;
        let mut c = pg::Client::connect(dsn, pg::NoTls).expect("connect");
        let go = vector_rows("go-sealed-form2.json", None);
        assert_eq!(go.len(), 2);
        sql_insert(&mut c, table, ts_cast, &go);
        let mine = store.allocate_and_insert_originated(&emit_row("node-1", "TEST_XSDK")).expect("insert");
        assert_eq!((mine.monotonic_seq, &mine.prev_hash), (3, &go[1].hash));
        let chain = store.chain_rows("node-1").expect("chain_rows");
        assert_eq!(chain[..2], go[..]);
        let result = crate::verify_chain(&chain);
        assert!(result.ok && result.sealed_rows == 3, "{result:?}");

        // Python's row is sealed for node-1 seq 1 too, so it gets a table of
        // its own chain: delete ours and Go's, then extend Python's.
        c.batch_execute(&format!("DELETE FROM {table}")).expect("clear");
        let python = vector_rows("python-sealed-forms.json", Some("form2_numbers"));
        assert_eq!(python.len(), 1);
        assert!(python[0].detail.to_string().contains("12345678901234567890"));
        sql_insert(&mut c, table, ts_cast, &python);
        let mine = store.allocate_and_insert_originated(&emit_row("node-1", "TEST_XSDK")).expect("insert");
        assert_eq!((mine.monotonic_seq, &mine.prev_hash), (2, &python[0].hash));
        let chain = store.chain_rows("node-1").expect("chain_rows");
        assert_eq!(chain[0], python[0]);
        let result = crate::verify_chain(&chain);
        assert!(result.ok && result.sealed_rows == 2, "{result:?}");
    }

    #[test]
    fn test_extends_a_go_and_a_python_chain() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_xsdk_text";
        let store = fresh_store(&dsn, table);
        assert_extends_other_sdks(&dsn, &store, table, "");
    }

    #[test]
    fn test_extends_a_go_and_a_python_chain_in_a_go_shaped_table() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_xsdk_go";
        let mut c = pg::Client::connect(&dsn, pg::NoTls).expect("connect");
        create_go_table(&mut c, table);
        let store = PostgresStore::new(&dsn, table).expect("PostgresStore::new");
        assert_extends_other_sdks(&dsn, &store, table, "::timestamptz");
    }

    // Rows sealed elsewhere over numbers a `Row` cannot hold keep their
    // hashes through `insert_sealed`.
    #[test]
    fn test_insert_sealed_keeps_the_detail_text() {
        let Some(dsn) = dsn() else { return };
        let store = fresh_store(&dsn, "fasten_pg_chain_exact");
        let node = uniq("node");
        let mut rows: Vec<ChainRow> = Vec::new();
        for (i, detail) in [r#"{"n":123456789012345678901234567890}"#, r#"{"n":-0}"#].iter().enumerate() {
            let line = serde_json::to_string(&crate::Row { monotonic_seq: i as u64 + 1, ..emit_row(&node, "TEST_X") })
                .expect("row json");
            let mut unsealed = ChainRow::from_json(&line).expect("chain row");
            unsealed.detail = crate::Json::parse(detail).expect("detail");
            let prev = rows.last().map_or(GENESIS.to_string(), |r| r.hash.clone());
            rows.push(fasten_core::chain::seal(&prev, &unsealed).expect("seal"));
        }
        for r in &rows {
            store.insert_sealed(r, true).expect("insert_sealed");
            store.insert_sealed(r, true).expect("the same row again");
        }
        let stored = store.chain_rows(&node).expect("chain_rows");
        assert_eq!(stored, rows);
        let result = crate::verify_chain(&stored);
        assert!(result.ok && result.sealed_rows == 2, "{result:?}");

        let other = ChainRow { hash: "ab".repeat(32), ..rows[0].clone() };
        let err = store.insert_sealed(&other, false).unwrap_err();
        assert!(matches!(&err, crate::Error::AuditStoreRejected(m) if m.contains("differs")), "{err:?}");
        let unsealed = ChainRow { hash: String::new(), id: uniq("evt"), ..rows[0].clone() };
        let err = store.insert_sealed(&unsealed, false).unwrap_err();
        assert!(matches!(err, crate::Error::AuditStoreRejected(_)), "{err:?}");
    }

    // A negative seq or a column of another type is a read error that names
    // the row and the column, not a panic.
    #[test]
    fn test_unreadable_rows_are_read_errors() {
        use crate::AuditStore;
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_chain_unreadable";
        let store = fresh_store(&dsn, table);
        let node = uniq("node");
        let row = store.allocate_and_insert_originated(&emit_row(&node, "TEST_CHAIN")).expect("insert");
        let mut c = pg::Client::connect(&dsn, pg::NoTls).expect("connect");
        c.batch_execute(&format!("UPDATE {table} SET monotonic_seq = -5")).expect("update");
        let err = store.chain_rows(&node).unwrap_err();
        assert!(matches!(&err, crate::Error::AuditStoreRead(m) if m.contains("monotonic_seq -5 is negative")), "{err:?}");
        let err = store.chain_tips().unwrap_err();
        assert!(matches!(err, crate::Error::AuditStoreRead(_)), "{err:?}");
        // Nothing is sealed over a negative next seq.
        assert!(store.allocate_and_insert_originated(&emit_row(&node, "TEST_CHAIN")).is_err());

        c.batch_execute(&format!(
            "UPDATE {table} SET monotonic_seq = 1; ALTER TABLE {table} ALTER COLUMN severity DROP DEFAULT, \
             ALTER COLUMN severity TYPE INT USING 1"
        ))
        .expect("alter");
        let err = store.chain_rows(&node).unwrap_err();
        let want = format!("row {}: column severity", row.id);
        assert!(matches!(&err, crate::Error::AuditStoreRead(m) if m.contains(&want)), "{err:?}");
    }

    // A changed field, a changed detail and a removed row each break the
    // chain at the row they touch.
    #[test]
    fn test_tampering_is_detected() {
        use crate::AuditStore;
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_chain_tamper";
        for (change, seq, reason) in [
            ("UPDATE {t} SET actor = 'mallory' WHERE monotonic_seq = 2", 2, "hash mismatch"),
            ("UPDATE {t} SET detail = '{\"key\":\"other\"}' WHERE monotonic_seq = 3", 3, "commitment"),
            ("DELETE FROM {t} WHERE monotonic_seq = 2", 3, "prev_hash does not match"),
        ] {
            let store = fresh_store(&dsn, table);
            let node = uniq("node");
            for _ in 0..4 {
                store.insert(&emit_row(&node, "TEST_CHAIN")).expect("insert");
            }
            assert_verifies(&store, &node, 4);
            pg::Client::connect(&dsn, pg::NoTls).expect("connect").batch_execute(&change.replace("{t}", table)).expect("tamper");
            let result = crate::verify_chain(&store.chain_rows(&node).expect("chain_rows"));
            assert_eq!((result.ok, result.first_break_at), (false, Some(seq)), "{change}");
            assert!(result.reason.as_deref().unwrap_or("").contains(reason), "{change}: {result:?}");
        }
    }

    // Checkpoints of each node's tip show rows cut off the end of a chain,
    // which the chain alone does not.
    #[test]
    fn test_checkpoints_catch_a_cut_tail() {
        use crate::checkpoints::{
            load_checkpoints, publish_checkpoints, verify_chain_with_checkpoints, CheckpointOptions,
            FileCheckpointSink,
        };
        use crate::AuditStore;
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_checkpoints";
        let store = fresh_store(&dsn, table);
        let (a, b) = (uniq("node-a"), uniq("node-b"));
        for _ in 0..5 {
            store.insert(&emit_row(&a, "TEST_CHAIN")).expect("insert");
        }
        let mut tip_b = String::new();
        for _ in 0..3 {
            tip_b = store.allocate_and_insert_originated(&emit_row(&b, "TEST_CHAIN")).expect("insert").hash;
        }
        let tips: Vec<(String, u64, String)> = store
            .chain_tips()
            .expect("chain_tips")
            .into_iter()
            .map(|t| (t.source_node_id, t.monotonic_seq, t.hash))
            .collect();
        assert_eq!(tips.len(), 2);
        assert_eq!((tips[0].0.as_str(), tips[0].1), (a.as_str(), 5));
        assert_eq!(tips[1], (b.clone(), 3, tip_b));

        let file = std::env::temp_dir().join(format!("{}.jsonl", uniq("fasten-pg-checkpoints")));
        let published = publish_checkpoints(&store, &FileCheckpointSink::new(&file)).expect("publish");
        let checkpoints = load_checkpoints(&file).expect("load");
        let _ = std::fs::remove_file(&file);
        assert_eq!(checkpoints, published);
        let whole = CheckpointOptions::default();
        let rows = store.all_chain_rows().expect("all_chain_rows");
        assert_eq!(rows.len(), 8);
        let result = verify_chain_with_checkpoints(&rows, &checkpoints, whole);
        assert!(result.ok, "{result:?}");

        raw(&dsn)
            .execute(&format!("DELETE FROM {table} WHERE source_node_id = $1 AND monotonic_seq > 3"), &[&a])
            .expect("cut");
        let rows = store.all_chain_rows().expect("all_chain_rows");
        assert!(crate::verify_chain(&rows).ok);
        let result = verify_chain_with_checkpoints(&rows, &checkpoints, whole);
        assert_eq!(result.first_break_at, Some(4));
        assert_eq!(
            result.reason,
            Some(format!("node '{a}': chain ends at seq 3 before checkpoint at seq 5"))
        );
        // One node's rows are a partial verify.
        let partial = CheckpointOptions::partial();
        assert!(verify_chain_with_checkpoints(&store.chain_rows(&b).expect("chain_rows"), &checkpoints, partial).ok);
    }

    // Rows an older Rust store wrote unsealed stay below the chain: the
    // first sealed row links to "genesis" and the node verifies.
    #[test]
    fn test_chain_starts_above_unsealed_rows() {
        use crate::AuditStore;
        let Some(dsn) = dsn() else { return };
        let store = fresh_store(&dsn, "fasten_pg_chain_legacy");
        let node = uniq("node");
        for seq in 1..=2 {
            let mut old = emit_row(&node, "TEST_CHAIN");
            old.monotonic_seq = seq;
            store.insert(&old).expect("insert unsealed");
        }
        let first = store.allocate_and_insert_originated(&emit_row(&node, "TEST_CHAIN")).expect("insert");
        assert_eq!((first.monotonic_seq, first.prev_hash.as_str()), (3, "genesis"));
        store.insert(&emit_row(&node, "TEST_CHAIN")).expect("insert");
        assert_verifies(&store, &node, 4);
    }

    // A retried insert of a row that already landed takes no new seq.
    #[test]
    fn test_retry_does_not_burn_seq() {
        let Some(dsn) = dsn() else { return };
        let store = PostgresStore::new(&dsn, "fasten_pg_test").expect("PostgresStore::new");
        let node = uniq("node");
        let mut first = make_row(&uniq("evt"), "TEST_RETRY");
        first.monotonic_seq = 0;
        first.source_node_id = node.clone();
        crate::AuditStore::insert(&store, &first).expect("insert");
        crate::AuditStore::insert(&store, &first).expect("retry");
        let mut second = make_row(&uniq("evt"), "TEST_RETRY");
        second.monotonic_seq = 0;
        second.source_node_id = node.clone();
        crate::AuditStore::insert(&store, &second).expect("insert second");

        let rows = raw(&dsn)
            .query(
                "SELECT monotonic_seq FROM fasten_pg_test WHERE source_node_id = $1                  ORDER BY monotonic_seq",
                &[&node],
            )
            .expect("query");
        let seqs: Vec<i64> = rows.iter().map(|r| r.get(0)).collect();
        assert_eq!(seqs, vec![1, 2]);
    }

    // Timestamps are written in the canonical form the other SDKs write.
    #[test]
    fn test_canonical_timestamp() {
        let Some(dsn) = dsn() else { return };
        let store = PostgresStore::new(&dsn, "fasten_pg_test").expect("PostgresStore::new");
        let mut row = make_row(&uniq("evt"), "TEST_TS");
        row.timestamp = "2026-01-02T03:04:05Z".parse().unwrap();
        row.shipped_at = Some("2026-01-02T03:04:06.5Z".parse().unwrap());
        crate::AuditStore::insert(&store, &row).expect("insert");
        let r = raw(&dsn)
            .query_one(
                "SELECT timestamp, shipped_at FROM fasten_pg_test WHERE id = $1",
                &[&row.id],
            )
            .expect("query");
        assert_eq!(r.get::<_, &str>(0), "2026-01-02T03:04:05.000000Z");
        assert_eq!(r.get::<_, Option<&str>>(1), Some("2026-01-02T03:04:06.500000Z"));
    }

    fn create_go_table(c: &mut pg::Client, table: &str) {
        c.batch_execute(&format!(
            "DROP TABLE IF EXISTS {table};
             CREATE TABLE {table} (
                id TEXT PRIMARY KEY, origin_id TEXT NOT NULL, monotonic_seq BIGINT NOT NULL,
                timestamp TIMESTAMPTZ NOT NULL, code TEXT NOT NULL, action TEXT NOT NULL,
                severity TEXT NOT NULL, service_id TEXT NOT NULL, source_node_id TEXT NOT NULL,
                tenant_id TEXT, actor TEXT NOT NULL, actor_kind TEXT NOT NULL,
                target TEXT NOT NULL, category TEXT NOT NULL, domain TEXT NOT NULL,
                method TEXT NOT NULL, request_id TEXT NOT NULL, detail TEXT NOT NULL,
                pii_in_detail SMALLINT NOT NULL DEFAULT 0, shipped_at TIMESTAMPTZ,
                wire_version TEXT NOT NULL DEFAULT '1', hash TEXT NOT NULL DEFAULT '',
                prev_hash TEXT NOT NULL DEFAULT '', canonical_form_id TEXT NOT NULL DEFAULT '1',
                detail_salt TEXT NOT NULL DEFAULT '', detail_commitment TEXT NOT NULL DEFAULT '')"
        ))
        .expect("create go table");
    }

    // Rows go into a Go-shaped table: TIMESTAMPTZ timestamps, NOT NULL salt.
    #[test]
    fn test_insert_into_go_shaped_table() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_go_shape";
        let mut c = pg::Client::connect(&dsn, pg::NoTls).expect("connect");
        create_go_table(&mut c, table);
        let store = PostgresStore::new(&dsn, table).expect("PostgresStore::new");
        let mut row = make_row(&uniq("evt"), "TEST_GO");
        row.monotonic_seq = 0;
        row.shipped_at = Some(chrono::Utc::now());
        crate::AuditStore::insert(&store, &row).expect("insert");
        assert_verifies(&store, &row.source_node_id, 1);
        let codes = vec!["TEST_GO".to_string()];
        let later = chrono::Utc::now() + chrono::Duration::hours(1);
        let found = crate::AuditStore::list_redaction_candidates(&store, later, &codes)
            .expect("candidates");
        assert_eq!(found.len(), 1);
        crate::AuditStore::redact_rows(&store, &[row.id.clone()]).expect("redact");
        let r = c
            .query_one(
                &format!("SELECT monotonic_seq, detail, detail_salt FROM {table} WHERE id = $1"),
                &[&row.id],
            )
            .expect("query");
        assert_eq!(r.get::<_, i64>(0), 1);
        assert_eq!(r.get::<_, &str>(1), "null");
        assert_eq!(r.get::<_, &str>(2), "");
        assert_verifies(&store, &row.source_node_id, 1);
    }

    // A mixed-case name folds to lowercase, so the TIMESTAMPTZ cast still applies.
    #[test]
    fn test_insert_into_mixed_case_go_table() {
        let Some(dsn) = dsn() else { return };
        let table = "Fasten_Go_Mixed";
        let mut c = pg::Client::connect(&dsn, pg::NoTls).expect("connect");
        create_go_table(&mut c, table);
        let store = PostgresStore::new(&dsn, table).expect("PostgresStore::new");
        let mut row = make_row(&uniq("evt"), "TEST_GO_MIXED");
        row.monotonic_seq = 0;
        row.shipped_at = Some(chrono::Utc::now());
        crate::AuditStore::insert(&store, &row).expect("insert");
        let n: i64 = c
            .query_one(&format!("SELECT count(*) FROM {table} WHERE id = $1"), &[&row.id])
            .expect("query")
            .get(0);
        assert_eq!(n, 1);
    }

    #[test]
    fn test_node_seq_index_created() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_seq_index";
        let _store = fresh_store(&dsn, table);
        let mut c = pg::Client::connect(&dsn, pg::NoTls).expect("connect");
        let r = c
            .query_one(
                "SELECT indexdef FROM pg_indexes WHERE tablename = $1 AND indexname = $2",
                &[&table, &format!("uq_{table}_node_seq")],
            )
            .expect("index exists");
        let def: &str = r.get(0);
        assert!(def.contains("(source_node_id, monotonic_seq)"), "{def}");
        // A new table enforces one row per node and seq.
        assert!(def.contains("UNIQUE"), "{def}");
    }

    #[test]
    fn test_node_seq_index_created_for_long_table_name() {
        let Some(dsn) = dsn() else { return };
        let table = format!("fasten_pg_long_{}", "x".repeat(45));
        assert_eq!(table.len(), 60);
        let _store = fresh_store(&dsn, &table);
        let mut c = pg::Client::connect(&dsn, pg::NoTls).expect("connect");
        let defs: Vec<String> = c
            .query("SELECT indexdef FROM pg_indexes WHERE tablename = $1", &[&table])
            .expect("indexes")
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert!(
            defs.iter().any(|d| d.contains("(source_node_id, monotonic_seq)")),
            "{defs:?}"
        );
        // The primary key, the node/seq constraint and the six spec indexes.
        assert_eq!(defs.len(), 8, "{defs:?}");
    }

    #[test]
    fn test_redact_expired() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_redact_test";
        let store = std::sync::Arc::new(fresh_store(&dsn, table));

        crate::register(
            "pg_redact".into(),
            [
                (
                    "PG_REDACT_PII".to_string(),
                    crate::Meta {
                        domain: "pg_redact".into(),
                        severity: crate::Severity::Info,
                        pii_in_detail: true,
                        ..Default::default()
                    },
                ),
                (
                    "PG_REDACT_PLAIN".to_string(),
                    crate::Meta {
                        domain: "pg_redact".into(),
                        severity: crate::Severity::Info,
                        retention_class: crate::RetentionClass::Long,
                        ..Default::default()
                    },
                ),
            ],
        )
        .expect("register");

        let node = uniq("node");
        let old = chrono::Utc::now() - chrono::Duration::days(40);
        let mut pii = make_row(&uniq("evt"), "PG_REDACT_PII");
        let mut plain = make_row(&uniq("evt"), "PG_REDACT_PLAIN");
        for r in [&mut pii, &mut plain] {
            r.monotonic_seq = 0;
            r.source_node_id = node.clone();
            r.timestamp = old;
            crate::AuditStore::insert(&*store, r).expect("insert");
        }
        // A sealed form-"1" row: its detail is in the hash, so it stays.
        let sealed_id = uniq("evt");
        raw(&dsn)
            .execute(
                &format!(
                    "INSERT INTO {table} (id, origin_id, monotonic_seq, timestamp, code,                      source_node_id, detail, prev_hash, hash, canonical_form_id)                      VALUES ($1, $1, 99, '2020-01-01T00:00:00.000000Z', 'PG_REDACT_PII',                      'other-node', '{{\"email\":\"a@b.c\"}}', 'genesis', 'abc123', '1')"
                ),
                &[&sealed_id],
            )
            .expect("insert sealed");

        let engine = crate::Engine::new();
        engine
            .init(crate::Config {
                service_id: "svc-redact".into(),
                node_id: node.clone(),
                audit_store: Some(store.clone()),
                audit_store_failure_strategy: Some("raise".into()),
                ..Default::default()
            })
            .expect("init");
        let cutoff = chrono::Utc::now() - chrono::Duration::days(30);
        let redacted = engine.redact_expired(cutoff, "pii-30d").expect("redact_expired");
        assert_eq!(redacted, vec![pii.id.clone()]);

        let mut c = pg::Client::connect(&dsn, pg::NoTls).expect("connect");
        let detail_of = |c: &mut pg::Client, id: &str| -> String {
            c.query_one(&format!("SELECT detail FROM {table} WHERE id = $1"), &[&id])
                .expect("query")
                .get(0)
        };
        assert_eq!(detail_of(&mut c, &pii.id), "null");
        assert_eq!(detail_of(&mut c, &plain.id), r#"{"key":"value"}"#);
        assert_eq!(detail_of(&mut c, &sealed_id), r#"{"email":"a@b.c"}"#);

        let events = c
            .query(
                &format!(
                    "SELECT target, detail, monotonic_seq FROM {table} WHERE code = $1"
                ),
                &[&crate::AUDIT_ROW_REDACTED],
            )
            .expect("query events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].get::<_, &str>(0), pii.id);
        let detail: serde_json::Value =
            serde_json::from_str(events[0].get::<_, &str>(1)).expect("detail json");
        assert_eq!(detail["redacted_id"], serde_json::json!(pii.id));
        assert_eq!(detail["redacted_seq"], serde_json::json!(1));
        assert_eq!(detail["reason"], serde_json::json!("pii-30d"));
        assert_eq!(events[0].get::<_, i64>(2), 3);

        // Nothing left to do on a second pass.
        assert!(engine.redact_expired(cutoff, "pii-30d").expect("again").is_empty());
        // The redacted row kept its hash, lost its salt, and the node's
        // chain, redaction record included, still verifies.
        let chain = store.chain_rows(&node).expect("chain_rows");
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].detail, crate::Json::Null);
        assert_eq!(chain[0].detail_salt, None);
        assert_eq!(chain[2].code, crate::AUDIT_ROW_REDACTED);
        let result = crate::verify_chain(&chain);
        assert!(result.ok, "{result:?}");
        let salt: String = c
            .query_one(&format!("SELECT detail_salt FROM {table} WHERE id = $1"), &[&pii.id])
            .expect("query")
            .get(0);
        assert_eq!(salt, "");
        engine.reset_for_tests();
    }

    // A sealed form-"1" PII row past the cutoff is left alone and reported.
    #[test]
    fn test_redact_reports_sealed_form1() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_redact_form1";
        let store = std::sync::Arc::new(fresh_store(&dsn, table));
        crate::register(
            "pg_form1".into(),
            [(
                "PG_FORM1_PII".to_string(),
                crate::Meta {
                    domain: "pg_form1".into(),
                    severity: crate::Severity::Info,
                    pii_in_detail: true,
                    ..Default::default()
                },
            )],
        )
        .expect("register");
        let sealed_id = uniq("evt");
        raw(&dsn)
            .execute(
                &format!(
                    "INSERT INTO {table} (id, origin_id, monotonic_seq, timestamp, code, \
                     source_node_id, detail, prev_hash, hash, canonical_form_id) \
                     VALUES ($1, $1, 1, '2020-01-01T00:00:00.000000Z', 'PG_FORM1_PII', \
                     'node-f1', '{{\"email\":\"a@b.c\"}}', 'genesis', 'abc123', '1')"
                ),
                &[&sealed_id],
            )
            .expect("insert sealed");

        let engine = crate::Engine::new();
        engine
            .init(crate::Config {
                service_id: "svc-redact-form1".into(),
                node_id: "node-f1".into(),
                audit_store: Some(store.clone()),
                audit_store_failure_strategy: Some("raise".into()),
                ..Default::default()
            })
            .expect("init");
        let cutoff = chrono::Utc::now() - chrono::Duration::days(30);
        let redacted = engine.redact_expired(cutoff, "pii-30d").expect("redact_expired");
        assert!(redacted.is_empty());

        let mut c = pg::Client::connect(&dsn, pg::NoTls).expect("connect");
        let detail: String = c
            .query_one(&format!("SELECT detail FROM {table} WHERE id = $1"), &[&sealed_id])
            .expect("query")
            .get(0);
        assert_eq!(detail, r#"{"email":"a@b.c"}"#);

        let lines: Vec<serde_json::Value> = crate::engine::SYS_CAPTURE
            .lock()
            .unwrap()
            .iter()
            .filter(|v| {
                v["service_id"] == "svc-redact-form1"
                    && v["event"] == "pii_redaction_skipped_legacy_form"
            })
            .cloned()
            .collect();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["level"], "warn");
        assert_eq!(lines[0]["rows"], 1);
        engine.reset_for_tests();
    }

    // Only the rows the UPDATE matched come back.
    #[test]
    fn test_redact_rows_skips_sealed_form1_rows() {
        use crate::AuditStore;
        let Some(dsn) = dsn() else { return };
        let table = "fasten_pg_redact_rows_ids";
        let store = fresh_store(&dsn, table);
        let unsealed = uniq("evt");
        store.insert(&make_row(&unsealed, "PG_RR")).expect("insert");
        let sealed = uniq("evt");
        raw(&dsn)
            .execute(
                &format!(
                    "INSERT INTO {table} (id, origin_id, monotonic_seq, timestamp, code, \
                     source_node_id, detail, prev_hash, hash, canonical_form_id) \
                     VALUES ($1, $1, 2, '2020-01-01T00:00:00.000000Z', 'PG_RR', \
                     'node-1', '{{}}', 'genesis', 'abc123', '1')"
                ),
                &[&sealed],
            )
            .expect("insert sealed");
        let ids = vec![unsealed.clone(), sealed.clone(), uniq("missing")];
        // The ids come back as given; only rows not sealed under form "1"
        // are redacted.
        assert_eq!(store.redact_rows(&ids).expect("redact_rows"), ids);
        let detail = |id: &str| -> String {
            raw(&dsn).query_one(&format!("SELECT detail FROM {table} WHERE id = $1") as &str, &[&id]).unwrap().get(0)
        };
        assert_eq!(detail(&unsealed), "null");
        assert_eq!(detail(&sealed), "{}");
    }

    #[test]
    fn test_invalid_table_name_returns_error() {
        // Validation runs before connecting, so no DSN is needed.
        let result = PostgresStore::new("host=localhost user=test", "bad-name!");
        assert!(
            result.is_err(),
            "expected error for invalid table name, got Ok"
        );
    }

    #[test]
    fn test_connection_error_maps_to_audit_store_error() {
        let result =
            PostgresStore::new("host=127.0.0.1 port=1 user=nobody dbname=nobody", "audit");
        assert!(result.is_err(), "expected error for unreachable host");
    }

    /// A store on its own table whose connection is named after the table,
    /// and a row sealed on a node of its own.
    fn named_store(dsn: &str) -> (std::sync::Arc<PostgresStore>, String, crate::pg_test_support::DropTable) {
        let table = crate::pg_test_support::table("readback");
        let sep = if dsn.contains('?') { '&' } else { '?' };
        let store = PostgresStore::new(&format!("{dsn}{sep}application_name={table}"), table.clone()).unwrap();
        (std::sync::Arc::new(store), table.clone(), crate::pg_test_support::DropTable(dsn.to_string(), table))
    }

    fn sealed(id: &str, node: &str, target: &str) -> ChainRow {
        let mut r = make_row(id, "READBACK");
        r.source_node_id = node.into();
        r.target = target.into();
        let core = crate::engine::sdk_row_to_core(&r);
        fasten_core::chain::seal(GENESIS, &ChainRow::from(&core)).unwrap()
    }
}
