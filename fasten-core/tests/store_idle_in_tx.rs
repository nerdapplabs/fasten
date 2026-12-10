//! A Postgres store's reads end their transaction, on success and on error.
//!
//! A read left idle in transaction holds `ACCESS SHARE` on the audit table.
//! Another process's store open runs `ALTER TABLE ... ADD COLUMN IF NOT
//! EXISTS`, which needs `ACCESS EXCLUSIVE` even as a no-op, and would wait on
//! that lock without end. A failed read left in an aborted transaction holds
//! the same lock and cannot be reused.
//!
//! Needs `FASTEN_TEST_POSTGRES_DSN`; without it the tests return early,
//! unless `FASTEN_REQUIRE_POSTGRES=1`, which makes them fail.

#![cfg(feature = "postgres")]

use fasten_core::error::Error;
use fasten_core::store::{AuditQuery, AuditSearch, Filter};
use fasten_core::{PostgresStore, Row, Store};

fn dsn() -> Option<String> {
    let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty());
    assert!(
        dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
        "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
    );
    dsn
}

fn row(id: &str) -> Row {
    Row {
        wire_version: "1".into(),
        id: id.into(),
        origin_id: id.into(),
        timestamp: "2026-01-01T00:00:00.000000Z".into(),
        code: "IDLE".into(),
        action: "a".into(),
        severity: "info".into(),
        service_id: "svc".into(),
        source_node_id: "node-i".into(),
        actor: "u".into(),
        actor_kind: "user".into(),
        target: "t".into(),
        category: "c".into(),
        domain: "d".into(),
        method: "sdk".into(),
        request_id: "r".into(),
        detail: serde_json::json!({"k": "v"}),
        ..Default::default()
    }
}

/// A store on a fresh table over one connection named `app`, and an admin
/// client that drops the table at the end.
struct Fixture {
    store: PostgresStore,
    admin: pg::Client,
    table: String,
    app: String,
}

impl Fixture {
    fn new(dsn: &str, tag: &str) -> Self {
        let table = format!("fasten_idletx_{tag}_{}", std::process::id());
        let app = table.clone();
        let mut admin = fasten_core::store::postgres::connect_client(dsn).unwrap();
        admin.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
        let sep = if dsn.contains('?') { '&' } else { '?' };
        let store = PostgresStore::connect_pooled(&format!("{dsn}{sep}application_name={app}"), &table, 1).unwrap();
        Self { store, admin, table, app }
    }

    /// The state of the store's connection, as `pg_stat_activity` has it.
    fn states(&mut self) -> Vec<String> {
        self.admin
            .query("SELECT state FROM pg_stat_activity WHERE application_name = $1", &[&self.app])
            .unwrap()
            .iter()
            .map(|r| r.get::<_, Option<String>>(0).unwrap_or_default())
            .collect()
    }

    /// Fails unless the store's connection is idle and the no-op migration
    /// a store open runs gets its lock at once.
    fn released(&mut self, after: &str) {
        let states = self.states();
        assert!(states.iter().all(|s| s == "idle"), "after {after}: connection state {states:?}");
        self.admin
            .batch_execute(&format!(
                "BEGIN; SET LOCAL lock_timeout = '3s'; ALTER TABLE {} ADD COLUMN IF NOT EXISTS probe_col text; ROLLBACK",
                self.table
            ))
            .unwrap_or_else(|e| panic!("after {after}: the migration waited on the store's lock: {e}"));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.admin.batch_execute(&format!("DROP TABLE IF EXISTS {}", self.table));
    }
}

#[test]
fn reads_leave_the_connection_idle() {
    let Some(dsn) = dsn() else { return };
    let mut f = Fixture::new(&dsn, "ok");
    f.store.insert(&row("i-1")).unwrap();
    f.store.insert(&row("i-2")).unwrap();
    f.released("insert");

    f.store.max_monotonic_seq().unwrap();
    f.released("max_monotonic_seq");
    f.store.query(&Filter { limit: 1, ..Default::default() }).unwrap();
    f.released("query");
    f.store.count(&Filter::default()).unwrap();
    f.released("count");
    f.store.read_rows(&AuditQuery::default()).unwrap();
    f.released("read_rows");
    f.store.count_rows(&AuditQuery::default()).unwrap();
    f.released("count_rows");
    f.store.search_rows(&AuditSearch { q: "v".into(), since: "2020-01-01T00:00:00Z".into(), ..Default::default() }).unwrap();
    f.released("search_rows");
    f.store.chain_rows(&Filter::default()).unwrap();
    f.released("chain_rows");
    f.store.chain_tail("node-i", 10).unwrap();
    f.released("chain_tail");
    f.store.chain_tips().unwrap();
    f.released("chain_tips");
    f.store.list_unshipped(0).unwrap();
    f.released("list_unshipped");
    f.store.chain_pages("node-i", 1, &mut |_| Ok(())).unwrap();
    f.released("chain_pages");
}

#[test]
fn failed_reads_leave_the_connection_idle_and_usable() {
    let Some(dsn) = dsn() else { return };
    let mut f = Fixture::new(&dsn, "err");
    f.store.insert(&row("i-1")).unwrap();
    f.store.insert(&row("i-2")).unwrap();

    // A page visitor that fails ends chain_pages' snapshot transaction.
    let err = f.store.chain_pages("node-i", 1, &mut |_| Err(Error::Store("visit".into()))).unwrap_err();
    assert!(matches!(err, Error::Store(_)), "{err:?}");
    f.released("a failed page visit");

    // A read the server refuses: the column it reads is gone.
    let table = f.table.clone();
    f.admin.batch_execute(&format!("ALTER TABLE {table} RENAME COLUMN target TO target_gone")).unwrap();
    assert!(f.store.query(&Filter::default()).is_err());
    assert!(f.store.chain_pages("node-i", 1, &mut |_| Ok(())).is_err());
    f.released("a refused read");
    f.admin.batch_execute(&format!("ALTER TABLE {table} RENAME COLUMN target_gone TO target")).unwrap();
    assert_eq!(f.store.max_monotonic_seq().unwrap(), 2, "the connection is still usable");
    assert_eq!(f.store.query(&Filter::default()).unwrap().len(), 2);
}
