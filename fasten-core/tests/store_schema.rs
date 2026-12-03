//! The tables fasten-core creates follow spec/store-schema.json, and a
//! table another SDK created gains what it lacks when opened.
//!
//! The Postgres tests need `FASTEN_TEST_POSTGRES_DSN`; without it they
//! return early, unless `FASTEN_REQUIRE_POSTGRES=1`, which makes them fail.

#![cfg(feature = "sqlite")]

use fasten_core::{Row, SqliteStore, Store};

/// The index names spec/store-schema.json declares for an audit table.
const AUDIT_INDEXES: [&str; 6] = ["req", "code", "ts", "svc", "unshipped", "pii"];

fn row(id: &str) -> Row {
    Row {
        wire_version: "1".into(),
        id: id.into(),
        origin_id: id.into(),
        timestamp: "2026-01-01T00:00:00.000000Z".into(),
        code: "SCHEMA".into(),
        action: "a".into(),
        severity: "info".into(),
        service_id: "svc".into(),
        source_node_id: "n".into(),
        actor: "u".into(),
        actor_kind: "user".into(),
        target: "t".into(),
        category: "c".into(),
        domain: "d".into(),
        method: "sdk".into(),
        request_id: "r".into(),
        detail: serde_json::json!({}),
        ..Default::default()
    }
}

fn sqlite_indexes(path: &str, table: &str) -> Vec<(String, String)> {
    let c = rusqlite::Connection::open(path).unwrap();
    let mut stmt = c.prepare("SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type = 'index' AND tbl_name = ?1").unwrap();
    stmt.query_map([table], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap()
}

fn temp_db(name: &str) -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("fasten-schema-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.db").to_str().unwrap().to_string();
    (dir, path)
}

#[test]
fn a_new_sqlite_table_has_every_spec_index() {
    let (dir, path) = temp_db("new");
    let store = SqliteStore::open(&path, "audit_log", true).unwrap();
    store.insert(&row("e-1")).unwrap();
    let indexes = sqlite_indexes(&path, "audit_log");
    for suffix in AUDIT_INDEXES {
        assert!(indexes.iter().any(|(n, _)| n == &format!("idx_audit_log_{suffix}")), "{suffix}: {indexes:?}");
    }
    let unshipped = &indexes.iter().find(|(n, _)| n == "idx_audit_log_unshipped").unwrap().1;
    assert!(unshipped.ends_with("WHERE shipped_at IS NULL"), "{unshipped}");
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

/// Python's SQLite table (python/fasten/store/sqlite.py) has no
/// wire_version, pii_in_detail or pii index; opening it adds them.
#[test]
fn a_python_sqlite_table_gains_what_it_lacks() {
    let (dir, path) = temp_db("py");
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute_batch(
        "CREATE TABLE audit_log (
            id TEXT PRIMARY KEY, origin_id TEXT NOT NULL, monotonic_seq INTEGER NOT NULL, timestamp TEXT NOT NULL,
            code TEXT NOT NULL, action TEXT NOT NULL, severity TEXT NOT NULL, service_id TEXT NOT NULL,
            source_node_id TEXT NOT NULL, tenant_id TEXT, actor TEXT NOT NULL, actor_kind TEXT NOT NULL,
            target TEXT NOT NULL, category TEXT NOT NULL, domain TEXT NOT NULL, method TEXT NOT NULL,
            request_id TEXT NOT NULL, detail TEXT NOT NULL, shipped_at TEXT,
            prev_hash TEXT NOT NULL DEFAULT 'genesis', hash TEXT NOT NULL DEFAULT '',
            canonical_form_id TEXT NOT NULL DEFAULT '1', detail_salt TEXT, detail_commitment TEXT);
         CREATE INDEX idx_audit_log_req ON audit_log(request_id);
         CREATE INDEX idx_audit_log_unshipped ON audit_log(shipped_at) WHERE shipped_at IS NULL;",
    )
    .unwrap();
    drop(c);
    let store = SqliteStore::open(&path, "audit_log", true).unwrap();
    store.insert(&row("e-1")).unwrap();
    let indexes = sqlite_indexes(&path, "audit_log");
    assert!(indexes.iter().any(|(n, _)| n == "idx_audit_log_pii"), "{indexes:?}");
    let c = rusqlite::Connection::open(&path).unwrap();
    let cols: Vec<String> =
        c.prepare("SELECT name FROM pragma_table_info('audit_log')").unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    assert!(cols.contains(&"wire_version".to_string()) && cols.contains(&"pii_in_detail".to_string()), "{cols:?}");
    drop((store, c));
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(feature = "postgres")]
mod postgres {
    use super::*;
    use fasten_core::store::postgres::connect_client;
    use fasten_core::PostgresStore;

    fn dsn() -> Option<String> {
        let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty());
        assert!(
            dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
            "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
        );
        dsn
    }

    fn indexes(c: &mut pg::Client, table: &str) -> Vec<(String, String)> {
        c.query("SELECT indexname::text, indexdef FROM pg_indexes WHERE tablename = $1", &[&table])
            .unwrap()
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect()
    }

    #[test]
    fn a_new_postgres_table_has_every_spec_index() {
        let Some(dsn) = dsn() else { return };
        let table = format!("schema_new_{}", std::process::id());
        let mut c = connect_client(&dsn).unwrap();
        c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
        let store = PostgresStore::connect(&dsn, &table).unwrap();
        store.insert(&row("e-1")).unwrap();
        let got = indexes(&mut c, &table);
        for suffix in AUDIT_INDEXES {
            assert!(got.iter().any(|(n, _)| n == &format!("idx_{table}_{suffix}")), "{suffix}: {got:?}");
        }
        assert!(got.iter().any(|(n, _)| n == &format!("uq_{table}_node_seq")), "{got:?}");
        let pii = &got.iter().find(|(n, _)| n.ends_with("_pii")).unwrap().1;
        assert!(pii.contains("WHERE (pii_in_detail = 1)"), "{pii}");
        c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
    }

    /// A long table name: every index and constraint fits Postgres's 63
    /// bytes under a name of its own, so none is cut short into another.
    #[test]
    fn a_long_table_name_gets_every_index() {
        let Some(dsn) = dsn() else { return };
        let table = format!("schema_long_{}", "x".repeat(48));
        assert_eq!(table.len(), 60);
        let mut c = connect_client(&dsn).unwrap();
        c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
        let store = PostgresStore::connect(&dsn, &table).unwrap();
        store.insert(&row("e-1")).unwrap();
        let got = indexes(&mut c, &table);
        // Primary key, the node/seq constraint, and the six spec indexes.
        assert_eq!(got.len(), 8, "{got:?}");
        assert!(got.iter().all(|(n, _)| n.len() <= 63), "{got:?}");
        assert!(got.iter().any(|(_, d)| d.contains("UNIQUE INDEX") && d.contains("(source_node_id, monotonic_seq)")), "{got:?}");
        drop(store);
        // Up to date: opening it again finds every index and adds none.
        PostgresStore::connect(&dsn, &table).unwrap();
        assert_eq!(indexes(&mut c, &table).len(), 8);
        c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
    }

    /// A table an older core, Rust or C++ created has every index but the
    /// unshipped and pii ones. Those are not reason enough to migrate: a role
    /// that may read and write the table but not create in its schema opens
    /// it, and no DDL runs to block writers.
    #[test]
    fn a_table_missing_only_the_newer_indexes_opens_without_ddl() {
        let Some(dsn) = dsn() else { return };
        let table = format!("schema_old_{}", std::process::id());
        let role = format!("fasten_dml_{}", std::process::id());
        let mut c = connect_client(&dsn).unwrap();
        c.batch_execute(&format!("DROP TABLE IF EXISTS {table}; DROP ROLE IF EXISTS {role}")).unwrap();
        drop(PostgresStore::connect(&dsn, &table).unwrap());
        c.batch_execute(&format!(
            "DROP INDEX idx_{table}_unshipped; DROP INDEX idx_{table}_pii;
             CREATE ROLE {role} LOGIN PASSWORD 'pw';
             GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO {role};"
        ))
        .unwrap();
        let sep = if dsn.contains('?') { '&' } else { '?' };
        let store = PostgresStore::connect(&format!("{dsn}{sep}user={role}&password=pw"), &table).unwrap();
        store.insert(&row("e-old")).unwrap();
        let got = indexes(&mut c, &table);
        assert!(!got.iter().any(|(n, _)| n.ends_with("_unshipped") || n.ends_with("_pii")), "{got:?}");
        drop(store);
        c.batch_execute(&format!("DROP TABLE IF EXISTS {table}; DROP ROLE IF EXISTS {role}")).unwrap();
    }

    /// An older Go table with a boolean pii_in_detail opens, gets every
    /// index but the pii one, and is not migrated again on the next open.
    #[test]
    fn a_go_table_with_a_boolean_pii_flag_opens() {
        let Some(dsn) = dsn() else { return };
        let table = format!("schema_gobool_{}", std::process::id());
        let mut c = connect_client(&dsn).unwrap();
        c.batch_execute(&format!(
            "DROP TABLE IF EXISTS {table};
             CREATE TABLE {table} (
                id TEXT PRIMARY KEY, origin_id TEXT NOT NULL, monotonic_seq BIGINT NOT NULL,
                timestamp TEXT NOT NULL, code TEXT NOT NULL, action TEXT NOT NULL, severity TEXT NOT NULL,
                service_id TEXT NOT NULL, source_node_id TEXT NOT NULL, tenant_id TEXT, actor TEXT NOT NULL,
                actor_kind TEXT NOT NULL, target TEXT NOT NULL, category TEXT NOT NULL, domain TEXT NOT NULL,
                method TEXT NOT NULL, request_id TEXT NOT NULL, detail TEXT NOT NULL,
                pii_in_detail BOOLEAN NOT NULL DEFAULT FALSE, shipped_at TEXT,
                wire_version TEXT NOT NULL DEFAULT '1', hash TEXT NOT NULL DEFAULT '',
                prev_hash TEXT NOT NULL DEFAULT '', canonical_form_id TEXT NOT NULL DEFAULT '1',
                detail_salt TEXT NOT NULL DEFAULT '', detail_commitment TEXT NOT NULL DEFAULT '')"
        ))
        .unwrap();
        let store = PostgresStore::connect(&dsn, &table).unwrap();
        let got = indexes(&mut c, &table);
        assert!(!got.iter().any(|(n, _)| n.ends_with("_pii")), "{got:?}");
        assert!(got.iter().any(|(n, _)| n == &format!("idx_{table}_unshipped")), "{got:?}");
        drop(store);
        // Up to date: a second open runs no DDL, so it takes no bootstrap
        // lock. Hold that lock from another session; the open must not wait.
        let mut holder = connect_client(&dsn).unwrap();
        let mut tx = holder.transaction().unwrap();
        tx.execute("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", &[&format!("fasten.bootstrap.{table}")]).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (dsn2, table2) = (dsn.clone(), table.clone());
        let opener = std::thread::spawn(move || {
            let _ = done_tx.send(PostgresStore::connect(&dsn2, &table2).map(|_| ()));
        });
        let opened = done_rx.recv_timeout(std::time::Duration::from_secs(3));
        tx.rollback().unwrap();
        opener.join().unwrap();
        assert!(matches!(opened, Ok(Ok(()))), "the second open waited on the bootstrap lock: {opened:?}");
        c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
    }
}
