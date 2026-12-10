//! Read-only stores, for a verifier or an auditor with read-only
//! credentials: nothing is created or altered, every write is refused, and a
//! table another SDK created (Python's without wire_version and
//! pii_in_detail, Go's with TIMESTAMPTZ timestamps) reads as it is and
//! verifies.
//!
//! The Postgres tests need `FASTEN_TEST_POSTGRES_DSN`. Without it they
//! return early, unless `FASTEN_REQUIRE_POSTGRES=1`, which makes them fail.

#![cfg(feature = "sqlite")]

use fasten_core::chain::{seal, verify_chain, ChainRow};
use fasten_core::replication::ReplicatedRow;
use fasten_core::{Filter, Row, SqliteStore, Store};

/// A sealed chain on `node`, as another SDK would have stored it: the second
/// row shipped a microsecond past midnight; the third row's timestamp is on a
/// whole second.
fn chain(node: &str) -> Vec<ChainRow> {
    let mut prev = "genesis".to_string();
    (1..=3u64)
        .map(|seq| {
            let text = serde_json::json!({
                "id": format!("{node}-{seq}"), "origin_id": format!("{node}-{seq}"),
                "monotonic_seq": seq,
                "timestamp": format!("2026-06-15T10:30:0{seq}.{}Z", if seq == 3 { "000000" } else { "123456" }),
                "code": "USER_CREATED", "action": "create", "severity": "info", "service_id": "svc",
                "source_node_id": node, "actor": "a", "actor_kind": "user", "target": "u/1",
                "category": "account", "domain": "user", "method": "sdk", "request_id": "r",
                "detail": {"n": 1},
            });
            let mut row = seal(&prev, &ChainRow::from_json(&text.to_string()).unwrap()).unwrap();
            if seq == 2 {
                row.shipped_at = Some("2026-06-16T00:00:00.000001Z".into());
            }
            prev.clone_from(&row.hash);
            row
        })
        .collect()
}

fn assert_reads_back(store: &dyn Store, sent: &[ChainRow]) {
    let got = store.chain_rows(&Filter::default()).unwrap();
    assert_eq!(got.len(), sent.len());
    for (s, g) in sent.iter().zip(&got) {
        assert_eq!((&g.id, &g.timestamp, &g.shipped_at, &g.hash), (&s.id, &s.timestamp, &s.shipped_at, &s.hash));
        assert_eq!(g.wire_version, "1");
    }
    let r = verify_chain(&got);
    assert!(r.ok && r.sealed_rows == sent.len(), "{r:?}");

    // Filters, counts and the other reads see the same rows.
    let at = |since: Option<&str>, until: Option<&str>| Filter {
        since: since.map(Into::into),
        until: until.map(Into::into),
        ..Filter::default()
    };
    let second = sent[1].timestamp.as_str();
    assert_eq!(store.chain_rows(&at(Some("2026-06-15T10:30:02.000000Z"), None)).unwrap().len(), 2);
    assert_eq!(store.chain_rows(&at(None, Some(second))).unwrap().len(), 2);
    assert_eq!(store.count(&at(Some(second), Some(second))).unwrap(), 1);
    assert_eq!(store.count(&at(Some("2026-06-15"), None)).unwrap(), 3);
    let unshipped = store.list_unshipped_sealed(0, None).unwrap();
    let got: Vec<_> = unshipped.iter().map(|r| (r.row.id.clone(), r.row.timestamp.clone())).collect();
    assert_eq!(got, [(sent[0].id.clone(), sent[0].timestamp.clone()), (sent[2].id.clone(), sent[2].timestamp.clone())]);
    let tips = store.chain_tips().unwrap();
    assert_eq!((tips.len(), tips[0].monotonic_seq, &tips[0].hash), (1, 3, &sent[2].hash));
    let candidates = store.list_redaction_candidates("2026-06-15T10:30:03Z", &["USER_CREATED".into()]).unwrap();
    assert_eq!(candidates.rows.len() + usize::try_from(candidates.skipped).unwrap(), 2);
}

fn a_row(id: &str) -> Row {
    serde_json::from_value(serde_json::json!({
        "wire_version": "1", "id": id, "origin_id": id, "monotonic_seq": 0,
        "timestamp": "2026-06-17T00:00:00.000000Z", "code": "C", "action": "a", "severity": "info",
        "service_id": "svc", "source_node_id": "n", "actor": "u", "actor_kind": "user", "target": "t",
        "category": "c", "domain": "d", "method": "sdk", "request_id": "r", "detail": {},
    }))
    .unwrap()
}

/// Every write is refused and nothing changes. The new row's id is new: an
/// insert of a stored id writes nothing anyway.
fn assert_writes_refused(store: &dyn Store, sent: &[ChainRow]) {
    let id = sent[0].id.clone();
    let before = store.chain_rows(&Filter::default()).unwrap();
    assert!(store.insert(&a_row("refused-1")).is_err());
    assert!(store.insert_stored(&a_row("refused-1")).is_err());
    let other = seal("genesis", &ChainRow { id: "refused-2".into(), source_node_id: "x".into(), ..sent[0].clone() }).unwrap();
    assert!(store.insert_sealed(&other, false).is_err());
    assert!(store.ingest_replicated(&[ReplicatedRow::from(other)], None).is_err());
    assert!(store.mark_shipped(&[id.clone()]).is_err());
    assert!(store.redact_rows(&[id]).is_err());
    assert!(store.purge("2030-01-01", false).is_err());
    assert_eq!(store.chain_rows(&Filter::default()).unwrap(), before);
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fasten-ro-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn sqlite_missing_file_or_table_is_an_error_and_creates_nothing() {
    let dir = TempDir::new("missing");
    let path = dir.file("none.db");
    assert!(SqliteStore::open_readonly(&path, "audit_log").is_err());
    assert!(!std::path::Path::new(&path).exists());

    let path = dir.file("empty.db");
    rusqlite::Connection::open(&path).unwrap().execute_batch("CREATE TABLE other (x TEXT)").unwrap();
    let err = SqliteStore::open_readonly(&path, "audit_log").unwrap_err();
    assert_eq!(err.to_string(), "table audit_log does not exist");
    let tables: i64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tables, 1);
}

/// The Python SDK's SQLite table, which has no wire_version or pii_in_detail.
#[test]
fn sqlite_python_table_reads_and_verifies() {
    let dir = TempDir::new("python");
    let path = dir.file("audit.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TABLE audit_log (
            id TEXT PRIMARY KEY, origin_id TEXT NOT NULL, monotonic_seq INTEGER NOT NULL,
            timestamp TEXT NOT NULL, code TEXT NOT NULL, action TEXT NOT NULL, severity TEXT NOT NULL,
            service_id TEXT NOT NULL, source_node_id TEXT NOT NULL, tenant_id TEXT,
            actor TEXT NOT NULL, actor_kind TEXT NOT NULL, target TEXT NOT NULL, category TEXT NOT NULL,
            domain TEXT NOT NULL, method TEXT NOT NULL, request_id TEXT NOT NULL, detail TEXT NOT NULL,
            shipped_at TEXT, canonical_form_id TEXT NOT NULL DEFAULT '1', detail_salt TEXT,
            detail_commitment TEXT, prev_hash TEXT NOT NULL DEFAULT 'genesis', hash TEXT NOT NULL DEFAULT '')",
    )
    .unwrap();
    let rows = chain("py");
    for r in &rows {
        conn.execute(
            "INSERT INTO audit_log (id, origin_id, monotonic_seq, timestamp, code, action, severity,
                service_id, source_node_id, tenant_id, actor, actor_kind, target, category, domain, method,
                request_id, detail, shipped_at, canonical_form_id, detail_salt, detail_commitment, prev_hash, hash)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24)",
            rusqlite::params![
                r.id, r.origin_id, r.monotonic_seq as i64, r.timestamp, r.code, r.action, r.severity,
                r.service_id, r.source_node_id, r.tenant_id, r.actor, r.actor_kind, r.target, r.category,
                r.domain, r.method, r.request_id, r.detail.to_string(), r.shipped_at, r.canonical_form_id,
                r.detail_salt, r.detail_commitment, r.prev_hash, r.hash
            ],
        )
        .unwrap();
    }
    drop(conn);
    let store = SqliteStore::open_readonly(&path, "audit_log").unwrap();
    assert_reads_back(&store, &rows);
    let all = store.query(&Filter::default()).unwrap();
    assert!(all.iter().all(|r| !r.pii_in_detail));
    assert_writes_refused(&store, &rows);
    // Still no wire_version column: nothing was added.
    let cols: i64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row("SELECT count(*) FROM pragma_table_info('audit_log') WHERE name = 'wire_version'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cols, 0);
}

/// A database a writer keeps in WAL mode reads while the writer is open.
#[test]
fn sqlite_wal_database_reads_alongside_a_writer() {
    let dir = TempDir::new("wal");
    let path = dir.file("audit.db");
    let writer = SqliteStore::open(&path, "audit_log", true).unwrap();
    writer.insert(&a_row("w-1")).unwrap();
    let reader = SqliteStore::open_readonly(&path, "audit_log").unwrap();
    let rows = reader.chain_rows(&Filter::default()).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(verify_chain(&rows).ok);
    assert_writes_refused(&reader, &rows);
}

/// With the writer closed, a read leaves the database file as it was.
#[test]
fn sqlite_closed_wal_database_reads_without_changing_it() {
    let dir = TempDir::new("closed");
    let path = dir.file("audit.db");
    let writer = SqliteStore::open(&path, "audit_log", true).unwrap();
    writer.insert(&a_row("w-1")).unwrap();
    drop(writer);
    let before = std::fs::read(&path).unwrap();
    let reader = SqliteStore::open_readonly(&path, "audit_log").unwrap();
    assert_eq!(reader.count(&Filter::default()).unwrap(), 1);
    drop(reader);
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// For read-only media or a snapshot, `file:<path>?immutable=1` is the
/// opt-in to read without locks; it is never chosen automatically.
#[test]
fn sqlite_immutable_uri_is_an_explicit_opt_in() {
    let dir = TempDir::new("immutable");
    let path = dir.file("audit.db");
    let writer = SqliteStore::open(&path, "audit_log", true).unwrap();
    writer.insert(&a_row("w-1")).unwrap();
    drop(writer);
    let before = std::fs::read(&path).unwrap();
    let reader = SqliteStore::open_readonly(&format!("file:{path}?immutable=1"), "audit_log").unwrap();
    assert_eq!(reader.count(&Filter::default()).unwrap(), 1);
    drop(reader);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!std::path::Path::new(&format!("{path}-wal")).exists());
}

/// A writer in rollback-journal mode leaves no -wal file. The reader still
/// takes SQLite's locks, so it sees each commit the writer makes.
#[test]
fn sqlite_reads_alongside_a_rollback_journal_writer() {
    let dir = TempDir::new("rollback");
    let path = dir.file("audit.db");
    let writer = SqliteStore::open(&path, "audit_log", false).unwrap();
    writer.insert(&a_row("w-1")).unwrap();
    let reader = SqliteStore::open_readonly(&path, "audit_log").unwrap();
    assert_eq!(reader.count(&Filter::default()).unwrap(), 1);
    writer.insert(&a_row("w-2")).unwrap();
    assert_eq!(reader.count(&Filter::default()).unwrap(), 2);
    assert!(verify_chain(&reader.chain_rows(&Filter::default()).unwrap()).ok);
}

/// A crashed rollback-journal writer leaves a hot journal, which a read-only
/// open cannot roll back: it says so, and leaves the journal for a
/// read-write open to recover.
#[test]
fn sqlite_hot_journal_is_an_error_and_left_in_place() {
    let dir = TempDir::new("hot");
    let live = dir.file("live.db");
    let writer = SqliteStore::open(&live, "audit_log", false).unwrap();
    writer.insert(&a_row("w-1")).unwrap();
    drop(writer);
    let conn = rusqlite::Connection::open(&live).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=DELETE; CREATE TABLE filler (b BLOB);
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
         INSERT INTO filler SELECT randomblob(500) FROM n;
         PRAGMA cache_size=2; BEGIN IMMEDIATE; DELETE FROM audit_log;
         UPDATE filler SET b = randomblob(500);",
    )
    .unwrap();
    // With the cache this small, the writer has synced its journal and begun
    // writing the database: a copy now is what a crash leaves.
    let crashed = dir.file("crashed.db");
    std::fs::copy(&live, &crashed).unwrap();
    std::fs::copy(format!("{live}-journal"), format!("{crashed}-journal")).unwrap();
    conn.execute_batch("ROLLBACK").unwrap();
    let journal = std::fs::read(format!("{crashed}-journal")).unwrap();
    assert!(journal.len() > 8 && journal[..8] != [0; 8], "the journal is not hot");

    let err = SqliteStore::open_readonly(&crashed, "audit_log").map(|_| ()).unwrap_err().to_string();
    assert!(err.contains("hot journal") && err.contains("read-write"), "{err}");
    assert_eq!(std::fs::read(format!("{crashed}-journal")).unwrap(), journal);
    // A read-write open recovers it, and the row the transaction deleted is back.
    drop(SqliteStore::open(&crashed, "audit_log", false).unwrap());
    let reader = SqliteStore::open_readonly(&crashed, "audit_log").unwrap();
    assert_eq!(reader.count(&Filter::default()).unwrap(), 1);
}

/// A table without the audit columns, such as a mistyped name that matches
/// another table, is refused rather than read as an empty chain.
#[test]
fn sqlite_table_that_is_not_an_audit_table_is_refused() {
    let dir = TempDir::new("notaudit");
    let path = dir.file("audit.db");
    rusqlite::Connection::open(&path).unwrap().execute_batch("CREATE TABLE users (id TEXT, name TEXT)").unwrap();
    let err = SqliteStore::open_readonly(&path, "users").unwrap_err().to_string();
    assert!(err.starts_with("users is not an audit table: no origin_id, monotonic_seq, timestamp"), "{err}");
}

/// A table from before the chain, and one from before the committed detail:
/// rows read unsealed, with no tips and no salt.
#[test]
fn sqlite_table_without_chain_columns_reads_unsealed_rows() {
    let dir = TempDir::new("prechain");
    let path = dir.file("audit.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    let base = "id TEXT PRIMARY KEY, origin_id TEXT NOT NULL, monotonic_seq INTEGER NOT NULL,
        timestamp TEXT NOT NULL, code TEXT NOT NULL, action TEXT NOT NULL, severity TEXT NOT NULL,
        service_id TEXT NOT NULL, source_node_id TEXT NOT NULL, tenant_id TEXT, actor TEXT NOT NULL,
        actor_kind TEXT NOT NULL, target TEXT NOT NULL, category TEXT NOT NULL, domain TEXT NOT NULL,
        method TEXT NOT NULL, request_id TEXT NOT NULL, detail TEXT NOT NULL, shipped_at TEXT";
    let values = "('e-1','e-1',1,'2026-06-15T10:30:01.000000Z','C','a','info','svc','n',NULL,'u','user','t','c','d','sdk','r','{}',NULL)";
    conn.execute_batch(&format!(
        "CREATE TABLE v0 ({base}); INSERT INTO v0 VALUES {values};
         CREATE TABLE v1 ({base}, prev_hash TEXT NOT NULL DEFAULT 'genesis', hash TEXT NOT NULL DEFAULT '',
             canonical_form_id TEXT NOT NULL DEFAULT '1');
         INSERT INTO v1 (id, origin_id, monotonic_seq, timestamp, code, action, severity, service_id,
             source_node_id, tenant_id, actor, actor_kind, target, category, domain, method, request_id,
             detail, shipped_at) VALUES {values};"
    ))
    .unwrap();
    drop(conn);
    for table in ["v0", "v1"] {
        let store = SqliteStore::open_readonly(&path, table).unwrap();
        let rows = store.chain_rows(&Filter::default()).unwrap();
        assert_eq!((rows.len(), rows[0].hash.as_str(), &rows[0].detail_salt), (1, "", &None), "{table}");
        let r = verify_chain(&rows);
        assert_eq!((r.ok, r.sealed_rows, r.first_break_at), (false, 0, Some(1)), "{table}");
        assert!(store.chain_tips().unwrap().is_empty(), "{table}");
    }
}

/// A schema-qualified name in another case finds the table.
#[test]
fn sqlite_schema_qualified_mixed_case_name() {
    let dir = TempDir::new("case");
    let path = dir.file("audit.db");
    let writer = SqliteStore::open(&path, "audit_log", true).unwrap();
    writer.insert(&a_row("w-1")).unwrap();
    drop(writer);
    let store = SqliteStore::open_readonly(&path, "main.Audit_Log").unwrap();
    assert_eq!(store.count(&Filter::default()).unwrap(), 1);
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

    /// A table named for this run, dropped at the end.
    struct Table {
        dsn: String,
        name: String,
    }

    impl Table {
        fn new(dsn: &str, prefix: &str) -> Self {
            use std::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u32(std::process::id());
            Self { dsn: dsn.to_string(), name: format!("{prefix}_{}", h.finish() & 0xff_ffff) }
        }

        /// `audit_log` in a schema named for this run.
        fn in_schema(dsn: &str, prefix: &str) -> Self {
            let schema = Self::new(dsn, prefix);
            let name = format!("{}.audit_log", schema.name);
            std::mem::forget(schema); // nothing exists yet to drop
            Self { dsn: dsn.to_string(), name }
        }

        fn exists(&self) -> bool {
            connect_client(&self.dsn)
                .unwrap()
                .query_one("SELECT to_regclass($1) IS NOT NULL", &[&self.name])
                .unwrap()
                .get(0)
        }
    }

    impl Drop for Table {
        fn drop(&mut self) {
            if let Ok(mut c) = connect_client(&self.dsn) {
                let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS {}", self.name));
                if let Some((schema, _)) = self.name.split_once('.') {
                    let _ = c.batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE"));
                }
            }
        }
    }

    /// `dsn` with a connection parameter added.
    fn with_param(dsn: &str, param: &str) -> String {
        let sep = if dsn.contains('?') { '&' } else { '?' };
        format!("{dsn}{sep}{param}")
    }

    const GO_EXTRA: &str = ", pii_in_detail SMALLINT NOT NULL DEFAULT 0, wire_version TEXT NOT NULL DEFAULT '1'";

    // The columns every SDK's table has, then the ones that differ.
    const COMMON: &str = "id TEXT PRIMARY KEY, origin_id TEXT NOT NULL, monotonic_seq BIGINT NOT NULL,
        code TEXT NOT NULL, action TEXT NOT NULL, severity TEXT NOT NULL, service_id TEXT NOT NULL,
        source_node_id TEXT NOT NULL, tenant_id TEXT, actor TEXT NOT NULL, actor_kind TEXT NOT NULL,
        target TEXT NOT NULL, category TEXT NOT NULL, domain TEXT NOT NULL, method TEXT NOT NULL,
        request_id TEXT NOT NULL, detail TEXT NOT NULL, canonical_form_id TEXT NOT NULL DEFAULT '1',
        detail_salt TEXT, detail_commitment TEXT, prev_hash TEXT NOT NULL DEFAULT '',
        hash TEXT NOT NULL DEFAULT ''";

    fn create_and_fill(t: &Table, extra: &str, ts_type: &str, rows: &[ChainRow]) {
        let mut c = connect_client(&t.dsn).unwrap();
        if let Some((schema, _)) = t.name.split_once('.') {
            c.batch_execute(&format!("CREATE SCHEMA {schema}")).unwrap();
        }
        c.batch_execute(&format!(
            "CREATE TABLE {} ({COMMON}, timestamp {ts_type} NOT NULL, shipped_at {ts_type}{extra})",
            t.name
        ))
        .unwrap();
        if ts_type != "TEXT" {
            // Go declares the commitment columns NOT NULL DEFAULT ''.
            c.batch_execute(&format!(
                "ALTER TABLE {0} ALTER COLUMN detail_salt SET DEFAULT '', ALTER COLUMN detail_salt SET NOT NULL,
                 ALTER COLUMN detail_commitment SET DEFAULT '', ALTER COLUMN detail_commitment SET NOT NULL",
                t.name
            ))
            .unwrap();
        }
        let cast = if ts_type == "TEXT" { "" } else { "::text::timestamptz" };
        for r in rows {
            let seq = i64::try_from(r.monotonic_seq).unwrap();
            c.execute(
                &format!(
                    "INSERT INTO {} (id, origin_id, monotonic_seq, code, action, severity, service_id,
                        source_node_id, tenant_id, actor, actor_kind, target, category, domain, method,
                        request_id, detail, canonical_form_id, detail_salt, detail_commitment, prev_hash, hash,
                        timestamp, shipped_at)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,
                        $23{cast}, $24{cast})",
                    t.name
                ),
                &[
                    &r.id, &r.origin_id, &seq, &r.code, &r.action, &r.severity, &r.service_id,
                    &r.source_node_id, &r.tenant_id, &r.actor, &r.actor_kind, &r.target, &r.category,
                    &r.domain, &r.method, &r.request_id, &r.detail.to_string(), &r.canonical_form_id,
                    &r.detail_salt, &r.detail_commitment, &r.prev_hash, &r.hash, &r.timestamp, &r.shipped_at,
                ],
            )
            .unwrap();
        }
    }

    #[test]
    fn postgres_missing_table_is_an_error_and_creates_nothing() {
        let Some(dsn) = dsn() else { return };
        let t = Table::new(&dsn, "ro_missing");
        let err = PostgresStore::connect_readonly(&dsn, &t.name).unwrap_err();
        assert_eq!(err.to_string(), format!("table {} does not exist", t.name));
        assert!(!t.exists());
    }

    /// Go's own table: TIMESTAMPTZ timestamps, read in the canonical form.
    #[test]
    fn postgres_go_table_reads_and_verifies() {
        let Some(dsn) = dsn() else { return };
        let t = Table::new(&dsn, "ro_go");
        let rows = chain("go");
        create_and_fill(&t, GO_EXTRA, "TIMESTAMPTZ", &rows);
        let store = PostgresStore::connect_readonly(&dsn, &t.name).unwrap();
        assert_reads_back(&store, &rows);
        assert_writes_refused(&store, &rows);
    }

    /// A session in another time zone reads the same canonical UTC times and
    /// takes the same filters.
    #[test]
    fn postgres_go_table_reads_the_same_in_any_session_time_zone() {
        let Some(dsn) = dsn() else { return };
        let t = Table::new(&dsn, "ro_tz");
        let rows = chain("tz");
        create_and_fill(&t, GO_EXTRA, "TIMESTAMPTZ", &rows);
        let kolkata = with_param(&dsn, "options=-c%20TimeZone%3DAsia%2FKolkata");
        let zone: String = connect_client(&kolkata).unwrap().query_one("SHOW TimeZone", &[]).unwrap().get(0);
        assert_eq!(zone, "Asia/Kolkata", "the session must not be UTC for this test to mean anything");
        let store = PostgresStore::connect_readonly(&kolkata, &t.name).unwrap();
        assert_reads_back(&store, &rows);
    }

    /// After the server ends the connection, the store connects again,
    /// still read-only.
    #[test]
    fn postgres_readonly_survives_a_reconnect() {
        let Some(dsn) = dsn() else { return };
        let t = Table::new(&dsn, "ro_re");
        let rows = chain("re");
        create_and_fill(&t, "", "TEXT", &rows);
        let named = with_param(&dsn, &format!("application_name={}", t.name));
        let store = PostgresStore::connect_readonly(&named, &t.name).unwrap();
        let ended: i64 = connect_client(&dsn)
            .unwrap()
            .query_one(
                "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE application_name = $1",
                &[&t.name],
            )
            .unwrap()
            .get(0);
        assert_eq!(ended, 1);
        assert_eq!(store.chain_rows(&Filter::default()).unwrap().len(), rows.len());
        assert_writes_refused(&store, &rows);
    }

    #[test]
    fn postgres_table_that_is_not_an_audit_table_is_refused() {
        let Some(dsn) = dsn() else { return };
        let t = Table::new(&dsn, "ro_users");
        connect_client(&dsn).unwrap().batch_execute(&format!("CREATE TABLE {} (id TEXT, name TEXT)", t.name)).unwrap();
        let err = PostgresStore::connect_readonly(&dsn, &t.name).unwrap_err().to_string();
        assert!(err.starts_with(&format!("{} is not an audit table: no origin_id", t.name)), "{err}");
    }

    /// A role without a grant on the table gets Postgres's permission error,
    /// not "does not exist".
    #[test]
    fn postgres_table_the_role_may_not_read_says_so() {
        let Some(dsn) = dsn() else { return };
        let t = Table::new(&dsn, "ro_grant");
        create_and_fill(&t, "", "TEXT", &chain("gr"));
        let role = format!("{}_role", t.name);
        let mut admin = connect_client(&dsn).unwrap();
        admin.batch_execute(&format!("CREATE ROLE {role} LOGIN PASSWORD 'pw'")).unwrap();
        let (scheme, rest) = dsn.split_once("://").unwrap();
        let host = rest.split_once('@').unwrap().1;
        let as_role = format!("{scheme}://{role}:pw@{host}");
        let err = PostgresStore::connect_readonly(&as_role, &t.name).map(|_| ()).unwrap_err().to_string();
        let _ = admin.batch_execute(&format!("DROP ROLE {role}"));
        assert!(err.contains("permission denied"), "{err}");
    }

    /// A role that may read the base columns but not the chain columns would
    /// read a sealed table as unsealed and verify it with nothing checked:
    /// the open is refused instead.
    #[test]
    fn postgres_a_chain_column_the_role_may_not_read_is_refused() {
        let Some(dsn) = dsn() else { return };
        let t = Table::new(&dsn, "ro_cols");
        create_and_fill(&t, GO_EXTRA, "TEXT", &chain("cg"));
        let role = format!("{}_role", t.name);
        let mut admin = connect_client(&dsn).unwrap();
        let cols: Vec<String> = admin
            .query(
                "SELECT attname::text FROM pg_attribute WHERE attrelid = to_regclass($1) \
                 AND attnum > 0 AND NOT attisdropped AND attname NOT IN ('hash', 'prev_hash')",
                &[&t.name],
            )
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
        admin.batch_execute(&format!("CREATE ROLE {role} LOGIN PASSWORD 'pw'")).unwrap();
        admin.batch_execute(&format!("GRANT SELECT ({}) ON {} TO {role}", cols.join(", "), t.name)).unwrap();
        let (scheme, rest) = dsn.split_once("://").unwrap();
        let host = rest.split_once('@').unwrap().1;
        let as_role = format!("{scheme}://{role}:pw@{host}");
        let err = PostgresStore::connect_readonly(&as_role, &t.name).map(|_| ()).unwrap_err().to_string();
        let _ = admin.batch_execute(&format!("REVOKE ALL ON {} FROM {role}; DROP ROLE {role}", t.name));
        assert!(err.contains("cannot read column") && err.contains("hash"), "{err}");
    }

    /// An unqualified name is found along the search_path, as in a query.
    #[test]
    fn postgres_table_later_on_the_search_path_is_found() {
        let Some(dsn) = dsn() else { return };
        let t = Table::in_schema(&dsn, "ro_path");
        let rows = chain("sp");
        create_and_fill(&t, "", "TEXT", &rows);
        let schema = t.name.split_once('.').unwrap().0;
        // current_schema() is the first schema on the path that exists, here
        // one without the table.
        let first = format!("{schema}_first");
        let mut admin = connect_client(&dsn).unwrap();
        admin.batch_execute(&format!("CREATE SCHEMA {first}")).unwrap();
        let path = with_param(&dsn, &format!("options=-c%20search_path%3D{first}%2C{schema}"));
        let opened = PostgresStore::connect_readonly(&path, "audit_log").map(|s| s.chain_rows(&Filter::default()));
        let _ = admin.batch_execute(&format!("DROP SCHEMA {first}"));
        let read = opened.unwrap().unwrap();
        assert_eq!(read.len(), rows.len());
        assert!(verify_chain(&read).ok);
    }

    /// A timestamp column declared as a domain over TIMESTAMPTZ reads as its
    /// base type, as information_schema reported it.
    #[test]
    fn postgres_timestamp_declared_as_a_domain_reads() {
        let Some(dsn) = dsn() else { return };
        let t = Table::new(&dsn, "ro_domain");
        let domain = format!("{}_ts", t.name);
        let mut admin = connect_client(&dsn).unwrap();
        admin.batch_execute(&format!("CREATE DOMAIN {domain} AS TIMESTAMPTZ")).unwrap();
        let rows = chain("dm");
        create_and_fill(&t, GO_EXTRA, &domain, &rows);
        let opened = PostgresStore::connect_readonly(&dsn, &t.name).map(|s| s.chain_rows(&Filter::default()));
        drop(t);
        let _ = admin.batch_execute(&format!("DROP DOMAIN IF EXISTS {domain}"));
        let read = opened.unwrap().unwrap();
        assert_eq!(read.len(), rows.len());
        assert!(verify_chain(&read).ok);
    }

    /// A schema-qualified name in another case finds the table.
    #[test]
    fn postgres_schema_qualified_mixed_case_name() {
        let Some(dsn) = dsn() else { return };
        let t = Table::in_schema(&dsn, "ro_schema");
        let rows = chain("sq");
        create_and_fill(&t, "", "TEXT", &rows);
        let store = PostgresStore::connect_readonly(&dsn, &t.name.to_uppercase()).unwrap();
        assert_eq!(store.chain_rows(&Filter::default()).unwrap().len(), rows.len());
    }

    /// The Python SDK's table, which has no wire_version or pii_in_detail.
    #[test]
    fn postgres_python_table_reads_and_verifies() {
        let Some(dsn) = dsn() else { return };
        let t = Table::new(&dsn, "ro_py");
        let rows = chain("py");
        create_and_fill(&t, "", "TEXT", &rows);
        let store = PostgresStore::connect_readonly(&dsn, &t.name).unwrap();
        assert_reads_back(&store, &rows);
        assert!(store.query(&Filter::default()).unwrap().iter().all(|r| !r.pii_in_detail));
        assert_writes_refused(&store, &rows);
        let added: i64 = connect_client(&dsn)
            .unwrap()
            .query_one(
                "SELECT count(*) FROM information_schema.columns WHERE table_name = $1 AND column_name = 'wire_version'",
                &[&t.name],
            )
            .unwrap()
            .get(0);
        assert_eq!(added, 0);
    }
}
