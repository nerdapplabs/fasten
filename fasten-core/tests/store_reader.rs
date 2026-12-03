//! The reader's audit reads (`read_rows`, `count_rows`, `search_rows`,
//! `sources`, `chain_tail`), the same on every store: `SQLite`, Postgres,
//! and a Postgres table the Go SDK created, with TIMESTAMPTZ time columns.
//!
//! The Postgres runs need `FASTEN_TEST_POSTGRES_DSN`. Without it they are
//! skipped, unless `FASTEN_REQUIRE_POSTGRES=1`, which makes them fail.

#![cfg(feature = "sqlite")]

use fasten_core::chain::verify_chain;
use fasten_core::replication::ReplicatedRow;
use fasten_core::store::{AuditQuery, AuditSearch};
use fasten_core::{Row, SqliteStore, Store};

fn row(id: &str, node: &str, ts: &str, tenant: Option<&str>, detail: serde_json::Value) -> Row {
    Row {
        wire_version: "1".into(),
        id: id.into(),
        origin_id: id.into(),
        timestamp: ts.into(),
        code: "READ".into(),
        action: "read".into(),
        severity: "info".into(),
        service_id: "svc".into(),
        source_node_id: node.into(),
        tenant_id: tenant.map(str::to_string),
        actor: format!("actor-{id}"),
        actor_kind: "user".into(),
        target: "t".into(),
        category: "test".into(),
        domain: "test".into(),
        method: "sdk".into(),
        request_id: format!("req-{id}"),
        detail,
        ..Default::default()
    }
}

fn ids(rows: &[ReplicatedRow]) -> Vec<&str> {
    rows.iter().map(|r| r.row.id.as_str()).collect()
}

fn flags(rows: &[ReplicatedRow]) -> Vec<bool> {
    rows.iter().map(|r| r.pii_in_detail).collect()
}

/// Fill `store` and check every read on it.
fn check(label: &str, store: &dyn Store) {
    let rows = [
        row("a1", "node-a", "2026-01-01T00:00:00.000000Z", Some("t1"), serde_json::json!({"note": "ÉCOLE"})),
        Row { pii_in_detail: true, ..row("a2", "node-a", "2026-01-02T00:00:00.000000Z", Some("t1"), serde_json::json!({"note": "100% sure"})) },
        row("b1", "node-b", "2026-01-03T00:00:00.000000Z", Some("t2"), serde_json::json!({"note": "école"})),
        row("a3", "node-a", "2026-01-04T00:00:00.000000Z", Some(""), serde_json::json!({"note": "a_b", "n": 1.0})),
    ];
    for r in &rows {
        store.insert(r).unwrap();
    }
    let read = |q: AuditQuery| store.read_rows(&q).unwrap();
    // Newest first.
    assert_eq!(ids(&read(AuditQuery::default())), ["a3", "b1", "a2", "a1"], "{label}");
    // Each row comes back with its pii_in_detail, which the hash leaves out.
    assert_eq!(flags(&read(AuditQuery::default())), [false, false, true, false], "{label}");
    let node_a = AuditQuery { source_node_id: Some("node-a".into()), ..Default::default() };
    assert_eq!(ids(&read(node_a.clone())), ["a3", "a2", "a1"], "{label}");
    assert_eq!(store.count_rows(&node_a).unwrap(), 3, "{label}");
    // Paging: limit, offset, and the seq cursor.
    assert_eq!(ids(&read(AuditQuery { limit: 2, ..node_a.clone() })), ["a3", "a2"], "{label}");
    assert_eq!(ids(&read(AuditQuery { limit: 2, offset: 2, ..node_a.clone() })), ["a1"], "{label}");
    assert_eq!(ids(&read(AuditQuery { after_seq: 3, ..node_a.clone() })), ["a2", "a1"], "{label}");
    assert_eq!(store.count_rows(&AuditQuery { limit: 1, after_seq: 2, ..node_a }).unwrap(), 3, "count ignores paging");
    // Exact filters; an empty tenant matches only an empty tenant.
    assert_eq!(ids(&read(AuditQuery { tenant_id: Some("t1".into()), ..Default::default() })), ["a2", "a1"], "{label}");
    assert_eq!(ids(&read(AuditQuery { tenant_id: Some(String::new()), ..Default::default() })), ["a3"], "{label}");
    assert_eq!(ids(&read(AuditQuery { actor: Some("actor-b1".into()), ..Default::default() })), ["b1"], "{label}");
    assert_eq!(ids(&read(AuditQuery { request_id: Some(String::new()), ..Default::default() })).len(), 4, "empty filter ignored");
    // Time bounds are inclusive.
    let window = AuditQuery {
        since: Some("2026-01-02T00:00:00.000000Z".into()),
        until: Some("2026-01-03T00:00:00.000000Z".into()),
        ..Default::default()
    };
    assert_eq!(ids(&read(window)), ["b1", "a2"], "{label}");
    // Detail numbers read back as stored.
    let a3 = &read(AuditQuery { request_id: Some("req-a3".into()), ..Default::default() })[0];
    assert!(a3.row.detail.to_string().contains(r#""n":1.0"#), "{label}: {}", a3.row.detail);
    // Search: case over all of Unicode, wildcards literal, bounds, tenant.
    let search = |q: &str, tenant: Option<&str>| {
        ids(&store
            .search_rows(&AuditSearch { q: q.into(), since: "2026-01-01".into(), tenant_id: tenant.map(str::to_string), ..Default::default() })
            .unwrap())
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>()
    };
    assert_eq!(search("École", None), ["b1", "a1"], "{label}");
    assert_eq!(search("%", None), ["a2"], "{label}");
    assert_eq!(search("a_b", None), ["a3"], "{label}");
    assert_eq!(search("École", Some("t2")), ["b1"], "{label}");
    let bounded = AuditSearch { q: "note".into(), since: "2026-01-02".into(), until: Some("2026-01-03T00:00:00.000000Z".into()), ..Default::default() };
    assert_eq!(ids(&store.search_rows(&bounded).unwrap()), ["b1", "a2"], "{label}");
    // Sources: busiest first, with first and last seen in the wire form.
    let sources = store.sources(None, None).unwrap();
    assert_eq!(sources.len(), 3, "{label}: {sources:?}");
    assert_eq!((sources[0].source_node_id.as_str(), sources[0].rows), ("node-a", 2), "{label}: {sources:?}");
    let a_t1 = sources.iter().find(|s| s.tenant_id.as_deref() == Some("t1")).unwrap();
    assert_eq!(a_t1.first_seen.as_deref(), Some("2026-01-01T00:00:00.000000Z"), "{label}");
    assert_eq!(a_t1.last_seen.as_deref(), Some("2026-01-02T00:00:00.000000Z"), "{label}");
    assert_eq!(store.sources(Some("2026-01-03T00:00:00.000000Z"), None).unwrap().len(), 2, "{label}");
    // Chain tail: the newest by seq, oldest first, and it verifies.
    let tail = store.chain_tail("node-a", 2).unwrap();
    assert_eq!(ids(&tail), ["a2", "a3"], "{label}");
    assert_eq!(flags(&tail), [true, false], "{label}");
    let whole: Vec<_> = store.chain_tail("node-a", 10).unwrap().into_iter().map(|r| r.row).collect();
    assert!(verify_chain(&whole).ok, "{label}");
}

#[test]
fn sqlite_reads() {
    let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
    check("sqlite", &store);
}

fn pg_dsn() -> Option<String> {
    let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty());
    assert!(
        dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
        "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
    );
    dsn
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_reads() {
    let Some(dsn) = pg_dsn() else { return };
    let table = format!("fasten_reader_{}", std::process::id());
    let mut c = fasten_core::store::postgres::connect_client(&dsn).unwrap();
    c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
    let store = fasten_core::PostgresStore::connect(&dsn, &table).unwrap();
    check("postgres", &store);
    c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
}

/// A table the Go SDK created: time bounds compare as instants, and times
/// read back in the wire form.
#[cfg(feature = "postgres")]
#[test]
fn postgres_reads_on_a_go_table() {
    let Some(dsn) = pg_dsn() else { return };
    let table = format!("fasten_reader_go_{}", std::process::id());
    let mut c = fasten_core::store::postgres::connect_client(&dsn).unwrap();
    c.batch_execute(&format!(
        "DROP TABLE IF EXISTS {table};
         CREATE TABLE {table} (
            id TEXT PRIMARY KEY, origin_id TEXT NOT NULL, monotonic_seq BIGINT NOT NULL,
            timestamp TIMESTAMPTZ NOT NULL, code TEXT NOT NULL, action TEXT NOT NULL,
            severity TEXT NOT NULL, service_id TEXT NOT NULL, source_node_id TEXT NOT NULL,
            tenant_id TEXT, actor TEXT NOT NULL, actor_kind TEXT NOT NULL, target TEXT NOT NULL,
            category TEXT NOT NULL, domain TEXT NOT NULL, method TEXT NOT NULL,
            request_id TEXT NOT NULL, detail TEXT NOT NULL, pii_in_detail SMALLINT NOT NULL DEFAULT 0,
            shipped_at TIMESTAMPTZ, wire_version TEXT NOT NULL DEFAULT '1',
            hash TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL DEFAULT '',
            canonical_form_id TEXT NOT NULL DEFAULT '1', detail_salt TEXT NOT NULL DEFAULT '',
            detail_commitment TEXT NOT NULL DEFAULT '',
            CONSTRAINT uq_{table}_node_seq UNIQUE (source_node_id, monotonic_seq))"
    ))
    .unwrap();
    let store = fasten_core::PostgresStore::connect(&dsn, &table).unwrap();
    check("postgres go table", &store);
    // A date bound is midnight UTC whatever the session's zone: read in
    // Asia/Kolkata it would end at 18:30 UTC the day before.
    let kolkata = if dsn.starts_with("postgres") {
        format!("{dsn}{}options=-c%20TimeZone%3DAsia%2FKolkata", if dsn.contains('?') { '&' } else { '?' })
    } else {
        format!("{dsn} options='-c TimeZone=Asia/Kolkata'")
    };
    let zone: String = fasten_core::store::postgres::connect_client(&kolkata).unwrap().query_one("SHOW TimeZone", &[]).unwrap().get(0);
    assert_eq!(zone, "Asia/Kolkata");
    let store = fasten_core::PostgresStore::connect(&kolkata, &table).unwrap();
    let until = AuditQuery { until: Some("2026-01-02".into()), ..Default::default() };
    assert_eq!(ids(&store.read_rows(&until).unwrap()), ["a2", "a1"]);
    assert_eq!(store.count_rows(&until).unwrap(), 2);
    let found = store.search_rows(&AuditSearch { q: "note".into(), since: "2026-01-01".into(), until: Some("2026-01-02".into()), ..Default::default() }).unwrap();
    assert_eq!(ids(&found), ["a2", "a1"]);
    assert_eq!(store.sources(None, Some("2026-01-02")).unwrap()[0].rows, 2);
    // An empty since is every row, here as on a text column.
    let all = store.search_rows(&AuditSearch { q: "note".into(), ..Default::default() }).unwrap();
    assert_eq!(ids(&all), ["a3", "b1", "a2", "a1"]);
    c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
}

/// A store that reads none of this says so rather than returning nothing.
#[test]
fn a_store_without_reader_reads_says_so() {
    struct Bare;
    impl Store for Bare {
        fn insert(&self, _: &Row) -> Result<(), fasten_core::Error> { Ok(()) }
        fn ping(&self) -> Result<(), fasten_core::Error> { Ok(()) }
        fn query(&self, _: &fasten_core::Filter) -> Result<Vec<Row>, fasten_core::Error> { Ok(vec![]) }
        fn count(&self, _: &fasten_core::Filter) -> Result<u64, fasten_core::Error> { Ok(0) }
        fn list_unshipped(&self, _: u32) -> Result<Vec<Row>, fasten_core::Error> { Ok(vec![]) }
        fn mark_shipped(&self, _: &[String]) -> Result<(), fasten_core::Error> { Ok(()) }
        fn purge(&self, _: &str, _: bool) -> Result<u64, fasten_core::Error> { Ok(0) }
        fn max_monotonic_seq(&self) -> Result<u64, fasten_core::Error> { Ok(0) }
    }
    let err = Bare.read_rows(&AuditQuery::default()).unwrap_err().to_string();
    assert!(err.contains("read_rows is not supported"), "{err}");
}
