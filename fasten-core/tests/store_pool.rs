//! A Postgres store's connection pool: calls that overlap run on their own
//! connections, and writes on one node from many threads still make one
//! chain.
//!
//! Needs `FASTEN_TEST_POSTGRES_DSN`; without it the tests return early,
//! unless `FASTEN_REQUIRE_POSTGRES=1`, which makes them fail.

#![cfg(feature = "postgres")]

use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use fasten_core::chain::verify_chain;
use fasten_core::store::{AuditQuery, Filter};
use fasten_core::{PostgresStore, Row, Store};

fn dsn() -> Option<String> {
    let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty());
    assert!(
        dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
        "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
    );
    dsn
}

fn row(id: &str, node: &str) -> Row {
    Row {
        wire_version: "1".into(),
        id: id.into(),
        origin_id: id.into(),
        timestamp: "2026-01-01T00:00:00.000000Z".into(),
        code: "POOL".into(),
        action: "a".into(),
        severity: "info".into(),
        service_id: "svc".into(),
        source_node_id: node.into(),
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

/// A fresh table, dropped when the guard goes.
struct Table(String, String);

impl Table {
    fn new(dsn: &str, prefix: &str) -> Self {
        let name = format!("{prefix}_{}", std::process::id());
        let mut c = fasten_core::store::postgres::connect_client(dsn).unwrap();
        c.batch_execute(&format!("DROP TABLE IF EXISTS {name}")).unwrap();
        Self(dsn.to_string(), name)
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        if let Ok(mut c) = fasten_core::store::postgres::connect_client(&self.0) {
            let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS {}", self.1));
        }
    }
}

/// Whether a count finishes while another call holds a connection: the
/// first call is a paged read, held open inside its page visit until the
/// count reports back or a second passes.
fn count_runs_beside_a_held_read(store: &Arc<PostgresStore>) -> bool {
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let counter = {
        let store = Arc::clone(store);
        std::thread::spawn(move || {
            started_rx.recv().unwrap();
            let n = store.count_rows(&AuditQuery::default()).unwrap();
            let _ = done_tx.send(n);
        })
    };
    let mut overlapped = false;
    store
        .chain_pages("node-a", 10, &mut |_page| {
            if !overlapped {
                started_tx.send(()).unwrap();
                overlapped = done_rx.recv_timeout(Duration::from_secs(1)).is_ok();
            }
            Ok(())
        })
        .unwrap();
    counter.join().unwrap();
    overlapped
}

#[test]
fn overlapping_calls_run_on_their_own_connections() {
    let Some(dsn) = dsn() else { return };
    let t = Table::new(&dsn, "fasten_pool");
    let store = Arc::new(PostgresStore::connect_pooled(&dsn, &t.1, 2).unwrap());
    store.insert(&row("p-1", "node-a")).unwrap();
    assert!(count_runs_beside_a_held_read(&store), "a pool of 2 runs the count beside the held read");

    // With one connection the count waits for the read to finish.
    let single = Arc::new(PostgresStore::connect_pooled(&dsn, &t.1, 1).unwrap());
    assert!(!count_runs_beside_a_held_read(&single), "a pool of 1 makes the count wait");
}

#[test]
fn writes_on_one_node_from_many_threads_make_one_chain() {
    let Some(dsn) = dsn() else { return };
    let t = Table::new(&dsn, "fasten_pool_chain");
    let store = Arc::new(PostgresStore::connect_pooled(&dsn, &t.1, 4).unwrap());
    let workers: Vec<_> = (0..8)
        .map(|w| {
            let store = Arc::clone(&store);
            std::thread::spawn(move || {
                for i in 0..25 {
                    store.insert(&row(&format!("w{w}-{i}"), "node-c")).unwrap();
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    let rows = store.chain_rows(&Filter { source_node_id: Some("node-c".into()), ..Default::default() }).unwrap();
    let seqs: Vec<u64> = rows.iter().map(|r| r.monotonic_seq).collect();
    assert_eq!(seqs, (1..=200).collect::<Vec<u64>>(), "contiguous seqs");
    let v = verify_chain(&rows);
    assert!(v.ok, "{:?}", v.reason);
}
