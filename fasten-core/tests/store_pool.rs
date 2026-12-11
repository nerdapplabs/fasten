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

/// A login role that may create tables. Concurrent GRANTs on one schema
/// fail with "tuple concurrently updated", so role changes take a lock held
/// until their transaction commits.
fn create_role(admin: &mut pg::Client, role: &str, options: &str) {
    admin
        .batch_execute(&format!(
            "BEGIN; SELECT pg_advisory_xact_lock({ROLE_LOCK}); DROP ROLE IF EXISTS {role};
             CREATE ROLE {role} LOGIN PASSWORD 'pw' {options}; GRANT CREATE ON SCHEMA public TO {role}; COMMIT"
        ))
        .unwrap();
}

fn drop_role(admin: &mut pg::Client, role: &str, table: &str) {
    admin
        .batch_execute(&format!(
            "BEGIN; SELECT pg_advisory_xact_lock({ROLE_LOCK}); DROP TABLE IF EXISTS {table};
             REVOKE CREATE ON SCHEMA public FROM {role}; DROP ROLE IF EXISTS {role}; COMMIT"
        ))
        .ok();
}

const ROLE_LOCK: i64 = 0x6661_7374;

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

/// Calls one after another reuse the connection the store has: a pool of
/// 4 holds one connection, not one per slot.
#[test]
fn sequential_calls_reuse_one_connection() {
    let Some(dsn) = dsn() else { return };
    let t = Table::new(&dsn, "fasten_pool_seq");
    let app = format!("fasten_seq_{}", std::process::id());
    let sep = if dsn.contains('?') { '&' } else { '?' };
    let store = PostgresStore::connect_pooled(&format!("{dsn}{sep}application_name={app}"), &t.1, 4).unwrap();
    for _ in 0..8 {
        store.count_rows(&AuditQuery::default()).unwrap();
    }
    let mut admin = fasten_core::store::postgres::connect_client(&dsn).unwrap();
    let open: i64 = admin
        .query_one("SELECT count(*) FROM pg_stat_activity WHERE application_name = $1", &[&app])
        .unwrap()
        .get(0);
    assert_eq!(open, 1);
}

/// A failed reconnect is reported by kind: the driver's message, which
/// names the role here, is left out. The first connect says what is wrong.
#[test]
fn a_failed_reconnect_leaves_out_the_driver_message() {
    let Some(dsn) = dsn() else { return };
    let t = Table::new(&dsn, "fasten_pool_rec");
    let role = format!("fasten_rec_{}", std::process::id());
    let mut admin = fasten_core::store::postgres::connect_client(&dsn).unwrap();
    create_role(&mut admin, &role, "");
    let sep = if dsn.contains('?') { '&' } else { '?' };
    let as_role = format!("{dsn}{sep}user={role}&password=pw&application_name={role}");
    let store = PostgresStore::connect_pooled(&as_role, &t.1, 1).unwrap();
    store.insert(&row("r-1", "node-r")).unwrap();
    admin.batch_execute(&format!("ALTER ROLE {role} NOLOGIN")).unwrap();
    admin
        .query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1", &[&role])
        .unwrap();
    let errs = [
        store.count_rows(&AuditQuery::default()).unwrap_err().to_string(),
        store.purge("2021-01-01", false).unwrap_err().to_string(),
        store.insert(&row("r-2", "node-r")).unwrap_err().to_string(),
    ];
    for e in &errs {
        // 28000: the login was refused; the SQLSTATE names no one.
        assert_eq!(e, "cannot connect again (postgres 28000)");
        assert!(!e.contains(&role), "{e}");
    }
    let first = PostgresStore::connect(&as_role, &t.1).err().unwrap().to_string();
    assert!(first.contains("not permitted to log in"), "{first}");
    drop(store);
    drop_role(&mut admin, &role, &t.1);
}

/// A write whose connection ends at every COMMIT runs once more, and no
/// more; a connection lost on that second run is not kept, so the next call
/// starts on a new one and does not spend its second run reconnecting.
#[test]
fn a_write_lost_twice_leaves_no_dead_connection() {
    let Some(dsn) = dsn() else { return };
    let t = Table::new(&dsn, "fasten_pool_twice");
    let store = PostgresStore::connect_pooled(&dsn, &t.1, 1).unwrap();
    let table = &t.1;
    let mut admin = fasten_core::store::postgres::connect_client(&dsn).unwrap();
    admin
        .batch_execute(&format!(
            "DROP SEQUENCE IF EXISTS {table}_calls; CREATE SEQUENCE {table}_calls;
             CREATE OR REPLACE FUNCTION {table}_kill() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF NEW.id LIKE 'kill-%' THEN
                     PERFORM nextval('{table}_calls');
                     PERFORM pg_terminate_backend(pg_backend_pid());
                 END IF;
                 RETURN NULL;
             END $$;
             CREATE CONSTRAINT TRIGGER {table}_kill AFTER INSERT ON {table}
                 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {table}_kill();"
        ))
        .unwrap();
    let calls = |admin: &mut pg::Client| -> i64 {
        admin
            .query_one(&format!("SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM {table}_calls") as &str, &[])
            .unwrap()
            .get(0)
    };
    for (i, want) in [(1, 2), (2, 4), (3, 6)] {
        assert!(store.insert(&row(&format!("kill-{i}"), "node-k")).is_err());
        assert_eq!(calls(&mut admin), want, "each write runs twice");
    }
    store.insert(&row("ok-1", "node-k")).unwrap();
    assert_eq!(store.chain_rows(&Filter { source_node_id: Some("node-k".into()), ..Default::default() }).unwrap().len(), 1);
    admin.batch_execute(&format!("DROP TABLE IF EXISTS {table}; DROP SEQUENCE IF EXISTS {table}_calls; DROP FUNCTION IF EXISTS {table}_kill()")).ok();
}

/// When the server refuses another connection, an overlapping call waits
/// for one the store already has rather than failing.
#[test]
fn a_refused_new_connection_waits_for_an_existing_one() {
    let Some(dsn) = dsn() else { return };
    let t = Table::new(&dsn, "fasten_pool_limit");
    let role = format!("fasten_lim_{}", std::process::id());
    let mut admin = fasten_core::store::postgres::connect_client(&dsn).unwrap();
    create_role(&mut admin, &role, "CONNECTION LIMIT 1");
    let sep = if dsn.contains('?') { '&' } else { '?' };
    let as_role = format!("{dsn}{sep}user={role}&password=pw");
    let store = Arc::new(PostgresStore::connect_pooled(&as_role, &t.1, 2).unwrap());
    store.insert(&row("l-1", "node-a")).unwrap();
    // The paged read holds the one connection the role may have; the count
    // cannot open a second, so it waits, and runs once the read is done.
    let (started_tx, started_rx) = mpsc::channel();
    let counter = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            started_rx.recv().unwrap();
            store.count_rows(&AuditQuery::default())
        })
    };
    let mut sent = false;
    store
        .chain_pages("node-a", 10, &mut |_page| {
            if !sent {
                started_tx.send(()).unwrap();
                sent = true;
                std::thread::sleep(Duration::from_millis(300));
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(counter.join().unwrap().unwrap(), 1);
    drop(store);
    drop_role(&mut admin, &role, &t.1);
}

/// A pool size of 0 or above the cap is refused before anything connects,
/// by the call every SDK opens through, as an open's options are.
#[test]
fn pool_size_outside_1_to_the_cap_is_refused() {
    use fasten_core::store::postgres::MAX_POOL_SIZE;
    use fasten_core::store::stream::Stream;
    use fasten_core::store::stream_postgres::PostgresStreamStore;
    let nowhere = "postgres://nobody@127.0.0.1:1/none";
    for size in [0, MAX_POOL_SIZE + 1, usize::MAX] {
        let audit = PostgresStore::connect_pooled(nowhere, "t", size).err().unwrap();
        let stream = PostgresStreamStore::connect_pooled(nowhere, "t", Stream::Api, size).err().unwrap();
        for err in [audit, stream] {
            assert_eq!(err.to_string(), "open options: pool_size must be 1 to 64", "{size}");
            assert_eq!(fasten_core::FastenErrorCode::from(&err), fasten_core::FastenErrorCode::ErrBadJson, "{size}");
        }
    }
}
