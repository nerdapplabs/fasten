//! Drainer conformance tests (spec/drainer-conformance.md §7) for the
//! shared drainer that the SDKs use through the C ABI.

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use fasten_core::drainer::{Drainer, DrainerConfig, DrainerHooks, OnFull};
use fasten_core::error::Error;
use fasten_core::row::Row;
use fasten_core::store::{Filter, Store};

#[derive(Default, Clone)]
struct RecordingStore {
    rows: Arc<Mutex<Vec<Row>>>,
}

impl Store for RecordingStore {
    fn insert(&self, row: &Row) -> Result<(), Error> {
        self.rows.lock().unwrap().push(row.clone());
        Ok(())
    }
    fn ping(&self) -> Result<(), Error> { Ok(()) }
    fn query(&self, _: &Filter) -> Result<Vec<Row>, Error> { Ok(vec![]) }
    fn count(&self, _: &Filter) -> Result<u64, Error> { Ok(0) }
    fn list_unshipped(&self, _: u32) -> Result<Vec<Row>, Error> { Ok(vec![]) }
    fn mark_shipped(&self, _: &[String]) -> Result<(), Error> { Ok(()) }
    fn purge(&self, _: &str, _: bool) -> Result<u64, Error> { Ok(0) }
    fn max_monotonic_seq(&self) -> Result<u64, Error> { Ok(0) }
}

struct BrokenStore;

impl Store for BrokenStore {
    fn insert(&self, _: &Row) -> Result<(), Error> {
        Err(Error::InvalidTableName("store_down".into()))
    }
    fn ping(&self) -> Result<(), Error> { Ok(()) }
    fn query(&self, _: &Filter) -> Result<Vec<Row>, Error> { Ok(vec![]) }
    fn count(&self, _: &Filter) -> Result<u64, Error> { Ok(0) }
    fn list_unshipped(&self, _: u32) -> Result<Vec<Row>, Error> { Ok(vec![]) }
    fn mark_shipped(&self, _: &[String]) -> Result<(), Error> { Ok(()) }
    fn purge(&self, _: &str, _: bool) -> Result<u64, Error> { Ok(0) }
    fn max_monotonic_seq(&self) -> Result<u64, Error> { Ok(0) }
}

#[derive(Clone)]
struct FlakyStore {
    attempts: Arc<Mutex<usize>>,
    fail_first: usize,
    successes: Arc<Mutex<usize>>,
}

impl FlakyStore {
    fn new(fail_first: usize) -> Self {
        Self {
            attempts: Arc::new(Mutex::new(0)),
            fail_first,
            successes: Arc::new(Mutex::new(0)),
        }
    }
}

impl Store for FlakyStore {
    fn insert(&self, _: &Row) -> Result<(), Error> {
        let mut a = self.attempts.lock().unwrap();
        *a += 1;
        let n = *a;
        drop(a);
        if n <= self.fail_first {
            return Err(Error::InvalidTableName(format!("transient_{n}")));
        }
        *self.successes.lock().unwrap() += 1;
        Ok(())
    }
    fn ping(&self) -> Result<(), Error> { Ok(()) }
    fn query(&self, _: &Filter) -> Result<Vec<Row>, Error> { Ok(vec![]) }
    fn count(&self, _: &Filter) -> Result<u64, Error> { Ok(0) }
    fn list_unshipped(&self, _: u32) -> Result<Vec<Row>, Error> { Ok(vec![]) }
    fn mark_shipped(&self, _: &[String]) -> Result<(), Error> { Ok(()) }
    fn purge(&self, _: &str, _: bool) -> Result<u64, Error> { Ok(0) }
    fn max_monotonic_seq(&self) -> Result<u64, Error> { Ok(0) }
}

fn make_row(id: &str) -> Row {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "wire_version": "1",
        "origin_id": id,
        "monotonic_seq": 1u64,
        "timestamp": "2026-01-01T00:00:00Z",
        "code": "TEST",
        "action": "test",
        "severity": "info",
        "service_id": "svc",
        "source_node_id": "node",
        "actor": "u-1",
        "actor_kind": "user",
        "target": "t-1",
        "category": "test",
        "domain": "test",
        "method": "sdk",
        "request_id": "aabbccddee01",
        "detail": {},
    }))
    .expect("valid row JSON")
}

fn fast_cfg() -> DrainerConfig {
    DrainerConfig {
        capacity: 100,
        retry_initial: Duration::from_millis(5),
        retry_max: Duration::from_millis(50),
        retry_jitter: false,
        max_attempts: 50,
        ..DrainerConfig::default()
    }
}

#[test]
fn happy_path_drains_within_one_second() {
    let store = RecordingStore::default();
    let rows_ref = Arc::clone(&store.rows);
    let d = Drainer::new(Box::new(store), fast_cfg());

    d.enqueue(make_row("r-1"));
    d.enqueue(make_row("r-2"));

    assert!(d.flush(Duration::from_secs(1)));
    assert_eq!(rows_ref.lock().unwrap().len(), 2);
}

#[test]
fn emit_returns_immediately_under_slow_store() {
    // Inserts wait until the test lets them go, so an enqueue that waited
    // on one would take the whole wait.
    struct SlowStore(RecordingStore, Arc<std::sync::atomic::AtomicBool>);
    impl Store for SlowStore {
        fn insert(&self, row: &Row) -> Result<(), Error> {
            while !self.1.load(std::sync::atomic::Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            self.0.insert(row)
        }
        fn ping(&self) -> Result<(), Error> { Ok(()) }
        fn query(&self, f: &Filter) -> Result<Vec<Row>, Error> { self.0.query(f) }
        fn count(&self, f: &Filter) -> Result<u64, Error> { self.0.count(f) }
        fn list_unshipped(&self, l: u32) -> Result<Vec<Row>, Error> { self.0.list_unshipped(l) }
        fn mark_shipped(&self, ids: &[String]) -> Result<(), Error> { self.0.mark_shipped(ids) }
        fn purge(&self, b: &str, r: bool) -> Result<u64, Error> { self.0.purge(b, r) }
        fn max_monotonic_seq(&self) -> Result<u64, Error> { self.0.max_monotonic_seq() }
    }
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let d = Drainer::new(Box::new(SlowStore(RecordingStore::default(), Arc::clone(&release))), fast_cfg());
    let t0 = std::time::Instant::now();
    for i in 0..10 {
        d.enqueue(make_row(&format!("r-{i}")));
    }
    let took = t0.elapsed();
    release.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(took < Duration::from_secs(2), "enqueues waited on the store: {took:?}");
    assert!(d.flush(Duration::from_secs(5)));
}

#[test]
fn outage_then_recovery_drains_pending() {
    let store = FlakyStore::new(2);
    let succ = Arc::clone(&store.successes);
    let atts = Arc::clone(&store.attempts);
    let d = Drainer::new(Box::new(store), DrainerConfig {
        retry_initial: Duration::from_millis(5),
        retry_max: Duration::from_millis(20),
        retry_jitter: false,
        ..DrainerConfig::default()
    });
    d.enqueue(make_row("r-flaky"));
    assert!(d.flush(Duration::from_secs(3)));
    assert_eq!(*succ.lock().unwrap(), 1);
    assert!(*atts.lock().unwrap() >= 3);
}

#[test]
fn queue_full_blocks_emit_does_not_drop() {
    let d = Arc::new(Drainer::new(Box::new(BrokenStore), DrainerConfig {
        capacity: 2,
        retry_initial: Duration::from_secs(10), // no retry within the test
        retry_max: Duration::from_secs(60),
        retry_jitter: false,
        max_attempts: 50,
        ..DrainerConfig::default()
    }));
    d.enqueue(make_row("r-1"));
    d.enqueue(make_row("r-2"));

    let d2 = Arc::clone(&d);
    let blocked = Arc::new(Mutex::new(false));
    let finished = Arc::new(Mutex::new(false));
    let blocked2 = Arc::clone(&blocked);
    let finished2 = Arc::clone(&finished);

    thread::spawn(move || {
        *blocked2.lock().unwrap() = true;
        d2.enqueue(make_row("r-3"));
        *finished2.lock().unwrap() = true;
    });

    thread::sleep(Duration::from_millis(200));
    assert!(*blocked.lock().unwrap(), "thread should have started");
    assert!(!*finished.lock().unwrap(), "third enqueue must be blocking");

    // stop() releases every slot, so the blocked enqueue returns (false).
    d.stop(Duration::from_secs(1));
    thread::sleep(Duration::from_millis(500));
}

#[test]
fn queue_stats_fields_populated() {
    let store = RecordingStore::default();
    let d = Drainer::new(Box::new(store), fast_cfg());
    d.enqueue(make_row("r-1"));
    assert!(d.flush(Duration::from_secs(1)));

    let stats: serde_json::Value =
        serde_json::from_str(&d.stats_json()).expect("valid stats JSON");

    assert_eq!(stats["depth"], 0);
    assert_eq!(stats["capacity"], 100);
    assert!(stats["high_water"].as_u64().unwrap() >= 1);
    assert_eq!(stats["drained_total"], 1);
    assert_eq!(stats["retry_count_active"], 0);
    assert!(stats["last_error"].is_null());
    assert_eq!(stats["capacity_semantics"], "block");
}

#[test]
fn stats_high_water_monotonic() {
    let store = RecordingStore::default();
    let d = Drainer::new(Box::new(store), DrainerConfig {
        capacity: 10,
        ..fast_cfg()
    });
    for i in 0..5 {
        d.enqueue(make_row(&format!("r-{i}")));
    }
    assert!(d.flush(Duration::from_secs(1)));
    let s1: serde_json::Value = serde_json::from_str(&d.stats_json()).unwrap();
    let hw1 = s1["high_water"].as_u64().unwrap();

    d.enqueue(make_row("r-x"));
    assert!(d.flush(Duration::from_secs(1)));
    let s2: serde_json::Value = serde_json::from_str(&d.stats_json()).unwrap();
    assert!(s2["high_water"].as_u64().unwrap() >= hw1, "high_water must be monotonic");
}

#[test]
fn flush_returns_false_on_timeout() {
    let d = Drainer::new(Box::new(BrokenStore), DrainerConfig {
        retry_initial: Duration::from_secs(10),
        retry_max: Duration::from_secs(60),
        retry_jitter: false,
        ..DrainerConfig::default()
    });
    d.enqueue(make_row("r-1"));
    let result = d.flush(Duration::from_millis(50));
    assert!(!result, "flush must return false when store is down");
}

#[test]
fn dead_letter_after_max_attempts() {
    let d = Drainer::new(Box::new(BrokenStore), DrainerConfig {
        retry_initial: Duration::from_millis(1),
        retry_max: Duration::from_millis(2),
        retry_jitter: false,
        max_attempts: 3,
        capacity: 100,
        ..DrainerConfig::default()
    });
    d.enqueue(make_row("r-dlq"));

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let stats: serde_json::Value = serde_json::from_str(&d.stats_json()).unwrap();
        if stats["dead_lettered_total"].as_u64().unwrap() >= 1 {
            assert_eq!(stats["depth"], 0, "slot must be released after dead-letter");
            break;
        }
        assert!(std::time::Instant::now() < deadline, "dead-letter never fired");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn seq_clash_dead_letters_without_retry() {
    struct ClashStore(Arc<Mutex<usize>>);
    impl Store for ClashStore {
        fn insert(&self, _: &Row) -> Result<(), Error> {
            *self.0.lock().unwrap() += 1;
            Err(Error::SeqClash("node-a/3".into()))
        }
        fn ping(&self) -> Result<(), Error> { Ok(()) }
        fn query(&self, _: &Filter) -> Result<Vec<Row>, Error> { Ok(vec![]) }
        fn count(&self, _: &Filter) -> Result<u64, Error> { Ok(0) }
        fn list_unshipped(&self, _: u32) -> Result<Vec<Row>, Error> { Ok(vec![]) }
        fn mark_shipped(&self, _: &[String]) -> Result<(), Error> { Ok(()) }
        fn purge(&self, _: &str, _: bool) -> Result<u64, Error> { Ok(0) }
        fn max_monotonic_seq(&self) -> Result<u64, Error> { Ok(0) }
    }
    let attempts = Arc::new(Mutex::new(0));
    let d = Drainer::new(Box::new(ClashStore(attempts.clone())), DrainerConfig {
        retry_initial: Duration::from_secs(10),
        retry_max: Duration::from_secs(10),
        retry_jitter: false,
        max_attempts: 50,
        capacity: 100,
        ..DrainerConfig::default()
    });
    d.enqueue(make_row("r-clash"));
    assert!(d.flush(Duration::from_secs(5)), "clash must not wait out a backoff");
    let stats: serde_json::Value = serde_json::from_str(&d.stats_json()).unwrap();
    assert_eq!(stats["dead_lettered_total"], 1);
    assert_eq!(*attempts.lock().unwrap(), 1);
}

/// A seq-0 row gets a fresh seq on each attempt, so its clash (only possible
/// next to a writer that skips the node lock) is retried.
#[test]
fn seq_clash_on_seq_zero_row_is_retried() {
    struct ClashOnceStore(Arc<Mutex<usize>>);
    impl Store for ClashOnceStore {
        fn insert(&self, _: &Row) -> Result<(), Error> {
            let mut n = self.0.lock().unwrap();
            *n += 1;
            if *n == 1 {
                return Err(Error::SeqClash("node/1".into()));
            }
            Ok(())
        }
        fn ping(&self) -> Result<(), Error> { Ok(()) }
        fn query(&self, _: &Filter) -> Result<Vec<Row>, Error> { Ok(vec![]) }
        fn count(&self, _: &Filter) -> Result<u64, Error> { Ok(0) }
        fn list_unshipped(&self, _: u32) -> Result<Vec<Row>, Error> { Ok(vec![]) }
        fn mark_shipped(&self, _: &[String]) -> Result<(), Error> { Ok(()) }
        fn purge(&self, _: &str, _: bool) -> Result<u64, Error> { Ok(0) }
        fn max_monotonic_seq(&self) -> Result<u64, Error> { Ok(0) }
    }
    let attempts = Arc::new(Mutex::new(0));
    let d = Drainer::new(Box::new(ClashOnceStore(attempts.clone())), fast_cfg());
    let mut row = make_row("r-clash-0");
    row.monotonic_seq = 0;
    d.enqueue(row);
    assert!(d.flush(Duration::from_secs(5)));
    let stats: serde_json::Value = serde_json::from_str(&d.stats_json()).unwrap();
    assert_eq!(stats["dead_lettered_total"], 0);
    assert_eq!(stats["drained_total"], 1);
    assert_eq!(*attempts.lock().unwrap(), 2);
}

#[test]
fn flush_targets_rows_at_call_time_not_later_emits() {
    struct SlowStore(RecordingStore);
    impl Store for SlowStore {
        fn insert(&self, row: &Row) -> Result<(), Error> {
            thread::sleep(Duration::from_millis(3));
            self.0.insert(row)
        }
        fn ping(&self) -> Result<(), Error> { Ok(()) }
        fn query(&self, f: &Filter) -> Result<Vec<Row>, Error> { self.0.query(f) }
        fn count(&self, f: &Filter) -> Result<u64, Error> { self.0.count(f) }
        fn list_unshipped(&self, l: u32) -> Result<Vec<Row>, Error> { self.0.list_unshipped(l) }
        fn mark_shipped(&self, ids: &[String]) -> Result<(), Error> { self.0.mark_shipped(ids) }
        fn purge(&self, b: &str, r: bool) -> Result<u64, Error> { self.0.purge(b, r) }
        fn max_monotonic_seq(&self) -> Result<u64, Error> { self.0.max_monotonic_seq() }
    }
    let d = Arc::new(Drainer::new(Box::new(SlowStore(RecordingStore::default())), DrainerConfig {
        capacity: 200,
        ..fast_cfg()
    }));

    // Emit 5 rows then immediately start flushing.
    for i in 0..5 {
        d.enqueue(make_row(&format!("r-{i}")));
    }

    let d2 = Arc::clone(&d);
    let stop_bg = Arc::new(Mutex::new(false));
    let stop2 = Arc::clone(&stop_bg);
    thread::spawn(move || {
        while !*stop2.lock().unwrap() {
            d2.enqueue(make_row("bg"));
            thread::sleep(Duration::from_millis(1));
        }
    });

    // Concurrent enqueues must not keep flush() waiting.
    assert!(d.flush(Duration::from_secs(3)), "flush must complete for rows at call time");
    *stop_bg.lock().unwrap() = true;
}

// The audit_drain_recovered event goes to stderr; this checks the stats
// reset that comes with it.

#[test]
fn recovery_resets_retry_stats() {
    let store = FlakyStore::new(3);
    let d = Drainer::new(Box::new(store), DrainerConfig {
        retry_initial: Duration::from_millis(5),
        retry_max: Duration::from_millis(20),
        retry_jitter: false,
        ..DrainerConfig::default()
    });
    d.enqueue(make_row("r-recover"));
    assert!(d.flush(Duration::from_secs(5)));

    let stats: serde_json::Value = serde_json::from_str(&d.stats_json()).unwrap();
    assert_eq!(stats["retry_count_active"], 0, "retry counter must reset after recovery");
    assert!(stats["last_error"].is_null(), "last_error must clear after recovery");
    assert_eq!(stats["drained_total"], 1);
}

#[test]
fn panicking_store_dead_letters_and_continues() {
    struct PanicStore {
        calls: Arc<Mutex<usize>>,
        panic_until: usize,
        inner: RecordingStore,
    }
    impl Store for PanicStore {
        fn insert(&self, row: &Row) -> Result<(), Error> {
            let mut c = self.calls.lock().unwrap();
            *c += 1;
            let n = *c;
            drop(c);
            if n <= self.panic_until {
                panic!("injected store panic on call {n}");
            }
            self.inner.insert(row)
        }
        fn ping(&self) -> Result<(), Error> { Ok(()) }
        fn query(&self, _: &Filter) -> Result<Vec<Row>, Error> { Ok(vec![]) }
        fn count(&self, _: &Filter) -> Result<u64, Error> { Ok(0) }
        fn list_unshipped(&self, _: u32) -> Result<Vec<Row>, Error> { Ok(vec![]) }
        fn mark_shipped(&self, _: &[String]) -> Result<(), Error> { Ok(()) }
        fn purge(&self, _: &str, _: bool) -> Result<u64, Error> { Ok(0) }
        fn max_monotonic_seq(&self) -> Result<u64, Error> { Ok(0) }
    }

    let good = RecordingStore::default();
    let rows_ref = Arc::clone(&good.rows);
    let store = PanicStore {
        calls: Arc::new(Mutex::new(0)),
        panic_until: 1,
        inner: good,
    };
    let d = Drainer::new(Box::new(store), DrainerConfig {
        retry_initial: Duration::from_millis(5),
        retry_max: Duration::from_millis(20),
        retry_jitter: false,
        max_attempts: 50,
        ..DrainerConfig::default()
    });

    // The first row panics and is dead-lettered; the second still drains.
    d.enqueue(make_row("r-panic"));
    d.enqueue(make_row("r-ok"));
    assert!(d.flush(Duration::from_secs(5)));

    let stats: serde_json::Value = serde_json::from_str(&d.stats_json()).unwrap();
    assert_eq!(stats["dead_lettered_total"], 1, "panicking row must be dead-lettered");
    assert_eq!(rows_ref.lock().unwrap().len(), 1, "second row must drain normally");
    assert_eq!(stats["depth"], 0, "queue must be empty after flush");
}

#[test]
fn backoff_jitter_does_not_panic_and_drains() {
    let store = FlakyStore::new(2);
    let succ = Arc::clone(&store.successes);
    let d = Drainer::new(Box::new(store), DrainerConfig {
        retry_initial: Duration::from_millis(5),
        retry_max: Duration::from_millis(50),
        retry_jitter: true,
        ..DrainerConfig::default()
    });
    d.enqueue(make_row("r-jitter"));
    assert!(d.flush(Duration::from_secs(5)));
    assert_eq!(*succ.lock().unwrap(), 1);
}

/// A store whose inserts wait until the gate opens, so rows hold their slots.
#[derive(Clone, Default)]
struct GatedStore {
    gate: Arc<(Mutex<bool>, std::sync::Condvar)>,
    rows: RecordingStore,
}

impl GatedStore {
    fn open(&self) {
        *self.gate.0.lock().unwrap() = true;
        self.gate.1.notify_all();
    }
}

impl Store for GatedStore {
    fn insert(&self, row: &Row) -> Result<(), Error> {
        let mut open = self.gate.0.lock().unwrap();
        while !*open {
            open = self.gate.1.wait(open).unwrap();
        }
        drop(open);
        self.rows.insert(row)
    }
    fn ping(&self) -> Result<(), Error> { Ok(()) }
    fn query(&self, _: &Filter) -> Result<Vec<Row>, Error> { Ok(vec![]) }
    fn count(&self, _: &Filter) -> Result<u64, Error> { Ok(0) }
    fn list_unshipped(&self, _: u32) -> Result<Vec<Row>, Error> { Ok(vec![]) }
    fn mark_shipped(&self, _: &[String]) -> Result<(), Error> { Ok(()) }
    fn purge(&self, _: &str, _: bool) -> Result<u64, Error> { Ok(0) }
    fn max_monotonic_seq(&self) -> Result<u64, Error> { Ok(0) }
}

fn gated_drainer(capacity: usize, on_full: OnFull) -> (Arc<Drainer>, GatedStore, Arc<Mutex<Vec<serde_json::Value>>>) {
    let store = GatedStore::default();
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let d = Drainer::with_hooks(
        Box::new(store.clone()),
        DrainerConfig { capacity, on_full, ..fast_cfg() },
        DrainerHooks {
            sys_log: Some(Arc::new(move |line: &str| sink.lock().unwrap().push(serde_json::from_str(line).unwrap()))),
            ..DrainerHooks::default()
        },
    );
    (d, store, events)
}

fn threshold_events(events: &Mutex<Vec<serde_json::Value>>) -> Vec<(String, u64)> {
    events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e["event"].as_str().is_some_and(|n| n.starts_with("audit_queue_")))
        .map(|e| (e["event"].as_str().unwrap().to_owned(), e["depth"].as_u64().unwrap()))
        .collect()
}

/// With on_full warn_only, an enqueue at capacity returns at once and the
/// row is taken: depth passes capacity, each threshold event fires once, and
/// stats report capacity_semantics "warn_only", as in the JS drainer.
#[test]
fn warn_only_never_blocks_and_warns() {
    let (d, store, events) = gated_drainer(4, OnFull::WarnOnly);
    let d2 = Arc::clone(&d);
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for i in 0..10 {
            assert!(d2.enqueue(make_row(&format!("w-{i}"))));
        }
        tx.send(()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(2)).expect("enqueue blocked at capacity");
    let s = d.stats();
    assert_eq!((s.depth, s.high_water, s.capacity, s.capacity_semantics), (10, 10, 4, "warn_only"));
    assert_eq!(
        threshold_events(&events),
        vec![("audit_queue_high_water".to_owned(), 2), ("audit_queue_near_full".to_owned(), 4)]
    );
    store.open();
    assert!(d.flush(Duration::from_secs(5)));
    assert_eq!(store.rows.rows.lock().unwrap().len(), 10);
    assert_eq!(d.stats().depth, 0);

    // Below half, both thresholds re-arm for the next surge.
    let (d, store, events) = gated_drainer(4, OnFull::WarnOnly);
    for i in 0..6 {
        d.enqueue(make_row(&format!("x-{i}")));
    }
    store.open();
    assert!(d.flush(Duration::from_secs(5)));
    *store.gate.0.lock().unwrap() = false;
    for i in 0..6 {
        d.enqueue(make_row(&format!("y-{i}")));
    }
    assert_eq!(threshold_events(&events).len(), 4, "{:?}", threshold_events(&events));
    store.open();
    assert!(d.flush(Duration::from_secs(5)));
}

/// The default on_full blocks an enqueue at capacity until a slot frees,
/// and stats report capacity_semantics "block".
#[test]
fn block_waits_at_capacity() {
    let (d, store, _events) = gated_drainer(2, OnFull::Block);
    assert_eq!(DrainerConfig::default().on_full, OnFull::Block);
    d.enqueue(make_row("b-0"));
    d.enqueue(make_row("b-1"));
    let d2 = Arc::clone(&d);
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        d2.enqueue(make_row("b-2"));
        tx.send(()).unwrap();
    });
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "enqueue at capacity did not block");
    let s = d.stats();
    assert_eq!((s.depth, s.capacity_semantics), (2, "block"));
    store.open();
    rx.recv_timeout(Duration::from_secs(2)).expect("enqueue stayed blocked after slots freed");
    assert!(d.flush(Duration::from_secs(5)));
    assert_eq!(store.rows.rows.lock().unwrap().len(), 3);
}
