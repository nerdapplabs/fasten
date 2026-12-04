//! Bounded drainer close: `Drainer::stop_within` and
//! `fasten_drainer_close_within` return by their deadline when the store is
//! stuck in an insert, report what was not stored, and leave nothing behind
//! that a later store close or a stuck call finishing could trip over.

use std::ffi::{c_void, CStr, CString};
use std::os::raw::c_char;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use fasten_core::drainer::{Drainer, DrainerConfig, DrainerHooks, StopReport};
use fasten_core::error::Error;
use fasten_core::row::Row;
use fasten_core::store::{Filter, Store};
use fasten_core::FastenErrorCode;

/// A gate an insert can wait on: closed until `open`.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    cv: Condvar,
    waiting: AtomicUsize,
}

impl Gate {
    fn wait(&self) {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let mut open = self.open.lock().unwrap();
        while !*open {
            open = self.cv.wait(open).unwrap();
        }
    }
    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }
    fn wait_for_waiter(&self) {
        let t0 = Instant::now();
        while self.waiting.load(Ordering::SeqCst) == 0 {
            assert!(t0.elapsed() < Duration::from_secs(5), "insert never started");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Inserts of the row `hang` wait on the gate; `fail` makes the rest fail.
struct HangStore {
    gate: Arc<Gate>,
    stored: Arc<Mutex<Vec<String>>>,
    fail: bool,
}

impl Store for HangStore {
    fn insert(&self, row: &Row) -> Result<(), Error> {
        if row.id == "hang" {
            self.gate.wait();
        }
        if self.fail {
            return Err(Error::CallbackFailed(1));
        }
        self.stored.lock().unwrap().push(row.id.clone());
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

fn row(id: &str) -> Row {
    Row { id: id.into(), ..Row::default() }
}

type Events = Arc<Mutex<Vec<serde_json::Value>>>;

fn drainer(fail: bool) -> (Arc<Drainer>, Arc<Gate>, Arc<Mutex<Vec<String>>>, Events) {
    let gate = Arc::new(Gate::default());
    let stored = Arc::new(Mutex::new(Vec::new()));
    let events: Events = Arc::default();
    let sink = Arc::clone(&events);
    let store = HangStore { gate: Arc::clone(&gate), stored: Arc::clone(&stored), fail };
    let d = Drainer::with_hooks(
        Box::new(store),
        DrainerConfig { capacity: 10, retry_initial: Duration::from_millis(5), retry_max: Duration::from_millis(5), retry_jitter: false, ..DrainerConfig::default() },
        DrainerHooks { sys_log: Some(Arc::new(move |l: &str| sink.lock().unwrap().push(serde_json::from_str(l).unwrap()))), ..DrainerHooks::default() },
    );
    (d, gate, stored, events)
}

fn lost_events(events: &Events) -> Vec<(String, String)> {
    events.lock().unwrap().iter()
        .filter(|e| e["event"] == "audit_drain_lost_at_stop")
        .map(|e| (e["row_id"].as_str().unwrap().to_owned(), e["error_type"].as_str().unwrap().to_owned()))
        .collect()
}

/// A stuck insert: stop_within returns near its deadline, reports the stuck
/// row and the queued ones lost, and once the stuck call returns the thread
/// stores nothing more and sends no event.
#[test]
fn stuck_insert_returns_by_the_deadline() {
    for _ in 0..20 {
        let (d, gate, stored, events) = drainer(false);
        d.enqueue(row("hang"));
        gate.wait_for_waiter();
        d.enqueue(row("q1"));
        d.enqueue(row("q2"));
        let t0 = Instant::now();
        let report = d.stop_within(Duration::from_millis(100));
        let took = t0.elapsed();
        assert!(took >= Duration::from_millis(100) && took < Duration::from_millis(600), "{took:?}");
        assert_eq!(report, StopReport { stopped: false, lost_row_ids: vec!["hang".into(), "q1".into(), "q2".into()] });
        let stop_timeout = |id: &str| (id.to_owned(), "stop_timeout".to_owned());
        assert_eq!(lost_events(&events), vec![stop_timeout("hang"), stop_timeout("q1"), stop_timeout("q2")]);
        assert!(!d.finished());
        let seen = events.lock().unwrap().len();
        drop(d);
        gate.open();
        let t0 = Instant::now();
        while stored.lock().unwrap().is_empty() {
            assert!(t0.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(1));
        }
        thread::sleep(Duration::from_millis(20));
        assert_eq!(*stored.lock().unwrap(), vec!["hang".to_owned()], "queued rows reported lost were stored");
        assert_eq!(events.lock().unwrap().len(), seen, "the left-behind thread sent an event");
    }
}

/// Without a stuck insert, stop_within does what stop does: queued rows get
/// their final attempt, and those that fail it are the lost ones.
#[test]
fn no_stuck_insert_is_a_plain_stop() {
    let (d, _gate, stored, events) = drainer(false);
    for i in 0..5 {
        d.enqueue(row(&format!("ok-{i}")));
    }
    let report = d.stop_within(Duration::from_secs(5));
    assert_eq!(report, StopReport { stopped: true, lost_row_ids: vec![] });
    assert_eq!(stored.lock().unwrap().len(), 5);
    assert!(lost_events(&events).is_empty());
    assert!(d.finished());

    let (d, _gate, _stored, events) = drainer(true);
    let (plain, _g, _s, plain_events) = drainer(true);
    for i in 0..3 {
        d.enqueue(row(&format!("f-{i}")));
        plain.enqueue(row(&format!("f-{i}")));
    }
    let report = d.stop_within(Duration::from_secs(5));
    plain.stop(Duration::from_secs(5));
    assert!(report.stopped);
    let ids = |ev: &Events| lost_events(ev).into_iter().map(|(id, _)| id).collect::<Vec<_>>();
    assert_eq!(report.lost_row_ids, ids(&events));
    assert_eq!(ids(&events), ids(&plain_events), "stop_within and stop report different rows");
}

// C ABI

#[repr(C)]
struct FastenStore {
    _private: [u8; 0],
}

type InsertFn = unsafe extern "C" fn(*const c_char, *mut c_void) -> i32;

extern "C" {
    fn fasten_store_from_callback(insert: Option<InsertFn>, userdata: *mut c_void, out_err: *mut *mut c_char) -> *mut FastenStore;
    fn fasten_store_close(store: *mut FastenStore);
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_drainer_start(
        store: *mut FastenStore, config_json: *const c_char,
        sys_log: Option<extern "C" fn(*const c_char, *mut c_void)>, sys_log_userdata: *mut c_void,
        on_stored: Option<extern "C" fn(*const c_char, *mut c_void)>, on_stored_userdata: *mut c_void,
        out_err: *mut *mut c_char,
    ) -> FastenErrorCode;
    fn fasten_drainer_enqueue(store: *mut FastenStore, row_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_close_within(store: *mut FastenStore, timeout_ms: u64, out_report_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
}

/// The callback's state, one per run: a hang gate for the row `hang`.
struct Host {
    gate: Gate,
    calls: AtomicUsize,
    returned: AtomicBool,
}

unsafe extern "C" fn insert(json: *const c_char, ud: *mut c_void) -> i32 {
    let host = &*ud.cast::<Host>();
    host.calls.fetch_add(1, Ordering::SeqCst);
    if CStr::from_ptr(json).to_str().unwrap().contains(r#""id":"hang""#) {
        host.gate.wait();
        host.returned.store(true, Ordering::SeqCst);
    }
    0
}

fn row_json(id: &str) -> CString {
    CString::new(serde_json::json!({
        "id": id, "wire_version": "1", "origin_id": id, "monotonic_seq": 1u64,
        "timestamp": "2026-01-01T00:00:00Z", "code": "T", "action": "a", "severity": "info",
        "service_id": "s", "source_node_id": "n", "actor": "u", "actor_kind": "user",
        "target": "t", "category": "c", "domain": "d", "method": "sdk", "request_id": "q",
        "detail": {},
    }).to_string()).unwrap()
}

unsafe fn start(h: *mut FastenStore) -> FastenErrorCode {
    let cfg = CString::new(r#"{"capacity":10}"#).unwrap();
    let mut err = null_mut();
    let rc = fasten_drainer_start(h, cfg.as_ptr(), None, null_mut(), None, null_mut(), &mut err);
    if !err.is_null() {
        fasten_store_free_str(err);
    }
    rc
}

/// Over the C ABI: close_within returns by the deadline with the lost ids;
/// a new drainer is refused while the old thread is stuck and starts once
/// it returns; closing the store while the thread is still stuck is safe,
/// and the thread finishing afterwards touches nothing freed.
#[test]
fn c_abi_close_within_a_stuck_callback() {
    for round in 0..50 {
        // Leaked: the host keeps its userdata valid for as long as a call
        // into the callback may still return.
        let host: &'static Host = Box::leak(Box::new(Host { gate: Gate::default(), calls: AtomicUsize::new(0), returned: AtomicBool::new(false) }));
        let ud = std::ptr::from_ref(host).cast_mut().cast::<c_void>();
        unsafe {
            let h = fasten_store_from_callback(Some(insert), ud, null_mut());
            assert!(!h.is_null());
            assert_eq!(start(h), FastenErrorCode::Ok);
            for id in ["hang", "q1", "q2"] {
                assert_eq!(fasten_drainer_enqueue(h, row_json(id).as_ptr(), null_mut()), FastenErrorCode::Ok);
                if id == "hang" {
                    host.gate.wait_for_waiter();
                }
            }
            let mut out = null_mut();
            let t0 = Instant::now();
            assert_eq!(fasten_drainer_close_within(h, 50, &mut out, null_mut()), FastenErrorCode::Ok);
            assert!(t0.elapsed() < Duration::from_millis(500), "{:?}", t0.elapsed());
            let report: serde_json::Value = serde_json::from_str(CStr::from_ptr(out).to_str().unwrap()).unwrap();
            fasten_store_free_str(out);
            assert_eq!(report, serde_json::json!({"stopped": false, "lost_row_ids": ["hang", "q1", "q2"]}));
            assert_eq!(start(h), FastenErrorCode::ErrDrainerStopped);

            if round % 2 == 0 {
                // The store closes with the thread still stuck.
                fasten_store_close(h);
                host.gate.open();
            } else {
                // Once the stuck call returns, a drainer starts again.
                host.gate.open();
                let t0 = Instant::now();
                while start(h) != FastenErrorCode::Ok {
                    assert!(t0.elapsed() < Duration::from_secs(5), "start still refused");
                    thread::sleep(Duration::from_millis(1));
                }
                assert_eq!(fasten_drainer_close_within(h, 1000, null_mut(), null_mut()), FastenErrorCode::Ok);
                fasten_store_close(h);
            }
            let t0 = Instant::now();
            while !host.returned.load(Ordering::SeqCst) {
                assert!(t0.elapsed() < Duration::from_secs(5));
                thread::sleep(Duration::from_millis(1));
            }
            // Give the left-behind thread time to run its exit path.
            thread::sleep(Duration::from_millis(5));
            assert_eq!(host.calls.load(Ordering::SeqCst), 1, "a row reported lost reached the callback");
        }
    }
}

/// A start on another thread while close_within is still waiting on a
/// stuck insert is refused, as it is once close_within has returned.
#[test]
fn c_abi_start_during_close_within_is_refused() {
    let host: &'static Host = Box::leak(Box::new(Host { gate: Gate::default(), calls: AtomicUsize::new(0), returned: AtomicBool::new(false) }));
    let ud = std::ptr::from_ref(host).cast_mut().cast::<c_void>();
    unsafe {
        let h = fasten_store_from_callback(Some(insert), ud, null_mut());
        assert_eq!(start(h), FastenErrorCode::Ok);
        assert_eq!(fasten_drainer_enqueue(h, row_json("hang").as_ptr(), null_mut()), FastenErrorCode::Ok);
        host.gate.wait_for_waiter();
        let addr = h as usize;
        let closer = thread::spawn(move || fasten_drainer_close_within(addr as *mut FastenStore, 500, null_mut(), null_mut()));
        thread::sleep(Duration::from_millis(100));
        assert!(!closer.is_finished());
        assert_eq!(start(h), FastenErrorCode::ErrDrainerStopped, "started while the old thread is stuck");
        assert_eq!(closer.join().unwrap(), FastenErrorCode::Ok);
        assert_eq!(start(h), FastenErrorCode::ErrDrainerStopped);
        host.gate.open();
        let t0 = Instant::now();
        while start(h) != FastenErrorCode::Ok {
            assert!(t0.elapsed() < Duration::from_secs(5), "start still refused");
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(fasten_drainer_close_within(h, 1000, null_mut(), null_mut()), FastenErrorCode::Ok);
        fasten_store_close(h);
    }
}

/// Closing with no drainer installed reports nothing lost.
#[test]
fn c_abi_close_within_without_a_drainer() {
    unsafe {
        let host: &'static Host = Box::leak(Box::new(Host { gate: Gate::default(), calls: AtomicUsize::new(0), returned: AtomicBool::new(false) }));
        let h = fasten_store_from_callback(Some(insert), std::ptr::from_ref(host).cast_mut().cast(), null_mut());
        let mut out = null_mut();
        assert_eq!(fasten_drainer_close_within(h, 10, &mut out, null_mut()), FastenErrorCode::Ok);
        assert_eq!(CStr::from_ptr(out).to_str().unwrap(), r#"{"stopped":true,"lost_row_ids":[]}"#);
        fasten_store_free_str(out);
        assert_eq!(fasten_drainer_close_within(null_mut(), 10, null_mut(), null_mut()), FastenErrorCode::ErrNullArg);
        fasten_store_close(h);
    }
}

/// A start racing a close_within that leaves the old thread stuck is
/// refused, or wins the race and waits for that thread as it retires it:
/// it never returns with a new drainer beside the stuck one.
#[test]
fn c_abi_start_racing_close_within_never_runs_beside_a_stuck_thread() {
    for round in 0..200 {
        let host: &'static Host = Box::leak(Box::new(Host { gate: Gate::default(), calls: AtomicUsize::new(0), returned: AtomicBool::new(false) }));
        let ud = std::ptr::from_ref(host).cast_mut().cast::<c_void>();
        unsafe {
            let h = fasten_store_from_callback(Some(insert), ud, null_mut());
            assert_eq!(start(h), FastenErrorCode::Ok);
            assert_eq!(fasten_drainer_enqueue(h, row_json("hang").as_ptr(), null_mut()), FastenErrorCode::Ok);
            host.gate.wait_for_waiter();
            let addr = h as usize;
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let b = Arc::clone(&barrier);
            let starter = thread::spawn(move || {
                b.wait();
                start(addr as *mut FastenStore)
            });
            barrier.wait();
            assert_eq!(fasten_drainer_close_within(h, 20, null_mut(), null_mut()), FastenErrorCode::Ok);
            let t0 = Instant::now();
            while !starter.is_finished() && t0.elapsed() < Duration::from_millis(20) {
                thread::sleep(Duration::from_millis(1));
            }
            let early = starter.is_finished();
            host.gate.open();
            let rc = starter.join().unwrap();
            assert!(!(early && rc == FastenErrorCode::Ok), "round {round}: a drainer started beside the stuck thread");
            assert_eq!(fasten_drainer_close_within(h, 1000, null_mut(), null_mut()), FastenErrorCode::Ok);
            fasten_store_close(h);
        }
    }
}
