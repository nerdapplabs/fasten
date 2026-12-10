//! Queues addressed by id over the C ABI (spec/drainer-conformance.md §11):
//! the §7 vectors through `fasten_queue_*` and a pull-mode pump, stale ids,
//! replace, refused submits, bounded close with a stuck pump, settle misuse
//! and the reject table.

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fasten_core::drainer::DrainerConfig;
use fasten_core::error::Error;
use fasten_core::queue::{sqlite_code_rejects_row, Backing, Queue, QueueConfig, Settle};
use fasten_core::row::Row;
use fasten_core::store::{Filter, Store};
use fasten_core::FastenErrorCode;
use serde_json::{json, Value};

#[repr(C)]
struct FastenStore {
    _private: [u8; 0],
}

extern "C" {
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_store_connect(backend: *const c_char, connstr: *const c_char, table: *const c_char, options_json: *const c_char, out_store: *mut *mut FastenStore, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_close(store: *mut FastenStore);
    fn fasten_row_build(input_json: *const c_char, out_row_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_open(store: *mut FastenStore, config_json: *const c_char, replaces_id: u64, out_id: *mut u64, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_open_pull(config_json: *const c_char, replaces_id: u64, out_id: *mut u64, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_submit(id: u64, row_json: *const c_char, out_result_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_next(id: u64, timeout_ms: u64, out_item_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_settle(id: u64, token: u64, result_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_flush(id: u64, timeout_ms: u64, out_fully_drained: *mut c_int, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_stats_json(id: u64, out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_close(id: u64, timeout_ms: u64, out_report_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_wake(id: u64, out_err: *mut *mut c_char) -> FastenErrorCode;
}

type Fail = (FastenErrorCode, String);

fn take(p: *mut c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    unsafe { fasten_store_free_str(p) };
    s
}

/// Run a call that fills an output string and an error string.
fn out(f: impl FnOnce(*mut *mut c_char, *mut *mut c_char) -> FastenErrorCode) -> Result<String, Fail> {
    let (mut o, mut e) = (null_mut(), null_mut());
    let code = f(&mut o, &mut e);
    let (o, e) = (take(o), take(e));
    if code == FastenErrorCode::Ok { Ok(o) } else { Err((code, e)) }
}

fn cfg_c(cfg: &str) -> Option<CString> {
    (!cfg.is_empty()).then(|| CString::new(cfg).unwrap())
}

fn open_pull_with(cfg: &str, replaces: u64) -> Result<u64, Fail> {
    let cfg = cfg_c(cfg);
    let mut id = 0;
    out(|_, e| unsafe { fasten_queue_open_pull(cfg.as_ref().map_or(null(), |c| c.as_ptr()), replaces, &mut id, e) })?;
    Ok(id)
}

fn open_pull(cfg: &str) -> u64 {
    open_pull_with(cfg, 0).unwrap()
}

fn submit(id: u64, row: &str) -> Result<Value, Fail> {
    let row = CString::new(row).unwrap();
    out(|o, e| unsafe { fasten_queue_submit(id, row.as_ptr(), o, e) }).map(|s| serde_json::from_str(&s).unwrap())
}

fn next(id: u64, ms: u64) -> Result<Value, Fail> {
    out(|o, e| unsafe { fasten_queue_next(id, ms, o, e) }).map(|s| serde_json::from_str(&s).unwrap())
}

fn settle(id: u64, token: u64, result: &Value) -> Result<(), Fail> {
    let r = CString::new(result.to_string()).unwrap();
    out(|_, e| unsafe { fasten_queue_settle(id, token, r.as_ptr(), e) }).map(|_| ())
}

fn flush(id: u64, ms: u64) -> Result<bool, Fail> {
    let mut drained: c_int = -1;
    out(|_, e| unsafe { fasten_queue_flush(id, ms, &mut drained, e) })?;
    Ok(drained == 1)
}

fn stats(id: u64) -> Result<Value, Fail> {
    out(|o, e| unsafe { fasten_queue_stats_json(id, o, e) }).map(|s| serde_json::from_str(&s).unwrap())
}

fn close(id: u64, ms: u64) -> Result<Value, Fail> {
    out(|o, e| unsafe { fasten_queue_close(id, ms, o, e) }).map(|s| serde_json::from_str(&s).unwrap())
}

fn row(id: &str) -> String {
    serde_json::to_string(&Row { id: id.into(), ..Row::default() }).unwrap()
}

fn ok() -> Value {
    json!({ "ok": true })
}

fn store_down() -> Value {
    json!({ "ok": false, "error_type": "StoreDown" })
}

const FAST: &str = r#"{"capacity":100,"retry_initial_ms":10,"retry_max_ms":50,"retry_jitter":false}"#;

/// What a pump thread saw, in order.
#[derive(Default)]
struct Seen {
    inserts: Vec<String>,
    sys: Vec<Value>,
    stored: Vec<Value>,
    closed: bool,
}

impl Seen {
    fn events(&self) -> Vec<String> {
        self.sys.iter().map(|e| e["event"].as_str().unwrap().to_owned()).collect()
    }
    fn count(&self, event: &str) -> usize {
        self.sys.iter().filter(|e| e["event"] == event).count()
    }
}

struct Pump {
    seen: Arc<Mutex<Seen>>,
    thread: Option<JoinHandle<()>>,
}

impl Pump {
    /// Pump `id` until `Closed`, settling each insert with `answer(row id,
    /// how many inserts of that row came before)`.
    fn spawn(id: u64, answer: impl Fn(&str, usize) -> Value + Send + 'static) -> Pump {
        let seen = Arc::new(Mutex::new(Seen::default()));
        let s = Arc::clone(&seen);
        let thread = thread::spawn(move || loop {
            let item = next(id, 50).expect("next");
            match item["kind"].as_str().unwrap() {
                "insert" => {
                    let row_id = item["row"]["id"].as_str().unwrap().to_owned();
                    let before = s.lock().unwrap().inserts.iter().filter(|r| **r == row_id).count();
                    let result = answer(&row_id, before);
                    s.lock().unwrap().inserts.push(row_id);
                    settle(id, item["token"].as_u64().unwrap(), &result).expect("settle");
                }
                "sys" => s.lock().unwrap().sys.push(item["line"].clone()),
                "stored" => s.lock().unwrap().stored.push(item["row"].clone()),
                "timeout" => {}
                "closed" => {
                    s.lock().unwrap().closed = true;
                    return;
                }
                k => panic!("unknown item kind {k}"),
            }
        });
        Pump { seen, thread: Some(thread) }
    }

    /// Close the queue and wait for the pump to be handed `Closed`, which
    /// it may have been already.
    fn finish(mut self, id: u64) -> Seen {
        if let Err(e) = close(id, 5000) {
            assert_eq!(e.0, FastenErrorCode::ErrDrainerStopped, "{e:?}");
        }
        self.thread.take().unwrap().join().unwrap();
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

/// Take items with no pump thread until `Closed`, answering nothing.
fn drain_items(id: u64) -> Vec<Value> {
    let mut items = Vec::new();
    let t0 = Instant::now();
    loop {
        assert!(t0.elapsed() < Duration::from_secs(10), "no Closed: {items:?}");
        let item = next(id, 100).unwrap();
        match item["kind"].as_str().unwrap() {
            "timeout" => {}
            "closed" => return items,
            _ => items.push(item),
        }
    }
}

/// The next insert, keeping the items taken before it in `skipped`.
fn next_insert(id: u64, skipped: &mut Vec<Value>) -> Value {
    let t0 = Instant::now();
    loop {
        let item = next(id, 1000).unwrap();
        match item["kind"].as_str().unwrap() {
            "insert" => return item,
            // A wake, such as the row before finishing, returns early.
            "timeout" => assert!(t0.elapsed() < Duration::from_secs(10), "no insert"),
            _ => skipped.push(item),
        }
    }
}

fn sys_events(items: &[Value]) -> Vec<(String, Value)> {
    items.iter().filter(|i| i["kind"] == "sys")
        .map(|i| (i["line"]["event"].as_str().unwrap().to_owned(), i["line"].clone()))
        .collect()
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < Duration::from_secs(10), "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(1));
    }
}

// --- §7 vectors through the id API -----------------------------------------

#[test]
fn v1_happy_path() {
    let id = open_pull(FAST);
    let pump = Pump::spawn(id, |_, _| ok());
    assert_eq!(submit(id, &row("u-1")).unwrap(), json!({ "queued": true }));
    assert_eq!(submit(id, &row("u-2")).unwrap(), json!({ "queued": true }));
    assert!(flush(id, 1000).unwrap());
    let seen = pump.finish(id);
    assert_eq!(seen.inserts, ["u-1", "u-2"]);
    assert!(seen.closed);
}

/// V-2, V-3 and V-6 are about the raise strategy, which has no queue. A
/// queue's counterparts: an id that names no queue is `DRAINER_STOPPED`
/// everywhere, and flush on an empty queue returns at once.
#[test]
fn v3_v6_no_queue_and_empty_flush() {
    for id in [0, u64::MAX] {
        assert_eq!(stats(id).unwrap_err().0, FastenErrorCode::ErrDrainerStopped);
    }
    let id = open_pull(FAST);
    let t0 = Instant::now();
    assert!(flush(id, 10_000).unwrap());
    assert!(t0.elapsed() < Duration::from_secs(2), "flush of an empty queue waited for its timeout");
    close(id, 1000).unwrap();
    assert!(drain_items(id).is_empty());
}

#[test]
fn v4_outage_then_recovery() {
    let id = open_pull(FAST);
    let pump = Pump::spawn(id, |_, before| if before < 2 { store_down() } else { ok() });
    submit(id, &row("u-1")).unwrap();
    assert!(flush(id, 2000).unwrap());
    assert_eq!(stats(id).unwrap()["drained_total"], 1);
    let seen = pump.finish(id);
    assert!(seen.inserts.len() >= 3, "{:?}", seen.inserts);
}

#[test]
fn v5_stats_after_drain() {
    let id = open_pull(FAST);
    let pump = Pump::spawn(id, |_, _| ok());
    submit(id, &row("u-1")).unwrap();
    assert!(flush(id, 1000).unwrap());
    let s = stats(id).unwrap();
    assert_eq!(s["depth"], 0);
    assert_eq!(s["capacity"], 100);
    assert!(s["high_water"].as_u64().unwrap() >= 1);
    assert_eq!(s["drained_total"], 1);
    assert_eq!(s["retry_count_active"], 0);
    assert_eq!(s["last_error"], Value::Null);
    for field in ["lost_total", "unstored_total", "events_dropped", "dead_lettered_total"] {
        assert_eq!(s[field], 0, "{field}: {s}");
    }
    pump.finish(id);
}

#[test]
fn v7_high_water_is_monotonic() {
    let id = open_pull(r#"{"capacity":10}"#);
    let pump = Pump::spawn(id, |_, _| ok());
    for i in 0..5 {
        submit(id, &row(&format!("a{i}"))).unwrap();
    }
    assert!(flush(id, 1000).unwrap());
    let hw1 = stats(id).unwrap()["high_water"].as_u64().unwrap();
    submit(id, &row("b")).unwrap();
    assert!(flush(id, 1000).unwrap());
    let hw2 = stats(id).unwrap()["high_water"].as_u64().unwrap();
    assert!(hw2 >= hw1);
    pump.finish(id);
}

#[test]
fn v8_threshold_debouncing() {
    let id = open_pull(r#"{"capacity":10}"#);
    let pump = Pump::spawn(id, |_, _| {
        thread::sleep(Duration::from_millis(20));
        ok()
    });
    let threads: Vec<_> = (0..8).map(|i| thread::spawn(move || submit(id, &row(&format!("r{i}"))).unwrap())).collect();
    for t in threads {
        assert_eq!(t.join().unwrap(), json!({ "queued": true }));
    }
    assert!(flush(id, 5000).unwrap());
    let seen = pump.finish(id);
    assert!(seen.count("audit_queue_high_water") <= 1);
    assert!(seen.count("audit_queue_near_full") <= 1);
}

#[test]
fn v10_dead_letter_after_max_attempts() {
    let id = open_pull(r#"{"max_attempts":3,"retry_initial_ms":1,"retry_max_ms":5,"retry_jitter":false}"#);
    let pump = Pump::spawn(id, |_, _| store_down());
    submit(id, &row("u-1")).unwrap();
    assert!(flush(id, 2000).unwrap());
    let s = stats(id).unwrap();
    assert_eq!(s["dead_lettered_total"], 1);
    assert_eq!(s["unstored_total"], 1);
    assert_eq!(s["depth"], 0);
    let seen = pump.finish(id);
    assert_eq!(seen.inserts.len(), 3);
    let dl: Vec<_> = seen.sys.iter().filter(|e| e["event"] == "audit_drain_dead_letter").collect();
    assert_eq!(dl.len(), 1);
    assert_eq!((dl[0]["row_id"].as_str(), dl[0]["last_error"].as_str()), (Some("u-1"), Some("StoreDown")));
}

#[test]
fn v11_drain_state_events_in_order() {
    let id = open_pull(r#"{"retry_initial_ms":10,"retry_max_ms":20,"retry_jitter":false,"max_attempts":50}"#);
    let pump = Pump::spawn(id, |_, before| if before < 5 { store_down() } else { ok() });
    submit(id, &row("u-1")).unwrap();
    assert!(flush(id, 5000).unwrap());
    let seen = pump.finish(id);
    let drain: Vec<_> = seen.events().into_iter().filter(|e| e.starts_with("audit_drain_")).collect();
    assert_eq!(drain, ["audit_drain_failed", "audit_drain_degraded", "audit_drain_recovered"]);
}

/// V-9 and V-12: a row submitted while the queue closes is refused with
/// `audit_drain_abandoned` and stored inline, `audit_drain_stored_inline`
/// or `audit_sync_fallback_failed` after it. Once the close has finished a
/// submit is `DRAINER_STOPPED` and nothing is emitted.
#[test]
fn v9_v12_submit_while_closing_stores_inline() {
    for fail_inline in [false, true] {
        let gate = Arc::new(Gate::default());
        let store = Arc::new(GateStore { gate: Arc::clone(&gate), fail: fail_inline, stored: Mutex::default() });
        let q = core_queue(Arc::clone(&store) as Arc<dyn Store>);
        let id = q.id();
        drop(q);
        submit(id, &row("hang")).unwrap();
        gate.wait_for_waiter();
        let closer = thread::spawn(move || close(id, 5000).unwrap());
        let mut n = 0;
        let refused = loop {
            let r = submit(id, &row(&format!("late{n}"))).unwrap();
            if r["queued"] == false {
                break r;
            }
            n += 1;
            thread::sleep(Duration::from_millis(1));
        };
        let late = format!("late{n}");
        if fail_inline {
            assert_eq!(refused, json!({ "queued": false, "stored": false, "error_type": "StoreDown" }));
        } else {
            assert_eq!((&refused["stored"], &refused["row"]["id"]), (&json!(true), &json!(late)));
            assert!(store.stored.lock().unwrap().contains(&late));
        }
        gate.open();
        closer.join().unwrap();
        assert_eq!(submit(id, &row("after")).unwrap_err().0, FastenErrorCode::ErrDrainerStopped);
        let events = sys_events(&drain_items(id));
        let for_late: Vec<_> = events.iter().filter(|(_, l)| l["row_id"] == json!(late)).map(|(e, _)| e.as_str()).collect();
        let second = if fail_inline { "audit_sync_fallback_failed" } else { "audit_drain_stored_inline" };
        assert_eq!(for_late, ["audit_drain_abandoned", second]);
        let abandoned = events.iter().find(|(e, _)| e == "audit_drain_abandoned").unwrap();
        assert_eq!(abandoned.1["reason"], "drainer_stopped");
        assert!(!events.iter().any(|(_, l)| l["row_id"] == "after"), "a submit after close emitted: {events:?}");
    }
}

/// In pull mode a refused row comes back as an insert token: the caller
/// stores it and settles the token, and the settle sends the inline event.
#[test]
fn pull_mode_refused_row_is_an_inline_token() {
    let id = open_pull(r#"{"capacity":1}"#);
    let mut items = Vec::new();
    submit(id, &row("first")).unwrap();
    let item = next_insert(id, &mut items);
    // On the pump thread with the one slot taken: waiting would deadlock.
    let refused = submit(id, &row("second")).unwrap();
    let token = refused["insert_token"].as_u64().expect("insert_token");
    assert_eq!(refused["queued"], false);
    settle(id, token, &ok()).unwrap();
    assert_eq!(settle(id, token, &ok()).unwrap_err().0, FastenErrorCode::ErrNullArg, "an inline token settled twice");
    settle(id, item["token"].as_u64().unwrap(), &ok()).unwrap();
    assert!(flush(id, 1000).unwrap());
    let inline_failed = {
        let r = submit(id, &row("third")).unwrap();
        assert_eq!(r, json!({ "queued": true }));
        let item = next_insert(id, &mut items);
        let refused = submit(id, &row("fourth")).unwrap();
        settle(id, refused["insert_token"].as_u64().unwrap(), &json!({ "ok": false, "sqlstate": "08006" })).unwrap();
        settle(id, item["token"].as_u64().unwrap(), &ok()).unwrap();
        "fourth"
    };
    close(id, 1000).unwrap();
    items.extend(drain_items(id));
    let events = sys_events(&items);
    let of = |rid: &str| -> Vec<(String, Value)> {
        events.iter().filter(|(_, l)| l["row_id"] == rid).cloned().collect()
    };
    let second = of("second");
    assert_eq!(second.iter().map(|(e, _)| e.as_str()).collect::<Vec<_>>(), ["audit_drain_abandoned", "audit_drain_stored_inline"]);
    assert_eq!(second[0].1["reason"], "queue_full_on_pump_thread");
    let fourth = of(inline_failed);
    assert_eq!(fourth.iter().map(|(e, _)| e.as_str()).collect::<Vec<_>>(), ["audit_drain_abandoned", "audit_sync_fallback_failed"]);
    assert_eq!(fourth[1].1["error_type"], "Store");
}

/// A settle that cannot be read but still says `"rejected": true` is a
/// rejection: the row is dead-lettered, not retried.
#[test]
fn unreadable_settle_keeps_rejected() {
    let id = open_pull(FAST);
    submit(id, &row("bad")).unwrap();
    let mut skipped = Vec::new();
    let item = next_insert(id, &mut skipped);
    let bad = CString::new(r#"{"ok":false,"rejected":true,"sqlite_code":"x"}"#).unwrap();
    let code = unsafe { fasten_queue_settle(id, item["token"].as_u64().unwrap(), bad.as_ptr(), null_mut()) };
    assert_eq!(code, FastenErrorCode::ErrBadJson);
    assert!(flush(id, 2000).unwrap(), "a rejected row is not retried");
    let s = stats(id).unwrap();
    assert_eq!((s["dead_lettered_total"].as_u64(), s["drained_total"].as_u64()), (Some(1), Some(0)), "{s}");
    close(id, 1000).unwrap();
    skipped.extend(drain_items(id));
    assert!(!skipped.iter().any(|i| i["kind"] == "insert"), "the row came back: {skipped:?}");
}

/// A thread that submits and pumps cannot wait for a slot before its first
/// `next`: until some thread has called `next`, a full `block` queue in pull
/// mode refuses the row as it does on the pump thread.
#[test]
fn pull_mode_full_queue_before_the_first_next_does_not_hang() {
    let id = open_pull(r#"{"capacity":1}"#);
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let results: Vec<Value> = (0..4).map(|i| submit(id, &row(&format!("r{i}"))).unwrap()).collect();
        tx.send(results).unwrap();
    });
    let results = rx.recv_timeout(Duration::from_secs(10)).expect("a submit before the first next waited for a slot");
    let tokens: Vec<u64> = results.iter().filter_map(|r| r["insert_token"].as_u64()).collect();
    assert!(!tokens.is_empty(), "the queue holds one row and one insert, so a later submit is refused: {results:?}");
    for &t in &tokens {
        settle(id, t, &ok()).unwrap();
    }
    let pump = Pump::spawn(id, |_, _| ok());
    assert!(flush(id, 5000).unwrap());
    let seen = pump.finish(id);
    assert_eq!(seen.inserts.len() + tokens.len(), 4, "every row is stored once: {:?}", seen.inserts);
    let refused: Vec<_> = seen.sys.iter().filter(|l| l["event"] == "audit_drain_abandoned").collect();
    assert_eq!(refused.len(), tokens.len());
    assert!(refused.iter().all(|l| l["reason"] == "queue_full_on_pump_thread"), "{refused:?}");
}

// --- Stale ids, open errors -------------------------------------------------

#[test]
fn stale_id_is_drainer_stopped_everywhere() {
    let id = open_pull(FAST);
    close(id, 1000).unwrap();
    // Closed but not yet handed to the pump: still addressable.
    assert_eq!(submit(id, &row("x")).unwrap_err().0, FastenErrorCode::ErrDrainerStopped);
    stats(id).unwrap();
    assert_eq!(close(id, 0).unwrap(), json!({ "stopped": true, "lost_row_ids": [] }));
    assert_eq!(next(id, 0).unwrap()["kind"], "closed");
    let stopped = FastenErrorCode::ErrDrainerStopped;
    assert_eq!(next(id, 0).unwrap_err().0, stopped);
    assert_eq!(submit(id, &row("x")).unwrap_err().0, stopped);
    assert_eq!(settle(id, 1, &ok()).unwrap_err().0, stopped);
    assert_eq!(flush(id, 10).unwrap_err().0, stopped);
    assert_eq!(stats(id).unwrap_err().0, stopped);
    assert_eq!(close(id, 10).unwrap_err().0, stopped);
    let newer = open_pull(FAST);
    assert!(newer > id, "ids are reused");
    close(newer, 0).unwrap();
}

#[test]
fn open_refuses_bad_config() {
    for cfg in [r#"{"capacity":0}"#, r#"{"bogus":1}"#, r#"{"notify_stored":"yes"}"#, "[1]", r#"{"notify_stored":true}"#] {
        assert!(open_pull_with(cfg, 0).is_err(), "{cfg}");
    }
    let mut id = 0;
    assert_eq!(unsafe { fasten_queue_open_pull(null(), 0, null_mut(), null_mut()) }, FastenErrorCode::ErrNullArg);
    assert_eq!(unsafe { fasten_queue_open(null_mut(), null(), 0, &mut id, null_mut()) }, FastenErrorCode::ErrNullArg);
    assert_eq!(unsafe { fasten_queue_next(1, 0, null_mut(), null_mut()) }, FastenErrorCode::ErrNullArg);
}

// --- A core store -----------------------------------------------------------

fn build_row(target: &str) -> String {
    let meta = json!({
        "id": "ORDER_PLACED", "domain": "order", "category": "billing", "action": "create",
        "severity": "info", "description": "d", "emitter": "svc", "retention_class": "medium",
        "high_volume": false, "pii_in_detail": false, "declared_unused": false, "detail_passthrough_keys": [],
    });
    let input = json!({ "code": "ORDER_PLACED", "target": target, "service_id": "api", "source_node_id": "n1",
                        "meta": meta, "detail": { "n": 1 } });
    let input = CString::new(input.to_string()).unwrap();
    out(|o, e| unsafe { fasten_row_build(input.as_ptr(), o, e) }).unwrap()
}

/// V-1 over a fasten-core SQLite store with `notify_stored`: each stored
/// row comes back to the pump as stored.
#[test]
fn core_store_notifies_stored_rows() {
    let (backend, conn, table) = (CString::new("sqlite").unwrap(), CString::new(":memory:").unwrap(), CString::new("audit_log").unwrap());
    let mut store = null_mut();
    assert_eq!(unsafe { fasten_store_connect(backend.as_ptr(), conn.as_ptr(), table.as_ptr(), null(), &mut store, null_mut()) }, FastenErrorCode::Ok);
    let cfg = CString::new(r#"{"notify_stored":true}"#).unwrap();
    let mut id = 0;
    out(|_, e| unsafe { fasten_queue_open(store, cfg.as_ptr(), 0, &mut id, e) }).unwrap();
    let pump = Pump::spawn(id, |_, _| panic!("a core queue handed out an insert"));
    let rows = [build_row("o-1"), build_row("o-2")];
    for r in &rows {
        assert_eq!(submit(id, r).unwrap(), json!({ "queued": true }));
    }
    assert!(flush(id, 2000).unwrap());
    let seen = pump.finish(id);
    let seqs: Vec<_> = seen.stored.iter().map(|r| r["monotonic_seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, [1, 2]);
    assert_eq!(seen.stored[0]["detail"], json!({ "n": 1 }));
    unsafe { fasten_store_close(store) };
}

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
        wait_until("the insert to start", || self.waiting.load(Ordering::SeqCst) > 0);
    }
}

/// Inserts of `hang` wait on the gate; with `fail` the others fail.
struct GateStore {
    gate: Arc<Gate>,
    fail: bool,
    stored: Mutex<Vec<String>>,
}

impl Store for GateStore {
    fn insert(&self, row: &Row) -> Result<(), Error> {
        if row.id == "hang" {
            self.gate.wait();
        } else if self.fail {
            return Err(Error::Store("StoreDown".into()));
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

fn core_queue(store: Arc<dyn Store>) -> Arc<Queue> {
    let drainer = DrainerConfig { capacity: 10, retry_initial: Duration::from_millis(5), retry_max: Duration::from_millis(5), retry_jitter: false, ..DrainerConfig::default() };
    Queue::open(Backing::Core { store, returns_rows: false }, QueueConfig { drainer, notify_stored: false }, None).unwrap()
}

/// A core store call a bounded close left behind that stores its row after
/// all: lost, then recovered.
#[test]
fn core_store_call_left_by_close_is_recovered() {
    let gate = Arc::new(Gate::default());
    let store = Arc::new(GateStore { gate: Arc::clone(&gate), fail: false, stored: Mutex::default() });
    let id = core_queue(store.clone()).id();
    submit(id, &row("hang")).unwrap();
    gate.wait_for_waiter();
    submit(id, &row("queued")).unwrap();
    let report = close(id, 100).unwrap();
    assert_eq!(report, json!({ "stopped": false, "lost_row_ids": ["hang", "queued"] }));
    gate.open();
    wait_until("the left-behind call to store", || !store.stored.lock().unwrap().is_empty());
    let events = sys_events(&drain_items(id));
    let names: Vec<_> = events.iter().map(|(e, _)| e.as_str()).collect();
    assert_eq!(names, ["audit_drain_lost_at_stop", "audit_drain_lost_at_stop", "audit_drain_recovered_at_stop"]);
    assert_eq!(events[2].1["row_ids"], json!(["hang"]));
    assert_eq!(*store.stored.lock().unwrap(), ["hang"]);
}

// --- Bounded close with a stuck pump ----------------------------------------

/// The pump holds an insert past the close deadline: the row is reported
/// lost; a late successful settle reports it recovered, a late failure
/// changes nothing. Then the pump gets `Closed` and the id is gone.
#[test]
fn stuck_pump_past_close_is_lost_then_recovered() {
    for late_ok in [true, false] {
        let id = open_pull(FAST);
        submit(id, &row("a")).unwrap();
        submit(id, &row("b")).unwrap();
        let item = next(id, 1000).unwrap();
        assert_eq!((item["kind"].as_str(), item["row"]["id"].as_str()), (Some("insert"), Some("a")));
        let t0 = Instant::now();
        let report = close(id, 100).unwrap();
        assert!(t0.elapsed() < Duration::from_millis(1000));
        assert_eq!(report, json!({ "stopped": false, "lost_row_ids": ["a", "b"] }));
        assert_eq!(stats(id).unwrap()["lost_total"], 2);
        let token = item["token"].as_u64().unwrap();
        settle(id, token, &if late_ok { ok() } else { store_down() }).unwrap();
        assert_eq!(settle(id, token, &ok()).unwrap_err().0, FastenErrorCode::ErrNullArg);
        let items = drain_items(id);
        assert!(items.iter().all(|i| i["kind"] == "sys"), "{items:?}");
        let events = sys_events(&items);
        let names: Vec<_> = events.iter().map(|(e, _)| e.as_str()).collect();
        let mut want = vec!["audit_drain_lost_at_stop", "audit_drain_lost_at_stop"];
        if late_ok {
            want.push("audit_drain_recovered_at_stop");
        }
        assert_eq!(names, want);
        if late_ok {
            assert_eq!(events[2].1["row_ids"], json!(["a"]));
        }
        assert_eq!(next(id, 0).unwrap_err().0, FastenErrorCode::ErrDrainerStopped);
    }
}

/// An insert the pump never took is withdrawn at the deadline: lost, and
/// the pump never sees it.
#[test]
fn untaken_insert_is_withdrawn_at_close() {
    let id = open_pull(FAST);
    submit(id, &row("a")).unwrap();
    thread::sleep(Duration::from_millis(20));
    assert_eq!(close(id, 30).unwrap(), json!({ "stopped": false, "lost_row_ids": ["a"] }));
    let items = drain_items(id);
    let names: Vec<_> = sys_events(&items).into_iter().map(|(e, _)| e).collect();
    assert_eq!(names, ["audit_drain_lost_at_stop"], "{items:?}");
}

/// Close with a deadline of 0 does not wait, even with a pump answering.
#[test]
fn close_with_zero_deadline_returns_at_once() {
    let id = open_pull(FAST);
    let taken = Arc::new(AtomicBool::new(false));
    let t = Arc::clone(&taken);
    let pump = Pump::spawn(id, move |_, _| {
        t.store(true, Ordering::SeqCst);
        thread::sleep(Duration::from_secs(3));
        ok()
    });
    submit(id, &row("a")).unwrap();
    wait_until("the pump to take the insert", || taken.load(Ordering::SeqCst));
    let t0 = Instant::now();
    let report = close(id, 0).unwrap();
    assert!(t0.elapsed() < Duration::from_secs(1), "close(0) waited for the insert: {:?}", t0.elapsed());
    assert_eq!(report["stopped"], false);
    let seen = pump.finish(id);
    assert_eq!(seen.count("audit_drain_lost_at_stop"), 1);
    assert_eq!(seen.count("audit_drain_recovered_at_stop"), 1);
}

// --- Settle misuse and the reject table -------------------------------------

#[test]
fn settle_misuse_is_refused() {
    let id = open_pull(FAST);
    assert_eq!(settle(id, 0, &ok()).unwrap_err().0, FastenErrorCode::ErrNullArg);
    assert_eq!(settle(id, 99, &ok()).unwrap_err().0, FastenErrorCode::ErrNullArg);
    submit(id, &row("a")).unwrap();
    let item = next(id, 1000).unwrap();
    let token = item["token"].as_u64().unwrap();
    settle(id, token, &ok()).unwrap();
    let (code, msg) = settle(id, token, &ok()).unwrap_err();
    assert_eq!(code, FastenErrorCode::ErrNullArg);
    assert!(msg.contains("not outstanding"), "{msg}");
    assert!(flush(id, 1000).unwrap());
    assert_eq!(stats(id).unwrap()["drained_total"], 1);
    close(id, 1000).unwrap();
    drain_items(id);
}

/// A settle with keys it does not know is read; one that cannot be read
/// fails its token as a store error, so the drainer retries the row and
/// flush and close finish.
#[test]
fn settle_takes_unknown_keys_and_fails_an_unreadable_one() {
    let id = open_pull(FAST);
    submit(id, &row("a")).unwrap();
    let mut skipped = Vec::new();
    let item = next_insert(id, &mut skipped);
    settle(id, item["token"].as_u64().unwrap(), &json!({ "ok": true, "elapsed_ms": 3 })).unwrap();
    assert!(flush(id, 1000).unwrap());

    for bad in [Some("not json"), Some(r#"{"ok":"yes"}"#), None] {
        submit(id, &row("b")).unwrap();
        let item = next_insert(id, &mut skipped);
        let token = item["token"].as_u64().unwrap();
        let bad = bad.map(|b| CString::new(b).unwrap());
        let code = unsafe { fasten_queue_settle(id, token, bad.as_ref().map_or(null(), |b| b.as_ptr()), null_mut()) };
        assert_eq!(code, if bad.is_some() { FastenErrorCode::ErrBadJson } else { FastenErrorCode::ErrNullArg });
        assert!(settle(id, token, &ok()).unwrap_err().1.contains("not outstanding"));
        let retry = next_insert(id, &mut skipped);
        assert_eq!(retry["row"]["id"], "b");
        settle(id, retry["token"].as_u64().unwrap(), &ok()).unwrap();
        assert!(flush(id, 1000).unwrap());
    }
    let failed: Vec<_> = sys_events(&skipped).into_iter().filter(|(e, _)| e == "audit_drain_failed").collect();
    assert!(failed.iter().all(|(_, l)| l["error"] == "SettleUnreadable"), "{failed:?}");
    assert_eq!(stats(id).unwrap()["drained_total"], 4);
    close(id, 1000).unwrap();
    drain_items(id);
}

/// A submit with nowhere to put its result is refused before it does
/// anything: a pull-mode refusal's token would be lost with the result.
#[test]
fn submit_without_a_result_pointer_is_refused() {
    let id = open_pull(FAST);
    let r = CString::new(row("a")).unwrap();
    assert_eq!(unsafe { fasten_queue_submit(id, r.as_ptr(), null_mut(), null_mut()) }, FastenErrorCode::ErrNullArg);
    assert_eq!(stats(id).unwrap()["depth"], 0);
    assert_eq!(close(id, 1000).unwrap(), json!({ "stopped": true, "lost_row_ids": [] }));
    assert!(drain_items(id).is_empty());
}

#[test]
fn reject_table() {
    let s = |v: Value| -> Settle { serde_json::from_value(v).unwrap() };
    for v in [json!({ "ok": false, "rejected": true }), json!({ "ok": false, "sqlstate": "23505" }),
              json!({ "ok": false, "sqlstate": "22001" }), json!({ "ok": false, "sqlstate": "54000" }),
              json!({ "ok": false, "sqlite_code": 19 }), json!({ "ok": false, "sqlite_code": 2067 }),
              json!({ "ok": false, "sqlite_code": 1555 }), json!({ "ok": false, "sqlite_code": 20 })] {
        assert!(s(v.clone()).rejects_row(), "{v}");
    }
    for v in [json!({ "ok": false }), json!({ "ok": false, "sqlstate": "40001" }), json!({ "ok": false, "sqlstate": "08006" }),
              json!({ "ok": false, "sqlstate": "2" }), json!({ "ok": false, "sqlite_code": 5 }),
              json!({ "ok": false, "sqlite_code": 517 }), json!({ "ok": false, "sqlite_code": 1 })] {
        assert!(!s(v.clone()).rejects_row(), "{v}");
    }
    assert!(sqlite_code_rejects_row(275) && !sqlite_code_rejects_row(261));
}

/// A rejected row is dead-lettered at once under the type the settle names,
/// or `RowRejected`; a transient error is retried. A message is never
/// recorded.
#[test]
fn rejected_settle_dead_letters_at_once() {
    let cases = [
        (json!({ "ok": false, "sqlstate": "23505", "message": "secret-value" }), 1, "RowRejected"),
        (json!({ "ok": false, "rejected": true, "error_type": "AuditStoreRejected" }), 1, "AuditStoreRejected"),
        (json!({ "ok": false, "sqlite_code": 2067 }), 1, "RowRejected"),
        (json!({ "ok": false, "sqlstate": "40001", "message": "secret-value" }), 3, "Store"),
    ];
    for (answer, attempts, last_error) in cases {
        let id = open_pull(r#"{"max_attempts":3,"retry_initial_ms":1,"retry_max_ms":2,"retry_jitter":false}"#);
        let a = answer.clone();
        let pump = Pump::spawn(id, move |_, _| a.clone());
        submit(id, &row("r")).unwrap();
        assert!(flush(id, 2000).unwrap());
        let seen = pump.finish(id);
        assert_eq!(seen.inserts.len(), attempts, "{answer}");
        let dl = seen.sys.iter().find(|e| e["event"] == "audit_drain_dead_letter").expect("dead letter");
        assert_eq!(dl["last_error"], last_error, "{answer}");
        assert!(!seen.sys.iter().any(|e| e.to_string().contains("secret-value")), "{answer}");
    }
}

// --- One pump ---------------------------------------------------------------

#[test]
fn second_pump_is_refused() {
    let id = open_pull(FAST);
    // Each side may be the one refused while the other is in next.
    let first = thread::spawn(move || loop {
        if let Ok(item) = next(id, 3000) {
            return item;
        }
    });
    // The first pump is waiting once a second next is refused.
    let t0 = Instant::now();
    let (code, msg) = loop {
        match next(id, 0) {
            Err(e) => break e,
            Ok(item) => assert_eq!(item["kind"], "timeout"),
        }
        assert!(t0.elapsed() < Duration::from_secs(2), "the first pump never started waiting");
        thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(code, FastenErrorCode::ErrNullArg);
    assert!(msg.contains("another thread"), "{msg}");
    submit(id, &row("a")).unwrap();
    let item = first.join().unwrap();
    assert_eq!(item["kind"], "insert");
    settle(id, item["token"].as_u64().unwrap(), &ok()).unwrap();
    close(id, 1000).unwrap();
    drain_items(id);
}

// --- Replace ----------------------------------------------------------------

/// A replaced queue that cannot drain is closed within the retire deadline
/// and the new queue reports `audit_drain_install_incomplete`. Flush on the
/// new queue covers the old one meanwhile.
#[test]
fn replace_reports_install_incomplete() {
    let old = open_pull(FAST);
    submit(old, &row("stuck")).unwrap();
    let new = open_pull_with(FAST, old).unwrap();
    assert_ne!(new, old);
    let pump = Pump::spawn(new, |_, _| ok());
    submit(new, &row("fresh")).unwrap();
    assert!(!flush(new, 200).unwrap(), "flush ignored the replaced queue");
    wait_until("install_incomplete", || pump.seen.lock().unwrap().count("audit_drain_install_incomplete") == 1);
    let seen = pump.finish(new);
    assert_eq!(seen.inserts, ["fresh"]);
    let ev = seen.sys.iter().find(|e| e["event"] == "audit_drain_install_incomplete").unwrap();
    assert_eq!((&ev["flushed"], &ev["unstored"]), (&json!(false), &json!(1)));
    let old_events: Vec<_> = sys_events(&drain_items(old)).into_iter().map(|(e, l)| (e, l["row_id"].clone())).collect();
    assert_eq!(old_events, [("audit_drain_lost_at_stop".to_owned(), json!("stuck"))]);
}

/// A close while the old queue is retiring covers it: a row the old queue
/// loses is in the close report.
#[test]
fn close_reports_rows_a_retiring_queue_lost() {
    let old = open_pull(FAST);
    submit(old, &row("stuck")).unwrap();
    let new = open_pull_with(FAST, old).unwrap();
    let report = close(new, 200).unwrap();
    assert_eq!(report["lost_row_ids"], json!(["stuck"]));
    drain_items(new);
    drain_items(old);
}

fn core_queue_replacing(store: Arc<dyn Store>, replaces: Option<Arc<Queue>>) -> Arc<Queue> {
    let drainer = DrainerConfig { capacity: 10, retry_initial: Duration::from_millis(5), retry_max: Duration::from_millis(5), retry_jitter: false, ..DrainerConfig::default() };
    Queue::open(Backing::Core { store, returns_rows: false }, QueueConfig { drainer, notify_stored: false }, replaces).unwrap()
}

/// A close of the new queue while the old one is closing on a thread of
/// its own brings that close forward and reports what it loses.
#[test]
fn close_shares_a_retiring_queue_closing_elsewhere() {
    let gate = Arc::new(Gate::default());
    let store: Arc<dyn Store> = Arc::new(GateStore { gate: Arc::clone(&gate), fail: false, stored: Mutex::default() });
    let old = core_queue_replacing(Arc::clone(&store), None);
    submit(old.id(), &row("hang")).unwrap();
    gate.wait_for_waiter();
    let new = core_queue_replacing(store, Some(Arc::clone(&old)));
    let old_closer = {
        let old = Arc::clone(&old);
        thread::spawn(move || old.close(Duration::from_secs(20)))
    };
    thread::sleep(Duration::from_millis(100));
    let t0 = Instant::now();
    let report = new.close(Duration::from_millis(200));
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    assert_eq!(report.lost_row_ids, ["hang"]);
    assert_eq!(old_closer.join().unwrap().lost_row_ids, ["hang"]);
    gate.open();
    drain_items(new.id());
    drain_items(old.id());
}

/// The pump is not handed `Closed` while a queue this one replaced is
/// still retiring, so the `audit_drain_install_incomplete` it ends with is
/// taken.
#[test]
fn closed_waits_for_a_retiring_queue() {
    let gate = Arc::new(Gate::default());
    let store: Arc<dyn Store> = Arc::new(GateStore { gate: Arc::clone(&gate), fail: false, stored: Mutex::default() });
    let old = core_queue_replacing(Arc::clone(&store), None);
    submit(old.id(), &row("hang")).unwrap();
    gate.wait_for_waiter();
    let new = core_queue_replacing(store, Some(Arc::clone(&old)));
    assert_eq!(new.close(Duration::from_millis(50)).lost_row_ids, ["hang"]);
    let events: Vec<_> = sys_events(&drain_items(new.id())).into_iter().map(|(e, _)| e).collect();
    assert_eq!(events, ["audit_drain_install_incomplete"]);
    gate.open();
    drain_items(old.id());
}

/// A retirement that finishes while the new queue's close is still
/// stopping its own drainer: the row the old queue lost is in the report.
#[test]
fn close_reports_a_retirement_that_finished_meanwhile() {
    for round in 0..10 {
        let failing: Arc<dyn Store> = Arc::new(GateStore { gate: Arc::new(Gate::default()), fail: true, stored: Mutex::default() });
        let drainer = DrainerConfig { capacity: 10, max_attempts: 1_000_000, retry_initial: Duration::from_millis(5), retry_max: Duration::from_millis(5), retry_jitter: false, ..DrainerConfig::default() };
        let old = Queue::open(Backing::Core { store: failing, returns_rows: false }, QueueConfig { drainer, notify_stored: false }, None).unwrap();
        submit(old.id(), &row("old")).unwrap();
        let gate = Arc::new(Gate::default());
        let store: Arc<dyn Store> = Arc::new(GateStore { gate: Arc::clone(&gate), fail: false, stored: Mutex::default() });
        let new = core_queue_replacing(store, Some(Arc::clone(&old)));
        submit(new.id(), &row("hang")).unwrap();
        gate.wait_for_waiter();
        let report = new.close(Duration::from_millis(300));
        let old_report = old.close(Duration::ZERO);
        assert_eq!(old_report.lost_row_ids, ["old"], "round {round}");
        assert_eq!(report.lost_row_ids, ["hang", "old"], "round {round}");
        gate.open();
        drain_items(new.id());
        drain_items(old.id());
    }
}

/// Inserts of `slow` wait on one gate, of `hang` on another.
struct TwoGateStore {
    slow: Gate,
    hang: Gate,
}

impl Store for TwoGateStore {
    fn insert(&self, row: &Row) -> Result<(), Error> {
        match row.id.as_str() {
            "slow" => self.slow.wait(),
            "hang" => self.hang.wait(),
            _ => {}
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

/// A submit refused while closing that is still storing its row inline
/// holds `Closed` back until it finishes, and its event is taken.
#[test]
fn closed_waits_for_an_inline_submit() {
    let store = Arc::new(TwoGateStore { slow: Gate::default(), hang: Gate::default() });
    let id = core_queue(store.clone()).id();
    submit(id, &row("slow")).unwrap();
    store.slow.wait_for_waiter();
    let closer = thread::spawn(move || close(id, 5000).unwrap());
    thread::sleep(Duration::from_millis(100));
    let inline = thread::spawn(move || submit(id, &row("hang")).unwrap());
    store.hang.wait_for_waiter();
    store.slow.open();
    assert_eq!(closer.join().unwrap(), json!({ "stopped": true, "lost_row_ids": [] }));
    let mut items = Vec::new();
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_millis(300) {
        let item = next(id, 50).unwrap();
        assert_ne!(item["kind"], "closed", "Closed while an inline submit was storing");
        if item["kind"] != "timeout" {
            items.push(item);
        }
    }
    store.hang.open();
    assert_eq!(inline.join().unwrap()["stored"], true);
    items.extend(drain_items(id));
    let events: Vec<_> = sys_events(&items).into_iter().map(|(e, _)| e).collect();
    assert_eq!(events, ["audit_drain_abandoned", "audit_drain_stored_inline"]);
}

/// A replaced queue that drains is retired quietly.
#[test]
fn replace_of_a_draining_queue_is_quiet() {
    let old = open_pull(FAST);
    let old_pump = Pump::spawn(old, |_, _| ok());
    submit(old, &row("a")).unwrap();
    let new = open_pull_with(FAST, old).unwrap();
    let pump = Pump::spawn(new, |_, _| ok());
    assert!(flush(new, 5000).unwrap());
    wait_until("the old queue's Closed", || old_pump.seen.lock().unwrap().closed);
    assert_eq!(old_pump.seen.lock().unwrap().inserts, ["a"]);
    let seen = pump.finish(new);
    assert_eq!(seen.count("audit_drain_install_incomplete"), 0);
    // A replaces_id that names no queue is ignored.
    let other = open_pull_with(FAST, old).unwrap();
    close(other, 0).unwrap();
    drain_items(other);
}

// --- Outbox bound -----------------------------------------------------------

/// A pump that stops pulling costs bounded memory. Dead letters are kept
/// over other events, and when only they are left the oldest go, with up
/// to 100 of their row ids in `audit_queue_events_dropped` and the rest
/// counted: every row is accounted.
#[test]
fn outbox_full_of_dead_letters_names_the_rows_it_drops() {
    let gate = Arc::new(Gate::default());
    gate.open();
    let store = Arc::new(GateStore { gate, fail: true, stored: Mutex::default() });
    let drainer = DrainerConfig { capacity: 100_000, max_attempts: 1, ..DrainerConfig::default() };
    let q = Queue::open(Backing::Core { store, returns_rows: false }, QueueConfig { drainer, notify_stored: false }, None).unwrap();
    let id = q.id();
    let rows: u64 = 10_300;
    for i in 0..rows {
        submit(id, &row(&format!("r{i}"))).unwrap();
    }
    assert!(flush(id, 30_000).unwrap());
    let dropped = stats(id).unwrap()["events_dropped"].as_u64().unwrap();
    assert!(dropped >= 300, "{dropped}");
    assert_eq!(q.events_dropped(), dropped);
    assert_eq!(q.stats().dead_lettered_total as u64, rows);
    let first = next(id, 0).unwrap();
    let line = &first["line"];
    assert_eq!(line["event"], "audit_queue_events_dropped");
    assert_eq!(line["dropped"], dropped);
    assert!(line.get("stored_row_ids").is_none(), "{line}");
    let ids = line["row_ids"].as_array().unwrap();
    assert_eq!(ids.len(), 100);
    let omitted = line["row_ids_omitted"].as_u64().unwrap();
    assert!(omitted >= 200, "{omitted}");
    let mut seen: HashSet<String> = ids.iter().map(|v| v.as_str().unwrap().to_owned()).collect();
    close(id, 1000).unwrap();
    let rest = drain_items(id);
    assert!(rest.len() <= 10_000, "{}", rest.len());
    seen.extend(sys_events(&rest).into_iter().filter(|(e, _)| e == "audit_drain_dead_letter")
        .map(|(_, l)| l["row_id"].as_str().unwrap().to_owned()));
    assert_eq!(seen.len() as u64 + omitted, rows);
}

/// Stored rows dropped from a full outbox are named apart from rows whose
/// loss was dropped.
#[test]
fn dropped_stored_rows_are_named_apart() {
    let (backend, conn, table) = (CString::new("sqlite").unwrap(), CString::new(":memory:").unwrap(), CString::new("audit_log").unwrap());
    let mut store = null_mut();
    assert_eq!(unsafe { fasten_store_connect(backend.as_ptr(), conn.as_ptr(), table.as_ptr(), null(), &mut store, null_mut()) }, FastenErrorCode::Ok);
    let cfg = CString::new(r#"{"capacity":100000,"notify_stored":true}"#).unwrap();
    let mut id = 0;
    out(|_, e| unsafe { fasten_queue_open(store, cfg.as_ptr(), 0, &mut id, e) }).unwrap();
    for _ in 0..10_150 {
        submit(id, &build_row("o")).unwrap();
    }
    assert!(flush(id, 30_000).unwrap());
    let line = next(id, 0).unwrap()["line"].clone();
    assert_eq!(line["event"], "audit_queue_events_dropped");
    assert_eq!(line["dropped"], 150);
    assert!(line.get("row_ids").is_none(), "{line}");
    assert_eq!(line["stored_row_ids"].as_array().unwrap().len(), 100);
    assert_eq!(line["stored_row_ids_omitted"], 50);
    close(id, 1000).unwrap();
    drain_items(id);
    unsafe { fasten_store_close(store) };
}

// --- Stress -----------------------------------------------------------------

/// Submitters race a close with a short deadline while the pump answers
/// with small delays. Every row queued is either stored on time or
/// reported lost; a lost row the pump stored late is reported recovered;
/// a refused row is stored inline by its submitter. Nothing is both stored
/// on time and lost, and nothing goes missing.
#[test]
fn stress_close_races_submit_and_pump() {
    for round in 0..150_u64 {
        let id = open_pull(r#"{"capacity":8,"retry_initial_ms":1,"retry_max_ms":2,"retry_jitter":false}"#);
        let stored = Arc::new(Mutex::new(HashSet::<String>::new()));
        let st = Arc::clone(&stored);
        let pump = Pump::spawn(id, move |rid, _| {
            if rid.len() % 3 == 0 {
                thread::sleep(Duration::from_micros(300));
            }
            st.lock().unwrap().insert(rid.to_owned());
            ok()
        });
        let stop = Arc::new(AtomicBool::new(false));
        let submitters: Vec<_> = (0..3).map(|t| {
            let stop = Arc::clone(&stop);
            let stored = Arc::clone(&stored);
            thread::spawn(move || {
                let (mut queued, mut inline) = (Vec::new(), Vec::new());
                for n in 0.. {
                    if stop.load(Ordering::Relaxed) && n > 5 {
                        break;
                    }
                    let rid = format!("r{t}-{n}");
                    match submit(id, &row(&rid)) {
                        Ok(r) if r["queued"] == true => queued.push(rid),
                        Ok(r) => {
                            let token = r["insert_token"].as_u64().unwrap();
                            stored.lock().unwrap().insert(rid.clone());
                            settle(id, token, &ok()).unwrap();
                            inline.push(rid);
                        }
                        Err((FastenErrorCode::ErrDrainerStopped, _)) => break,
                        Err(e) => panic!("{e:?}"),
                    }
                }
                (queued, inline)
            })
        }).collect();
        thread::sleep(Duration::from_micros(200 + (round % 7) * 300));
        let report = close(id, round % 4).unwrap();
        stop.store(true, Ordering::Relaxed);
        let (mut queued, mut inline) = (HashSet::new(), HashSet::new());
        for s in submitters {
            let (q, i) = s.join().unwrap();
            queued.extend(q);
            inline.extend(i);
        }
        let seen = pump.finish(id);
        let stored = stored.lock().unwrap().clone();
        let lost: HashSet<String> = report["lost_row_ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect();
        let lost_events: HashSet<String> = seen.sys.iter().filter(|e| e["event"] == "audit_drain_lost_at_stop")
            .map(|e| e["row_id"].as_str().unwrap().to_owned()).collect();
        let recovered: HashSet<String> = seen.sys.iter().filter(|e| e["event"] == "audit_drain_recovered_at_stop")
            .flat_map(|e| e["row_ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect::<Vec<_>>()).collect();
        assert_eq!(lost, lost_events, "round {round}");
        for rid in &queued {
            let (s, l, r) = (stored.contains(rid), lost.contains(rid), recovered.contains(rid));
            assert!(s || l, "round {round}: {rid} neither stored nor reported lost");
            assert_eq!(s && l, r, "round {round}: {rid} stored={s} lost={l} recovered={r}");
        }
        for rid in &inline {
            assert!(!lost.contains(rid), "round {round}: inline row {rid} reported lost");
        }
        assert_eq!(seen.count("audit_drain_stored_inline"), inline.len(), "round {round}");
        assert_eq!(seen.count("audit_drain_recovered_at_stop"), recovered.len(), "round {round}: a row recovered twice");
        assert!(lost.is_subset(&queued), "round {round}");
    }
}

// --- Wakes --------------------------------------------------------------------

/// Well under the 20 to 50 ms a pump that polls would take to notice.
const WAKE_WITHIN: Duration = Duration::from_millis(25);

/// A pump thread in one long `next`: the item, and when it came back.
fn waiting_pump(id: u64) -> JoinHandle<(Value, Instant)> {
    let pump = thread::spawn(move || {
        let item = next(id, 10_000).unwrap();
        (item, Instant::now())
    });
    thread::sleep(Duration::from_millis(100));
    assert!(!pump.is_finished(), "the pump did not wait");
    pump
}

fn woken_by(pump: JoinHandle<(Value, Instant)>, at: Instant) {
    let (item, back) = pump.join().unwrap();
    assert_eq!(item, json!({ "kind": "timeout" }));
    let after = back.saturating_duration_since(at);
    assert!(after < WAKE_WITHIN, "the pump came back {after:?} after the change");
}

#[test]
fn a_waiting_pump_wakes_when_a_row_finishes_without_an_item() {
    let gate = Arc::new(Gate::default());
    let store = Arc::new(GateStore { gate: Arc::clone(&gate), fail: false, stored: Mutex::default() });
    let q = core_queue(store.clone());
    submit(q.id(), &row("hang")).unwrap();
    gate.wait_for_waiter();
    let q2 = Arc::clone(&q);
    let pump = thread::spawn(move || {
        let item = q2.next(Duration::from_secs(10)).unwrap();
        (serde_json::from_str(&item.to_json()).unwrap(), Instant::now())
    });
    thread::sleep(Duration::from_millis(100));
    assert!(!pump.is_finished(), "the pump did not wait");
    let at = Instant::now();
    gate.open();
    woken_by(pump, at);
    assert_eq!(*store.stored.lock().unwrap(), ["hang"]);
    close(q.id(), 1000).unwrap();
    drain_items(q.id());
}

#[test]
fn a_waiting_pump_wakes_when_a_flush_returns_drained() {
    let id = open_pull(FAST);
    let pump = waiting_pump(id);
    assert!(flush(id, 1000).unwrap());
    woken_by(pump, Instant::now());
    close(id, 1000).unwrap();
    drain_items(id);
}

/// The close leaves an insert the pump holds, so the pump cannot have
/// `Closed` yet, and the close's last event is taken before it finishes.
#[test]
fn a_waiting_pump_wakes_when_a_close_finishes() {
    let id = open_pull(FAST);
    submit(id, &row("held")).unwrap();
    let insert = next_insert(id, &mut Vec::new());
    let closer = thread::spawn(move || {
        let report = close(id, 100).unwrap();
        (report, Instant::now())
    });
    let mut items = Vec::new();
    let back = loop {
        let item = next(id, 10_000).unwrap();
        if item["kind"] == "timeout" {
            break Instant::now();
        }
        items.push(item);
    };
    let (report, closed_at) = closer.join().unwrap();
    assert_eq!(report["lost_row_ids"], json!(["held"]));
    assert_eq!(sys_events(&items)[0].0, "audit_drain_lost_at_stop", "{items:?}");
    let after = back.saturating_duration_since(closed_at);
    assert!(after < WAKE_WITHIN, "the pump came back {after:?} after the close finished");
    settle(id, insert["token"].as_u64().unwrap(), &store_down()).unwrap();
    drain_items(id);
}

#[test]
fn wake_ends_the_waiting_next_or_the_next_one() {
    let id = open_pull(FAST);
    let pump = waiting_pump(id);
    let at = Instant::now();
    out(|_, e| unsafe { fasten_queue_wake(id, e) }).unwrap();
    woken_by(pump, at);
    out(|_, e| unsafe { fasten_queue_wake(id, e) }).unwrap();
    let t0 = Instant::now();
    assert_eq!(next(id, 10_000).unwrap(), json!({ "kind": "timeout" }));
    assert!(t0.elapsed() < WAKE_WITHIN);
    close(id, 1000).unwrap();
    drain_items(id);
    assert_eq!(out(|_, e| unsafe { fasten_queue_wake(id, e) }).unwrap_err().0, FastenErrorCode::ErrDrainerStopped);
}
