//! fasten-core's pull-mode queues behind the JS audit queue. fasten-core
//! keeps the queue, retry, backoff, dead-letter, the drain events and the
//! bounded close; the store is the JS one.
//!
//! Each queue has a pump thread that takes items with `fasten_queue_next`
//! and posts them to the JS thread through one threadsafe function, so JS
//! sees them in the order fasten-core sent them, and the JS thread never
//! waits on the queue. An insert reaches JS as an item with a token, which
//! JS settles with `queueSettle` once the store's `insert()` settles.
//!
//! A flush or close runs on the addon's pool and resolves through the
//! pump's threadsafe function once the pump has found the outbox empty
//! after the call returned, so the promise settles after the sys events
//! the call caused. While a result waits, the pump polls without waiting,
//! so a moment the outbox is empty releases it under steady traffic too.
//! While `fasten_queue_next` keeps failing the pump cannot find the outbox
//! empty, so a result is released once the call's deadline has passed.

use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr::null_mut;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use napi::bindgen_prelude::BigInt;
use napi::{check_status, sys, Env, JsFunction, JsUnknown, NapiRaw, NapiValue};
use napi_derive::napi;

use crate::{pair, pool, take, Code, Out, Value, ERR_NULL_ARG};

extern "C" {
    fn fasten_queue_open_pull(config: *const c_char, replaces: u64, out_id: *mut u64, err: Out) -> Code;
    fn fasten_queue_submit(id: u64, row: *const c_char, out: Out, err: Out) -> Code;
    fn fasten_queue_next(id: u64, timeout_ms: u64, out: Out, err: Out) -> Code;
    fn fasten_queue_settle(id: u64, token: u64, result: *const c_char, err: Out) -> Code;
    fn fasten_queue_flush(id: u64, timeout_ms: u64, drained: *mut c_int, err: Out) -> Code;
    fn fasten_queue_stats_json(id: u64, out: Out, err: Out) -> Code;
    fn fasten_queue_close(id: u64, timeout_ms: u64, out: Out, err: Out) -> Code;
}

/// How long the pump waits in `fasten_queue_next`: briefly while a flush or
/// close runs, so it soon sees the result, a little longer while rows are
/// in flight, so it sees them finish without an item to wake it, and long
/// when idle.
const WAIT_JOB_MS: u64 = 2;
const WAIT_BUSY_MS: u64 = 20;
const WAIT_IDLE_MS: u64 = 60_000;
/// How long the queues of an env torn down get to close.
const GONE_CLOSE_MS: u64 = 1000;
/// The settle of an insert JS can no longer answer: its env is torn down,
/// or the handler could not be called.
const UNANSWERED: &CStr = c"{\"ok\":false,\"error_type\":\"Unanswered\"}";
/// The settle of an insert item the pump cannot read: no store can take it.
const UNREADABLE: &CStr = c"{\"ok\":false,\"error_type\":\"UnreadableItem\",\"rejected\":true}";
/// `FASTEN_ERR_DRAINER_STOPPED`.
const ERR_DRAINER_STOPPED: Code = 10;
/// How long the pump waits before it asks again after fasten_queue_next
/// fails, and how often it reports such failures on stderr.
const RETRY_AFTER_ERROR: Duration = Duration::from_millis(100);
const REPORT_EVERY: Duration = Duration::from_secs(10);
const CLOSED_REPORT: &str = r#"{"stopped":true,"lost_row_ids":[]}"#;

struct Tsfn(sys::napi_threadsafe_function);
struct Deferred(sys::napi_deferred);

unsafe impl Send for Tsfn {}
unsafe impl Send for Deferred {}

enum Msg {
    Item(String),
    Insert(String, u64),
    Done(Deferred, Done),
}

enum Done {
    Flag(bool),
    Text(String),
}

#[derive(Default)]
struct State {
    /// None once the pump released it, or once the env is torn down, which
    /// frees it.
    tsfn: Option<Tsfn>,
    gone: bool,
    /// Inserts handed to JS and not settled yet.
    tokens: HashSet<u64>,
    /// `fasten_queue_next` calls the pump has started.
    seq: u64,
    /// The pump found the outbox empty with no row in flight and no flush
    /// or close running, and waits long for an item.
    idle: bool,
    /// The pump got "closed" and is handing over the last results.
    closed: bool,
    /// Flush and close calls whose result is not handed over yet.
    jobs: usize,
    /// Results waiting for the pump to find the outbox empty in a
    /// `fasten_queue_next` call started after the `seq` they were left at,
    /// or for the call's deadline to pass while that call keeps failing.
    dones: Vec<(u64, Option<Instant>, Deferred, Done)>,
    /// Rows the queue finished (stored, dead-lettered, lost), as last
    /// posted to JS.
    finished: Option<u64>,
    /// Faults `queueFault` asked for, taken one per `fasten_queue_next`.
    faults: Vec<Fault>,
}

#[derive(Clone, Copy)]
enum Fault {
    /// The call fails, as a refused or panicking `fasten_queue_next` does.
    Error,
    /// The next insert item comes back with its kind unreadable.
    Garble,
}

/// Reports `fasten_queue_next` failures on stderr: the first at once, then
/// at most one line per `REPORT_EVERY` with how many there were.
struct Reports {
    last: Option<Instant>,
    unreported: u64,
}

impl Reports {
    fn report(&mut self, what: &str) {
        self.unreported += 1;
        if self.last.is_some_and(|t| t.elapsed() < REPORT_EVERY) {
            return;
        }
        let input = serde_json::json!({ "error": what }).to_string();
        let redacted = fasten_core::redact::redact_with(&input, &fasten_core::redact::RedactOptions::default())
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned))
            .unwrap_or_else(|| "unreadable".into());
        eprintln!("fasten: the audit queue pump failed {} time(s), retrying: {redacted}", self.unreported);
        self.last = Some(Instant::now());
        self.unreported = 0;
    }
}

struct Pump {
    id: u64,
    env: usize,
    state: Mutex<State>,
    cv: Condvar,
}

impl Pump {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A result for JS, posted once the pump next finds the outbox empty.
    /// `wakes` is false for a call that leaves the pump nothing to take, a
    /// flush: an idle pump would not wake for it, so it is posted now.
    /// A close always wakes the pump, which takes "closed" at the latest,
    /// and an event core pushes just before the close returns can find
    /// the pump still idle.
    fn hand(&self, d: Deferred, done: Done, wakes: bool, deadline: Option<Instant>) {
        let mut st = self.lock();
        st.jobs -= 1;
        if !st.gone {
            if st.closed || (st.idle && !wakes) {
                post(&st, Msg::Done(d, done));
            } else {
                let seq = st.seq;
                st.dones.push((seq, deadline, d, done));
            }
        }
        drop(st);
        self.cv.notify_all();
    }

    fn settle(&self, token: u64, result: &CStr) -> Code {
        self.lock().tokens.remove(&token);
        let mut err = null_mut();
        let rc = unsafe { fasten_queue_settle(self.id, token, result.as_ptr(), &mut err) };
        drop(unsafe { take(err) });
        rc
    }
}

/// Queues `msg` for the JS thread; false when it cannot reach JS.
fn post(st: &State, msg: Msg) -> bool {
    let Some(t) = &st.tsfn else { return false };
    let data = Box::into_raw(Box::new(msg));
    let status = unsafe { sys::napi_call_threadsafe_function(t.0, data.cast(), sys::ThreadsafeFunctionCallMode::nonblocking) };
    if status != sys::Status::napi_ok {
        drop(unsafe { Box::from_raw(data) });
        return false;
    }
    true
}

fn queues() -> MutexGuard<'static, HashMap<u64, Arc<Pump>>> {
    static QUEUES: OnceLock<Mutex<HashMap<u64, Arc<Pump>>>> = OnceLock::new();
    QUEUES.get_or_init(Mutex::default).lock().unwrap_or_else(PoisonError::into_inner)
}

fn id_of(h: &BigInt) -> u64 {
    h.get_u64().1
}

fn pump_of(h: &BigInt) -> Option<Arc<Pump>> {
    queues().get(&id_of(h)).cloned()
}

#[derive(serde::Deserialize)]
struct Item {
    kind: String,
    token: Option<u64>,
}

#[derive(serde::Deserialize)]
struct Stats {
    depth: u64,
    drained_total: u64,
    dead_lettered_total: u64,
    lost_total: u64,
}

fn stats(id: u64) -> Option<String> {
    let (mut out, mut err) = (null_mut(), null_mut());
    unsafe { fasten_queue_stats_json(id, &mut out, &mut err) };
    drop(unsafe { take(err) });
    unsafe { take(out) }
}

fn run(p: &Arc<Pump>) {
    // The last `fasten_queue_next` found the outbox empty, started after a
    // check that no row was in flight.
    let mut quiet = false;
    let mut reports = Reports { last: None, unreported: 0 };
    loop {
        let s = stats(p.id).and_then(|t| serde_json::from_str::<Stats>(&t).ok());
        let (seq, wait, busy, fail) = {
            let mut st = p.lock();
            if let Some(s) = &s {
                let n = s.drained_total + s.dead_lettered_total + s.lost_total;
                if st.finished != Some(n) {
                    st.finished = Some(n);
                    post(&st, Msg::Item(format!(r#"{{"kind":"finished","rows":{n}}}"#)));
                }
            }
            let busy = !st.tokens.is_empty() || s.as_ref().is_some_and(|s| s.depth > 0);
            st.seq += 1;
            st.idle = !busy && quiet && st.dones.is_empty() && st.jobs == 0;
            let wait = if !st.dones.is_empty() {
                0
            } else if st.jobs > 0 {
                WAIT_JOB_MS
            } else if busy {
                WAIT_BUSY_MS
            } else if quiet {
                WAIT_IDLE_MS
            } else {
                0
            };
            let fail = matches!(st.faults.first(), Some(Fault::Error));
            if fail {
                st.faults.remove(0);
            }
            (st.seq, wait, busy, fail)
        };
        let (mut out, mut err) = (null_mut(), null_mut());
        let out_arg = if fail { null_mut() } else { &raw mut out };
        let rc = unsafe { fasten_queue_next(p.id, wait, out_arg, &mut err) };
        let mut text = unsafe { take(out) };
        let why = unsafe { take(err) };
        let mut st = p.lock();
        st.idle = false;
        if let (Some(Fault::Garble), Some(t)) = (st.faults.first(), text.as_mut()) {
            if t.starts_with(r#"{"kind":"insert""#) {
                *t = t.replacen("\"kind\"", "\"kind_\"", 1);
                st.faults.remove(0);
            }
        }
        let item = text.as_deref().and_then(|t| serde_json::from_str::<Item>(t).ok());
        if rc != 0 && rc != ERR_DRAINER_STOPPED {
            // The queue is still open: stopping here would leave its rows
            // with no pump while emits keep queueing them.
            let now = Instant::now();
            let (due, waiting): (Vec<_>, Vec<_>) =
                std::mem::take(&mut st.dones).into_iter().partition(|(_, at, _, _)| at.is_some_and(|t| t <= now));
            st.dones = waiting;
            for (_, _, d, done) in due {
                post(&st, Msg::Done(d, done));
            }
            drop(st);
            reports.report(why.as_deref().unwrap_or("unknown"));
            std::thread::sleep(RETRY_AFTER_ERROR);
            continue;
        }
        if rc == 0 && item.is_none() {
            quiet = false;
            let token = text
                .as_deref()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok())
                .and_then(|v| v.get("token").and_then(serde_json::Value::as_u64));
            drop(st);
            reports.report("an item the SDK cannot read");
            // An insert left unsettled holds up the queue's drain thread.
            if let Some(token) = token {
                p.settle(token, UNREADABLE);
            }
            continue;
        }
        match (rc, item, text) {
            (0, Some(Item { kind, .. }), _) if kind == "timeout" => {
                quiet = !busy;
                let (ready, waiting): (Vec<_>, Vec<_>) =
                    std::mem::take(&mut st.dones).into_iter().partition(|(at, _, _, _)| *at < seq);
                st.dones = waiting;
                for (_, _, d, done) in ready {
                    post(&st, Msg::Done(d, done));
                }
            }
            (0, Some(Item { kind, token: Some(token) }), Some(text)) if kind == "insert" => {
                quiet = false;
                st.tokens.insert(token);
                if st.gone || !post(&st, Msg::Insert(text, token)) {
                    drop(st);
                    p.settle(token, UNANSWERED);
                }
            }
            (0, Some(Item { kind, .. }), _) if kind == "insert" => {
                drop(st);
                reports.report("an insert item without a token");
            }
            (0, Some(Item { kind, .. }), Some(text)) if kind != "closed" => {
                quiet = false;
                post(&st, Msg::Item(text));
            }
            // Stopped, or "closed".
            _ => {
                finish(p, st);
                return;
            }
        }
    }
}

/// The queue is closed: hand over the results still owed, then "closed",
/// and release the threadsafe function.
fn finish(p: &Arc<Pump>, mut st: MutexGuard<'_, State>) {
    st.closed = true;
    while st.jobs > 0 && !st.gone {
        st = p.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
    }
    for (_, _, d, done) in std::mem::take(&mut st.dones) {
        post(&st, Msg::Done(d, done));
    }
    post(&st, Msg::Item(r#"{"kind":"closed"}"#.into()));
    if let Some(t) = st.tsfn.take() {
        unsafe { sys::napi_release_threadsafe_function(t.0, sys::ThreadsafeFunctionReleaseMode::release) };
    }
    drop(st);
    queues().remove(&p.id);
}

unsafe extern "C" fn call_js(env: sys::napi_env, js_cb: sys::napi_value, ctx: *mut c_void, data: *mut c_void) {
    let msg = *Box::from_raw(data.cast::<Msg>());
    let p = &*ctx.cast::<Pump>();
    // Node drains the queue with a NULL env while it tears the env down.
    if env.is_null() {
        if let Msg::Insert(_, token) = msg {
            p.settle(token, UNANSWERED);
        }
        return;
    }
    let e = Env::from_raw(env);
    match msg {
        Msg::Item(text) => {
            if let Ok(t) = e.create_string(&text) {
                call(env, js_cb, t.raw());
            }
        }
        Msg::Insert(text, token) => {
            let called = e.create_string(&text).is_ok_and(|t| call(env, js_cb, t.raw()));
            if !called {
                p.settle(token, UNANSWERED);
            }
        }
        Msg::Done(d, done) => {
            let v = match done {
                Done::Flag(f) => e.get_boolean(f).map(|v| v.raw()),
                Done::Text(s) => e.create_string(&s).map(|v| v.raw()),
            };
            if let Ok(v) = v {
                sys::napi_resolve_deferred(env, d.0, v);
            }
        }
    }
}

/// Calls the JS handler; false, with the exception cleared, if it threw.
unsafe fn call(env: sys::napi_env, f: sys::napi_value, arg: sys::napi_value) -> bool {
    let (mut this, mut out) = (null_mut(), null_mut());
    sys::napi_get_undefined(env, &mut this);
    if sys::napi_call_function(env, this, f, 1, &arg, &mut out) == sys::Status::napi_ok {
        return true;
    }
    let mut exc = null_mut();
    sys::napi_get_and_clear_last_exception(env, &mut exc);
    false
}

unsafe extern "C" fn finalize(_env: sys::napi_env, data: *mut c_void, _hint: *mut c_void) {
    drop(Arc::from_raw(data.cast::<Pump>()));
}

fn err_text(err: *mut c_char) -> String {
    unsafe { take(err) }.unwrap_or_else(|| "unknown".into())
}

fn refuse(id: u64, why: &str) -> napi::Error {
    unsafe { fasten_queue_close(id, 0, null_mut(), null_mut()) };
    napi::Error::from_reason(format!("fasten: the audit queue did not start: {why}"))
}

/// Opens a pull-mode queue, replacing queue `replaces` if given, whose pump
/// calls `handler(itemJson)` for each item: fasten-core's insert, sys and
/// closed items, and `{"kind":"finished","rows":n}` as rows finish. JS
/// answers an insert with `queueSettle`. Returns the queue's id.
#[napi]
pub fn queue_open(env: Env, handler: JsFunction, config: String, replaces: Option<BigInt>) -> napi::Result<BigInt> {
    let raw = env.raw();
    // The env's cleanup hook goes in before the threadsafe function's, so
    // both run before Node frees the function.
    crate::env_alive(raw)?;
    let cfg = CString::new(config).map_err(|_| napi::Error::from_reason("queue config holds a NUL byte"))?;
    let (mut id, mut err) = (0u64, null_mut());
    let rc = unsafe { fasten_queue_open_pull(cfg.as_ptr(), replaces.as_ref().map_or(0, id_of), &mut id, &mut err) };
    if rc != 0 {
        return Err(napi::Error::from_reason(format!("fasten: the audit queue did not start: {}", err_text(err))));
    }
    let p = Arc::new(Pump { id, env: raw as usize, state: Mutex::default(), cv: Condvar::new() });
    let ctx = Arc::into_raw(p.clone()).cast_mut().cast::<c_void>();
    let mut tsfn = null_mut();
    let created = unsafe {
        let mut name = null_mut();
        let label = c"fasten-queue";
        check_status!(sys::napi_create_string_utf8(raw, label.as_ptr(), label.count_bytes(), &mut name)).and_then(|()| {
            check_status!(sys::napi_create_threadsafe_function(
                raw,
                handler.raw(),
                null_mut(),
                name,
                0,
                1,
                ctx,
                Some(finalize),
                ctx,
                Some(call_js),
                &mut tsfn,
            ))
        })
    };
    if created.is_ok() {
        // Ref'd by JS only while rows are held; an idle queue keeps no
        // process alive.
        unsafe { sys::napi_unref_threadsafe_function(raw, tsfn) };
        p.lock().tsfn = Some(Tsfn(tsfn));
    } else {
        // Nothing can reach JS: the pump answers for it until "closed".
        drop(unsafe { Arc::from_raw(ctx.cast::<Pump>()) });
        p.lock().gone = true;
    }
    queues().insert(id, p.clone());
    let pumped = p.clone();
    if std::thread::Builder::new().name("fasten-pump".into()).spawn(move || run(&pumped)).is_err() {
        queues().remove(&id);
        if let Some(t) = p.lock().tsfn.take() {
            unsafe { sys::napi_release_threadsafe_function(t.0, sys::ThreadsafeFunctionReleaseMode::release) };
        }
        return Err(refuse(id, "cannot start its pump thread"));
    }
    if created.is_err() {
        return Err(refuse(id, "cannot reach the JS thread"));
    }
    Ok(BigInt::from(id))
}

/// `[code, result]`: fasten_queue_submit's code, and its result JSON or
/// the error text.
#[napi]
pub fn queue_submit(env: Env, h: BigInt, row: String) -> napi::Result<JsUnknown> {
    #[derive(serde::Deserialize)]
    struct Submitted {
        insert_token: Option<u64>,
    }
    let id = id_of(&h);
    let outcome = CString::new(row).map_err(|_| (ERR_NULL_ARG, "row holds a NUL byte".to_string())).and_then(|r| {
        let (mut out, mut err) = (null_mut(), null_mut());
        let rc = unsafe { fasten_queue_submit(id, r.as_ptr(), &mut out, &mut err) };
        let text = unsafe { take(out) };
        let msg = unsafe { take(err) };
        if rc != 0 {
            return Err((rc, msg.unwrap_or_default()));
        }
        // A token JS owes a settle, answered for it if its env goes.
        let token = text.as_deref().and_then(|t| serde_json::from_str::<Submitted>(t).ok()).and_then(|s| s.insert_token);
        if let (Some(t), Some(p)) = (token, pump_of(&h)) {
            p.lock().tokens.insert(t);
        }
        Ok(Value::Text(text))
    });
    pair(env, outcome)
}

/// Settles insert `token` with `result`, fasten_queue_settle's JSON.
#[napi]
pub fn queue_settle(h: BigInt, token: f64, result: String) -> i32 {
    let Ok(r) = CString::new(result) else { return ERR_NULL_ARG };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let token = token as u64;
    if let Some(p) = pump_of(&h) {
        return p.settle(token, &r);
    }
    let mut err = null_mut();
    let rc = unsafe { fasten_queue_settle(id_of(&h), token, r.as_ptr(), &mut err) };
    drop(unsafe { take(err) });
    rc
}

/// fasten-core's stats JSON, or null once the queue is closed.
#[napi]
pub fn queue_stats(h: BigInt) -> Option<String> {
    stats(id_of(&h))
}

/// For tests: faults the pump meets in turn. "error" fails its next
/// `fasten_queue_next` call; "garble" makes the kind of its next insert
/// item unreadable.
#[napi]
pub fn queue_fault(h: BigInt, faults: Vec<String>) {
    let Some(p) = pump_of(&h) else { return };
    let mut st = p.lock();
    st.faults.extend(faults.iter().filter_map(|f| match f.as_str() {
        "error" => Some(Fault::Error),
        "garble" => Some(Fault::Garble),
        _ => None,
    }));
}

/// Whether the queue keeps the event loop alive.
#[napi]
pub fn queue_ref(env: Env, h: BigInt, on: bool) {
    let Some(p) = pump_of(&h) else { return };
    let st = p.lock();
    if let Some(t) = &st.tsfn {
        unsafe {
            if on {
                sys::napi_ref_threadsafe_function(env.raw(), t.0);
            } else {
                sys::napi_unref_threadsafe_function(env.raw(), t.0);
            }
        }
    }
}

fn promise(env: &Env) -> napi::Result<(Deferred, JsUnknown)> {
    let (mut d, mut p) = (null_mut(), null_mut());
    unsafe {
        check_status!(sys::napi_create_promise(env.raw(), &mut d, &mut p))?;
        Ok((Deferred(d), JsUnknown::from_raw_unchecked(env.raw(), p)))
    }
}

fn resolve_now(env: &Env, d: &Deferred, done: Done) -> napi::Result<()> {
    let v = match done {
        Done::Flag(f) => unsafe { env.get_boolean(f)?.raw() },
        Done::Text(s) => unsafe { env.create_string(&s)?.raw() },
    };
    check_status!(unsafe { sys::napi_resolve_deferred(env.raw(), d.0, v) })
}

/// Milliseconds, at least 1: fasten-core reads 0 as no limit. Infinity
/// and a wait past u64 are u64::MAX, which fasten-core caps at its longest
/// wait, so neither is a deadline it cannot reach.
fn ms(v: f64) -> u64 {
    if v > 1.0 {
        // `as` saturates: past u64 and Infinity are u64::MAX.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        return v.ceil() as u64;
    }
    1
}

/// Runs `call` on the pool, counted by the queue's pump so it hands the
/// result over, at the latest once `timeout` ms from now have passed;
/// resolves to `closed` at once for a queue already closed.
fn job(
    env: &Env,
    h: &BigInt,
    closed: Done,
    wakes: bool,
    timeout: u64,
    call: impl FnOnce(u64) -> Done + Send + 'static,
) -> napi::Result<JsUnknown> {
    let deadline = Instant::now().checked_add(Duration::from_millis(timeout));
    let (d, promise) = promise(env)?;
    let open = pump_of(h).filter(|p| {
        let mut st = p.lock();
        let open = st.tsfn.is_some() && !st.closed;
        if open {
            st.jobs += 1;
        }
        open
    });
    let Some(p) = open else {
        resolve_now(env, &d, closed)?;
        return Ok(promise);
    };
    pool::submit(Box::new(move |_| {
        let done = call(p.id);
        p.hand(d, done, wakes, deadline);
    }));
    Ok(promise)
}

/// Resolves true once the rows queued now are stored, dead-lettered or lost
/// at stop, false after `timeout_ms`.
#[napi]
pub fn queue_flush(env: Env, h: BigInt, timeout_ms: f64) -> napi::Result<JsUnknown> {
    let timeout = ms(timeout_ms);
    job(&env, &h, Done::Flag(true), false, timeout, move |id| {
        let (mut drained, mut err) = (0, null_mut());
        unsafe { fasten_queue_flush(id, timeout, &mut drained, &mut err) };
        drop(unsafe { take(err) });
        Done::Flag(drained != 0)
    })
}

/// fasten_queue_close: resolves to its report,
/// `{"stopped":bool,"lost_row_ids":[...]}`, after the sys events it sent.
#[napi]
pub fn queue_close(env: Env, h: BigInt, timeout_ms: f64) -> napi::Result<JsUnknown> {
    let timeout = ms(timeout_ms);
    job(&env, &h, Done::Text(CLOSED_REPORT.into()), true, timeout, move |id| {
        let (mut out, mut err) = (null_mut(), null_mut());
        unsafe { fasten_queue_close(id, timeout, &mut out, &mut err) };
        drop(unsafe { take(err) });
        Done::Text(unsafe { take(out) }.unwrap_or_else(|| CLOSED_REPORT.into()))
    })
}

/// From the env's cleanup hook: JS can no longer answer, so the inserts it
/// holds are settled for it and its queues are closed on the pool. Node
/// frees the threadsafe functions with the env.
pub fn env_gone(env: usize) {
    let mine: Vec<Arc<Pump>> = queues().values().filter(|p| p.env == env).cloned().collect();
    for p in mine {
        let tokens: Vec<u64> = {
            let mut st = p.lock();
            st.gone = true;
            st.tsfn = None;
            st.dones.clear();
            st.tokens.iter().copied().collect()
        };
        p.cv.notify_all();
        for t in tokens {
            p.settle(t, UNANSWERED);
        }
        let id = p.id;
        pool::submit(Box::new(move |_| unsafe {
            fasten_queue_close(id, GONE_CLOSE_MS, null_mut(), null_mut());
        }));
    }
}
