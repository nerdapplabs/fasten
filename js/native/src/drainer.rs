//! fasten-core's drainer behind the JS audit queue. Every store, a bundled
//! one or the user's own, is a callback store: fasten-core's drain thread
//! calls `drain_insert`, which hands the row to the JS thread through a
//! threadsafe function and blocks, on the drain thread, until JS answers
//! with `drainerReply`. JS stores the row with the store's `insert()` and
//! writes the sealed stdout line from what it returns.
//!
//! Sys events, and the results of flush and close, reach JS through the
//! same threadsafe function, so they arrive in the order fasten-core sent
//! them and a close resolves after the events it caused.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr::null_mut;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use napi::bindgen_prelude::BigInt;
use napi::{check_status, sys, Env, JsFunction, JsObject, JsUnknown, NapiRaw, NapiValue};
use napi_derive::napi;

use crate::{pool, take, Code, Out};

type InsertFn = unsafe extern "C" fn(*const c_char, *mut c_void) -> i32;
type SysLogFn = unsafe extern "C" fn(*const c_char, *mut c_void);

extern "C" {
    fn fasten_store_from_callback(f: Option<InsertFn>, userdata: *mut c_void, err: Out) -> *mut c_void;
    fn fasten_drainer_start(
        store: *mut c_void,
        config: *const c_char,
        sys_log: Option<SysLogFn>,
        sys_log_userdata: *mut c_void,
        on_stored: *const c_void,
        on_stored_userdata: *mut c_void,
        err: Out,
    ) -> Code;
    fn fasten_drainer_enqueue(store: *mut c_void, row: *const c_char, err: Out) -> Code;
    fn fasten_drainer_flush(store: *mut c_void, timeout_ms: u64, drained: *mut c_int, err: Out) -> Code;
    fn fasten_drainer_stats_json(store: *mut c_void, out: Out, err: Out) -> Code;
    fn fasten_drainer_close_within(store: *mut c_void, timeout_ms: u64, out: Out, err: Out) -> Code;
    fn fasten_store_close(store: *mut c_void);
}

/// An insert callback result fasten-core retries.
const RETRY: i32 = 1;
/// `FASTEN_ERR_DRAINER_STOPPED`.
const ERR_DRAINER_STOPPED: Code = 10;
/// How long close waits for enqueue, flush and stats calls still on the
/// handle; a flush returns within one slice once the drainer has stopped.
const CALLS_GRACE: Duration = Duration::from_secs(2);
const FLUSH_SLICE: Duration = Duration::from_millis(50);
const NO_DEADLINE_MS: u64 = 365 * 24 * 3600 * 1000;

struct Tsfn(sys::napi_threadsafe_function);
struct Deferred(sys::napi_deferred);

unsafe impl Send for Tsfn {}
unsafe impl Send for Deferred {}

enum Msg {
    Insert(String, u64),
    Event(String),
    Settle(Deferred, Done),
}

enum Done {
    Flag(bool),
    Text(String),
}

#[derive(Default)]
struct State {
    store: usize,
    /// None once released by close, or once the env is torn down, which
    /// closes it.
    tsfn: Option<Tsfn>,
    /// Enqueue, flush and stats calls on `store`; close frees it once none
    /// is left.
    calls: usize,
    closing: bool,
    /// Inserts fail at once: close has returned or the env is gone, so no
    /// JS answer may come.
    gone: bool,
    next: u64,
    /// Inserts waiting for JS, by id, with JS's answer once it came.
    replies: HashMap<u64, Option<i32>>,
}

pub struct Bridge {
    env: usize,
    state: Mutex<State>,
    cv: Condvar,
}

impl Bridge {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The handle, counted as in use, or None once close has begun.
    fn acquire(&self) -> Option<*mut c_void> {
        let mut st = self.lock();
        if st.closing || st.store == 0 {
            return None;
        }
        st.calls += 1;
        Some(st.store as *mut c_void)
    }

    fn release(&self) {
        self.lock().calls -= 1;
        self.cv.notify_all();
    }

    /// Fails the inserts waiting for JS and every later one.
    fn go(&self, st: &mut State) {
        st.gone = true;
        self.cv.notify_all();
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

fn drainers() -> MutexGuard<'static, HashMap<usize, Arc<Bridge>>> {
    static DRAINERS: OnceLock<Mutex<HashMap<usize, Arc<Bridge>>>> = OnceLock::new();
    DRAINERS.get_or_init(Mutex::default).lock().unwrap_or_else(PoisonError::into_inner)
}

fn bridge(h: &BigInt) -> Option<Arc<Bridge>> {
    let (_, v, _) = h.get_u64();
    drainers().get(&usize::try_from(v).ok()?).cloned()
}

thread_local! {
    /// Sys events fasten-core sends while an enqueue runs on this thread,
    /// handed back to JS with the enqueue's result so they are logged
    /// before emit() returns.
    static SYNC: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

unsafe extern "C" fn drain_insert(row: *const c_char, ud: *mut c_void) -> i32 {
    if row.is_null() || ud.is_null() {
        return RETRY;
    }
    let b = &*ud.cast::<Bridge>();
    let text = CStr::from_ptr(row).to_string_lossy().into_owned();
    let mut st = b.lock();
    if st.gone {
        return RETRY;
    }
    let id = st.next;
    st.next += 1;
    if !post(&st, Msg::Insert(text, id)) {
        return RETRY;
    }
    st.replies.insert(id, None);
    loop {
        if let Some(Some(rc)) = st.replies.get(&id) {
            let rc = *rc;
            st.replies.remove(&id);
            return rc;
        }
        if st.gone {
            st.replies.remove(&id);
            return RETRY;
        }
        st = b.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
    }
}

unsafe extern "C" fn drain_sys(event: *const c_char, ud: *mut c_void) {
    if event.is_null() || ud.is_null() {
        return;
    }
    let text = CStr::from_ptr(event).to_string_lossy().into_owned();
    let Some(text) = SYNC.with(|s| match &mut *s.borrow_mut() {
        Some(v) => {
            v.push(text);
            None
        }
        None => Some(text),
    }) else {
        return;
    };
    let b = &*ud.cast::<Bridge>();
    let st = b.lock();
    if !st.gone {
        post(&st, Msg::Event(text));
    }
}

unsafe extern "C" fn call_js(env: sys::napi_env, js_cb: sys::napi_value, ctx: *mut c_void, data: *mut c_void) {
    let msg = *Box::from_raw(data.cast::<Msg>());
    // Node drains the queue with a NULL env while it tears the env down.
    if env.is_null() {
        return;
    }
    let e = Env::from_raw(env);
    match msg {
        Msg::Insert(text, id) => {
            #[allow(clippy::cast_precision_loss)]
            let args = (e.create_int32(0), e.create_string(&text), e.create_double(id as f64));
            let ok = match args {
                (Ok(k), Ok(t), Ok(i)) => call(env, js_cb, &[k.raw(), t.raw(), i.raw()]),
                _ => false,
            };
            if !ok {
                reply(&*ctx.cast::<Bridge>(), id, RETRY);
            }
        }
        Msg::Event(text) => {
            if let (Ok(k), Ok(t)) = (e.create_int32(1), e.create_string(&text)) {
                call(env, js_cb, &[k.raw(), t.raw()]);
            }
        }
        Msg::Settle(d, done) => {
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
unsafe fn call(env: sys::napi_env, f: sys::napi_value, args: &[sys::napi_value]) -> bool {
    let (mut this, mut out) = (null_mut(), null_mut());
    sys::napi_get_undefined(env, &mut this);
    if sys::napi_call_function(env, this, f, args.len(), args.as_ptr(), &mut out) == sys::Status::napi_ok {
        return true;
    }
    let mut exc = null_mut();
    sys::napi_get_and_clear_last_exception(env, &mut exc);
    false
}

unsafe extern "C" fn finalize(_env: sys::napi_env, data: *mut c_void, _hint: *mut c_void) {
    drop(Arc::from_raw(data.cast::<Bridge>()));
}

fn reply(b: &Bridge, id: u64, rc: i32) {
    let mut st = b.lock();
    if let Some(slot @ None) = st.replies.get_mut(&id) {
        *slot = Some(rc);
        b.cv.notify_all();
    }
}

fn err_text(err: *mut c_char) -> String {
    unsafe { take(err) }.unwrap_or_else(|| "unknown".into())
}

/// Starts a drainer whose drain thread calls `handler(0, rowJson, id)` for
/// each insert, which JS answers with `drainerReply(h, id, rc)`, and
/// `handler(1, eventJson)` for each sys event. Returns its handle.
#[napi]
pub fn drainer_start(env: Env, handler: JsFunction, config: String) -> napi::Result<BigInt> {
    let raw = env.raw();
    // The env's cleanup hook goes in before the threadsafe function's, so
    // both run before Node frees the function.
    crate::env_alive(raw)?;
    let cfg = CString::new(config).map_err(|_| napi::Error::from_reason("drainer config holds a NUL byte"))?;
    let b = Arc::new(Bridge { env: raw as usize, state: Mutex::default(), cv: Condvar::new() });
    let ctx = Arc::into_raw(b.clone()).cast_mut().cast::<c_void>();
    let mut tsfn = null_mut();
    let created = unsafe {
        let mut name = null_mut();
        let label = c"fasten-drainer";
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
    if let Err(e) = created {
        drop(unsafe { Arc::from_raw(ctx.cast::<Bridge>()) });
        return Err(e);
    }
    // Ref'd by JS only while rows are held; an idle drainer keeps no
    // process alive.
    unsafe { sys::napi_unref_threadsafe_function(raw, tsfn) };
    b.lock().tsfn = Some(Tsfn(tsfn));
    // fasten-core's reference, freed once its drain thread is done.
    let ud = Arc::into_raw(b.clone()).cast_mut().cast::<c_void>();
    let mut err = null_mut();
    let store = unsafe { fasten_store_from_callback(Some(drain_insert), ud, &mut err) };
    let rc = if store.is_null() {
        -1
    } else {
        unsafe { fasten_drainer_start(store, cfg.as_ptr(), Some(drain_sys), ud, std::ptr::null(), null_mut(), &mut err) }
    };
    if rc != 0 {
        let msg = err_text(err);
        unsafe {
            if !store.is_null() {
                fasten_store_close(store);
            }
            drop(Arc::from_raw(ud.cast::<Bridge>()));
            if let Some(t) = b.lock().tsfn.take() {
                sys::napi_release_threadsafe_function(t.0, sys::ThreadsafeFunctionReleaseMode::release);
            }
        }
        return Err(napi::Error::from_reason(format!("fasten: the audit queue did not start: {msg}")));
    }
    b.lock().store = store as usize;
    let id = Arc::as_ptr(&b) as usize;
    drainers().insert(id, b);
    Ok(BigInt::from(id as u64))
}

/// JS's answer for insert `id`: 0 stored, -1 the row was refused, 1 retry.
#[napi]
pub fn drainer_reply(h: BigInt, id: f64, rc: i32) {
    if let Some(b) = bridge(&h) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        reply(&b, id as u64, rc);
    }
}

/// Whether the drainer keeps the event loop alive.
#[napi]
pub fn drainer_ref(env: Env, h: BigInt, on: bool) {
    let Some(b) = bridge(&h) else { return };
    let st = b.lock();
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

/// `[code, events]`: fasten_drainer_enqueue's code and the sys events it
/// sent, as JSON texts. fasten-core's warn_only queue never blocks.
#[napi]
pub fn drainer_enqueue(env: Env, h: BigInt, row: String) -> napi::Result<JsObject> {
    let mut out = env.create_array_with_length(2)?;
    let Some(b) = bridge(&h) else {
        out.set_element(0, env.create_int32(ERR_DRAINER_STOPPED)?)?;
        out.set_element(1, env.create_array_with_length(0)?)?;
        return Ok(out);
    };
    let Some(store) = b.acquire() else {
        out.set_element(0, env.create_int32(ERR_DRAINER_STOPPED)?)?;
        out.set_element(1, env.create_array_with_length(0)?)?;
        return Ok(out);
    };
    let rc = match CString::new(row) {
        Ok(r) => {
            SYNC.with(|s| *s.borrow_mut() = Some(Vec::new()));
            let mut err = null_mut();
            let rc = unsafe { fasten_drainer_enqueue(store, r.as_ptr(), &mut err) };
            drop(unsafe { take(err) });
            rc
        }
        Err(_) => crate::ERR_NULL_ARG,
    };
    let events = SYNC.with(|s| s.borrow_mut().take()).unwrap_or_default();
    b.release();
    let mut list = env.create_array_with_length(events.len())?;
    for (i, e) in events.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        list.set_element(i as u32, env.create_string(e)?)?;
    }
    out.set_element(0, env.create_int32(rc)?)?;
    out.set_element(1, list)?;
    Ok(out)
}

/// fasten-core's stats JSON, or null once close has begun.
#[napi]
pub fn drainer_stats(h: BigInt) -> Option<String> {
    let b = bridge(&h)?;
    let store = b.acquire()?;
    let (mut out, mut err) = (null_mut(), null_mut());
    unsafe { fasten_drainer_stats_json(store, &mut out, &mut err) };
    b.release();
    drop(unsafe { take(err) });
    unsafe { take(out) }
}

/// A promise settled through the drainer's threadsafe function, after the
/// sys events sent before it.
fn promise(env: &Env) -> napi::Result<(Deferred, JsUnknown)> {
    let (mut d, mut p) = (null_mut(), null_mut());
    unsafe {
        check_status!(sys::napi_create_promise(env.raw(), &mut d, &mut p))?;
        Ok((Deferred(d), JsUnknown::from_raw_unchecked(env.raw(), p)))
    }
}

fn resolve_now(env: &Env, d: Deferred, done: Done) -> napi::Result<()> {
    let v = match done {
        Done::Flag(f) => unsafe { env.get_boolean(f)?.raw() },
        Done::Text(s) => unsafe { env.create_string(&s)?.raw() },
    };
    check_status!(unsafe { sys::napi_resolve_deferred(env.raw(), d.0, v) })
}

/// None, no deadline, for Infinity or a wait too long to add to now.
fn deadline(timeout_ms: f64) -> Option<Instant> {
    if timeout_ms.is_nan() || timeout_ms <= 0.0 {
        return Some(Instant::now());
    }
    Duration::try_from_secs_f64(timeout_ms / 1000.0)
        .ok()
        .and_then(|d| Instant::now().checked_add(d))
}

/// The rows finished so far (stored or dead-lettered) and the rows queued,
/// from fasten-core's stats; None once it has no drainer.
fn progress(store: *mut c_void) -> Option<(u64, u64)> {
    let (mut out, mut err) = (null_mut(), null_mut());
    unsafe { fasten_drainer_stats_json(store, &mut out, &mut err) };
    drop(unsafe { take(err) });
    let text = unsafe { take(out) }?;
    // Flat number fields of fasten-core's own output: no JSON parser needed.
    let n = |k: &str| -> Option<u64> {
        let at = text.find(&format!("\"{k}\":"))? + k.len() + 3;
        let digits: String = text[at..].chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    };
    Some((n("drained_total")? + n("dead_lettered_total")?, n("depth")?))
}

/// Resolves true once the rows queued now are stored, dead-lettered or lost
/// at stop, false after `timeout_ms`.
#[napi]
pub fn drainer_flush(env: Env, h: BigInt, timeout_ms: f64) -> napi::Result<JsUnknown> {
    let (d, p) = promise(&env)?;
    let Some((b, store)) = bridge(&h).and_then(|b| b.acquire().map(|s| (b, s as usize))) else {
        resolve_now(&env, d, Done::Flag(false))?;
        return Ok(p);
    };
    let deadline = deadline(timeout_ms);
    // The rows queued at this call (spec 6): each fasten_drainer_flush
    // below waits for the rows queued at its own call, later ones included.
    let target = progress(store as *mut c_void).map(|(done, queued)| done + queued);
    pool::submit(Box::new(move |run| {
        // In slices, so close is not kept waiting for the whole timeout.
        let drained = run
            && loop {
                let left = deadline.map_or(FLUSH_SLICE, |d| d.saturating_duration_since(Instant::now()));
                // At least 1 ms: fasten-core reads 0 as no timeout.
                #[allow(clippy::cast_possible_truncation)]
                let slice = left.min(FLUSH_SLICE).as_millis().max(1) as u64;
                let (mut done, mut err) = (0, null_mut());
                unsafe { fasten_drainer_flush(store as *mut c_void, slice, &mut done, &mut err) };
                drop(unsafe { take(err) });
                if done != 0 {
                    break true;
                }
                if let (Some(t), Some((finished, _))) = (target, progress(store as *mut c_void)) {
                    if finished >= t {
                        break true;
                    }
                }
                // Stopped with a store call left behind: nothing more drains.
                if deadline.is_some_and(|d| Instant::now() >= d) || b.lock().gone {
                    break false;
                }
            };
        post(&b.lock(), Msg::Settle(d, Done::Flag(drained)));
        b.release();
    }));
    Ok(p)
}

/// fasten_drainer_close_within, then frees the store: resolves to its
/// report, `{"stopped":bool,"lost_row_ids":[...]}`, after the sys events
/// the close sent. An insert still waiting for JS at the deadline fails.
#[napi]
pub fn drainer_close(env: Env, h: BigInt, timeout_ms: f64) -> napi::Result<JsUnknown> {
    let (d, p) = promise(&env)?;
    let none = || Done::Text(r#"{"stopped":true,"lost_row_ids":[]}"#.into());
    let Some(b) = bridge(&h) else {
        resolve_now(&env, d, none())?;
        return Ok(p);
    };
    {
        let mut st = b.lock();
        if st.closing {
            drop(st);
            resolve_now(&env, d, none())?;
            return Ok(p);
        }
        st.closing = true;
    }
    // fasten-core adds the timeout to now: a year stands in for no deadline.
    #[allow(clippy::cast_possible_truncation)]
    let timeout = deadline(timeout_ms).map_or(NO_DEADLINE_MS, |d| {
        (d.saturating_duration_since(Instant::now()).as_millis() as u64).min(NO_DEADLINE_MS)
    });
    pool::submit(Box::new(move |_| {
        let report = stop(&b, timeout);
        post(&b.lock(), Msg::Settle(d, Done::Text(report.clone())));
        free(&b, report.starts_with(r#"{"stopped":true"#));
    }));
    Ok(p)
}

/// Stops the drain thread within `timeout_ms` and fails the insert it was
/// left waiting in, if any.
fn stop(b: &Bridge, timeout_ms: u64) -> String {
    let store = b.lock().store as *mut c_void;
    let (mut out, mut err) = (null_mut(), null_mut());
    unsafe { fasten_drainer_close_within(store, timeout_ms, &mut out, &mut err) };
    drop(unsafe { take(err) });
    b.go(&mut b.lock());
    unsafe { take(out) }.unwrap_or_else(|| r#"{"stopped":true,"lost_row_ids":[]}"#.into())
}

/// Once the calls still on the handle return: releases the threadsafe
/// function and closes the store. fasten-core's reference to the bridge is
/// dropped only if its drain thread finished: one left in a store call
/// calls back once more.
fn free(b: &Arc<Bridge>, stopped: bool) {
    let mut st = b.lock();
    let idle_by = Instant::now() + CALLS_GRACE;
    while st.calls > 0 && Instant::now() < idle_by {
        st = b.cv.wait_timeout(st, FLUSH_SLICE).unwrap_or_else(PoisonError::into_inner).0;
    }
    let idle = st.calls == 0;
    if let Some(t) = st.tsfn.take() {
        unsafe { sys::napi_release_threadsafe_function(t.0, sys::ThreadsafeFunctionReleaseMode::release) };
    }
    let store = std::mem::take(&mut st.store) as *mut c_void;
    drop(st);
    drainers().remove(&(Arc::as_ptr(b) as usize));
    // A call still on the handle would reach freed memory: keep it.
    if idle {
        unsafe { fasten_store_close(store) };
        if stopped {
            drop(unsafe { Arc::from_raw(Arc::as_ptr(b)) });
        }
    }
}

/// From the env's cleanup hook: JS can no longer answer, so the inserts
/// waiting for it fail, and the drainers the env started are stopped on
/// the pool. Node closes the threadsafe functions with the env.
pub fn env_gone(env: usize) {
    let mine: Vec<Arc<Bridge>> = drainers().values().filter(|b| b.env == env).cloned().collect();
    for b in mine {
        let first = {
            let mut st = b.lock();
            st.tsfn = None;
            b.go(&mut st);
            !std::mem::replace(&mut st.closing, true)
        };
        if first {
            pool::submit(Box::new(move |_| {
                let report = stop(&b, 1000);
                free(&b, report.starts_with(r#"{"stopped":true"#));
            }));
        }
    }
}
