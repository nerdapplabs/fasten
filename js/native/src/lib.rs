//! The fasten-sdk npm package's native addon: fasten-core's audit and stream
//! stores, through the same C ABI every other SDK calls, linked in.
//!
//! Each store call runs on the addon's own threads, so neither the event
//! loop nor libuv's thread pool waits on the database, and resolves to
//! `[code, value]`: 0 and the value,
//! or a `FastenErrorCode` and the error text, which the JS layer throws with
//! the code. A handle crosses as a BigInt. `chainVerify` does no I/O and
//! returns its `[code, value]` at once, for JS's synchronous `verifyChain`.

#![allow(clippy::missing_safety_doc)]

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use napi::bindgen_prelude::{BigInt, ToNapiValue};
use napi::{sys, Env, JsUnknown, NapiRaw};
use napi_derive::napi;

mod pool;

// Links fasten-core, whose C ABI the declarations below name.
use fasten_core as _;

type Code = c_int;
type Out = *mut *mut c_char;

extern "C" {
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_chain_verify(rows: *const c_char, checkpoints: *const c_char, partial: c_int, out: Out, err: Out) -> Code;

    fn fasten_store_connect(
        backend: *const c_char,
        connstr: *const c_char,
        table: *const c_char,
        options_json: *const c_char,
        out_store: *mut *mut c_void,
        out_err: *mut *mut c_char,
    ) -> Code;
    fn fasten_store_close(store: *mut c_void);
    fn fasten_store_insert_returning(store: *mut c_void, row: *const c_char, out: Out, err: Out) -> Code;
    fn fasten_store_insert_sealed(store: *mut c_void, row: *const c_char, pii: c_int, err: Out) -> Code;
    fn fasten_store_ingest_replicated(store: *mut c_void, rows: *const c_char, local: *const c_char, out: Out, err: Out) -> Code;
    fn fasten_store_list_unshipped_sealed(
        store: *mut c_void,
        limit: u32,
        service_id: *const c_char,
        node: *const c_char,
        out: Out,
        err: Out,
    ) -> Code;
    fn fasten_store_mark_shipped(store: *mut c_void, ids: *const c_char, err: Out) -> Code;
    fn fasten_store_purge(store: *mut c_void, before: *const c_char, respect: c_int, deleted: *mut u64, err: Out) -> Code;
    fn fasten_store_list_redaction_candidates(
        store: *mut c_void,
        before: *const c_char,
        codes: *const c_char,
        out: Out,
        skipped: *mut u64,
        err: Out,
    ) -> Code;
    fn fasten_store_redact_rows(store: *mut c_void, ids: *const c_char, out: Out, err: Out) -> Code;
    fn fasten_store_read(store: *mut c_void, query: *const c_char, out: Out, err: Out) -> Code;
    fn fasten_store_read_count(store: *mut c_void, query: *const c_char, count: *mut u64, err: Out) -> Code;
    fn fasten_store_search(store: *mut c_void, search: *const c_char, out: Out, err: Out) -> Code;
    fn fasten_store_sources(store: *mut c_void, since: *const c_char, until: *const c_char, out: Out, err: Out) -> Code;
    fn fasten_store_chain_tail(store: *mut c_void, node: *const c_char, limit: u32, out: Out, err: Out) -> Code;
    fn fasten_store_chain_tips(store: *mut c_void, out: Out, err: Out) -> Code;
    fn fasten_store_chain_rows(store: *mut c_void, filter: *const c_char, out: Out, err: Out) -> Code;

    fn fasten_stream_open(
        backend: *const c_char,
        connstr: *const c_char,
        table: *const c_char,
        options_json: *const c_char,
        out_store: *mut *mut c_void,
        out_err: *mut *mut c_char,
    ) -> Code;
    fn fasten_stream_close(store: *mut c_void);
    fn fasten_stream_insert(store: *mut c_void, row: *const c_char, err: Out) -> Code;
    fn fasten_stream_query(store: *mut c_void, filter: *const c_char, limit: u32, out: Out, err: Out) -> Code;
    fn fasten_stream_count(store: *mut c_void, filter: *const c_char, count: *mut u64, err: Out) -> Code;
    fn fasten_stream_search(
        store: *mut c_void,
        q: *const c_char,
        since: *const c_char,
        until: *const c_char,
        limit: u32,
        out: Out,
        err: Out,
    ) -> Code;
    fn fasten_stream_purge(store: *mut c_void, before: *const c_char, deleted: *mut u64, err: Out) -> Code;
}

/// `FASTEN_ERR_NULL_ARG`, for an argument that cannot cross: a string with a
/// NUL byte.
const ERR_NULL_ARG: Code = 4;
/// `FASTEN_ERR_UNKNOWN`.
const ERR_UNKNOWN: Code = 99;

/// A handle, sent to the thread pool as an address.
#[derive(Clone, Copy)]
struct Handle(usize);

impl Handle {
    fn from_js(h: &BigInt) -> Self {
        let (_, v, _) = h.get_u64();
        Self(usize::try_from(v).unwrap_or(0))
    }

    fn raw(self) -> *mut c_void {
        self.0 as *mut c_void
    }
}

pub enum Value {
    Text(Option<String>),
    Count(u64),
    Unit,
    Candidates(Option<String>, u64),
    Handle(usize),
}

type Outcome = Result<Value, (Code, String)>;

/// One store call: returned to JS as a promise of its `[code, value]`, and
/// run on the addon's pool.
pub struct Job(Box<dyn FnOnce() -> Outcome + Send>);

/// Whether an env (the main thread's or a worker's) is still up. Its
/// cleanup hook clears it before Node frees the env's threadsafe functions,
/// and resolving a promise through a freed one aborts the process, so a call
/// that returns after its worker ended drops its result instead.
type Alive = Arc<Mutex<bool>>;

fn env_alive(raw: sys::napi_env) -> napi::Result<Alive> {
    static ENVS: OnceLock<Mutex<HashMap<usize, Alive>>> = OnceLock::new();
    let envs = ENVS.get_or_init(Mutex::default);
    let key = raw as usize;
    let mut map = envs.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(alive) = map.get(&key) {
        return Ok(alive.clone());
    }
    let alive: Alive = Arc::new(Mutex::new(true));
    let hook = alive.clone();
    let mut env = unsafe { Env::from_raw(raw) };
    env.add_env_cleanup_hook((), move |()| {
        *hook.lock().unwrap_or_else(PoisonError::into_inner) = false;
        envs.lock().unwrap_or_else(PoisonError::into_inner).remove(&key);
    })?;
    map.insert(key, alive.clone());
    Ok(alive)
}

impl ToNapiValue for Job {
    unsafe fn to_napi_value(raw: sys::napi_env, job: Self) -> napi::Result<sys::napi_value> {
        let alive = env_alive(raw)?;
        let env = Env::from_raw(raw);
        let (deferred, promise) = env.create_deferred()?;
        let f = job.0;
        pool::submit(Box::new(move |run| {
            let outcome = if run {
                // A panic would end the pool thread with the promise unsettled.
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
                    .unwrap_or_else(|_| Err((ERR_UNKNOWN, "the call panicked".into())))
            } else {
                Err((ERR_UNKNOWN, "cannot start a thread for the call".into()))
            };
            // Held while resolving, so the cleanup hook waits for it.
            let alive = alive.lock().unwrap_or_else(PoisonError::into_inner);
            if *alive {
                deferred.resolve(move |env| pair(env, outcome));
            }
        }));
        Ok(promise.raw())
    }
}

/// `[code, value]` for JS: 0 and the value, or the code and the error text.
fn pair(env: Env, outcome: Outcome) -> napi::Result<JsUnknown> {
    let mut pair = env.create_array_with_length(2)?;
    match outcome {
        Ok(v) => {
            pair.set_element(0, env.create_int32(0)?)?;
            let js = match v {
                Value::Text(Some(s)) => env.create_string(&s)?.into_unknown(),
                Value::Text(None) => env.get_null()?.into_unknown(),
                // Counts stay below 2^53, where a double is exact.
                #[allow(clippy::cast_precision_loss)]
                Value::Count(n) => env.create_double(n as f64)?.into_unknown(),
                Value::Unit => env.get_undefined()?.into_unknown(),
                Value::Candidates(text, skipped) => {
                    let mut c = env.create_array_with_length(2)?;
                    match text {
                        Some(s) => c.set_element(0, env.create_string(&s)?)?,
                        None => c.set_element(0, env.get_null()?)?,
                    }
                    #[allow(clippy::cast_precision_loss)]
                    c.set_element(1, env.create_double(skipped as f64)?)?;
                    c.into_unknown()
                }
                Value::Handle(p) => env.create_bigint_from_u64(p as u64)?.into_unknown()?,
            };
            pair.set_element(1, js)?;
        }
        Err((code, msg)) => {
            pair.set_element(0, env.create_int32(code)?)?;
            pair.set_element(1, env.create_string(&msg)?)?;
        }
    }
    Ok(pair.into_unknown())
}

fn job(f: impl FnOnce() -> Outcome + Send + 'static) -> Job {
    Job(Box::new(f))
}

fn cs(s: &str) -> Result<CString, (Code, String)> {
    CString::new(s).map_err(|_| (ERR_NULL_ARG, "argument holds a NUL byte".to_string()))
}

fn opt_cs(s: Option<&str>) -> Result<Option<CString>, (Code, String)> {
    s.map(cs).transpose()
}

fn ptr(c: &Option<CString>) -> *const c_char {
    c.as_ref().map_or(null(), |c| c.as_ptr())
}

/// The string fasten-core returned at `p`, freed.
unsafe fn take(p: *mut c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let s = CStr::from_ptr(p).to_string_lossy().into_owned();
    fasten_store_free_str(p);
    Some(s)
}

unsafe fn finish(rc: Code, err: *mut c_char) -> Result<(), (Code, String)> {
    let msg = take(err);
    if rc == 0 {
        return Ok(());
    }
    Err((rc, msg.unwrap_or_else(|| format!("fasten-core error {rc}"))))
}

fn text(f: impl FnOnce(Out, Out) -> Code) -> Outcome {
    let (mut out, mut err) = (null_mut(), null_mut());
    let rc = f(&mut out, &mut err);
    let t = unsafe { take(out) };
    unsafe { finish(rc, err) }?;
    Ok(Value::Text(t))
}

fn count(f: impl FnOnce(*mut u64, Out) -> Code) -> Outcome {
    let (mut n, mut err) = (0u64, null_mut());
    let rc = f(&mut n, &mut err);
    unsafe { finish(rc, err) }?;
    Ok(Value::Count(n))
}

fn unit(f: impl FnOnce(Out) -> Code) -> Outcome {
    let mut err = null_mut();
    let rc = f(&mut err);
    unsafe { finish(rc, err) }?;
    Ok(Value::Unit)
}

type Open = unsafe extern "C" fn(*const c_char, *const c_char, *const c_char, *const c_char, *mut *mut c_void, *mut *mut c_char) -> Code;

fn open(f: Open, backend: &str, connstr: &str, table: &str, options: Option<&str>) -> Outcome {
    let (b, c, t, o) = (cs(backend)?, cs(connstr)?, cs(table)?, opt_cs(options)?);
    let (mut h, mut err) = (null_mut(), null_mut());
    let rc = unsafe { f(b.as_ptr(), c.as_ptr(), t.as_ptr(), ptr(&o), &mut h, &mut err) };
    unsafe { finish(rc, err) }?;
    Ok(Value::Handle(h as usize))
}

// Chain

#[napi]
pub fn chain_verify(env: Env, rows: String, checkpoints: Option<String>, partial: bool) -> napi::Result<JsUnknown> {
    let outcome = cs(&rows).and_then(|r| {
        let c = opt_cs(checkpoints.as_deref())?;
        text(|o, e| unsafe { fasten_chain_verify(r.as_ptr(), ptr(&c), c_int::from(partial), o, e) })
    });
    pair(env, outcome)
}

// Audit store

#[napi]
pub fn store_connect(backend: String, connstr: String, table: String, options: Option<String>) -> Job {
    job(move || open(fasten_store_connect, &backend, &connstr, &table, options.as_deref()))
}

/// Close once the calls running on other threads return.
#[napi]
pub fn store_close(h: BigInt) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        unsafe { fasten_store_close(h.raw()) };
        Ok(Value::Unit)
    })
}

#[napi]
pub fn store_insert_returning(h: BigInt, row: String) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let r = cs(&row)?;
        text(|o, e| unsafe { fasten_store_insert_returning(h.raw(), r.as_ptr(), o, e) })
    })
}

#[napi]
pub fn store_insert_sealed(h: BigInt, row: String, pii_in_detail: bool) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let r = cs(&row)?;
        unit(|e| unsafe { fasten_store_insert_sealed(h.raw(), r.as_ptr(), c_int::from(pii_in_detail), e) })
    })
}

#[napi]
pub fn store_ingest_replicated(h: BigInt, rows: String, local_node_id: Option<String>) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let (r, n) = (cs(&rows)?, opt_cs(local_node_id.as_deref())?);
        text(|o, e| unsafe { fasten_store_ingest_replicated(h.raw(), r.as_ptr(), ptr(&n), o, e) })
    })
}

#[napi]
pub fn store_list_unshipped(h: BigInt, limit: u32, service_id: Option<String>, node: Option<String>) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let (s, n) = (opt_cs(service_id.as_deref())?, opt_cs(node.as_deref())?);
        text(|o, e| unsafe { fasten_store_list_unshipped_sealed(h.raw(), limit, ptr(&s), ptr(&n), o, e) })
    })
}

#[napi]
pub fn store_mark_shipped(h: BigInt, ids: String) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let i = cs(&ids)?;
        unit(|e| unsafe { fasten_store_mark_shipped(h.raw(), i.as_ptr(), e) })
    })
}

#[napi]
pub fn store_purge(h: BigInt, before: String, respect_unshipped: bool) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let b = cs(&before)?;
        count(|n, e| unsafe { fasten_store_purge(h.raw(), b.as_ptr(), c_int::from(respect_unshipped), n, e) })
    })
}

/// `[candidates JSON, sealed form-"1" rows left out]`.
#[napi]
pub fn store_redaction_candidates(h: BigInt, before: String, codes: String) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let (b, c) = (cs(&before)?, cs(&codes)?);
        let (mut out, mut skipped, mut err) = (null_mut(), 0u64, null_mut());
        let rc = unsafe { fasten_store_list_redaction_candidates(h.raw(), b.as_ptr(), c.as_ptr(), &mut out, &mut skipped, &mut err) };
        let t = unsafe { take(out) };
        unsafe { finish(rc, err) }?;
        Ok(Value::Candidates(t, skipped))
    })
}

#[napi]
pub fn store_redact_rows(h: BigInt, ids: String) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let i = cs(&ids)?;
        text(|o, e| unsafe { fasten_store_redact_rows(h.raw(), i.as_ptr(), o, e) })
    })
}

#[napi]
pub fn store_read(h: BigInt, query: Option<String>) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let q = opt_cs(query.as_deref())?;
        text(|o, e| unsafe { fasten_store_read(h.raw(), ptr(&q), o, e) })
    })
}

#[napi]
pub fn store_read_count(h: BigInt, query: Option<String>) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let q = opt_cs(query.as_deref())?;
        count(|n, e| unsafe { fasten_store_read_count(h.raw(), ptr(&q), n, e) })
    })
}

#[napi]
pub fn store_search(h: BigInt, search: String) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let s = cs(&search)?;
        text(|o, e| unsafe { fasten_store_search(h.raw(), s.as_ptr(), o, e) })
    })
}

#[napi]
pub fn store_sources(h: BigInt, since: Option<String>, until: Option<String>) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let (s, u) = (opt_cs(since.as_deref())?, opt_cs(until.as_deref())?);
        text(|o, e| unsafe { fasten_store_sources(h.raw(), ptr(&s), ptr(&u), o, e) })
    })
}

#[napi]
pub fn store_chain_tail(h: BigInt, node: String, limit: u32) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let n = cs(&node)?;
        text(|o, e| unsafe { fasten_store_chain_tail(h.raw(), n.as_ptr(), limit, o, e) })
    })
}

#[napi]
pub fn store_chain_tips(h: BigInt) -> Job {
    let h = Handle::from_js(&h);
    job(move || text(|o, e| unsafe { fasten_store_chain_tips(h.raw(), o, e) }))
}

#[napi]
pub fn store_chain_rows(h: BigInt, filter: Option<String>) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let f = opt_cs(filter.as_deref())?;
        text(|o, e| unsafe { fasten_store_chain_rows(h.raw(), ptr(&f), o, e) })
    })
}

// Stream store

#[napi]
pub fn stream_open(backend: String, connstr: String, table: String, options: Option<String>) -> Job {
    job(move || open(fasten_stream_open, &backend, &connstr, &table, options.as_deref()))
}

#[napi]
pub fn stream_close(h: BigInt) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        unsafe { fasten_stream_close(h.raw()) };
        Ok(Value::Unit)
    })
}

#[napi]
pub fn stream_insert(h: BigInt, row: String) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let r = cs(&row)?;
        unit(|e| unsafe { fasten_stream_insert(h.raw(), r.as_ptr(), e) })
    })
}

#[napi]
pub fn stream_query(h: BigInt, filter: Option<String>, limit: u32) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let f = opt_cs(filter.as_deref())?;
        text(|o, e| unsafe { fasten_stream_query(h.raw(), ptr(&f), limit, o, e) })
    })
}

#[napi]
pub fn stream_count(h: BigInt, filter: Option<String>) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let f = opt_cs(filter.as_deref())?;
        count(|n, e| unsafe { fasten_stream_count(h.raw(), ptr(&f), n, e) })
    })
}

#[napi]
pub fn stream_search(h: BigInt, q: String, since: String, until: Option<String>, limit: u32) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let (qq, s, u) = (cs(&q)?, cs(&since)?, opt_cs(until.as_deref())?);
        text(|o, e| unsafe { fasten_stream_search(h.raw(), qq.as_ptr(), s.as_ptr(), ptr(&u), limit, o, e) })
    })
}

#[napi]
pub fn stream_purge(h: BigInt, before: String) -> Job {
    let h = Handle::from_js(&h);
    job(move || {
        let b = cs(&before)?;
        count(|n, e| unsafe { fasten_stream_purge(h.raw(), b.as_ptr(), n, e) })
    })
}
