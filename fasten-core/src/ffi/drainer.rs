//! C ABI for the shared drainer (`fasten_drainer_*` symbols).
//!
//! The drainer attaches to an existing `FastenStoreHandle` and manages a
//! background OS thread with the full conformance-spec state machine.

use std::ffi::{c_void, CString};
use std::os::raw::{c_char, c_int};
use std::time::Duration;

use std::sync::Arc;

use crate::{
    drainer::{Drainer, DrainerConfig, DrainerHooks, OnFull, StoredRow, SysLog},
    error::{Error, FastenErrorCode},
    row::Row,
    store::{Filter, RedactionCandidates, Store},
};
use super::{FastenStoreHandle, enter, guarded, result_to_rc};
use super::util::{read_opt, set_error};

fn slot(h: &FastenStoreHandle) -> std::sync::MutexGuard<'_, Option<Arc<Drainer>>> {
    h.drainer.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The installed drainer, kept alive for the caller even if it is closed.
fn current(h: &FastenStoreHandle) -> Option<Arc<Drainer>> {
    slot(h).clone()
}

fn retiring(h: &FastenStoreHandle) -> std::sync::MutexGuard<'_, Vec<Arc<Drainer>>> {
    h.retiring.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Install `new` (or nothing) and return the old drainer, already on the
/// retiring list: both change under the slot lock, so flush finds the old
/// drainer in one list or the other. Pass the result to `retire`.
pub(super) fn swap(h: &FastenStoreHandle, new: Option<Arc<Drainer>>) -> Option<Arc<Drainer>> {
    let mut g = slot(h);
    let old = std::mem::replace(&mut *g, new);
    if let Some(o) = &old {
        retiring(h).push(Arc::clone(o));
    }
    old
}

/// Drainers a timed-out close left in a store call, less those since
/// finished.
fn still_running(h: &FastenStoreHandle) -> bool {
    let mut left = h.detached.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    left.retain(|d| !d.finished());
    !left.is_empty()
}

/// [`swap`] in `new` for start, unless a drainer is still detached. Checked
/// under the slot lock, under which `close_within` lists the drainer it takes,
/// so a close racing this start either is seen here or takes `new` off.
fn install(h: &FastenStoreHandle, new: Arc<Drainer>) -> Result<Option<Arc<Drainer>>, Error> {
    let mut g = slot(h);
    if still_running(h) {
        return Err(Error::DrainerStillRunning);
    }
    let old = g.replace(new);
    if let Some(o) = &old {
        retiring(h).push(Arc::clone(o));
    }
    Ok(old)
}

/// [`swap`] out the drainer for `close_within`, listing it as detached in the
/// same critical section; see [`install`].
fn take_detaching(h: &FastenStoreHandle) -> Option<Arc<Drainer>> {
    let mut g = slot(h);
    let old = g.take();
    if let Some(o) = &old {
        retiring(h).push(Arc::clone(o));
        h.detached.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(Arc::clone(o));
    }
    old
}

/// Wait until every drainer taken off the handle has stopped, including
/// one another thread's install is still retiring.
pub(super) fn wait_retired(h: &FastenStoreHandle) {
    let mut r = retiring(h);
    while !r.is_empty() {
        r = h.retired.wait(r).unwrap_or_else(std::sync::PoisonError::into_inner);
    }
}

/// [`wait_retired`], giving up after `timeout`: whether none is left.
fn wait_retired_within(h: &FastenStoreHandle, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    let mut r = retiring(h);
    while !r.is_empty() {
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        if rem.is_zero() {
            return false;
        }
        r = h.retired.wait_timeout(r, rem).unwrap_or_else(std::sync::PoisonError::into_inner).0;
    }
    true
}

/// Flush (if `flush_for` is set) and stop a drainer `swap` took off the
/// handle. Until it returns, `fasten_drainer_flush` also waits for it.
/// Install reports rows the old drainer could not write.
pub(super) fn retire(h: &FastenStoreHandle, old: &Arc<Drainer>, flush_for: Option<Duration>) {
    let unstored_before = old.unstored_total();
    let flushed = flush_for.is_none_or(|t| old.flush(t));
    old.stop(Duration::from_secs(2));
    // Enqueues still running may emit through the sys sink; the host may
    // release it once this returns.
    old.wait_calls();
    let unstored = old.unstored_total() - unstored_before;
    if flush_for.is_some() && (!flushed || unstored > 0) {
        old.sys_event("warn", "audit_drain_install_incomplete", &serde_json::json!({
            "flushed": flushed,
            "unstored": unstored,
        }));
    }
    // Notify under the lock: once it is released, close may free the handle.
    let mut r = retiring(h);
    r.retain(|d| !Arc::ptr_eq(d, old));
    h.retired.notify_all();
}

// Lets the drainer's Box<dyn Store> share the handle's Arc<dyn Store>.
struct ArcStoreShim(Arc<dyn Store>);

impl Store for ArcStoreShim {
    fn insert(&self, row: &Row) -> Result<(), Error> { self.0.insert(row) }
    fn insert_stored(&self, row: &Row) -> Result<Row, Error> { self.0.insert_stored(row) }
    fn insert_text(&self, row: &Row, detail: &str) -> Result<(), Error> { self.0.insert_text(row, detail) }
    fn insert_stored_text(&self, row: &Row, detail: &str) -> Result<(Row, String), Error> {
        self.0.insert_stored_text(row, detail)
    }
    fn ping(&self) -> Result<(), Error> { self.0.ping() }
    fn query(&self, f: &Filter) -> Result<Vec<Row>, Error> { self.0.query(f) }
    fn insert_sealed(&self, row: &crate::chain::ChainRow, pii_in_detail: bool) -> Result<(), Error> {
        self.0.insert_sealed(row, pii_in_detail)
    }
    fn chain_rows(&self, f: &Filter) -> Result<Vec<crate::chain::ChainRow>, Error> { self.0.chain_rows(f) }
    fn chain_tips(&self) -> Result<Vec<crate::checkpoint::ChainTip>, Error> { self.0.chain_tips() }
    fn chain_nodes(&self) -> Result<Vec<String>, Error> { self.0.chain_nodes() }
    fn count(&self, f: &Filter) -> Result<u64, Error> { self.0.count(f) }
    fn read_rows(&self, q: &crate::store::AuditQuery) -> Result<Vec<crate::replication::ReplicatedRow>, Error> { self.0.read_rows(q) }
    fn count_rows(&self, q: &crate::store::AuditQuery) -> Result<u64, Error> { self.0.count_rows(q) }
    fn search_rows(&self, s: &crate::store::AuditSearch) -> Result<Vec<crate::replication::ReplicatedRow>, Error> { self.0.search_rows(s) }
    fn sources(&self, since: Option<&str>, until: Option<&str>) -> Result<Vec<crate::store::Source>, Error> { self.0.sources(since, until) }
    fn chain_tail(&self, node: &str, limit: u32) -> Result<Vec<crate::replication::ReplicatedRow>, Error> { self.0.chain_tail(node, limit) }
    fn list_unshipped(&self, limit: u32) -> Result<Vec<Row>, Error> { self.0.list_unshipped(limit) }
    fn mark_shipped(&self, ids: &[String]) -> Result<(), Error> { self.0.mark_shipped(ids) }
    fn purge(&self, before: &str, respect: bool) -> Result<u64, Error> { self.0.purge(before, respect) }
    fn max_monotonic_seq(&self) -> Result<u64, Error> { self.0.max_monotonic_seq() }
    fn list_redaction_candidates(&self, before: &str, codes: &[String]) -> Result<RedactionCandidates, Error> {
        self.0.list_redaction_candidates(before, codes)
    }
    fn redact_rows(&self, ids: &[String]) -> Result<Vec<String>, Error> { self.0.redact_rows(ids) }
}

/// The drainer's settings, as JSON. Each is optional and the numbers must be
/// above 0 when given; `on_full` is `"block"` or `"warn_only"`. An unknown
/// key is an error.
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(super) struct InstallConfig {
    capacity: Option<u64>,
    retry_initial_ms: Option<u64>,
    retry_max_ms: Option<u64>,
    retry_jitter: Option<bool>,
    max_attempts: Option<u32>,
    on_full: Option<OnFull>,
}

impl InstallConfig {
    pub(super) fn parse(json: Option<&str>) -> Result<DrainerConfig, Error> {
        let c: Self = match json {
            Some(j) => serde_json::from_str(j)?,
            None => Self::default(),
        };
        let positive = |name: &str, v: Option<u64>| -> Result<Option<u64>, Error> {
            match v {
                Some(0) => Err(Error::BadRow(format!("drainer config: {name} must be above 0"))),
                v => Ok(v),
            }
        };
        let d = DrainerConfig::default();
        Ok(DrainerConfig {
            capacity: positive("capacity", c.capacity)?.map_or(d.capacity, |v| usize::try_from(v).unwrap_or(usize::MAX)),
            retry_initial: positive("retry_initial_ms", c.retry_initial_ms)?.map_or(d.retry_initial, Duration::from_millis),
            retry_max: positive("retry_max_ms", c.retry_max_ms)?.map_or(d.retry_max, Duration::from_millis),
            retry_jitter: c.retry_jitter.unwrap_or(d.retry_jitter),
            max_attempts: positive("max_attempts", c.max_attempts.map(u64::from))?
                .map_or(d.max_attempts, |v| usize::try_from(v).unwrap_or(usize::MAX)),
            on_full: c.on_full.unwrap_or_default(),
        })
    }
}

/// Receives each drainer sys event as a NUL-terminated JSON line.
pub type FastenSysLogFn = extern "C" fn(event_json: *const c_char, userdata: *mut c_void);

/// Receives each row the drainer stored, as a NUL-terminated JSON object.
pub type FastenStoredRowFn = extern "C" fn(row_json: *const c_char, userdata: *mut c_void);

/// A host callback and the userdata it is called with.
struct Host<F> {
    f: F,
    userdata: *mut c_void,
}

// SAFETY: the host guarantees `f` and `userdata` may be used from any thread
// until fasten_drainer_close (or a replacing install) returns, and retire
// waits for every call that could still reach them before those return.
unsafe impl<F> Send for Host<F> {}
unsafe impl<F> Sync for Host<F> {}

/// Add (or replace) the drainer on `handle`: rows enqueued with
/// `fasten_drainer_enqueue` are written to the handle's store in order.
///
/// `config_json`:  NULL or [`InstallConfig`] as JSON.
/// `sys_log`:      receives the drainer's sys events; NULL for stderr.
/// `on_stored`:    receives each row as stored (the store writes through
///                 `insert_stored`); NULL for none. A callback store holds
///                 no rows to return, so it is refused there.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn fasten_drainer_start(
    handle: *mut FastenStoreHandle,
    config_json: *const c_char,
    sys_log: Option<FastenSysLogFn>,
    sys_log_userdata: *mut c_void,
    on_stored: Option<FastenStoredRowFn>,
    on_stored_userdata: *mut c_void,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let cfg = InstallConfig::parse(read_opt(config_json)?)?;
        if on_stored.is_some() && h.callback {
            return Err(Error::Unsupported("on_stored on a callback store"));
        }
        if still_running(&h) {
            return Err(Error::DrainerStillRunning);
        }
        let sys_log = sys_log.map(|f| {
            let host = Host { f, userdata: sys_log_userdata };
            Arc::new(move |line: &str| {
                let host = &host; // capture the Send wrapper, not its raw pointer
                if let Ok(c) = CString::new(line) {
                    (host.f)(c.as_ptr(), host.userdata);
                }
            }) as SysLog
        });
        let on_stored = on_stored.map(|f| {
            let host = Host { f, userdata: on_stored_userdata };
            Arc::new(move |row: &Row, detail: &str| {
                let host = &host;
                if let Ok(Ok(c)) = super::row_with_detail(row, detail).map(CString::new) {
                    (host.f)(c.as_ptr(), host.userdata);
                }
            }) as StoredRow
        });
        // Spec §10: build the new drainer, swap it in, then flush and stop
        // the old one outside the lock.
        let store_box = Box::new(ArcStoreShim(Arc::clone(&h.store)));
        let new = Drainer::with_hooks(store_box, cfg, DrainerHooks { sys_log, on_stored, on_late_stored: None, on_finished: None });
        if let Some(old) = install(&h, new)? {
            retire(&h, &old, Some(Duration::from_secs(5)));
        }
        Ok(())
    });
    result_to_rc(r, out_err)
}

/// Enqueue a row JSON for asynchronous insertion.
///
/// Blocks while the queue is full. Returns `FASTEN_ERR_NULL_ARG` if no
/// drainer is installed and `FASTEN_ERR_DRAINER_STOPPED` if it is stopping
/// and the row was not queued; the caller should then store the row itself.
#[no_mangle]
pub unsafe extern "C" fn fasten_drainer_enqueue(
    handle: *mut FastenStoreHandle,
    row_json: *const c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let (row, detail) = super::row_and_detail(super::util::read_req(row_json)?)?;
        // Start the call under the drainer lock, so close can wait for it.
        let (d, _call) = {
            let g = slot(&h);
            let d = g.clone().ok_or(crate::error::Error::DrainerNotInstalled)?;
            let call = d.begin_call();
            (d, call)
        };
        if d.enqueue_text(row, detail.to_owned()) { Ok(()) } else { Err(crate::error::Error::DrainerStopped) }
    });
    result_to_rc(r, out_err)
}

/// Block until all currently-queued rows have drained, or `timeout_ms` elapses.
///
/// `timeout_ms`:        0 = no timeout (practical ceiling: 30 days).
/// `out_fully_drained`: set to 1 if fully drained, 0 if timed out. May be NULL.
#[no_mangle]
pub unsafe extern "C" fn fasten_drainer_flush(
    handle: *mut FastenStoreHandle,
    timeout_ms: u64,
    out_fully_drained: *mut c_int,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let timeout = if timeout_ms == 0 {
            Duration::from_secs(30 * 24 * 3600) // 30-day practical ceiling
        } else {
            Duration::from_millis(timeout_ms)
        };
        let deadline = std::time::Instant::now() + timeout;
        // The installed drainer plus any being retired by install/close,
        // read under the slot lock so a swap can't hide one.
        let drainers: Vec<Arc<Drainer>> = {
            let g = slot(&h);
            let mut v = retiring(&h).clone();
            v.extend(g.clone());
            v
        };
        let drained = drainers.iter().all(|d| {
            d.flush(deadline.saturating_duration_since(std::time::Instant::now()))
        });
        Ok(drained)
    });
    match r {
        Ok(drained) => {
            if !out_fully_drained.is_null() {
                *out_fully_drained = c_int::from(drained);
            }
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Return queue stats as a JSON string.
///
/// Writes the JSON text "null" when no drainer is installed.
/// Free the result with `fasten_store_free_str`.
#[no_mangle]
pub unsafe extern "C" fn fasten_drainer_stats_json(
    handle: *mut FastenStoreHandle,
    out_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let json = match current(&h) {
            None => "null".to_owned(),
            Some(d) => d.stats_json(),
        };
        Ok(json)
    });
    match r {
        Ok(json) => {
            set_error(out_json, &json);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Shut down the drainer. Each queued row gets one more attempt; then close
/// waits for the drain thread, including a host callback in progress, and
/// for a drainer an install on another thread is still retiring.
/// Safe to call with NULL or when no drainer is installed.
#[no_mangle]
pub unsafe extern "C" fn fasten_drainer_close(handle: *mut FastenStoreHandle) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // NULL, or a store already closing (which stops the drainer itself).
        let Ok(h) = enter(handle) else { return };
        if let Some(d) = swap(&h, None) {
            retire(&h, &d, None);
        }
        wait_retired(&h);
    }));
}

/// `fasten_drainer_close`, returning within `timeout_ms` even if the store
/// is stuck in an insert. `out_report_json` (may be NULL) gets
/// `{"stopped":bool,"lost_row_ids":[...]}`: `stopped` false when the drain
/// thread, or one another thread's install is retiring, was still running
/// at the deadline; `lost_row_ids` the rows reported with
/// `audit_drain_lost_at_stop`. A thread left in a store call finishes that
/// call on its own, begins no other and calls no hook again.
#[no_mangle]
pub unsafe extern "C" fn fasten_drainer_close_within(
    handle: *mut FastenStoreHandle,
    timeout_ms: u64,
    out_report_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let started = std::time::Instant::now();
        let timeout = Duration::from_millis(timeout_ms);
        let mut report = crate::drainer::StopReport { stopped: true, lost_row_ids: Vec::new() };
        // Listed as detached before the wait, so a start on another thread
        // meanwhile is refused while this thread may yet be left in its
        // insert.
        if let Some(d) = take_detaching(&h) {
            report = d.stop_within(timeout);
            // Enqueues still running return promptly once stopped.
            d.wait_calls();
            if report.stopped {
                h.detached.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|o| !Arc::ptr_eq(o, &d));
            }
            let mut r = retiring(&h);
            r.retain(|o| !Arc::ptr_eq(o, &d));
            h.retired.notify_all();
        }
        report.stopped &= wait_retired_within(&h, timeout.saturating_sub(started.elapsed()));
        Ok(serde_json::to_string(&report)?)
    });
    match r {
        Ok(json) => {
            set_error(out_report_json, &json);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `fasten_drainer_start` with these settings, no jitter, and `sys_log`.
    unsafe fn install(
        h: *mut FastenStoreHandle,
        capacity: u64,
        retry_initial_ms: u64,
        retry_max_ms: u64,
        max_attempts: u32,
        sys_log: Option<FastenSysLogFn>,
    ) -> FastenErrorCode {
        let cfg = serde_json::json!({
            "capacity": capacity, "retry_initial_ms": retry_initial_ms, "retry_max_ms": retry_max_ms,
            "retry_jitter": false, "max_attempts": max_attempts,
        });
        let cfg = CString::new(cfg.to_string()).unwrap();
        fasten_drainer_start(h, cfg.as_ptr(), sys_log, std::ptr::null_mut(), None, std::ptr::null_mut(), std::ptr::null_mut())
    }
    use crate::ffi::{fasten_store_close, fasten_store_from_callback};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::thread;

    extern "C" fn slow_ok(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 {
        thread::sleep(Duration::from_millis(2));
        0
    }

    const ROW: &[u8] = b"{\"id\":\"r\",\"wire_version\":\"1\",\"origin_id\":\"r\",\
        \"monotonic_seq\":1,\"timestamp\":\"2026-01-01T00:00:00Z\",\"code\":\"T\",\
        \"action\":\"a\",\"severity\":\"info\",\"service_id\":\"s\",\"source_node_id\":\"n\",\
        \"actor\":\"u\",\"actor_kind\":\"user\",\"target\":\"t\",\"category\":\"c\",\
        \"domain\":\"d\",\"method\":\"sdk\",\"request_id\":\"q\",\"detail\":{}}\0";

    /// Other threads keep enqueuing while the drainer is closed; once it is
    /// closed, every one of them is refused.
    #[test]
    fn close_while_other_threads_enqueue() {
        for _ in 0..20 {
            let h = unsafe { fasten_store_from_callback(Some(slow_ok), std::ptr::null_mut(), std::ptr::null_mut()) };
            let rc = unsafe { install(h, 2, 5, 5, 3, None) };
            assert_eq!(rc, FastenErrorCode::Ok);
            let addr = h as usize;
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    thread::spawn(move || loop {
                        let rc = unsafe {
                            fasten_drainer_enqueue(addr as *mut FastenStoreHandle,
                                                   ROW.as_ptr().cast::<c_char>(),
                                                   std::ptr::null_mut())
                        };
                        if rc != FastenErrorCode::Ok {
                            return rc;
                        }
                    })
                })
                .collect();
            thread::sleep(Duration::from_millis(10));
            unsafe { fasten_drainer_close(h) };
            for w in workers {
                let rc = w.join().ok();
                assert!(matches!(rc, Some(FastenErrorCode::ErrDrainerStopped | FastenErrorCode::ErrNullArg)),
                        "unexpected rc {rc:?}");
            }
            unsafe { fasten_store_close(h) };
        }
    }

    #[test]
    fn on_full_setting() {
        let parse = |j: &str| InstallConfig::parse(Some(j)).map(|c| c.on_full);
        assert_eq!(InstallConfig::parse(None).unwrap().on_full, OnFull::Block);
        assert_eq!(parse(r#"{"on_full":"block"}"#).unwrap(), OnFull::Block);
        assert_eq!(parse(r#"{"on_full":"warn_only"}"#).unwrap(), OnFull::WarnOnly);
        for bad in [r#"{"on_full":"drop"}"#, r#"{"on_full":true}"#, r#"{"on_full":"WARN_ONLY"}"#] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// Over the C ABI, warn_only takes rows past capacity and the stats say
    /// so.
    #[test]
    fn warn_only_over_the_c_abi() {
        let h = unsafe { fasten_store_from_callback(Some(slow_ok), std::ptr::null_mut(), std::ptr::null_mut()) };
        let cfg = CString::new(r#"{"capacity":2,"on_full":"warn_only"}"#).unwrap();
        let rc = unsafe {
            fasten_drainer_start(h, cfg.as_ptr(), None, std::ptr::null_mut(), None, std::ptr::null_mut(), std::ptr::null_mut())
        };
        assert_eq!(rc, FastenErrorCode::Ok);
        for _ in 0..50 {
            let rc = unsafe { fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut()) };
            assert_eq!(rc, FastenErrorCode::Ok);
        }
        let mut out: *mut c_char = std::ptr::null_mut();
        assert_eq!(unsafe { fasten_drainer_stats_json(h, &mut out, std::ptr::null_mut()) }, FastenErrorCode::Ok);
        let stats: serde_json::Value =
            serde_json::from_str(unsafe { std::ffi::CStr::from_ptr(out) }.to_str().unwrap()).unwrap();
        unsafe { crate::ffi::fasten_store_free_str(out) };
        assert_eq!(stats["capacity_semantics"], "warn_only");
        assert!(stats["high_water"].as_u64().unwrap() > 2, "{stats}");
        unsafe { fasten_drainer_close(h) };
        unsafe { fasten_store_close(h) };
    }

    static CLOSE_CALLS: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn counted_slow(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 {
        thread::sleep(Duration::from_millis(20));
        CLOSE_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    /// A flush that runs while close is draining returns only once every
    /// queued row has been handled.
    #[test]
    fn flush_during_close_waits_for_queued_rows() {
        let h = unsafe { fasten_store_from_callback(Some(counted_slow), std::ptr::null_mut(), std::ptr::null_mut()) };
        unsafe { install(h, 32, 5, 5, 3, None) };
        for _ in 0..10 {
            unsafe { fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut()) };
        }
        let addr = h as usize;
        let closer = thread::spawn(move || unsafe { fasten_drainer_close(addr as *mut FastenStoreHandle) });
        thread::sleep(Duration::from_millis(5));
        let mut drained: c_int = 0;
        unsafe { fasten_drainer_flush(h, 5_000, std::ptr::addr_of_mut!(drained), std::ptr::null_mut()) };
        assert_eq!(drained, 1);
        assert_eq!(CLOSE_CALLS.load(Ordering::SeqCst), 10);
        assert!(closer.join().is_ok());
        unsafe { fasten_store_close(h) };
    }

    static INSTALL_CALLS: AtomicUsize = AtomicUsize::new(0);
    static INSTALL_STORED: AtomicBool = AtomicBool::new(false);

    extern "C" fn fails_twice(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 {
        if INSTALL_CALLS.fetch_add(1, Ordering::SeqCst) < 2 {
            return 1;
        }
        INSTALL_STORED.store(true, Ordering::SeqCst);
        0
    }

    /// Re-install flushes the old drainer, so a row it is retrying is still
    /// stored rather than dead-lettered by the stop.
    #[test]
    fn install_flushes_the_old_drainer_before_stopping_it() {
        let h = unsafe { fasten_store_from_callback(Some(fails_twice), std::ptr::null_mut(), std::ptr::null_mut()) };
        unsafe { install(h, 8, 20, 20, 10, None) };
        unsafe { fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut()) };
        let start = std::time::Instant::now();
        while INSTALL_CALLS.load(Ordering::SeqCst) == 0 && start.elapsed() < Duration::from_secs(5) {
            thread::yield_now();
        }
        let rc = unsafe { install(h, 8, 20, 20, 10, None) };
        assert_eq!(rc, FastenErrorCode::Ok);
        assert!(INSTALL_STORED.load(Ordering::SeqCst), "row was not stored before the old drainer stopped");
        unsafe { fasten_store_close(h) };
    }

    static HANDLE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    extern "C" fn calls_back(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 {
        thread::sleep(Duration::from_millis(20));
        let h = HANDLE.load(Ordering::SeqCst) as *mut FastenStoreHandle;
        let mut js: *mut c_char = std::ptr::null_mut();
        unsafe {
            fasten_drainer_stats_json(h, std::ptr::addr_of_mut!(js), std::ptr::null_mut());
            if !js.is_null() {
                crate::ffi::fasten_store_free_str(js);
            }
        }
        0
    }

    /// Two installs at once while the store callback calls back into the
    /// handle: neither install may wait on the other.
    #[test]
    fn concurrent_installs_with_a_callback_into_the_handle() {
        let h = unsafe { fasten_store_from_callback(Some(calls_back), std::ptr::null_mut(), std::ptr::null_mut()) };
        HANDLE.store(h as usize, Ordering::SeqCst);
        unsafe { install(h, 8, 5, 5, 3, None) };
        for _ in 0..5 {
            unsafe { fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut()) };
        }
        let addr = h as usize;
        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..2 {
            let tx = tx.clone();
            thread::spawn(move || {
                let h = addr as *mut FastenStoreHandle;
                let rc = unsafe { install(h, 16, 5, 5, 3, None) };
                for _ in 0..10 {
                    unsafe { fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut()) };
                }
                tx.send(rc).ok();
            });
        }
        for _ in 0..2 {
            let rc = rx.recv_timeout(Duration::from_secs(10));
            assert!(matches!(rc, Ok(FastenErrorCode::Ok)), "install did not return Ok: {rc:?}");
        }
        unsafe { fasten_store_close(h) };
    }

    static SYS_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    extern "C" fn record_sys(json: *const c_char, _ud: *mut std::ffi::c_void) {
        let line = unsafe { std::ffi::CStr::from_ptr(json) }.to_string_lossy().into_owned();
        SYS_LINES.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(line);
    }

    extern "C" fn always_fails(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 { 1 }

    /// Sys events go to the host's callback, in order, and not to stderr.
    #[test]
    fn sys_events_reach_the_host_callback() {
        let h = unsafe { fasten_store_from_callback(Some(always_fails), std::ptr::null_mut(), std::ptr::null_mut()) };
        let rc = unsafe {
            install(h, 8, 1, 1, 2, Some(record_sys))
        };
        assert_eq!(rc, FastenErrorCode::Ok);
        unsafe { fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut()) };
        let mut drained: c_int = 0;
        unsafe { fasten_drainer_flush(h, 5_000, std::ptr::addr_of_mut!(drained), std::ptr::null_mut()) };
        unsafe { fasten_drainer_close(h) };
        let rc = unsafe { fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut()) };
        assert_eq!(rc, FastenErrorCode::ErrNullArg);
        unsafe { fasten_store_close(h) };
        let events: Vec<String> = SYS_LINES.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .map(|v| v["event"].as_str().unwrap_or_default().to_owned())
            .collect();
        assert_eq!(events, ["audit_drain_failed", "audit_drain_dead_letter"]);
    }

    static SINK_AFTER_CLOSE: AtomicBool = AtomicBool::new(false);
    static CLOSED: AtomicBool = AtomicBool::new(false);

    extern "C" fn slow_sink(json: *const c_char, _ud: *mut std::ffi::c_void) {
        let line = unsafe { std::ffi::CStr::from_ptr(json) }.to_string_lossy();
        if line.contains("audit_drain_abandoned") {
            thread::sleep(Duration::from_millis(300));
        }
        if CLOSED.load(Ordering::SeqCst) {
            SINK_AFTER_CLOSE.store(true, Ordering::SeqCst);
        }
    }

    /// An enqueue still running when close starts emits its abandoned event
    /// before close returns, so the host may then release its sink.
    #[test]
    fn close_waits_for_an_enqueue_still_emitting() {
        // The one slot is held by a row in a long backoff, so the second
        // enqueue waits; close wakes it and it emits abandoned (slowly).
        let h = unsafe { fasten_store_from_callback(Some(always_fails), std::ptr::null_mut(), std::ptr::null_mut()) };
        unsafe {
            install(h, 1, 10_000, 10_000, 3, Some(slow_sink));
            fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut());
        }
        let addr = h as usize;
        let blocked = thread::spawn(move || unsafe {
            fasten_drainer_enqueue(addr as *mut FastenStoreHandle, ROW.as_ptr().cast::<c_char>(),
                                   std::ptr::null_mut())
        });
        let start = std::time::Instant::now();
        while current(unsafe { &*h }).is_some_and(|d| d.calls_in_flight() == 0)
            && start.elapsed() < Duration::from_secs(5)
        {
            thread::yield_now();
        }
        unsafe { fasten_drainer_close(h) };
        CLOSED.store(true, Ordering::SeqCst);
        assert!(matches!(blocked.join(), Ok(FastenErrorCode::ErrDrainerStopped)));
        unsafe { fasten_store_close(h) };
        assert!(!SINK_AFTER_CLOSE.load(Ordering::SeqCst), "sys_log called after close returned");
    }

    static REJECT_CALLS: AtomicUsize = AtomicUsize::new(0);
    static REJECT_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    extern "C" fn rejects_first(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 {
        if REJECT_CALLS.fetch_add(1, Ordering::SeqCst) == 0 { -1 } else { 0 }
    }

    extern "C" fn record_reject(json: *const c_char, _ud: *mut std::ffi::c_void) {
        let line = unsafe { std::ffi::CStr::from_ptr(json) }.to_string_lossy().into_owned();
        REJECT_LINES.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(line);
    }

    /// A row the store rejects is dead-lettered on its first attempt, so the
    /// row behind it is not held up by a 10 s backoff.
    #[test]
    fn rejected_row_is_dead_lettered_without_retry() {
        let h = unsafe { fasten_store_from_callback(Some(rejects_first), std::ptr::null_mut(), std::ptr::null_mut()) };
        unsafe {
            install(h, 8, 10_000, 10_000, 10, Some(record_reject));
            fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut());
            fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut());
        }
        let mut drained: c_int = 0;
        unsafe { fasten_drainer_flush(h, 2_000, std::ptr::addr_of_mut!(drained), std::ptr::null_mut()) };
        assert_eq!(drained, 1);
        assert_eq!(REJECT_CALLS.load(Ordering::SeqCst), 2);
        unsafe { fasten_store_close(h) };
        let events: Vec<serde_json::Value> = REJECT_LINES.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["event"], "audit_drain_dead_letter");
        assert_eq!(events[0]["attempt_count"], 1);
    }

    static RETIRE_CALLS: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn counted_100ms(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 {
        thread::sleep(Duration::from_millis(100));
        RETIRE_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    /// close on one thread while an install on another is still flushing
    /// the old drainer: close returns only after that drainer has stopped.
    #[test]
    fn close_waits_for_a_drainer_another_install_is_retiring() {
        let h = unsafe { fasten_store_from_callback(Some(counted_100ms), std::ptr::null_mut(), std::ptr::null_mut()) };
        unsafe { install(h, 8, 5, 5, 3, None) };
        for _ in 0..3 {
            unsafe { fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut()) };
        }
        let addr = h as usize;
        let installer = thread::spawn(move || unsafe {
            install(addr as *mut FastenStoreHandle, 8, 5, 5, 3, None)
        });
        let start = std::time::Instant::now();
        while unsafe { &*h }.retiring.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty()
            && start.elapsed() < Duration::from_secs(5)
        {
            thread::yield_now();
        }
        unsafe { fasten_drainer_close(h) };
        assert_eq!(RETIRE_CALLS.load(Ordering::SeqCst), 3, "close returned before the old drainer stopped");
        assert!(matches!(installer.join(), Ok(FastenErrorCode::Ok)));
        unsafe { fasten_store_close(h) };
    }

    /// `fasten_store_close` while an install on another thread is retiring
    /// the old drainer: the handle is freed only after that install is done
    /// with it. The race window is small, so this rarely fails without the fix.
    #[test]
    fn store_close_while_another_install_is_retiring() {
        for _ in 0..50 {
            let h = unsafe { fasten_store_from_callback(Some(slow_ok), std::ptr::null_mut(), std::ptr::null_mut()) };
            unsafe { install(h, 8, 5, 5, 3, None) };
            unsafe { fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut()) };
            let addr = h as usize;
            let installer = thread::spawn(move || unsafe {
                install(addr as *mut FastenStoreHandle, 8, 5, 5, 3, None)
            });
            let start = std::time::Instant::now();
            while unsafe { &*h }.retiring.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty()
                && start.elapsed() < Duration::from_secs(5)
            {
                thread::yield_now();
            }
            unsafe { fasten_store_close(h) };
            assert!(matches!(installer.join(), Ok(FastenErrorCode::Ok)));
        }
    }

    static SWAP_STORED: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn counted_2ms(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 {
        thread::sleep(Duration::from_millis(2));
        SWAP_STORED.fetch_add(1, Ordering::SeqCst);
        0
    }

    /// A flush that overlaps an install never reports the old drainer's
    /// queued rows as drained before they are stored.
    #[test]
    fn flush_during_install_sees_the_old_drainer() {
        for _ in 0..50 {
            SWAP_STORED.store(0, Ordering::SeqCst);
            let h = unsafe { fasten_store_from_callback(Some(counted_2ms), std::ptr::null_mut(), std::ptr::null_mut()) };
            unsafe { install(h, 8, 5, 5, 3, None) };
            for _ in 0..4 {
                unsafe { fasten_drainer_enqueue(h, ROW.as_ptr().cast::<c_char>(), std::ptr::null_mut()) };
            }
            let addr = h as usize;
            let installer = thread::spawn(move || unsafe {
                install(addr as *mut FastenStoreHandle, 8, 5, 5, 3, None)
            });
            loop {
                let mut drained: c_int = 0;
                unsafe { fasten_drainer_flush(h, 1, std::ptr::addr_of_mut!(drained), std::ptr::null_mut()) };
                let stored = SWAP_STORED.load(Ordering::SeqCst);
                if drained == 1 {
                    assert_eq!(stored, 4, "flush reported drained with {stored} of 4 rows stored");
                    break;
                }
            }
            assert!(installer.join().is_ok());
            unsafe { fasten_store_close(h) };
        }
    }

    /// The queue is not allocated up front, so a large capacity is fine.
    #[test]
    fn large_capacity_is_not_allocated_up_front() {
        let h = unsafe { fasten_store_from_callback(Some(slow_ok), std::ptr::null_mut(), std::ptr::null_mut()) };
        let rc = unsafe { install(h, 1 << 40, 5, 5, 3, None) };
        assert_eq!(rc, FastenErrorCode::Ok);
        unsafe { fasten_store_close(h) };
    }

    static STORED: Mutex<Vec<String>> = Mutex::new(Vec::new());

    extern "C" fn record_stored(row: *const c_char, _ud: *mut std::ffi::c_void) {
        let text = unsafe { std::ffi::CStr::from_ptr(row) }.to_string_lossy().into_owned();
        STORED.lock().unwrap().push(text);
    }

    /// With `on_stored`, each row comes back as the store sealed it, in
    /// order, once per row.
    #[cfg(feature = "sqlite")]
    #[test]
    fn on_stored_hands_back_each_sealed_row() {
        let cs = |s: &str| CString::new(s).unwrap();
        let mut h: *mut FastenStoreHandle = std::ptr::null_mut();
        let rc = unsafe {
            super::super::fasten_store_connect(
                cs("sqlite").as_ptr(), cs(":memory:").as_ptr(), cs("audit_log").as_ptr(), std::ptr::null(), &mut h,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, FastenErrorCode::Ok);
        let rc = unsafe {
            fasten_drainer_start(h, std::ptr::null(), None, std::ptr::null_mut(), Some(record_stored), std::ptr::null_mut(), std::ptr::null_mut())
        };
        assert_eq!(rc, FastenErrorCode::Ok);
        for id in ["s-1", "s-2"] {
            let row = serde_json::json!({
                "wire_version": "1", "id": id, "origin_id": id, "monotonic_seq": 0,
                "timestamp": "2026-01-01T00:00:00.000000Z", "code": "T", "action": "a", "severity": "info",
                "service_id": "s", "source_node_id": "n-stored", "actor": "u", "actor_kind": "user",
                "target": "t", "category": "c", "domain": "d", "method": "sdk", "request_id": "q", "detail": {},
            });
            let rc = unsafe { fasten_drainer_enqueue(h, cs(&row.to_string()).as_ptr(), std::ptr::null_mut()) };
            assert_eq!(rc, FastenErrorCode::Ok);
        }
        let mut drained: c_int = 0;
        let rc = unsafe { fasten_drainer_flush(h, 5_000, &mut drained, std::ptr::null_mut()) };
        assert_eq!((rc, drained), (FastenErrorCode::Ok, 1));
        let stored: Vec<serde_json::Value> = STORED
            .lock()
            .unwrap()
            .iter()
            .map(|t| serde_json::from_str::<serde_json::Value>(t).unwrap())
            .filter(|v| v["source_node_id"] == "n-stored")
            .collect();
        assert_eq!(stored.len(), 2);
        assert_eq!((stored[0]["id"].clone(), stored[0]["monotonic_seq"].clone()), (serde_json::json!("s-1"), serde_json::json!(1)));
        assert_eq!(stored[0]["prev_hash"], "genesis");
        assert_eq!(stored[1]["prev_hash"], stored[0]["hash"]);
        assert!(!stored[1]["hash"].as_str().unwrap().is_empty());
        unsafe { fasten_store_close(h) };
    }

    #[test]
    fn install_refuses_bad_config_and_on_stored_on_a_callback_store() {
        let h = unsafe { fasten_store_from_callback(Some(slow_ok), std::ptr::null_mut(), std::ptr::null_mut()) };
        let try_install = |cfg: Option<&str>, stored: Option<FastenStoredRowFn>| {
            let cfg = cfg.map(|c| CString::new(c).unwrap());
            let mut err: *mut c_char = std::ptr::null_mut();
            let rc = unsafe {
                fasten_drainer_start(
                    h, cfg.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()), None, std::ptr::null_mut(), stored,
                    std::ptr::null_mut(), &mut err,
                )
            };
            let msg = if err.is_null() {
                String::new()
            } else {
                let m = unsafe { std::ffi::CStr::from_ptr(err) }.to_string_lossy().into_owned();
                unsafe { super::super::fasten_store_free_str(err) };
                m
            };
            (rc, msg)
        };
        assert_eq!(try_install(Some(r#"{"capacty": 8}"#), None).0, FastenErrorCode::ErrBadJson);
        let (rc, msg) = try_install(Some(r#"{"capacity": 0}"#), None);
        assert_eq!(rc, FastenErrorCode::ErrBadJson);
        assert!(msg.contains("capacity must be above 0"), "{msg}");
        assert_eq!(try_install(Some(r#"{"retry_jitter": 1}"#), None).0, FastenErrorCode::ErrBadJson);
        let (rc, msg) = try_install(None, Some(record_stored));
        assert_eq!(rc, FastenErrorCode::ErrBackend);
        assert!(msg.contains("on_stored on a callback store"), "{msg}");
        assert_eq!(try_install(Some(r#"{"capacity": 4, "retry_jitter": true}"#), None).0, FastenErrorCode::Ok);
        unsafe { fasten_store_close(h) };
    }
}
