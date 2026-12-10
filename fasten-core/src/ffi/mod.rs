//! C ABI exports.
//!
//! Every `extern "C"` function in this module:
//!   1. validates all pointer arguments before dereferencing them,
//!   2. wraps the body in `std::panic::catch_unwind` so a Rust panic can never
//!      unwind across the FFI boundary (which is undefined behaviour), and
//!   3. maps errors to a typed `FastenErrorCode` + a caller-owned `*mut c_char`
//!      error string freed via `fasten_store_free_str`.
//!
//! No Rust panics, no use-after-free, no double-free when the C caller follows
//! the documented ownership rules in `include/fasten_core.h`.

mod util;
pub(crate) mod catalog;
pub(crate) mod chain;
pub(crate) mod drainer;
pub(crate) mod queue;
pub(crate) mod reader;
pub(crate) mod redact;
pub(crate) mod stream;

use std::ffi::CString;
use std::os::raw::{c_char, c_int};
use std::panic;
use std::sync::{Arc, Condvar, Mutex};

use crate::{
    drainer::Drainer,
    error::{Error, FastenErrorCode},
    row::Row,
    store::{Filter, Store},
};
use util::{read_opt, read_req, set_error};

/// Run `f`; catch any Rust panic; return `Ok(R)` or `Err((code, message))`.
pub(crate) fn guarded<F, R>(f: F) -> Result<R, (FastenErrorCode, String)>
where
    F: FnOnce() -> Result<R, Error>,
{
    match panic::catch_unwind(panic::AssertUnwindSafe(f)) {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => {
            let code = FastenErrorCode::from(&e);
            Err((code, e.to_string()))
        }
        Err(_) => Err((
            FastenErrorCode::ErrUnknown,
            "fasten-core: internal panic".into(),
        )),
    }
}

/// Heap-allocated, type-erased store + optional drainer. C sees only `FastenStore*`.
pub struct FastenStoreHandle {
    store: Arc<dyn Store>,
    // Callers clone the Arc under the lock, so a drainer closed by one thread
    // stays usable for calls already in progress on others.
    drainer: Mutex<Option<Arc<Drainer>>>,
    // Drainers being flushed or stopped by install/close; flush waits for them.
    retiring: Mutex<Vec<Arc<Drainer>>>,
    // Signalled when a drainer leaves `retiring`.
    retired: Condvar,
    // Drainers a timed-out close left running in a store call; a new one
    // does not start until they finish.
    detached: Mutex<Vec<Arc<Drainer>>>,
    gate: Gate,
    // A host callback store, which holds no rows to read or return.
    callback: bool,
}

impl FastenStoreHandle {
    fn new(store: Arc<dyn Store>, callback: bool) -> Self {
        Self {
            store,
            drainer: Mutex::new(None),
            retiring: Mutex::new(Vec::new()),
            retired: Condvar::new(),
            detached: Mutex::new(Vec::new()),
            gate: Gate::default(),
            callback,
        }
    }
}

/// The calls running on a handle, and whether close has started: close
/// refuses new calls, then waits for the running ones before it frees the
/// handle.
#[derive(Default)]
pub(crate) struct Gate {
    calls: Mutex<Calls>,
    // Signalled when the last running call returns.
    idle: Condvar,
}

#[derive(Default)]
struct Calls {
    running: usize,
    closing: bool,
}

impl Gate {
    fn calls(&self) -> std::sync::MutexGuard<'_, Calls> {
        self.calls.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Refuse new calls, and own the close: `None` when another close
    /// already started.
    pub(crate) fn start_close(&self) -> Option<Closing<'_>> {
        let mut c = self.calls();
        (!std::mem::replace(&mut c.closing, true)).then_some(Closing(self))
    }
}

/// The close of a [`Gate`], owned by one caller.
pub(crate) struct Closing<'a>(&'a Gate);

impl Closing<'_> {
    /// Wait until no call is running.
    pub(crate) fn wait_idle(self) {
        let gate = self.0;
        let mut c = gate.calls();
        while c.running > 0 {
            c = gate.idle.wait(c).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// A handle with a [`Gate`].
pub(crate) trait Gated {
    fn gate(&self) -> &Gate;
}

impl Gated for FastenStoreHandle {
    fn gate(&self) -> &Gate {
        &self.gate
    }
}

/// A call running on a handle. Close waits until every one is dropped.
pub(crate) struct Entered<'a, H: Gated>(&'a H);

impl<H: Gated> std::ops::Deref for Entered<'_, H> {
    type Target = H;
    fn deref(&self) -> &H {
        self.0
    }
}

impl<H: Gated> Drop for Entered<'_, H> {
    fn drop(&mut self) {
        let gate = self.0.gate();
        let mut c = gate.calls();
        c.running -= 1;
        if c.running == 0 {
            gate.idle.notify_all();
        }
    }
}

/// Start a call on `handle`: an error for NULL, or once close has started.
///
/// # Safety
/// `handle` must be null or a live handle whose close has not returned.
pub(crate) unsafe fn enter<'a, H: Gated>(handle: *mut H) -> Result<Entered<'a, H>, Error> {
    if handle.is_null() {
        return Err(Error::NullArg);
    }
    let h = &*handle;
    let mut c = h.gate().calls();
    if c.closing {
        return Err(Error::StoreClosed);
    }
    c.running += 1;
    Ok(Entered(h))
}

/// Write the error string and return the error code.
///
/// # Safety
/// `out_err` must be null or point to a writable `*mut c_char` slot.
unsafe fn result_to_rc(
    result: Result<(), (FastenErrorCode, String)>,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    match result {
        Ok(()) => FastenErrorCode::Ok,
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Options for opening a store, as JSON: `{"wal": false}` turns off
/// `SQLite`'s WAL, which is on by default; `{"pool_size": n}` lets a Postgres
/// store hold up to n connections (default 4, at most 64).
/// Each backend ignores the other's option; any other key is an error.
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct OpenOptions {
    #[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
    pub(crate) wal: Option<bool>,
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) pool_size: Option<u32>,
}

impl OpenOptions {
    /// The pool size: the default when not given, refused when 0 or above
    /// [`MAX_POOL_SIZE`](crate::store::postgres::MAX_POOL_SIZE).
    #[cfg(feature = "postgres")]
    pub(crate) fn pool_size(&self) -> Result<usize, Error> {
        use crate::store::postgres::{check_pool_size, DEFAULT_POOL_SIZE};
        match self.pool_size.map(|n| usize::try_from(n).unwrap_or(usize::MAX)) {
            None => Ok(DEFAULT_POOL_SIZE),
            Some(n) => {
                check_pool_size(n)?;
                Ok(n)
            }
        }
    }
}

/// The options in `json`, or the defaults when it is NULL.
pub(crate) unsafe fn open_options(json: *const c_char) -> Result<OpenOptions, Error> {
    Ok(match read_opt(json)? {
        Some(j) => serde_json::from_str(j).map_err(|e| Error::BadOption(e.to_string()))?,
        None => OpenOptions::default(),
    })
}

/// Open an audit store on `backend`, read-only or not, and box its handle.
unsafe fn open_handle(
    backend: *const c_char,
    connstr: *const c_char,
    table: *const c_char,
    options: &OpenOptions,
    readonly: bool,
) -> Result<*mut FastenStoreHandle, Error> {
    let backend = read_req(backend)?;
    let connstr = read_req(connstr)?;
    let table = read_req(table)?;
    // Built without a backend, every name is unknown.
    #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
    let _ = (connstr, table, options, readonly);
    let store: Arc<dyn Store> = match backend {
        #[cfg(feature = "sqlite")]
        "sqlite" if readonly => Ok(Arc::new(crate::store::sqlite::SqliteStore::open_readonly(connstr, table)?) as Arc<dyn Store>),
        #[cfg(feature = "sqlite")]
        "sqlite" => Ok(Arc::new(crate::store::sqlite::SqliteStore::open(connstr, table, options.wal.unwrap_or(true))?) as Arc<dyn Store>),
        #[cfg(feature = "postgres")]
        "postgres" if readonly => {
            Ok(Arc::new(crate::store::postgres::PostgresStore::connect_readonly(connstr, table)?) as Arc<dyn Store>)
        }
        #[cfg(feature = "postgres")]
        "postgres" => {
            Ok(Arc::new(crate::store::postgres::PostgresStore::connect_pooled(connstr, table, options.pool_size()?)?)
                as Arc<dyn Store>)
        }
        other => Err(Error::UnknownBackend(other.to_owned())),
    }?;
    Ok(Box::into_raw(Box::new(FastenStoreHandle::new(store, false))))
}

/// Set `*out_store` to the handle `open` makes, or to NULL and `out_err` to
/// the error, for an audit or a stream store.
pub(crate) unsafe fn open_into<T>(
    out_store: *mut *mut T,
    out_err: *mut *mut c_char,
    open: impl FnOnce() -> Result<*mut T, Error>,
) -> FastenErrorCode {
    let r = guarded(|| {
        if out_store.is_null() {
            return Err(Error::NullArg);
        }
        *out_store = std::ptr::null_mut();
        open()
    });
    match r {
        Ok(h) => {
            *out_store = h;
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Open an audit store, creating its schema, table and indexes if absent,
/// and set `*out_store` to its handle. `options_json` is NULL or
/// [`OpenOptions`] as JSON.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_connect(
    backend: *const c_char,
    connstr: *const c_char,
    table: *const c_char,
    options_json: *const c_char,
    out_store: *mut *mut FastenStoreHandle,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    open_into(out_store, out_err, || open_handle(backend, connstr, table, &open_options(options_json)?, false))
}

/// Open an existing audit table read-only: nothing is created or altered,
/// and every write is refused. A missing table is an error.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_connect_readonly(
    backend: *const c_char,
    connstr: *const c_char,
    table: *const c_char,
    out_store: *mut *mut FastenStoreHandle,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    open_into(out_store, out_err, || open_handle(backend, connstr, table, &OpenOptions::default(), true))
}

/// A seq clash on a row with a seq of its own can never clear, so it is a
/// refused row, as the drainer treats it; on an allocated row (seq 0) a
/// retry takes the next seq.
fn refused_for(e: Error, row: &Row) -> Error {
    if row.monotonic_seq == 0 { e } else { clash_refused(e) }
}

/// [`refused_for`] for a row that has its own seq.
pub(crate) fn clash_refused(e: Error) -> Error {
    match e {
        Error::SeqClash(msg) => Error::RowRejected(format!("seq clash: {msg}")),
        e => e,
    }
}

/// A wire row and its `detail` as written in `json`. The store seals and
/// stores that text, since a `Row`'s `serde_json::Value` cannot hold every
/// detail its writer hashed (an integer past 64 bits, an unpaired
/// surrogate). The row's own `detail` is left null.
///
/// Refused as `serde` refuses them, so this accepts no row it would not: a
/// repeated key, a missing `detail`, and a number `serde` cannot read
/// (`NaN`, `Infinity`, or one past the f64 range).
pub(crate) fn row_and_detail(json: &str) -> Result<(Row, &str), Error> {
    let members = crate::chain::Json::object_members(json)?;
    let detail = members.get("detail".as_bytes()).map(|(_, value)| *value);
    let mut fields: Vec<&str> =
        members.iter().filter(|(k, _)| **k != *"detail").map(|(_, (member, _))| *member).collect();
    // Left out when absent, so serde names the missing field.
    if detail.is_some() {
        fields.push("\"detail\":null");
    }
    let row: Row = serde_json::from_str(&format!("{{{}}}", fields.join(",")))?;
    let detail = detail.ok_or_else(|| Error::BadRow("missing field `detail`".into()))?;
    if !crate::chain::Json::parse_detail(detail)?.is_finite() {
        return Err(Error::BadRow(format!("row {}: detail holds NaN, Infinity or a number out of range", row.id)));
    }
    Ok((row, detail))
}

/// `row` as wire JSON with `detail`, JSON text, as its detail in place of
/// `row.detail`, so its number tokens and strings reach the reader as
/// written.
pub(crate) fn row_with_detail(row: &Row, detail: &str) -> Result<String, Error> {
    let serde_json::Value::Object(mut fields) = serde_json::to_value(row)? else {
        unreachable!("a Row serialises to an object")
    };
    fields.remove("detail");
    let head = serde_json::to_string(&fields)?;
    Ok(format!("{},\"detail\":{detail}}}", &head[..head.len() - 1]))
}

/// Insert a JSON-encoded audit row.
///
/// `monotonic_seq` 0 means the store allocates the next seq for the node and
/// seals the row into the node's hash chain.
///
/// `handle`:    handle returned by `fasten_store_connect`; must be non-null.
/// `row_json`:  UTF-8 JSON object matching the fasten wire schema.
/// `out_err`:   set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_insert(
    handle: *mut FastenStoreHandle,
    row_json: *const c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let (row, detail) = row_and_detail(read_req(row_json)?)?;
        // `h` keeps close from freeing the handle until this returns.
        h.store.insert_text(&row, detail).map_err(|e| refused_for(e, &row))?;
        Ok(())
    });
    result_to_rc(r, out_err)
}

/// [`fasten_store_insert`], returning the row as stored
/// (`Store::insert_stored`): the seq and chain fields the store gave it, or
/// for an id already stored, that stored row. A different row already
/// stored under the id is an error rather than ignored. A new symbol, so a
/// host built against the three-argument insert keeps working.
///
/// `out_row_json`:  must be non-NULL; set on success to a heap-allocated
///                  JSON object, freed with `fasten_store_free_str`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_insert_returning(
    handle: *mut FastenStoreHandle,
    row_json: *const c_char,
    out_row_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        if out_row_json.is_null() {
            return Err(Error::NullArg);
        }
        let (row, detail) = row_and_detail(read_req(row_json)?)?;
        let (stored, text) = h.store.insert_stored_text(&row, detail).map_err(|e| refused_for(e, &row))?;
        row_with_detail(&stored, &text)
    });
    match r {
        Ok(json) => {
            set_error(out_row_json, &json);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Verify the backend is reachable (lightweight `SELECT 1`).
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_ping(
    handle: *mut FastenStoreHandle,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        h.store.ping()?;
        Ok(())
    });
    result_to_rc(r, out_err)
}

/// Query rows matching an optional JSON filter object.
///
/// `filter_json`:  nullable; when NULL all rows are returned.
///                 JSON object with optional fields: `request_id`, `code`,
///                 `domain`, `source_node_id`, `since`, `until`, `limit`,
///                 `offset`.
/// `out_rows_json`:  on success, set to a heap-allocated UTF-8 JSON array of
///                   row objects.  Free with `fasten_store_free_str`.
///                   May be NULL if the caller doesn't need the rows.
/// `out_err`:      set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_query(
    handle: *mut FastenStoreHandle,
    filter_json: *const c_char,
    out_rows_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let filter: Filter = match read_opt(filter_json)? {
            Some(json) => serde_json::from_str(json)?,
            None => Filter::default(),
        };
        h.store.query(&filter)
    });
    match r {
        Ok(rows) => {
            let json = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into());
            set_error(out_rows_json, &json);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Count rows matching an optional JSON filter object.
///
/// `filter_json`:  nullable; when NULL counts all rows.
/// `out_count`:    set to the row count on success; must be non-null.
/// `out_err`:      set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_count(
    handle: *mut FastenStoreHandle,
    filter_json: *const c_char,
    out_count: *mut u64,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let filter: Filter = match read_opt(filter_json)? {
            Some(json) => serde_json::from_str(json)?,
            None => Filter::default(),
        };
        h.store.count(&filter)
    });
    match r {
        Ok(n) => {
            if !out_count.is_null() {
                *out_count = n;
            }
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// List unshipped rows (those with `shipped_at IS NULL`).
///
/// `limit`:          maximum rows to return; 0 = all unshipped rows.
/// `out_rows_json`:  on success, set to a heap-allocated UTF-8 JSON array.
///                   Free with `fasten_store_free_str`.
/// `out_err`:        set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_list_unshipped(
    handle: *mut FastenStoreHandle,
    limit: u32,
    out_rows_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        h.store.list_unshipped(limit)
    });
    match r {
        Ok(rows) => {
            let json = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into());
            set_error(out_rows_json, &json);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Mark rows as shipped by setting `shipped_at` to the current UTC time.
///
/// `ids_json`:  UTF-8 JSON array of ID strings, e.g. `["id1","id2"]`.
///              IDs that do not exist are silently ignored.
/// `out_err`:   set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_mark_shipped(
    handle: *mut FastenStoreHandle,
    ids_json: *const c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let json_str = read_req(ids_json)?;
        let ids: Vec<String> = serde_json::from_str(json_str)?;
        h.store.mark_shipped(&ids)?;
        Ok(())
    });
    result_to_rc(r, out_err)
}

/// Delete rows whose `timestamp` is before `before_iso8601`.
///
/// `before_iso8601`:     RFC 3339 timestamp (any offset) or a date (midnight
///                       UTC); anything else is `FASTEN_ERR_NULL_ARG`. Rows strictly older are
///                       deleted, per node only below the lowest kept seq
///                       (spec §2.3).
/// `respect_unshipped`:  non-zero: keep rows with `shipped_at IS NULL` and
///                       the rows above them on their node.
/// `out_deleted`:        set to the count of deleted rows; may be NULL.
/// `out_err`:            set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_purge(
    handle: *mut FastenStoreHandle,
    before_iso8601: *const c_char,
    respect_unshipped: c_int,
    out_deleted: *mut u64,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let before = read_req(before_iso8601)?;
        h.store.purge(before, respect_unshipped != 0)
    });
    match r {
        Ok(n) => {
            if !out_deleted.is_null() {
                *out_deleted = n;
            }
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Return the maximum `monotonic_seq` across all stored rows, or 0 if empty.
/// Table-wide, not per node; do not use it to allocate a seq.
///
/// `out_seq`:  set to the maximum sequence number on success; must be non-null.
/// `out_err`:  set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_max_monotonic_seq(
    handle: *mut FastenStoreHandle,
    out_seq: *mut u64,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        h.store.max_monotonic_seq()
    });
    match r {
        Ok(seq) => {
            if !out_seq.is_null() {
                *out_seq = seq;
            }
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// List rows a PII retention horizon would redact (spec §7.1).
///
/// `before_iso8601`:  rows with `timestamp` strictly older are candidates.
/// `codes_json`:      UTF-8 JSON array of codes, e.g. `["USER_LOGIN"]`.
/// `out_json`:        on success, a JSON array of
///                    `{"id": ..., "monotonic_seq": ...}` ordered by
///                    `monotonic_seq`. Free with `fasten_store_free_str`.
/// `out_skipped`:     on success, the number of matching sealed rows left
///                    out of `out_json`. May be NULL.
/// `out_err`:         set on error; may be NULL.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_list_redaction_candidates(
    handle: *mut FastenStoreHandle,
    before_iso8601: *const c_char,
    codes_json: *const c_char,
    out_json: *mut *mut c_char,
    out_skipped: *mut u64,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let before = read_req(before_iso8601)?;
        let codes: Vec<String> = serde_json::from_str(read_req(codes_json)?)?;
        let found = h.store.list_redaction_candidates(before, &codes)?;
        let out: Vec<_> = found
            .rows
            .into_iter()
            .map(|(id, seq)| serde_json::json!({"id": id, "monotonic_seq": seq}))
            .collect();
        Ok((serde_json::to_string(&out)?, found.skipped))
    });
    match r {
        Ok((json, skipped)) => {
            set_error(out_json, &json);
            if !out_skipped.is_null() {
                *out_skipped = skipped;
            }
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Set `detail` to JSON `null` on the rows in `ids_json` (spec §7.1).
///
/// `ids_json`:      UTF-8 JSON array of ids. Idempotent; sealed rows are
///                  left alone.
/// `out_ids_json`:  on success, the JSON array of ids passed in. Free with
///                  `fasten_store_free_str`. May be NULL.
/// `out_err`:       set on error; may be NULL.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_redact_rows(
    handle: *mut FastenStoreHandle,
    ids_json: *const c_char,
    out_ids_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let ids: Vec<String> = serde_json::from_str(read_req(ids_json)?)?;
        let done = h.store.redact_rows(&ids)?;
        Ok(serde_json::to_string(&done)?)
    });
    match r {
        Ok(json) => {
            set_error(out_ids_json, &json);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// C callback: `fn(row_json, userdata) -> 0=ok, nonzero=error`; a negative
/// code means the row itself was rejected and is not retried.
pub type CInsertFn = unsafe extern "C" fn(*const c_char, *mut std::ffi::c_void) -> i32;

struct SendRawPtr(*mut std::ffi::c_void);
unsafe impl Send for SendRawPtr {}
unsafe impl Sync for SendRawPtr {}

struct CallbackStore {
    fn_ptr: CInsertFn,
    ud: SendRawPtr,
    // The header promises calls on one handle are serialised.
    lock: Mutex<()>,
}

impl CallbackStore {
    fn call(&self, json: String) -> Result<(), Error> {
        let cs = CString::new(json).map_err(|_| Error::NullArg)?;
        let _serial = self.lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let rc = unsafe { (self.fn_ptr)(cs.as_ptr(), self.ud.0) };
        if rc != 0 { Err(Error::CallbackFailed(rc)) }
        else { Ok(()) }
    }
}

impl Store for CallbackStore {
    fn insert(&self, row: &Row) -> Result<(), Error> {
        self.call(serde_json::to_string(row)?)
    }
    // The host stores the row itself, so it gets the detail as written.
    fn insert_text(&self, row: &Row, detail: &str) -> Result<(), Error> {
        self.call(row_with_detail(row, detail)?)
    }
    fn ping(&self) -> Result<(), Error> { Ok(()) }
    fn query(&self, _: &Filter) -> Result<Vec<Row>, Error> { Ok(vec![]) }
    fn count(&self, _: &Filter) -> Result<u64, Error> { Ok(0) }
    fn list_unshipped(&self, _: u32) -> Result<Vec<Row>, Error> { Ok(vec![]) }
    fn mark_shipped(&self, _: &[String]) -> Result<(), Error> { Ok(()) }
    fn purge(&self, _: &str, _: bool) -> Result<u64, Error> { Ok(0) }
    fn max_monotonic_seq(&self) -> Result<u64, Error> { Ok(0) }
    // Redaction keeps the trait defaults (Unsupported): the callback can
    // only insert.
}

/// Create a store handle backed by an insert callback.
///
/// `fn_ptr` is invoked by the drainer's background thread for each row.
/// `userdata` is passed through unchanged; the caller must keep it valid
/// while the handle is alive. Returns NULL, with `out_err` set, when
/// `fn_ptr` is NULL.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_from_callback(
    fn_ptr: Option<CInsertFn>,
    userdata: *mut std::ffi::c_void,
    out_err: *mut *mut c_char,
) -> *mut FastenStoreHandle {
    let result = guarded(|| {
        let fn_ptr = fn_ptr.ok_or(Error::NullArg)?;
        let store: Arc<dyn Store> = Arc::new(CallbackStore {
            fn_ptr,
            ud: SendRawPtr(userdata),
            lock: Mutex::new(()),
        });
        Ok(Box::into_raw(Box::new(FastenStoreHandle::new(store, true))))
    });
    match result {
        Ok(ptr) => ptr,
        Err((_code, msg)) => {
            set_error(out_err, &msg);
            std::ptr::null_mut()
        }
    }
}

/// Close the store (and any attached drainer) and release all resources.
///
/// New calls on the handle are refused from here on; close waits for calls
/// already running on other threads before it frees the handle. Safe to
/// call with NULL. After this call the handle is invalid.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_close(handle: *mut FastenStoreHandle) {
    if handle.is_null() {
        return;
    }
    let closed = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        let h = &*handle;
        let Some(closing) = h.gate.start_close() else {
            return; // another close owns the handle
        };
        // Stopping the drainer releases an enqueue waiting on a full queue.
        stop_drainers(h);
        closing.wait_idle();
        // An install that was running may have added a drainer.
        stop_drainers(h);
        drop(Box::from_raw(handle));
    }));
    if closed.is_err() {
        // The handle is left allocated; a drain thread may still be running.
        eprintln!("fasten-core: internal panic in fasten_store_close; the store was not released");
    }
}

/// Stop the installed drainer and wait for any another thread is retiring,
/// so no drain thread outlives the handle.
fn stop_drainers(h: &FastenStoreHandle) {
    if let Some(d) = drainer::swap(h, None) {
        drainer::retire(h, &d, None);
    }
    drainer::wait_retired(h);
}

/// Free an error string (or JSON output string) returned by this library.
///
/// Safe to call with NULL.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_free_str(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: s was allocated in set_error via CString::into_raw.
        drop(CString::from_raw(s));
    }
}

/// Mint an id: `kind` `"event"` gives `evt-` and 20 hex digits; a sentinel
/// kind (`"boot"`, `"sched"`, `"bg"`, `"lib"`, `"orphan"`) gives
/// `<kind>-<service_id>-<12 hex>`, `service_id` NULL or empty meaning `svc`.
#[no_mangle]
pub unsafe extern "C" fn fasten_mint_id(
    kind: *const c_char,
    service_id: *const c_char,
    out_id: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let kind = read_req(kind)?;
        let service = read_opt(service_id)?.unwrap_or("");
        match kind {
            "event" => crate::row::mint_event_id(),
            k => crate::row::mint_sentinel(k, service),
        }
    });
    match r {
        Ok(id) => {
            set_error(out_id, &id);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Build an unsealed audit row from an emit; see [`crate::row::build`].
#[no_mangle]
pub unsafe extern "C" fn fasten_row_build(
    input_json: *const c_char,
    out_row_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| crate::row::build(read_req(input_json)?));
    match r {
        Ok(row) => {
            set_error(out_row_json, &row);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Return a NUL-terminated version string (e.g. `"0.1.0"`).
///
/// The returned pointer is valid for the lifetime of the process.
#[no_mangle]
pub extern "C" fn fasten_store_version() -> *const c_char {
    static VERSION: std::sync::OnceLock<CString> = std::sync::OnceLock::new();
    // A Cargo version string never contains a NUL byte.
    #[allow(clippy::expect_used)]
    VERSION
        .get_or_init(|| {
            CString::new(env!("CARGO_PKG_VERSION")).expect("version is NUL-free")
        })
        .as_ptr()
}

/// The byte cap for an SDK's sys and api rings: `FASTEN_RING_MAX_BYTES`,
/// read at each call. See the header.
#[no_mangle]
pub extern "C" fn fasten_ring_max_bytes() -> u64 {
    crate::redact::ring_max_bytes_from_env()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Row;
    use crate::store::Store;

    const FIELDS: &str = r#""wire_version":"1","id":"e","origin_id":"e","monotonic_seq":0,"timestamp":"t","code":"C","action":"a","severity":"info","service_id":"s","source_node_id":"n","actor":"u","actor_kind":"user","target":"t","category":"c","domain":"d","method":"sdk","request_id":"r""#;

    /// The detail comes back as its text in the row, whatever its type, the
    /// spelling of its key or the whitespace around it.
    #[test]
    fn row_and_detail_slices_the_detail_as_written() {
        let cases = [
            (format!(r#"{{{FIELDS},"detail":{{"n":1e2,"z":-0}}}}"#), r#"{"n":1e2,"z":-0}"#),
            (format!(r#"{{{FIELDS},"detail":[1,2.50]}}"#), "[1,2.50]"),
            (format!("{{ \"detail\" :\n\t7 ,\n{FIELDS} }}"), "7"),
            (format!(r#"{{{FIELDS},"detail":"s"}}"#), r#""s""#),
            (format!(r#"{{{FIELDS},"detail":null}}"#), "null"),
            (format!(r#"{{{FIELDS},"detail":{{"tiny":1e-400,"huge":123456789012345678901234567890}}}}"#),
             r#"{"tiny":1e-400,"huge":123456789012345678901234567890}"#),
        ];
        for (json, want) in &cases {
            let (row, detail) = row_and_detail(json).unwrap_or_else(|e| panic!("{json}: {e}"));
            assert_eq!(detail, *want);
            assert_eq!((row.id.as_str(), &row.detail), ("e", &serde_json::Value::Null));
        }
    }

    /// What `serde` refuses in a row is refused, as bad JSON.
    #[test]
    fn row_and_detail_refuses_what_serde_refuses() {
        let cases = [
            (format!(r#"{{{FIELDS},"detail":{{"v":NaN}}}}"#), "NaN"),
            (format!(r#"{{{FIELDS},"detail":[Infinity]}}"#), "NaN"),
            (format!(r#"{{{FIELDS},"detail":-Infinity}}"#), "NaN"),
            (format!(r#"{{{FIELDS},"detail":{{"v":1e400}}}}"#), "NaN"),
            (format!("{{{FIELDS}}}"), "missing field `detail`"),
            (format!(r#"{{{FIELDS},"detail":{{}},"detail":{{}}}}"#), "duplicate object key"),
            (format!(r#"{{{FIELDS},"id":"f","detail":{{}}}}"#), "duplicate object key"),
            ("{}".to_owned(), "missing field `wire_version`"),
            (r#"{"detail":{}}"#.to_owned(), "missing field `wire_version`"),
        ];
        for (json, want) in &cases {
            let err = row_and_detail(json).map(|_| ()).unwrap_err();
            assert_eq!(FastenErrorCode::from(&err), FastenErrorCode::ErrBadJson, "{json}");
            assert!(err.to_string().contains(want), "{json}: {err}");
        }
    }

    /// A non-zero rc from the host callback is reported as
    /// `CallbackFailed(rc)` (issue #36).
    #[test]
    fn callback_store_failure_reports_callback_failed_variant() {
        extern "C" fn failing_cb(
            _json: *const c_char,
            _ud: *mut std::ffi::c_void,
        ) -> i32 {
            7
        }
        let store = CallbackStore {
            fn_ptr: failing_cb,
            ud: SendRawPtr(std::ptr::null_mut()), lock: Mutex::new(()),
        };
        let row = Row::default();
        let err = store.insert(&row).expect_err("non-zero rc must error");
        assert!(
            matches!(err, Error::CallbackFailed(7)),
            "expected CallbackFailed(7); got {err:?} \
             (formatted: {err})",
        );
        // This text ends up in the `audit_drain_failed` log line.
        assert_eq!(err.to_string(), "insert callback returned non-zero rc=7");
    }

    #[test]
    fn callback_store_success_returns_ok() {
        extern "C" fn ok_cb(
            _json: *const c_char,
            _ud: *mut std::ffi::c_void,
        ) -> i32 {
            0
        }
        let store = CallbackStore {
            fn_ptr: ok_cb,
            ud: SendRawPtr(std::ptr::null_mut()), lock: Mutex::new(()),
        };
        assert!(store.insert(&Row::default()).is_ok());
    }

    unsafe fn take(p: *mut c_char) -> String {
        let s = std::ffi::CStr::from_ptr(p).to_str().unwrap().to_owned();
        fasten_store_free_str(p);
        s
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn redaction_exports_round_trip_json() {
        let cs = |s: &str| CString::new(s).unwrap();
        unsafe {
            let mut err: *mut c_char = std::ptr::null_mut();
            let mut h: *mut FastenStoreHandle = std::ptr::null_mut();
            let rc = fasten_store_connect(
                cs("sqlite").as_ptr(), cs(":memory:").as_ptr(), cs("audit_log").as_ptr(), std::ptr::null(), &mut h, &mut err,
            );
            assert_eq!(rc, FastenErrorCode::Ok);
            let row = serde_json::json!({
                "wire_version": "1", "id": "evt-1", "origin_id": "evt-1", "monotonic_seq": 0,
                "timestamp": "2020-01-01T00:00:00.000000Z", "code": "USER_LOGIN",
                "action": "a", "severity": "info", "service_id": "s", "source_node_id": "n",
                "actor": "u", "actor_kind": "user", "target": "t", "category": "c",
                "domain": "d", "method": "sdk", "request_id": "r", "detail": {"email": "x"},
            });
            let rc = fasten_store_insert(h, cs(&row.to_string()).as_ptr(), &mut err);
            assert_eq!(rc, FastenErrorCode::Ok);

            let mut out: *mut c_char = std::ptr::null_mut();
            let mut skipped: u64 = 99;
            let rc = fasten_store_list_redaction_candidates(
                h, cs("2021-01-01T00:00:00Z").as_ptr(), cs(r#"["USER_LOGIN"]"#).as_ptr(),
                &mut out, &mut skipped, &mut err,
            );
            assert_eq!(rc, FastenErrorCode::Ok);
            assert_eq!(take(out), r#"[{"id":"evt-1","monotonic_seq":1}]"#);
            assert_eq!(skipped, 0);

            // out_skipped may be NULL.
            let rc = fasten_store_list_redaction_candidates(
                h, cs("2021-01-01T00:00:00Z").as_ptr(), cs(r#"["USER_LOGIN"]"#).as_ptr(),
                &mut out, std::ptr::null_mut(), &mut err,
            );
            assert_eq!(rc, FastenErrorCode::Ok);
            take(out);

            let rc = fasten_store_redact_rows(h, cs(r#"["evt-1"]"#).as_ptr(), &mut out, &mut err);
            assert_eq!(rc, FastenErrorCode::Ok);
            assert_eq!(take(out), r#"["evt-1"]"#);
            fasten_store_close(h);
        }
    }

    /// #139: what the SDKs see. A sealed row inserted through the C interface
    /// comes back from query with every chain field.
    #[cfg(feature = "sqlite")]
    #[test]
    fn sealed_row_round_trips_through_the_c_interface() {
        let cs = |s: &str| CString::new(s).unwrap();
        unsafe {
            let mut err: *mut c_char = std::ptr::null_mut();
            let mut h: *mut FastenStoreHandle = std::ptr::null_mut();
            let rc = fasten_store_connect(
                cs("sqlite").as_ptr(), cs(":memory:").as_ptr(), cs("audit_log").as_ptr(), std::ptr::null(), &mut h, &mut err,
            );
            assert_eq!(rc, FastenErrorCode::Ok);
            let chain = serde_json::json!({
                "prev_hash": "genesis", "hash": "h1", "canonical_form_id": "2",
                "detail_salt": "salt", "detail_commitment": "commit",
            });
            let mut row = serde_json::json!({
                "wire_version": "1", "id": "evt-1", "origin_id": "evt-1", "monotonic_seq": 1,
                "timestamp": "2026-01-01T00:00:00.000000Z", "code": "C", "action": "a",
                "severity": "info", "service_id": "s", "source_node_id": "n", "actor": "u",
                "actor_kind": "user", "target": "t", "category": "c", "domain": "d",
                "method": "sdk", "request_id": "r", "detail": {},
            });
            row.as_object_mut().unwrap().extend(chain.as_object().unwrap().clone());
            let rc = fasten_store_insert(h, cs(&row.to_string()).as_ptr(), &mut err);
            assert_eq!(rc, FastenErrorCode::Ok);

            let mut out: *mut c_char = std::ptr::null_mut();
            let rc = fasten_store_query(h, std::ptr::null(), &mut out, &mut err);
            assert_eq!(rc, FastenErrorCode::Ok);
            let rows: serde_json::Value = serde_json::from_str(&take(out)).unwrap();
            for (k, v) in chain.as_object().unwrap() {
                assert_eq!(&rows[0][k], v, "{k}");
            }
            fasten_store_close(h);
        }
    }

    #[test]
    fn callback_store_has_no_redaction() {
        extern "C" fn ok_cb(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 { 0 }
        let store = CallbackStore { fn_ptr: ok_cb, ud: SendRawPtr(std::ptr::null_mut()), lock: Mutex::new(()) };
        assert!(matches!(store.redact_rows(&["x".into()]), Err(Error::Unsupported(_))));
    }

    use std::sync::atomic::{AtomicBool, Ordering};

    static SLOW_ENTERED: AtomicBool = AtomicBool::new(false);
    static SLOW_DONE: AtomicBool = AtomicBool::new(false);

    extern "C" fn slow_insert(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 {
        SLOW_ENTERED.store(true, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(200));
        SLOW_DONE.store(true, Ordering::SeqCst);
        0
    }

    /// Close waits for a call still running on another thread before it
    /// frees the handle.
    #[test]
    fn close_waits_for_a_running_call() {
        let h = unsafe { fasten_store_from_callback(Some(slow_insert), std::ptr::null_mut(), std::ptr::null_mut()) };
        assert!(!h.is_null());
        let addr = h as usize;
        let row = CString::new(serde_json::to_string(&Row::default()).unwrap()).unwrap();
        let t = std::thread::spawn(move || unsafe {
            fasten_store_insert(addr as *mut FastenStoreHandle, row.as_ptr(), std::ptr::null_mut())
        });
        while !SLOW_ENTERED.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        unsafe { fasten_store_close(h) };
        assert!(SLOW_DONE.load(Ordering::SeqCst), "close returned before the insert finished");
        assert_eq!(t.join().unwrap(), FastenErrorCode::Ok);
    }

    static GATE_ENTERED: AtomicBool = AtomicBool::new(false);
    static GATE_OPEN: AtomicBool = AtomicBool::new(false);

    extern "C" fn gated_insert(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 {
        GATE_ENTERED.store(true, Ordering::SeqCst);
        while !GATE_OPEN.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        0
    }

    /// While a close waits for a running call, new calls on the handle are
    /// refused, and drainer close returns without waiting on it.
    #[test]
    fn calls_during_close_are_refused() {
        unsafe {
            let h = fasten_store_from_callback(Some(gated_insert), std::ptr::null_mut(), std::ptr::null_mut());
            let addr = h as usize;
            let row = CString::new(serde_json::to_string(&Row::default()).unwrap()).unwrap();
            let insert = std::thread::spawn(move || {
                fasten_store_insert(addr as *mut FastenStoreHandle, row.as_ptr(), std::ptr::null_mut())
            });
            while !GATE_ENTERED.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            let close = std::thread::spawn(move || fasten_store_close(addr as *mut FastenStoreHandle));
            // The insert holds the handle open until the gate opens.
            while !(*h).gate.calls().closing {
                std::thread::yield_now();
            }
            let mut err: *mut c_char = std::ptr::null_mut();
            assert_eq!(fasten_store_ping(h, &mut err), FastenErrorCode::ErrNullArg);
            assert_eq!(take(err), "store handle is closed");
            drainer::fasten_drainer_close(h);
            GATE_OPEN.store(true, Ordering::SeqCst);
            assert_eq!(insert.join().unwrap(), FastenErrorCode::Ok);
            close.join().unwrap();
        }
    }

    #[test]
    fn null_callback_is_an_error() {
        unsafe {
            let mut err: *mut c_char = std::ptr::null_mut();
            let h = fasten_store_from_callback(None, std::ptr::null_mut(), &mut err);
            assert!(h.is_null());
            assert_eq!(take(err), "null pointer argument");
        }
    }

    /// A filter that isn't UTF-8 is an error, not "no filter".
    #[test]
    fn invalid_utf8_filter_is_an_error() {
        extern "C" fn ok_cb(_json: *const c_char, _ud: *mut std::ffi::c_void) -> i32 { 0 }
        unsafe {
            let h = fasten_store_from_callback(Some(ok_cb), std::ptr::null_mut(), std::ptr::null_mut());
            let bad = [0xffu8, 0xfe, 0];
            let mut err: *mut c_char = std::ptr::null_mut();
            let mut n: u64 = 7;
            let rc = fasten_store_count(h, bad.as_ptr().cast(), &mut n, &mut err);
            assert_eq!(rc, FastenErrorCode::ErrNullArg);
            assert_eq!(take(err), "argument is not valid UTF-8");
            assert_eq!(n, 7);
            fasten_store_close(h);
        }
    }
}
