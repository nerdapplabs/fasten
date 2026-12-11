//! The api and sys stream stores over the C ABI, on `SQLite` and Postgres.
//!
//! The Postgres runs need `FASTEN_TEST_POSTGRES_DSN`; without it they are
//! skipped, unless `FASTEN_REQUIRE_POSTGRES=1`.

#![cfg(feature = "sqlite")]

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};

use fasten_core::FastenErrorCode;
use serde_json::{json, Value};

#[repr(C)]
struct FastenStreamStore {
    _private: [u8; 0],
}

extern "C" {
    fn fasten_stream_open(backend: *const c_char, connstr: *const c_char, table: *const c_char, stream: *const c_char, options_json: *const c_char, out_store: *mut *mut FastenStreamStore, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_stream_open_readonly(backend: *const c_char, connstr: *const c_char, table: *const c_char, stream: *const c_char, out_store: *mut *mut FastenStreamStore, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_stream_close(store: *mut FastenStreamStore);
    fn fasten_stream_insert(store: *mut FastenStreamStore, row_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_stream_query(store: *mut FastenStreamStore, filter_json: *const c_char, limit: u32, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_stream_count(store: *mut FastenStreamStore, filter_json: *const c_char, out_count: *mut u64, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_stream_search(store: *mut FastenStreamStore, q: *const c_char, since: *const c_char, until: *const c_char, limit: u32, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_stream_search_json(store: *mut FastenStreamStore, search_json: *const c_char, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_stream_purge(store: *mut FastenStreamStore, before: *const c_char, out_deleted: *mut u64, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_stream_upgrade(backend: *const c_char, connstr: *const c_char, table: *const c_char, stream: *const c_char, out_summary_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_free_str(s: *mut c_char);
}

fn cs(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn take(p: *mut c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    unsafe { fasten_store_free_str(p) };
    s
}

#[derive(Debug)]
struct Store(*mut FastenStreamStore);

// The handle is thread-safe (fasten_core.h).
unsafe impl Send for Store {}
unsafe impl Sync for Store {}

impl Drop for Store {
    fn drop(&mut self) {
        unsafe { fasten_stream_close(self.0) };
    }
}

/// The stream a test table holds: api for a table named for it, else sys.
fn stream_of(table: &str) -> &'static str {
    if table.contains("api") { "api" } else { "sys" }
}

fn open_code(backend: &str, connstr: &str, table: &str, options: Option<&str>) -> Result<Store, (FastenErrorCode, String)> {
    open_stream(backend, connstr, table, stream_of(table), options)
}

fn open_stream(backend: &str, connstr: &str, table: &str, stream: &str, options: Option<&str>) -> Result<Store, (FastenErrorCode, String)> {
    let options = options.map(cs);
    // Not NULL: a failed open must set it to NULL.
    let (mut p, mut err) = (std::ptr::NonNull::dangling().as_ptr(), null_mut());
    let rc = unsafe {
        fasten_stream_open(cs(backend).as_ptr(), cs(connstr).as_ptr(), cs(table).as_ptr(), cs(stream).as_ptr(), options.as_ref().map_or(null(), |o| o.as_ptr()), &mut p, &mut err)
    };
    if rc == FastenErrorCode::Ok {
        assert!(!p.is_null());
        Ok(Store(p))
    } else {
        assert!(p.is_null(), "no handle on failure");
        Err((rc, take(err)))
    }
}

fn open(backend: &str, connstr: &str, table: &str, options: Option<&str>) -> Result<Store, String> {
    open_code(backend, connstr, table, options).map_err(|(_, msg)| msg)
}

impl Store {
    fn insert(&self, row: &str) -> Result<(), (FastenErrorCode, String)> {
        let mut err = null_mut();
        let rc = unsafe { fasten_stream_insert(self.0, cs(row).as_ptr(), &mut err) };
        if rc == FastenErrorCode::Ok { Ok(()) } else { Err((rc, take(err))) }
    }

    fn query_text(&self, filter: Option<&str>, limit: u32) -> Result<String, (FastenErrorCode, String)> {
        let filter = filter.map(cs);
        let (mut out, mut err) = (null_mut(), null_mut());
        let rc = unsafe { fasten_stream_query(self.0, filter.as_ref().map_or(null(), |f| f.as_ptr()), limit, &mut out, &mut err) };
        if rc == FastenErrorCode::Ok { Ok(take(out)) } else { Err((rc, take(err))) }
    }

    fn query(&self, filter: Option<&str>, limit: u32) -> Vec<Value> {
        serde_json::from_str(&self.query_text(filter, limit).unwrap()).unwrap()
    }

    fn count(&self, filter: Option<&str>) -> Result<u64, (FastenErrorCode, String)> {
        let filter = filter.map(cs);
        let (mut n, mut err) = (0u64, null_mut());
        let rc = unsafe { fasten_stream_count(self.0, filter.as_ref().map_or(null(), |f| f.as_ptr()), &mut n, &mut err) };
        if rc == FastenErrorCode::Ok { Ok(n) } else { Err((rc, take(err))) }
    }

    fn search(&self, q: &str, since: &str, until: Option<&str>) -> Vec<Value> {
        let until = until.map(cs);
        let (mut out, mut err) = (null_mut(), null_mut());
        let rc = unsafe {
            fasten_stream_search(self.0, cs(q).as_ptr(), cs(since).as_ptr(), until.as_ref().map_or(null(), |u| u.as_ptr()), 0, &mut out, &mut err)
        };
        assert_eq!(rc, FastenErrorCode::Ok, "{}", take(err));
        serde_json::from_str(&take(out)).unwrap()
    }

    fn search_json(&self, search: &str) -> Result<Vec<Value>, (FastenErrorCode, String)> {
        let (mut out, mut err) = (null_mut(), null_mut());
        let rc = unsafe { fasten_stream_search_json(self.0, cs(search).as_ptr(), &mut out, &mut err) };
        if rc == FastenErrorCode::Ok { Ok(serde_json::from_str(&take(out)).unwrap()) } else { Err((rc, take(err))) }
    }

    fn purge(&self, before: &str) -> Result<u64, (FastenErrorCode, String)> {
        let (mut n, mut err) = (0u64, null_mut());
        let rc = unsafe { fasten_stream_purge(self.0, cs(before).as_ptr(), &mut n, &mut err) };
        if rc == FastenErrorCode::Ok { Ok(n) } else { Err((rc, take(err))) }
    }
}

/// A name no other run uses: a container's test process often gets the
/// same pid as the last run's, so the time is in it too.
fn uniq(prefix: &str) -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    format!("{prefix}_{}_{}_{t}", std::process::id(), N.fetch_add(1, Ordering::Relaxed))
}

/// (backend, connstr) for every backend this run can reach, each with a
/// fresh place to put tables.
fn backends() -> Vec<(&'static str, String)> {
    let dir = std::env::temp_dir().join(uniq("fasten-ffi-stream"));
    std::fs::create_dir_all(&dir).unwrap();
    let mut out = vec![("sqlite", dir.join("streams.db").to_str().unwrap().to_string())];
    if !cfg!(feature = "postgres") {
        return out;
    }
    match std::env::var("FASTEN_TEST_POSTGRES_DSN") {
        Ok(dsn) => out.push(("postgres", dsn)),
        Err(_) => assert!(
            std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
            "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
        ),
    }
    out
}

#[test]
fn rows_round_trip_on_every_backend() {
    for (backend, connstr) in backends() {
        let s = open(backend, &connstr, &uniq("api_log"), None).unwrap();
        s.insert(r#"{"event": "a", "level": "info", "request_id": "r1", "timestamp": "2026-01-01T00:00:00.000000Z", "note": "100% sure"}"#).unwrap();
        s.insert(r#"{"event":"b","level":"warn","request_id":"r1","timestamp":"2026-01-02T00:00:00.000000Z","note":"é"}"#).unwrap();
        s.insert(r#"{"method": "GET", "path": "/x", "status": "404", "note": "no time"}"#).unwrap();
        let all = s.query(None, 0);
        assert_eq!(all.len(), 3, "{backend}");
        assert_eq!(all[0]["path"], "/x", "newest first");
        assert_eq!(s.query(None, 1).len(), 1);
        assert_eq!(s.count(Some(r#"{"request_id": "r1"}"#)).unwrap(), 2);
        assert_eq!(s.count(Some(r#"{"status": 404}"#)).unwrap(), 1);
        assert_eq!(s.count(Some(r#"{"level": "", "since": "2026-01-02T00:00:00.000000Z"}"#)).unwrap(), 1);
        assert_eq!(s.query(Some(r#"{"event": "a"}"#), 0)[0]["note"], "100% sure");
        assert_eq!(s.search("%", "", None).len(), 1, "{backend}: % is literal");
        assert_eq!(s.search("É", "", None).len(), 1, "{backend}: case is ignored");
        assert_eq!(s.search("note", "2026-01-02", None).len(), 1);
        assert_eq!(s.search("note", "", Some("2026-01-01T12:00:00.000000Z")).len(), 2);
        // Rows without a timestamp are kept.
        assert_eq!(s.purge("2026-01-02").unwrap(), 1);
        assert_eq!(s.count(None).unwrap(), 2);
    }
}

/// A lifted field holding a NUL never fails the row. Postgres text cannot
/// hold a NUL, so there the column is NULL and a filter on it, or one
/// holding a NUL, matches no row; the payload keeps the value everywhere.
#[test]
fn a_lifted_field_holding_a_nul_keeps_its_row() {
    for (backend, connstr) in backends() {
        let s = open(backend, &connstr, &uniq("api_log"), None).unwrap();
        let written = r#"{"request_id": "r\u0000", "method": "GET", "path": "/a\u0000b", "status": 200, "timestamp": "2026-01-01T00:00:00.000000Z"}"#;
        s.insert(written).unwrap_or_else(|e| panic!("{backend}: {e:?}"));
        assert_eq!(s.query_text(None, 0).unwrap(), format!("[{written}]"), "{backend}");
        assert_eq!(s.count(Some(r#"{"method": "GET", "status": 200}"#)).unwrap(), 1, "{backend}");
        assert_eq!(s.search("GET", "", None).len(), 1, "{backend}");
        assert_eq!(s.count(Some(r#"{"path": "/ab"}"#)).unwrap(), 0, "{backend}");
        let nul = s.count(Some(r#"{"path": "/a\u0000b"}"#)).unwrap();
        assert_eq!(nul, u64::from(backend == "sqlite"), "{backend}");
        assert_eq!(s.query(Some(r#"{"request_id": "r\u0000"}"#), 0).len(), usize::from(backend == "sqlite"), "{backend}");
        let found = s.search_json(r#"{"q": "GET", "since": "\u0000"}"#).unwrap_or_else(|e| panic!("{backend}: {e:?}"));
        assert_eq!(found.len(), usize::from(backend == "sqlite"), "{backend}");
        let found = s.search_json(r#"{"q": "GET", "until": "2027\u0000"}"#).unwrap_or_else(|e| panic!("{backend}: {e:?}"));
        assert_eq!(found.len(), usize::from(backend == "sqlite"), "{backend}");
    }
}

#[test]
fn payloads_read_back_as_written() {
    for (backend, connstr) in backends() {
        let s = open(backend, &connstr, &uniq("api_log"), None).unwrap();
        let written = r#"{"request_id": "r", "big": 123456789012345678901234567890, "f": 1.0, "é": "ü"}"#;
        s.insert(written).unwrap();
        assert_eq!(s.query_text(None, 0).unwrap(), format!("[{written}]"), "{backend}");
    }
}

#[test]
fn bad_input_is_refused_with_its_code() {
    for (backend, connstr) in backends() {
        let s = open(backend, &connstr, &uniq("syslog"), None).unwrap();
        assert_eq!(s.insert("[1]").unwrap_err().0, FastenErrorCode::ErrBadJson);
        assert_eq!(s.insert("{not json").unwrap_err().0, FastenErrorCode::ErrBadJson);
        assert_eq!(s.query_text(Some(r#"{"lvl": "info"}"#), 0).unwrap_err().0, FastenErrorCode::ErrBadJson);
        assert_eq!(s.count(Some(r#"{"status": "404"}"#)).unwrap_err().0, FastenErrorCode::ErrBadJson);
        assert_eq!(s.purge("yesterday").unwrap_err().0, FastenErrorCode::ErrNullArg);
        assert!(open(backend, &connstr, "x; DROP TABLE y", None).unwrap_err().contains("x; DROP TABLE y"));
    }
    let dir = std::env::temp_dir().join(uniq("fasten-ffi-stream-bad"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s.db");
    let path = path.to_str().unwrap();
    assert_eq!(open_code("sqlite", path, "main.syslog", None).unwrap_err().0, FastenErrorCode::ErrBadTable, "SQLite takes no schema");
    let (code, msg) = open_code("sqlite", path, "syslog", Some(r#"{"wall": false}"#)).unwrap_err();
    assert_eq!(code, FastenErrorCode::ErrBadJson);
    assert!(msg.starts_with("open options: unknown field `wall`"), "{msg}");
    #[cfg(feature = "postgres")]
    for size in ["0", "65"] {
        let opts = format!(r#"{{"pool_size": {size}}}"#);
        let (code, msg) = open_code("postgres", "postgres://nobody@127.0.0.1:1/none", "syslog", Some(&opts)).err().unwrap();
        assert_eq!(code, FastenErrorCode::ErrBadJson, "{size}");
        assert_eq!(msg, "open options: pool_size must be 1 to 64", "{size}");
    }
    let (code, msg) = open_code("oracle", path, "syslog", None).unwrap_err();
    assert_eq!(code, FastenErrorCode::ErrBadBackend);
    assert!(msg.contains("unknown backend"), "{msg}");
}

/// The stream decides the table: a sys table has no method, path or status,
/// a filter on one is refused, and a stream other than api or sys is.
#[test]
fn a_sys_table_has_no_api_columns() {
    for (backend, connstr) in backends() {
        let table = uniq("logs");
        let s = open_stream(backend, &connstr, &table, "sys", None).unwrap();
        s.insert(r#"{"event": "e", "method": "GET", "status": 200}"#).unwrap();
        assert_eq!(s.query(None, 0)[0]["status"], 200, "{backend}: the payload keeps it");
        for f in [r#"{"status": 200}"#, r#"{"method": "GET"}"#, r#"{"path": "/"}"#] {
            let (code, msg) = s.count(Some(f)).unwrap_err();
            assert_eq!(code, FastenErrorCode::ErrBadJson, "{backend}: {f}");
            assert!(msg.starts_with(&format!("{table} has no ")), "{backend}: {msg}");
        }
        drop(s);
        let cols: Vec<String> = match backend {
            "sqlite" => {
                let c = rusqlite::Connection::open(&connstr).unwrap();
                let mut st = c.prepare(&format!("SELECT name FROM pragma_table_info('{table}')")).unwrap();
                st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
            }
            #[cfg(feature = "postgres")]
            "postgres" => fasten_core::store::postgres::connect_client(&connstr)
                .unwrap()
                .query("SELECT column_name::text FROM information_schema.columns WHERE table_name = $1 ORDER BY ordinal_position", &[&table])
                .unwrap()
                .iter()
                .map(|r| r.get(0))
                .collect(),
            _ => unreachable!(),
        };
        assert_eq!(cols, ["seq", "request_id", "timestamp", "level", "service_id", "event", "tenant_id", "payload"], "{backend}");
        let (code, msg) = open_stream(backend, &connstr, &table, "audit", None).unwrap_err();
        assert_eq!((code, msg.as_str()), (FastenErrorCode::ErrNullArg, r#"unknown stream "audit": expected "api" or "sys""#), "{backend}");
    }
}

#[test]
fn null_arguments_are_refused() {
    let (mut p, mut err) = (null_mut(), null_mut());
    let rc = unsafe { fasten_stream_open(null(), null(), null(), null(), null(), &mut p, &mut err) };
    assert_eq!(rc, FastenErrorCode::ErrNullArg);
    assert!(p.is_null() && !take(err).is_empty());
    let mut err = null_mut();
    let rc = unsafe { fasten_stream_open(cs("sqlite").as_ptr(), cs(":memory:").as_ptr(), cs("syslog").as_ptr(), cs("sys").as_ptr(), null(), null_mut(), &mut err) };
    assert_eq!(rc, FastenErrorCode::ErrNullArg);
    drop(take(err));
    let mut err = null_mut();
    let rc = unsafe { fasten_stream_insert(null_mut(), cs("{}").as_ptr(), &mut err) };
    assert_eq!(rc, FastenErrorCode::ErrNullArg);
    drop(take(err));
    let s = open("sqlite", ":memory:", "syslog", None).unwrap();
    let mut err = null_mut();
    let rc = unsafe { fasten_stream_query(s.0, null(), 0, null_mut(), &mut err) };
    assert_eq!(rc, FastenErrorCode::ErrNullArg);
    drop(take(err));
    let mut err = null_mut();
    let rc = unsafe { fasten_stream_count(s.0, null(), null_mut(), &mut err) };
    assert_eq!(rc, FastenErrorCode::ErrNullArg);
    drop(take(err));
    unsafe { fasten_stream_close(null_mut()) };
}

#[test]
fn wal_can_be_turned_off() {
    let dir = std::env::temp_dir().join(uniq("fasten-ffi-wal"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s.db");
    let path = path.to_str().unwrap().to_string();
    let s = open("sqlite", &path, "syslog", Some(r#"{"wal": false}"#)).unwrap();
    s.insert(r#"{"event": "x"}"#).unwrap();
    drop(s);
    assert!(!dir.join("s.db-wal").exists(), "no WAL file");
    let c = rusqlite::Connection::open(&path).unwrap();
    let mode: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
    assert_eq!(mode, "delete");
    drop(c);
    let s = open("sqlite", &path, "syslog", None).unwrap();
    assert_eq!(s.count(None).unwrap(), 1);
}

/// One handle shared by writer threads: every row lands once.
#[test]
fn one_handle_takes_writes_from_many_threads() {
    for (backend, connstr) in backends() {
        let s = std::sync::Arc::new(open(backend, &connstr, &uniq("syslog"), None).unwrap());
        let workers: Vec<_> = (0..4)
            .map(|i| {
                let s = std::sync::Arc::clone(&s);
                std::thread::spawn(move || {
                    for n in 0..50 {
                        s.insert(&json!({ "event": "e", "i": i, "n": n }).to_string()).unwrap();
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        assert_eq!(s.count(Some(r#"{"event": "e"}"#)).unwrap(), 200, "{backend}");
    }
}

/// Close waits for a call running on another thread before it frees the
/// handle, and refuses calls made while it waits.
#[test]
fn close_waits_for_a_running_stream_call() {
    use std::sync::mpsc;
    use std::time::Duration;
    let dir = std::env::temp_dir().join(uniq("fasten-ffi-close"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s.db").to_str().unwrap().to_string();
    let store = open("sqlite", &path, "syslog", None).unwrap();
    let raw = store.0 as usize;
    std::mem::forget(store);
    // Another connection holds the write lock, so the insert waits on it.
    let locker = rusqlite::Connection::open(&path).unwrap();
    locker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let insert = std::thread::spawn(move || {
        let mut err = null_mut();
        let rc = unsafe { fasten_stream_insert(raw as *mut FastenStreamStore, cs(r#"{"event": "x"}"#).as_ptr(), &mut err) };
        (rc, take(err))
    });
    std::thread::sleep(Duration::from_millis(200));
    let (done_tx, done_rx) = mpsc::channel();
    let close = std::thread::spawn(move || {
        unsafe { fasten_stream_close(raw as *mut FastenStreamStore) };
        done_tx.send(()).unwrap();
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(done_rx.try_recv().is_err(), "close returned while a call was running");
    // The running insert keeps the handle alive, so this call is safe, and
    // it is refused.
    let (mut n, mut err) = (0u64, null_mut());
    let rc = unsafe { fasten_stream_count(raw as *mut FastenStreamStore, null(), &mut n, &mut err) };
    assert_eq!(rc, FastenErrorCode::ErrNullArg);
    assert_eq!(take(err), "store handle is closed");
    locker.execute_batch("COMMIT").unwrap();
    let (rc, err) = insert.join().unwrap();
    assert_eq!(rc, FastenErrorCode::Ok, "{err}");
    done_rx.recv_timeout(Duration::from_secs(5)).expect("close returns once the call does");
    close.join().unwrap();
    let again = open("sqlite", &path, "syslog", None).unwrap();
    assert_eq!(again.count(None).unwrap(), 1);
}

/// A row the database will always refuse is FASTEN_ERR_ROW_REJECTED, so a
/// caller drops it rather than retrying: on PostgreSQL a lifted value
/// too large for its index (SQLSTATE 54000). SQLite stores it.
#[test]
fn a_row_the_database_always_refuses_is_rejected() {
    for (backend, connstr) in backends() {
        let s = open(backend, &connstr, &uniq("api_log"), None).unwrap();
        let mut x = 0x9e37_79b9_u32;
        let path: String = (0..20_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                char::from(b'a' + u8::try_from(x % 26).unwrap())
            })
            .collect();
        let r = s.insert(&format!(r#"{{"path": "/{path}"}}"#));
        if backend == "postgres" {
            let (code, msg) = r.unwrap_err();
            assert_eq!(code, FastenErrorCode::ErrRowRejected, "{msg}");
            assert!(msg.contains("(SQLSTATE 54000)"), "{msg}");
        } else {
            r.unwrap();
        }
    }
}

#[test]
fn search_ignores_case_beyond_ascii() {
    for (backend, connstr) in backends() {
        let s = open(backend, &connstr, &uniq("syslog"), None).unwrap();
        s.insert(r#"{"note": "ÉCOLE"}"#).unwrap();
        s.insert(r#"{"note": "école"}"#).unwrap();
        s.insert(r#"{"note": "ecole"}"#).unwrap();
        assert_eq!(s.search("École", "", None).len(), 2, "{backend}");
    }
}

#[test]
fn search_json_takes_the_same_terms() {
    for (backend, connstr) in backends() {
        let s = open(backend, &connstr, &uniq("syslog"), None).unwrap();
        s.insert(r#"{"note": "100% sure", "timestamp": "2026-01-01T00:00:00.000000Z"}"#).unwrap();
        s.insert(r#"{"note": "école", "timestamp": "2026-01-02T00:00:00.000000Z"}"#).unwrap();
        s.insert(r#"{"note": "no time"}"#).unwrap();
        let notes = |rows: Vec<Value>| rows.iter().map(|r| r["note"].as_str().unwrap().to_owned()).collect::<Vec<_>>();
        assert_eq!(notes(s.search_json(r#"{"q": "ÉCOLE"}"#).unwrap()), ["école"], "{backend}");
        assert_eq!(notes(s.search_json(r#"{"q": "%"}"#).unwrap()), ["100% sure"], "{backend}");
        assert_eq!(notes(s.search_json(r#"{"q": "note", "since": "2026-01-02"}"#).unwrap()), ["école"], "{backend}");
        assert_eq!(notes(s.search_json(r#"{"q": "note", "until": "2026-01-01T12:00:00.000000Z", "limit": 1}"#).unwrap()), ["no time"], "{backend}");
        assert_eq!(s.search_json(r#"{"q": "note", "limit": 0}"#).unwrap().len(), 3, "{backend}");
        assert_eq!(s.search_json(r#"{"q": "x", "tenant_id": "t"}"#).unwrap_err().0, FastenErrorCode::ErrBadJson, "{backend}");
        assert_eq!(s.search_json(r#""note""#).unwrap_err().0, FastenErrorCode::ErrBadJson, "{backend}");
    }
}

/// A stored payload is JSON text, which escapes a NUL, so a term with one
/// matches no row, through the JSON search and through the store itself.
#[test]
fn a_nul_in_the_search_term_matches_no_row() {
    use fasten_core::store::stream::{Stream, StreamStore};
    for (backend, connstr) in backends() {
        let table = uniq("syslog");
        let s = open(backend, &connstr, &table, None).unwrap();
        s.insert(r#"{"note": "école", "timestamp": "2026-01-01T00:00:00.000000Z"}"#).unwrap();
        for q in [r#"{"q": "\u0000nomatch"}"#, r#"{"q": "\u0000"}"#, r#"{"q": "école\u0000"}"#] {
            assert_eq!(s.search_json(q).unwrap(), Vec::<Value>::new(), "{backend}: {q}");
        }
        let store: Box<dyn StreamStore> = match backend {
            "sqlite" => Box::new(fasten_core::store::stream_sqlite::SqliteStreamStore::open(&connstr, &table, Stream::Sys, true).unwrap()),
            #[cfg(feature = "postgres")]
            "postgres" => Box::new(fasten_core::store::stream_postgres::PostgresStreamStore::connect(&connstr, &table, Stream::Sys).unwrap()),
            _ => unreachable!(),
        };
        assert_eq!(store.search_payloads("école", "", None, 0).unwrap().len(), 1, "{backend}");
        for q in ["\0nomatch", "\0", "école\0"] {
            assert!(store.search_payloads(q, "", None, 0).unwrap().is_empty(), "{backend}: {q:?}");
        }
    }
}

fn open_readonly(backend: &str, connstr: &str, table: &str) -> Result<Store, (FastenErrorCode, String)> {
    let (mut p, mut err) = (std::ptr::NonNull::dangling().as_ptr(), null_mut());
    let rc = unsafe {
        fasten_stream_open_readonly(cs(backend).as_ptr(), cs(connstr).as_ptr(), cs(table).as_ptr(), cs(stream_of(table)).as_ptr(), &mut p, &mut err)
    };
    if rc == FastenErrorCode::Ok {
        assert!(!p.is_null());
        Ok(Store(p))
    } else {
        assert!(p.is_null(), "no handle on failure");
        Err((rc, take(err)))
    }
}

/// The stream table layout without any index, as a writer may have left it.
const BARE_TABLE: &str = "(seq INTEGER PRIMARY KEY, request_id TEXT, timestamp TEXT, level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL)";

/// Run `sql` on the backend's database, outside any store.
fn exec(backend: &str, connstr: &str, sql: &str) {
    match backend {
        "sqlite" => rusqlite::Connection::open(connstr).unwrap().execute_batch(sql).unwrap(),
        #[cfg(feature = "postgres")]
        "postgres" => fasten_core::store::postgres::connect_client(connstr).unwrap().batch_execute(sql).unwrap(),
        _ => unreachable!(),
    }
}

/// How many indexes `table` has, or None when there is no such table.
fn indexes(backend: &str, connstr: &str, table: &str) -> Option<i64> {
    match backend {
        "sqlite" => {
            let c = rusqlite::Connection::open(connstr).unwrap();
            let n: i64 = c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |r| r.get(0)).unwrap();
            (n == 1).then(|| c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND tbl_name = ?1", [table], |r| r.get(0)).unwrap())
        }
        #[cfg(feature = "postgres")]
        "postgres" => {
            let mut c = fasten_core::store::postgres::connect_client(connstr).unwrap();
            let exists: bool = c.query_one("SELECT to_regclass($1) IS NOT NULL", &[&table]).unwrap().get(0);
            exists.then(|| c.query_one("SELECT COUNT(*) FROM pg_indexes WHERE tablename = $1", &[&table]).unwrap().get(0))
        }
        _ => unreachable!(),
    }
}

/// A read-only open reads an existing table, refuses writes, and creates
/// and alters nothing: not the indexes a read-write open would add, not a
/// missing table, not a missing schema or file.
#[test]
fn readonly_open_reads_refuses_writes_and_creates_nothing() {
    for (backend, connstr) in backends() {
        let table = uniq("ro_syslog");
        exec(backend, &connstr, &format!("CREATE TABLE {table} {}", BARE_TABLE.replace("INTEGER PRIMARY KEY", if backend == "postgres" { "BIGSERIAL PRIMARY KEY" } else { "INTEGER PRIMARY KEY" })));
        exec(backend, &connstr, &format!(
            "INSERT INTO {table} (event, timestamp, payload) VALUES ('a', '2026-01-01T00:00:00.000000Z', '{{\"event\": \"a\", \"note\": \"École\"}}'), ('b', '2026-01-02T00:00:00.000000Z', '{{\"event\": \"b\"}}')"
        ));
        let s = open_readonly(backend, &connstr, &table).unwrap();
        assert_eq!(s.count(None).unwrap(), 2, "{backend}");
        assert_eq!(s.query(Some(r#"{"event": "b"}"#), 0).len(), 1, "{backend}");
        assert_eq!(s.search("école", "", None).len(), 1, "{backend}");
        let (code, msg) = s.insert(r#"{"event": "c"}"#).unwrap_err();
        assert_eq!((code, msg.as_str()), (FastenErrorCode::ErrBackend, format!("{table} was opened read-only").as_str()), "{backend}");
        let (code, msg) = s.purge("2027-01-01").unwrap_err();
        assert_eq!((code, msg.as_str()), (FastenErrorCode::ErrBackend, format!("{table} was opened read-only").as_str()), "{backend}");
        assert_eq!(s.count(None).unwrap(), 2, "{backend}");
        drop(s);
        assert_eq!(indexes(backend, &connstr, &table), Some(if backend == "postgres" { 1 } else { 0 }), "{backend}: no index added");

        let missing = uniq("ro_missing");
        let (code, msg) = open_readonly(backend, &connstr, &missing).unwrap_err();
        assert_eq!((code, msg), (FastenErrorCode::ErrBackend, format!("table {missing} does not exist")), "{backend}");
        assert_eq!(indexes(backend, &connstr, &missing), None, "{backend}: not created");

        let other = uniq("ro_other");
        exec(backend, &connstr, &format!("CREATE TABLE {other} (payload TEXT, x INTEGER)"));
        let (code, msg) = open_readonly(backend, &connstr, &other).unwrap_err();
        assert_eq!(code, FastenErrorCode::ErrBackend, "{backend}");
        assert!(msg.starts_with(&format!("{other} is not a log table: no seq, request_id")), "{backend}: {msg}");
        assert_eq!(open_readonly(backend, &connstr, "x; DROP TABLE y").unwrap_err().0, FastenErrorCode::ErrBadTable, "{backend}");
    }
    let dir = std::env::temp_dir().join(uniq("fasten-ffi-ro"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("none.db");
    let (code, msg) = open_readonly("sqlite", path.to_str().unwrap(), "syslog").unwrap_err();
    assert_eq!(code, FastenErrorCode::ErrBackend);
    assert!(msg.ends_with("no such database file"), "{msg}");
    assert!(!path.exists(), "no file created");
    assert_eq!(open_readonly("sqlite", path.to_str().unwrap(), "main.syslog").unwrap_err().0, FastenErrorCode::ErrBadTable);
    #[cfg(feature = "postgres")]
    if let Some((_, dsn)) = backends().into_iter().find(|(b, _)| *b == "postgres") {
        let schema = uniq("ro_schema");
        let (code, msg) = open_readonly("postgres", &dsn, &format!("{schema}.syslog")).unwrap_err();
        assert_eq!((code, msg), (FastenErrorCode::ErrBackend, format!("table {schema}.syslog does not exist")));
        let mut c = fasten_core::store::postgres::connect_client(&dsn).unwrap();
        let n: i64 = c.query_one("SELECT COUNT(*) FROM pg_namespace WHERE nspname = $1", &[&schema]).unwrap().get(0);
        assert_eq!(n, 0, "no schema created");
    }
}

fn upgrade(backend: &str, connstr: &str, table: &str) -> Result<Value, (FastenErrorCode, String)> {
    let (mut out, mut err) = (null_mut(), null_mut());
    let rc = unsafe {
        fasten_stream_upgrade(cs(backend).as_ptr(), cs(connstr).as_ptr(), cs(table).as_ptr(), cs(stream_of(table)).as_ptr(), &mut out, &mut err)
    };
    if rc == FastenErrorCode::Ok { Ok(serde_json::from_str(&take(out)).unwrap()) } else { Err((rc, take(err))) }
}

/// The upgrade, given the table rather than a store, fills `tenant_id` on
/// a table created without it and says what it did; until then a store
/// refuses a tenant filter, and a missing table is refused.
#[test]
fn upgrade_fills_tenant_id_and_reports_it() {
    for (backend, connstr) in backends() {
        let table = uniq("upgrade_api");
        exec(
            backend,
            &connstr,
            &format!(
                "CREATE TABLE {table} (seq INTEGER PRIMARY KEY, request_id TEXT, timestamp TEXT, level TEXT, service_id TEXT, \
                 event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL)"
            ),
        );
        exec(backend, &connstr, &format!("INSERT INTO {table} (seq, payload) VALUES (1, '{{\"tenant_id\": \"t1\"}}')"));
        let s = open(backend, &connstr, &table, None).unwrap();
        assert_eq!(s.count(Some(r#"{"tenant_id": "t1"}"#)).unwrap_err().0, FastenErrorCode::ErrTenantUpgradePending, "{backend}");
        assert_eq!(upgrade(backend, &connstr, &table).unwrap(), json!({"filled": 1, "skipped": 0, "index_built": true}), "{backend}");
        assert_eq!(s.count(Some(r#"{"tenant_id": "t1"}"#)).unwrap(), 1, "{backend}");
        let missing = uniq("upgrade_api");
        assert_eq!(upgrade(backend, &connstr, &missing).unwrap_err(), (FastenErrorCode::ErrBackend, format!("table {missing} does not exist")), "{backend}");
        let mut err = null_mut();
        let rc = unsafe { fasten_stream_upgrade(cs(backend).as_ptr(), cs(&connstr).as_ptr(), cs(&table).as_ptr(), cs("api").as_ptr(), null_mut(), &mut err) };
        assert_eq!(rc, FastenErrorCode::ErrNullArg, "{backend}");
        take(err);
    }
}
