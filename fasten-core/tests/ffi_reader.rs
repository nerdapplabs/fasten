//! The reader's audit reads over the C ABI: `fasten_store_read`,
//! `_read_count`, `_search`, `_sources` and `_chain_tail`.
//!
//! The Postgres run needs `FASTEN_TEST_POSTGRES_DSN`; without it it is
//! skipped, unless `FASTEN_REQUIRE_POSTGRES=1`.

#![cfg(feature = "sqlite")]

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr::{null, null_mut};

use fasten_core::FastenErrorCode;
use serde_json::{json, Value};

#[repr(C)]
struct FastenStore {
    _private: [u8; 0],
}

type InsertFn = unsafe extern "C" fn(*const c_char, *mut std::ffi::c_void) -> i32;

extern "C" {
    fn fasten_store_connect(backend: *const c_char, connstr: *const c_char, table: *const c_char, options_json: *const c_char, out_store: *mut *mut FastenStore, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_from_callback(insert: Option<InsertFn>, userdata: *mut std::ffi::c_void, out_err: *mut *mut c_char) -> *mut FastenStore;
    fn fasten_store_close(store: *mut FastenStore);
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_store_insert(store: *mut FastenStore, row_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_read(store: *mut FastenStore, query_json: *const c_char, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_read_count(store: *mut FastenStore, query_json: *const c_char, out_count: *mut u64, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_search(store: *mut FastenStore, search_json: *const c_char, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_sources(store: *mut FastenStore, since: *const c_char, until: *const c_char, out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_chain_tail(store: *mut FastenStore, node: *const c_char, limit: u32, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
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

/// Run an export that writes one string, and take it (or the error).
fn call(f: impl FnOnce(*mut *mut c_char, *mut *mut c_char) -> FastenErrorCode) -> Result<String, (FastenErrorCode, String)> {
    let (mut out, mut err) = (null_mut(), null_mut());
    let rc = f(&mut out, &mut err);
    let (out, err) = (take(out), take(err));
    if rc == FastenErrorCode::Ok { Ok(out) } else { Err((rc, err)) }
}

struct Store(*mut FastenStore);

impl Drop for Store {
    fn drop(&mut self) {
        unsafe { fasten_store_close(self.0) };
    }
}

fn open(backend: &str, connstr: &str, table: &str) -> Store {
    let (mut p, mut err) = (null_mut(), null_mut());
    let rc = unsafe { fasten_store_connect(cs(backend).as_ptr(), cs(connstr).as_ptr(), cs(table).as_ptr(), null(), &mut p, &mut err) };
    assert_eq!(rc, FastenErrorCode::Ok, "{}", take(err));
    Store(p)
}

impl Store {
    fn insert(&self, id: &str, node: &str, ts: &str, note: &str) {
        let row = json!({
            "wire_version": "1", "id": id, "origin_id": id, "monotonic_seq": 0, "timestamp": ts,
            "code": "READ", "action": "read", "severity": "info", "service_id": "svc",
            "source_node_id": node, "tenant_id": null, "actor": "a", "actor_kind": "user",
            "target": "t", "category": "c", "domain": "d", "method": "sdk", "request_id": format!("req-{id}"),
            "detail": {"note": note, "n": 1.0}, "pii_in_detail": false, "shipped_at": null
        });
        let mut err = null_mut();
        let rc = unsafe { fasten_store_insert(self.0, cs(&row.to_string()).as_ptr(), &mut err) };
        assert_eq!(rc, FastenErrorCode::Ok, "{}", take(err));
    }

    fn read(&self, query: Option<&str>) -> Result<Vec<Value>, (FastenErrorCode, String)> {
        let q = query.map(cs);
        call(|out, err| unsafe { fasten_store_read(self.0, q.as_ref().map_or(null(), |c| c.as_ptr()), out, err) })
            .map(|t| serde_json::from_str(&t).unwrap())
    }

    fn count(&self, query: Option<&str>) -> Result<u64, (FastenErrorCode, String)> {
        let q = query.map(cs);
        let (mut n, mut err) = (0u64, null_mut());
        let rc = unsafe { fasten_store_read_count(self.0, q.as_ref().map_or(null(), |c| c.as_ptr()), &mut n, &mut err) };
        if rc == FastenErrorCode::Ok { Ok(n) } else { Err((rc, take(err))) }
    }
}

fn ids(rows: &[Value]) -> Vec<&str> {
    rows.iter().map(|r| r["id"].as_str().unwrap()).collect()
}

fn check(label: &str, s: &Store) {
    s.insert("a1", "node-a", "2026-01-01T00:00:00.000000Z", "ÉCOLE");
    s.insert("a2", "node-a", "2026-01-02T00:00:00.000000Z", "100% sure");
    s.insert("b1", "node-b", "2026-01-03T00:00:00.000000Z", "école");
    assert_eq!(ids(&s.read(None).unwrap()), ["b1", "a2", "a1"], "{label}");
    assert_eq!(ids(&s.read(Some(r#"{"source_node_id": "node-a", "limit": 1}"#)).unwrap()), ["a2"], "{label}");
    assert_eq!(ids(&s.read(Some(r#"{"source_node_id": "node-a", "after_seq": 2}"#)).unwrap()), ["a1"], "{label}");
    // Detail numbers read back as written.
    assert!(serde_json::to_string(&s.read(Some(r#"{"request_id": "req-a1"}"#)).unwrap()[0]["detail"]).unwrap().contains("1.0"), "{label}");
    assert_eq!(s.count(Some(r#"{"until": "2026-01-02T00:00:00.000000Z", "limit": 1}"#)).unwrap(), 2, "{label}");
    let found = call(|out, err| unsafe { fasten_store_search(s.0, cs(r#"{"q": "École", "since": "2026-01-01"}"#).as_ptr(), out, err) }).unwrap();
    assert_eq!(ids(&serde_json::from_str::<Vec<Value>>(&found).unwrap()), ["b1", "a1"], "{label}");
    // A stored detail is JSON text, which escapes a NUL, so a term with one
    // matches no row rather than stopping at it.
    for q in [r#"{"q": "\u0000nomatch"}"#, r#"{"q": "\u0000"}"#, r#"{"q": "ÉCOLE\u0000"}"#] {
        let found = call(|out, err| unsafe { fasten_store_search(s.0, cs(q).as_ptr(), out, err) }).unwrap();
        assert_eq!(found, "[]", "{label}: {q}");
    }
    // PostgreSQL text cannot hold a NUL, so there a value holding one
    // matches no row; SQLite compares it as given.
    let pg = label == "postgres";
    for q in [r#"{"since": "2026\u0000"}"#, r#"{"until": "2027\u0000"}"#, r#"{"source_node_id": "node-a\u0000"}"#, r#"{"tenant_id": "\u0000"}"#] {
        let rows = s.read(Some(q)).unwrap_or_else(|e| panic!("{label}: {q}: {e:?}"));
        let n = s.count(Some(q)).unwrap_or_else(|e| panic!("{label}: {q}: {e:?}"));
        assert_eq!(u64::try_from(rows.len()).unwrap(), n, "{label}: {q}");
        assert!(!pg || n == 0, "{label}: {q}");
    }
    for q in [r#"{"q": "e", "since": "2026\u0000"}"#, r#"{"q": "e", "until": "2027\u0000"}"#, r#"{"q": "e", "tenant_id": "\u0000"}"#] {
        let found = call(|out, err| unsafe { fasten_store_search(s.0, cs(q).as_ptr(), out, err) }).unwrap_or_else(|e| panic!("{label}: {q}: {e:?}"));
        assert!(!pg || found == "[]", "{label}: {q}: {found}");
    }
    let sources = call(|out, err| unsafe { fasten_store_sources(s.0, null(), cs("").as_ptr(), out, err) }).unwrap();
    let sources: Vec<Value> = serde_json::from_str(&sources).unwrap();
    assert_eq!(sources[0]["source_node_id"], "node-a", "{label}: {sources:?}");
    assert_eq!(sources[0]["rows"], 2, "{label}");
    assert_eq!(sources[0]["first_seen"], "2026-01-01T00:00:00.000000Z", "{label}");
    let tail = call(|out, err| unsafe { fasten_store_chain_tail(s.0, cs("node-a").as_ptr(), 1, out, err) }).unwrap();
    assert_eq!(ids(&serde_json::from_str::<Vec<Value>>(&tail).unwrap()), ["a2"], "{label}");
}

#[test]
fn reads_on_sqlite() {
    check("sqlite", &open("sqlite", ":memory:", "audit_log"));
}

#[cfg(feature = "postgres")]
#[test]
fn reads_on_postgres() {
    let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty());
    assert!(
        dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
        "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
    );
    let Some(dsn) = dsn else { return };
    let table = format!("ffi_reader_{}", std::process::id());
    let mut c = fasten_core::store::postgres::connect_client(&dsn).unwrap();
    let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS {table}"));
    {
        check("postgres", &open("postgres", &dsn, &table));
    }
    // A pool size above 0 opens; 0 is refused. SQLite ignores it.
    assert!(open_code("postgres", &dsn, &table, Some(r#"{"pool_size": 2}"#)).is_ok());
    assert_eq!(open_code("postgres", &dsn, &table, Some(r#"{"pool_size": 0}"#)).err().unwrap().0, FastenErrorCode::ErrBadJson);
    assert!(open_code("sqlite", ":memory:", "audit_log", Some(r#"{"pool_size": 2}"#)).is_ok());
    let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS {table}"));
}

#[test]
fn bad_input_is_refused_with_its_code() {
    let s = open("sqlite", ":memory:", "audit_log");
    assert_eq!(s.read(Some(r#"{"node": "x"}"#)).unwrap_err().0, FastenErrorCode::ErrBadJson);
    assert_eq!(s.count(Some(r#"{"limit": -1}"#)).unwrap_err().0, FastenErrorCode::ErrBadJson);
    let err = call(|out, err| unsafe { fasten_store_search(s.0, cs(r#"{"query": "x"}"#).as_ptr(), out, err) }).unwrap_err();
    assert_eq!(err.0, FastenErrorCode::ErrBadJson);
    // NULL where a value is required, and NULL out-pointers.
    let err = call(|out, err| unsafe { fasten_store_search(s.0, null(), out, err) }).unwrap_err();
    assert_eq!(err.0, FastenErrorCode::ErrNullArg);
    let err = call(|out, err| unsafe { fasten_store_chain_tail(s.0, null(), 1, out, err) }).unwrap_err();
    assert_eq!(err.0, FastenErrorCode::ErrNullArg);
    let mut err = null_mut();
    assert_eq!(unsafe { fasten_store_read(s.0, null(), null_mut(), &mut err) }, FastenErrorCode::ErrNullArg);
    drop(take(err));
    let mut err = null_mut();
    assert_eq!(unsafe { fasten_store_read_count(s.0, null(), null_mut(), &mut err) }, FastenErrorCode::ErrNullArg);
    drop(take(err));
    let err = call(|out, err| unsafe { fasten_store_read(null_mut(), null(), out, err) }).unwrap_err();
    assert_eq!(err.0, FastenErrorCode::ErrNullArg);
}

/// A callback store holds no rows to read, and says so.
#[test]
fn a_callback_store_does_not_read() {
    unsafe extern "C" fn ok(_: *const c_char, _: *mut std::ffi::c_void) -> i32 {
        0
    }
    let mut err = null_mut();
    let p = unsafe { fasten_store_from_callback(Some(ok), null_mut(), &mut err) };
    assert!(!p.is_null(), "{}", take(err));
    let s = Store(p);
    let (code, msg) = s.read(None).unwrap_err();
    assert_eq!(code, FastenErrorCode::ErrBackend);
    assert!(msg.contains("read_rows is not supported"), "{msg}");
}

fn open_code(backend: &str, connstr: &str, table: &str, options: Option<&str>) -> Result<Store, (FastenErrorCode, String)> {
    let options = options.map(cs);
    // Not NULL: a failed open must set it to NULL.
    let (mut p, mut err) = (std::ptr::NonNull::dangling().as_ptr(), null_mut());
    let rc = unsafe {
        fasten_store_connect(cs(backend).as_ptr(), cs(connstr).as_ptr(), cs(table).as_ptr(), options.as_ref().map_or(null(), |o| o.as_ptr()), &mut p, &mut err)
    };
    if rc == FastenErrorCode::Ok {
        Ok(Store(p))
    } else {
        assert!(p.is_null(), "no handle on failure");
        Err((rc, take(err)))
    }
}

/// `{"wal": false}` opens a SQLite file without WAL, and each way an open
/// fails has its code.
#[test]
fn open_takes_options_and_reports_codes() {
    let dir = std::env::temp_dir().join(format!("fasten-ffi-open-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.db").to_str().unwrap().to_string();
    let s = open_code("sqlite", &path, "audit_log", Some(r#"{"wal": false}"#)).unwrap();
    s.insert("w1", "n", "2026-01-01T00:00:00.000000Z", "x");
    drop(s);
    let c = rusqlite::Connection::open(&path).unwrap();
    let mode: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
    assert_eq!(mode, "delete");
    drop(c);
    let s = open_code("sqlite", &path, "audit_log", None).unwrap();
    assert_eq!(s.count(None).unwrap(), 1);
    drop(s);
    for bad in [r#"{"wall": false}"#, r#"{"pool_size": -1}"#, "{wal"] {
        let (code, msg) = open_code("sqlite", &path, "audit_log", Some(bad)).err().unwrap();
        assert_eq!(code, FastenErrorCode::ErrBadJson, "{bad}");
        assert!(msg.starts_with("open options: "), "{bad}: {msg}");
    }
    assert_eq!(open_code("sqlite", &path, "a;b", None).err().unwrap().0, FastenErrorCode::ErrBadTable);
    assert_eq!(open_code("oracle", &path, "audit_log", None).err().unwrap().0, FastenErrorCode::ErrBadBackend);
    let mut err = null_mut();
    let rc = unsafe { fasten_store_connect(cs("sqlite").as_ptr(), cs(":memory:").as_ptr(), cs("t").as_ptr(), null(), null_mut(), &mut err) };
    assert_eq!(rc, FastenErrorCode::ErrNullArg);
    drop(take(err));
    let _ = std::fs::remove_dir_all(&dir);
}

fn insert_code(s: &Store, row: &Value) -> Result<(), (FastenErrorCode, String)> {
    let mut err = null_mut();
    let rc = unsafe { fasten_store_insert(s.0, cs(&row.to_string()).as_ptr(), &mut err) };
    if rc == FastenErrorCode::Ok { Ok(()) } else { Err((rc, take(err))) }
}

fn wire_row(id: &str, seq: u64, actor: &str) -> Value {
    json!({
        "wire_version": "1", "id": id, "origin_id": id, "monotonic_seq": seq, "timestamp": "2026-01-01T00:00:00.000000Z",
        "code": "REFUSE", "action": "a", "severity": "info", "service_id": "svc", "source_node_id": "node-r",
        "tenant_id": null, "actor": actor, "actor_kind": "user", "target": "t", "category": "c", "domain": "d",
        "method": "sdk", "request_id": "r", "detail": {}, "pii_in_detail": false, "shipped_at": null
    })
}

/// A row that can never be stored is FASTEN_ERR_ROW_REJECTED: a row with a
/// seq of its own at a seq another row holds, and on PostgreSQL text with a
/// NUL byte, named by its field.
fn check_refusals(label: &str, s: &Store, postgres: bool) {
    insert_code(s, &wire_row("own-1", 1, "a")).unwrap();
    let (code, msg) = insert_code(s, &wire_row("own-2", 1, "a")).unwrap_err();
    assert_eq!(code, FastenErrorCode::ErrRowRejected, "{label}: {msg}");
    assert!(msg.contains("seq clash") && msg.contains("own-1"), "{label}: {msg}");
    let nul = insert_code(s, &wire_row("nul-1", 0, "a\u{0}b"));
    if postgres {
        let (code, msg) = nul.unwrap_err();
        assert_eq!(code, FastenErrorCode::ErrRowRejected, "{msg}");
        assert!(msg.contains("actor holds a NUL byte"), "{msg}");
    } else {
        nul.unwrap();
    }
}

/// An insert the database drops, here by a trigger, wrote nothing, and
/// sending it again cannot store it: FASTEN_ERR_ROW_REJECTED, at seq 0 and at
/// a seq of its own.
fn check_dropped(label: &str, s: &Store) {
    for (id, seq) in [("drop-0", 0), ("drop-7", 7)] {
        let (code, msg) = insert_code(s, &wire_row(id, seq, "a")).unwrap_err();
        assert_eq!(code, FastenErrorCode::ErrRowRejected, "{label}: {msg}");
        assert!(msg.contains("not inserted and not stored"), "{label}: {msg}");
    }
}

#[test]
fn refused_rows_on_sqlite() {
    check_refusals("sqlite", &open("sqlite", ":memory:", "audit_log"), false);
    let dir = std::env::temp_dir().join(format!("fasten-ffi-drop-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.db").to_str().unwrap().to_string();
    let _ = std::fs::remove_file(&path);
    let s = open("sqlite", &path, "audit_log");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TRIGGER drop_all BEFORE INSERT ON audit_log BEGIN SELECT RAISE(IGNORE); END")
        .unwrap();
    check_dropped("sqlite", &s);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A pool_size of 0 or above 64 is refused before any connection is made.
#[cfg(feature = "postgres")]
#[test]
fn pool_size_is_capped() {
    for size in ["0", "65", "4294967295"] {
        let opts = format!(r#"{{"pool_size": {size}}}"#);
        let (code, msg) = open_code("postgres", "postgres://nobody@127.0.0.1:1/none", "t", Some(&opts)).err().unwrap();
        assert_eq!(code, FastenErrorCode::ErrBadJson, "{size}: {msg}");
        assert_eq!(msg, "open options: pool_size must be 1 to 64", "{size}");
    }
}

#[cfg(feature = "postgres")]
#[test]
fn refused_rows_on_postgres() {
    let Some(dsn) = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty()) else {
        assert!(std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"), "FASTEN_TEST_POSTGRES_DSN is not set");
        return;
    };
    let table = format!("ffi_refuse_{}", std::process::id());
    let mut c = fasten_core::store::postgres::connect_client(&dsn).unwrap();
    let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS {table}"));
    {
        let s = open("postgres", &dsn, &table);
        check_refusals("postgres", &s, true);
        c.batch_execute(&format!(
            "CREATE OR REPLACE FUNCTION {table}_drop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
             CREATE TRIGGER {table}_drop BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION {table}_drop();"
        ))
        .unwrap();
        check_dropped("postgres", &s);
    }
    let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS {table}; DROP FUNCTION IF EXISTS {table}_drop()"));
}
