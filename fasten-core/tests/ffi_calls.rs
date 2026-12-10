//! C ABI calls the SDKs reach only through their own wrappers: the store's
//! read, ship and purge calls, the version, drainer stats, the full
//! redaction call and the buffer variants.
#![cfg(feature = "sqlite")]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr::{null, null_mut};
use std::sync::{Mutex, PoisonError};

use fasten_core::FastenErrorCode;
use serde_json::{json, Value};

#[repr(C)]
struct FastenStore {
    _private: [u8; 0],
}

type RowFn = unsafe extern "C" fn(*const c_char, *mut c_void);

extern "C" {
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_store_connect(backend: *const c_char, connstr: *const c_char, table: *const c_char, options_json: *const c_char, out_store: *mut *mut FastenStore, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_close(store: *mut FastenStore);
    fn fasten_store_insert(store: *mut FastenStore, row_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_query(store: *mut FastenStore, filter_json: *const c_char, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_count(store: *mut FastenStore, filter_json: *const c_char, out_count: *mut u64, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_list_unshipped(store: *mut FastenStore, limit: u32, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_mark_shipped(store: *mut FastenStore, ids_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_max_monotonic_seq(store: *mut FastenStore, out_seq: *mut u64, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_ping(store: *mut FastenStore, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_purge(store: *mut FastenStore, before_iso8601: *const c_char, respect_unshipped: c_int, out_deleted: *mut u64, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_list_redaction_candidates(store: *mut FastenStore, before_iso8601: *const c_char, codes_json: *const c_char, out_json: *mut *mut c_char, out_skipped: *mut u64, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_version() -> *const c_char;
    fn fasten_ring_max_bytes() -> u64;
    fn fasten_row_build(input_json: *const c_char, out_row_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_start(store: *mut FastenStore, config_json: *const c_char, sys_log: Option<RowFn>, sys_log_userdata: *mut c_void, on_stored: Option<RowFn>, on_stored_userdata: *mut c_void, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_enqueue(store: *mut FastenStore, row_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_flush(store: *mut FastenStore, timeout_ms: u64, out_fully_drained: *mut c_int, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_stats_json(store: *mut FastenStore, out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_close(store: *mut FastenStore);
    fn fasten_redact(in_json: *const c_char, out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_redact_full(in_json: *const c_char, extra_keys_json: *const c_char, replacement: *const c_char, extra_value_patterns_json: *const c_char, out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_redact_buf(in_json: *const c_char, out_buf: *mut u8, buf_len: u32, out_err_buf: *mut u8, err_buf_len: u32) -> i32;
    fn fasten_redact_full_buf(in_json: *const c_char, extra_keys_json: *const c_char, replacement: *const c_char, extra_value_patterns_json: *const c_char, out_buf: *mut u8, buf_len: u32, out_err_buf: *mut u8, err_buf_len: u32) -> i32;
    fn fasten_redact_opts_buf(in_json: *const c_char, options_json: *const c_char, out_buf: *mut u8, buf_len: u32, out_err_buf: *mut u8, err_buf_len: u32) -> i32;
    fn fasten_register_codes_buf(domain: *const c_char, codes_json: *const c_char, out_err_buf: *mut u8, err_buf_len: u32) -> i32;
    fn fasten_meta_of_buf(code: *const c_char, out_buf: *mut u8, buf_len: u32, out_err_buf: *mut u8, err_buf_len: u32) -> i32;
    fn fasten_registry_clear();
}

// The registry is one per process; each test that uses it holds this.
static REGISTRY: Mutex<()> = Mutex::new(());

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn take(p: *mut c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    unsafe { fasten_store_free_str(p) };
    s
}

fn ok(code: FastenErrorCode, err: *mut c_char) {
    let err = take(err);
    assert_eq!(code, FastenErrorCode::Ok, "{err}");
}

/// The NUL-terminated text a `_buf` call wrote, which must be UTF-8.
fn text(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).expect("NUL-terminated");
    std::str::from_utf8(&buf[..end]).expect("whole UTF-8 characters")
}

fn open() -> *mut FastenStore {
    let mut store = null_mut();
    let mut err = null_mut();
    ok(unsafe { fasten_store_connect(c("sqlite").as_ptr(), c(":memory:").as_ptr(), c("audit_log").as_ptr(), null(), &mut store, &mut err) }, err);
    store
}

fn built(target: &str) -> String {
    let input = json!({
        "code": "ORDER_PLACED", "target": target, "service_id": "api", "source_node_id": "n1",
        "detail": {"amount": 1},
        "meta": {"id": "ORDER_PLACED", "domain": "order", "category": "billing", "action": "create",
                 "severity": "info", "description": "d", "emitter": "svc", "retention_class": "medium"},
    });
    let (mut out, mut err) = (null_mut(), null_mut());
    ok(unsafe { fasten_row_build(c(&input.to_string()).as_ptr(), &mut out, &mut err) }, err);
    take(out)
}

fn insert(store: *mut FastenStore, target: &str) -> String {
    let row = built(target);
    let mut err = null_mut();
    ok(unsafe { fasten_store_insert(store, c(&row).as_ptr(), &mut err) }, err);
    serde_json::from_str::<Value>(&row).unwrap()["id"].as_str().unwrap().to_owned()
}

fn query(store: *mut FastenStore, filter: Option<&str>) -> Vec<Value> {
    let filter = filter.map(c);
    let (mut out, mut err) = (null_mut(), null_mut());
    ok(unsafe { fasten_store_query(store, filter.as_ref().map_or(null(), |f| f.as_ptr()), &mut out, &mut err) }, err);
    serde_json::from_str(&take(out)).unwrap()
}

fn count(store: *mut FastenStore, filter: Option<&str>) -> u64 {
    let filter = filter.map(c);
    let (mut n, mut err) = (0, null_mut());
    ok(unsafe { fasten_store_count(store, filter.as_ref().map_or(null(), |f| f.as_ptr()), &mut n, &mut err) }, err);
    n
}

fn unshipped(store: *mut FastenStore) -> Vec<String> {
    let (mut out, mut err) = (null_mut(), null_mut());
    ok(unsafe { fasten_store_list_unshipped(store, 0, &mut out, &mut err) }, err);
    let rows: Vec<Value> = serde_json::from_str(&take(out)).unwrap();
    rows.iter().map(|r| r["id"].as_str().unwrap().to_owned()).collect()
}

#[test]
fn store_reads_ships_and_purges() {
    let store = open();
    let mut err = null_mut();
    ok(unsafe { fasten_store_ping(store, &mut err) }, err);
    let a = insert(store, "o-1");
    let b = insert(store, "o-2");

    let rows = query(store, None);
    assert_eq!(rows.iter().map(|r| r["id"].as_str().unwrap()).collect::<Vec<_>>(), [a.as_str(), b.as_str()]);
    assert_eq!(query(store, Some(r#"{"limit":1,"offset":1}"#))[0]["id"], json!(b));
    assert_eq!(count(store, None), 2);
    assert_eq!(count(store, Some(r#"{"seq_above":1}"#)), 1);
    let (mut n, mut err) = (0, null_mut());
    let code = unsafe { fasten_store_count(store, c(r#"{"sinse":"2020-01-01"}"#).as_ptr(), &mut n, &mut err) };
    assert_eq!(code, FastenErrorCode::ErrBadJson, "a misspelt filter key: {}", take(err));

    let mut seq = 0;
    let mut err = null_mut();
    ok(unsafe { fasten_store_max_monotonic_seq(store, &mut seq, &mut err) }, err);
    assert_eq!(seq, 2);

    assert_eq!(unshipped(store), [a.clone(), b.clone()]);
    let mut err = null_mut();
    ok(unsafe { fasten_store_mark_shipped(store, c(&json!([a]).to_string()).as_ptr(), &mut err) }, err);
    assert_eq!(unshipped(store), [b.clone()]);

    let (mut out, mut skipped, mut err) = (null_mut(), 0, null_mut());
    ok(unsafe { fasten_store_list_redaction_candidates(store, c("2999-01-01T00:00:00Z").as_ptr(), c(r#"["ORDER_PLACED"]"#).as_ptr(), &mut out, &mut skipped, &mut err) }, err);
    let listed: Vec<Value> = serde_json::from_str(&take(out)).unwrap();
    assert_eq!(listed.len() as u64 + skipped, 2, "every old row is listed or counted as sealed: {listed:?}");

    // b is unshipped, so with respect_unshipped only a, below it, goes.
    let (mut deleted, mut err) = (0, null_mut());
    ok(unsafe { fasten_store_purge(store, c("2999-01-01").as_ptr(), 1, &mut deleted, &mut err) }, err);
    assert_eq!(deleted, 1);
    let (mut deleted, mut err) = (0, null_mut());
    ok(unsafe { fasten_store_purge(store, c("2999-01-01").as_ptr(), 0, &mut deleted, &mut err) }, err);
    assert_eq!(deleted, 1);
    assert_eq!(count(store, None), 0);
    let code = unsafe { fasten_store_purge(store, c("soon").as_ptr(), 0, null_mut(), null_mut()) };
    assert_eq!(code, FastenErrorCode::ErrNullArg);

    unsafe { fasten_store_close(store) };
}

#[test]
fn store_version_is_the_crate_version() {
    let v = unsafe { CStr::from_ptr(fasten_store_version()) }.to_str().unwrap();
    assert_eq!(v, env!("CARGO_PKG_VERSION"));
}

// No other test in this binary reads FASTEN_RING_MAX_BYTES.
#[test]
fn ring_max_bytes_reads_its_variable_at_each_call() {
    std::env::remove_var("FASTEN_RING_MAX_BYTES");
    assert_eq!(unsafe { fasten_ring_max_bytes() }, 64 << 20);
    std::env::set_var("FASTEN_RING_MAX_BYTES", " 1048576 ");
    assert_eq!(unsafe { fasten_ring_max_bytes() }, 1 << 20);
    std::env::set_var("FASTEN_RING_MAX_BYTES", "big");
    assert_eq!(unsafe { fasten_ring_max_bytes() }, 64 << 20);
    std::env::remove_var("FASTEN_RING_MAX_BYTES");
}

#[test]
fn drainer_stats_json_is_null_until_a_drainer_runs() {
    let store = open();
    let stats = |store| {
        let (mut out, mut err) = (null_mut(), null_mut());
        ok(unsafe { fasten_drainer_stats_json(store, &mut out, &mut err) }, err);
        serde_json::from_str::<Value>(&take(out)).unwrap()
    };
    assert_eq!(stats(store), Value::Null);
    let mut err = null_mut();
    ok(unsafe { fasten_drainer_start(store, c(r#"{"capacity":8}"#).as_ptr(), None, null_mut(), None, null_mut(), &mut err) }, err);
    let mut err = null_mut();
    ok(unsafe { fasten_drainer_enqueue(store, c(&built("o-1")).as_ptr(), &mut err) }, err);
    let (mut drained, mut err) = (0, null_mut());
    ok(unsafe { fasten_drainer_flush(store, 5000, &mut drained, &mut err) }, err);
    assert_eq!(drained, 1);
    let s = stats(store);
    assert_eq!((s["capacity"].as_u64(), s["drained_total"].as_u64(), s["depth"].as_u64()), (Some(8), Some(1), Some(0)), "{s}");
    unsafe { fasten_drainer_close(store) };
    unsafe { fasten_store_close(store) };
}

#[test]
fn redact_full_takes_keys_replacement_and_value_patterns() {
    let input = c(r#"{"my_field":"x","password":"p","note":"order ORD-1234"}"#);
    let patterns = c(r#"[{"pattern":"ORD-[0-9]+","replacement":"[order]"}]"#);
    let (mut out, mut err) = (null_mut(), null_mut());
    ok(unsafe { fasten_redact_full(input.as_ptr(), c(r#"["my_field"]"#).as_ptr(), c("[gone]").as_ptr(), patterns.as_ptr(), &mut out, &mut err) }, err);
    let got: Value = serde_json::from_str(&take(out)).unwrap();
    assert_eq!(got, json!({"my_field": "[gone]", "password": "[gone]", "note": "[order]"}));

    let (mut out, mut err) = (null_mut(), null_mut());
    ok(unsafe { fasten_redact_full(input.as_ptr(), null(), null(), null(), &mut out, &mut err) }, err);
    let mut plain = null_mut();
    ok(unsafe { fasten_redact(input.as_ptr(), &mut plain, null_mut()) }, null_mut());
    assert_eq!(take(out), take(plain), "with no options it is fasten_redact");

    let mut err = null_mut();
    let code = unsafe { fasten_redact_full(input.as_ptr(), null(), null(), c(r#"[{"pattern":"(","replacement":"x"}]"#).as_ptr(), null_mut(), &mut err) };
    let err = take(err);
    assert_eq!(code, FastenErrorCode::ErrBadJson, "{err}");
    assert!(err.contains('('), "names the pattern: {err}");
}

#[test]
fn buf_variants_match_the_allocating_calls() {
    let input = c(r#"{"password":"p","t":"café"}"#);
    let mut plain = null_mut();
    ok(unsafe { fasten_redact(input.as_ptr(), &mut plain, null_mut()) }, null_mut());
    let plain = take(plain);
    let (mut out, mut err) = ([0u8; 256], [0u8; 256]);

    let n = unsafe { fasten_redact_buf(input.as_ptr(), out.as_mut_ptr(), 256, err.as_mut_ptr(), 256) };
    assert_eq!((n as usize, text(&out)), (plain.len(), plain.as_str()));

    let n = unsafe { fasten_redact_full_buf(input.as_ptr(), c("[]").as_ptr(), c("").as_ptr(), c("[]").as_ptr(), out.as_mut_ptr(), 256, err.as_mut_ptr(), 256) };
    assert_eq!((n as usize, text(&out)), (plain.len(), plain.as_str()));

    let n = unsafe { fasten_redact_opts_buf(input.as_ptr(), c(r#"{"replacement":"[x]"}"#).as_ptr(), out.as_mut_ptr(), 256, err.as_mut_ptr(), 256) };
    assert!(n > 0, "{}", text(&err));
    assert_eq!(serde_json::from_str::<Value>(text(&out)).unwrap(), json!({"password": "[x]", "t": "café"}));

    let n = unsafe { fasten_redact_buf(c("{").as_ptr(), out.as_mut_ptr(), 256, err.as_mut_ptr(), 256) };
    assert_eq!(n, -(FastenErrorCode::ErrBadJson as i32));
    assert!(!text(&err).is_empty());
}

#[test]
fn register_codes_buf_and_meta_of_buf() {
    let _held = REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
    unsafe { fasten_registry_clear() };
    let codes = json!({"USER_CREATED": {"domain": "user", "category": "auth", "action": "create",
                                        "severity": "info", "description": "d", "emitter": "svc"}}).to_string();
    let mut err = [0u8; 256];
    assert_eq!(unsafe { fasten_register_codes_buf(c("user").as_ptr(), c(&codes).as_ptr(), err.as_mut_ptr(), 256) }, 0, "{}", text(&err));
    let rc = unsafe { fasten_register_codes_buf(c("user").as_ptr(), c("{").as_ptr(), err.as_mut_ptr(), 256) };
    assert_eq!(rc, FastenErrorCode::ErrBadJson as i32, "a positive code, as fasten_register_codes returns");
    assert!(!text(&err).is_empty());

    let mut out = [0u8; 512];
    let n = unsafe { fasten_meta_of_buf(c("USER_CREATED").as_ptr(), out.as_mut_ptr(), 512, err.as_mut_ptr(), 256) };
    assert!(n > 0, "{}", text(&err));
    assert_eq!(n as usize, text(&out).len());
    assert_eq!(serde_json::from_str::<Value>(text(&out)).unwrap()["domain"], "user");
    out[0] = b'x';
    assert_eq!(unsafe { fasten_meta_of_buf(c("NOPE").as_ptr(), out.as_mut_ptr(), 512, err.as_mut_ptr(), 256) }, 0);
    assert_eq!(text(&out), "", "an unknown code leaves an empty string");
    unsafe { fasten_registry_clear() };
}

/// A buffer too small for the output, or for the error message, gets the
/// longest prefix that ends on a whole UTF-8 character.
#[test]
fn a_short_buffer_never_splits_a_character() {
    let input = c(r#"{"t":"café"}"#);
    let mut plain = null_mut();
    ok(unsafe { fasten_redact(input.as_ptr(), &mut plain, null_mut()) }, null_mut());
    let plain = take(plain);
    let cut = plain.find('é').unwrap();
    // Room for the bytes before 'é' and its first byte, plus the NUL.
    let mut out = vec![0xffu8; cut + 2];
    let n = unsafe { fasten_redact_buf(input.as_ptr(), out.as_mut_ptr(), out.len() as u32, null_mut(), 0) };
    assert_eq!(n, -(FastenErrorCode::ErrUnknown as i32));
    assert_eq!(text(&out), &plain[..cut]);

    let patterns = c(r#"[{"pattern":"(é","replacement":"x"}]"#);
    let mut full = null_mut();
    unsafe { fasten_redact_full(input.as_ptr(), null(), null(), patterns.as_ptr(), null_mut(), &mut full) };
    let full = take(full);
    let at = full.find('é').expect("the message quotes the pattern");
    let mut err = vec![0xffu8; at + 2];
    let mut out = [0u8; 64];
    let n = unsafe { fasten_redact_full_buf(input.as_ptr(), c("[]").as_ptr(), c("").as_ptr(), patterns.as_ptr(), out.as_mut_ptr(), 64, err.as_mut_ptr(), err.len() as u32) };
    assert_eq!(n, -(FastenErrorCode::ErrBadJson as i32));
    assert_eq!(text(&err), &full[..at]);
}
