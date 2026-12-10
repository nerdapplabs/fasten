//! Row helpers over the C ABI: `fasten_mint_id` and `fasten_row_build`.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr::{null, null_mut};

use fasten_core::FastenErrorCode;

#[repr(C)]
struct FastenStore {
    _private: [u8; 0],
}

extern "C" {
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_row_build(input_json: *const c_char, out_row_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_connect(backend: *const c_char, connstr: *const c_char, table: *const c_char, options_json: *const c_char, out_store: *mut *mut FastenStore, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_insert_returning(store: *mut FastenStore, row_json: *const c_char, out_row_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_close(store: *mut FastenStore);
    fn fasten_chain_seal(prev_hash: *const c_char, row_json: *const c_char, out_row_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_chain_verify(rows_json: *const c_char, checkpoints_json: *const c_char, partial: i32, out_result_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_redact_opts(in_json: *const c_char, options_json: *const c_char, out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_start(store: *mut FastenStore, config_json: *const c_char, sys_log: Option<RowFn>, sys_log_userdata: *mut c_void, on_stored: Option<RowFn>, on_stored_userdata: *mut c_void, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_enqueue(store: *mut FastenStore, row_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_flush(store: *mut FastenStore, timeout_ms: u64, out_fully_drained: *mut c_int, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_close(store: *mut FastenStore);
    fn fasten_mint_id(kind: *const c_char, service_id: *const c_char, out_id: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
}

type RowFn = unsafe extern "C" fn(*const c_char, *mut c_void);

fn take(p: *mut c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    unsafe { fasten_store_free_str(p) };
    s
}

fn mint(kind: &str, service: Option<&str>) -> (FastenErrorCode, String) {
    let kind = CString::new(kind).unwrap();
    let service = service.map(|s| CString::new(s).unwrap());
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_mint_id(kind.as_ptr(), service.as_ref().map_or(null(), |s| s.as_ptr()), &mut out, &mut err) };
    let (out, err) = (take(out), take(err));
    (code, if code == FastenErrorCode::Ok { out } else { err })
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[test]
fn mint_id_kinds() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..5000 {
        let (code, id) = mint("event", None);
        assert_eq!(code, FastenErrorCode::Ok);
        assert!(id.strip_prefix("evt-").is_some_and(|h| is_hex(h, 20)), "{id}");
        assert!(seen.insert(id));
    }
    for kind in ["boot", "sched", "bg", "lib", "orphan"] {
        let (code, id) = mint(kind, Some("api"));
        assert_eq!(code, FastenErrorCode::Ok);
        assert!(id.strip_prefix(&format!("{kind}-api-")).is_some_and(|h| is_hex(h, 12)), "{id}");
    }
    assert!(mint("orphan", None).1.starts_with("orphan-svc-"));
    assert!(mint("orphan", Some("")).1.starts_with("orphan-svc-"));
    let (code, msg) = mint("request", None);
    assert_eq!(code, FastenErrorCode::ErrNullArg, "{msg}");
    let code = unsafe { fasten_mint_id(null(), null(), null_mut(), null_mut()) };
    assert_eq!(code, FastenErrorCode::ErrNullArg);
}

fn call2(f: unsafe extern "C" fn(*const c_char, *mut *mut c_char, *mut *mut c_char) -> FastenErrorCode, input: &str) -> (FastenErrorCode, String) {
    let input = CString::new(input).unwrap();
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { f(input.as_ptr(), &mut out, &mut err) };
    let (out, err) = (take(out), take(err));
    (code, if code == FastenErrorCode::Ok { out } else { err })
}

fn build_input(detail: &str, extra: &str) -> String {
    let meta = serde_json::json!({
        "id": "ORDER_PLACED", "domain": "order", "category": "billing", "action": "create",
        "severity": "info", "description": "d", "emitter": "svc", "retention_class": "medium",
        "high_volume": false, "pii_in_detail": false, "declared_unused": false, "detail_passthrough_keys": [],
    });
    format!(r#"{{"code":"ORDER_PLACED","target":"o-1","service_id":"api","source_node_id":"n1","meta":{meta},"detail":{detail}{extra}}}"#)
}

fn detail_of(row: &str) -> String {
    fasten_core::chain::Json::object_members(row).unwrap().get("detail".as_bytes()).unwrap().1.to_owned()
}

#[test]
fn row_build_over_the_c_abi() {
    let (code, row) = call2(fasten_row_build, &build_input(r#"{"n":123456789012345678901234567890,"f":75.0,"api_key":"k"}"#, ""));
    assert_eq!(code, FastenErrorCode::Ok, "{row}");
    assert_eq!(detail_of(&row), r#"{"api_key":"***","f":75.0,"n":123456789012345678901234567890}"#);
    let (code, msg) = call2(fasten_row_build, &build_input("{}", r#","target":"dup""#));
    assert_eq!(code, FastenErrorCode::ErrBadJson, "{msg}");
    let code = unsafe { fasten_row_build(null(), null_mut(), null_mut()) };
    assert_eq!(code, FastenErrorCode::ErrNullArg);
}

/// A row core builds is stored, sealed and verified by core, detail tokens
/// and all.
#[test]
fn built_row_seals_and_verifies() {
    let detail = r#"{"f":75.0,"n":123456789012345678901234567890,"t":"café"}"#;
    let (code, row) = call2(fasten_row_build, &build_input(detail, ""));
    assert_eq!(code, FastenErrorCode::Ok, "{row}");

    // Through a store, which allocates the seq and seals.
    let (backend, conn, table) = (CString::new("sqlite").unwrap(), CString::new(":memory:").unwrap(), CString::new("audit_log").unwrap());
    let mut store = null_mut();
    assert_eq!(unsafe { fasten_store_connect(backend.as_ptr(), conn.as_ptr(), table.as_ptr(), null(), &mut store, null_mut()) }, FastenErrorCode::Ok);
    let row_c = CString::new(row.clone()).unwrap();
    let mut out = null_mut();
    let mut err = null_mut();
    assert_eq!(unsafe { fasten_store_insert_returning(store, row_c.as_ptr(), &mut out, &mut err) }, FastenErrorCode::Ok, "{}", take(err));
    let stored = take(out);
    unsafe { fasten_store_close(store) };
    assert_eq!(detail_of(&stored), "{\"f\":75.0,\"n\":123456789012345678901234567890,\"t\":\"caf\u{e9}\"}");

    // Sealed directly, at seq 1.
    let genesis = CString::new("genesis").unwrap();
    let at_one = CString::new(row.replacen(r#""monotonic_seq":0"#, r#""monotonic_seq":1"#, 1)).unwrap();
    let mut sealed = null_mut();
    assert_eq!(unsafe { fasten_chain_seal(genesis.as_ptr(), at_one.as_ptr(), &mut sealed, null_mut()) }, FastenErrorCode::Ok);
    let sealed = take(sealed);

    for rows in [format!("[{stored}]"), format!("[{sealed}]")] {
        let rows = CString::new(rows).unwrap();
        let mut out = null_mut();
        let code = unsafe { fasten_chain_verify(rows.as_ptr(), null(), 0, &mut out, null_mut()) };
        let result = take(out);
        assert_eq!(code, FastenErrorCode::Ok, "{result}");
        let result: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!((result["ok"].as_bool(), result["sealed_rows"].as_u64()), (Some(true), Some(1)), "{result}");
    }
}

/// A detail as deep as a row may hold builds as given, stores, seals and
/// verifies; one level deeper is over deep, the marker or an error, and a
/// row holding one is refused on insert: every row core builds or stores
/// parses whole.
#[test]
fn built_detail_is_no_deeper_than_a_row_holds() {
    let deep = |n: usize| format!("{}1{}", r#"{"a":"#.repeat(n), "}".repeat(n));
    let marker = r#","redact":{"unredactable_marker":true}"#;
    let (code, row) = call2(fasten_row_build, &build_input(&deep(127), marker));
    assert_eq!(code, FastenErrorCode::Ok, "{row}");
    assert_eq!(detail_of(&row), deep(127));
    let genesis = CString::new("genesis").unwrap();
    let at_one = CString::new(row.replacen(r#""monotonic_seq":0"#, r#""monotonic_seq":1"#, 1)).unwrap();
    let mut sealed = null_mut();
    assert_eq!(unsafe { fasten_chain_seal(genesis.as_ptr(), at_one.as_ptr(), &mut sealed, null_mut()) }, FastenErrorCode::Ok);
    let rows = CString::new(format!("[{}]", take(sealed))).unwrap();
    let mut out = null_mut();
    assert_eq!(unsafe { fasten_chain_verify(rows.as_ptr(), null(), 0, &mut out, null_mut()) }, FastenErrorCode::Ok);
    let result: serde_json::Value = serde_json::from_str(&take(out)).unwrap();
    assert_eq!(result["ok"], true, "{result}");

    let (code, over) = call2(fasten_row_build, &build_input(&deep(128), marker));
    assert_eq!(code, FastenErrorCode::Ok, "{over}");
    assert_eq!(detail_of(&over), r#"{"_redact_failed":true,"_summary":"<unredactable>"}"#);
    let (code, msg) = call2(fasten_row_build, &build_input(&deep(128), ""));
    assert_eq!(code, FastenErrorCode::ErrBadJson, "{msg}");

    let (backend, conn, table) = (CString::new("sqlite").unwrap(), CString::new(":memory:").unwrap(), CString::new("audit_log").unwrap());
    let mut store = null_mut();
    assert_eq!(unsafe { fasten_store_connect(backend.as_ptr(), conn.as_ptr(), table.as_ptr(), null(), &mut store, null_mut()) }, FastenErrorCode::Ok);
    let too_deep = CString::new(row.replacen(&deep(127), &deep(128), 1)).unwrap();
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_store_insert_returning(store, too_deep.as_ptr(), &mut out, &mut err) };
    let msg = take(err);
    take(out);
    unsafe { fasten_store_close(store) };
    assert_eq!(code, FastenErrorCode::ErrBadJson, "{msg}");
    assert!(msg.contains("nested too deeply"), "{msg}");
}

fn redact_opts(input: &str, options: &str) -> (FastenErrorCode, String) {
    let (input, options) = (CString::new(input).unwrap(), CString::new(options).unwrap());
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_redact_opts(input.as_ptr(), options.as_ptr(), &mut out, &mut err) };
    let (out, err) = (take(out), take(err));
    (code, if code == FastenErrorCode::Ok { out } else { err })
}

/// A detail redacted with `"detail":true` is one its row holds: as deep as a
/// row's detail may be it comes back as given, one level deeper it is the
/// marker, and either way the row stores through insert and the drainer.
/// Without the option the limit is that of any JSON value.
#[test]
fn detail_redaction_keeps_the_row_storable() {
    let deep = |n: usize| format!("{}1{}", r#"{"a":"#.repeat(n), "}".repeat(n));
    let marker = r#"{"_redact_failed":true,"_summary":"<unredactable>"}"#;
    let opts = r#"{"unredactable_marker":true,"detail":true}"#;
    assert_eq!(redact_opts(&deep(127), opts), (FastenErrorCode::Ok, deep(127)));
    assert_eq!(redact_opts(&deep(128), opts), (FastenErrorCode::Ok, marker.to_owned()));
    let (code, msg) = redact_opts(&deep(128), r#"{"detail":true}"#);
    assert_eq!(code, FastenErrorCode::ErrBadJson, "{msg}");
    assert_eq!(redact_opts(&deep(128), r#"{"unredactable_marker":true}"#), (FastenErrorCode::Ok, deep(128)));

    let (code, built) = call2(fasten_row_build, &build_input("{}", ""));
    assert_eq!(code, FastenErrorCode::Ok, "{built}");
    let (backend, conn, table) = (CString::new("sqlite").unwrap(), CString::new(":memory:").unwrap(), CString::new("audit_log").unwrap());
    let mut store = null_mut();
    assert_eq!(unsafe { fasten_store_connect(backend.as_ptr(), conn.as_ptr(), table.as_ptr(), null(), &mut store, null_mut()) }, FastenErrorCode::Ok);
    assert_eq!(unsafe { fasten_drainer_start(store, null(), None, null_mut(), None, null_mut(), null_mut()) }, FastenErrorCode::Ok);
    for (i, n) in [127, 128].into_iter().enumerate() {
        let (_, detail) = redact_opts(&deep(n), opts);
        let row = built.replacen(r#""detail":{}"#, &format!(r#""detail":{detail}"#), 1);
        for (j, path) in ["insert_returning", "enqueue"].into_iter().enumerate() {
            let id = format!("evt-deep{i}{j}0000000000000000");
            let row = CString::new(row.replacen(&detail_id(&built), &id, 2)).unwrap();
            let (mut out, mut err) = (null_mut(), null_mut());
            let code = if j == 0 {
                unsafe { fasten_store_insert_returning(store, row.as_ptr(), &mut out, &mut err) }
            } else {
                unsafe { fasten_drainer_enqueue(store, row.as_ptr(), &mut err) }
            };
            let (out, msg) = (take(out), take(err));
            assert_eq!(code, FastenErrorCode::Ok, "{n} {path}: {msg}");
            if j == 0 {
                assert_eq!(detail_of(&out), detail, "{n}");
            }
        }
    }
    let mut drained: c_int = 0;
    assert_eq!(unsafe { fasten_drainer_flush(store, 10_000, &mut drained, null_mut()) }, FastenErrorCode::Ok);
    assert_eq!(drained, 1);
    unsafe { fasten_drainer_close(store) };
    unsafe { fasten_store_close(store) };
}

fn detail_id(row: &str) -> String {
    serde_json::from_str::<serde_json::Value>(row).unwrap()["id"].as_str().unwrap().to_owned()
}
