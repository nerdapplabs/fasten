//! `fasten_redact_opts` options `"max_bytes": "env"` and `"envelope"`,
//! `fasten_redact_opts_marked`, `fasten_redact_config` and
//! `fasten_redact_marker` through the C ABI.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr::{null, null_mut};
use std::sync::{Mutex, MutexGuard, PoisonError};

use fasten_core::FastenErrorCode;

extern "C" {
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_redact_opts(
        in_json: *const c_char,
        options_json: *const c_char,
        out_json: *mut *mut c_char,
        out_err: *mut *mut c_char,
    ) -> FastenErrorCode;
    fn fasten_redact_opts_marked(
        in_json: *const c_char,
        options_json: *const c_char,
        out_json: *mut *mut c_char,
        out_marker: *mut i32,
        out_err: *mut *mut c_char,
    ) -> FastenErrorCode;
    fn fasten_redact_config(
        overrides_json: *const c_char,
        out_options_json: *mut *mut c_char,
        out_err: *mut *mut c_char,
    ) -> FastenErrorCode;
    fn fasten_redact_marker(kind: *const c_char, out_json: *mut *mut c_char, out_err: *mut *mut c_char)
        -> FastenErrorCode;
}

/// Held by every test: they read or set the process environment.
static ENV: Mutex<()> = Mutex::new(());

fn env_lock() -> MutexGuard<'static, ()> {
    let guard = ENV.lock().unwrap_or_else(PoisonError::into_inner);
    for name in ["FASTEN_MAX_DETAIL_BYTES", "FASTEN_REDACT_KEYS", "FASTEN_REDACT_REPLACEMENT", "FASTEN_REDACT_NUMBERS"] {
        std::env::remove_var(name);
    }
    guard
}

fn take(p: *mut c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    unsafe { fasten_store_free_str(p) };
    s
}

fn redact(input: &str, options: &str) -> (FastenErrorCode, String) {
    let (input, options) = (CString::new(input).unwrap(), CString::new(options).unwrap());
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_redact_opts(input.as_ptr(), options.as_ptr(), &mut out, &mut err) };
    let (out, err) = (take(out), take(err));
    (code, if code == FastenErrorCode::Ok { out } else { err })
}

fn redact_marked(input: &str, options: &str) -> (FastenErrorCode, String, i32) {
    let (input, options) = (CString::new(input).unwrap(), CString::new(options).unwrap());
    let (mut out, mut err, mut marker) = (null_mut(), null_mut(), -1);
    let code = unsafe { fasten_redact_opts_marked(input.as_ptr(), options.as_ptr(), &mut out, &mut marker, &mut err) };
    let (out, err) = (take(out), take(err));
    (code, if code == FastenErrorCode::Ok { out } else { err }, marker)
}

fn config(overrides: Option<&str>) -> (FastenErrorCode, String) {
    let overrides = overrides.map(|o| CString::new(o).unwrap());
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe {
        fasten_redact_config(overrides.as_ref().map_or(null(), |o| o.as_ptr()), &mut out, &mut err)
    };
    let (out, err) = (take(out), take(err));
    (code, if code == FastenErrorCode::Ok { out } else { err })
}

fn marker(kind: &str) -> (FastenErrorCode, String) {
    let kind = CString::new(kind).unwrap();
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_redact_marker(kind.as_ptr(), &mut out, &mut err) };
    let (out, err) = (take(out), take(err));
    (code, if code == FastenErrorCode::Ok { out } else { err })
}

/// `"max_bytes": "env"` reads FASTEN_MAX_DETAIL_BYTES at each call.
#[test]
fn max_bytes_env_reads_the_variable_each_call() {
    let _env = env_lock();
    let input = r#"{"note":"abcdefghijklmnopqrstuvwxyz"}"#;
    let options = r#"{"max_bytes":"env"}"#;
    assert_eq!(redact(input, options), (FastenErrorCode::Ok, input.to_owned()));
    std::env::set_var("FASTEN_MAX_DETAIL_BYTES", "20");
    assert_eq!(
        redact(input, options),
        (
            FastenErrorCode::Ok,
            r#"{"_truncated":true,"_truncated_bytes":37,"_max_detail_bytes":20,"_summary":"<truncated 37 bytes; cap 20>"}"#
                .to_owned()
        )
    );
    std::env::set_var("FASTEN_MAX_DETAIL_BYTES", "junk");
    assert_eq!(redact(input, options), (FastenErrorCode::Ok, input.to_owned()));
    std::env::remove_var("FASTEN_MAX_DETAIL_BYTES");
    std::env::set_var("FASTEN_MAX_DETAIL_BYTES", "20");
    assert_eq!(redact(input, r#"{"max_bytes":null}"#), (FastenErrorCode::Ok, input.to_owned()));
    std::env::remove_var("FASTEN_MAX_DETAIL_BYTES");
    for bad in [r#"{"max_bytes":"ENV"}"#, r#"{"max_bytes":0}"#, r#"{"max_bytes":"20"}"#] {
        assert_eq!(redact(input, bad).0, FastenErrorCode::ErrBadJson, "{bad}");
    }
}

/// The envelope comes first, in the order the option lists it, then the
/// marker in its own field order.
#[test]
fn envelope_output_text() {
    let _env = env_lock();
    let row = format!(
        r#"{{"blob":"{}","event":"signed in","level":"info","timestamp":"2026-12-07T10:00:00Z","status":200,"duration_ms":12.50,"path":"/x"}}"#,
        "x".repeat(200)
    );
    let n = row.len();
    let (code, out, m) = redact_marked(&row, r#"{"max_bytes":100,"envelope":"sys"}"#);
    assert_eq!((code, m), (FastenErrorCode::Ok, 1));
    assert_eq!(
        out,
        format!(
            r#"{{"timestamp":"2026-12-07T10:00:00Z","level":"info","event":"signed in","_truncated":true,"_truncated_bytes":{n},"_max_detail_bytes":100,"_summary":"<truncated {n} bytes; cap 100>"}}"#
        )
    );
    let (_, out, _) = redact_marked(&row, r#"{"max_bytes":100,"envelope":"api"}"#);
    assert!(
        out.starts_with(r#"{"timestamp":"2026-12-07T10:00:00Z","path":"/x","status":200,"duration_ms":12.50,"_truncated":true,"#),
        "{out}"
    );
    let (_, out, _) = redact_marked(&row, r#"{"max_bytes":100,"envelope":["path","path","nope"]}"#);
    assert!(out.starts_with(r#"{"path":"/x","_truncated":true,"#), "{out}");
}

/// A cut sys or api row keeps its tenant_id, so it still matches its
/// tenant's scope.
#[test]
fn envelope_keeps_the_tenant() {
    let _env = env_lock();
    let row = format!(r#"{{"blob":"{}","event":"e","tenant_id":"t-1"}}"#, "x".repeat(200));
    for envelope in ["sys", "api"] {
        let (_, out, _) = redact_marked(&row, &format!(r#"{{"max_bytes":100,"envelope":"{envelope}"}}"#));
        assert!(out.contains(r#""tenant_id":"t-1","_truncated":true"#), "{envelope}: {out}");
    }
}

/// A row with none of the envelope fields, under the cap, or not an
/// object is what it is without the option.
#[test]
fn envelope_leaves_other_results_alone() {
    let _env = env_lock();
    let big = format!(r#"{{"blob":"{}"}}"#, "x".repeat(200));
    for input in [big.as_str(), r#"{"event":"e"}"#, r#"["event","x","y","z","w"]"#, r#"{"event":"#] {
        for extra in ["", r#","unredactable_marker":true"#] {
            let with = redact(input, &format!(r#"{{"max_bytes":20,"envelope":"sys"{extra}}}"#));
            let without = redact(input, &format!(r#"{{"max_bytes":20{extra}}}"#));
            assert_eq!(with, without, "{input} {extra}");
        }
    }
    let (_, out, m) = redact_marked(r#"{"event":"e","password":"p"}"#, r#"{"envelope":"sys"}"#);
    assert_eq!((out.as_str(), m), (r#"{"event":"e","password":"***"}"#, 0));
}

/// A repeated key keeps its last value in the envelope, as redaction reads it.
#[test]
fn envelope_repeated_key_keeps_the_last() {
    let _env = env_lock();
    let row = format!(r#"{{"event":"first","event":"last","blob":"{}"}}"#, "x".repeat(100));
    let (_, out, _) = redact_marked(&row, r#"{"max_bytes":50,"envelope":["event"]}"#);
    assert!(out.starts_with(r#"{"event":"last","_truncated":true,"#), "{out}");
}

/// A sys or api row core cannot redact keeps its envelope beside the
/// unredactable marker, as an oversize one does beside the truncation marker.
#[test]
fn envelope_kept_beside_the_unredactable_marker() {
    let _env = env_lock();
    let row = r#"{"timestamp":"2026-12-07T10:00:00Z","level":"warn","event":"tick","service_id":"svc","took":NaN,"status":NaN,"path":"/x","method":"GET","password":"p"}"#;
    let marker = r#""_redact_failed":true,"_summary":"<unredactable>"}"#;
    let opts = r#"{"unredactable_marker":true,"envelope":"sys"}"#;
    let sys = format!(r#"{{"timestamp":"2026-12-07T10:00:00Z","level":"warn","event":"tick","service_id":"svc",{marker}"#);
    assert_eq!(redact(row, opts), (FastenErrorCode::Ok, sys.clone()));
    assert_eq!(redact_marked(row, opts), (FastenErrorCode::Ok, sys, 2));
    let (code, out, m) = redact_marked(row, r#"{"unredactable_marker":true,"envelope":"api"}"#);
    assert_eq!(
        (code, out, m),
        (FastenErrorCode::Ok, format!(r#"{{"timestamp":"2026-12-07T10:00:00Z","method":"GET","path":"/x",{marker}"#), 2)
    );
    let (_, out, m) = redact_marked(row, r#"{"unredactable_marker":true,"envelope":["_redact_failed","event","status","password"]}"#);
    assert_eq!((out, m), (format!(r#"{{"event":"tick","password":"***",{marker}"#), 2));
    let (_, out, _) = redact_marked(r#"{"event":NaN}"#, opts);
    assert_eq!(out, format!(r#"{{"event":"<truncated>",{marker}"#));
}

#[test]
fn opts_marked_reports_each_marker() {
    let _env = env_lock();
    assert_eq!(redact_marked(r#"{"a":1}"#, "{}"), (FastenErrorCode::Ok, r#"{"a":1}"#.to_owned(), 0));
    assert_eq!(redact_marked(r#"{"a":"bcdef"}"#, r#"{"max_bytes":4}"#).2, 1);
    assert_eq!(redact_marked(r#"{"a":"#, r#"{"unredactable_marker":true}"#).2, 2);
    // A marker-shaped value the input held is no marker.
    let held = r#"{"_redact_failed":true,"_summary":"<unredactable>"}"#;
    assert_eq!(redact_marked(held, "{}"), (FastenErrorCode::Ok, held.to_owned(), 0));
    let (code, _, m) = redact_marked(r#"{"a":"#, "{}");
    assert_eq!((code, m), (FastenErrorCode::ErrBadJson, -1));
    let input = CString::new(r#"{"a":"bcdef"}"#).unwrap();
    let options = CString::new(r#"{"max_bytes":4}"#).unwrap();
    let mut out = null_mut();
    let code = unsafe { fasten_redact_opts_marked(input.as_ptr(), options.as_ptr(), &mut out, null_mut(), null_mut()) };
    assert_eq!(code, FastenErrorCode::Ok);
    assert!(take(out).starts_with(r#"{"_truncated":true"#));
    let code = unsafe { fasten_redact_opts_marked(null(), null(), &mut out, null_mut(), null_mut()) };
    assert_eq!(code, FastenErrorCode::ErrNullArg);
}

#[test]
fn config_from_the_process_environment() {
    let _env = env_lock();
    std::env::set_var("FASTEN_REDACT_KEYS", "acct, pin");
    std::env::set_var("FASTEN_REDACT_REPLACEMENT", "[gone]");
    std::env::set_var("FASTEN_REDACT_NUMBERS", "on");
    let (code, options) = config(None);
    assert_eq!(code, FastenErrorCode::Ok, "{options}");
    assert_eq!(
        options,
        r#"{"extra_keys":["acct","pin"],"replacement":"[gone]","extra_value_patterns":[],"check_numbers":true,"max_bytes":"env","unredactable_marker":true}"#
    );
    std::env::set_var("FASTEN_MAX_DETAIL_BYTES", "40");
    let (_, out) = redact(r#"{"acct":"1","card":4111111111111111}"#, &options);
    assert_eq!(out, r#"{"acct":"[gone]","card":"***CC***"}"#);
    let (_, out) = redact(r#"{"acct":"1","card":4111111111111111,"x":"yz"}"#, &options);
    assert!(out.starts_with(r#"{"_truncated":true,"_truncated_bytes":45,"_max_detail_bytes":40,"#), "{out}");
    let (_, options) = config(Some(r#"{"replacement":"[x]","check_numbers":false,"envelope":"sys"}"#));
    assert_eq!(
        options,
        r#"{"extra_keys":["acct","pin"],"replacement":"[x]","extra_value_patterns":[],"check_numbers":false,"max_bytes":"env","unredactable_marker":true,"envelope":["timestamp","level","event","service_id","node_id","request_id","logger","tenant_id"]}"#
    );
}

#[test]
fn config_refusals() {
    let _env = env_lock();
    let (code, msg) = config(Some(r#"{"extra_value_patterns":[{"pattern":"([","replacement":"X"}]}"#));
    assert_eq!(code, FastenErrorCode::ErrBadJson);
    assert!(msg.contains("extra_value_patterns[0].pattern"), "{msg}");
    let (code, msg) = config(Some(r#"{"replacement":"\udcff"}"#));
    assert_eq!(code, FastenErrorCode::ErrBadJson);
    assert!(msg.contains("replacement"), "{msg}");
    let bad = CString::new(vec![b'{', 0xff, b'}']).unwrap();
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_redact_config(bad.as_ptr(), &mut out, &mut err) };
    assert_eq!(code, FastenErrorCode::ErrNullArg);
    assert!(out.is_null());
    take(err);
    let code = unsafe { fasten_redact_config(null(), null_mut(), null_mut()) };
    assert_eq!(code, FastenErrorCode::ErrNullArg);
}

#[test]
fn markers() {
    let _env = env_lock();
    assert_eq!(marker("unredactable"), (FastenErrorCode::Ok, r#"{"_redact_failed":true,"_summary":"<unredactable>"}"#.to_owned()));
    assert_eq!(marker("truncated"), (FastenErrorCode::Ok, r#""<truncated>""#.to_owned()));
    // The marker a host writes is the one redaction gives.
    assert_eq!(marker("unredactable").1, redact(r#"{"a":"#, r#"{"unredactable_marker":true}"#).1);
    let (code, msg) = marker("Unredactable");
    assert_eq!(code, FastenErrorCode::ErrNullArg);
    assert!(msg.contains("Unredactable"), "{msg}");
    let mut out = null_mut();
    assert_eq!(unsafe { fasten_redact_marker(null(), &mut out, null_mut()) }, FastenErrorCode::ErrNullArg);
    let kind = CString::new("truncated").unwrap();
    assert_eq!(unsafe { fasten_redact_marker(kind.as_ptr(), null_mut(), null_mut()) }, FastenErrorCode::ErrNullArg);
}
