//! Every case in spec/redact-conformance.json through the C ABI:
//! `fasten_redact`, and `fasten_redact_opts` for a case with
//! `"check_numbers": true`; every case in tests/redact_option_cases.json
//! through `fasten_redact_opts_marked`.
//!
//! The corpus is read with the chain's parser and each input is sent as the
//! text that holds, so numbers reach the core and compare as written.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr::null_mut;

use fasten_core::chain::{stored_json, Json};
use fasten_core::FastenErrorCode;

extern "C" {
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_redact(in_json: *const c_char, out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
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
}

fn redact(input: &str, check_numbers: bool) -> String {
    let input = CString::new(input).unwrap();
    let options = CString::new(r#"{"check_numbers":true}"#).unwrap();
    let (mut out, mut err): (*mut c_char, *mut c_char) = (null_mut(), null_mut());
    let code = unsafe {
        if check_numbers {
            fasten_redact_opts(input.as_ptr(), options.as_ptr(), &mut out, &mut err)
        } else {
            fasten_redact(input.as_ptr(), &mut out, &mut err)
        }
    };
    let p = if out.is_null() { err } else { out };
    let text = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    unsafe { fasten_store_free_str(p) };
    assert_eq!(code, FastenErrorCode::Ok, "{text}");
    text
}

fn corpus(path: &str) -> Json {
    Json::parse(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn every_case_passes() {
    let spec = corpus(concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/redact-conformance.json"));
    let cases = spec.get("cases").and_then(Json::as_array).unwrap();
    assert!(cases.len() > 100, "only {} cases read", cases.len());
    let mut failed = Vec::new();
    for case in cases {
        let name = case.get("name").and_then(Json::as_str).unwrap();
        let check_numbers = case.get("check_numbers") == Some(&Json::Bool(true));
        let got = redact(&stored_json(case.get("input").unwrap()), check_numbers);
        let want = case.get("expected").unwrap();
        if Json::parse(&got).as_ref() != Ok(want) {
            failed.push(format!("{name}: got {got}, want {}", stored_json(want)));
        }
    }
    assert!(failed.is_empty(), "{} of {} cases failed:\n{}", failed.len(), cases.len(), failed.join("\n"));
}

// Built at run time: the literal would trip secret scanning, so the corpus
// leaves it out.
#[test]
fn stripe_live_key() {
    let key = format!("sk{}{}", "_live_", "A".repeat(24));
    assert_eq!(redact(&format!(r#"{{"note":"{key}"}}"#), false), r#"{"note":"***STRIPE_KEY***"}"#);
}

/// The option cases set FASTEN_MAX_DETAIL_BYTES; no other test here reads it.
#[test]
fn every_option_case_passes() {
    let spec = corpus(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/redact_option_cases.json"));
    let cases = spec.get("cases").and_then(Json::as_array).unwrap();
    assert!(cases.len() >= 20, "only {} option cases read", cases.len());
    let mut failed = Vec::new();
    for case in cases {
        let name = case.get("name").and_then(Json::as_str).unwrap();
        if let Some(Json::Object(env)) = case.get("env") {
            for (k, v) in env {
                let k = k.as_str().unwrap();
                match v.as_str() {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
        let input = match case.get("input_text").and_then(Json::as_str) {
            Some(text) => text.to_owned(),
            None => stored_json(case.get("input").unwrap()),
        };
        let input = CString::new(input).unwrap();
        let options = CString::new(stored_json(case.get("options").unwrap())).unwrap();
        let (mut out, mut err, mut marker): (*mut c_char, *mut c_char, i32) = (null_mut(), null_mut(), -1);
        let code = unsafe { fasten_redact_opts_marked(input.as_ptr(), options.as_ptr(), &mut out, &mut marker, &mut err) };
        let p = if out.is_null() { err } else { out };
        let got = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
        unsafe { fasten_store_free_str(p) };
        std::env::remove_var("FASTEN_MAX_DETAIL_BYTES");
        let want = case.get("expected").unwrap();
        let want_marker = match case.get("marker").and_then(Json::as_str).unwrap() {
            "none" => 0,
            "truncated" => 1,
            "unredactable" => 2,
            other => panic!("{name}: marker {other:?}"),
        };
        if code != FastenErrorCode::Ok || Json::parse(&got).as_ref() != Ok(want) || marker != want_marker {
            failed.push(format!("{name}: {code:?} marker {marker}, got {got}, want {}", stored_json(want)));
        }
    }
    assert!(failed.is_empty(), "{} of {} option cases failed:\n{}", failed.len(), cases.len(), failed.join("\n"));
}
