//! `fasten_catalog_validate` against `fasten_register_codes`: the same
//! verdict and code, and the global registry left as it was.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr::{null, null_mut};
use std::sync::{Mutex, PoisonError};

use fasten_core::FastenErrorCode;
use serde_json::{json, Value};

extern "C" {
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_register_codes(domain: *const c_char, codes_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_catalog_validate(
        domain: *const c_char,
        codes_json: *const c_char,
        out_normalized_json: *mut *mut c_char,
        out_err: *mut *mut c_char,
    ) -> FastenErrorCode;
    fn fasten_meta_of(code: *const c_char, out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_registry_dump(out_csv: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_registry_clear();
}

// The registry is one per process; each test holds this while it uses it.
static REGISTRY: Mutex<()> = Mutex::new(());

fn take(p: *mut c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    unsafe { fasten_store_free_str(p) };
    s
}

fn validate(domain: &str, codes: &str) -> (FastenErrorCode, String) {
    let (domain, codes) = (CString::new(domain).unwrap(), CString::new(codes).unwrap());
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_catalog_validate(domain.as_ptr(), codes.as_ptr(), &mut out, &mut err) };
    let (out, err) = (take(out), take(err));
    (code, if code == FastenErrorCode::Ok { out } else { err })
}

fn register(domain: &str, codes: &str) -> (FastenErrorCode, String) {
    let (domain, codes) = (CString::new(domain).unwrap(), CString::new(codes).unwrap());
    let mut err = null_mut();
    let code = unsafe { fasten_register_codes(domain.as_ptr(), codes.as_ptr(), &mut err) };
    (code, take(err))
}

fn dump() -> String {
    let mut out = null_mut();
    assert_eq!(unsafe { fasten_registry_dump(&mut out, null_mut()) }, FastenErrorCode::Ok);
    take(out)
}

fn meta_of(code: &str) -> Value {
    let code = CString::new(code).unwrap();
    let mut out = null_mut();
    assert_eq!(unsafe { fasten_meta_of(code.as_ptr(), &mut out, null_mut()) }, FastenErrorCode::Ok);
    serde_json::from_str(&take(out)).unwrap()
}

fn meta(domain: &str) -> Value {
    json!({"domain": domain, "category": "auth", "action": "create", "severity": "info",
           "description": "d", "emitter": "svc"})
}

#[test]
fn valid_batch_is_normalized_and_not_registered() {
    let _held = REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
    unsafe { fasten_registry_clear() };
    let mut pii = meta("user");
    pii["pii_in_detail"] = json!(true);
    pii["retention_class"] = json!("long");
    let codes = json!({"USER_PII": pii, "USER_CREATED": meta("user")}).to_string();

    let (code, out) = validate("user", &codes);
    assert_eq!(code, FastenErrorCode::Ok, "{out}");
    assert_eq!(dump(), "", "validate registered codes");
    let normalized: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(normalized["USER_PII"]["retention_class"], "short");
    assert_eq!(normalized["USER_CREATED"]["id"], "USER_CREATED");
    assert_eq!(normalized["USER_CREATED"]["retention_class"], "medium");

    assert_eq!(register("user", &codes).0, FastenErrorCode::Ok);
    for name in ["USER_PII", "USER_CREATED"] {
        assert_eq!(normalized[name], meta_of(name), "{name}");
    }
    unsafe { fasten_registry_clear() };
}

#[test]
fn each_refusal_matches_register() {
    let _held = REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
    unsafe { fasten_registry_clear() };
    let mut wrong_id = meta("user");
    wrong_id["id"] = json!("OTHER");
    let mut no_severity = meta("user");
    no_severity.as_object_mut().unwrap().remove("severity");
    let cases = [
        (json!({"user_created": meta("user")}).to_string(), FastenErrorCode::ErrInvalidKey),
        (json!({"USER_CREATED": wrong_id}).to_string(), FastenErrorCode::ErrIdMismatch),
        (json!({"USER_CREATED": meta("billing")}).to_string(), FastenErrorCode::ErrDomainMismatch),
        (json!({"USER_CREATED": no_severity}).to_string(), FastenErrorCode::ErrBadJson),
        (json!({"USER_CREATED": meta("user"), "x": meta("user")}).to_string(), FastenErrorCode::ErrInvalidKey),
        ("[]".to_owned(), FastenErrorCode::ErrBadJson),
    ];
    for (codes, want) in &cases {
        let (code, msg) = validate("user", codes);
        assert_eq!(code, *want, "{codes}: {msg}");
        assert_eq!(register("user", codes), (code, msg), "{codes}");
        assert_eq!(dump(), "", "{codes}: a refused batch registered codes");
    }

    // A code already registered.
    let first = json!({"USER_CREATED": meta("user")}).to_string();
    assert_eq!(register("user", &first).0, FastenErrorCode::Ok);
    let again = json!({"USER_CREATED": meta("user"), "USER_DELETED": meta("user")}).to_string();
    let (code, msg) = validate("user", &again);
    assert_eq!(code, FastenErrorCode::ErrDuplicateCode);
    assert_eq!(register("user", &again), (code, msg));
    assert_eq!(dump(), "USER_CREATED,user,info");
    unsafe { fasten_registry_clear() };
}

#[test]
fn null_and_non_utf8_arguments() {
    let codes = CString::new("{}").unwrap();
    let mut err = null_mut();
    let code = unsafe { fasten_catalog_validate(null(), codes.as_ptr(), null_mut(), &mut err) };
    take(err);
    assert_eq!(code, FastenErrorCode::ErrNullArg);
    let domain = CString::new(vec![0xFF]).unwrap();
    let code = unsafe { fasten_catalog_validate(domain.as_ptr(), codes.as_ptr(), null_mut(), null_mut()) };
    assert_eq!(code, FastenErrorCode::ErrNullArg);
}

#[test]
fn value_and_repeated_key_refusals_match_register() {
    let _held = REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
    unsafe { fasten_registry_clear() };
    let mut bad_sev = meta("user");
    bad_sev["severity"] = json!("fatal");
    let mut bad_rc = meta("user");
    bad_rc["retention_class"] = json!("forever");
    let one = meta("user").to_string();
    let cases = [
        (json!({"USER_X": bad_sev}).to_string(), FastenErrorCode::ErrBadJson, "severity=\"fatal\""),
        (json!({"USER_X": bad_rc}).to_string(), FastenErrorCode::ErrBadJson, "retention_class=\"forever\""),
        (format!(r#"{{"USER_X":{one},"USER_Y":{one},"USER_X":{one}}}"#), FastenErrorCode::ErrDuplicateCode, "\"USER_X\" appears twice"),
    ];
    for (codes, want, text) in &cases {
        let (code, msg) = validate("user", codes);
        assert_eq!(code, *want, "{codes}: {msg}");
        assert!(msg.contains(text), "{msg}");
        assert_eq!(register("user", codes), (code, msg), "{codes}");
        assert_eq!(dump(), "", "{codes}");
    }
}
