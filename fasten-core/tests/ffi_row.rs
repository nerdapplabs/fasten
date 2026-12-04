//! Row helpers over the C ABI: `fasten_mint_id`.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr::{null, null_mut};

use fasten_core::FastenErrorCode;

extern "C" {
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_mint_id(kind: *const c_char, service_id: *const c_char, out_id: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
}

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
