//! C ABI: redaction functions.

use std::num::NonZeroU64;
use std::os::raw::c_char;
use std::sync::{Arc, Mutex, PoisonError};

use serde::Deserialize;

use super::util::{read_opt, read_req, set_error, write_to_buf, write_err_to_buf};
use super::guarded;
use crate::{
    error::{Error, FastenErrorCode},
    redact::Redactor,
};

/// Extra keys, replacement, value patterns as `(pattern, replacement)`, and
/// whether numbers get the card rule: everything a `Redactor` is built from.
type RedactorArgs = (Vec<String>, String, Vec<(String, String)>, bool);

/// Redactors built, most recently used last. Hosts pass the same settings on
/// every emit and log line, so this skips recompiling the patterns each
/// call; a few entries cover a host that redacts with more than one set.
static REDACTORS: Mutex<Vec<(RedactorArgs, Arc<Redactor>)>> = Mutex::new(Vec::new());
const REDACTORS_KEPT: usize = 16;

fn custom_redactor(
    extra_keys: Vec<String>,
    replacement: &str,
    extra_vp: Vec<ExtraValuePattern>,
    check_numbers: bool,
) -> Result<Arc<Redactor>, Error> {
    let args: RedactorArgs = (
        extra_keys,
        replacement.to_owned(),
        extra_vp.into_iter().map(|p| (p.pattern, p.replacement)).collect(),
        check_numbers,
    );
    let mut cache = REDACTORS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(i) = cache.iter().position(|(built_from, _)| *built_from == args) {
        let hit = cache.remove(i);
        let r = hit.1.clone();
        cache.push(hit);
        return Ok(r);
    }
    let key_refs: Vec<&str> = args.0.iter().map(String::as_str).collect();
    let vp_refs: Vec<(&str, &str)> = args.2.iter().map(|(p, r)| (p.as_str(), r.as_str())).collect();
    let r = Arc::new(
        Redactor::new(&key_refs, &args.1).with_value_patterns(&vp_refs)?.with_check_numbers(args.3),
    );
    if cache.len() == REDACTORS_KEPT {
        cache.remove(0);
    }
    cache.push((args, r.clone()));
    Ok(r)
}

/// Redact a JSON value using the global default key-pattern + value-shape rules.
///
/// `in_json`:    UTF-8 JSON string (object, array, or scalar).
/// `out_json`:   set to a heap-allocated UTF-8 JSON string on success.
///               Free with `fasten_store_free_str`. May be NULL if unneeded.
/// `out_err`:    set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_redact(
    in_json:  *const c_char,
    out_json: *mut *mut c_char,
    out_err:  *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let input = read_req(in_json)?;
        crate::redact::REDACTOR.redact_json(input)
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

/// Buffer-based variant of `fasten_redact`.
///
/// Writes NUL-terminated UTF-8 redacted JSON to `out_buf` on success.
/// Writes NUL-terminated error message to `out_err_buf` on failure.
///
/// Returns bytes written (exclusive of NUL) on success.
/// Returns `-(FastenErrorCode as i32)` on error.
#[no_mangle]
pub unsafe extern "C" fn fasten_redact_buf(
    in_json:     *const c_char,
    out_buf:     *mut u8,
    buf_len:     u32,
    out_err_buf: *mut u8,
    err_buf_len: u32,
) -> i32 {
    let r = guarded(|| {
        let input = read_req(in_json)?;
        crate::redact::REDACTOR.redact_json(input)
    });
    match r {
        Ok(json)       => write_to_buf(out_buf, buf_len as usize, &json),
        Err((c, msg))  => write_err_to_buf(out_err_buf, err_buf_len as usize, &msg, c),
    }
}

/// Buffer-based variant of `fasten_redact_full`.
///
/// `extra_keys_json`:            JSON array of key strings (e.g. `"[]"`), never NULL.
/// `replacement`:                replacement token; empty string means the default `"***"`.
/// `extra_value_patterns_json`:  JSON array of pattern objects (e.g. `"[]"`), never NULL.
///
/// Returns bytes written (exclusive of NUL) on success.
/// Returns `-(FastenErrorCode as i32)` on error.
#[no_mangle]
pub unsafe extern "C" fn fasten_redact_full_buf(
    in_json:                   *const c_char,
    extra_keys_json:           *const c_char,
    replacement:               *const c_char,
    extra_value_patterns_json: *const c_char,
    out_buf:                   *mut u8,
    buf_len:                   u32,
    out_err_buf:               *mut u8,
    err_buf_len:               u32,
) -> i32 {
    let r = guarded(|| {
        let input = read_req(in_json)?;

        let extra_keys: Vec<String> = match read_opt(extra_keys_json)? {
            Some(json) if !json.is_empty() => serde_json::from_str(json)?,
            _ => vec![],
        };

        // A replacement that isn't UTF-8 is treated as unset (the default
        // "***"), as the Rust SDK does, rather than failing every redaction.
        let repl = read_opt(replacement).ok().flatten().unwrap_or("");

        let extra_vp: Vec<ExtraValuePattern> = match read_opt(extra_value_patterns_json)? {
            Some(json) if !json.is_empty() => serde_json::from_str(json)?,
            _ => vec![],
        };

        custom_redactor(extra_keys, repl, extra_vp, false)?.redact_json(input)
    });
    match r {
        Ok(json)      => write_to_buf(out_buf, buf_len as usize, &json),
        Err((c, msg)) => write_err_to_buf(out_err_buf, err_buf_len as usize, &msg, c),
    }
}

/// JSON shape for an extra value-shape pattern passed to `fasten_redact_full`.
#[derive(Deserialize)]
struct ExtraValuePattern {
    pattern:     String,
    replacement: String,
}

/// Redact a JSON value with fully-custom key patterns, replacement token, and
/// extra value-shape patterns.
///
/// `in_json`:                    UTF-8 JSON string.
/// `extra_keys_json`:            nullable: JSON array of plain key strings.
///                               NULL = no extra key patterns.
/// `replacement`:                nullable: replacement token for key-pattern hits.
///                               NULL = use default `"***"`.
/// `extra_value_patterns_json`:  nullable: JSON array of objects:
///                               `[{"pattern":"<regex>","replacement":"***X***"},...]`
///                               Appended after built-in value patterns. NULL = none.
/// `out_json`:                   set to heap-allocated redacted JSON on success.
///                               Free with `fasten_store_free_str`. May be NULL.
/// `out_err`:                    set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_redact_full(
    in_json:                    *const c_char,
    extra_keys_json:            *const c_char,
    replacement:                *const c_char,
    extra_value_patterns_json:  *const c_char,
    out_json:                   *mut *mut c_char,
    out_err:                    *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let input = read_req(in_json)?;

        let extra_keys: Vec<String> = match read_opt(extra_keys_json)? {
            Some(json) => serde_json::from_str(json)?,
            None => vec![],
        };

        // A replacement that isn't UTF-8 is treated as unset (the default
        // "***"), as the Rust SDK does, rather than failing every redaction.
        let repl = read_opt(replacement).ok().flatten().unwrap_or("");

        let extra_vp: Vec<ExtraValuePattern> = match read_opt(extra_value_patterns_json)? {
            Some(json) => serde_json::from_str(json)?,
            None => vec![],
        };

        custom_redactor(extra_keys, repl, extra_vp, false)?.redact_json(input)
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

/// Options for `fasten_redact_opts`. Every field is optional.
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RedactOptions {
    extra_keys:           Vec<String>,
    replacement:          String,
    extra_value_patterns: Vec<ExtraValuePattern>,
    check_numbers:        bool,
    max_bytes:            Option<NonZeroU64>,
    unredactable_marker:  bool,
}

/// What an input over `max_bytes` becomes, in the SDKs' shape and field
/// order: the marker object for an object, its summary string for any other
/// value. It holds nothing of the input but its size.
fn truncated_marker(size: u64, cap: u64, object: bool) -> String {
    let summary = format!("<truncated {size} bytes; cap {cap}>");
    if object {
        format!(
            r#"{{"_truncated":true,"_truncated_bytes":{size},"_max_detail_bytes":{cap},"_summary":"{summary}"}}"#
        )
    } else {
        format!("\"{summary}\"")
    }
}

/// What an input that cannot be redacted becomes, shaped as
/// [`truncated_marker`].
fn unredactable_marker(object: bool) -> String {
    if object {
        r#"{"_redact_failed":true,"_summary":"<unredactable>"}"#.to_owned()
    } else {
        r#""<unredactable>""#.to_owned()
    }
}

fn redact_with_options(input: &str, options_json: Option<&str>) -> Result<String, crate::error::Error> {
    let opts: RedactOptions = match options_json {
        Some(json) if !json.is_empty() => serde_json::from_str(json)?,
        _ => RedactOptions::default(),
    };
    let redactor =
        custom_redactor(opts.extra_keys, &opts.replacement, opts.extra_value_patterns, opts.check_numbers)?;
    let object = input.trim_start_matches([' ', '\t', '\n', '\r']).starts_with('{');
    // The SDKs cap the JSON they send, before redaction, so the size in the
    // marker is the one each of them reports today.
    if let Some(cap) = opts.max_bytes {
        let size = input.len() as u64;
        if size > cap.get() {
            return Ok(truncated_marker(size, cap.get(), object));
        }
    }
    match redactor.redact_json(input) {
        Err(_) if opts.unredactable_marker => Ok(unredactable_marker(object)),
        out => out,
    }
}

/// Redact a JSON value with options given as one JSON object:
/// `{"extra_keys":[...],"replacement":"...","extra_value_patterns":[...],
/// "check_numbers":true,"max_bytes":65536,"unredactable_marker":true}`.
/// Every field is optional; the defaults are those of `fasten_redact`.
/// `check_numbers` turns on the card rule for numbers with no fractional
/// part. `max_bytes` replaces an input longer than that many bytes with the
/// truncation marker; `unredactable_marker` replaces an input that cannot be
/// redacted with the unredactable marker instead of failing.
///
/// `in_json`:      UTF-8 JSON string.
/// `options_json`: nullable: the options object. NULL = defaults.
/// `out_json`:     set to heap-allocated redacted JSON on success.
///                 Free with `fasten_store_free_str`. May be NULL.
/// `out_err`:      set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_redact_opts(
    in_json:      *const c_char,
    options_json: *const c_char,
    out_json:     *mut *mut c_char,
    out_err:      *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| redact_with_options(read_req(in_json)?, read_opt(options_json)?));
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

/// Buffer-based variant of `fasten_redact_opts`.
///
/// Returns bytes written (exclusive of NUL) on success.
/// Returns `-(FastenErrorCode as i32)` on error.
#[no_mangle]
pub unsafe extern "C" fn fasten_redact_opts_buf(
    in_json:      *const c_char,
    options_json: *const c_char,
    out_buf:      *mut u8,
    buf_len:      u32,
    out_err_buf:  *mut u8,
    err_buf_len:  u32,
) -> i32 {
    let r = guarded(|| redact_with_options(read_req(in_json)?, read_opt(options_json)?));
    match r {
        Ok(json)      => write_to_buf(out_buf, buf_len as usize, &json),
        Err((c, msg)) => write_err_to_buf(out_err_buf, err_buf_len as usize, &msg, c),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, CString};
    use std::ptr;

    use super::*;

    /// A replacement that isn't UTF-8 is treated as unset: the default
    /// "***", not a failed redaction.
    #[test]
    fn replacement_not_utf8_is_the_default() {
        let input = CString::new(r#"{"password":"p","ok":"v"}"#).unwrap();
        let repl = CString::new(vec![b'[', 0xFF, b']']).unwrap();
        let mut out: *mut c_char = ptr::null_mut();
        let code = unsafe {
            fasten_redact_full(input.as_ptr(), ptr::null(), repl.as_ptr(), ptr::null(), &mut out, ptr::null_mut())
        };
        assert_eq!(code, FastenErrorCode::Ok);
        let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
        unsafe { super::super::fasten_store_free_str(out) };
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["password"], "***");
        assert_eq!(v["ok"], "v");
    }

    fn redact_opts(input: &str, options: Option<&str>) -> (FastenErrorCode, String) {
        let input = CString::new(input).unwrap();
        let options = options.map(|o| CString::new(o).unwrap());
        let mut out: *mut c_char = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        let code = unsafe {
            fasten_redact_opts(
                input.as_ptr(),
                options.as_ref().map_or(ptr::null(), |o| o.as_ptr()),
                &mut out,
                &mut err,
            )
        };
        let p = if out.is_null() { err } else { out };
        let text = if p.is_null() { String::new() } else { unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned() };
        if !p.is_null() {
            unsafe { super::super::fasten_store_free_str(p) };
        }
        (code, text)
    }

    #[test]
    fn opts_check_numbers() {
        let input = r#"{"card":4111111111111111,"token":"x"}"#;
        let (code, out) = redact_opts(input, None);
        assert_eq!(code, FastenErrorCode::Ok);
        assert_eq!(out, r#"{"card":4111111111111111,"token":"***"}"#);
        let (_, out) = redact_opts(input, Some(r#"{"check_numbers":true,"replacement":"[gone]"}"#));
        assert_eq!(out, r#"{"card":"***CC***","token":"[gone]"}"#);
        let (code, _) = redact_opts(input, Some(r#"{"check_number":true}"#));
        assert_ne!(code, FastenErrorCode::Ok);
    }

    /// `fasten_redact_full` with no options; the output text, or panics.
    fn redact_full_text(input: &str) -> String {
        let input = CString::new(input).unwrap();
        let mut out: *mut c_char = ptr::null_mut();
        let code = unsafe {
            fasten_redact_full(input.as_ptr(), ptr::null(), ptr::null(), ptr::null(), &mut out, ptr::null_mut())
        };
        assert_eq!(code, FastenErrorCode::Ok);
        let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
        unsafe { super::super::fasten_store_free_str(out) };
        json
    }

    /// `fasten_redact` and the `_buf` variant; the output text, or panics.
    fn redact_default_text(input: &str) -> String {
        let c_input = CString::new(input).unwrap();
        let mut out: *mut c_char = ptr::null_mut();
        let code = unsafe { fasten_redact(c_input.as_ptr(), &mut out, ptr::null_mut()) };
        assert_eq!(code, FastenErrorCode::Ok);
        let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
        unsafe { super::super::fasten_store_free_str(out) };
        let mut buf = vec![0u8; input.len() * 4 + 64];
        let mut err = [0u8; 256];
        let n = unsafe {
            fasten_redact_buf(c_input.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, err.as_mut_ptr(), 256)
        };
        assert_eq!(std::str::from_utf8(&buf[..usize::try_from(n).unwrap()]).unwrap(), json);
        json
    }

    /// Every number token and string survives the C ABI as written: an
    /// integer past 64 bits, 75.0, -0, an unpaired surrogate and non-ASCII.
    #[test]
    fn number_tokens_and_strings_survive() {
        let input = "{\"big\":123456789012345678901234567890,\"f\":75.0,\"s\":\"\\udcff\",\"t\":\"caf\u{e9} \u{65e5}\u{672c}\",\"z\":-0}";
        assert_eq!(redact_opts(input, None), (FastenErrorCode::Ok, input.to_owned()));
        assert_eq!(redact_opts(input, Some(r#"{"check_numbers":true}"#)), (FastenErrorCode::Ok, input.to_owned()));
        assert_eq!(redact_full_text(input), input);
        assert_eq!(redact_default_text(input), input);
    }

    /// Escaped non-ASCII comes out as the text itself, as before.
    #[test]
    fn escaped_non_ascii_comes_out_unescaped() {
        let (code, out) = redact_opts(r#"{"t":"caf\u00e9","p":"x","password":"y"}"#, None);
        assert_eq!(code, FastenErrorCode::Ok);
        assert_eq!(out, "{\"p\":\"x\",\"password\":\"***\",\"t\":\"caf\u{e9}\"}");
    }

    fn opts_max(cap: usize) -> String {
        format!(r#"{{"max_bytes":{cap}}}"#)
    }

    /// An input up to `max_bytes` is redacted; one byte over is the marker,
    /// which reports the input's size in bytes.
    #[test]
    fn max_bytes_under_at_and_over() {
        let input = r#"{"password":"x","t":"café"}"#;
        let n = input.len();
        let redacted = "{\"password\":\"***\",\"t\":\"caf\u{e9}\"}".to_owned();
        assert_eq!(redact_opts(input, Some(&opts_max(n + 1))), (FastenErrorCode::Ok, redacted.clone()));
        assert_eq!(redact_opts(input, Some(&opts_max(n))), (FastenErrorCode::Ok, redacted));
        let want = format!(
            r#"{{"_truncated":true,"_truncated_bytes":{n},"_max_detail_bytes":{},"_summary":"<truncated {n} bytes; cap {}>"}}"#,
            n - 1,
            n - 1
        );
        assert_eq!(redact_opts(input, Some(&opts_max(n - 1))), (FastenErrorCode::Ok, want));
    }

    /// The size counts UTF-8 bytes of the input as given, and the marker
    /// replaces input that is not JSON as well, without reading it.
    #[test]
    fn max_bytes_counts_input_bytes() {
        let input = "{\"t\":\"\u{65e5}\u{672c}\"}";
        assert_eq!(input.len(), 14);
        let (_, out) = redact_opts(input, Some(&opts_max(13)));
        assert!(out.starts_with(r#"{"_truncated":true,"_truncated_bytes":14,"_max_detail_bytes":13,"#), "{out}");
        let (code, out) = redact_opts(" \n{not json", Some(&opts_max(4)));
        assert_eq!(code, FastenErrorCode::Ok);
        assert!(out.starts_with(r#"{"_truncated":true,"_truncated_bytes":11,"#), "{out}");
    }

    /// A value that is not an object becomes the marker's summary string.
    #[test]
    fn max_bytes_on_a_non_object_is_the_summary() {
        assert_eq!(
            redact_opts(r#"["password","abcdef"]"#, Some(&opts_max(5))),
            (FastenErrorCode::Ok, r#""<truncated 21 bytes; cap 5>""#.to_owned())
        );
        assert_eq!(
            redact_opts(r#""abcdef""#, Some(&opts_max(3))),
            (FastenErrorCode::Ok, r#""<truncated 8 bytes; cap 3>""#.to_owned())
        );
    }

    #[test]
    fn max_bytes_must_be_a_positive_integer() {
        for bad in [r#"{"max_bytes":0}"#, r#"{"max_bytes":-1}"#, r#"{"max_bytes":1.5}"#, r#"{"max_bytes":"10"}"#] {
            assert_eq!(redact_opts(r#"{"a":1}"#, Some(bad)).0, FastenErrorCode::ErrBadJson, "{bad}");
        }
    }

    /// With `unredactable_marker`, input that cannot be redacted is the
    /// marker; without it, an error. A bad option stays an error.
    #[test]
    fn unredactable_marker() {
        let deep = format!("{}1{}", "{\"a\":".repeat(200), "}".repeat(200));
        let on = Some(r#"{"unredactable_marker":true}"#);
        let object = r#"{"_redact_failed":true,"_summary":"<unredactable>"}"#.to_owned();
        for input in [deep.as_str(), r#"{"n":NaN}"#, r#"{"a":"#] {
            assert_eq!(redact_opts(input, on), (FastenErrorCode::Ok, object.clone()), "{input}");
            assert_eq!(redact_opts(input, None).0, FastenErrorCode::ErrBadJson, "{input}");
        }
        let array = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert_eq!(redact_opts(&array, on), (FastenErrorCode::Ok, r#""<unredactable>""#.to_owned()));
        assert_eq!(redact_opts(r#"{"a":1}"#, on), (FastenErrorCode::Ok, r#"{"a":1}"#.to_owned()));
        let bad_pattern = r#"{"unredactable_marker":true,"extra_value_patterns":[{"pattern":"([","replacement":"X"}]}"#;
        assert_eq!(redact_opts(r#"{"a":1}"#, Some(bad_pattern)).0, FastenErrorCode::ErrBadJson);
        let both = Some(r#"{"unredactable_marker":true,"max_bytes":3}"#);
        assert!(redact_opts(r#"{"a":"#, both).1.starts_with(r#"{"_truncated":true,"#));
    }

    /// Held by tests that fill the cache or read it, so one does not evict
    /// what the other checks.
    static CACHE_TESTS: Mutex<()> = Mutex::new(());

    fn cached(args: &RedactorArgs) -> Option<Arc<Redactor>> {
        let cache = REDACTORS.lock().unwrap_or_else(PoisonError::into_inner);
        cache.iter().find(|(a, _)| a == args).map(|(_, r)| r.clone())
    }

    /// `fasten_redact_opts` keeps the redactor it builds and reuses it for
    /// the same settings, however the options text orders or spaces them.
    #[test]
    fn opts_reuse_the_built_redactor() {
        let _serial = CACHE_TESTS.lock().unwrap_or_else(PoisonError::into_inner);
        let args: RedactorArgs = (vec!["reuse_k".into()], "[reuse]".into(), vec![], true);
        let (code, out) = redact_opts(
            r#"{"reuse_k":1,"card":4111111111111111}"#,
            Some(r#"{"check_numbers":true,"replacement":"[reuse]","extra_keys":["reuse_k"]}"#),
        );
        assert_eq!((code, out.as_str()), (FastenErrorCode::Ok, r#"{"card":"***CC***","reuse_k":"[reuse]"}"#));
        let first = cached(&args).expect("redactor kept");
        let (_, again) = redact_opts(
            r#"{"reuse_k":2}"#,
            Some(r#"{ "extra_keys" : ["reuse_k"], "replacement":"[reuse]", "check_numbers":true, "max_bytes":100 }"#),
        );
        assert_eq!(again, r#"{"reuse_k":"[reuse]"}"#);
        assert!(Arc::ptr_eq(&first, &cached(&args).unwrap()));
    }

    /// Calls that alternate settings each get their own: a stale redactor
    /// would apply the wrong replacement or number rule.
    #[test]
    fn opts_follow_changing_settings() {
        let input = r#"{"card":4111111111111111,"token":"x"}"#;
        for _ in 0..3 {
            let (_, out) = redact_opts(input, Some(r#"{"check_numbers":true,"replacement":"[A]"}"#));
            assert_eq!(out, r#"{"card":"***CC***","token":"[A]"}"#);
            let (_, out) = redact_opts(input, Some(r#"{"replacement":"[A]"}"#));
            assert_eq!(out, r#"{"card":4111111111111111,"token":"[A]"}"#);
            let (_, out) = redact_opts(input, Some(r#"{"replacement":"[B]","extra_keys":["card"]}"#));
            assert_eq!(out, r#"{"card":"[B]","token":"[B]"}"#);
        }
    }

    /// Threads redacting with more settings than the cache keeps each get
    /// their own result.
    #[test]
    fn opts_concurrent_calls() {
        let _serial = CACHE_TESTS.lock().unwrap_or_else(PoisonError::into_inner);
        let threads: Vec<_> = (0..12)
            .map(|t| {
                std::thread::spawn(move || {
                    for i in 0..200 {
                        let numbers = i % 2 == 0;
                        let options = format!(r#"{{"replacement":"[t{t}]","check_numbers":{numbers}}}"#);
                        let (code, out) = redact_opts(r#"{"card":4111111111111111,"token":"x"}"#, Some(&options));
                        let card = if numbers { r#""***CC***""# } else { "4111111111111111" };
                        assert_eq!(code, FastenErrorCode::Ok);
                        assert_eq!(out, format!(r#"{{"card":{card},"token":"[t{t}]"}}"#));
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
    }

    /// The `_buf` variant takes the same options.
    #[test]
    fn opts_buf_takes_max_bytes() {
        let input = CString::new(r#"{"a":"bcdef"}"#).unwrap();
        let options = CString::new(r#"{"max_bytes":4}"#).unwrap();
        let mut out = [0u8; 256];
        let mut err = [0u8; 256];
        let n = unsafe {
            fasten_redact_opts_buf(input.as_ptr(), options.as_ptr(), out.as_mut_ptr(), 256, err.as_mut_ptr(), 256)
        };
        let text = std::str::from_utf8(&out[..usize::try_from(n).unwrap()]).unwrap();
        assert_eq!(text, r#"{"_truncated":true,"_truncated_bytes":13,"_max_detail_bytes":4,"_summary":"<truncated 13 bytes; cap 4>"}"#);
    }

    /// A bad value pattern from the host is an `ErrBadJson` naming the
    /// pattern, not an internal panic; the next good call still works.
    #[test]
    fn invalid_value_pattern_is_bad_json() {
        let input = CString::new(r#"{"ref":"custom_ABCDEFGH"}"#).unwrap();
        let bad = CString::new(r#"[{"pattern":"([","replacement":"X"}]"#).unwrap();
        let mut out: *mut c_char = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        let code = unsafe {
            fasten_redact_full(input.as_ptr(), ptr::null(), ptr::null(), bad.as_ptr(), &mut out, &mut err)
        };
        assert_eq!(code, FastenErrorCode::ErrBadJson);
        let msg = unsafe { CStr::from_ptr(err) }.to_str().unwrap().to_owned();
        unsafe { super::super::fasten_store_free_str(err) };
        assert!(msg.contains("([") && msg.contains("does not compile"), "{msg}");

        let good = CString::new(r#"[{"pattern":"custom_[A-Z]{8}","replacement":"***C***"}]"#).unwrap();
        for _ in 0..2 {
            let mut out: *mut c_char = ptr::null_mut();
            let code = unsafe {
                fasten_redact_full(input.as_ptr(), ptr::null(), ptr::null(), good.as_ptr(), &mut out, ptr::null_mut())
            };
            assert_eq!(code, FastenErrorCode::Ok);
            let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
            unsafe { super::super::fasten_store_free_str(out) };
            assert_eq!(serde_json::from_str::<serde_json::Value>(&json).unwrap()["ref"], "***C***");
        }
    }

    /// `fasten_redact_full` with the given arguments; panics unless it succeeds.
    fn redact_full(input: &str, keys: &str, repl: &str, patterns: &str) -> serde_json::Value {
        let (input, keys) = (CString::new(input).unwrap(), CString::new(keys).unwrap());
        let (repl, patterns) = (CString::new(repl).unwrap(), CString::new(patterns).unwrap());
        let mut out: *mut c_char = ptr::null_mut();
        let code = unsafe {
            fasten_redact_full(input.as_ptr(), keys.as_ptr(), repl.as_ptr(), patterns.as_ptr(), &mut out, ptr::null_mut())
        };
        assert_eq!(code, FastenErrorCode::Ok);
        let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
        unsafe { super::super::fasten_store_free_str(out) };
        serde_json::from_str(&json).unwrap()
    }

    /// The reused redactor is rebuilt whenever any argument changes: a
    /// stale one would apply the wrong keys or replacement.
    #[test]
    fn reused_redactor_follows_every_argument() {
        let input = r#"{"field_a":"x","field_b":"y"}"#;
        let out = redact_full(input, r#"["field_a"]"#, "[A]", "[]");
        assert_eq!((out["field_a"].as_str(), out["field_b"].as_str()), (Some("[A]"), Some("y")));
        let out = redact_full(input, r#"["field_a"]"#, "[B]", "[]");
        assert_eq!(out["field_a"], "[B]");
        let out = redact_full(input, r#"["field_b"]"#, "[B]", "[]");
        assert_eq!((out["field_a"].as_str(), out["field_b"].as_str()), (Some("x"), Some("[B]")));
    }

    /// The buffer variant reports a bad pattern the same way.
    #[test]
    fn buf_variant_reports_a_bad_pattern() {
        let input = CString::new(r#"{"k":"v"}"#).unwrap();
        let empty = CString::new("[]").unwrap();
        let repl = CString::new("").unwrap();
        let bad = CString::new(r#"[{"pattern":"([","replacement":"X"}]"#).unwrap();
        let mut out = [0u8; 256];
        let mut err = [0u8; 256];
        let rc = unsafe {
            fasten_redact_full_buf(
                input.as_ptr(), empty.as_ptr(), repl.as_ptr(), bad.as_ptr(),
                out.as_mut_ptr(), 256, err.as_mut_ptr(), 256,
            )
        };
        assert_eq!(rc, -(FastenErrorCode::ErrBadJson as i32));
        let msg = CStr::from_bytes_until_nul(&err).unwrap().to_str().unwrap();
        assert!(msg.contains("([") && msg.contains("does not compile"), "{msg}");
    }
}
