//! C ABI: code catalog functions.

use std::os::raw::c_char;

use super::util::{read_opt, read_req, set_error, write_to_buf, write_err_to_buf};
use super::guarded;
use crate::{
    catalog::{parse_codes, Outcome, GLOBAL_REGISTRY, REGISTER_SOURCE},
    error::{Error, FastenErrorCode},
};

fn registry() -> std::sync::MutexGuard<'static, crate::catalog::CodeRegistry> {
    GLOBAL_REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Hand a JSON result or an error to the caller's slots.
unsafe fn finish(
    r: Result<String, (FastenErrorCode, String)>,
    out: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    match r {
        Ok(json) => {
            set_error(out, &json);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

fn outcome_json(o: &Outcome) -> Result<String, Error> {
    Ok(serde_json::to_string(o)?)
}

/// `fasten_register_codes` in one call with its result: the codes as
/// stored and the warnings. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_register_codes_ex(
    domain:          *const c_char,
    codes_json:      *const c_char,
    source:          *const c_char,
    out_result_json: *mut *mut c_char,
    out_err:         *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let domain_str = read_req(domain)?;
        let json_str   = read_req(codes_json)?;
        let source_str = match read_opt(source)? {
            None => REGISTER_SOURCE,
            Some("") => return Err(Error::NullArg),
            Some(s) => s,
        };
        let codes = parse_codes(json_str)?;
        outcome_json(&registry().register_from(domain_str, codes, source_str)?)
    });
    finish(r, out_result_json, out_err)
}

/// Load one catalog document into the global registry. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_catalog_load_doc(
    source_path:     *const c_char,
    doc_json:        *const c_char,
    out_result_json: *mut *mut c_char,
    out_err:         *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let source = read_req(source_path)?;
        if source.is_empty() {
            return Err(Error::NullArg);
        }
        let doc: serde_json::Value = serde_json::from_str(read_req(doc_json)?)?;
        outcome_json(&registry().load_doc(source, &doc)?)
    });
    finish(r, out_result_json, out_err)
}

/// Replace every document-loaded code in one step. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_catalog_reload(
    docs_json:       *const c_char,
    out_result_json: *mut *mut c_char,
    out_err:         *mut *mut c_char,
) -> FastenErrorCode {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Doc {
        source: String,
        doc:    serde_json::Value,
    }
    let r = guarded(|| {
        let docs: Vec<Doc> = serde_json::from_str(read_req(docs_json)?)?;
        if docs.iter().any(|d| d.source.is_empty()) {
            return Err(Error::CatalogDoc("reload: a document's source is empty".to_owned()));
        }
        let docs: Vec<(String, serde_json::Value)> = docs.into_iter().map(|d| (d.source, d.doc)).collect();
        outcome_json(&registry().reload(&docs)?)
    });
    finish(r, out_result_json, out_err)
}

/// The codes whose rows may carry personal data. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_registry_pii_codes(
    out_json: *mut *mut c_char,
    out_err:  *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| Ok(serde_json::to_string(&registry().pii_codes())?));
    finish(r, out_json, out_err)
}

/// Register a batch of audit codes for a domain.
///
/// `domain`:      UTF-8 domain string, e.g. `"user"` or `"billing"`.
/// `codes_json`:  UTF-8 JSON object mapping code keys to Meta objects:
///   ```json
///   {
///     "USER_CREATED": {
///       "domain": "user", "category": "auth", "action": "create",
///       "severity": "info", "description": "...", "emitter": "auth-svc"
///     }
///   }
///   ```
///   All fields except `id`, `retention_class`, `high_volume`, `pii_in_detail`,
///   `declared_unused`, and `detail_passthrough_keys` are required.
/// `out_err`:     set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_register_codes(
    domain:     *const c_char,
    codes_json: *const c_char,
    out_err:    *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let domain_str = read_req(domain)?;
        let json_str   = read_req(codes_json)?;
        let codes = parse_codes(json_str)?;
        GLOBAL_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register(domain_str, codes)?;
        Ok(())
    });
    match r {
        Ok(()) => FastenErrorCode::Ok,
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Check a batch of codes as `fasten_register_codes` would, against the
/// global registry as it stands, without registering them.
///
/// `out_normalized_json`: on success, a heap-allocated JSON object mapping
///                        each code to its Meta as `fasten_meta_of` would
///                        return it once registered. Free with
///                        `fasten_store_free_str`. May be NULL.
/// `out_err`:             set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0), or the code `fasten_register_codes` would.
#[no_mangle]
pub unsafe extern "C" fn fasten_catalog_validate(
    domain:              *const c_char,
    codes_json:          *const c_char,
    out_normalized_json: *mut *mut c_char,
    out_err:             *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let domain_str = read_req(domain)?;
        let json_str   = read_req(codes_json)?;
        let codes = parse_codes(json_str)?;
        let checked = GLOBAL_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .validate(domain_str, codes)?;
        Ok(serde_json::to_string(&checked)?)
    });
    match r {
        Ok(json) => {
            set_error(out_normalized_json, &json);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Look up a single code in the global registry.
///
/// `code`:       UTF-8 code key, e.g. `"USER_CREATED"`.
/// `out_json`:   set to a heap-allocated UTF-8 JSON object (Meta) on success.
///               Returns an empty JSON object `{}` when the code is not found.
///               Free with `fasten_store_free_str`. May be NULL.
/// `out_err`:    set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_meta_of(
    code:     *const c_char,
    out_json: *mut *mut c_char,
    out_err:  *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let code_str = read_req(code)?;
        let reg = GLOBAL_REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let json = match reg.meta_of(code_str) {
            Some(meta) => serde_json::to_string(meta)?,
            None => "{}".to_owned(),
        };
        Ok(json)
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

/// Dump the registry as `id,domain,severity` CSV (sorted, one code per line).
///
/// `out_csv`:  set to a heap-allocated UTF-8 string.
///             Free with `fasten_store_free_str`. May be NULL.
/// `out_err`:  set on error; may be NULL.
///
/// Returns `FASTEN_OK` (0) on success, an error code otherwise.
#[no_mangle]
pub unsafe extern "C" fn fasten_registry_dump(
    out_csv: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let reg = GLOBAL_REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(reg.dump())
    });
    match r {
        Ok(csv) => {
            set_error(out_csv, &csv);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// Buffer-based variant of `fasten_register_codes`.
///
/// Writes NUL-terminated error message to `out_err_buf` on failure.
/// Returns `FASTEN_OK` (0) on success, positive `FastenErrorCode` on error.
#[no_mangle]
pub unsafe extern "C" fn fasten_register_codes_buf(
    domain:      *const c_char,
    codes_json:  *const c_char,
    out_err_buf: *mut u8,
    err_buf_len: u32,
) -> i32 {
    let r = guarded(|| {
        let domain_str = read_req(domain)?;
        let json_str   = read_req(codes_json)?;
        let codes = parse_codes(json_str)?;
        GLOBAL_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register(domain_str, codes)?;
        Ok(())
    });
    match r {
        Ok(())        => 0,
        // write_err_to_buf returns the code negated; flip it so this returns
        // a positive code, like fasten_register_codes.
        Err((c, msg)) => -write_err_to_buf(out_err_buf, err_buf_len as usize, &msg, c),
    }
}

/// Buffer-based variant of `fasten_meta_of`.
///
/// Writes NUL-terminated UTF-8 JSON Meta to `out_buf` on success.
/// Returns bytes written (exclusive of NUL) on success, 0 if the code is not
/// found, or `-(FastenErrorCode as i32)` on error.
#[no_mangle]
pub unsafe extern "C" fn fasten_meta_of_buf(
    code:        *const c_char,
    out_buf:     *mut u8,
    buf_len:     u32,
    out_err_buf: *mut u8,
    err_buf_len: u32,
) -> i32 {
    let r = guarded(|| {
        let code_str = read_req(code)?;
        let reg = GLOBAL_REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(match reg.meta_of(code_str) {
            Some(meta) => Some(serde_json::to_string(meta)?),
            None => None,
        })
    });
    match r {
        Ok(Some(json)) => write_to_buf(out_buf, buf_len as usize, &json),
        Ok(None)       => {
            if !out_buf.is_null() && buf_len > 0 {
                *out_buf = 0;
            }
            0
        }
        Err((c, msg))  => write_err_to_buf(out_err_buf, err_buf_len as usize, &msg, c),
    }
}

/// Clear the global registry (intended for test teardown and re-init).
#[no_mangle]
pub extern "C" fn fasten_registry_clear() {
    GLOBAL_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}
