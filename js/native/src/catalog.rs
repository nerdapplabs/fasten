//! The code catalog, one per env (the main thread's or a worker's).
//!
//! fasten-core's registry behind the C ABI is one per process, shared by
//! every worker thread, while each isolate keeps its own catalog: a code one
//! thread registers must not refuse another. So each env holds its own
//! fasten-core `CodeRegistry`, with the C ABI's checks, defaults, duplicate
//! rules and atomic reload, and the env's cleanup hook drops it.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use fasten_core::catalog::{parse_codes, CodeRegistry, REGISTER_SOURCE};
use fasten_core::{Error, FastenErrorCode};
use napi::{Env, JsUnknown};
use napi_derive::napi;

use crate::{pair, Code, Value, ERR_UNKNOWN};

fn registries() -> MutexGuard<'static, HashMap<usize, CodeRegistry>> {
    static REGISTRIES: OnceLock<Mutex<HashMap<usize, CodeRegistry>>> = OnceLock::new();
    REGISTRIES.get_or_init(Mutex::default).lock().unwrap_or_else(PoisonError::into_inner)
}

/// From the env's cleanup hook.
pub fn env_gone(env: usize) {
    registries().remove(&env);
}

/// `f` on this env's registry, as `[code, value]`.
fn with(env: Env, f: impl FnOnce(&mut CodeRegistry) -> Result<Value, Error>) -> napi::Result<JsUnknown> {
    crate::env_alive(env.raw())?;
    let key = env.raw() as usize;
    let outcome = match catch_unwind(AssertUnwindSafe(|| f(registries().entry(key).or_default()))) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err((FastenErrorCode::from(&e) as Code, e.to_string())),
        Err(_) => Err((ERR_UNKNOWN, "the call panicked".into())),
    };
    pair(env, outcome)
}

fn json(v: &impl serde::Serialize) -> Result<Value, Error> {
    Ok(Value::Text(Some(serde_json::to_string(v)?)))
}

/// As `fasten_register_codes_ex` with no source: `{"codes","warnings","removed"}`.
#[napi]
pub fn catalog_register(env: Env, domain: String, codes: String) -> napi::Result<JsUnknown> {
    with(env, |reg| json(&reg.register_from(&domain, parse_codes(&codes)?, REGISTER_SOURCE)?))
}

/// As `fasten_catalog_load_doc`.
#[napi]
pub fn catalog_load_doc(env: Env, source: String, doc: String) -> napi::Result<JsUnknown> {
    with(env, |reg| {
        if source.is_empty() {
            return Err(Error::NullArg);
        }
        let doc: serde_json::Value = serde_json::from_str(&doc)?;
        json(&reg.load_doc(&source, &doc)?)
    })
}

/// As `fasten_catalog_reload`: `docs` is `[{"source", "doc"}, ...]`.
#[napi]
pub fn catalog_reload(env: Env, docs: String) -> napi::Result<JsUnknown> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Doc {
        source: String,
        doc: serde_json::Value,
    }
    with(env, |reg| {
        let docs: Vec<Doc> = serde_json::from_str(&docs)?;
        if docs.iter().any(|d| d.source.is_empty()) {
            return Err(Error::CatalogDoc("reload: a document's source is empty".to_owned()));
        }
        let docs: Vec<(String, serde_json::Value)> = docs.into_iter().map(|d| (d.source, d.doc)).collect();
        json(&reg.reload(&docs)?)
    })
}

/// The code's Meta JSON, or null when it is not registered.
#[napi]
pub fn catalog_meta(env: Env, code: String) -> napi::Result<JsUnknown> {
    with(env, |reg| match reg.meta_of(&code) {
        Some(m) => json(m),
        None => Ok(Value::Text(None)),
    })
}

#[napi]
pub fn catalog_pii_codes(env: Env) -> napi::Result<JsUnknown> {
    with(env, |reg| json(&reg.pii_codes()))
}

#[napi]
pub fn catalog_dump(env: Env) -> napi::Result<JsUnknown> {
    with(env, |reg| Ok(Value::Text(Some(reg.dump()))))
}

#[napi]
pub fn catalog_clear(env: Env) -> napi::Result<JsUnknown> {
    with(env, |reg| {
        reg.clear();
        Ok(Value::Unit)
    })
}
