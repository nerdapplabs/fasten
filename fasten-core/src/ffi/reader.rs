//! C ABI for the reader's audit reads: newest first, with the reader's
//! filters, as the HTTP readers serve them.

use std::os::raw::c_char;

use super::chain::{json_out, rows_json};
use super::util::{read_opt, read_req, set_error};
use super::{enter, guarded, FastenStoreHandle};
use crate::replication::ReplicatedRow;
use crate::error::{Error, FastenErrorCode};
use crate::store::{AuditQuery, AuditSearch};

fn query(json: Option<&str>) -> Result<AuditQuery, Error> {
    Ok(match json {
        Some(j) => serde_json::from_str(j)?,
        None => AuditQuery::default(),
    })
}

/// `Store::read_rows`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_read(
    handle: *mut FastenStoreHandle,
    query_json: *const c_char,
    out_rows_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_rows_json, out_err, || {
        let h = enter(handle)?;
        let rows = h.store.read_rows(&query(read_opt(query_json)?)?)?;
        Ok(rows_json(rows.iter().map(ReplicatedRow::to_value)))
    })
}

/// `Store::count_rows`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_read_count(
    handle: *mut FastenStoreHandle,
    query_json: *const c_char,
    out_count: *mut u64,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        if out_count.is_null() {
            return Err(Error::NullArg);
        }
        h.store.count_rows(&query(read_opt(query_json)?)?)
    });
    match r {
        Ok(n) => {
            *out_count = n;
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// `Store::search_rows`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_search(
    handle: *mut FastenStoreHandle,
    search_json: *const c_char,
    out_rows_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_rows_json, out_err, || {
        let h = enter(handle)?;
        let s: AuditSearch = serde_json::from_str(read_req(search_json)?)?;
        let rows = h.store.search_rows(&s)?;
        Ok(rows_json(rows.iter().map(ReplicatedRow::to_value)))
    })
}

/// `Store::sources`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_sources(
    handle: *mut FastenStoreHandle,
    since: *const c_char,
    until: *const c_char,
    out_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_json, out_err, || {
        let h = enter(handle)?;
        let since = read_opt(since)?.filter(|s| !s.is_empty());
        let until = read_opt(until)?.filter(|s| !s.is_empty());
        Ok(serde_json::to_string(&h.store.sources(since, until)?)?)
    })
}

/// `Store::chain_tail`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_chain_tail(
    handle: *mut FastenStoreHandle,
    node: *const c_char,
    limit: u32,
    out_rows_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_rows_json, out_err, || {
        let h = enter(handle)?;
        let rows = h.store.chain_tail(read_req(node)?, limit)?;
        Ok(rows_json(rows.iter().map(ReplicatedRow::to_value)))
    })
}
