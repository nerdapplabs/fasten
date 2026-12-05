//! C ABI for the chain: sealing and verifying rows, and the store methods
//! that read and write sealed rows (spec/chain-replication.md).
//!
//! Rows cross as wire-format JSON read and written by the chain's own
//! parser ([`crate::chain::Json`]), never through `serde_json`, so every
//! `detail` number token and string reaches the hash as the writer sent it.

use std::os::raw::{c_char, c_int};

use serde_json::json;

use super::util::{read_opt, read_req, set_error};
use super::{enter, guarded, result_to_rc, FastenStoreHandle};
use crate::{
    chain::{self, ChainRow, ChainVerifyResult, Json},
    checkpoint::{ChainTip, Checkpoint, CheckpointOptions},
    error::{Error, FastenErrorCode},
    replication::{IngestResult, ReplicatedRow},
    store::Filter,
};

/// Run `f` and write the JSON it returns to `out`, which must be non-null:
/// these calls exist for their output.
pub(crate) unsafe fn json_out<F>(out: *mut *mut c_char, out_err: *mut *mut c_char, f: F) -> FastenErrorCode
where
    F: FnOnce() -> Result<String, Error>,
{
    let r = guarded(|| {
        if out.is_null() {
            return Err(Error::NullArg);
        }
        f()
    });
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

/// A JSON array of rows, read with the chain's parser, each row allowed the
/// nesting `fasten_chain_seal` allows it on its own.
fn array(text: &str) -> Result<Vec<Json>, Error> {
    Ok(Json::parse_list(text)?)
}

pub(crate) fn rows_json(rows: impl Iterator<Item = Json>) -> String {
    Json::Array(rows.collect()).to_string()
}

fn filter(filter_json: Option<&str>) -> Result<Filter, Error> {
    Ok(match filter_json {
        Some(json) => serde_json::from_str(json)?,
        None => Filter::default(),
    })
}

fn verify_result_json(r: &ChainVerifyResult) -> String {
    json!({
        "ok": r.ok,
        "total_rows": r.total_rows,
        "sealed_rows": r.sealed_rows,
        "first_break_at": r.first_break_at,
        "first_break_node": r.first_break_node,
        "reason": r.reason,
    })
    .to_string()
}

fn ingest_result_json(r: &IngestResult) -> String {
    json!({
        "inserted": r.inserted,
        "rejected_from_seq": r.rejected_from_seq,
        "reason": r.reason,
    })
    .to_string()
}

fn tip_json(t: &ChainTip) -> serde_json::Value {
    json!({"source_node_id": t.source_node_id, "monotonic_seq": t.monotonic_seq, "hash": t.hash})
}

/// Seal one row after `prev_hash`.
#[no_mangle]
pub unsafe extern "C" fn fasten_chain_seal(
    prev_hash: *const c_char,
    row_json: *const c_char,
    out_row_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_row_json, out_err, || {
        let prev_hash = read_req(prev_hash)?;
        let row = ChainRow::from_json(read_req(row_json)?)?;
        Ok(chain::seal(prev_hash, &row)?.to_json())
    })
}

/// Verify rows, and optionally checkpoints, as one chain per node.
#[no_mangle]
pub unsafe extern "C" fn fasten_chain_verify(
    rows_json: *const c_char,
    checkpoints_json: *const c_char,
    partial: c_int,
    out_result_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_result_json, out_err, || {
        let rows = array(read_req(rows_json)?)?
            .iter()
            .map(ChainRow::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        let checkpoints: Vec<Checkpoint> = match read_opt(checkpoints_json)? {
            Some(json) => serde_json::from_str(json)?,
            None => Vec::new(),
        };
        let opts = if partial != 0 { CheckpointOptions::partial() } else { CheckpointOptions::whole() };
        Ok(verify_result_json(&chain::verify_chain_with_checkpoints(&rows, &checkpoints, opts)))
    })
}

/// `Store::insert_sealed`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_insert_sealed(
    handle: *mut FastenStoreHandle,
    row_json: *const c_char,
    pii_in_detail: c_int,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let row = ChainRow::from_value(&Json::parse_row(read_req(row_json)?)?)?;
        // A sealed row has its own seq, so a clash can never clear.
        h.store.insert_sealed(&row, pii_in_detail != 0).map_err(super::clash_refused)
    });
    result_to_rc(r, out_err)
}

/// `Store::insert_replicated`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_insert_replicated(
    handle: *mut FastenStoreHandle,
    row_json: *const c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        let row = ReplicatedRow::from_json(read_req(row_json)?)?;
        h.store.insert_replicated(&row)
    });
    result_to_rc(r, out_err)
}

/// `Store::ingest_replicated`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_ingest_replicated(
    handle: *mut FastenStoreHandle,
    rows_json: *const c_char,
    local_node_id: *const c_char,
    out_result_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_result_json, out_err, || {
        let h = enter(handle)?;
        let (rows, unreadable) = readable_rows(&array(read_req(rows_json)?)?)?;
        let local = read_opt(local_node_id)?;
        let result = h.store.ingest_replicated(&rows, local)?;
        Ok(ingest_result_json(&match unreadable {
            Some((seq, reason)) if result.rejected_from_seq.is_none() => {
                IngestResult::cut(result.inserted, seq, reason)
            }
            _ => result,
        }))
    })
}

/// A row ingest could not read: its seq and why.
type Unreadable = (u64, String);

/// The rows below the first one, by seq, that cannot be read, and that row
/// as `(seq, reason)`: ingest reports it as the break, as it would a row
/// that does not verify, and keeps the rows below. A row whose seq cannot be
/// read refuses the batch, since there is no seq to resync from.
fn readable_rows(values: &[Json]) -> Result<(Vec<ReplicatedRow>, Option<Unreadable>), Error> {
    let mut rows = Vec::with_capacity(values.len());
    let mut first: Option<Unreadable> = None;
    for v in values {
        match ReplicatedRow::from_value(v) {
            Ok(row) => rows.push(row),
            Err(e) => {
                let Some(seq) = (match v.get("monotonic_seq") {
                    Some(Json::Number(tok)) => tok.parse::<u64>().ok(),
                    _ => None,
                }) else {
                    return Err(e.into());
                };
                if first.as_ref().is_none_or(|(at, _)| seq < *at) {
                    let id = v.get("id").and_then(Json::as_str).unwrap_or("?");
                    first = Some((seq, format!("row {id}: {e}")));
                }
            }
        }
    }
    if let Some((at, _)) = &first {
        rows.retain(|r| r.row.monotonic_seq < *at);
    }
    Ok((rows, first))
}

/// `Store::chain_rows`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_chain_rows(
    handle: *mut FastenStoreHandle,
    filter_json: *const c_char,
    out_rows_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_rows_json, out_err, || {
        let h = enter(handle)?;
        let rows = h.store.chain_rows(&filter(read_opt(filter_json)?)?)?;
        Ok(rows_json(rows.iter().map(ChainRow::to_value)))
    })
}

/// `Store::chain_tips`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_chain_tips(
    handle: *mut FastenStoreHandle,
    out_tips_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_tips_json, out_err, || {
        let h = enter(handle)?;
        let tips: Vec<_> = h.store.chain_tips()?.iter().map(tip_json).collect();
        Ok(serde_json::to_string(&tips)?)
    })
}

/// `Store::list_unshipped_sealed`.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_list_unshipped_sealed(
    handle: *mut FastenStoreHandle,
    limit: u32,
    service_id: *const c_char,
    source_node_id: *const c_char,
    out_rows_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_rows_json, out_err, || {
        let h = enter(handle)?;
        // Empty is unset, as a Go string cannot be NULL.
        let given = |p| read_opt(p).map(|s| s.filter(|s: &&str| !s.is_empty()));
        let origin = match (given(service_id)?, given(source_node_id)?) {
            (Some(service), Some(node)) => Some((service, node)),
            (None, None) => None,
            _ => return Err(Error::NullArg),
        };
        let rows = h.store.list_unshipped_sealed(limit, origin)?;
        Ok(rows_json(rows.iter().map(ReplicatedRow::to_value)))
    })
}

fn node_result_json(node: &str, r: &crate::chain_pages::NodeVerifyResult) -> String {
    let first_sealed = r.first_sealed.as_ref().map(|row| {
        json!({
            "id": row.id,
            "monotonic_seq": row.monotonic_seq,
            "prev_hash": row.prev_hash,
            "timestamp": row.timestamp,
        })
    });
    json!({
        "ok": r.ok,
        "total_rows": r.total_rows,
        "sealed_rows": r.sealed_rows,
        "first_break_at": r.first_break_at,
        "first_break_node": r.first_break_at.map(|_| node),
        "reason": r.reason,
        "first_sealed": first_sealed,
        "unsealed_below": r.unsealed_below,
    })
    .to_string()
}

fn checkpoints(json: Option<&str>) -> Result<Vec<Checkpoint>, Error> {
    Ok(match json {
        Some(json) => serde_json::from_str(json)?,
        None => Vec::new(),
    })
}

/// `Store::chain_nodes`: every `source_node_id` with a row, in order.
#[no_mangle]
pub unsafe extern "C" fn fasten_store_chain_nodes(
    handle: *mut FastenStoreHandle,
    out_nodes_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_nodes_json, out_err, || {
        let h = enter(handle)?;
        Ok(serde_json::to_string(&h.store.chain_nodes()?)?)
    })
}

/// Verify one node's chain in the store a page at a time
/// (`chain_pages::verify_store_node`).
#[no_mangle]
pub unsafe extern "C" fn fasten_store_verify_node(
    handle: *mut FastenStoreHandle,
    node: *const c_char,
    checkpoints_json: *const c_char,
    partial: c_int,
    page_rows: u32,
    out_result_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_result_json, out_err, || {
        let h = enter(handle)?;
        let node = read_req(node)?;
        let cps = checkpoints(read_opt(checkpoints_json)?)?;
        let r = crate::chain_pages::verify_store_node(h.store.as_ref(), node, &cps, partial != 0, page_rows)?;
        Ok(node_result_json(node, &r))
    })
}

/// Opaque handle: one node's chain verified as the caller feeds its rows.
pub struct FastenChainVerifier {
    node: String,
    inner: Option<crate::chain_pages::NodeVerifier>,
    /// A page was refused: the result would not cover it, so the verifier
    /// takes no more pages and finish fails rather than report on the rest.
    refused: bool,
}

/// A verifier for `node` against the checkpoints given (NULL for none),
/// written to `out_verifier`, which must be non-NULL. Free it with
/// `fasten_chain_verifier_free`.
#[no_mangle]
pub unsafe extern "C" fn fasten_chain_verifier_new(
    node: *const c_char,
    checkpoints_json: *const c_char,
    partial: c_int,
    out_verifier: *mut *mut FastenChainVerifier,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        if out_verifier.is_null() {
            return Err(Error::NullArg);
        }
        let node = read_req(node)?;
        let cps = checkpoints(read_opt(checkpoints_json)?)?;
        let inner = crate::chain_pages::NodeVerifier::new(node, &cps, partial != 0);
        *out_verifier = Box::into_raw(Box::new(FastenChainVerifier { node: node.to_string(), inner: Some(inner), refused: false }));
        Ok(())
    });
    result_to_rc(r, out_err)
}

/// Feed the next page: a JSON array of the node's rows in `monotonic_seq`
/// order, every row of each seq in it, above the previous page.
#[no_mangle]
pub unsafe extern "C" fn fasten_chain_verifier_feed(
    verifier: *mut FastenChainVerifier,
    rows_json: *const c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let v = verifier.as_mut().ok_or(Error::NullArg)?;
        if v.refused {
            return Err(Error::Store("an earlier page was refused; start a new verifier".into()));
        }
        let inner = v.inner.as_mut().ok_or_else(|| Error::Store("the verifier has already finished".into()))?;
        let rows = array(read_req(rows_json)?)?
            .iter()
            .map(ChainRow::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        inner.feed(&rows)
    });
    if r.is_err() {
        // Only an open verifier is marked: a finished one says so instead.
        if let Some(v) = verifier.as_mut().filter(|v| v.inner.is_some()) {
            v.refused = true;
        }
    }
    result_to_rc(r, out_err)
}

/// The node's result, as `fasten_store_verify_node` gives it. The verifier
/// takes no more pages after this.
#[no_mangle]
pub unsafe extern "C" fn fasten_chain_verifier_finish(
    verifier: *mut FastenChainVerifier,
    out_result_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    json_out(out_result_json, out_err, || {
        let v = verifier.as_mut().ok_or(Error::NullArg)?;
        if v.refused {
            return Err(Error::Store("a page was refused, so the result would not cover it".into()));
        }
        let inner = v.inner.take().ok_or_else(|| Error::Store("the verifier has already finished".into()))?;
        Ok(node_result_json(&v.node, &inner.finish()))
    })
}

/// Free a verifier. NULL is a no-op.
#[no_mangle]
pub unsafe extern "C" fn fasten_chain_verifier_free(verifier: *mut FastenChainVerifier) {
    if !verifier.is_null() {
        drop(Box::from_raw(verifier));
    }
}
