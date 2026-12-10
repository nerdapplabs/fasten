//! C ABI for queues addressed by id (`fasten_queue_*` symbols). See
//! `crate::queue` and `include/fasten_core.h`.

use std::os::raw::{c_char, c_int};
use std::time::Duration;

use crate::error::{Error, FastenErrorCode};
use crate::queue::{lookup, Backing, Queue, QueueConfig, Settle, MAX_WAIT};
use super::drainer::InstallConfig;
use super::util::{read_opt, read_req, set_error};
use super::{enter, guarded, FastenStoreHandle};

/// The drainer settings `fasten_drainer_start` takes, plus `notify_stored`.
fn parse_config(json: Option<&str>) -> Result<QueueConfig, Error> {
    let Some(json) = json else {
        return Ok(QueueConfig { drainer: InstallConfig::parse(None)?, notify_stored: false });
    };
    let serde_json::Value::Object(mut fields) = serde_json::from_str(json)? else {
        return Err(Error::BadRow("queue config: not a JSON object".into()));
    };
    let notify_stored = match fields.remove("notify_stored") {
        None => false,
        Some(serde_json::Value::Bool(b)) => b,
        Some(_) => return Err(Error::BadRow("queue config: notify_stored must be true or false".into())),
    };
    let drainer = InstallConfig::parse(Some(&serde_json::Value::Object(fields).to_string()))?;
    Ok(QueueConfig { drainer, notify_stored })
}

fn millis(ms: u64) -> Duration {
    Duration::from_millis(ms).min(MAX_WAIT)
}

unsafe fn finish<T>(
    r: Result<T, (FastenErrorCode, String)>,
    out_err: *mut *mut c_char,
    ok: impl FnOnce(T),
) -> FastenErrorCode {
    match r {
        Ok(v) => {
            ok(v);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

unsafe fn open(
    backing: impl FnOnce() -> Result<Backing, Error>,
    config_json: *const c_char,
    replaces_id: u64,
    out_id: *mut u64,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        if out_id.is_null() {
            return Err(Error::NullArg);
        }
        let cfg = parse_config(read_opt(config_json)?)?;
        let replaces = (replaces_id != 0).then(|| lookup(replaces_id).ok()).flatten();
        Ok(Queue::open(backing()?, cfg, replaces)?.id())
    });
    finish(r, out_err, |id| *out_id = id)
}

/// Open a queue over a fasten-core store. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_queue_open(
    store: *mut FastenStoreHandle,
    config_json: *const c_char,
    replaces_id: u64,
    out_id: *mut u64,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    open(
        || {
            let h = enter(store)?;
            Ok(Backing::Core { store: std::sync::Arc::clone(&h.store), returns_rows: !h.callback })
        },
        config_json,
        replaces_id,
        out_id,
        out_err,
    )
}

/// Open a pull-mode queue over the host's own store. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_queue_open_pull(
    config_json: *const c_char,
    replaces_id: u64,
    out_id: *mut u64,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    open(|| Ok(Backing::Pull), config_json, replaces_id, out_id, out_err)
}

/// Submit a row. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_queue_submit(
    id: u64,
    row_json: *const c_char,
    out_result_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        // A pull-mode refusal hands back a token only in the result, and
        // nothing could settle a token dropped here.
        if out_result_json.is_null() {
            return Err(Error::NullArg);
        }
        let row = read_req(row_json)?;
        Ok(lookup(id)?.submit(row)?.to_json())
    });
    finish(r, out_err, |json| set_error(out_result_json, &json))
}

/// Take the pump's next item. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_queue_next(
    id: u64,
    timeout_ms: u64,
    out_item_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        // An item taken with nowhere to put it would be lost.
        if out_item_json.is_null() {
            return Err(Error::NullArg);
        }
        Ok(lookup(id)?.next(millis(timeout_ms))?.to_json())
    });
    finish(r, out_err, |json| set_error(out_item_json, &json))
}

/// Wake the queue's pump. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_queue_wake(id: u64, out_err: *mut *mut c_char) -> FastenErrorCode {
    let r = guarded(|| {
        lookup(id)?.wake();
        Ok(())
    });
    finish(r, out_err, |()| ())
}

/// Settle an insert token. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_queue_settle(
    id: u64,
    token: u64,
    result_json: *const c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let q = lookup(id)?;
        let (outcome, text) = match read_req(result_json) {
            Ok(j) => (serde_json::from_str::<Settle>(j).map_err(Error::from), Some(j)),
            Err(e) => (Err(e), None),
        };
        match outcome {
            Ok(outcome) => q.settle(token, outcome),
            Err(e) => {
                q.settle(token, Settle::unreadable(text))?;
                Err(e)
            }
        }
    });
    finish(r, out_err, |()| ())
}

/// Wait for queued rows. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_queue_flush(
    id: u64,
    timeout_ms: u64,
    out_fully_drained: *mut c_int,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let timeout = if timeout_ms == 0 { MAX_WAIT } else { millis(timeout_ms) };
        Ok(lookup(id)?.flush(timeout))
    });
    finish(r, out_err, |drained| {
        if !out_fully_drained.is_null() {
            *out_fully_drained = c_int::from(drained);
        }
    })
}

/// Queue stats. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_queue_stats_json(
    id: u64,
    out_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        if out_json.is_null() {
            return Err(Error::NullArg);
        }
        lookup(id)?.stats_json()
    });
    finish(r, out_err, |json| set_error(out_json, &json))
}

/// Close a queue within a deadline. See `fasten_core.h`.
#[no_mangle]
pub unsafe extern "C" fn fasten_queue_close(
    id: u64,
    timeout_ms: u64,
    out_report_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let report = lookup(id)?.close(millis(timeout_ms));
        Ok(serde_json::to_string(&report)?)
    });
    finish(r, out_err, |json| set_error(out_report_json, &json))
}
