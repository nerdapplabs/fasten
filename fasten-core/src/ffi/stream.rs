//! C ABI for the api and sys stream stores.

use std::os::raw::c_char;
use std::panic;


use super::util::{read_opt, read_req, set_error};
use super::{enter, guarded, open_into, open_options, Gate, Gated};
use crate::error::{Error, FastenErrorCode};
use crate::store::stream::{Stream, StreamFilter, StreamPayload, StreamStore};

/// A stream store behind `FastenStreamStore*`.
pub struct FastenStreamHandle {
    store: Box<dyn StreamStore>,
    gate: Gate,
}

impl Gated for FastenStreamHandle {
    fn gate(&self) -> &Gate {
        &self.gate
    }
}

unsafe fn finish<T>(r: Result<T, (FastenErrorCode, String)>, out: impl FnOnce(T), out_err: *mut *mut c_char) -> FastenErrorCode {
    match r {
        Ok(v) => {
            out(v);
            FastenErrorCode::Ok
        }
        Err((code, msg)) => {
            set_error(out_err, &msg);
            code
        }
    }
}

/// A JSON array of the stored payloads, each as stored. A payload that is
/// not a JSON object comes back under the key `payload`, as a decoded read
/// gives it; one that is not JSON at all is an error.
fn payload_array(texts: &[String]) -> Result<String, Error> {
    let mut out = String::from("[");
    for (i, t) in texts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let t = t.trim();
        serde_json::from_str::<serde::de::IgnoredAny>(t)?;
        if t.starts_with('{') {
            out.push_str(t);
        } else {
            out.push_str("{\"payload\":");
            out.push_str(t);
            out.push('}');
        }
    }
    out.push(']');
    Ok(out)
}

fn read_filter(json: Option<&str>) -> Result<StreamFilter, Error> {
    Ok(match json {
        Some(j) => serde_json::from_str(j)?,
        None => StreamFilter::default(),
    })
}

/// Open a stream table, creating it and its indexes if absent, and set
/// `out_store` to its handle.
///
/// `backend` is `"sqlite"` or `"postgres"`; `connstr` a file path or DSN;
/// `table` a name (`SQLite`) or a name or `schema.name` (Postgres);
/// `stream` is `"api"` or `"sys"`, which decides the table's columns.
/// `options_json` is NULL or an object: `{"wal": false}` turns `SQLite`'s WAL
/// off.
#[no_mangle]
pub unsafe extern "C" fn fasten_stream_open(
    backend: *const c_char,
    connstr: *const c_char,
    table: *const c_char,
    stream: *const c_char,
    options_json: *const c_char,
    out_store: *mut *mut FastenStreamHandle,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    open_into(out_store, out_err, || {
        let backend = read_req(backend)?;
        let connstr = read_req(connstr)?;
        let table = read_req(table)?;
        let stream = Stream::parse(read_req(stream)?)?;
        let options = open_options(options_json)?;
        // Built without a backend, every name is unknown.
        #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
        let _ = (connstr, table, stream, options);
        let store: Box<dyn StreamStore> = match backend {
            #[cfg(feature = "sqlite")]
            "sqlite" => Ok(Box::new(crate::store::stream_sqlite::SqliteStreamStore::open(
                connstr,
                table,
                stream,
                options.wal.unwrap_or(true),
            )?) as Box<dyn StreamStore>),
            #[cfg(feature = "postgres")]
            "postgres" => {
                let size = options.pool_size()?;
                Ok(Box::new(crate::store::stream_postgres::PostgresStreamStore::connect_pooled(connstr, table, stream, size)?)
                    as Box<dyn StreamStore>)
            }
            other => Err(Error::UnknownBackend(other.to_owned())),
        }?;
        Ok(Box::into_raw(Box::new(FastenStreamHandle { store, gate: Gate::default() })))
    })
}

/// Open an existing table of `stream` read-only and set `out_store` to its
/// handle: nothing is created or altered, and inserts and purges are
/// refused. A missing table is an error.
#[no_mangle]
pub unsafe extern "C" fn fasten_stream_open_readonly(
    backend: *const c_char,
    connstr: *const c_char,
    table: *const c_char,
    stream: *const c_char,
    out_store: *mut *mut FastenStreamHandle,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    open_into(out_store, out_err, || {
        let backend = read_req(backend)?;
        let connstr = read_req(connstr)?;
        let table = read_req(table)?;
        let stream = Stream::parse(read_req(stream)?)?;
        #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
        let _ = (connstr, table, stream);
        let store: Box<dyn StreamStore> = match backend {
            #[cfg(feature = "sqlite")]
            "sqlite" => Ok(Box::new(crate::store::stream_sqlite::SqliteStreamStore::open_readonly(connstr, table, stream)?)
                as Box<dyn StreamStore>),
            #[cfg(feature = "postgres")]
            "postgres" => Ok(Box::new(crate::store::stream_postgres::PostgresStreamStore::connect_readonly(connstr, table, stream)?)
                as Box<dyn StreamStore>),
            other => Err(Error::UnknownBackend(other.to_owned())),
        }?;
        Ok(Box::into_raw(Box::new(FastenStreamHandle { store, gate: Gate::default() })))
    })
}

/// Close a stream store. New calls are refused from here on; close waits for
/// calls already running on other threads, then frees the handle. Safe with
/// NULL.
#[no_mangle]
pub unsafe extern "C" fn fasten_stream_close(handle: *mut FastenStreamHandle) {
    if handle.is_null() {
        return;
    }
    let closed = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        let h = &*handle;
        let Some(closing) = h.gate.start_close() else { return };
        closing.wait_idle();
        drop(Box::from_raw(handle));
    }));
    if closed.is_err() {
        eprintln!("fasten-core: internal panic in fasten_stream_close; the store was not released");
    }
}

/// Store one row. `row_json` must be a JSON object; it is stored as given,
/// as the row's payload, and its lifted fields fill their columns.
#[no_mangle]
pub unsafe extern "C" fn fasten_stream_insert(
    handle: *mut FastenStreamHandle,
    row_json: *const c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        h.store.insert(&StreamPayload::parse(read_req(row_json)?)?)
    });
    finish(r, |()| {}, out_err)
}

/// Up to `limit` rows matching `filter_json` (NULL for all), newest first; 0
/// means no limit. Filter keys: `level`, `request_id`, `service_id`,
/// `event`, `method`, `path`, `tenant_id` (exact text), `status` (an
/// integer), `since`
/// and `until` (timestamp text, inclusive); an empty string is no filter
/// and any other key is an error, as is `method`, `path` or `status` on a
/// sys table. `out_rows_json` is set to a JSON array of
/// the rows as stored.
#[no_mangle]
pub unsafe extern "C" fn fasten_stream_query(
    handle: *mut FastenStreamHandle,
    filter_json: *const c_char,
    limit: u32,
    out_rows_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        if out_rows_json.is_null() {
            return Err(Error::NullArg);
        }
        let filter = read_filter(read_opt(filter_json)?)?;
        payload_array(&h.store.payloads(&filter, limit)?)
    });
    finish(r, |json| set_error(out_rows_json, &json), out_err)
}

/// How many rows match `filter_json` (as for `fasten_stream_query`).
#[no_mangle]
pub unsafe extern "C" fn fasten_stream_count(
    handle: *mut FastenStreamHandle,
    filter_json: *const c_char,
    out_count: *mut u64,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        if out_count.is_null() {
            return Err(Error::NullArg);
        }
        let filter = read_filter(read_opt(filter_json)?)?;
        h.store.count_matching(&filter)
    });
    finish(r, |n| *out_count = n, out_err)
}

/// Rows whose payload holds `q`, ignoring case, with a timestamp at or
/// after `since` and, unless `until` is NULL or empty, at or before it;
/// newest first, at most `limit` (0 for all). `%`, `_` and `\` in `q` match
/// literally.
#[no_mangle]
pub unsafe extern "C" fn fasten_stream_search(
    handle: *mut FastenStreamHandle,
    q: *const c_char,
    since: *const c_char,
    until: *const c_char,
    limit: u32,
    out_rows_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        if out_rows_json.is_null() {
            return Err(Error::NullArg);
        }
        let (q, since, until) = (read_req(q)?, read_req(since)?, read_opt(until)?);
        payload_array(&h.store.search_payloads(q, since, until, limit)?)
    });
    finish(r, |json| set_error(out_rows_json, &json), out_err)
}

/// The terms of `fasten_stream_search_json`.
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct StreamSearch {
    q: String,
    since: String,
    until: Option<String>,
    limit: u32,
}

/// `fasten_stream_search` with its terms as a JSON object: `q`, `since`,
/// `until` and `limit`, each optional. A JSON string can hold a NUL, which a
/// C string cannot.
#[no_mangle]
pub unsafe extern "C" fn fasten_stream_search_json(
    handle: *mut FastenStreamHandle,
    search_json: *const c_char,
    out_rows_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        if out_rows_json.is_null() {
            return Err(Error::NullArg);
        }
        let s: StreamSearch = serde_json::from_str(read_req(search_json)?)?;
        payload_array(&h.store.search_payloads(&s.q, &s.since, s.until.as_deref(), s.limit)?)
    });
    finish(r, |json| set_error(out_rows_json, &json), out_err)
}

/// Delete rows with a timestamp before `before` (an RFC 3339 timestamp or a
/// date) and set `out_deleted` to how many. Rows without a timestamp are
/// kept.
#[no_mangle]
pub unsafe extern "C" fn fasten_stream_purge(
    handle: *mut FastenStreamHandle,
    before: *const c_char,
    out_deleted: *mut u64,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        let h = enter(handle)?;
        if out_deleted.is_null() {
            return Err(Error::NullArg);
        }
        h.store.purge(read_req(before)?)
    });
    finish(r, |n| *out_deleted = n, out_err)
}

/// Upgrade `table`, a table of `stream` created before `tenant_id`, on a
/// connection of its own: add the column, fill it from each row's payload,
/// build its index, and set `out_summary_json` to
/// `{"filled": n, "skipped": n, "index_built": bool}`. `backend`,
/// `connstr`, `table` and `stream` are as for `fasten_stream_open`; a
/// missing table or file is an error and nothing is created. Blocks until
/// done; safe to run again.
#[no_mangle]
pub unsafe extern "C" fn fasten_stream_upgrade(
    backend: *const c_char,
    connstr: *const c_char,
    table: *const c_char,
    stream: *const c_char,
    out_summary_json: *mut *mut c_char,
    out_err: *mut *mut c_char,
) -> FastenErrorCode {
    let r = guarded(|| {
        if out_summary_json.is_null() {
            return Err(Error::NullArg);
        }
        let stream = Stream::parse(read_req(stream)?)?;
        let done = crate::store::stream::upgrade_tenant_column(read_req(backend)?, read_req(connstr)?, read_req(table)?, stream)?;
        Ok(serde_json::to_string(&done)?)
    });
    finish(r, |json| set_error(out_summary_json, &json), out_err)
}

#[cfg(test)]
mod tests {
    use super::payload_array;

    #[test]
    fn payloads_pass_through_as_stored() {
        let texts = vec![
            r#"{"n": 123456789012345678901234567890, "f": 1.0, "é": "ü"}"#.to_string(),
            "[1]".to_string(),
        ];
        assert_eq!(
            payload_array(&texts).unwrap(),
            r#"[{"n": 123456789012345678901234567890, "f": 1.0, "é": "ü"},{"payload":[1]}]"#
        );
        assert!(payload_array(&["{not json".to_string()]).is_err());
        assert_eq!(payload_array(&[]).unwrap(), "[]");
    }
}
