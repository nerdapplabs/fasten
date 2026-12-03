//! PostgreSQL store for the api or sys stream, on fasten-core's.
//! Enable with: fasten-sdk = { features = ["store-postgres"] }

use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use fasten_core::store::stream::StreamStore as _;

use crate::pg_runtime::{off_runtime, OffRuntime};
use crate::streams::{StreamFilter, StreamRow, StreamStore};
use crate::Error;

type Core = fasten_core::store::stream_postgres::PostgresStreamStore;

/// One stream's table in Postgres, the same table the Python, Go and JS
/// Postgres stream stores use (spec persistent-streams.md §2), so any SDK
/// reads and appends to what another wrote.
///
/// The store holds one connection. A connection found closed is opened
/// again before the next call. A read or purge that loses its connection
/// (by the rule of [`crate::PostgresStore`]: a socket error, a closed
/// client, or SQLSTATE class 08 or 57 other than 57014) runs once more on a
/// new one. An INSERT is never run again, since it may have committed: the
/// write fails and the stream counts it.
///
/// ```no_run
/// use std::sync::Arc;
/// use fasten::{Config, PostgresStreamStore};
///
/// let dsn = "host=localhost user=app dbname=logs";
/// let api = PostgresStreamStore::new(dsn, "api_log").expect("connect");
/// let syslog = PostgresStreamStore::new(dsn, "syslog").expect("connect");
/// fasten::init(Config {
///     service_id: "my-service".into(),
///     node_id: "node-1".into(),
///     api_store: Some(Arc::new(api)),
///     syslog_store: Some(Arc::new(syslog)),
///     ..Default::default()
/// }).expect("init");
/// ```
pub struct PostgresStreamStore {
    // Dropped off a tokio runtime thread, where the client panics.
    inner: OffRuntime<Core>,
    table: String,
    write_failures: AtomicU64,
}

impl std::fmt::Debug for PostgresStreamStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresStreamStore").field("table", &self.table).finish_non_exhaustive()
    }
}

fn err(e: fasten_core::Error) -> Error {
    Error::StreamStore(e.to_string())
}

impl PostgresStreamStore {
    /// Connect to `dsn` and create the schema, table and indexes if absent.
    /// `table` may be schema-qualified (`"logs.syslog"`); it is required, so
    /// api rows cannot land in the syslog table. Use `"api_log"` or
    /// `"syslog"` to share tables with the other SDKs. `sslmode` is handled
    /// as in [`crate::PostgresStore`].
    pub fn new(dsn: &str, table: &str) -> Result<Self, Error> {
        if table.is_empty() {
            return Err(Error::InvalidConfig(
                "fasten PostgresStreamStore: table name is required (no default: pass \"api_log\" or \"syslog\")".into(),
            ));
        }
        let inner = off_runtime(|| Core::connect(dsn, table)).map_err(|e| match e {
            fasten_core::Error::InvalidTableName(_) => Error::InvalidConfig(format!(
                "fasten PostgresStreamStore: table name {table:?} is not a valid SQL identifier. Use only letters, digits, underscores, and an optional 'schema.' prefix."
            )),
            e => err(e),
        })?;
        Ok(Self { inner: OffRuntime(Some(inner)), table: table.to_string(), write_failures: AtomicU64::new(0) })
    }

    /// Failed writes that were dropped.
    pub fn write_failures(&self) -> u64 {
        self.write_failures.load(Ordering::Relaxed)
    }
}

impl StreamStore for PostgresStreamStore {
    fn insert(&self, row: &StreamRow) -> Result<(), Error> {
        off_runtime(|| self.inner.insert(row)).map_err(err)
    }

    fn query(&self, filter: &StreamFilter, limit: u32) -> Result<Vec<StreamRow>, Error> {
        off_runtime(|| self.inner.query(filter, limit)).map_err(err)
    }

    fn count_matching(&self, filter: &StreamFilter) -> Result<u64, Error> {
        off_runtime(|| self.inner.count_matching(filter)).map_err(err)
    }

    fn search(&self, q: &str, since: &str, until: Option<&str>, limit: u32) -> Result<Vec<StreamRow>, Error> {
        off_runtime(|| self.inner.search(q, since, until, limit)).map_err(err)
    }

    fn purge(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let cutoff = crate::canonical_ts(&before);
        off_runtime(|| self.inner.purge(&cutoff)).map_err(err)
    }

    fn note_write_failure(&self) {
        self.write_failures.fetch_add(1, Ordering::Relaxed);
    }

    fn degraded(&self) -> bool {
        self.write_failures() > 0
    }
}
