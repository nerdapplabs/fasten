//! PostgreSQL store for the api or sys stream, on fasten-core's.
//! Enable with: fasten-sdk = { features = ["store-postgres"] }

use crate::core_stream::{core_stream_store, CoreStream, OffTokio};
use crate::pg_runtime::off_runtime;
use crate::Error;

type Core = fasten_core::store::stream_postgres::PostgresStreamStore;

/// One stream's table in Postgres, the same table the Python, Go and JS
/// Postgres stream stores use (spec persistent-streams.md §2), so any SDK
/// reads and appends to what another wrote.
///
/// The store holds up to four connections, opened as calls overlap. A
/// connection found closed is opened again before the next call, and before
/// an insert or purge one the server ended while idle is too. A read that
/// loses its connection (by the rule of [`crate::PostgresStore`]: a socket
/// error, a closed client, or SQLSTATE class 08 or 57 other than 57014) runs
/// once more on a new one. An insert or purge is never run again, since it
/// may have committed: the call fails, and the stream counts a failed
/// write.
///
/// ```no_run
/// use std::sync::Arc;
/// use fasten::{Config, PostgresStreamStore};
///
/// let dsn = "host=localhost user=app dbname=logs";
/// let api = PostgresStreamStore::new(dsn, "api_log", fasten::StreamKind::Api).expect("connect");
/// let syslog = PostgresStreamStore::new(dsn, "syslog", fasten::StreamKind::Sys).expect("connect");
/// fasten::init(Config {
///     service_id: "my-service".into(),
///     node_id: "node-1".into(),
///     api_store: Some(Arc::new(api)),
///     syslog_store: Some(Arc::new(syslog)),
///     ..Default::default()
/// }).expect("init");
/// ```
pub struct PostgresStreamStore {
    inner: CoreStream<Core, OffTokio>,
    table: String,
}

impl std::fmt::Debug for PostgresStreamStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresStreamStore").field("table", &self.table).finish_non_exhaustive()
    }
}

impl PostgresStreamStore {
    /// Connect to `dsn` and create the schema, table and indexes if absent.
    /// `table` may be schema-qualified (`"logs.syslog"`); it is required, so
    /// api rows cannot land in the syslog table. Use `"api_log"` or
    /// `"syslog"` to share tables with the other SDKs. `stream` decides the
    /// columns: a sys table has no `method`, `path` or `status`, and a read
    /// filtering on one fails. `sslmode` is handled as in
    /// [`crate::PostgresStore`].
    pub fn new(dsn: &str, table: &str, stream: crate::StreamKind) -> Result<Self, Error> {
        if table.is_empty() {
            return Err(Error::InvalidConfig(
                "fasten PostgresStreamStore: table name is required (no default: pass \"api_log\" or \"syslog\")".into(),
            ));
        }
        let inner = off_runtime(|| Core::connect(dsn, table, stream)).map_err(|e| match e {
            fasten_core::Error::InvalidTableName(_) => Error::InvalidConfig(format!(
                "fasten PostgresStreamStore: table name {table:?} is not a valid SQL identifier. Use only letters, digits, underscores, and an optional 'schema.' prefix."
            )),
            e => Error::StreamStore(e.to_string()),
        })?;
        Ok(Self { inner: CoreStream::new(inner), table: table.to_string() })
    }
}

core_stream_store!(PostgresStreamStore);
