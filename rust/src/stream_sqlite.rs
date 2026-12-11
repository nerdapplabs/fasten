//! SQLite store for the api or sys stream, on fasten-core's.
//! Enable with: fasten-sdk = { features = ["store-sqlite"] }

use crate::core_stream::{core_stream_store, CoreStream, Here};
use crate::Error;

/// One stream's table in a SQLite file, the same table the Python, Go and
/// JS SQLite stream stores use (spec persistent-streams.md §2).
///
/// A file database uses WAL with `synchronous=NORMAL`, so a commit does not
/// fsync, and a writer waits up to 5 s for another connection's write lock.
///
/// ```no_run
/// use std::sync::Arc;
/// use fasten::{Config, SqliteStreamStore};
///
/// let syslog = SqliteStreamStore::open("streams.db", "syslog", fasten::StreamKind::Sys).expect("open");
/// fasten::init(Config {
///     service_id: "my-service".into(),
///     node_id: "node-1".into(),
///     syslog_store: Some(Arc::new(syslog)),
///     ..Default::default()
/// }).expect("init");
/// ```
pub struct SqliteStreamStore {
    inner: CoreStream<fasten_core::store::stream_sqlite::SqliteStreamStore, Here>,
}

impl std::fmt::Debug for SqliteStreamStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStreamStore").finish_non_exhaustive()
    }
}

impl SqliteStreamStore {
    /// Open the database at `path` (a file path or `":memory:"`) with WAL,
    /// creating the file (owner-only on Unix), the table and its indexes if
    /// absent. `table` must match `^[A-Za-z_][A-Za-z0-9_]*$`; use
    /// `"api_log"` or `"syslog"` to share tables with the other SDKs.
    /// `stream` decides the columns: a sys table has no `method`, `path` or
    /// `status`, and a read filtering on one fails.
    pub fn open(path: &str, table: &str, stream: crate::StreamKind) -> Result<Self, Error> {
        Self::open_with(path, table, stream, true)
    }

    /// [`SqliteStreamStore::open`], with WAL on or off.
    pub fn open_with(path: &str, table: &str, stream: crate::StreamKind, wal: bool) -> Result<Self, Error> {
        let inner = fasten_core::store::stream_sqlite::SqliteStreamStore::open(path, table, stream, wal).map_err(|e| match e {
            fasten_core::Error::InvalidTableName(t) => Error::InvalidConfig(format!(
                "fasten SqliteStreamStore: table name {t:?} is not a valid SQL identifier. Use only letters, digits, and underscores."
            )),
            e => Error::StreamStore(e.to_string()),
        })?;
        Ok(Self { inner: CoreStream::new(inner) })
    }
}

core_stream_store!(SqliteStreamStore);
