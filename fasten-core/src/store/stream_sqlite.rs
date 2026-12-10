//! `SQLite` store for the api or sys stream: the same table as the Python, Go
//! and JS `SQLite` stream stores (spec persistent-streams.md §2).

use std::sync::Mutex;

use rusqlite::types::ToSqlOutput;
use rusqlite::Connection;

use super::stream::{
    count_sql, ddl, insert_sql, lifted_values, purge_sql, search_sql, select_sql, StreamFilter, StreamParam,
    StreamPayload, StreamStore,
};
use crate::error::Error;

/// One stream's table in a `SQLite` file.
///
/// A file database opened with `wal` uses WAL with `synchronous=NORMAL`, so a
/// commit is a WAL append without an fsync. A writer waits up to 5 s for another
/// connection's write lock.
pub struct SqliteStreamStore {
    conn: Mutex<Connection>,
    table: String,
    insert_sql: String,
    readonly: bool,
}

impl std::fmt::Debug for SqliteStreamStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStreamStore").field("table", &self.table).finish_non_exhaustive()
    }
}

impl rusqlite::ToSql for StreamParam {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        match self {
            StreamParam::Text(s) => s.to_sql(),
            StreamParam::Int(n) => n.to_sql(),
        }
    }
}

impl SqliteStreamStore {
    /// Open the database at `path` (a file path, a `file:` URI or
    /// `":memory:"`) and create the table and its indexes if absent. A new
    /// file is created owner-only on Unix. `table` must match
    /// `^[A-Za-z_][A-Za-z0-9_]*$`: `SQLite` takes no schema here.
    pub fn open(path: &str, table: &str, wal: bool) -> Result<Self, Error> {
        if table.contains('.') {
            return Err(Error::InvalidTableName(table.to_owned()));
        }
        let ddl = ddl(table, table, false)?;
        super::sqlite::create_owner_only(path);
        let conn = super::sqlite::opened(Connection::open(path))?;
        super::sqlite::register_fold(&conn)?;
        conn.busy_timeout(super::sqlite::BUSY_TIMEOUT)?;
        if wal && path != ":memory:" {
            super::sqlite::enable_wal(&conn)?;
            conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        }
        for stmt in ddl {
            conn.execute_batch(&stmt)?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            table: table.to_owned(),
            insert_sql: insert_sql(table, |n| format!("?{n}"))?,
            readonly: false,
        })
    }

    /// Open an existing stream table read-only: nothing is created or
    /// altered, and inserts and purges are refused. A missing file or table
    /// is an error, and so is a table without the stream columns. Locking,
    /// hot journals and `file:<path>?immutable=1` are as for
    /// [`super::sqlite::SqliteStore::open_readonly`].
    pub fn open_readonly(path: &str, table: &str) -> Result<Self, Error> {
        if table.contains('.') {
            return Err(Error::InvalidTableName(table.to_owned()));
        }
        let insert_sql = insert_sql(table, |n| format!("?{n}"))?;
        let (conn, have) = super::sqlite::open_readonly_table(path, table)?;
        let missing = super::stream::missing_columns(|c| have.iter().any(|h| h.eq_ignore_ascii_case(c)));
        if !missing.is_empty() {
            return Err(Error::Store(format!("{table} is not a log table: no {}", missing.join(", "))));
        }
        Ok(Self { conn: Mutex::new(conn), table: table.to_owned(), insert_sql, readonly: true })
    }

    fn writable(&self) -> Result<(), Error> {
        if self.readonly { Err(super::stream::read_only(&self.table)) } else { Ok(()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn texts(&self, sql: &str, params: &[StreamParam]) -> Result<Vec<String>, Error> {
        let refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        let guard = self.lock();
        let mut stmt = guard.prepare(sql)?;
        let texts = stmt.query_map(refs.as_slice(), |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(texts)
    }
}

impl StreamStore for SqliteStreamStore {
    fn insert(&self, payload: &StreamPayload) -> Result<(), Error> {
        self.writable()?;
        let mut values: Vec<Option<StreamParam>> = lifted_values(payload.row());
        values.push(Some(StreamParam::Text(payload.text().to_owned())));
        let refs: Vec<&dyn rusqlite::ToSql> = values.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        self.lock().prepare_cached(&self.insert_sql)?.execute(refs.as_slice())?;
        Ok(())
    }

    fn payloads(&self, filter: &StreamFilter, limit: u32) -> Result<Vec<String>, Error> {
        let (clause, params) = filter.where_clause(|n| format!("?{n}"));
        self.texts(&select_sql(&self.table, &clause, limit), &params)
    }

    fn count_matching(&self, filter: &StreamFilter) -> Result<u64, Error> {
        let (clause, params) = filter.where_clause(|n| format!("?{n}"));
        let refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        let n: i64 = self.lock().prepare(&count_sql(&self.table, &clause))?.query_row(refs.as_slice(), |r| r.get(0))?;
        Ok(n.unsigned_abs())
    }

    fn search_payloads(&self, q: &str, since: &str, until: Option<&str>, limit: u32) -> Result<Vec<String>, Error> {
        if super::term_matches_nothing(q) {
            return Ok(Vec::new());
        }
        let (sql, params) = search_sql(&self.table, q, since, until, limit, false);
        self.texts(&sql, &params)
    }

    fn purge(&self, before: &str) -> Result<u64, Error> {
        self.writable()?;
        let (sql, cutoff) = purge_sql(&self.table, before, "?1")?;
        Ok(self.lock().execute(&sql, [cutoff])? as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(v: serde_json::Value) -> StreamPayload {
        match v {
            serde_json::Value::Object(m) => StreamPayload::from_row(m),
            _ => unreachable!(),
        }
    }

    #[test]
    fn rows_round_trip_newest_first() {
        let s = SqliteStreamStore::open(":memory:", "syslog", true).unwrap();
        s.insert(&row(json!({"event": "a", "timestamp": "2026-01-01T00:00:00.000000Z", "n": 1}))).unwrap();
        s.insert(&row(json!({"event": "b", "timestamp": "2026-01-02T00:00:00.000000Z", "é": "ü"}))).unwrap();
        let got = s.query(&StreamFilter::default(), 10).unwrap();
        assert_eq!(got[0]["event"], "b");
        assert_eq!(got[1]["n"], 1);
        assert_eq!(s.count_matching(&StreamFilter { event: Some("a".into()), ..Default::default() }).unwrap(), 1);
        assert_eq!(s.search("Ü", "2026", None, 10).unwrap().len(), 1);
        assert_eq!(s.purge("2026-01-02T00:00:00Z").unwrap(), 1);
    }

    #[test]
    fn bad_table_names_are_refused() {
        assert!(SqliteStreamStore::open(":memory:", "a.b", true).is_err());
        assert!(SqliteStreamStore::open(":memory:", "x;drop", true).is_err());
    }

    #[test]
    fn stores_opening_one_new_file_together_all_switch_to_wal() {
        let dir = std::env::temp_dir().join(format!("fasten-wal-race-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for round in 0..10 {
            let path = dir.join(format!("r{round}.db")).to_str().unwrap().to_string();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(30));
            let handles: Vec<_> = (0..30)
                .map(|i| {
                    let (path, barrier) = (path.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        if i % 2 == 0 {
                            SqliteStreamStore::open(&path, "api_log", true).map(drop)
                        } else {
                            crate::store::sqlite::SqliteStore::open(&path, "audit_log", true).map(drop)
                        }
                    })
                })
                .collect();
            let failed: Vec<String> =
                handles.into_iter().filter_map(|h| h.join().unwrap().err()).map(|e| e.to_string()).collect();
            assert!(failed.is_empty(), "round {round}: {} of 30 opens failed: {:?}", failed.len(), failed);
            let mode: String =
                Connection::open(&path).unwrap().query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
            assert_eq!(mode, "wal");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Python's SQLite stream DDL (python/fasten/store/stream.py); Go's has
    // the same columns and index names.
    #[test]
    fn reads_and_appends_to_a_table_python_created() {
        let path = std::env::temp_dir().join(format!("fasten-py-stream-{}.db", std::process::id()));
        let path = path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&path);
        let c = Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE IF NOT EXISTS syslog (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT, timestamp TEXT, level TEXT,
                service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS idx_syslog_req ON syslog(request_id);
             CREATE INDEX IF NOT EXISTS idx_syslog_ts  ON syslog(timestamp);
             INSERT INTO syslog (request_id, timestamp, level, service_id, event, payload)
               VALUES ('r-py', '2026-01-01T00:00:00.000000Z', 'info', 'py', 'started', '{\"request_id\": \"r-py\", \"event\": \"started\", \"n\": 1.0}');",
        )
        .unwrap();
        drop(c);
        let s = SqliteStreamStore::open(&path, "syslog", true).unwrap();
        s.insert(&row(json!({"request_id": "r-rust", "event": "started"}))).unwrap();
        let f = StreamFilter { event: Some("started".into()), ..Default::default() };
        let got = s.query(&f, 10).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["request_id"], "r-rust");
        assert_eq!(got[1]["n"], 1.0);
        let _ = std::fs::remove_file(&path);
    }
}
