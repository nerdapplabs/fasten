//! `SQLite` store for the api or sys stream: the same table as the Python, Go
//! and JS `SQLite` stream stores (spec persistent-streams.md §2).

use std::sync::Mutex;

use rusqlite::types::ToSqlOutput;
use rusqlite::Connection;

use super::stream::{
    add_columns_sql, check_filter, count_sql, ddl, insert_sql, lifted_values, present, purge_sql, search_sql,
    select_sql, Stream, StreamFilter, StreamParam, StreamPayload, StreamStore,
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
    stream: Stream,
    /// The lifted columns the table has, which a read may filter on.
    lifted: Vec<&'static str>,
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
    /// `":memory:"`) and create `stream`'s table and its indexes if absent,
    /// adding a column or index a table created before it lacks. While the
    /// table has no `tenant_id` index, its `tenant_id` is filled from each
    /// row's payload in batches that each commit, so other connections read
    /// and write the table between them, and then the index is built. A new
    /// file is created
    /// owner-only on Unix. `table` must match `^[A-Za-z_][A-Za-z0-9_]*$`:
    /// `SQLite` takes no schema here.
    pub fn open(path: &str, table: &str, stream: Stream, wal: bool) -> Result<Self, Error> {
        if table.contains('.') {
            return Err(Error::InvalidTableName(table.to_owned()));
        }
        let ddl = ddl(stream, table, table, false)?;
        super::sqlite::create_owner_only(path);
        let mut conn = super::sqlite::opened(Connection::open(path))?;
        super::sqlite::register_fold(&conn)?;
        conn.busy_timeout(super::sqlite::BUSY_TIMEOUT)?;
        if wal && path != ":memory:" {
            super::sqlite::enable_wal(&conn)?;
            conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        }
        let Some((create, indexes)) = ddl.split_first() else {
            return Err(Error::Store("no CREATE TABLE for the stream table".into()));
        };
        conn.execute_batch(create)?;
        if !add_columns_sql(stream, table, false, has_column(&conn, table)?).is_empty() {
            // IMMEDIATE takes the write lock first, so openers upgrading the
            // table together add each column once.
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let has = has_column(&tx, table)?;
            for stmt in add_columns_sql(stream, table, false, &has) {
                tx.execute_batch(&stmt)?;
            }
            tx.commit()?;
        }
        // The index is built once the fill is done, so a fill an earlier
        // open left unfinished resumes until then.
        let tenant_indexes: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1 COLLATE NOCASE",
            [super::object_name("idx", table, "tnt", false)],
            |r| r.get(0),
        )?;
        if tenant_indexes == 0 {
            fill_tenant_id(&conn, table)?;
        }
        for stmt in indexes {
            conn.execute_batch(stmt)?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            table: table.to_owned(),
            stream,
            lifted: stream.lifted().collect(),
            insert_sql: insert_sql(stream, table, |n| format!("?{n}"))?,
            readonly: false,
        })
    }

    /// Open an existing table of `stream` read-only: nothing is created or
    /// altered, and inserts and purges are refused. A missing file or table
    /// is an error, and so is a table without the stream's columns. Locking,
    /// hot journals and `file:<path>?immutable=1` are as for
    /// [`super::sqlite::SqliteStore::open_readonly`].
    pub fn open_readonly(path: &str, table: &str, stream: Stream) -> Result<Self, Error> {
        if table.contains('.') {
            return Err(Error::InvalidTableName(table.to_owned()));
        }
        let insert_sql = insert_sql(stream, table, |n| format!("?{n}"))?;
        let (conn, have) = super::sqlite::open_readonly_table(path, table)?;
        let has = |c: &str| have.iter().any(|h| h.eq_ignore_ascii_case(c));
        let missing = super::stream::missing_columns(stream, false, has);
        if !missing.is_empty() {
            return Err(Error::Store(format!("{table} is not a log table: no {}", missing.join(", "))));
        }
        let lifted = present(stream, has);
        Ok(Self { conn: Mutex::new(conn), table: table.to_owned(), stream, lifted, insert_sql, readonly: true })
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

/// Copy each row's `tenant_id` from its payload, a string, into the column.
/// Each batch takes the next 1000 rows by `seq` and commits on its own.
fn fill_tenant_id(conn: &Connection, table: &str) -> Result<(), Error> {
    let last: Option<i64> = conn.query_row(&format!("SELECT max(seq) FROM {table}"), [], |r| r.get(0))?;
    let Some(last) = last else { return Ok(()) };
    let mut window = conn.prepare(&format!(
        "SELECT max(seq) FROM (SELECT seq FROM {table} WHERE seq > ?1 ORDER BY seq LIMIT 1000)"
    ))?;
    let mut update = conn.prepare(&format!(
        "UPDATE {table} SET tenant_id = json_extract(payload, '$.tenant_id') \
         WHERE seq > ?1 AND seq <= ?2 AND tenant_id IS NULL \
         AND json_valid(payload) AND json_type(payload, '$.tenant_id') = 'text'"
    ))?;
    let mut after = i64::MIN;
    while after < last {
        let Some(end) = window.query_row([after], |r| r.get::<_, Option<i64>>(0))? else { break };
        update.execute([after, end.min(last)])?;
        after = end;
    }
    Ok(())
}

/// Whether the table has a column, by name, ignoring case.
fn has_column(conn: &Connection, table: &str) -> Result<impl Fn(&str) -> bool, Error> {
    let have = super::sqlite::SqliteStore::table_columns(conn, table)?;
    Ok(move |c: &str| have.iter().any(|h| h.eq_ignore_ascii_case(c)))
}

impl StreamStore for SqliteStreamStore {
    fn insert(&self, payload: &StreamPayload) -> Result<(), Error> {
        self.writable()?;
        let mut values: Vec<Option<StreamParam>> = lifted_values(self.stream, payload.row());
        values.push(Some(StreamParam::Text(payload.text().to_owned())));
        let refs: Vec<&dyn rusqlite::ToSql> = values.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        self.lock().prepare_cached(&self.insert_sql)?.execute(refs.as_slice())?;
        Ok(())
    }

    fn payloads(&self, filter: &StreamFilter, limit: u32) -> Result<Vec<String>, Error> {
        check_filter(&self.lifted, &self.table, filter)?;
        let (clause, params) = filter.where_clause(|n| format!("?{n}"));
        self.texts(&select_sql(&self.table, &clause, limit), &params)
    }

    fn count_matching(&self, filter: &StreamFilter) -> Result<u64, Error> {
        check_filter(&self.lifted, &self.table, filter)?;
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
        let s = SqliteStreamStore::open(":memory:", "syslog", Stream::Sys, true).unwrap();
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
    fn a_new_syslog_table_has_no_api_columns() {
        let s = SqliteStreamStore::open(":memory:", "syslog", Stream::Sys, true).unwrap();
        let cols: Vec<String> = s
            .lock()
            .prepare("SELECT name FROM pragma_table_info('syslog')")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(cols, ["seq", "request_id", "timestamp", "level", "service_id", "event", "tenant_id", "payload"]);
        s.insert(&row(json!({"event": "e", "method": "GET", "status": 200}))).unwrap();
        assert_eq!(s.query(&StreamFilter::default(), 1).unwrap()[0]["status"], 200);
        let f = StreamFilter { method: Some("GET".into()), ..Default::default() };
        assert!(matches!(s.query(&f, 1), Err(Error::BadFilter(_))));
        assert!(matches!(s.count_matching(&f), Err(Error::BadFilter(_))));
    }

    /// The api table as a store before `tenant_id` created it.
    const OLD_API: &str = "CREATE TABLE api_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT, timestamp TEXT,
        level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL);";

    /// A table created without `tenant_id` gains it, filled from each row's
    /// payload, and its index, on a writable open; a read-only open of one
    /// without it refuses a tenant filter.
    #[test]
    fn an_old_table_gains_tenant_id_and_a_tenant_read_uses_it() {
        let path = std::env::temp_dir().join(format!("fasten-tenant-{}.db", std::process::id()));
        let path = path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&path);
        Connection::open(&path)
            .unwrap()
            .execute_batch(&format!(
                "{OLD_API}
                 INSERT INTO api_log (request_id, payload) VALUES ('old', '{{\"request_id\": \"old\", \"tenant_id\": \"t1\"}}');
                 INSERT INTO api_log (request_id, payload) VALUES ('bad', 'not json \"tenant_id\"');
                 INSERT INTO api_log (request_id, payload) VALUES ('num', '{{\"tenant_id\": 1}}');"
            ))
            .unwrap();
        let ro = SqliteStreamStore::open_readonly(&path, "api_log", Stream::Api).unwrap();
        let t1 = StreamFilter { tenant_id: Some("t1".into()), ..Default::default() };
        assert!(matches!(ro.count_matching(&t1), Err(Error::BadFilter(m)) if m == "api_log has no tenant_id column to filter on"));
        drop(ro);
        let s = SqliteStreamStore::open(&path, "api_log", Stream::Api, true).unwrap();
        s.insert(&row(json!({"request_id": "a", "tenant_id": "t1"}))).unwrap();
        s.insert(&row(json!({"request_id": "b", "tenant_id": "t2"}))).unwrap();
        let got: Vec<String> =
            s.query(&t1, 10).unwrap().iter().map(|r| r["request_id"].as_str().unwrap().to_owned()).collect();
        assert_eq!(got, ["a", "old"]);
        assert_eq!(s.count_matching(&t1).unwrap(), 2);
        let c = Connection::open(&path).unwrap();
        let tenant: Option<String> =
            c.query_row("SELECT tenant_id FROM api_log WHERE request_id = 'b'", [], |r| r.get(0)).unwrap();
        assert_eq!(tenant.as_deref(), Some("t2"));
        let unset: i64 = c.query_row("SELECT COUNT(*) FROM api_log WHERE tenant_id IS NULL", [], |r| r.get(0)).unwrap();
        assert_eq!(unset, 2, "a payload that is not JSON, or whose tenant_id is no string, leaves it NULL");
        let plan: String = c
            .query_row("EXPLAIN QUERY PLAN SELECT payload FROM api_log WHERE tenant_id = 't1'", [], |r| r.get(3))
            .unwrap();
        assert!(plan.contains("idx_api_log_tnt"), "{plan}");
        let _ = std::fs::remove_file(&path);
    }

    /// While an open fills `tenant_id` on a large table, another connection
    /// that waits at most 300 ms for the write lock reads and writes it, and
    /// every row whose payload holds a tenant ends up with it.
    #[test]
    fn the_tenant_fill_leaves_the_table_readable_and_writable() {
        let path = std::env::temp_dir().join(format!("fasten-fill-live-{}.db", std::process::id()));
        let path = path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&path);
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "PRAGMA journal_mode=WAL; {OLD_API}
             WITH RECURSIVE g(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM g WHERE n < 1000000)
             INSERT INTO api_log (request_id, payload)
               SELECT 'r' || n, '{{\"request_id\": \"r' || n || '\", \"tenant_id\": \"t' || (n % 4) || '\"}}' FROM g;"
        ))
        .unwrap();
        for stmt in ddl(Stream::Api, "api_log", "api_log", false).unwrap().iter().skip(1) {
            if !stmt.contains("(tenant_id)") {
                c.execute_batch(stmt).unwrap();
            }
        }
        c.busy_timeout(std::time::Duration::from_millis(300)).unwrap();
        let opener = {
            let path = path.clone();
            std::thread::spawn(move || SqliteStreamStore::open(&path, "api_log", Stream::Api, true).map(drop))
        };
        // Until most rows are filled: the tenant index is built after the
        // fill, holding the write lock as any index build does.
        let mut during = 0;
        loop {
            c.execute("INSERT INTO api_log (request_id, payload) VALUES ('live', '{}')", []).unwrap();
            c.query_row("SELECT COUNT(*) FROM api_log WHERE seq <= 100", [], |r| r.get::<_, i64>(0)).unwrap();
            let column: i64 = c
                .query_row("SELECT COUNT(*) FROM pragma_table_info('api_log') WHERE name = 'tenant_id'", [], |r| r.get(0))
                .unwrap();
            if column == 1
                && c.query_row("SELECT COUNT(*) FROM api_log WHERE tenant_id IS NULL", [], |r| r.get::<_, i64>(0)).unwrap()
                    < 100_000
            {
                break;
            }
            during += 1;
        }
        opener.join().unwrap().unwrap();
        assert!(during > 0);
        let n: i64 = c.query_row("SELECT COUNT(*) FROM api_log WHERE tenant_id = 't1'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 250_000);
        let _ = std::fs::remove_file(&path);
    }

    /// A table given `tenant_id` by hand, with no tenant index, is filled on
    /// the next writable open, past a payload that is not JSON; one with the
    /// index is not filled again.
    #[test]
    fn a_column_added_by_hand_is_filled_on_the_next_open() {
        let path = std::env::temp_dir().join(format!("fasten-by-hand-{}.db", std::process::id()));
        let path = path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&path);
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "{OLD_API}
             INSERT INTO api_log (request_id, payload) VALUES ('bad', 'not json \"tenant_id\"');
             INSERT INTO api_log (request_id, payload) VALUES ('nul', '{{\"tenant_id\": \"t1\", \"x\": \"\\u0000\"}}');
             INSERT INTO api_log (request_id, payload) VALUES ('t2', '{{\"tenant_id\": \"t2\"}}');
             ALTER TABLE api_log ADD COLUMN tenant_id TEXT;"
        ))
        .unwrap();
        let tenants = |c: &Connection| -> Vec<(String, String)> {
            c.prepare("SELECT request_id, tenant_id FROM api_log WHERE tenant_id IS NOT NULL ORDER BY seq")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        drop(SqliteStreamStore::open(&path, "api_log", Stream::Api, true).unwrap());
        assert_eq!(tenants(&c), [("nul".to_owned(), "t1".to_owned()), ("t2".to_owned(), "t2".to_owned())]);
        c.execute("INSERT INTO api_log (request_id, payload) VALUES ('later', '{\"tenant_id\": \"t1\"}')", []).unwrap();
        drop(SqliteStreamStore::open(&path, "api_log", Stream::Api, true).unwrap());
        assert_eq!(tenants(&c).len(), 2, "no fill once the tenant index exists");
        let _ = std::fs::remove_file(&path);
    }

    /// Stores opening one old table together each succeed, and the table
    /// gains one `tenant_id`, filled once.
    #[test]
    fn stores_upgrading_one_old_table_together_all_open() {
        let dir = std::env::temp_dir().join(format!("fasten-upgrade-race-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for round in 0..5 {
            let path = dir.join(format!("r{round}.db")).to_str().unwrap().to_string();
            let c = Connection::open(&path).unwrap();
            c.execute_batch(&format!(
                "PRAGMA journal_mode=WAL; {OLD_API}
                 INSERT INTO api_log (request_id, payload) VALUES ('old', '{{\"tenant_id\": \"t1\"}}');"
            ))
            .unwrap();
            drop(c);
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(20));
            let handles: Vec<_> = (0..20)
                .map(|_| {
                    let (path, barrier) = (path.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        SqliteStreamStore::open(&path, "api_log", Stream::Api, true).map(drop)
                    })
                })
                .collect();
            let failed: Vec<String> =
                handles.into_iter().filter_map(|h| h.join().unwrap().err()).map(|e| e.to_string()).collect();
            assert!(failed.is_empty(), "round {round}: {} of 20 opens failed: {:?}", failed.len(), failed);
            let c = Connection::open(&path).unwrap();
            let n: i64 = c
                .query_row("SELECT COUNT(*) FROM pragma_table_info('api_log') WHERE name = 'tenant_id'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 1);
            let t: String = c.query_row("SELECT tenant_id FROM api_log", [], |r| r.get(0)).unwrap();
            assert_eq!(t, "t1");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_table_names_are_refused() {
        assert!(SqliteStreamStore::open(":memory:", "a.b", Stream::Sys, true).is_err());
        assert!(SqliteStreamStore::open(":memory:", "x;drop", Stream::Sys, true).is_err());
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
                            SqliteStreamStore::open(&path, "api_log", Stream::Api, true).map(drop)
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
        let s = SqliteStreamStore::open(&path, "syslog", Stream::Sys, true).unwrap();
        s.insert(&row(json!({"request_id": "r-rust", "event": "started", "status": 200}))).unwrap();
        let f = StreamFilter { event: Some("started".into()), ..Default::default() };
        let got = s.query(&f, 10).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["request_id"], "r-rust");
        assert_eq!(got[0]["status"], 200);
        assert_eq!(got[1]["n"], 1.0);
        // The api columns the table has are left NULL.
        let c = Connection::open(&path).unwrap();
        let status: Option<i64> =
            c.query_row("SELECT status FROM syslog WHERE request_id = 'r-rust'", [], |r| r.get(0)).unwrap();
        assert_eq!(status, None);
        let _ = std::fs::remove_file(&path);
    }
}
