//! `SQLite` store for the api or sys stream: the same table as the Python, Go
//! and JS `SQLite` stream stores (spec persistent-streams.md §2).

use std::sync::Mutex;

use rusqlite::types::ToSqlOutput;
use rusqlite::Connection;

use super::stream::{
    add_columns_sql, check_filter, count_sql, ddl, fill_tenants, insert_sql, lifted_values, present, purge_sql,
    search_sql, select_sql, Stream, StreamFilter, StreamParam, StreamPayload, StreamStore, TenantFill, TenantUpgrade,
    FILL_BATCH,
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
    /// adding a column or index a table created before it lacks, but the
    /// `tenant_id` index, which [`StreamStore::upgrade_tenant_column`]
    /// builds and fills. A new file is created owner-only on Unix. `table`
    /// must match `^[A-Za-z_][A-Za-z0-9_]*$`: `SQLite` takes no schema here.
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
        let existed = table_exists(&conn, table)?;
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
        // CREATE INDEX holds the write lock while it runs, which on a large
        // table would hold off every writer.
        for (stmt, index) in indexes.iter().zip(stream.indexes()) {
            if !(existed && index.columns == "tenant_id") {
                conn.execute_batch(stmt)?;
            }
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

fn table_exists(conn: &Connection, table: &str) -> Result<bool, Error> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1 COLLATE NOCASE",
        [table],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

impl SqliteStreamStore {
    fn upgrade(&self) -> Result<TenantUpgrade, Error> {
        self.writable()?;
        let table = self.table.as_str();
        {
            let mut conn = self.lock();
            if !add_columns_sql(self.stream, table, false, has_column(&conn, table)?).is_empty() {
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                for stmt in add_columns_sql(self.stream, table, false, has_column(&tx, table)?) {
                    tx.execute_batch(&stmt)?;
                }
                tx.commit()?;
            }
        }
        let (filled, skipped) = fill_tenants(&mut SqliteFill { store: self }, table, |_| true)?;
        let name = super::object_name("idx", table, "tnt", false);
        let conn = self.lock();
        let had: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1 COLLATE NOCASE",
            [&name],
            |r| r.get(0),
        )?;
        conn.execute_batch(&format!("CREATE INDEX IF NOT EXISTS {name} ON {table}(tenant_id)"))?;
        Ok(TenantUpgrade { filled, skipped, index_built: had == 0 })
    }
}

/// A table's tenant fill through the store's connection, taken for one
/// statement or batch at a time, so the store's own inserts run between.
struct SqliteFill<'a> {
    store: &'a SqliteStreamStore,
}

impl TenantFill for SqliteFill<'_> {
    fn last_seq(&mut self) -> Result<Option<i64>, Error> {
        let sql = format!("SELECT max(seq) FROM {}", self.store.table);
        Ok(self.store.lock().query_row(&sql, [], |r| r.get(0))?)
    }

    fn window_end(&mut self, after: i64) -> Result<Option<i64>, Error> {
        let sql = format!(
            "SELECT max(seq) FROM (SELECT seq FROM {} WHERE seq > ?1 ORDER BY seq LIMIT {FILL_BATCH})",
            self.store.table
        );
        Ok(self.store.lock().query_row(&sql, [after], |r| r.get(0))?)
    }

    fn unfilled(&mut self, after: i64, end: i64) -> Result<Vec<(i64, String)>, Error> {
        let sql = format!(
            "SELECT seq, payload FROM {} WHERE seq > ?1 AND seq <= ?2 AND tenant_id IS NULL \
             AND instr(payload, '\"tenant_id\"') > 0",
            self.store.table
        );
        let conn = self.store.lock();
        let mut stmt = conn.prepare_cached(&sql)?;
        let rows = stmt.query_map([after, end], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    fn set(&mut self, seqs: &[i64], tenants: &[String]) -> Result<u64, Error> {
        let sql = format!("UPDATE {} SET tenant_id = ?2 WHERE seq = ?1 AND tenant_id IS NULL", self.store.table);
        let mut conn = self.store.lock();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut n = 0;
        {
            let mut stmt = tx.prepare_cached(&sql)?;
            for (seq, tenant) in seqs.iter().zip(tenants) {
                n += stmt.execute(rusqlite::params![seq, tenant])? as u64;
            }
        }
        tx.commit()?;
        Ok(n)
    }
}

/// Whether the table has a column, by name, ignoring case.
fn has_column(conn: &Connection, table: &str) -> Result<impl Fn(&str) -> bool, Error> {
    let have = super::sqlite::SqliteStore::table_columns(conn, table)?;
    Ok(move |c: &str| have.iter().any(|h| h.eq_ignore_ascii_case(c)))
}

impl StreamStore for SqliteStreamStore {
    fn upgrade_tenant_column(&self) -> Result<TenantUpgrade, Error> {
        self.upgrade()
    }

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

    /// A fresh database file path for a test, removed first.
    fn temp_db(name: &str) -> String {
        let path = std::env::temp_dir().join(format!("fasten-{name}-{}.db", std::process::id()));
        let path = path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&path);
        path
    }

    /// The old api table at `path` with every index but the tenant one, in
    /// WAL, and `n` rows whose payloads name tenants t0 to t3.
    fn old_table_with_rows(path: &str, n: i64) -> Connection {
        let c = Connection::open(path).unwrap();
        c.execute_batch(&format!(
            "PRAGMA journal_mode=WAL; {OLD_API}
             WITH RECURSIVE g(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM g WHERE n < {n})
             INSERT INTO api_log (request_id, payload)
               SELECT 'r' || n, '{{\"request_id\": \"r' || n || '\", \"tenant_id\": \"t' || (n % 4) || '\"}}' FROM g;"
        ))
        .unwrap();
        for stmt in ddl(Stream::Api, "api_log", "api_log", false).unwrap().iter().skip(1) {
            if !stmt.contains("(tenant_id)") {
                c.execute_batch(stmt).unwrap();
            }
        }
        c
    }

    fn count(c: &Connection, sql: &str) -> i64 {
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn tenant_index(c: &Connection) -> i64 {
        count(c, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_api_log_tnt'")
    }

    /// A writable open of a table created without `tenant_id` adds the
    /// column and nothing else: no row is filled and no tenant index is
    /// built. A read-only open of one without it refuses a tenant filter.
    #[test]
    fn an_open_adds_tenant_id_and_nothing_else() {
        let path = temp_db("tenant-open");
        let c = old_table_with_rows(&path, 3);
        let ro = SqliteStreamStore::open_readonly(&path, "api_log", Stream::Api).unwrap();
        let t1 = StreamFilter { tenant_id: Some("t1".into()), ..Default::default() };
        assert!(matches!(ro.count_matching(&t1), Err(Error::BadFilter(m))
            if m == "api_log has no tenant_id column to filter on until its tenant upgrade runs"));
        drop(ro);
        let s = SqliteStreamStore::open(&path, "api_log", Stream::Api, true).unwrap();
        s.insert(&row(json!({"request_id": "a", "tenant_id": "t1"}))).unwrap();
        assert_eq!(s.count_matching(&t1).unwrap(), 1);
        assert_eq!(count(&c, "SELECT COUNT(*) FROM api_log WHERE tenant_id IS NULL"), 3);
        assert_eq!(tenant_index(&c), 0);
        let _ = std::fs::remove_file(&path);
    }

    /// The upgrade fills `tenant_id` from each payload that gives a string,
    /// past one that is not JSON, builds the index, and runs again finding
    /// nothing to do. A store opened read-only refuses it.
    #[test]
    fn the_upgrade_fills_tenant_id_and_builds_its_index() {
        let path = temp_db("tenant-upgrade");
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!(
            "{OLD_API}
             INSERT INTO api_log (request_id, payload) VALUES ('old', '{{\"request_id\": \"old\", \"tenant_id\": \"t1\"}}');
             INSERT INTO api_log (request_id, payload) VALUES ('nul', '{{\"tenant_id\": \"t1\", \"x\": \"\\u0000\"}}');
             INSERT INTO api_log (request_id, payload) VALUES ('bad', 'not json \"tenant_id\"');
             INSERT INTO api_log (request_id, payload) VALUES ('num', '{{\"tenant_id\": 1}}');
             INSERT INTO api_log (request_id, payload) VALUES ('none', '{{}}');"
        ))
        .unwrap();
        let s = SqliteStreamStore::open(&path, "api_log", Stream::Api, true).unwrap();
        let ro = SqliteStreamStore::open_readonly(&path, "api_log", Stream::Api).unwrap();
        assert!(ro.upgrade_tenant_column().is_err());
        assert_eq!(s.upgrade_tenant_column().unwrap(), TenantUpgrade { filled: 2, skipped: 2, index_built: true });
        let filled: Vec<String> = c
            .prepare("SELECT request_id FROM api_log WHERE tenant_id = 't1' ORDER BY seq")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(filled, ["old", "nul"]);
        let plan: String = c
            .query_row("EXPLAIN QUERY PLAN SELECT payload FROM api_log WHERE tenant_id = 't1'", [], |r| r.get(3))
            .unwrap();
        assert!(plan.contains("idx_api_log_tnt"), "{plan}");
        assert_eq!(s.upgrade_tenant_column().unwrap(), TenantUpgrade { filled: 0, skipped: 2, index_built: false });
        let _ = std::fs::remove_file(&path);
    }

    /// While the upgrade fills a large table, another connection that waits
    /// at most 300 ms for the write lock reads and writes it, and rows an
    /// older writer stores meanwhile, with `tenant_id` NULL, are filled
    /// before it returns.
    #[test]
    fn the_upgrade_leaves_the_table_writable_and_fills_rows_stored_meanwhile() {
        let path = temp_db("tenant-live");
        let c = old_table_with_rows(&path, 1_000_000);
        let s = SqliteStreamStore::open(&path, "api_log", Stream::Api, true).unwrap();
        c.busy_timeout(std::time::Duration::from_millis(300)).unwrap();
        let upgrade = std::thread::spawn(move || s.upgrade_tenant_column());
        // Until most rows are filled: the tenant index is built after the
        // fill, holding the write lock as any index build does.
        let mut during = 0;
        while count(&c, "SELECT COUNT(*) FROM api_log WHERE tenant_id IS NULL") > 100_000 {
            c.execute("INSERT INTO api_log (request_id, payload) VALUES ('older', '{\"tenant_id\": \"t1\"}')", []).unwrap();
            c.query_row("SELECT COUNT(*) FROM api_log WHERE seq <= 100", [], |r| r.get::<_, i64>(0)).unwrap();
            during += 1;
        }
        let got = upgrade.join().unwrap().unwrap();
        assert!(during > 0);
        let older = count(&c, "SELECT COUNT(*) FROM api_log WHERE request_id = 'older'");
        assert_eq!(count(&c, "SELECT COUNT(*) FROM api_log WHERE tenant_id IS NULL"), 0);
        assert_eq!(got.filled, 1_000_000 + u64::try_from(older).unwrap());
        assert_eq!(count(&c, "SELECT COUNT(*) FROM api_log WHERE tenant_id = 't1'"), 250_000 + older);
        let _ = std::fs::remove_file(&path);
    }

    /// Stores opening one old table together each succeed, and the table
    /// gains one `tenant_id`; two upgrades of it together both succeed and
    /// fill each row once.
    #[test]
    fn stores_upgrading_one_old_table_together_all_succeed() {
        let dir = std::env::temp_dir().join(format!("fasten-upgrade-race-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for round in 0..5 {
            let path = dir.join(format!("r{round}.db")).to_str().unwrap().to_string();
            drop(old_table_with_rows(&path, 5000));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(20));
            let handles: Vec<_> = (0..20)
                .map(|_| {
                    let (path, barrier) = (path.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        SqliteStreamStore::open(&path, "api_log", Stream::Api, true)
                    })
                })
                .collect();
            let (stores, failed): (Vec<_>, Vec<_>) = handles.into_iter().map(|h| h.join().unwrap()).partition(Result::is_ok);
            let failed: Vec<String> = failed.into_iter().filter_map(Result::err).map(|e| e.to_string()).collect();
            assert!(failed.is_empty(), "round {round}: {} of 20 opens failed: {:?}", failed.len(), failed);
            let c = Connection::open(&path).unwrap();
            let n = count(&c, "SELECT COUNT(*) FROM pragma_table_info('api_log') WHERE name = 'tenant_id'");
            assert_eq!(n, 1);
            let upgrades: Vec<_> = stores
                .into_iter()
                .take(2)
                .map(|s| std::thread::spawn(move || s.unwrap().upgrade_tenant_column()))
                .collect();
            let got: Vec<TenantUpgrade> = upgrades.into_iter().map(|h| h.join().unwrap().unwrap()).collect();
            assert_eq!(got.iter().map(|g| g.filled).sum::<u64>(), 5000, "round {round}: {got:?}");
            assert_eq!(count(&c, "SELECT COUNT(*) FROM api_log WHERE tenant_id IS NULL"), 0);
            assert_eq!(tenant_index(&c), 1);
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
