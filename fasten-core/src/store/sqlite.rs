use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::{
    chain::ChainRow,
    checkpoint::ChainTip,
    error::Error,
    replication::{self, IngestResult, IngestTx, ReplicatedRow, StoredRow},
    row::Row,
    store::Filter,
    validate::{split_table, validate_table_name},
};

use super::{
    at_seq_sql, chain_row, chain_tips_sql, check_originated, column_seq, non_empty, purge_cutoff, purge_sql,
    sealed_at, sealed_columns, seq_taken, tip_sql, where_of, detail_column, rendered_detail, wire_row, AuditQuery, AuditSearch, Outcome, RedactGate, RedactionCandidates,
    added_columns, audit_indexes, audit_table_sql, missing_required, select_list, Source, Store, SELECT_COLUMNS,
};

/// Row columns a table the Python store created lacks. `migrate` adds them
/// with the chain columns.
pub struct SqliteStore {
    conn: Mutex<Connection>,
    table: String,
    insert_sql: String,
    // The select list for this table (see `select_list`).
    columns: String,
    // The table has chain columns.
    has_hash: bool,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore").field("table", &self.table).finish_non_exhaustive()
    }
}

/// `SQLite`'s error when a crashed rollback-journal writer left a hot journal
/// that a read-only connection cannot roll back.
const SQLITE_READONLY_ROLLBACK: std::os::raw::c_int = 776;

/// Whether `path` is a plain file path rather than a `file:` URI or
/// `:memory:`, which are opened as given.
fn is_plain_path(path: &str) -> bool {
    !(path.starts_with("file:") || path == ":memory:" || path.is_empty())
}

/// A read-only connection to the database at `path` and the columns of
/// `table` in it, for a read-only store. A missing file or table is an
/// error, as is a hot journal a read-only connection cannot roll back.
pub(crate) fn open_readonly_table(path: &str, table: &str) -> Result<(Connection, Vec<String>), Error> {
    // Only a file that is not there is missing; a directory this user may
    // not search is SQLite's permission error.
    if is_plain_path(path) {
        if let Err(e) = std::fs::metadata(path) {
            if e.kind() == std::io::ErrorKind::NotFound {
                return Err(Error::Store(format!("{path}: no such database file")));
            }
        }
    }
    let open = || -> Result<(Connection, Vec<String>), Error> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = opened(Connection::open_with_flags(path, flags))?;
        register_fold(&conn)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let have = SqliteStore::table_columns(&conn, table)?;
        Ok((conn, have))
    };
    let (conn, have) = match open() {
        Err(Error::Sqlite(rusqlite::Error::SqliteFailure(f, _))) if f.extended_code == SQLITE_READONLY_ROLLBACK => {
            return Err(Error::Store(format!(
                "{path}: a crashed writer left a hot journal that a read-only open cannot roll back; \
                 open the database read-write once to recover it"
            )));
        }
        other => other?,
    };
    if have.is_empty() {
        return Err(Error::Store(format!("table {table} does not exist")));
    }
    Ok((conn, have))
}

/// Registers `fasten_fold(text)`, the text lowercased over all of Unicode,
/// for case-insensitive search: `SQLite`'s own `lower()` folds only ASCII
/// letters. Anything but text folds to NULL.
pub(crate) fn register_fold(conn: &Connection) -> rusqlite::Result<()> {
    use rusqlite::functions::FunctionFlags;
    use rusqlite::types::ValueRef;
    conn.create_scalar_function(
        "fasten_fold",
        1,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            Ok(match ctx.get_raw(0) {
                ValueRef::Text(t) => Some(String::from_utf8_lossy(t).to_lowercase()),
                _ => None,
            })
        },
    )
}

/// How long a connection waits for another's lock.
pub(crate) const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Switch to WAL. The switch takes an exclusive lock, and `SQLite` answers a
/// connection that already holds a shared lock with `SQLITE_BUSY` at once
/// rather than through the busy handler (to avoid deadlock), so a handle
/// opening the file at the same moment can fail it. Retry for as long as
/// the busy handler would wait.
pub(crate) fn enable_wal(conn: &Connection) -> Result<(), Error> {
    let deadline = std::time::Instant::now() + BUSY_TIMEOUT;
    loop {
        match conn.execute_batch("PRAGMA journal_mode=WAL;") {
            Err(rusqlite::Error::SqliteFailure(f, _))
                if f.code == rusqlite::ErrorCode::DatabaseBusy && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            r => return Ok(r?),
        }
    }
}

/// Create a missing database file with mode 0600, so `SQLite` does not create
/// it with the umask. An existing file keeps its mode. If the file cannot be
/// created, `Connection::open` reports the error.
#[cfg(unix)]
pub(crate) fn create_owner_only(path: &str) {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    let bytes = match path.strip_prefix("file:") {
        Some(uri) => match uri_file_path(uri) {
            Some(p) => p,
            None => return,
        },
        None => path.as_bytes().to_vec(),
    };
    if bytes.is_empty() || bytes == b":memory:" {
        return;
    }
    let path = std::ffi::OsStr::from_bytes(&bytes);
    // Not create_new: like SQLite, follow a symlink to a missing file. The
    // mode applies only when the file is created.
    let _ = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(path);
}

/// File path of a `SQLite` `file:` URI (after the scheme), or `None` when the
/// URI names no file to create (in-memory, read-only, another VFS, or
/// another host). Escapes decode as in `SQLite`: a `%` without two hex digits
/// stays as it is.
#[cfg(unix)]
fn uri_file_path(uri: &str) -> Option<Vec<u8>> {
    let rest = uri.split('#').next().unwrap_or("");
    let (mut rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let no_create = |p: &str| {
        let (key, value) = p.split_once('=').unwrap_or((p, ""));
        matches!(p, "mode=memory" | "mode=ro" | "mode=rw")
            || key == "vfs"
            || (key == "immutable" && uri_true(value))
    };
    if query.split('&').any(no_create) {
        return None;
    }
    if let Some(after) = rest.strip_prefix("//") {
        let slash = after.find('/').unwrap_or(after.len());
        if !matches!(&after[..slash], "" | "localhost") {
            return None;
        }
        rest = &after[slash..];
    }
    let raw = rest.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let hex = raw.get(i + 1..i + 3).filter(|h| raw[i] == b'%' && h.iter().all(u8::is_ascii_hexdigit));
        match hex.and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()) {
            // SQLite ends the path at a %00.
            Some(0) => break,
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(raw[i]);
                i += 1;
            }
        }
    }
    Some(out)
}

/// A URI boolean as `sqlite3_uri_boolean` reads it.
#[cfg(unix)]
fn uri_true(value: &str) -> bool {
    if value.starts_with(|c: char| c.is_ascii_digit()) {
        return value.chars().take_while(char::is_ascii_digit).any(|c| c != '0');
    }
    ["yes", "on", "true", "full", "extra", "normal"].iter().any(|w| value.eq_ignore_ascii_case(w))
}

#[cfg(not(unix))]
pub(crate) fn create_owner_only(_path: &str) {}

/// A read transaction ended on every way out, a panic in the caller's
/// visit included, so the connection is never left inside an old snapshot.
struct ReadSnapshot<'a> {
    conn: &'a Connection,
    done: bool,
}

impl Drop for ReadSnapshot<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

impl SqliteStore {
    /// Open (or create) the `SQLite` database at `path` and bootstrap the
    /// audit table + indexes.
    ///
    /// `path` may be a filesystem path or `":memory:"`.
    /// `table` must match `[A-Za-z_][A-Za-z0-9_]*`; a schema prefix is not
    /// supported here.
    /// `wal`  enables WAL journal mode (ignored for `:memory:` databases).
    ///
    /// A new database file is created owner-only (0600) on Unix.
    pub fn open(path: &str, table: &str, wal: bool) -> Result<Self, Error> {
        validate_table_name(table)?;

        create_owner_only(path);
        let conn = opened(Connection::open(path))?;
        register_fold(&conn)?;
        // Another handle on the same file may hold the write lock while it
        // allocates a seq; wait for it instead of failing with SQLITE_BUSY.
        // rusqlite's default is also 5 s; set here so we don't rely on it.
        conn.busy_timeout(BUSY_TIMEOUT)?;

        if wal && path != ":memory:" {
            enable_wal(&conn)?;
        }

        let insert_sql = build_insert_sql(table);

        let store = Self {
            insert_sql,
            table: table.to_owned(),
            conn: Mutex::new(conn),
            // migrate adds every column the list reads.
            columns: SELECT_COLUMNS.to_owned(),
            has_hash: true,
        };
        store.migrate()?;
        Ok(store)
    }

    /// Open an existing audit table read-only: the database is not
    /// modified and `SQLite` refuses every write. A missing file or table is
    /// an error, and so is a table that is not an audit table. A column a
    /// current store would add is read as its default, so a table another
    /// SDK created reads as it is. The columns are read at open: reopen after
    /// a writer adds some.
    ///
    /// It opens with `SQLite`'s usual locking, so it waits out a writer's
    /// commit. A hot journal left by a crashed rollback-journal writer cannot
    /// be rolled back read-only: that is an error until a read-write open
    /// recovers it. On a WAL database `SQLite` may create the `-wal` and `-shm`
    /// files that takes; where it cannot, the open fails. For read-only media
    /// or a snapshot no writer will touch, pass `file:<path>?immutable=1`,
    /// which reads without locks. Never use it on a database a writer may
    /// open, through any mount: the handle would keep returning old pages.
    pub fn open_readonly(path: &str, table: &str) -> Result<Self, Error> {
        validate_table_name(table)?;
        let (conn, have) = open_readonly_table(path, table)?;
        let has = |c: &str| have.iter().any(|h| h.eq_ignore_ascii_case(c));
        let addable = added_columns(false);
        let missing = missing_required(&addable, has);
        if !missing.is_empty() {
            return Err(Error::Store(format!("{table} is not an audit table: no {}", missing.join(", "))));
        }
        let columns = select_list(&addable, has, |_| None);
        Ok(Self { insert_sql: build_insert_sql(table), table: table.to_owned(), conn: Mutex::new(conn), columns, has_hash: has("hash") })
    }

    /// The columns `table` has; none when it does not exist.
    pub(crate) fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>, Error> {
        let (schema, bare) = split_table(table);
        let mut stmt = conn.prepare("SELECT name FROM pragma_table_info(?1, ?2)")?;
        let have = stmt
            .query_map([bare, schema.unwrap_or("main")], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(have)
    }

    fn migrate(&self) -> Result<(), Error> {
        let t = &self.table;
        // Probe first, so opening an up-to-date table takes no write lock.
        let mut guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if Self::schema_missing(&guard, t)?.is_nothing() {
            return Ok(());
        }
        // One write transaction, so a second process opening the same old
        // table waits here, then sees what this one added.
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(&audit_table_sql(t, t, false))?;
        let missing = Self::schema_missing(&tx, t)?;
        for (name, def) in missing.columns {
            tx.execute_batch(&format!("ALTER TABLE {t} ADD COLUMN {name} {def}"))?;
        }
        // After the columns: an index may be on one just added.
        for (_, index) in audit_indexes(t, t, true, false) {
            tx.execute_batch(&index)?;
        }
        // A table created before the UNIQUE constraint has no index here and
        // may already repeat seqs on a node, so this one is not unique.
        if missing.node_seq_index {
            tx.execute_batch(&format!(
                "CREATE INDEX IF NOT EXISTS idx_{t}_node_seq ON {t}(source_node_id, monotonic_seq)"
            ))?;
        }
        tx.commit()?;
        Ok(())
    }

    /// What `migrate` still has to create on `table`.
    fn schema_missing(conn: &Connection, table: &str) -> Result<Missing, Error> {
        let (schema, bare) = split_table(table);
        let schema = schema.unwrap_or("main");
        let mut stmt = conn.prepare(
            "SELECT l.name,
                    (SELECT name FROM pragma_index_info(l.name, ?2) WHERE seqno = 0),
                    (SELECT name FROM pragma_index_info(l.name, ?2) WHERE seqno = 1)
             FROM pragma_index_list(?1, ?2) l",
        )?;
        let mut names = Vec::new();
        let mut node_seq = false;
        let mut rows = stmt.query([bare, schema])?;
        while let Some(r) = rows.next()? {
            names.push(r.get::<_, String>(0)?);
            let first: Option<String> = r.get(1)?;
            let second: Option<String> = r.get(2)?;
            node_seq |= first.as_deref() == Some("source_node_id")
                && second.as_deref() == Some("monotonic_seq");
        }
        let indexes = audit_indexes(table, bare, true, false)
            .iter()
            .all(|(name, _)| names.iter().any(|n| n.eq_ignore_ascii_case(name)));

        let mut stmt = conn.prepare("SELECT name FROM pragma_table_info(?1, ?2)")?;
        let have: Vec<String> = stmt
            .query_map([bare, schema], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let columns = added_columns(false)
            .into_iter()
            .filter(|(name, _)| !have.iter().any(|h| h.eq_ignore_ascii_case(name)))
            .collect();
        Ok(Missing { table_or_indexes: have.is_empty() || !indexes, node_seq_index: !node_seq, columns })
    }

    /// The rows matching `filter`, ordered by `order`, each mapped by `map`.
    fn select<T>(
        &self,
        filter: &Filter,
        order: &str,
        map: impl Fn(&rusqlite::Row) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, Error> {
        let cols = &self.columns;
        let (where_clause, params_owned) = build_filter_where(filter);
        // LIMIT and OFFSET are integers, so interpolating them is safe.
        let mut sql = format!(
            "SELECT {cols} FROM {} {} ORDER BY {order}",
            self.table, where_clause
        );
        if filter.limit > 0 {
            let _ = write!(sql, " LIMIT {}", filter.limit);
            if filter.offset > 0 {
                let _ = write!(sql, " OFFSET {}", filter.offset);
            }
        } else if filter.offset > 0 {
            // SQLite takes OFFSET only after a LIMIT; -1 is no limit.
            let _ = write!(sql, " LIMIT -1 OFFSET {}", filter.offset);
        }

        let params_refs: Vec<&dyn rusqlite::ToSql> =
            params_owned.iter().map(AsRef::as_ref).collect();

        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::query_on(&guard, &sql, &params_refs, map)
    }

    fn query_on<T>(
        conn: &Connection,
        sql: &str,
        params: &[&dyn rusqlite::ToSql],
        map: impl Fn(&rusqlite::Row) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, Error> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params, |r| map(r))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The chain rows matching `filter`, read on `conn`, which the caller holds.
    fn chain_rows_on(&self, conn: &Connection, filter: &Filter) -> Result<Vec<ChainRow>, Error> {
        let cols = &self.columns;
        let (where_clause, params_owned) = build_filter_where(filter);
        let mut sql = format!("SELECT {cols} FROM {} {} ORDER BY source_node_id, monotonic_seq, id", self.table, where_clause);
        if filter.limit > 0 {
            let _ = write!(sql, " LIMIT {}", filter.limit);
        }
        let params_refs: Vec<&dyn rusqlite::ToSql> = params_owned.iter().map(AsRef::as_ref).collect();
        Self::query_on(conn, &sql, &params_refs, |r| Ok((row_from_sqlite(r)?, r.get::<_, String>(18)?)))?
            .iter()
            .map(|(row, detail)| chain_row(row, detail))
            .collect()
    }

    /// Rows read as stored, each with the text of its `detail` column, so
    /// detail numbers are the tokens that were hashed.
    fn chain_select(&self, sql: &str, params: &[&dyn rusqlite::ToSql]) -> Result<Vec<ReplicatedRow>, Error> {
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = guard.prepare(sql)?;
        let rows = stmt
            .query_map(params, |r| Ok((row_from_sqlite(r)?, r.get::<_, String>(18)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        drop(guard);
        rows.iter().map(|(row, detail)| flagged(row, detail)).collect()
    }

    /// Write `row`, with `detail` as the text of its detail column or, when
    /// `None`, `row.detail` as `serde_json` renders it. A stored id is left
    /// as it is.
    fn put(&self, row: &Row, detail: Option<&str>) -> Result<Outcome, Error> {
        let row = &wire_row(row)?;
        let given = detail;
        let cols = &self.columns;
        let rendered;
        let detail = if let Some(text) = detail {
            text
        } else {
            rendered = rendered_detail(row)?;
            &rendered
        };
        let mut guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // BEGIN IMMEDIATE takes the write lock before the reads, so two
        // handles on one file cannot both read the same tip (spec §2.1).
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let held = tx
            .query_row(
                &format!("SELECT {cols} FROM {} WHERE id = ?1", self.table),
                rusqlite::params![row.id],
                |r| Ok((row_from_sqlite(r)?, r.get::<_, String>(18)?)),
            )
            .optional()?;
        let outcome = if let Some((held, text)) = held {
            Outcome::Held(held, text)
        } else if row.monotonic_seq != 0 {
            let seq = column_seq(row)?;
            // A table the Python store created, or one from before the
            // UNIQUE constraint, does not stop a second row at this seq.
            let at_seq = at_seq_sql(&self.table, "?1", "?2");
            let other: Option<String> =
                tx.query_row(&at_seq, rusqlite::params![row.source_node_id, seq], |r| r.get(0)).optional()?;
            if let Some(other) = other {
                return Err(seq_taken(row, &other));
            }
            written(insert_row(&tx, &self.insert_sql, row, seq, detail)?, row)?;
            Outcome::Inserted(row.clone())
        } else {
            check_originated(row)?;
            let seq: i64 = tx.query_row(
                &format!(
                    "SELECT COALESCE(MAX(monotonic_seq), 0) + 1 FROM {} \
                     WHERE source_node_id = ?1",
                    self.table
                ),
                rusqlite::params![row.source_node_id],
                |r| r.get(0),
            )?;
            // The seq counts every row on the node; the tip is its last
            // sealed one.
            let tip: Option<String> = tx
                .query_row(&tip_sql(&self.table, "?1"), rusqlite::params![row.source_node_id], |r| r.get(0))
                .optional()?;
            let prev_hash = tip.as_deref().unwrap_or(crate::chain::GENESIS);
            let sealed = sealed_at(row, seq, prev_hash, given)?;
            written(insert_row(&tx, &self.insert_sql, &sealed, seq, detail)?, row)?;
            Outcome::Inserted(sealed)
        };
        tx.commit()?;
        Ok(outcome)
    }

    fn redact_gate(conn: &Connection, table: &str) -> Result<RedactGate, Error> {
        let (schema, bare) = split_table(table);
        let mut stmt = conn.prepare("SELECT name FROM pragma_table_info(?1, ?2)")?;
        let cols = stmt
            .query_map(rusqlite::params![bare, schema.unwrap_or("main")], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(RedactGate::from_columns(&cols))
    }
}

struct Missing {
    table_or_indexes: bool,
    node_seq_index: bool,
    columns: Vec<(&'static str, &'static str)>,
}

impl Missing {
    fn is_nothing(&self) -> bool {
        !self.table_or_indexes && !self.node_seq_index && self.columns.is_empty()
    }
}

/// Ids or codes bound per statement. `SQLite` caps bound variables per
/// statement (999 before 3.32, 32766 since).
const BIND_CHUNK: usize = 500;

fn placeholders(from: usize, n: usize) -> String {
    (from..from + n).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ")
}

impl Store for SqliteStore {
    /// Rows matching `q`, newest first (timestamp, then seq), at most
    /// `q.limit` (0 for all) after skipping `q.offset`. Read as stored, so
    /// detail numbers are exact.
    fn read_rows(&self, q: &AuditQuery) -> Result<Vec<ReplicatedRow>, Error> {
        let cols = &self.columns;
        // Unary +: without statistics SQLite would pick the node/seq index
        // and sort the node's whole history instead of walking idx_ts.
        let (mut conds, params) = q.conditions("+source_node_id", |n| format!("?{n}"), |n| format!("?{n}"));
        let mut values: Vec<Box<dyn rusqlite::ToSql>> = params.into_iter().map(|p| Box::new(p) as Box<dyn rusqlite::ToSql>).collect();
        if q.after_seq > 0 {
            values.push(Box::new(i64::try_from(q.after_seq).unwrap_or(i64::MAX)));
            conds.push(format!("monotonic_seq < ?{}", values.len()));
        }
        values.push(Box::new(q.sql_limit()));
        let limit = values.len();
        values.push(Box::new(i64::try_from(q.offset).unwrap_or(i64::MAX)));
        let sql = format!(
            "SELECT {cols} FROM {} {} ORDER BY timestamp DESC, monotonic_seq DESC LIMIT ?{limit} OFFSET ?{}",
            self.table,
            where_of(&conds),
            limit + 1
        );
        let refs: Vec<&dyn rusqlite::ToSql> = values.iter().map(AsRef::as_ref).collect();
        self.chain_select(&sql, &refs)
    }

    /// How many rows match `q`, ignoring `limit`, `offset` and `after_seq`.
    fn count_rows(&self, q: &AuditQuery) -> Result<u64, Error> {
        let (conds, params) = q.conditions("+source_node_id", |n| format!("?{n}"), |n| format!("?{n}"));
        let sql = format!("SELECT COUNT(*) FROM {} {}", self.table, where_of(&conds));
        let refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let n: i64 = guard.prepare(&sql)?.query_row(refs.as_slice(), |r| r.get(0))?;
        Ok(n.unsigned_abs())
    }

    /// Case-insensitive substring search of the `detail` text, newest first.
    fn search_rows(&self, s: &AuditSearch) -> Result<Vec<ReplicatedRow>, Error> {
        if super::term_matches_nothing(&s.q) {
            return Ok(Vec::new());
        }
        let cols = &self.columns;
        let mut conds = vec!["COALESCE(timestamp, '') >= ?1".to_string(), "fasten_fold(detail) LIKE ?2 ESCAPE '\\'".to_string()];
        let mut values: Vec<Box<dyn rusqlite::ToSql>> =
            vec![Box::new(s.since.clone()), Box::new(super::stream::like_pattern(&s.q.to_lowercase()))];
        if let Some(u) = s.until.as_deref().filter(|u| !u.is_empty()) {
            values.push(Box::new(u.to_string()));
            conds.push(format!("COALESCE(timestamp, '') <= ?{}", values.len()));
        }
        if let Some(t) = &s.tenant_id {
            values.push(Box::new(t.clone()));
            conds.push(format!("tenant_id = ?{}", values.len()));
        }
        values.push(Box::new(s.sql_limit()));
        let sql = format!(
            "SELECT {cols} FROM {} {} ORDER BY timestamp DESC, monotonic_seq DESC LIMIT ?{}",
            self.table,
            where_of(&conds),
            values.len()
        );
        let refs: Vec<&dyn rusqlite::ToSql> = values.iter().map(AsRef::as_ref).collect();
        self.chain_select(&sql, &refs)
    }

    /// Row count and first and last timestamp per `(source_node_id,
    /// service_id, tenant_id)` within `[since, until]`, busiest first.
    fn sources(&self, since: Option<&str>, until: Option<&str>) -> Result<Vec<Source>, Error> {
        let q = AuditQuery { since: since.map(str::to_string), until: until.map(str::to_string), ..Default::default() };
        let (conds, params) = q.conditions("source_node_id", |n| format!("?{n}"), |n| format!("?{n}"));
        let sql = format!(
            "SELECT source_node_id, service_id, tenant_id, COUNT(*) AS n, MIN(timestamp), MAX(timestamp) \
             FROM {} {} GROUP BY source_node_id, service_id, tenant_id ORDER BY n DESC, source_node_id, service_id",
            self.table,
            where_of(&conds)
        );
        let refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = guard.prepare(&sql)?;
        let out = stmt
            .query_map(refs.as_slice(), |r| {
                Ok(Source {
                    source_node_id: r.get(0)?,
                    service_id: r.get(1)?,
                    tenant_id: r.get(2)?,
                    rows: r.get::<_, i64>(3)?.unsigned_abs(),
                    first_seen: r.get(4)?,
                    last_seen: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(out)
    }

    /// The node's newest `limit` rows by `monotonic_seq`, oldest first, read
    /// as stored: the doctor's chain sample. Ordering by seq, not time, so a
    /// clock step back does not read as a break.
    fn chain_tail(&self, source_node_id: &str, limit: u32) -> Result<Vec<ReplicatedRow>, Error> {
        let cols = &self.columns;
        let sql = format!(
            "SELECT {cols} FROM {} WHERE source_node_id = ?1 ORDER BY monotonic_seq DESC LIMIT ?2",
            self.table
        );
        let mut rows = self.chain_select(&sql, &[&source_node_id, &i64::from(limit)])?;
        rows.reverse();
        Ok(rows)
    }

    fn insert(&self, row: &Row) -> Result<(), Error> {
        self.put(row, None).map(|_| ())
    }

    fn insert_text(&self, row: &Row, detail: &str) -> Result<(), Error> {
        self.put(row, Some(&detail_column(row, detail)?)).map(|_| ())
    }

    fn insert_stored(&self, row: &Row) -> Result<Row, Error> {
        self.put(row, None)?.stored(&wire_row(row)?)
    }

    fn insert_stored_text(&self, row: &Row, detail: &str) -> Result<(Row, String), Error> {
        let detail = detail_column(row, detail)?;
        self.put(row, Some(&detail))?.stored_text(&wire_row(row)?, &detail)
    }

    fn insert_sealed(&self, row: &ChainRow, pii_in_detail: bool) -> Result<(), Error> {
        let (columns, detail) = sealed_columns(row, pii_in_detail)?;
        self.put(&columns, Some(&detail))?.sealed(row)
    }

    fn ping(&self) -> Result<(), Error> {
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.execute_batch("SELECT 1")?;
        Ok(())
    }

    fn query(&self, filter: &Filter) -> Result<Vec<Row>, Error> {
        self.select(filter, "monotonic_seq ASC", row_from_sqlite)
    }

    fn chain_rows(&self, filter: &Filter) -> Result<Vec<ChainRow>, Error> {
        self.select(filter, "source_node_id, monotonic_seq, id", |r| {
            Ok((row_from_sqlite(r)?, r.get::<_, String>(18)?))
        })?
        .iter()
        .map(|(row, detail)| chain_row(row, detail))
        .collect()
    }

    /// Every page comes from one read transaction, so from one snapshot. In
    /// WAL mode writers on other connections are not held up; in
    /// rollback-journal mode they wait while the node is read, as they
    /// waited for one SELECT of every row. This handle's connection is held
    /// until the node is read.
    fn chain_pages(
        &self,
        node: &str,
        limit: u32,
        visit: &mut dyn FnMut(&[ChainRow]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.execute_batch("BEGIN")?;
        let mut snapshot = ReadSnapshot { conn: &guard, done: false };
        super::visit_pages(node, limit, |f| self.chain_rows_on(snapshot.conn, f), visit)?;
        snapshot.conn.execute_batch("COMMIT")?;
        snapshot.done = true;
        Ok(())
    }

    fn chain_nodes(&self) -> Result<Vec<String>, Error> {
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt =
            guard.prepare(&format!("SELECT DISTINCT source_node_id FROM {} ORDER BY source_node_id", self.table))?;
        let nodes = stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(nodes)
    }

    fn chain_tips(&self) -> Result<Vec<ChainTip>, Error> {
        if !self.has_hash {
            return Ok(vec![]); // a table from before the chain has no sealed row
        }
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = guard.prepare(&chain_tips_sql(&self.table))?;
        let tips = stmt
            .query_map([], |r| {
                let node: String = r.get(0)?;
                let monotonic_seq = seq_column(r, 1, &format!("node '{node}'"))?;
                Ok(ChainTip { source_node_id: node, monotonic_seq, hash: r.get(2)? })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(tips)
    }

    fn count(&self, filter: &Filter) -> Result<u64, Error> {
        let (where_clause, params_owned) = build_filter_where(filter);
        let sql = format!("SELECT COUNT(*) FROM {} {}", self.table, where_clause);
        let params_refs: Vec<&dyn rusqlite::ToSql> =
            params_owned.iter().map(AsRef::as_ref).collect();

        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = guard.prepare(&sql)?;
        let n: i64 = stmt.query_row(params_refs.as_slice(), |r| r.get(0))?;
        Ok(n.unsigned_abs())
    }

    fn list_unshipped(&self, limit: u32) -> Result<Vec<Row>, Error> {
        let cols = &self.columns;
        // limit 0 means all rows; i64::MAX keeps the statement cacheable.
        let effective: i64 = if limit == 0 {
            i64::MAX
        } else {
            i64::from(limit)
        };
        let sql = format!(
            "SELECT {cols} FROM {} \
             WHERE shipped_at IS NULL ORDER BY monotonic_seq ASC LIMIT ?1",
            self.table
        );
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = guard.prepare_cached(&sql)?;
        let rows: Vec<Row> = stmt
            .query_map(rusqlite::params![effective], row_from_sqlite)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    fn list_unshipped_sealed(
        &self,
        limit: u32,
        origin: Option<(&str, &str)>,
    ) -> Result<Vec<ReplicatedRow>, Error> {
        let cols = &self.columns;
        let limit: i64 = if limit == 0 { i64::MAX } else { i64::from(limit) };
        let t = &self.table;
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let map = |r: &rusqlite::Row| Ok((row_from_sqlite(r)?, r.get::<_, String>(18)?));
        let rows = match origin {
            // Unary + keeps SQLite off the (node, seq) and service indexes,
            // which would walk everything the node or service ever wrote;
            // the partial unshipped index holds only the rows to ship.
            Some((service_id, node)) => guard
                .prepare_cached(&format!(
                    "SELECT {cols} FROM {t} WHERE shipped_at IS NULL AND +service_id = ?1 \
                     AND +source_node_id = ?2 AND origin_id = id ORDER BY monotonic_seq ASC LIMIT ?3"
                ))?
                .query_map(rusqlite::params![service_id, node, limit], map)?
                .collect::<rusqlite::Result<Vec<_>>>()?,
            None => guard
                .prepare_cached(&format!(
                    "SELECT {cols} FROM {t} WHERE shipped_at IS NULL ORDER BY monotonic_seq ASC LIMIT ?1"
                ))?
                .query_map(rusqlite::params![limit], map)?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        };
        drop(guard);
        rows.iter().map(|(row, detail)| flagged(row, detail)).collect()
    }

    fn ingest_replicated(&self, rows: &[ReplicatedRow], local_node_id: Option<&str>) -> Result<IngestResult, Error> {
        replication::ingest(
            rows,
            local_node_id,
            |verified| {
                let mut guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                // BEGIN IMMEDIATE holds off other writers from before the
                // first read, so the checks still hold at the inserts.
                let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let out = replication::ingest_on(
                    &mut Ingest { conn: &tx, table: &self.table, insert_sql: &self.insert_sql },
                    verified,
                )?;
                // Dropping the transaction without a commit rolls it back.
                if out.is_some() {
                    tx.commit()?;
                }
                Ok(out)
            },
            || Error::Store(replication::STORED_MEANWHILE.to_string()),
        )
    }

    fn mark_shipped(&self, ids: &[String]) -> Result<(), Error> {
        if ids.is_empty() {
            return Ok(());
        }
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

        // SQLite caps bound parameters (32,766), so chunk the ids, in one
        // transaction. ?1 = shipped_at; ?2 .. = the chunk's ids.
        let mut guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for chunk in ids.chunks(BIND_CHUNK) {
            let sql = format!(
                "UPDATE {} SET shipped_at = ?1 WHERE id IN ({})",
                self.table,
                placeholders(2, chunk.len())
            );
            let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() + 1);
            params.push(&now);
            for id in chunk {
                params.push(id);
            }
            tx.execute(&sql, params.as_slice())?;
        }
        tx.commit()?;
        Ok(())
    }

    fn purge(&self, before: &str, respect_unshipped: bool) -> Result<u64, Error> {
        let before = purge_cutoff(before)?;
        let sql = purge_sql(&self.table, "?1", respect_unshipped, false);
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = guard.execute(&sql, rusqlite::params![before])?;
        Ok(n as u64)
    }

    fn max_monotonic_seq(&self) -> Result<u64, Error> {
        let sql = format!(
            "SELECT COALESCE(MAX(monotonic_seq), 0) FROM {}",
            self.table
        );
        let guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stmt = guard.prepare_cached(&sql)?;
        let seq: i64 = stmt.query_row([], |r| r.get(0))?;
        Ok(seq.unsigned_abs())
    }

    fn list_redaction_candidates(
        &self,
        before: &str,
        codes: &[String],
    ) -> Result<RedactionCandidates, Error> {
        let before = purge_cutoff(before)?;
        let mut codes: Vec<&String> = codes.iter().collect();
        codes.sort();
        codes.dedup();
        let mut out = RedactionCandidates::default();
        if codes.is_empty() {
            return Ok(out);
        }
        let mut guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // One read transaction so every chunk sees the same rows.
        let tx = guard.transaction()?;
        let gate = Self::redact_gate(&tx, &self.table)?;
        for chunk in codes.chunks(BIND_CHUNK) {
            let base = format!(
                "FROM {} WHERE timestamp < ?1 AND code IN ({}) AND detail <> 'null'",
                self.table,
                placeholders(2, chunk.len())
            );
            let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() + 1);
            params.push(&before);
            for c in chunk {
                params.push(*c);
            }
            let allowed = gate.allowed();
            let mut stmt = tx.prepare(&format!("SELECT id, monotonic_seq {base}{allowed}"))?;
            let rows = stmt.query_map(params.as_slice(), |r| {
                let id: String = r.get(0)?;
                let seq = seq_column(r, 1, &format!("row {id}"))?;
                Ok((id, seq))
            })?;
            for r in rows {
                out.rows.push(r?);
            }
            if let Some(refused) = gate.refused() {
                let n: i64 = tx.query_row(
                    &format!("SELECT COUNT(*) {base}{refused}"),
                    params.as_slice(),
                    |r| r.get(0),
                )?;
                out.skipped += n.unsigned_abs();
            }
        }
        tx.commit()?;
        out.rows.sort_by_key(|(_, seq)| *seq);
        Ok(out)
    }

    fn redact_rows(&self, ids: &[String]) -> Result<Vec<String>, Error> {
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let mut guard = self.conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let gate = Self::redact_gate(&tx, &self.table)?;
        for chunk in ids.chunks(BIND_CHUNK) {
            let sql = format!(
                "UPDATE {} SET {} WHERE id IN ({}){}",
                self.table,
                gate.set(),
                placeholders(1, chunk.len()),
                gate.allowed()
            );
            let params: Vec<&dyn rusqlite::ToSql> =
                chunk.iter().map(|id| id as &dyn rusqlite::ToSql).collect();
            tx.execute(&sql, params.as_slice())?;
        }
        tx.commit()?;
        Ok(ids.to_vec())
    }
}

/// Ingest's reads and inserts on one `SQLite` transaction.
struct Ingest<'a> {
    conn: &'a Connection,
    table: &'a str,
    insert_sql: &'a str,
}

impl IngestTx for Ingest<'_> {
    type Error = Error;

    fn by_id(&mut self, id: &str) -> Result<Option<String>, Error> {
        let sql = format!("SELECT hash FROM {} WHERE id = ?1", self.table);
        Ok(self.conn.prepare_cached(&sql)?.query_row([id], |r| r.get(0)).optional()?)
    }

    fn at_seq(&mut self, node: &str, seq: u64) -> Result<Option<StoredRow>, Error> {
        // A seq past the column's range is not stored.
        let Ok(seq) = i64::try_from(seq) else { return Ok(None) };
        let sql = format!(
            "SELECT id, hash, prev_hash FROM {} WHERE source_node_id = ?1 AND monotonic_seq = ?2 LIMIT 1",
            self.table
        );
        let found = self
            .conn
            .prepare_cached(&sql)?
            .query_row(rusqlite::params![node, seq], |r| {
                Ok(StoredRow { id: r.get(0)?, hash: r.get(1)?, prev_hash: r.get(2)? })
            })
            .optional()?;
        Ok(found)
    }

    fn sealed_below(&mut self, node: &str, seq: u64) -> Result<bool, Error> {
        let seq = i64::try_from(seq).unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT 1 FROM {} WHERE source_node_id = ?1 AND monotonic_seq < ?2 AND hash <> '' LIMIT 1",
            self.table
        );
        let found: Option<i64> =
            self.conn.prepare_cached(&sql)?.query_row(rusqlite::params![node, seq], |r| r.get(0)).optional()?;
        Ok(found.is_some())
    }

    fn insert(&mut self, row: &ReplicatedRow) -> Result<u64, Error> {
        let (columns, detail) = sealed_columns(&row.row, row.pii_in_detail)?;
        let n = insert_row(self.conn, self.insert_sql, &columns, column_seq(&columns)?, &detail)?;
        Ok(n as u64)
    }
}

/// Insert `row` at `seq`, with `detail` as the text of its detail column.
/// `put` holds the write lock and found no row with the id, so an insert
/// that wrote nothing was dropped by the database (a trigger, say). Returning
/// the row as stored would lose it, and sending it again is dropped too.
fn written(n: usize, row: &Row) -> Result<(), Error> {
    if n == 0 {
        return Err(Error::RowRejected(format!("row {}: not inserted and not stored", row.id)));
    }
    Ok(())
}

/// The connection, or the open error without the message rusqlite adds,
/// which ends in the path: a DSN taken for a path can carry a password.
pub(crate) fn opened(conn: rusqlite::Result<Connection>) -> Result<Connection, Error> {
    conn.map_err(|e| match e {
        rusqlite::Error::SqliteFailure(code, _) => Error::Sqlite(rusqlite::Error::SqliteFailure(code, None)),
        e => Error::Sqlite(e),
    })
}

fn insert_row(conn: &Connection, insert_sql: &str, row: &Row, seq: i64, detail: &str) -> Result<usize, Error> {
    let pii: i64 = i64::from(row.pii_in_detail);
    let mut stmt = conn.prepare_cached(insert_sql)?;
    stmt.execute(rusqlite::params![
        row.id,
        row.wire_version,
        row.origin_id,
        seq,
        row.timestamp,
        row.code,
        row.action,
        row.severity,
        row.service_id,
        row.source_node_id,
        row.tenant_id,      // None is stored as NULL
        row.actor,
        row.actor_kind,
        row.target,
        row.category,
        row.domain,
        row.method,
        row.request_id,
        detail,
        pii,
        row.shipped_at,     // None is stored as NULL
        row.prev_hash.as_deref().unwrap_or(""),
        row.hash.as_deref().unwrap_or(""),
        row.canonical_form_id.as_deref().unwrap_or("1"),
        row.detail_salt.as_deref().unwrap_or(""),
        row.detail_commitment.as_deref().unwrap_or(""),
    ])
    .map_err(seq_clash)
}

/// A UNIQUE failure on insert is the (`source_node_id`, `monotonic_seq`) index:
/// a repeated id is `ON CONFLICT (id) DO NOTHING`.
fn seq_clash(e: rusqlite::Error) -> Error {
    match &e {
        rusqlite::Error::SqliteFailure(f, Some(msg))
            if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                && msg.contains("source_node_id") =>
        {
            Error::SeqClash(msg.clone())
        }
        _ => e.into(),
    }
}

// ON CONFLICT (id), not INSERT OR IGNORE: a repeated id is a no-op, but a
// clash on (source_node_id, monotonic_seq) must fail, not drop the row.
fn build_insert_sql(table: &str) -> String {
    format!(
        "INSERT INTO {table} \
         (id, wire_version, origin_id, monotonic_seq, timestamp, \
          code, action, severity, service_id, source_node_id, tenant_id, \
          actor, actor_kind, target, category, domain, method, \
          request_id, detail, pii_in_detail, shipped_at, \
          prev_hash, hash, canonical_form_id, detail_salt, detail_commitment) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,\
                 ?22,?23,?24,?25,?26) \
         ON CONFLICT (id) DO NOTHING"
    )
}

/// Build `" WHERE col = ? AND ..."` and the matching positional params.
/// Unnamed `?` binds are added in the same order as the conditions.
fn build_filter_where(f: &Filter) -> (String, Vec<Box<dyn rusqlite::ToSql>>) {
    let mut parts: Vec<&str> = Vec::new();
    let mut params: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

    if let Some(ref v) = f.request_id {
        parts.push("request_id = ?");
        params.push(Box::new(v.clone()));
    }
    if let Some(ref v) = f.code {
        parts.push("code = ?");
        params.push(Box::new(v.clone()));
    }
    if let Some(ref v) = f.domain {
        parts.push("domain = ?");
        params.push(Box::new(v.clone()));
    }
    if let Some(ref v) = f.source_node_id {
        parts.push("source_node_id = ?");
        params.push(Box::new(v.clone()));
    }
    if let Some(ref v) = f.since {
        parts.push("timestamp >= ?");
        params.push(Box::new(v.clone()));
    }
    if let Some(ref v) = f.until {
        parts.push("timestamp <= ?");
        params.push(Box::new(v.clone()));
    }
    if let Some(v) = f.seq_above {
        parts.push("monotonic_seq > ?");
        params.push(Box::new(i64::try_from(v).unwrap_or(i64::MAX)));
    }
    if let Some(v) = f.seq_through {
        parts.push("monotonic_seq <= ?");
        params.push(Box::new(i64::try_from(v).unwrap_or(i64::MAX)));
    }

    let clause = if parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", parts.join(" AND "))
    };
    (clause, params)
}

/// The seq in column `idx` of the row or node `owner` names. A negative
/// value is an error that names the owner and the value.
fn seq_column(r: &rusqlite::Row, idx: usize, owner: &str) -> rusqlite::Result<u64> {
    let seq: i64 = r.get(idx)?;
    u64::try_from(seq).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            idx,
            rusqlite::types::Type::Integer,
            format!("{owner}: monotonic_seq {seq} is negative").into(),
        )
    })
}

/// A stored row as hashed, with its `pii_in_detail`, which the hash leaves out.
fn flagged(row: &Row, detail: &str) -> Result<ReplicatedRow, Error> {
    Ok(ReplicatedRow { row: chain_row(row, detail)?, pii_in_detail: row.pii_in_detail })
}

/// Map a rusqlite `Row` (column order from our SELECT) to a `Row` struct.
fn row_from_sqlite(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    let detail_str: String = r.get(18)?;
    let detail = super::detail_value(&detail_str);
    let pii: i64 = r.get(19)?;
    let id: String = r.get(0)?;
    let seq = seq_column(r, 3, &format!("row {id}"))?;
    Ok(Row {
        id,
        wire_version:   r.get(1)?,
        origin_id:      r.get(2)?,
        monotonic_seq:  seq,
        timestamp:      r.get(4)?,
        code:           r.get(5)?,
        action:         r.get(6)?,
        severity:       r.get(7)?,
        service_id:     r.get(8)?,
        source_node_id: r.get(9)?,
        tenant_id:      r.get(10)?,
        actor:          r.get(11)?,
        actor_kind:     r.get(12)?,
        target:         r.get(13)?,
        category:       r.get(14)?,
        domain:         r.get(15)?,
        method:         r.get(16)?,
        request_id:     r.get(17)?,
        detail,
        pii_in_detail:  pii != 0,
        shipped_at:     r.get(20)?,
        prev_hash:         r.get(21)?,
        hash:              r.get(22)?,
        canonical_form_id: r.get(23)?,
        detail_salt:       non_empty(r.get(24)?),
        detail_commitment: non_empty(r.get(25)?),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Row;

    fn make_row(id: &str, code: &str) -> Row {
        Row {
            wire_version: "1".into(),
            id: id.into(),
            origin_id: id.into(),
            monotonic_seq: 0,
            timestamp: "2026-05-07T00:00:00.000Z".into(),
            code: code.into(),
            action: "test".into(),
            severity: "info".into(),
            service_id: "svc".into(),
            source_node_id: "node-1".into(),
            tenant_id: None,
            actor: "tester".into(),
            actor_kind: "user".into(),
            target: "res-1".into(),
            category: "test".into(),
            domain: "test".into(),
            method: "sdk".into(),
            request_id: "req-001".into(),
            detail: serde_json::json!({"key": "value"}),
            pii_in_detail: false,
            shipped_at: None,
            ..Default::default()
        }
    }

    /// A database that cannot be opened is reported without its path: a DSN
    /// taken for a path can carry a password.
    #[test]
    fn a_failed_open_leaves_out_the_path() {
        let path = "/no-such-dir/postgres:/u:pw@h/db";
        let audit = SqliteStore::open(path, "audit_log", false).err().unwrap().to_string();
        let stream = crate::store::stream_sqlite::SqliteStreamStore::open(path, "api_log", crate::store::stream::Stream::Api, false)
            .err()
            .unwrap()
            .to_string();
        let readonly = SqliteStore::open_readonly("file:/no-such-dir/u:pw@h/db?mode=ro", "audit_log")
            .err()
            .unwrap()
            .to_string();
        for e in [audit, stream, readonly] {
            assert!(!e.contains("pw@h"), "{e}");
            assert!(e.to_lowercase().contains("unable to open the database file"), "{e}");
        }
    }

    static TRACED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    fn traced(sql: &str) {
        TRACED.lock().unwrap().push(sql.to_string());
    }

    /// Node-filtered reads keep their own indexes: the scoped unshipped list
    /// walks `unshipped`, a read by node walks `ts` rather than sorting the
    /// node's whole history off the node/seq index (hence the unary `+`),
    /// and the chain tail and seq allocation use the node/seq index.
    #[test]
    fn node_filtered_reads_keep_their_own_indexes() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        store.conn.lock().unwrap().trace(Some(traced));
        store.list_unshipped_sealed(50, Some(("svc", "node-1"))).unwrap();
        store.read_rows(&AuditQuery { source_node_id: Some("node-1".into()), ..Default::default() }).unwrap();
        store.chain_tail("node-1", 50).unwrap();
        store.insert(&make_row("evt-plan", "TEST")).unwrap();
        store.conn.lock().unwrap().trace(None);
        let sql = TRACED.lock().unwrap().clone();
        let plan = |needle: &str| -> String {
            let stmt = sql.iter().find(|s| s.contains(needle)).unwrap_or_else(|| panic!("no SQL with {needle}: {sql:?}"));
            let c = store.conn.lock().unwrap();
            let mut q = c.prepare(&format!("EXPLAIN QUERY PLAN {stmt}")).unwrap();
            q.query_map([], |r| r.get::<_, String>(3)).unwrap().map(Result::unwrap).collect::<Vec<_>>().join(" ")
        };
        let node_seq = |p: &str| p.contains("sqlite_autoindex_audit_log") || p.contains("node_seq");
        let unshipped = plan("shipped_at IS NULL");
        assert!(unshipped.contains("idx_audit_log_unshipped"), "{unshipped}");
        let read = plan("ORDER BY timestamp DESC");
        assert!(read.contains("idx_audit_log_ts") && !node_seq(&read), "{read}");
        let tail = plan("ORDER BY monotonic_seq DESC LIMIT");
        assert!(node_seq(&tail), "{tail}");
        let alloc = plan("COALESCE(MAX(monotonic_seq), 0) + 1");
        assert!(node_seq(&alloc), "{alloc}");
    }

    #[test]
    fn open_memory_and_insert() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let row = make_row("evt-001", "TEST");
        store.insert(&row).unwrap();
    }

    #[test]
    fn offset_without_a_limit_skips_rows() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        for n in 0..5 {
            store.insert(&make_row(&format!("evt-off-{n}"), "TEST")).unwrap();
        }
        let f: Filter = serde_json::from_str(r#"{"offset": 3}"#).unwrap();
        assert_eq!(store.query(&f).unwrap().len(), 2);
    }

    #[test]
    fn insert_is_idempotent() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let row = make_row("evt-idem-001", "TEST");
        store.insert(&row).unwrap();
        store.insert(&row).unwrap(); // ON CONFLICT (id) DO NOTHING, no error
    }

    /// An insert the database drops without an error, here by a trigger,
    /// writes nothing; returning the row as stored would lose it.
    #[test]
    fn an_insert_that_writes_nothing_fails() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch("CREATE TRIGGER drop_all BEFORE INSERT ON audit_log BEGIN SELECT RAISE(IGNORE); END")
            .unwrap();
        for seq in [0, 7] {
            let row = Row { monotonic_seq: seq, ..make_row(&format!("evt-dropped-{seq}"), "TEST") };
            let err = store.insert_stored(&row).unwrap_err().to_string();
            assert!(err.contains("not inserted and not stored"), "{err}");
        }
        assert!(store.chain_rows(&Filter::default()).unwrap().is_empty());
    }

    #[test]
    fn ping_succeeds() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        store.ping().unwrap();
    }

    #[test]
    fn nullable_columns_accepted() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let mut row = make_row("evt-null-001", "TEST");
        row.tenant_id = Some("tenant-abc".into());
        row.shipped_at = Some("2026-05-07T01:00:00.000Z".into());
        store.insert(&row).unwrap();
    }

    #[test]
    fn pii_flag_stored() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let mut row = make_row("evt-pii-001", "TEST");
        row.pii_in_detail = true;
        store.insert(&row).unwrap();
    }

    #[test]
    fn invalid_table_name_rejected_before_open() {
        let err = SqliteStore::open(":memory:", "bad-name!", false).unwrap_err();
        assert!(matches!(err, Error::InvalidTableName(_)));
    }

    #[test]
    fn custom_table_name() {
        let store = SqliteStore::open(":memory:", "fasten_audit", false).unwrap();
        store.insert(&make_row("evt-custom-001", "TEST")).unwrap();
    }

    #[test]
    fn query_with_code_filter() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        store.insert(&make_row("evt-q-001", "MATCH")).unwrap();
        store.insert(&make_row("evt-q-002", "OTHER")).unwrap();
        let rows = store
            .query(&Filter { code: Some("MATCH".into()), ..Default::default() })
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].code, "MATCH");
    }

    #[test]
    fn count_all_rows() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        store.insert(&make_row("evt-c-001", "TEST")).unwrap();
        store.insert(&make_row("evt-c-002", "TEST")).unwrap();
        assert_eq!(store.count(&Filter::default()).unwrap(), 2);
    }

    #[test]
    fn list_unshipped_and_mark_shipped() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        store.insert(&make_row("evt-ship-001", "TEST")).unwrap();
        store.insert(&make_row("evt-ship-002", "TEST")).unwrap();

        let unshipped = store.list_unshipped(0).unwrap();
        assert_eq!(unshipped.len(), 2);

        store.mark_shipped(&["evt-ship-001".into()]).unwrap();

        let after = store.list_unshipped(0).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, "evt-ship-002");
    }

    #[test]
    fn purge_removes_old_rows() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let mut old = make_row("evt-purge-001", "TEST");
        old.timestamp = "2020-01-01T00:00:00.000Z".into();
        store.insert(&old).unwrap();
        store.insert(&make_row("evt-purge-002", "TEST")).unwrap(); // 2026 timestamp
        let deleted = store.purge("2021-01-01T00:00:00.000Z", false).unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(store.count(&Filter::default()).unwrap(), 1);
    }

    #[test]
    fn purge_rejects_a_cutoff_that_is_not_a_timestamp() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        store.insert(&make_row("evt-cut-001", "TEST")).unwrap();
        for bad in ["tomorrow", "", "9999", "2026-01-01T00:00:00", "2026-13-01"] {
            assert!(matches!(store.purge(bad, false), Err(Error::InvalidTimestamp(_))), "{bad:?}");
        }
        assert_eq!(store.count(&Filter::default()).unwrap(), 1);
    }

    // The redaction cutoff is checked like the purge cutoff: "tomorrow" as
    // text sorts after every row and would pick all of them.
    #[test]
    fn redaction_rejects_a_cutoff_that_is_not_a_timestamp() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        store.insert(&make_row("evt-cut-002", "TEST")).unwrap();
        let codes = vec!["TEST".to_string()];
        for bad in ["tomorrow", "", "2026-01-01T00:00:00"] {
            assert!(
                matches!(store.list_redaction_candidates(bad, &codes), Err(Error::InvalidTimestamp(_))),
                "{bad:?}"
            );
        }
    }

    // An offset, a lowercase `t` and a date all mean 2026-01-01T00:00Z: the
    // 23:00Z row on the day before goes, the 03:00Z row stays. Compared as
    // given, the +05:30 and `t` forms would delete the 03:00Z row too.
    #[test]
    fn purge_normalizes_the_cutoff() {
        for cutoff in ["2026-01-01T05:30:00+05:30", "2026-01-01t00:00:00Z", "2026-01-01"] {
            let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
            let mut old = make_row("evt-norm-001", "TEST");
            old.timestamp = "2025-12-31T23:00:00.000Z".into();
            store.insert(&old).unwrap();
            let mut new = make_row("evt-norm-002", "TEST");
            new.timestamp = "2026-01-01T03:00:00.000Z".into();
            store.insert(&new).unwrap();
            assert_eq!(store.purge(cutoff, false).unwrap(), 1, "{cutoff}");
            assert_eq!(store.count(&Filter::default()).unwrap(), 1, "{cutoff}");
        }
    }

    // More ids than SQLite's 32,766 bound parameters.
    #[test]
    fn mark_shipped_takes_any_number_of_ids() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        store.insert(&make_row("evt-many-001", "TEST")).unwrap();
        store.insert(&make_row("evt-many-002", "TEST")).unwrap();
        let mut ids: Vec<String> = (0..40_000).map(|i| format!("evt-none-{i}")).collect();
        ids.push("evt-many-001".into());
        ids.insert(0, "evt-many-002".into());
        store.mark_shipped(&ids).unwrap();
        assert!(store.list_unshipped(0).unwrap().is_empty());
    }

    #[test]
    fn max_monotonic_seq_empty_and_after_insert() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        assert_eq!(store.max_monotonic_seq().unwrap(), 0);
        store.insert(&make_row("evt-seq-001", "TEST")).unwrap(); // allocated seq 1
        assert_eq!(store.max_monotonic_seq().unwrap(), 1);
    }

    fn row_on(id: &str, node: &str) -> Row {
        let mut r = make_row(id, "TEST");
        r.source_node_id = node.into();
        r
    }

    fn seqs(store: &SqliteStore, node: &str) -> Vec<u64> {
        let f = Filter { source_node_id: Some(node.into()), ..Default::default() };
        store.query(&f).unwrap().iter().map(|r| r.monotonic_seq).collect()
    }

    #[test]
    fn purge_deletes_only_a_seq_prefix() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        // Seq 2 is newer than the cutoff and seq 3 older: a timestamp-only
        // delete takes 3 and keeps 2 and 4, and the chain breaks at 4.
        for (id, node, ts) in [
            ("evt-a1", "node-a", "2020-01-01"),
            ("evt-a2", "node-a", "2020-01-03"),
            ("evt-a3", "node-a", "2020-01-02"),
            ("evt-a4", "node-a", "2020-01-04"),
            ("evt-b1", "node-b", "2020-01-01"),
            ("evt-b2", "node-b", "2020-01-02"),
        ] {
            let mut r = row_on(id, node);
            r.timestamp = format!("{ts}T00:00:00.000Z");
            store.insert(&r).unwrap();
        }
        assert_eq!(store.purge("2020-01-02T12:00:00.000Z", false).unwrap(), 3);
        assert_eq!(seqs(&store, "node-a"), vec![2, 3, 4]);
        assert!(seqs(&store, "node-b").is_empty());
    }

    #[test]
    fn purge_keeps_rows_above_an_unshipped_row() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        for (id, ts) in [("evt-u1", "2020-01-01"), ("evt-u2", "2020-01-02"), ("evt-u3", "2020-01-03")] {
            let mut r = row_on(id, "node-a");
            r.timestamp = format!("{ts}T00:00:00.000Z");
            store.insert(&r).unwrap();
        }
        store.mark_shipped(&["evt-u1".to_string(), "evt-u3".to_string()]).unwrap();
        assert_eq!(store.purge("2021-01-01T00:00:00.000Z", true).unwrap(), 1);
        assert_eq!(seqs(&store, "node-a"), vec![2, 3]);
    }

    /// A temp file path, removed (with its WAL files) on drop.
    struct TempDb(String);

    impl TempDb {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "fasten_core_{name}_{}_{}.db",
                std::process::id(),
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
            ));
            TempDb(p.to_string_lossy().into_owned())
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            for ext in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{ext}", self.0));
            }
        }
    }

    #[test]
    fn seq_zero_is_allocated_per_node() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        store.insert(&row_on("evt-a1", "node-a")).unwrap();
        store.insert(&row_on("evt-a2", "node-a")).unwrap();
        store.insert(&row_on("evt-b1", "node-b")).unwrap();
        assert_eq!(seqs(&store, "node-a"), vec![1, 2]);
        assert_eq!(seqs(&store, "node-b"), vec![1]);
    }

    #[test]
    fn explicit_seq_is_kept() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let mut r = row_on("evt-rep-1", "node-a");
        r.monotonic_seq = 7;
        store.insert(&r).unwrap();
        store.insert(&row_on("evt-own-1", "node-a")).unwrap();
        assert_eq!(seqs(&store, "node-a"), vec![7, 8]);
    }

    #[test]
    fn duplicate_node_seq_is_rejected() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let mut a = row_on("evt-dup-1", "node-a");
        a.monotonic_seq = 3;
        let mut b = row_on("evt-dup-2", "node-a");
        b.monotonic_seq = 3;
        store.insert(&a).unwrap();
        assert!(matches!(store.insert(&b), Err(Error::SeqClash(_))));
        assert_eq!(store.count(&Filter::default()).unwrap(), 1);
    }

    /// A replayed row keeps its id and seq, so storing it again is a no-op;
    /// another row on that node and seq is a clash.
    #[test]
    fn replayed_explicit_seq_row_is_stored_once() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let mut r = row_on("evt-replay-1", "node-a");
        r.monotonic_seq = 7;
        store.insert(&r).unwrap();
        store.insert(&r).unwrap();
        assert_eq!(store.count(&Filter::default()).unwrap(), 1);
        let mut other = row_on("evt-replay-2", "node-a");
        other.monotonic_seq = 7;
        assert!(matches!(store.insert(&other), Err(Error::SeqClash(_))));
        assert_eq!(store.count(&Filter::default()).unwrap(), 1);
        assert_eq!(seqs(&store, "node-a"), vec![7]);
    }

    /// A table from before the UNIQUE constraint already repeats seqs, so
    /// it gets a plain index.
    #[test]
    fn old_table_gets_a_non_unique_node_seq_index() {
        let db = TempDb::new("old_table");
        {
            let conn = Connection::open(&db.0).unwrap();
            conn.execute_batch(
                "CREATE TABLE audit_log (
                    id TEXT PRIMARY KEY, wire_version TEXT NOT NULL DEFAULT '1',
                    origin_id TEXT NOT NULL, monotonic_seq INTEGER NOT NULL DEFAULT 0,
                    timestamp TEXT NOT NULL, code TEXT NOT NULL,
                    action TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info',
                    service_id TEXT NOT NULL DEFAULT '', source_node_id TEXT NOT NULL DEFAULT '',
                    tenant_id TEXT, actor TEXT NOT NULL DEFAULT '',
                    actor_kind TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT '',
                    method TEXT NOT NULL DEFAULT '', request_id TEXT NOT NULL DEFAULT '',
                    detail TEXT NOT NULL DEFAULT '{}', pii_in_detail INTEGER NOT NULL DEFAULT 0,
                    shipped_at TEXT);
                 INSERT INTO audit_log (id, origin_id, monotonic_seq, timestamp, code, source_node_id)
                 VALUES ('a', 'a', 1, 't', 'C', 'node-a'), ('b', 'b', 1, 't', 'C', 'node-a');",
            )
            .unwrap();
        }
        let store = SqliteStore::open(&db.0, "audit_log", false).unwrap();
        let conn = store.conn.lock().unwrap();
        let unique: i64 = conn
            .query_row(
                "SELECT \"unique\" FROM pragma_index_list('audit_log') WHERE name = 'idx_audit_log_node_seq'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(unique, 0);
        assert!(SqliteStore::schema_missing(&conn, "audit_log").unwrap().is_nothing());
    }

    /// Opening an up-to-date table takes no write lock, so it does not wait
    /// for another connection's write transaction.
    #[test]
    fn opening_an_up_to_date_table_takes_no_write_lock() {
        let db = TempDb::new("no_write_lock");
        drop(SqliteStore::open(&db.0, "audit_log", true).unwrap());
        let other = Connection::open(&db.0).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let started = std::time::Instant::now();
        drop(SqliteStore::open(&db.0, "audit_log", true).unwrap());
        assert!(started.elapsed() < Duration::from_secs(2));
        other.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    fn retried_id_does_not_take_a_seq() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let r = row_on("evt-retry-1", "node-a");
        store.insert(&r).unwrap();
        store.insert(&r).unwrap();
        store.insert(&row_on("evt-retry-2", "node-a")).unwrap();
        assert_eq!(seqs(&store, "node-a"), vec![1, 2]);
    }

    /// #92: two stores on one file, one node. Each used to mint its own seq.
    #[test]
    fn two_handles_on_one_file_get_unique_seqs() {
        let db = TempDb::new("two_handles");
        let a = SqliteStore::open(&db.0, "audit_log", true).unwrap();
        let b = SqliteStore::open(&db.0, "audit_log", true).unwrap();
        for i in 0..10 {
            a.insert(&row_on(&format!("evt-a-{i}"), "node-1")).unwrap();
            b.insert(&row_on(&format!("evt-b-{i}"), "node-1")).unwrap();
        }
        assert_eq!(seqs(&a, "node-1"), (1..=20).collect::<Vec<u64>>());
    }

    #[test]
    fn concurrent_handles_allocate_contiguous_seqs() {
        let db = TempDb::new("concurrent");
        // Create the table before the threads race to open it.
        drop(SqliteStore::open(&db.0, "audit_log", true).unwrap());
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let path = db.0.clone();
                std::thread::spawn(move || {
                    let store = SqliteStore::open(&path, "audit_log", true).unwrap();
                    for i in 0..25 {
                        store.insert(&row_on(&format!("evt-{t}-{i}"), "node-1")).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let store = SqliteStore::open(&db.0, "audit_log", true).unwrap();
        assert_eq!(seqs(&store, "node-1"), (1..=100).collect::<Vec<u64>>());
    }

    fn days_ago(days: i64) -> String {
        (chrono::Utc::now() - chrono::Duration::days(days))
            .format("%Y-%m-%dT%H:%M:%S%.6fZ")
            .to_string()
    }

    fn detail_of(store: &SqliteStore, id: &str) -> serde_json::Value {
        let rows = store.query(&Filter::default()).unwrap();
        rows.into_iter().find(|r| r.id == id).unwrap().detail
    }

    #[test]
    fn redaction_blanks_only_expired_pii_rows() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let mut pii = make_row("evt-pii-old", "USER_LOGIN");
        pii.timestamp = days_ago(40);
        let mut ops = make_row("evt-ops-old", "JOB_RAN");
        ops.timestamp = days_ago(40);
        store.insert(&pii).unwrap();
        store.insert(&ops).unwrap();

        let codes = vec!["USER_LOGIN".to_string()];
        let cutoff = days_ago(30);
        let found = store.list_redaction_candidates(&cutoff, &codes).unwrap();
        assert_eq!(found.rows, vec![("evt-pii-old".to_string(), 1)]);
        assert_eq!(found.skipped, 0);
        let ids: Vec<String> = found.rows.into_iter().map(|(id, _)| id).collect();
        assert_eq!(store.redact_rows(&ids).unwrap(), ids);

        assert_eq!(detail_of(&store, "evt-pii-old"), serde_json::Value::Null);
        assert_eq!(detail_of(&store, "evt-ops-old"), serde_json::json!({"key": "value"}));
        assert_eq!(store.count(&Filter::default()).unwrap(), 2);

        // Idempotent: nothing left to list, and a repeat redact is harmless.
        assert_eq!(
            store.list_redaction_candidates(&cutoff, &codes).unwrap(),
            RedactionCandidates::default()
        );
        assert_eq!(store.redact_rows(&ids).unwrap(), ids);
        assert_eq!(detail_of(&store, "evt-pii-old"), serde_json::Value::Null);
        assert_eq!(store.count(&Filter::default()).unwrap(), 2);
    }

    /// On a table that also carries chain columns (Go adds them), a sealed
    /// row's detail is inside its hash and must not be touched.
    #[test]
    fn redaction_skips_sealed_rows() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        for id in ["evt-sealed", "evt-unsealed"] {
            let mut r = make_row(id, "USER_LOGIN");
            r.timestamp = days_ago(40);
            // Explicit seqs, so the rows are stored as given.
            if id == "evt-sealed" {
                r.monotonic_seq = 1;
                r.hash = Some("abc".into());
            } else {
                r.monotonic_seq = 2;
            }
            store.insert(&r).unwrap();
        }

        let codes = vec!["USER_LOGIN".to_string()];
        let found = store.list_redaction_candidates(&days_ago(30), &codes).unwrap();
        assert_eq!(found.rows, vec![("evt-unsealed".to_string(), 2)]);
        assert_eq!(found.skipped, 1);
        let all = vec!["evt-sealed".to_string(), "evt-unsealed".to_string()];
        store.redact_rows(&all).unwrap();
        assert_eq!(detail_of(&store, "evt-sealed"), serde_json::json!({"key": "value"}));
        assert_eq!(detail_of(&store, "evt-unsealed"), serde_json::Value::Null);
    }

    /// A sealed form-"2" row hashes without its detail, so it is redacted
    /// like an unsealed one; only sealed form-"1" rows are refused.
    #[test]
    fn redaction_covers_sealed_form_2_rows() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        for id in ["evt-form1", "evt-form2", "evt-unsealed"] {
            let mut r = make_row(id, "USER_LOGIN");
            r.timestamp = days_ago(40);
            store.insert(&r).unwrap();
        }
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "UPDATE audit_log SET hash = 'abc', canonical_form_id = '1' WHERE id = 'evt-form1';
                 UPDATE audit_log SET hash = '' WHERE id = 'evt-unsealed';",
            )
            .unwrap();

        let codes = vec!["USER_LOGIN".to_string()];
        let found = store.list_redaction_candidates(&days_ago(30), &codes).unwrap();
        assert_eq!(
            found.rows,
            vec![("evt-form2".to_string(), 2), ("evt-unsealed".to_string(), 3)]
        );
        assert_eq!(found.skipped, 1);
        let all = vec!["evt-form1".to_string(), "evt-form2".to_string(), "evt-unsealed".to_string()];
        store.redact_rows(&all).unwrap();
        assert_eq!(detail_of(&store, "evt-form1"), serde_json::json!({"key": "value"}));
        assert_eq!(detail_of(&store, "evt-form2"), serde_json::Value::Null);
        assert_eq!(detail_of(&store, "evt-unsealed"), serde_json::Value::Null);
        let salt: String = store
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT detail_salt FROM audit_log WHERE id = 'evt-form2'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(salt, "");
    }

    /// More ids and codes than SQLite binds in one statement.
    #[test]
    fn redaction_handles_more_ids_than_one_statement_binds() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let n = 1200;
        for i in 0..n {
            let mut r = make_row(&format!("evt-{i}"), "USER_LOGIN");
            r.timestamp = days_ago(40);
            store.insert(&r).unwrap();
        }
        // 40_000 is above SQLite's default per-statement variable limit.
        let mut codes: Vec<String> = (0..40_000).map(|i| format!("UNUSED_{i}")).collect();
        codes.push("USER_LOGIN".into());
        let found = store.list_redaction_candidates(&days_ago(30), &codes).unwrap();
        assert_eq!(found.rows.len(), n);
        assert_eq!(
            found.rows.iter().map(|(_, seq)| *seq).collect::<Vec<_>>(),
            (1..=n as u64).collect::<Vec<_>>()
        );

        let mut ids: Vec<String> = found.rows.into_iter().map(|(id, _)| id).collect();
        ids.extend((0..40_000).map(|i| format!("missing-{i}")));
        assert_eq!(store.redact_rows(&ids).unwrap(), ids);
        let rows = store.query(&Filter::default()).unwrap();
        assert_eq!(rows.len(), n);
        assert!(rows.iter().all(|r| r.detail.is_null()));
        assert_eq!(store.redact_rows(&ids).unwrap(), ids);
    }

    fn sealed(id: &str) -> Row {
        let mut r = make_row(id, "TEST");
        r.monotonic_seq = 1;
        r.prev_hash = Some("genesis".into());
        r.hash = Some("h1".into());
        r.canonical_form_id = Some("2".into());
        r.detail_salt = Some("salt".into());
        r.detail_commitment = Some("commit".into());
        r
    }

    fn chain_of(r: &Row) -> [Option<&str>; 5] {
        [
            r.prev_hash.as_deref(),
            r.hash.as_deref(),
            r.canonical_form_id.as_deref(),
            r.detail_salt.as_deref(),
            r.detail_commitment.as_deref(),
        ]
    }

    /// #139: a sealed row came back without its hash.
    #[test]
    fn chain_fields_round_trip() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let row = sealed("evt-sealed");
        store.insert(&row).unwrap();
        let got = store.query(&Filter::default()).unwrap();
        assert_eq!(chain_of(&got[0]), chain_of(&row));
        assert_eq!(chain_of(&store.list_unshipped(0).unwrap()[0]), chain_of(&row));
    }

    /// The store picks the seq, so a hash sealed over another one is
    /// replaced by the store's own seal.
    #[test]
    fn allocating_insert_replaces_chain_fields() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let mut row = sealed("evt-alloc");
        row.monotonic_seq = 0;
        row.prev_hash = Some("elsewhere".into());
        store.insert(&row).unwrap();
        let got = &store.query(&Filter::default()).unwrap()[0];
        assert_eq!(got.monotonic_seq, 1);
        assert_eq!(got.prev_hash.as_deref(), Some("genesis"));
        assert_eq!(got.canonical_form_id.as_deref(), Some("2"));
        assert_eq!(got.hash.as_deref().map(str::len), Some(64));
        assert_ne!(got.detail_salt.as_deref(), Some("salt"));
        assert_ne!(got.detail_commitment.as_deref(), Some("commit"));
        let rows = store.chain_rows(&Filter::default()).unwrap();
        assert!(crate::chain::verify_chain(&rows).ok);
    }

    /// A row with its own seq and no hash is stored as given.
    #[test]
    fn unsealed_row_reads_back_with_empty_hash_and_no_salt() {
        let store = SqliteStore::open(":memory:", "audit_log", false).unwrap();
        let mut row = make_row("evt-plain", "TEST");
        row.monotonic_seq = 1;
        store.insert(&row).unwrap();
        let got = &store.query(&Filter::default()).unwrap()[0];
        assert_eq!(chain_of(got), [Some(""), Some(""), Some("1"), None, None]);
    }

    /// A table an older fasten-core created gets the chain columns on open.
    #[test]
    fn open_adds_chain_columns_to_an_old_table() {
        let dir = std::env::temp_dir().join(format!("fasten-old-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.db");
        let _ = std::fs::remove_file(&path);
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE audit_log (
                    id TEXT PRIMARY KEY, wire_version TEXT NOT NULL DEFAULT '1',
                    origin_id TEXT NOT NULL, monotonic_seq INTEGER NOT NULL DEFAULT 0,
                    timestamp TEXT NOT NULL, code TEXT NOT NULL,
                    action TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info',
                    service_id TEXT NOT NULL DEFAULT '', source_node_id TEXT NOT NULL DEFAULT '',
                    tenant_id TEXT, actor TEXT NOT NULL DEFAULT '',
                    actor_kind TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT '',
                    method TEXT NOT NULL DEFAULT '', request_id TEXT NOT NULL DEFAULT '',
                    detail TEXT NOT NULL DEFAULT '{}', pii_in_detail INTEGER NOT NULL DEFAULT 0,
                    shipped_at TEXT, UNIQUE (source_node_id, monotonic_seq));
                 INSERT INTO audit_log (id, origin_id, timestamp, code, monotonic_seq)
                 VALUES ('evt-old', 'evt-old', '2026-05-07T00:00:00.000000Z', 'TEST', 1);",
            )
            .unwrap();
        let store = SqliteStore::open(path.to_str().unwrap(), "audit_log", false).unwrap();
        let mut row = sealed("evt-new");
        row.monotonic_seq = 2;
        store.insert(&row).unwrap();
        let got = store.query(&Filter::default()).unwrap();
        assert_eq!(chain_of(&got[0]), [Some(""), Some(""), Some("1"), None, None]);
        assert_eq!(chain_of(&got[1]), chain_of(&row));
        // Opening again finds the columns there.
        drop(store);
        SqliteStore::open(path.to_str().unwrap(), "audit_log", false).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A table that already has some chain columns, as the Go store creates
    /// them (salt and commitment NOT NULL), gets the rest.
    #[test]
    fn open_adds_only_the_missing_chain_columns() {
        let dir = std::env::temp_dir().join(format!("fasten-partial-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.db");
        let _ = std::fs::remove_file(&path);
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE audit_log (
                    id TEXT PRIMARY KEY, wire_version TEXT NOT NULL DEFAULT '1',
                    origin_id TEXT NOT NULL, monotonic_seq INTEGER NOT NULL DEFAULT 0,
                    timestamp TEXT NOT NULL, code TEXT NOT NULL,
                    action TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info',
                    service_id TEXT NOT NULL DEFAULT '', source_node_id TEXT NOT NULL DEFAULT '',
                    tenant_id TEXT, actor TEXT NOT NULL DEFAULT '',
                    actor_kind TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT '',
                    method TEXT NOT NULL DEFAULT '', request_id TEXT NOT NULL DEFAULT '',
                    detail TEXT NOT NULL DEFAULT '{}', pii_in_detail INTEGER NOT NULL DEFAULT 0,
                    shipped_at TEXT, hash TEXT NOT NULL DEFAULT '',
                    detail_salt TEXT NOT NULL DEFAULT '',
                    detail_commitment TEXT NOT NULL DEFAULT '',
                    UNIQUE (source_node_id, monotonic_seq));",
            )
            .unwrap();
        let store = SqliteStore::open(path.to_str().unwrap(), "audit_log", false).unwrap();
        let mut plain = make_row("evt-plain", "TEST");
        plain.monotonic_seq = 1;
        store.insert(&plain).unwrap();
        let mut row = sealed("evt-sealed");
        row.monotonic_seq = 2;
        store.insert(&row).unwrap();
        let got = store.query(&Filter::default()).unwrap();
        assert_eq!(chain_of(&got[0]), [Some(""), Some(""), Some("1"), None, None]);
        assert_eq!(chain_of(&got[1]), chain_of(&row));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn file_mode(path: &str) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Under the usual 022 umask SQLite alone would create these 0644. The
    /// test relies on that default: the umask is process-wide and tests run
    /// in threads, so it does not set one.
    #[cfg(unix)]
    #[test]
    fn new_file_and_wal_are_0600() {
        let db = TempDb::new("mode_new");
        let store = SqliteStore::open(&db.0, "audit_log", true).unwrap();
        store.insert(&make_row("evt-mode", "TEST")).unwrap();
        assert_eq!(file_mode(&db.0), 0o600);
        assert_eq!(file_mode(&format!("{}-wal", db.0)), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn existing_file_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let db = TempDb::new("mode_existing");
        std::fs::File::create(&db.0).unwrap();
        std::fs::set_permissions(&db.0, std::fs::Permissions::from_mode(0o644)).unwrap();
        SqliteStore::open(&db.0, "audit_log", true).unwrap();
        assert_eq!(file_mode(&db.0), 0o644);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_target_is_0600() {
        let target = TempDb::new("mode_target");
        let link = TempDb::new("mode_link");
        std::os::unix::fs::symlink(&target.0, &link.0).unwrap();
        let store = SqliteStore::open(&link.0, "audit_log", true).unwrap();
        store.insert(&make_row("evt-link", "TEST")).unwrap();
        assert_eq!(file_mode(&target.0), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn file_uri_is_0600() {
        let db = TempDb::new("mode uri");
        let uri = format!("file://{}?cache=private", db.0.replace(' ', "%20"));
        SqliteStore::open(&uri, "audit_log", true).unwrap();
        assert_eq!(file_mode(&db.0), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn read_only_file_uri_creates_nothing() {
        let db = TempDb::new("mode_ro");
        assert!(SqliteStore::open(&format!("file:{}?mode=ro", db.0), "audit_log", true).is_err());
        assert!(!std::path::Path::new(&db.0).exists());
    }

    #[cfg(unix)]
    #[test]
    fn file_uri_without_a_file_to_create_creates_nothing() {
        for param in ["immutable=1", "vfs=memdb"] {
            let db = TempDb::new("mode_nocreate");
            let _ = SqliteStore::open(&format!("file:{}?{param}", db.0), "audit_log", false);
            // Some SQLite versions create an empty file for immutable=1
            // themselves, with the umask; fasten must not create one 0600 first.
            let exists = std::path::Path::new(&db.0).exists();
            assert!(!exists || (param == "immutable=1" && file_mode(&db.0) == 0o644), "{param}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_uri_keeps_an_invalid_escape() {
        let db = TempDb::new("mode%zz%+f");
        SqliteStore::open(&format!("file:{}", db.0), "audit_log", true).unwrap();
        assert_eq!(file_mode(&db.0), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn file_uri_path_ends_at_nul() {
        let db = TempDb::new("mode_nul");
        SqliteStore::open(&format!("file:{}%00x.db", db.0), "audit_log", true).unwrap();
        assert_eq!(file_mode(&db.0), 0o600);
    }

    #[cfg(unix)]
    /// Many handles opening one file at once, new or in rollback-journal
    /// mode, all open: the switch to WAL must wait for the others.
    #[test]
    fn concurrent_opens_of_one_file_all_succeed() {
        for legacy in [false, true] {
            for round in 0..20 {
                let db = TempDb::new(&format!("conc_open_{legacy}_{round}"));
                if legacy {
                    Connection::open(&db.0)
                        .unwrap()
                        .execute_batch(
                            "CREATE TABLE audit_log (id TEXT PRIMARY KEY, origin_id TEXT NOT NULL,
                             monotonic_seq INTEGER NOT NULL DEFAULT 0, timestamp TEXT NOT NULL,
                             code TEXT NOT NULL, action TEXT NOT NULL DEFAULT '',
                             severity TEXT NOT NULL DEFAULT 'info', service_id TEXT NOT NULL DEFAULT '',
                             source_node_id TEXT NOT NULL DEFAULT '', tenant_id TEXT,
                             actor TEXT NOT NULL DEFAULT '', actor_kind TEXT NOT NULL DEFAULT '',
                             target TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT '',
                             domain TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '',
                             request_id TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}',
                             shipped_at TEXT)",
                        )
                        .unwrap();
                }
                let go = std::sync::Barrier::new(16);
                let failed: Vec<String> = std::thread::scope(|s| {
                    let handles: Vec<_> = (0..16)
                        .map(|_| {
                            s.spawn(|| {
                                go.wait();
                                SqliteStore::open(&db.0, "audit_log", true).err().map(|e| e.to_string())
                            })
                        })
                        .collect();
                    handles.into_iter().filter_map(|h| h.join().unwrap()).collect()
                });
                assert!(failed.is_empty(), "legacy={legacy} round {round}: {failed:?}");
            }
        }
    }

    #[test]
    fn file_uri_immutable_forms() {
        for (value, creates) in [("TRUE", false), ("7", false), ("0", true), ("off", true)] {
            let got = uri_file_path(&format!("/d/a.db?immutable={value}"));
            assert_eq!(got.as_deref() == Some(&b"/d/a.db"[..]), creates, "immutable={value}");
        }
    }
}
