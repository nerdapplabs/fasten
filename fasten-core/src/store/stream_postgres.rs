//! Postgres store for the api or sys stream: the same table as the Python,
//! Go and JS Postgres stream stores (spec persistent-streams.md §2).

use pg::error::SqlState;
use pg::types::ToSql;

use super::postgres::{
    check_pool_size, column_types, connect_client, connect_readonly_client, connection_lost, readable_columns,
    reconnect_failed, Pool, DEFAULT_POOL_SIZE, VALID_TIMEOUT,
};
use super::stream::{
    add_columns_sql, check_filter, count_sql, ddl, fill_tenants, insert_sql, lifted_values, present, purge_sql,
    search_sql, select_sql, Stream, StreamFilter, StreamParam, StreamPayload, StreamStore, TenantFill, TenantUpgrade,
    FILL_BATCH,
};
use crate::error::Error;
use crate::validate::{split_table, validate_table_name};

/// One stream's table in Postgres.
///
/// The store holds up to its pool size of connections, opened as calls
/// overlap. A connection found closed is opened again before the next call.
/// A read that loses its connection (a socket error, a closed client, or
/// SQLSTATE class 08 or 57 other than 57014) runs once more on a new one.
/// An insert or purge is never run again: it may have committed, and a
/// second purge would report another count, so it fails.
pub struct PostgresStreamStore {
    dsn: String,
    table: String,
    stream: Stream,
    /// The lifted columns the table has, which a read may filter on.
    lifted: Vec<&'static str>,
    insert_sql: String,
    pool: Pool<pg::Client>,
    readonly: bool,
}

impl std::fmt::Debug for PostgresStreamStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresStreamStore").field("table", &self.table).finish_non_exhaustive()
    }
}

fn boxed(v: &StreamParam) -> Box<dyn ToSql + Sync> {
    match v {
        StreamParam::Text(s) => Box::new(s.clone()),
        StreamParam::Int(n) => Box::new(*n),
    }
}

fn params(values: &[StreamParam]) -> Vec<Box<dyn ToSql + Sync>> {
    values.iter().map(boxed).collect()
}

/// Whether a filter value holds a NUL, which Postgres text cannot, so no
/// lifted column here holds one and the filter matches no row.
fn holds_nul(values: &[StreamParam]) -> bool {
    values.iter().any(|v| matches!(v, StreamParam::Text(t) if t.contains('\0')))
}

fn refs(boxed: &[Box<dyn ToSql + Sync>]) -> Vec<&(dyn ToSql + Sync)> {
    boxed.iter().map(AsRef::as_ref).collect()
}

/// A client to replace a lost or closed one.
fn reconnect(dsn: &str, readonly: bool) -> Result<pg::Client, Error> {
    if readonly { connect_readonly_client(dsn) } else { connect_client(dsn) }.map_err(|e| reconnect_failed(&e))
}

impl PostgresStreamStore {
    /// Connect to `dsn` and create the schema, `stream`'s table and its
    /// indexes if absent. A table that exists gains a column it lacks and an
    /// index it lacks but the `tenant_id` one, which
    /// [`StreamStore::upgrade_tenant_column`] builds and fills. Adding a
    /// column waits at most 2 s for the table's lock, then the open fails.
    /// `table` is a name or `schema.name`. `sslmode` is handled as for the
    /// audit store.
    pub fn connect(dsn: &str, table: &str, stream: Stream) -> Result<Self, Error> {
        Self::connect_pooled(dsn, table, stream, DEFAULT_POOL_SIZE)
    }

    /// [`PostgresStreamStore::connect`], with at most `pool_size`
    /// connections, 1 to [`MAX_POOL_SIZE`](super::postgres::MAX_POOL_SIZE);
    /// any other size is `Error::BadOption`.
    pub fn connect_pooled(dsn: &str, table: &str, stream: Stream, pool_size: usize) -> Result<Self, Error> {
        validate_table_name(table)?;
        check_pool_size(pool_size)?;
        let (schema, bare) = split_table(table);
        let ddl = ddl(stream, table, bare, true)?;
        let insert_sql = insert_sql(stream, table, |n| format!("${n}"))?;
        let mut client = connect_client(dsn)?;
        bootstrap(&mut client, stream, table, bare, schema, &ddl)?;
        Ok(Self {
            dsn: dsn.to_string(),
            table: table.to_string(),
            stream,
            lifted: stream.lifted().collect(),
            insert_sql,
            pool: Pool::new(pool_size, client),
            readonly: false,
        })
    }

    /// Open an existing stream table read-only: nothing is created or
    /// altered, and inserts and purges are refused, by the store and by the
    /// session. A missing table, one without the stream's columns, and one
    /// this role may not read are errors. The table is found along the
    /// `search_path`.
    pub fn connect_readonly(dsn: &str, table: &str, stream: Stream) -> Result<Self, Error> {
        validate_table_name(table)?;
        let (schema, bare) = split_table(table);
        let insert_sql = insert_sql(stream, table, |n| format!("${n}"))?;
        let mut client = connect_readonly_client(dsn)?;
        let types = readable_columns(&mut client, table, bare, schema, |n| stream.columns().iter().any(|c| c.name == n))?;
        let has = |c: &str| types.iter().any(|(n, _)| n == c);
        let missing = super::stream::missing_columns(stream, false, has);
        if !missing.is_empty() {
            return Err(Error::Store(format!("{table} is not a log table: no {}", missing.join(", "))));
        }
        let lifted = present(stream, has);
        Ok(Self {
            dsn: dsn.to_string(),
            table: table.to_string(),
            stream,
            lifted,
            insert_sql,
            pool: Pool::new(DEFAULT_POOL_SIZE, client),
            readonly: true,
        })
    }

    fn writable(&self) -> Result<(), Error> {
        if self.readonly { Err(super::stream::read_only(&self.table)) } else { Ok(()) }
    }

    /// Run `f` on the connection, opening one first when there is none or it
    /// has closed. With `retry`, a call that loses its connection runs once
    /// more on a new one. Without it the connection is checked first, so a
    /// session the server ended while idle is replaced rather than failing a
    /// call that cannot run again.
    fn call<T>(&self, retry: bool, f: impl Fn(&mut pg::Client) -> Result<T, pg::Error>) -> Result<T, Error> {
        let healthy = |c: &mut pg::Client| !c.is_closed() && (retry || c.is_valid(VALID_TIMEOUT).is_ok());
        let mut guard = self.pool.take(healthy, || reconnect(&self.dsn, self.readonly))?;
        for attempt in 0..2 {
            if guard.as_ref().is_none_or(pg::Client::is_closed) {
                *guard = None;
                *guard = Some(reconnect(&self.dsn, self.readonly)?);
            }
            let Some(client) = guard.as_mut() else { break };
            match f(client) {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let lost = connection_lost(&e) || client.is_closed();
                    if lost {
                        *guard = None;
                    }
                    if !(lost && retry && attempt == 0) {
                        return Err(e.into());
                    }
                }
            }
        }
        Err(Error::Store("connection lost".into()))
    }

    fn texts(&self, sql: &str, values: &[StreamParam]) -> Result<Vec<String>, Error> {
        let boxed = params(values);
        let refs = refs(&boxed);
        self.call(true, |c| c.query(sql, &refs).map(|rows| rows.iter().map(|r| r.get(0)).collect()))
    }
}

/// What opening a table for writing still has to create. A missing table
/// lacks everything.
struct Missing {
    table: bool,
    columns: Vec<&'static str>,
    /// The suffixes of the indexes to build, in [`Stream::indexes`] order.
    indexes: Vec<&'static str>,
}

impl Missing {
    fn is_nothing(&self) -> bool {
        !self.table && self.columns.is_empty() && self.indexes.is_empty()
    }

    /// What the table lacks, for an error.
    fn describe(&self, bare: &str) -> String {
        let mut parts = Vec::new();
        if !self.columns.is_empty() {
            let s = if self.columns.len() > 1 { "s" } else { "" };
            parts.push(format!("column{s} {}", self.columns.join(", ")));
        }
        if !self.indexes.is_empty() {
            let s = if self.indexes.len() > 1 { "es" } else { "" };
            let names: Vec<String> = self.indexes.iter().map(|i| super::object_name("idx", bare, i, true)).collect();
            parts.push(format!("index{s} {}", names.join(", ")));
        }
        parts.join(" and ")
    }
}

/// An index a writable open builds only with the table: on a large existing
/// table, CREATE INDEX would hold off every writer while it ran, so
/// [`StreamStore::upgrade_tenant_column`] builds it concurrently.
const OPTIONAL_INDEXES: [&str; 1] = ["tnt"];

/// What the table lacks of `stream`'s columns and indexes. With none, opening
/// it needs no DDL, and a role that may only read and insert can write to it.
fn missing(
    client: &mut impl pg::GenericClient,
    stream: Stream,
    bare: &str,
    schema: Option<&str>,
) -> Result<Missing, Error> {
    // Unquoted identifiers fold to lower case.
    let bare = bare.to_lowercase();
    let schema = schema.map(str::to_lowercase);
    let types = column_types(client, &bare, schema.as_deref())?;
    if types.is_empty() {
        return Ok(Missing {
            table: true,
            columns: stream.columns().iter().map(|c| c.name).collect(),
            indexes: stream.indexes().iter().map(|i| i.suffix).collect(),
        });
    }
    let columns = super::stream::missing_columns(stream, true, |c| types.iter().any(|(n, _)| n == c));
    // The table as an unqualified name finds it, along the search_path.
    let names: Vec<String> = client
        .query(
            "SELECT i.relname::text FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid \
             WHERE x.indrelid = to_regclass(CASE WHEN $1::text IS NULL THEN quote_ident($2) \
                                           ELSE quote_ident($1) || '.' || quote_ident($2) END)",
            &[&schema, &bare],
        )?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let indexes = stream
        .indexes()
        .iter()
        .map(|i| i.suffix)
        .filter(|s| !OPTIONAL_INDEXES.contains(s) && !names.contains(&super::object_name("idx", &bare, s, true)))
        .collect();
    Ok(Missing { table: false, columns, indexes })
}

fn bootstrap(
    client: &mut pg::Client,
    stream: Stream,
    table: &str,
    bare: &str,
    schema: Option<&str>,
    ddl: &[String],
) -> Result<(), Error> {
    let probe = missing(client, stream, bare, schema)?;
    if probe.is_nothing() {
        return Ok(());
    }
    let created = create_missing(client, stream, table, bare, schema, ddl);
    match created {
        Err(Error::Postgres(e)) if e.code() == Some(&SqlState::LOCK_NOT_AVAILABLE) => Err(Error::Store(format!(
            "{table} lacks {}, and adding it waited over {ADD_COLUMN_WAIT} for a lock another session holds on the \
             table (a long query or transaction); open it again once that ends, or open it read-only",
            probe.describe(&bare.to_lowercase())
        ))),
        Err(Error::Postgres(e)) if e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) => {
            let why = e.as_db_error().map_or_else(|| e.to_string(), |d| d.message().to_owned());
            Err(Error::Store(if probe.table {
                format!("table {table} does not exist and this role may not create it: {why}")
            } else {
                format!(
                    "{table} lacks {}, which opening it for writing adds, and this role may not: {why}; \
                     have the table's owner add them, or open it read-only",
                    probe.describe(&bare.to_lowercase())
                )
            }))
        }
        other => other,
    }
}

/// How long adding a column waits for the table's lock. ADD COLUMN takes
/// ACCESS EXCLUSIVE, and while it waits every later query on the table
/// queues behind it, so a long reader must not keep it waiting.
const ADD_COLUMN_WAIT: &str = "2s";

/// Add each column of `stream` that `has` says the table lacks, waiting at
/// most [`ADD_COLUMN_WAIT`] for the lock.
fn add_columns(
    tx: &mut pg::Transaction<'_>,
    stream: Stream,
    table: &str,
    has: impl Fn(&str) -> bool,
) -> Result<(), Error> {
    tx.batch_execute(&format!("SET LOCAL lock_timeout = '{ADD_COLUMN_WAIT}'"))?;
    for stmt in add_columns_sql(stream, table, true, has) {
        tx.batch_execute(&stmt)?;
    }
    Ok(())
}

fn lock_wait_exceeded(e: &Error) -> bool {
    matches!(e, Error::Postgres(e) if e.code() == Some(&SqlState::LOCK_NOT_AVAILABLE))
}

/// `e`, or for a privilege error, one saying upgrading `table` needs `what`.
fn needs(e: Error, table: &str, what: &str) -> Error {
    match e {
        Error::Postgres(e) if e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) => {
            let why = e.as_db_error().map_or_else(|| e.to_string(), |d| d.message().to_owned());
            Error::Store(format!("upgrading {table} needs {what}: {why}"))
        }
        e => e,
    }
}

/// Create what the table lacks. Columns and indexes go in transactions of
/// their own: ADD COLUMN holds the table's ACCESS EXCLUSIVE lock until
/// commit, which an index build would stretch.
fn create_missing(
    client: &mut pg::Client,
    stream: Stream,
    table: &str,
    bare: &str,
    schema: Option<&str>,
    ddl: &[String],
) -> Result<(), Error> {
    let Some((create, indexes)) = ddl.split_first() else {
        return Err(Error::Store("no CREATE TABLE for the stream table".into()));
    };
    let lock = format!("fasten.bootstrap.{table}");
    let mut tx = client.transaction()?;
    // Stores starting together on a new table race on CREATE TABLE.
    tx.execute("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", &[&lock])?;
    // Again under the lock: another opener may have done it meanwhile.
    let m = missing(&mut tx, stream, bare, schema)?;
    if m.table {
        if let Some(schema) = schema {
            tx.batch_execute(&format!("CREATE SCHEMA IF NOT EXISTS {schema}"))?;
        }
        tx.batch_execute(create)?;
        for stmt in indexes {
            tx.batch_execute(stmt)?;
        }
        return Ok(tx.commit()?);
    }
    // IF NOT EXISTS: an opener that names the table differently (`t`,
    // `public.t`) takes another lock and may have just added it.
    add_columns(&mut tx, stream, table, |c| !m.columns.contains(&c))?;
    tx.commit()?;
    if !m.indexes.is_empty() {
        let mut tx = client.transaction()?;
        tx.execute("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", &[&lock])?;
        for (stmt, index) in indexes.iter().zip(stream.indexes()) {
            if m.indexes.contains(&index.suffix) {
                tx.batch_execute(stmt)?;
            }
        }
        tx.commit()?;
    }
    Ok(())
}

/// The advisory lock class an upgrade holds, keyed with the table's OID,
/// so upgrades of one table, under any of its names, run one at a time.
const UPGRADE_LOCK: i64 = 0x6661_7374 << 32;

/// How many times an upgrade tries to add `tenant_id`, each waiting
/// [`ADD_COLUMN_WAIT`] for the table's lock.
const ADD_COLUMN_TRIES: u32 = 5;

impl PostgresStreamStore {
    fn upgrade(&self) -> Result<TenantUpgrade, Error> {
        self.writable()?;
        let table = self.table.as_str();
        let mut c = connect_client(&self.dsn)?;
        let oid: Option<u32> = c.query_one("SELECT to_regclass($1)::oid", &[&table])?.get(0);
        let Some(oid) = oid else { return Err(Error::Store(format!("table {table} does not exist"))) };
        // Polled, so no statement of this session waits holding a snapshot,
        // which the holder's CREATE INDEX CONCURRENTLY would wait for in
        // turn. The lock ends with the connection.
        let try_lock = "SELECT pg_try_advisory_lock($1 | $2::oid::bigint)";
        while !c.query_one(try_lock, &[&UPGRADE_LOCK, &oid])?.get::<_, bool>(0) {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        self.add_tenant_column(&mut c)?;
        let (filled, skipped) = fill_tenants(&mut PgFill::new(&mut c, table), table, |t| !t.contains('\0'))
            .map_err(|e| needs(e, table, "SELECT and UPDATE on it"))?;
        let index_built = build_tenant_index(&mut c, table, oid)?;
        Ok(TenantUpgrade { filled, skipped, index_built })
    }

    fn add_tenant_column(&self, c: &mut pg::Client) -> Result<(), Error> {
        let (schema, bare) = split_table(&self.table);
        for attempt in 1..=ADD_COLUMN_TRIES {
            let m = missing(c, self.stream, bare, schema)?;
            if m.columns.is_empty() {
                return Ok(());
            }
            let mut tx = c.transaction()?;
            match add_columns(&mut tx, self.stream, &self.table, |col| !m.columns.contains(&col)) {
                Ok(()) => return Ok(tx.commit()?),
                Err(e) if lock_wait_exceeded(&e) && attempt < ADD_COLUMN_TRIES => {
                    drop(tx);
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
                Err(e) if lock_wait_exceeded(&e) => {
                    return Err(Error::Store(format!(
                        "could not add tenant_id to {}: another session held a lock on it through \
                         {ADD_COLUMN_TRIES} waits of {ADD_COLUMN_WAIT}; run the upgrade again once it ends",
                        self.table
                    )))
                }
                Err(e) => return Err(needs(e, &self.table, "ownership of it, to add tenant_id")),
            }
        }
        Ok(())
    }
}

/// Build the `tenant_id` index with CREATE INDEX CONCURRENTLY, which
/// leaves writers running; one a failed build left invalid is dropped
/// first. Whether it built one.
fn build_tenant_index(c: &mut pg::Client, table: &str, oid: u32) -> Result<bool, Error> {
    let name = super::object_name("idx", &split_table(table).1.to_lowercase(), "tnt", true);
    let found = c.query_opt(
        "SELECT quote_ident(n.nspname) || '.' || quote_ident(i.relname), x.indisvalid \
         FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid JOIN pg_namespace n ON n.oid = i.relnamespace \
         WHERE x.indrelid = $1 AND i.relname = $2",
        &[&oid, &name],
    )?;
    let need = format!("ownership of it, to build {name}");
    match found {
        Some(r) if r.get::<_, bool>(1) => return Ok(false),
        Some(r) => c
            .batch_execute(&format!("DROP INDEX CONCURRENTLY IF EXISTS {}", r.get::<_, String>(0)))
            .map_err(|e| needs(e.into(), table, &need))?,
        None => {}
    }
    c.batch_execute(&format!("CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON {table}(tenant_id)"))
        .map_err(|e| needs(e.into(), table, &need))?;
    Ok(true)
}

/// A table's tenant fill over one connection. Each statement commits on its
/// own, so an UPDATE holds the row locks of one batch at most.
struct PgFill<'a> {
    c: &'a mut pg::Client,
    last: String,
    window: String,
    unfilled: String,
    set: String,
}

impl<'a> PgFill<'a> {
    fn new(c: &'a mut pg::Client, table: &str) -> Self {
        Self {
            c,
            last: format!("SELECT max(seq)::bigint FROM {table}"),
            window: format!(
                "SELECT max(seq)::bigint FROM (SELECT seq FROM {table} WHERE seq > $1::bigint ORDER BY seq LIMIT {FILL_BATCH}) w"
            ),
            unfilled: format!(
                "SELECT seq::bigint, payload FROM {table} WHERE seq > $1::bigint AND seq <= $2::bigint \
                 AND tenant_id IS NULL AND strpos(payload, '\"tenant_id\"') > 0"
            ),
            set: format!(
                "UPDATE {table} SET tenant_id = v.t FROM unnest($1::bigint[], $2::text[]) AS v(s, t) \
                 WHERE seq = v.s AND tenant_id IS NULL"
            ),
        }
    }
}

impl TenantFill for PgFill<'_> {
    fn last_seq(&mut self) -> Result<Option<i64>, Error> {
        Ok(self.c.query_one(self.last.as_str(), &[])?.get(0))
    }

    fn window_end(&mut self, after: i64) -> Result<Option<i64>, Error> {
        Ok(self.c.query_one(self.window.as_str(), &[&after])?.get(0))
    }

    fn unfilled(&mut self, after: i64, end: i64) -> Result<Vec<(i64, String)>, Error> {
        Ok(self.c.query(self.unfilled.as_str(), &[&after, &end])?.iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    fn set(&mut self, seqs: &[i64], tenants: &[String]) -> Result<u64, Error> {
        Ok(self.c.execute(self.set.as_str(), &[&seqs, &tenants])?)
    }
}

impl StreamStore for PostgresStreamStore {
    fn upgrade_tenant_column(&self) -> Result<TenantUpgrade, Error> {
        self.upgrade()
    }

    fn insert(&self, payload: &StreamPayload) -> Result<(), Error> {
        self.writable()?;
        // A NULL is bound with its column's type: INTEGER for status. A
        // TEXT column cannot hold a NUL, so a field holding one lifts as
        // NULL rather than failing the row; the payload keeps the value.
        let mut values: Vec<Box<dyn ToSql + Sync>> = lifted_values(self.stream, payload.row())
            .iter()
            .zip(self.stream.lifted())
            .map(|(v, field)| match v {
                Some(StreamParam::Text(t)) if t.contains('\0') => Box::new(None::<String>),
                Some(v) => boxed(v),
                None if field == "status" => Box::new(None::<i32>),
                None => Box::new(None::<String>),
            })
            .collect();
        values.push(Box::new(payload.text().to_owned()));
        let refs = refs(&values);
        self.call(false, |c| c.execute(self.insert_sql.as_str(), &refs)).map(|_| ())
    }

    fn payloads(&self, filter: &StreamFilter, limit: u32) -> Result<Vec<String>, Error> {
        check_filter(&self.lifted, &self.table, filter)?;
        let (clause, values) = filter.where_clause(|n| format!("${n}"));
        if holds_nul(&values) {
            return Ok(Vec::new());
        }
        self.texts(&select_sql(&self.table, &clause, limit), &values)
    }

    fn count_matching(&self, filter: &StreamFilter) -> Result<u64, Error> {
        check_filter(&self.lifted, &self.table, filter)?;
        let (clause, values) = filter.where_clause(|n| format!("${n}"));
        if holds_nul(&values) {
            return Ok(0);
        }
        let boxed = params(&values);
        let refs = refs(&boxed);
        let sql = count_sql(&self.table, &clause);
        let n: i64 = self.call(true, |c| c.query_one(sql.as_str(), &refs).map(|r| r.get(0)))?;
        Ok(n.unsigned_abs())
    }

    fn search_payloads(&self, q: &str, since: &str, until: Option<&str>, limit: u32) -> Result<Vec<String>, Error> {
        if super::term_matches_nothing(q) {
            return Ok(Vec::new());
        }
        let (sql, values) = search_sql(&self.table, q, since, until, limit, true);
        if holds_nul(&values) {
            return Ok(Vec::new());
        }
        self.texts(&sql, &values)
    }

    fn purge(&self, before: &str) -> Result<u64, Error> {
        self.writable()?;
        let (sql, cutoff) = purge_sql(&self.table, before, "$1")?;
        self.call(false, |c| c.execute(sql.as_str(), &[&cutoff]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    // Without FASTEN_TEST_POSTGRES_DSN these tests return early, unless
    // FASTEN_REQUIRE_POSTGRES=1 says they must run.
    fn dsn() -> Option<String> {
        let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok();
        assert!(
            dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
            "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
        );
        dsn
    }

    /// A table name no other run uses: a container's test process often
    /// gets the same pid as the last run's, so the time is in it too.
    fn uniq(prefix: &str) -> String {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        format!("{prefix}_{}_{n}_{t}", std::process::id())
    }

    fn row(v: Value) -> StreamPayload {
        match v {
            Value::Object(m) => StreamPayload::from_row(m),
            _ => unreachable!(),
        }
    }

    #[test]
    fn reads_and_appends_to_tables_python_and_go_created() {
        let Some(dsn) = dsn() else { return };
        let mut c = connect_client(&dsn).unwrap();
        // Python's DDL (stream_postgres.py) and Go's (stream_store_postgres.go).
        let py = uniq("py_syslog");
        let go = uniq("go_api");
        c.batch_execute(&format!(
            "CREATE TABLE {py} (seq BIGSERIAL PRIMARY KEY, request_id TEXT, timestamp TEXT, level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL);
             CREATE INDEX idx_{py}_req ON {py}(request_id);
             INSERT INTO {py} (request_id, timestamp, level, service_id, event, payload) VALUES ('r-py', '2026-01-01T00:00:00.000000Z', 'info', 'pysvc', 'py_event', '{{\"request_id\": \"r-py\", \"event\": \"py_event\", \"level\": \"info\", \"n\": 1.0}}');
             CREATE TABLE {go} (seq BIGSERIAL PRIMARY KEY, request_id TEXT, timestamp TEXT, level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL);
             INSERT INTO {go} (request_id, method, path, status, payload) VALUES ('r-go', 'GET', '/go', 200, '{{\"method\":\"GET\",\"path\":\"/go\",\"request_id\":\"r-go\",\"status\":200}}');"
        ))
        .unwrap();
        for (table, stream, filter) in [
            (&py, Stream::Sys, StreamFilter { event: Some("py_event".into()), ..Default::default() }),
            (&go, Stream::Api, StreamFilter { status: Some(200), ..Default::default() }),
        ] {
            let s = PostgresStreamStore::connect(&dsn, table, stream).unwrap();
            assert_eq!(s.query(&filter, 10).unwrap().len(), 1, "{table}");
            s.insert(&row(json!({ "request_id": "r-rust", "event": "py_event", "status": 200 }))).unwrap();
            assert_eq!(s.count_matching(&filter).unwrap(), 2, "{table}");
            assert_eq!(s.query(&filter, 10).unwrap()[0]["request_id"], "r-rust");
        }
        // The stored payload text reads back as Python wrote it.
        let s = PostgresStreamStore::connect(&dsn, &py, Stream::Sys).unwrap();
        let f = StreamFilter { request_id: Some("r-py".into()), ..Default::default() };
        assert_eq!(s.payloads(&f, 1).unwrap()[0], r#"{"request_id": "r-py", "event": "py_event", "level": "info", "n": 1.0}"#);
    }

    /// `dsn` signing in as `role` with password `pw`.
    fn as_role(dsn: &str, role: &str, pw: &str) -> String {
        let (scheme, rest) = dsn.split_once("://").unwrap();
        let host = match (rest.find('@'), rest.find('/')) {
            (Some(at), slash) if slash.is_none_or(|s| at < s) => &rest[at + 1..],
            _ => rest,
        };
        format!("{scheme}://{role}:{pw}@{host}")
    }

    /// A writer role needs no CREATE once the table exists: one granted only
    /// SELECT and INSERT, and USAGE on the seq sequence, opens it and writes.
    #[test]
    fn a_role_that_may_only_read_and_insert_opens_and_writes() {
        let Some(dsn) = dsn() else { return };
        let schema = uniq("grants");
        let table = format!("{schema}.syslog");
        let role = uniq("writer");
        let mut admin = connect_client(&dsn).unwrap();
        admin.batch_execute(&format!("CREATE SCHEMA {schema}")).unwrap();
        drop(PostgresStreamStore::connect(&dsn, &table, Stream::Sys).unwrap());
        admin
            .batch_execute(&format!(
                "CREATE ROLE {role} LOGIN PASSWORD 'pw';
                 GRANT USAGE ON SCHEMA {schema} TO {role};
                 GRANT SELECT, INSERT ON {table} TO {role};
                 GRANT USAGE ON SEQUENCE {schema}.syslog_seq_seq TO {role};"
            ))
            .unwrap();
        let wrote = PostgresStreamStore::connect(&as_role(&dsn, &role, "pw"), &table, Stream::Sys)
            .and_then(|s| s.insert(&row(json!({ "request_id": "limited", "event": "x" }))));
        let n: i64 = admin.query_one(&format!("SELECT COUNT(*) FROM {table} WHERE request_id = 'limited'") as &str, &[]).unwrap().get(0);
        admin.batch_execute(&format!("DROP SCHEMA {schema} CASCADE; DROP OWNED BY {role}; DROP ROLE {role}")).unwrap();
        assert!(wrote.is_ok(), "{wrote:?}");
        assert_eq!(n, 1);
    }

    /// A new syslog table has no api columns; one created with them opens,
    /// takes rows with those columns NULL, and refuses a filter on them.
    #[test]
    fn a_syslog_table_has_its_own_columns() {
        let Some(dsn) = dsn() else { return };
        let mut admin = connect_client(&dsn).unwrap();
        let fresh = uniq("sys_new");
        drop(PostgresStreamStore::connect(&dsn, &fresh, Stream::Sys).unwrap());
        let cols: Vec<String> = column_types(&mut admin, &fresh, None).unwrap().into_iter().map(|(n, _)| n).collect();
        assert_eq!(cols, ["seq", "request_id", "timestamp", "level", "service_id", "event", "tenant_id", "payload"]);
        let old = uniq("sys_old");
        drop(PostgresStreamStore::connect(&dsn, &old, Stream::Api).unwrap());
        let s = PostgresStreamStore::connect(&dsn, &old, Stream::Sys).unwrap();
        s.insert(&row(json!({ "request_id": "r", "event": "e", "method": "GET", "status": 200 }))).unwrap();
        assert_eq!(s.query(&StreamFilter::default(), 1).unwrap()[0]["status"], 200);
        let r = admin.query_one(&format!("SELECT method, status FROM {old}") as &str, &[]).unwrap();
        assert_eq!((r.get::<_, Option<String>>(0), r.get::<_, Option<i32>>(1)), (None, None));
        let f = StreamFilter { status: Some(200), ..Default::default() };
        assert!(matches!(s.count_matching(&f), Err(Error::BadFilter(_))));
        let ro = PostgresStreamStore::connect_readonly(&dsn, &fresh, Stream::Sys).unwrap();
        assert!(matches!(ro.query(&f, 1), Err(Error::BadFilter(_))));
        assert!(PostgresStreamStore::connect_readonly(&dsn, &fresh, Stream::Api).is_err());
    }

    /// The api table as a store before `tenant_id` created it, with an
    /// INTEGER seq as a table made by hand may have.
    fn old_api(table: &str) -> String {
        format!("CREATE TABLE {table} (seq SERIAL PRIMARY KEY, request_id TEXT, timestamp TEXT, level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL);")
    }

    /// How many indexes `table` has on `tenant_id`.
    fn tenant_indexes(admin: &mut pg::Client, table: &str) -> i64 {
        admin
            .query_one("SELECT COUNT(*) FROM pg_indexes WHERE tablename = $1 AND indexdef LIKE '%(tenant_id)'", &[&table])
            .unwrap()
            .get(0)
    }

    /// The rows of `table` whose `tenant_id` is set, by `request_id`.
    fn tenants(admin: &mut pg::Client, table: &str) -> Vec<(String, String)> {
        admin
            .query(&format!("SELECT request_id, tenant_id FROM {table} WHERE tenant_id IS NOT NULL ORDER BY seq") as &str, &[])
            .unwrap()
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect()
    }

    fn count(admin: &mut pg::Client, sql: &str) -> i64 {
        admin.query_one(sql, &[]).unwrap().get(0)
    }

    /// `table` as a store before `tenant_id` left it: every index but the
    /// tenant one, and `n` rows whose payloads name tenants t0, t1 and t2.
    fn old_table_with_rows(admin: &mut pg::Client, table: &str, n: i64) {
        admin
            .batch_execute(&format!(
                "{}
                 INSERT INTO {table} (request_id, payload)
                   SELECT 'r' || g, '{{\"request_id\": \"r' || g || '\", \"tenant_id\": \"t' || (g % 3) || '\"}}'
                   FROM generate_series(1, {n}) g;",
                old_api(table)
            ))
            .unwrap();
        for stmt in ddl(Stream::Api, table, table, true).unwrap().iter().skip(1) {
            if !stmt.contains("(tenant_id)") {
                admin.batch_execute(stmt).unwrap();
            }
        }
    }

    /// Whether `table` has a valid, non-unique index named `idx_<table>_tnt`.
    fn valid_tenant_index(admin: &mut pg::Client, table: &str) -> bool {
        admin
            .query_one(
                "SELECT COUNT(*) FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid \
                 WHERE x.indrelid = to_regclass($1) AND i.relname = $2 AND x.indisvalid AND NOT x.indisunique",
                &[&table, &format!("idx_{table}_tnt")],
            )
            .unwrap()
            .get::<_, i64>(0)
            == 1
    }

    /// A writable open of a table created without `tenant_id` adds the
    /// column and nothing else: no row is filled, then or later, and no
    /// tenant index is built. A new table gets the index.
    #[test]
    fn an_open_adds_tenant_id_and_nothing_else() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("old_api");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 3);
        let t1 = StreamFilter { tenant_id: Some("t1".into()), ..Default::default() };
        let ro = PostgresStreamStore::connect_readonly(&dsn, &table, Stream::Api).unwrap();
        assert!(matches!(ro.count_matching(&t1), Err(Error::BadFilter(m)) if m.ends_with("until its tenant upgrade runs")));
        drop(ro);
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap();
        s.insert(&row(json!({ "request_id": "a", "tenant_id": "t1" }))).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert_eq!(tenants(&mut admin, &table), [("a".to_owned(), "t1".to_owned())]);
        assert_eq!(s.count_matching(&t1).unwrap(), 1);
        drop(s);
        assert_eq!(tenant_indexes(&mut admin, &table), 0);
        let fresh = uniq("new_api");
        drop(PostgresStreamStore::connect(&dsn, &fresh, Stream::Api).unwrap());
        assert_eq!(tenant_indexes(&mut admin, &fresh), 1);
        admin.batch_execute(&format!("DROP TABLE {table}; DROP TABLE {fresh}")).unwrap();
    }

    /// While another session holds a lock on a table without `tenant_id`,
    /// a writable open waits at most 2 s to add it, then fails saying why,
    /// and a reader queued behind it waits no longer. Once the lock is
    /// gone, the open adds the column.
    #[test]
    fn an_open_waits_at_most_two_seconds_to_add_tenant_id() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("locked");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 3);
        let mut long = connect_client(&dsn).unwrap();
        let mut tx = long.transaction().unwrap();
        tx.query(&format!("SELECT COUNT(*) FROM {table}") as &str, &[]).unwrap();
        let opener = {
            let (dsn, table) = (dsn.clone(), table.clone());
            std::thread::spawn(move || {
                let started = std::time::Instant::now();
                (PostgresStreamStore::connect(&dsn, &table, Stream::Api).map(drop), started.elapsed())
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        let started = std::time::Instant::now();
        count(&mut admin, &format!("SELECT COUNT(*) FROM {table}"));
        let reader = started.elapsed();
        let (opened, took) = opener.join().unwrap();
        tx.commit().unwrap();
        let err = opened.unwrap_err().to_string();
        assert!(err.contains("lacks column tenant_id, and adding it waited over 2s for a lock"), "{err}");
        assert!(took < std::time::Duration::from_secs(4), "{took:?}");
        assert!(reader < std::time::Duration::from_secs(3), "{reader:?}");
        drop(PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap());
        let column = format!("SELECT COUNT(*) FROM pg_attribute WHERE attrelid = '{table}'::regclass AND attname = 'tenant_id'");
        assert_eq!(count(&mut admin, &column), 1);
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// The upgrade adds a missing `tenant_id`, fills it from each payload
    /// that gives a string, past payloads that are not JSON or hold a
    /// `\u0000`, builds the index concurrently, and runs again finding
    /// nothing to do. A store opened read-only refuses it.
    #[test]
    fn the_upgrade_fills_tenant_id_and_builds_its_index() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("upgrade");
        let mut admin = connect_client(&dsn).unwrap();
        admin
            .batch_execute(&format!(
                "{}
                 INSERT INTO {table} (request_id, payload) VALUES ('old', '{{\"request_id\": \"old\", \"tenant_id\": \"t1\"}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('nul', '{{\"tenant_id\": \"t1\", \"x\": \"\\u0000\"}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('nultenant', '{{\"tenant_id\": \"t\\u0000\"}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('bad', 'not json \"tenant_id\"');
                 INSERT INTO {table} (request_id, payload) VALUES ('num', '{{\"tenant_id\": 1}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('none', '{{\"request_id\": \"none\"}}');",
                old_api(&table)
            ))
            .unwrap();
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap();
        // As an owner who dropped it by hand, so the upgrade adds it.
        admin.batch_execute(&format!("ALTER TABLE {table} DROP COLUMN tenant_id")).unwrap();
        let ro = PostgresStreamStore::connect_readonly(&dsn, &table, Stream::Api).unwrap();
        assert!(ro.upgrade_tenant_column().is_err());
        let got = s.upgrade_tenant_column().unwrap();
        assert_eq!(got, TenantUpgrade { filled: 2, skipped: 3, index_built: true });
        let want: Vec<(String, String)> = [("old", "t1"), ("nul", "t1")].iter().map(|(a, b)| ((*a).into(), (*b).into())).collect();
        assert_eq!(tenants(&mut admin, &table), want);
        assert!(valid_tenant_index(&mut admin, &table));
        drop(s);
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap();
        let t1 = StreamFilter { tenant_id: Some("t1".into()), ..Default::default() };
        assert_eq!(s.count_matching(&t1).unwrap(), 2);
        assert_eq!(s.upgrade_tenant_column().unwrap(), TenantUpgrade { filled: 0, skipped: 3, index_built: false });
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// Rows an older writer stores while the upgrade runs, with
    /// `tenant_id` NULL, are filled before it returns.
    #[test]
    fn the_upgrade_fills_rows_an_older_writer_stores_while_it_runs() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("older_writer");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 100_000);
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap();
        let writer = {
            let (dsn, table) = (dsn.clone(), table.clone());
            std::thread::spawn(move || {
                let mut c = connect_client(&dsn).unwrap();
                let insert = format!("INSERT INTO {table} (request_id, payload) VALUES ('older', '{{\"tenant_id\": \"t1\"}}')");
                let started = std::time::Instant::now();
                // Until the fill has begun, then 50 more.
                while count(&mut c, &format!("SELECT COUNT(*) FROM {table} WHERE tenant_id IS NOT NULL")) == 0 {
                    assert!(started.elapsed() < std::time::Duration::from_secs(60));
                    c.batch_execute(&insert).unwrap();
                }
                for _ in 0..50 {
                    c.batch_execute(&insert).unwrap();
                }
            })
        };
        let got = s.upgrade_tenant_column().unwrap();
        writer.join().unwrap();
        let older = count(&mut admin, &format!("SELECT COUNT(*) FROM {table} WHERE request_id = 'older'"));
        assert!(older > 50);
        assert_eq!(count(&mut admin, &format!("SELECT COUNT(*) FROM {table} WHERE tenant_id IS NULL")), 0);
        assert_eq!(got.filled, 100_000 + u64::try_from(older).unwrap());
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// Two upgrades of one table, named `t` and `public.t`, run one after
    /// the other: both succeed, each row is filled once and one index is
    /// built.
    #[test]
    fn two_upgrades_of_one_table_under_two_names_both_finish() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("twice");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 30_000);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = [table.clone(), format!("public.{table}")]
            .into_iter()
            .map(|name| {
                let (dsn, barrier) = (dsn.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let s = PostgresStreamStore::connect(&dsn, &name, Stream::Api).unwrap();
                    barrier.wait();
                    s.upgrade_tenant_column()
                })
            })
            .collect();
        let got: Vec<TenantUpgrade> = handles.into_iter().map(|h| h.join().unwrap().unwrap()).collect();
        assert_eq!(got.iter().map(|g| g.filled).sum::<u64>(), 30_000, "{got:?}");
        assert_eq!(got.iter().filter(|g| g.index_built).count(), 1, "{got:?}");
        assert!(valid_tenant_index(&mut admin, &table));
        assert_eq!(tenant_indexes(&mut admin, &table), 1);
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// A tenant index a failed CREATE INDEX CONCURRENTLY left invalid is
    /// dropped and built again.
    #[test]
    fn an_invalid_tenant_index_is_built_again() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("invalid");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 10);
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap();
        admin.batch_execute(&format!("UPDATE {table} SET tenant_id = 'dup'")).unwrap();
        let failed = admin.batch_execute(&format!("CREATE UNIQUE INDEX CONCURRENTLY idx_{table}_tnt ON {table}(tenant_id)"));
        assert!(failed.is_err());
        assert_eq!(tenant_indexes(&mut admin, &table), 1);
        assert!(!valid_tenant_index(&mut admin, &table));
        assert_eq!(s.upgrade_tenant_column().unwrap(), TenantUpgrade { filled: 0, skipped: 0, index_built: true });
        assert!(valid_tenant_index(&mut admin, &table));
        assert_eq!(tenant_indexes(&mut admin, &table), 1);
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// While the upgrade runs on a large table, another session reads and
    /// writes it, each statement within a second.
    #[test]
    fn the_upgrade_leaves_the_table_readable_and_writable() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("live");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 300_000);
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap();
        let upgrade = std::thread::spawn(move || s.upgrade_tenant_column());
        let mut live = connect_client(&dsn).unwrap();
        live.batch_execute("SET lock_timeout = '1s'; SET statement_timeout = '1s'").unwrap();
        let mut during = 0;
        while !upgrade.is_finished() {
            live.batch_execute(&format!("INSERT INTO {table} (request_id, payload) VALUES ('live', '{{}}')")).unwrap();
            count(&mut live, &format!("SELECT COUNT(*) FROM {table} WHERE seq <= 100"));
            during += 1;
        }
        let got = upgrade.join().unwrap().unwrap();
        assert!(during > 10, "{during}");
        assert_eq!(got.filled, 300_000);
        assert_eq!(count(&mut admin, &format!("SELECT COUNT(*) FROM {table} WHERE tenant_id = 't1'")), 100_000);
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// A role without UPDATE on the table is told the upgrade needs it.
    #[test]
    fn an_upgrade_without_update_names_the_privilege() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("noupdate");
        let mut admin = connect_client(&dsn).unwrap();
        drop(PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap());
        admin
            .batch_execute(&format!("INSERT INTO {table} (request_id, payload) VALUES ('old', '{{\"tenant_id\": \"t1\"}}')"))
            .unwrap();
        let role = limited_role(&mut admin, "public", &table, "public");
        let got = PostgresStreamStore::connect(&as_role(&dsn, &role, "pw"), &table, Stream::Api)
            .and_then(|s| s.upgrade_tenant_column());
        admin.batch_execute(&format!("DROP TABLE {table}; DROP OWNED BY {role}; DROP ROLE {role}")).unwrap();
        let err = got.unwrap_err().to_string();
        assert!(err.starts_with(&format!("upgrading {table} needs SELECT and UPDATE on it: permission denied")), "{err}");
    }

    /// A role granted SELECT and INSERT on `table`, USAGE on `schema` and on
    /// its seq sequence, and `search_path`.
    fn limited_role(admin: &mut pg::Client, schema: &str, table: &str, search_path: &str) -> String {
        let role = uniq("writer");
        admin
            .batch_execute(&format!(
                "CREATE ROLE {role} LOGIN PASSWORD 'pw';
                 ALTER ROLE {role} SET search_path = {search_path};
                 GRANT USAGE ON SCHEMA {schema} TO {role};
                 GRANT SELECT, INSERT ON {schema}.{table} TO {role};
                 GRANT USAGE ON SEQUENCE {schema}.{table}_seq_seq TO {role};"
            ))
            .unwrap();
        role
    }

    /// A table with every column, missing an index, gets it on a writable
    /// open, but not the tenant index; a role that may only read and insert
    /// then opens it without DDL.
    #[test]
    fn a_missing_index_is_built_but_not_the_tenant_index() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("noidx");
        let mut admin = connect_client(&dsn).unwrap();
        drop(PostgresStreamStore::connect(&dsn, &table, Stream::Sys).unwrap());
        admin.batch_execute(&format!("DROP INDEX idx_{table}_evt; DROP INDEX idx_{table}_tnt")).unwrap();
        drop(PostgresStreamStore::connect(&dsn, &table, Stream::Sys).unwrap());
        let has = |admin: &mut pg::Client, idx: &str| -> bool {
            admin.query_one("SELECT to_regclass($1) IS NOT NULL", &[&idx]).unwrap().get(0)
        };
        assert!(has(&mut admin, &format!("idx_{table}_evt")));
        assert!(!has(&mut admin, &format!("idx_{table}_tnt")));
        let role = limited_role(&mut admin, "public", &table, "public");
        let wrote = PostgresStreamStore::connect(&as_role(&dsn, &role, "pw"), &table, Stream::Sys)
            .and_then(|s| s.insert(&row(json!({ "event": "limited", "tenant_id": "t1" }))));
        admin.batch_execute(&format!("DROP TABLE {table}; DROP OWNED BY {role}; DROP ROLE {role}")).unwrap();
        assert!(wrote.is_ok(), "{wrote:?}");
    }

    /// A complete table in a schema later on the `search_path` opens without
    /// DDL for a role that may only read and insert.
    #[test]
    fn a_complete_table_later_on_the_search_path_opens_without_ddl() {
        let Some(dsn) = dsn() else { return };
        let schema = uniq("cx");
        let mut admin = connect_client(&dsn).unwrap();
        admin.batch_execute(&format!("CREATE SCHEMA {schema}")).unwrap();
        let table = uniq("later");
        drop(PostgresStreamStore::connect(&dsn, &format!("{schema}.{table}"), Stream::Api).unwrap());
        let role = limited_role(&mut admin, &schema, &table, &format!("public, {schema}"));
        let wrote = PostgresStreamStore::connect(&as_role(&dsn, &role, "pw"), &table, Stream::Api)
            .and_then(|s| s.insert(&row(json!({ "request_id": "limited" }))));
        let n: i64 =
            admin.query_one(&format!("SELECT COUNT(*) FROM {schema}.{table}") as &str, &[]).unwrap().get(0);
        admin.batch_execute(&format!("DROP SCHEMA {schema} CASCADE; DROP OWNED BY {role}; DROP ROLE {role}")).unwrap();
        assert!(wrote.is_ok(), "{wrote:?}");
        assert_eq!(n, 1);
    }

    /// A role that may only read and insert, opening a table that lacks a
    /// column for writing, is told what the table lacks.
    #[test]
    fn a_limited_role_on_an_incomplete_table_is_told_what_it_lacks() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("incomplete");
        let mut admin = connect_client(&dsn).unwrap();
        admin.batch_execute(&old_api(&table)).unwrap();
        admin.batch_execute(&format!("CREATE INDEX idx_{table}_req ON {table}(request_id)")).unwrap();
        let role = limited_role(&mut admin, "public", &table, "public");
        let got = PostgresStreamStore::connect(&as_role(&dsn, &role, "pw"), &table, Stream::Api).map(drop);
        let missing = PostgresStreamStore::connect(&as_role(&dsn, &role, "pw"), &uniq("absent"), Stream::Api).map(drop);
        admin.batch_execute(&format!("DROP TABLE {table}; DROP OWNED BY {role}; DROP ROLE {role}")).unwrap();
        let idx = ["ts", "lvl", "svc", "evt", "mth", "pth", "sts"].map(|s| format!("idx_{table}_{s}")).join(", ");
        assert_eq!(
            got.unwrap_err().to_string(),
            format!(
                "{table} lacks column tenant_id and indexes {idx}, which opening it for writing adds, and this role \
                 may not: must be owner of table {table}; have the table's owner add them, or open it read-only"
            )
        );
        let missing = missing.unwrap_err().to_string();
        assert!(missing.contains("does not exist and this role may not create it: permission denied"), "{missing}");
    }

    /// A session the server ended while idle (a restart, an idle timeout)
    /// is replaced before an insert, so the row is stored.
    #[test]
    fn an_insert_after_the_session_ended_while_idle_is_stored() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("idle");
        // One connection, so the next call meets the ended session.
        let s = PostgresStreamStore::connect_pooled(&dsn, &table, Stream::Api, 1).unwrap();
        s.insert(&row(json!({ "request_id": "before" }))).unwrap();
        assert_eq!(kill(&dsn, &table), 1);
        s.insert(&row(json!({ "request_id": "after" }))).unwrap();
        assert_eq!(s.count_matching(&StreamFilter::default()).unwrap(), 2, "each row once");
    }

    /// An insert whose connection ends while it runs fails and is not run
    /// again: it may have committed.
    #[test]
    fn an_insert_that_loses_its_connection_is_not_run_again() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("lost");
        let s = PostgresStreamStore::connect_pooled(&dsn, &table, Stream::Api, 1).unwrap();
        let mut admin = connect_client(&dsn).unwrap();
        admin
            .batch_execute(&format!(
                "CREATE SEQUENCE {table}_calls;
                 CREATE FUNCTION {table}_kill() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN
                     IF NEW.request_id = 'kill' THEN
                         PERFORM nextval('{table}_calls');
                         PERFORM pg_terminate_backend(pg_backend_pid());
                     END IF;
                     RETURN NULL;
                 END $$;
                 CREATE CONSTRAINT TRIGGER {table}_kill AFTER INSERT ON {table}
                     DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {table}_kill();"
            ))
            .unwrap();
        assert!(s.insert(&row(json!({ "request_id": "kill" }))).is_err());
        let calls: i64 = admin
            .query_one(&format!("SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM {table}_calls") as &str, &[])
            .unwrap()
            .get(0);
        assert_eq!(calls, 1, "run once");
        s.insert(&row(json!({ "request_id": "after" }))).unwrap();
        assert_eq!(s.count_matching(&StreamFilter::default()).unwrap(), 1);
        admin.batch_execute(&format!("DROP TABLE IF EXISTS {table}; DROP SEQUENCE IF EXISTS {table}_calls; DROP FUNCTION IF EXISTS {table}_kill()")).ok();
    }

    /// End the sessions whose last query named `table`; how many.
    fn kill(dsn: &str, table: &str) -> u64 {
        let mut admin = connect_client(dsn).unwrap();
        admin
            .query(
                &format!(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND datname = current_database() AND query LIKE '%{table}%'"
                ),
                &[],
            )
            .unwrap()
            .len() as u64
    }

    #[test]
    fn a_lost_connection_reruns_reads_but_not_a_purge() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("rerun");
        // One connection, so the next call meets the ended session.
        let s = PostgresStreamStore::connect_pooled(&dsn, &table, Stream::Api, 1).unwrap();
        s.insert(&row(json!({ "request_id": "a", "timestamp": "2026-01-01T00:00:00.000000Z" }))).unwrap();
        s.insert(&row(json!({ "request_id": "b" }))).unwrap();
        assert_eq!(kill(&dsn, &table), 1);
        assert_eq!(s.payloads(&StreamFilter::default(), 0).unwrap().len(), 2);
        assert_eq!(kill(&dsn, &table), 1);
        assert_eq!(s.search_payloads("request_id", "", None, 0).unwrap().len(), 2);
        assert_eq!(kill(&dsn, &table), 1);
        assert_eq!(s.count_matching(&StreamFilter::default()).unwrap(), 2);
        // A purge checks its connection first, so an ended session is
        // replaced before it runs.
        assert_eq!(kill(&dsn, &table), 1);
        assert_eq!(s.purge("2026-01-02").unwrap(), 1);
        assert_eq!(s.count_matching(&StreamFilter::default()).unwrap(), 1);
    }

    #[test]
    fn a_server_error_carries_the_server_message() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("big");
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap();
        // Postgres refuses an index entry larger than its page allows, and
        // random text does not compress below that.
        let mut x = 0x9e37_79b9_u32;
        let path: String = (0..20_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                char::from(b'a' + u8::try_from(x % 26).unwrap())
            })
            .collect();
        let err = s.insert(&row(json!({ "path": format!("/{path}") }))).unwrap_err().to_string();
        assert!(err.starts_with("postgres: db error: "), "{err}");
        assert!(err.len() > "postgres: db error: ".len(), "{err}");
        assert!(err.contains("(SQLSTATE 54000)"), "{err}");
    }

    #[test]
    fn a_schema_qualified_table_is_created() {
        let Some(dsn) = dsn() else { return };
        let table = format!("{}.syslog", uniq("logs"));
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Sys).unwrap();
        s.insert(&row(json!({ "event": "x", "timestamp": "2026-01-01T00:00:00.000000Z" }))).unwrap();
        assert_eq!(s.purge("2026-01-02").unwrap(), 1);
        assert!(matches!(PostgresStreamStore::connect(&dsn, "a.b.c", Stream::Sys), Err(Error::InvalidTableName(_))));
    }
}
