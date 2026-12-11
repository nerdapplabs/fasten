//! Postgres store for the api or sys stream: the same table as the Python,
//! Go and JS Postgres stream stores (spec persistent-streams.md §2).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pg::types::ToSql;

use super::postgres::{
    check_pool_size, column_types, connect_client, connect_readonly_client, connection_lost, readable_columns,
    reconnect_failed, Pool, DEFAULT_POOL_SIZE, VALID_TIMEOUT,
};
use super::stream::{
    add_columns_sql, check_filter, count_sql, ddl, insert_sql, lifted_values, present, purge_sql, search_sql,
    select_sql, Stream, StreamFilter, StreamParam, StreamPayload, StreamStore,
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
    #[cfg_attr(not(test), expect(dead_code, reason = "held for its Drop, which stops the fill"))]
    fill: Option<Filler>,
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
    /// index it lacks but the `tenant_id` one, which its owner builds with
    /// `CREATE INDEX CONCURRENTLY`. Until a fill of `tenant_id` from each
    /// row's payload has finished, which marks the column with a comment,
    /// an open by a role that owns the table starts one after it returns,
    /// on a connection of its own, in batches that each commit; dropping
    /// the store stops it. `table` is a name or `schema.name`. `sslmode` is
    /// handled as for the audit store.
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
        let fill = fill_wanted(&mut client, table)?;
        Ok(Self {
            dsn: dsn.to_string(),
            table: table.to_string(),
            stream,
            lifted: stream.lifted().collect(),
            insert_sql,
            pool: Pool::new(pool_size, client),
            readonly: false,
            fill: fill.then(|| Filler::start(dsn, table)),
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
            fill: None,
        })
    }

    fn writable(&self) -> Result<(), Error> {
        if self.readonly { Err(super::stream::read_only(&self.table)) } else { Ok(()) }
    }

    /// Wait for the `tenant_id` fill the open started; whether it started one.
    #[cfg(test)]
    fn finish_fill(&self) -> bool {
        self.fill.as_ref().map(Filler::join).is_some()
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
/// table, CREATE INDEX would hold off every writer while it ran, so the
/// table's owner builds it with CREATE INDEX CONCURRENTLY.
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

/// Rows a fill batch spans, by `seq`.
const FILL_BATCH: i64 = 1000;

/// The comment on a `tenant_id` column every row of which was filled. Any
/// role reads it; only the table's owner may set it, so another role
/// leaves the fill to the owner.
const FILLED: &str = "fasten: filled from each payload";

/// Whether this role should fill the table's `tenant_id`: it owns the table
/// and the column is not marked [`FILLED`].
fn fill_wanted(client: &mut pg::Client, table: &str) -> Result<bool, Error> {
    let row = client.query_opt(
        "SELECT pg_has_role(c.relowner, 'USAGE') AND col_description(c.oid, a.attnum) IS DISTINCT FROM $2 \
         FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped \
         WHERE c.oid = to_regclass($1)",
        &[&table, &FILLED],
    )?;
    Ok(row.is_some_and(|r| r.get(0)))
}

fn mark_filled(client: &mut impl pg::GenericClient, table: &str) -> Result<(), Error> {
    Ok(client.batch_execute(&format!("COMMENT ON COLUMN {table}.tenant_id IS '{FILLED}'"))?)
}

/// The fill of `tenant_id` a writable open started, on its own thread and
/// connection. Dropping it stops the fill after the batch in hand.
struct Filler {
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Filler {
    fn start(dsn: &str, table: &str) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let (dsn, table, flag) = (dsn.to_owned(), table.to_owned(), stop.clone());
        let thread = std::thread::Builder::new()
            .name("fasten-tenant-fill".into())
            .spawn(move || {
                // A fill that fails leaves rows NULL, which a later writable
                // open fills.
                let _ = fill_tenant_id(&dsn, &table, &flag);
            })
            .ok();
        Self { stop, thread: Mutex::new(thread) }
    }

    /// Wait for the fill to end.
    fn join(&self) {
        let thread = self.thread.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(t) = thread {
            let _ = t.join();
        }
    }
}

impl Drop for Filler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.join();
    }
}

/// Copy each row's `tenant_id` from its payload into the column, as an
/// insert lifts it: a string without a NUL, else NULL. Each batch takes the
/// next `FILL_BATCH` rows by `seq` and commits on its own, so the table
/// stays readable and writable while it runs. The payloads are read
/// here, not cast in SQL, so one that is not JSON, or holds a `\u0000` that
/// `jsonb` refuses, cannot fail the fill.
fn fill_tenant_id(dsn: &str, table: &str, stop: &AtomicBool) -> Result<(), Error> {
    let mut c = connect_client(dsn)?;
    // One filler per table; another opener's fill leaves it to this one.
    let ours: bool = c
        .query_one("SELECT pg_try_advisory_lock(hashtextextended($1, 0))", &[&format!("fasten.fill.{table}")])?
        .get(0);
    if !ours {
        return Ok(());
    }
    // Rows stored after this are lifted on insert.
    let last: Option<i64> = c.query_one(format!("SELECT max(seq)::bigint FROM {table}").as_str(), &[])?.get(0);
    let window = format!(
        "SELECT max(seq)::bigint FROM (SELECT seq FROM {table} WHERE seq > $1::bigint ORDER BY seq LIMIT {FILL_BATCH}) w"
    );
    let select = format!(
        "SELECT seq::bigint, payload FROM {table} WHERE seq > $1::bigint AND seq <= $2::bigint \
         AND tenant_id IS NULL AND strpos(payload, '\"tenant_id\"') > 0"
    );
    let update = format!(
        "UPDATE {table} SET tenant_id = v.t FROM unnest($1::bigint[], $2::text[]) AS v(s, t) \
         WHERE seq = v.s AND tenant_id IS NULL"
    );
    let mut after = i64::MIN;
    while let Some(last) = last.filter(|l| after < *l) {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let Some(end) = c.query_one(window.as_str(), &[&after])?.get::<_, Option<i64>>(0) else { break };
        let (mut seqs, mut tenants) = (Vec::new(), Vec::new());
        for r in c.query(select.as_str(), &[&after, &end.min(last)])? {
            let tenant = super::stream::parse_payload(r.get(1))
                .ok()
                .and_then(|row| super::stream::lifted_text(&row, "tenant_id"))
                .filter(|t| !t.contains('\0'));
            if let Some(t) = tenant {
                seqs.push(r.get::<_, i64>(0));
                tenants.push(t);
            }
        }
        if !seqs.is_empty() {
            c.execute(update.as_str(), &[&seqs, &tenants])?;
        }
        after = end;
    }
    mark_filled(&mut c, table)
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
        Err(Error::Postgres(e)) if e.code() == Some(&pg::error::SqlState::INSUFFICIENT_PRIVILEGE) => {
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
        mark_filled(&mut tx, table)?;
        return Ok(tx.commit()?);
    }
    // IF NOT EXISTS: an opener that names the table differently (`t`,
    // `public.t`) takes another lock and may have just added it.
    for stmt in add_columns_sql(stream, table, true, |c| !m.columns.contains(&c)) {
        tx.batch_execute(&stmt)?;
    }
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

impl StreamStore for PostgresStreamStore {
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

    /// A table created without `tenant_id` gains it on a writable open,
    /// filled from each row's payload, and a tenant-scoped read matches on
    /// the column. The tenant index is not built on an existing table.
    #[test]
    fn an_old_table_gains_tenant_id_and_a_tenant_read_uses_it() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("old_api");
        let mut admin = connect_client(&dsn).unwrap();
        admin
            .batch_execute(&format!(
                "{}
                 INSERT INTO {table} (request_id, payload) VALUES ('old', '{{\"request_id\": \"old\", \"tenant_id\": \"t1\"}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('nul', '{{\"request_id\": \"nul\", \"tenant_id\": \"t1\", \"x\": \"\\u0000\"}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('bad', 'not json \"tenant_id\"');
                 INSERT INTO {table} (request_id, payload) VALUES ('num', '{{\"tenant_id\": 1}}');",
                old_api(&table)
            ))
            .unwrap();
        let t1 = StreamFilter { tenant_id: Some("t1".into()), ..Default::default() };
        let ro = PostgresStreamStore::connect_readonly(&dsn, &table, Stream::Api).unwrap();
        assert!(matches!(ro.count_matching(&t1), Err(Error::BadFilter(_))));
        drop(ro);
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap();
        assert!(s.finish_fill());
        s.insert(&row(json!({ "request_id": "a", "tenant_id": "t1" }))).unwrap();
        s.insert(&row(json!({ "request_id": "b", "tenant_id": "t2" }))).unwrap();
        let got: Vec<Value> = s.query(&t1, 10).unwrap().into_iter().map(|r| r["request_id"].clone()).collect();
        assert_eq!(got, [json!("a"), json!("nul"), json!("old")]);
        assert_eq!(s.count_matching(&t1).unwrap(), 3);
        let r = admin.query_one(&format!("SELECT tenant_id FROM {table} WHERE request_id = 'b'") as &str, &[]).unwrap();
        assert_eq!(r.get::<_, Option<String>>(0).as_deref(), Some("t2"));
        let unset: i64 =
            admin.query_one(&format!("SELECT COUNT(*) FROM {table} WHERE tenant_id IS NULL") as &str, &[]).unwrap().get(0);
        assert_eq!(unset, 2, "a payload that is not JSON, or whose tenant_id is no string, leaves it NULL");
        assert_eq!(tenant_indexes(&mut admin, &table), 0);
        let fresh = uniq("new_api");
        drop(PostgresStreamStore::connect(&dsn, &fresh, Stream::Api).unwrap());
        assert_eq!(tenant_indexes(&mut admin, &fresh), 1);
    }

    /// While an open fills `tenant_id` on a large table, another session
    /// reads and writes it, each statement within a second, and every row
    /// whose payload holds a tenant ends up with it.
    #[test]
    fn the_tenant_fill_leaves_the_table_readable_and_writable() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("fill_live");
        let mut admin = connect_client(&dsn).unwrap();
        admin
            .batch_execute(&format!(
                "{}
                 INSERT INTO {table} (request_id, payload)
                   SELECT 'r' || g, '{{\"request_id\": \"r' || g || '\", \"tenant_id\": \"t' || (g % 3) || '\"}}'
                   FROM generate_series(1, 300000) g;",
                old_api(&table)
            ))
            .unwrap();
        for stmt in ddl(Stream::Api, &table, &table, true).unwrap().iter().skip(1) {
            if !stmt.contains("(tenant_id)") {
                admin.batch_execute(stmt).unwrap();
            }
        }
        let opener = {
            let (dsn, table) = (dsn.clone(), table.clone());
            std::thread::spawn(move || PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap())
        };
        let mut live = connect_client(&dsn).unwrap();
        live.batch_execute("SET lock_timeout = '1s'").unwrap();
        let unfilled = format!("SELECT COUNT(*) FROM {table} WHERE request_id LIKE 'r%' AND tenant_id IS NULL");
        let has_column = "SELECT COUNT(*) FROM pg_attribute WHERE attrelid = to_regclass($1) AND attname = 'tenant_id'";
        let (started, mut during) = (std::time::Instant::now(), 0);
        loop {
            assert!(started.elapsed() < std::time::Duration::from_secs(120), "the fill did not finish");
            live.execute(&format!("INSERT INTO {table} (request_id, payload) VALUES ('live', '{{}}')") as &str, &[])
                .unwrap();
            live.query_one(&format!("SELECT COUNT(*) FROM {table} WHERE seq <= 100") as &str, &[]).unwrap();
            let column: i64 = admin.query_one(has_column, &[&table]).unwrap().get(0);
            if column == 1 && admin.query_one(unfilled.as_str(), &[]).unwrap().get::<_, i64>(0) == 0 {
                break;
            }
            during += 1;
        }
        assert!(during > 0);
        drop(opener.join().unwrap());
        let n: i64 = admin
            .query_one(&format!("SELECT COUNT(*) FROM {table} WHERE tenant_id = 't1'") as &str, &[])
            .unwrap()
            .get(0);
        assert_eq!(n, 100_000);
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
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

    /// A table whose owner added `tenant_id` by hand is filled on the
    /// owner's next writable open, past payloads that are not JSON or hold
    /// a `\u0000`; a role that does not own it opens it and leaves the fill.
    #[test]
    fn a_column_added_by_hand_is_filled_on_the_owners_next_open() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("by_hand");
        let mut admin = connect_client(&dsn).unwrap();
        admin
            .batch_execute(&format!(
                "{}
                 INSERT INTO {table} (request_id, payload) VALUES ('nul', '{{\"tenant_id\": \"t1\", \"x\": \"\\u0000\"}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('bad', 'not json \"tenant_id\"');
                 INSERT INTO {table} (request_id, payload) VALUES ('t1', '{{\"tenant_id\": \"t1\"}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('t2', '{{\"tenant_id\": \"t2\"}}');
                 ALTER TABLE {table} ADD COLUMN tenant_id TEXT;",
                old_api(&table)
            ))
            .unwrap();
        for stmt in ddl(Stream::Api, &table, &table, true).unwrap().iter().skip(1) {
            if !stmt.contains("(tenant_id)") {
                admin.batch_execute(stmt).unwrap();
            }
        }
        let role = limited_role(&mut admin, "public", &table, "public");
        let limited = PostgresStreamStore::connect(&as_role(&dsn, &role, "pw"), &table, Stream::Api).map(drop);
        admin.batch_execute(&format!("REVOKE ALL ON {table} FROM {role}; DROP OWNED BY {role}; DROP ROLE {role}")).unwrap();
        assert!(limited.is_ok(), "{limited:?}");
        assert_eq!(tenants(&mut admin, &table), []);
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap();
        let want: Vec<(String, String)> =
            [("nul", "t1"), ("t1", "t1"), ("t2", "t2")].iter().map(|(a, b)| ((*a).into(), (*b).into())).collect();
        let started = std::time::Instant::now();
        while tenants(&mut admin, &table) != want {
            assert!(started.elapsed() < std::time::Duration::from_secs(30), "{:?}", tenants(&mut admin, &table));
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        drop(s);
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// A table whose fill finished, or that a store created, is not filled
    /// again: a row left NULL since stays NULL.
    #[test]
    fn a_filled_table_does_no_fill_work_on_open() {
        let Some(dsn) = dsn() else { return };
        let mut admin = connect_client(&dsn).unwrap();
        let fresh = uniq("filled_new");
        drop(PostgresStreamStore::connect(&dsn, &fresh, Stream::Api).unwrap());
        let old = uniq("filled_old");
        admin
            .batch_execute(&format!(
                "{} INSERT INTO {old} (request_id, payload) VALUES ('t1', '{{\"tenant_id\": \"t1\"}}');",
                old_api(&old)
            ))
            .unwrap();
        let s = PostgresStreamStore::connect(&dsn, &old, Stream::Api).unwrap();
        assert!(s.finish_fill());
        drop(s);
        for table in [&fresh, &old] {
            admin
                .batch_execute(&format!(
                    "INSERT INTO {table} (request_id, payload) VALUES ('later', '{{\"tenant_id\": \"t1\"}}')"
                ))
                .unwrap();
            let s = PostgresStreamStore::connect(&dsn, table, Stream::Api).unwrap();
            assert!(!s.finish_fill(), "{table}");
            let later: Option<String> = admin
                .query_one(&format!("SELECT tenant_id FROM {table} WHERE request_id = 'later'") as &str, &[])
                .unwrap()
                .get(0);
            assert_eq!(later, None, "{table}");
            admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
        }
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
