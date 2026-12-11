//! Postgres store for the api or sys stream: the same table as the Python,
//! Go and JS Postgres stream stores (spec persistent-streams.md §2).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use pg::error::SqlState;
use pg::types::ToSql;

use super::postgres::{
    check_pool_size, column_types, connect_client, connect_readonly_client, connection_lost, readable_columns,
    reconnect_failed, Pool, DEFAULT_POOL_SIZE, VALID_TIMEOUT,
};
use super::stream::{
    add_columns_sql, check_filter, count_sql, ddl, fill_pass, fill_tenants, insert_sql, lifted_values, not_upgraded, present,
    purge_sql, search_sql, select_sql, Stream, StreamFilter, StreamParam, StreamPayload, StreamStore, TenantFill,
    TenantUpgrade, FILL_BATCH,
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
    /// Whether the table has `tenant_id` and a valid tenant index, which
    /// [`upgrade_tenant_column`] builds last; until then a tenant-scoped
    /// read would miss the rows it has not filled, so it is refused.
    tenant_ready: AtomicBool,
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
    /// index it lacks but the `tenant_id` one, which [`upgrade_tenant_column`]
    /// fills and builds; until it has, a tenant-scoped read is refused.
    /// Adding a column waits at most 2 s for the table's lock, then the open
    /// fails.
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
        let ready = tenant_ready(&mut client, table)?;
        Ok(Self {
            dsn: dsn.to_string(),
            table: table.to_string(),
            stream,
            lifted: stream.lifted().collect(),
            insert_sql,
            pool: Pool::new(pool_size, client),
            readonly: false,
            tenant_ready: AtomicBool::new(ready),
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
        let ready = tenant_ready(&mut client, table)?;
        Ok(Self {
            dsn: dsn.to_string(),
            table: table.to_string(),
            stream,
            lifted,
            insert_sql,
            pool: Pool::new(DEFAULT_POOL_SIZE, client),
            readonly: true,
            tenant_ready: AtomicBool::new(ready),
        })
    }

    fn writable(&self) -> Result<(), Error> {
        if self.readonly { Err(super::stream::read_only(&self.table)) } else { Ok(()) }
    }

    /// Refuse a filter on a column the table lacks, or on `tenant_id`
    /// before the table's tenant upgrade has finished. A refused tenant
    /// filter looks again, so a store opened before the upgrade serves
    /// tenant reads once it is done.
    fn check(&self, filter: &StreamFilter) -> Result<(), Error> {
        if filter.tenant_id.as_deref().is_none_or(str::is_empty) {
            return check_filter(&self.lifted, &self.table, filter);
        }
        if !self.tenant_ready.load(Ordering::Relaxed) {
            if !self.call(true, |c| tenant_ready_query(c, &self.table))? {
                return Err(not_upgraded(&self.table));
            }
            self.tenant_ready.store(true, Ordering::Relaxed);
        }
        let lifted: Vec<&str> = self.lifted.iter().copied().chain(["tenant_id"]).collect();
        check_filter(&lifted, &self.table, filter)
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

fn tenant_ready_query(c: &mut pg::Client, table: &str) -> Result<bool, pg::Error> {
    let name = super::object_name("idx", &split_table(table).1.to_lowercase(), "tnt", true);
    let row = c.query_one(
        "SELECT EXISTS (SELECT 1 FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid \
           JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attname = 'tenant_id' AND NOT a.attisdropped \
           WHERE x.indrelid = to_regclass($1) AND i.relname = $2 AND x.indisvalid)",
        &[&table, &name],
    )?;
    Ok(row.get(0))
}

/// Whether `table` has `tenant_id` and a valid tenant index.
fn tenant_ready(c: &mut pg::Client, table: &str) -> Result<bool, Error> {
    Ok(tenant_ready_query(c, table)?)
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

/// How long an upgrade waits for another upgrade of the same table.
const UPGRADE_WAIT: Duration = Duration::from_secs(60);

/// Upgrade `table`, a table of `stream` created before `tenant_id`, on a
/// connection of its own: add the column if it lacks it, fill it from each
/// row's payload in batches of rows by `seq` that each commit, pass after
/// pass until one fills nothing, then build its index with CREATE INDEX
/// CONCURRENTLY, dropping first one a failed build left invalid, and fill
/// once more the rows an older writer stored during the build. A missing
/// table is an error; nothing is created. Upgrades of one table, under any
/// of its names, run one at a time: one waits up to 60 s for another, on a
/// session advisory lock, so it needs a direct connection rather than a
/// pooler in transaction mode. A run that adds the column or builds or
/// rebuilds the index needs the table's owner; once both exist, SELECT and
/// UPDATE suffice.
pub fn upgrade_tenant_column(dsn: &str, table: &str, stream: Stream) -> Result<TenantUpgrade, Error> {
    upgrade_waiting(dsn, table, stream, UPGRADE_WAIT)
}

fn upgrade_waiting(dsn: &str, table: &str, stream: Stream, wait: Duration) -> Result<TenantUpgrade, Error> {
    validate_table_name(table)?;
    let mut c = connect_client(dsn)?;
    let oid: Option<u32> = c.query_one("SELECT to_regclass($1)::oid", &[&table])?.get(0);
    let Some(oid) = oid else { return Err(Error::Store(format!("table {table} does not exist"))) };
    lock_upgrade(&mut c, table, oid, wait)?;
    add_tenant_column(&mut c, table, stream)?;
    let keep = |t: &str| !t.contains('\0');
    let (filled, _) =
        fill_tenants(&mut PgFill::new(&mut c, table), table, keep).map_err(|e| needs(e, table, "SELECT and UPDATE on it"))?;
    super::stream::before_index();
    let index_built = build_tenant_index(&mut c, table, oid)?;
    // From the start: a sequence hands out `seq` before its row commits, so
    // an older writer's row can commit after the passes below the highest
    // `seq` they covered. This pass holds no lock writers wait on.
    let late = fill_pass(&mut PgFill::new(&mut c, table), &keep, i64::MIN)
        .map_err(|e| needs(e, table, "SELECT and UPDATE on it"))?;
    Ok(TenantUpgrade { filled: filled + late.filled, skipped: late.skipped, index_built })
}

/// Take the upgrade lock of the table `oid`, waiting at most `wait`. It is
/// polled, so no statement of this session waits holding a snapshot, which
/// the holder's CREATE INDEX CONCURRENTLY would wait for in turn. The lock
/// ends with the connection.
fn lock_upgrade(c: &mut pg::Client, table: &str, oid: u32, wait: Duration) -> Result<(), Error> {
    let deadline = Instant::now() + wait;
    while !c.query_one("SELECT pg_try_advisory_lock($1 | $2::oid::bigint)", &[&UPGRADE_LOCK, &oid])?.get::<_, bool>(0) {
        if Instant::now() >= deadline {
            let holder: Option<i32> = c
                .query_opt(
                    "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted AND objsubid = 1 \
                     AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                     AND classid = ($1::bigint >> 32)::oid AND objid = $2::oid",
                    &[&UPGRADE_LOCK, &oid],
                )?
                .map(|r| r.get(0));
            let holder = holder.map_or_else(|| "unknown".to_owned(), |p| p.to_string());
            return Err(Error::Store(format!(
                "another upgrade of {table} held its lock for over {} s (server pid {holder}); let it finish \
                 or end that session. A pooler in transaction mode can keep such a lock: run the upgrade on a \
                 direct connection",
                wait.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

fn add_tenant_column(c: &mut pg::Client, table: &str, stream: Stream) -> Result<(), Error> {
    let (schema, bare) = split_table(table);
    for attempt in 1..=ADD_COLUMN_TRIES {
        let m = missing(c, stream, bare, schema)?;
        if m.columns.is_empty() {
            return Ok(());
        }
        let mut tx = c.transaction()?;
        match add_columns(&mut tx, stream, table, |col| !m.columns.contains(&col)) {
            Ok(()) => return Ok(tx.commit()?),
            Err(e) if lock_wait_exceeded(&e) && attempt < ADD_COLUMN_TRIES => {
                drop(tx);
                std::thread::sleep(Duration::from_secs(1));
            }
            Err(e) if lock_wait_exceeded(&e) => {
                return Err(Error::Store(format!(
                    "could not add tenant_id to {table}: another session held a lock on it through \
                     {ADD_COLUMN_TRIES} waits of {ADD_COLUMN_WAIT}; run the upgrade again once it ends"
                )))
            }
            Err(e) => return Err(needs(e, table, "ownership of it, to add tenant_id")),
        }
    }
    Ok(())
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
    // No IF NOT EXISTS: under the upgrade lock the index is known absent,
    // so an index of that name is another table's, which is an error.
    c.batch_execute(&format!("CREATE INDEX CONCURRENTLY {name} ON {table}(tenant_id)"))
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
                 AND tenant_id IS NULL"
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
        self.check(filter)?;
        let (clause, values) = filter.where_clause(|n| format!("${n}"));
        if holds_nul(&values) {
            return Ok(Vec::new());
        }
        self.texts(&select_sql(&self.table, &clause, limit), &values)
    }

    fn count_matching(&self, filter: &StreamFilter) -> Result<u64, Error> {
        self.check(filter)?;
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

    /// A session that takes `lock` on `table` in a transaction, then
    /// commits when told or after `hold`, so a test that goes wrong fails
    /// rather than hangs. It returns once the lock is held.
    fn hold_lock(dsn: &str, table: &str, lock: &str, hold: std::time::Duration) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let (dsn, sql) = (dsn.to_owned(), format!("LOCK TABLE {table} IN {lock} MODE"));
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (end_tx, end_rx) = std::sync::mpsc::channel::<()>();
        let t = std::thread::spawn(move || {
            let mut c = connect_client(&dsn).unwrap();
            let mut tx = c.transaction().unwrap();
            tx.batch_execute(&sql).unwrap();
            held_tx.send(()).unwrap();
            let _ = end_rx.recv_timeout(hold);
            tx.commit().unwrap();
        });
        held_rx.recv().unwrap();
        (end_tx, t)
    }

    /// Wait until a session waits for an ACCESS EXCLUSIVE lock on `table`.
    fn wait_for_queued_alter(admin: &mut pg::Client, table: &str) {
        let started = std::time::Instant::now();
        let sql = format!(
            "SELECT COUNT(*) FROM pg_locks WHERE relation = '{table}'::regclass AND mode = 'AccessExclusiveLock' AND NOT granted"
        );
        while count(admin, &sql) == 0 {
            assert!(started.elapsed() < std::time::Duration::from_secs(5), "no ALTER queued on {table}");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// A writable open of a table created without `tenant_id` adds the
    /// column and nothing else: no row is filled and no tenant index is
    /// built. Until the upgrade builds the index, a tenant-scoped read is
    /// refused, by a store opened read-only or for writing; once it has,
    /// both serve it without opening again. A new table gets the index.
    #[test]
    fn a_tenant_read_waits_for_the_upgrade_and_an_open_adds_only_the_column() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("old_api");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 3);
        let t1 = StreamFilter { tenant_id: Some("t1".into()), ..Default::default() };
        let refused = |r: Result<u64, Error>| matches!(r, Err(Error::BadFilter(m)) if m.contains("has not finished its tenant upgrade"));
        let ro = PostgresStreamStore::connect_readonly(&dsn, &table, Stream::Api).unwrap();
        assert!(refused(ro.count_matching(&t1)));
        let s = PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap();
        s.insert(&row(json!({ "request_id": "a", "tenant_id": "t1" }))).unwrap();
        assert_eq!(tenants(&mut admin, &table), [("a".to_owned(), "t1".to_owned())]);
        assert_eq!(tenant_indexes(&mut admin, &table), 0);
        assert!(refused(s.count_matching(&t1)));
        assert!(matches!(s.query(&t1, 10), Err(Error::BadFilter(_))));
        assert_eq!(s.count_matching(&StreamFilter::default()).unwrap(), 4);
        upgrade_tenant_column(&dsn, &table, Stream::Api).unwrap();
        assert_eq!(s.count_matching(&t1).unwrap(), 2);
        assert_eq!(ro.count_matching(&t1).unwrap(), 2);
        let fresh = uniq("new_api");
        let s = PostgresStreamStore::connect(&dsn, &fresh, Stream::Api).unwrap();
        assert_eq!(tenant_indexes(&mut admin, &fresh), 1);
        assert_eq!(s.count_matching(&t1).unwrap(), 0);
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
        let (release, holder) = hold_lock(&dsn, &table, "ACCESS SHARE", std::time::Duration::from_secs(10));
        let opener = {
            let (dsn, table) = (dsn.clone(), table.clone());
            std::thread::spawn(move || {
                let started = std::time::Instant::now();
                (PostgresStreamStore::connect(&dsn, &table, Stream::Api).map(drop), started.elapsed())
            })
        };
        wait_for_queued_alter(&mut admin, &table);
        admin.batch_execute("SET statement_timeout = '5s'").unwrap();
        let started = std::time::Instant::now();
        let read = admin.query_one(&format!("SELECT COUNT(*) FROM {table}") as &str, &[]).map(drop);
        let reader = started.elapsed();
        let (opened, took) = opener.join().unwrap();
        let _ = release.send(());
        holder.join().unwrap();
        assert!(read.is_ok(), "{read:?}");
        let err = opened.unwrap_err().to_string();
        assert!(err.contains("lacks column tenant_id, and adding it waited over 2s for a lock"), "{err}");
        assert!(took < std::time::Duration::from_secs(4), "{took:?}");
        assert!(reader < std::time::Duration::from_secs(3), "{reader:?}");
        drop(PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap());
        let column = format!("SELECT COUNT(*) FROM pg_attribute WHERE attrelid = '{table}'::regclass AND attname = 'tenant_id'");
        assert_eq!(count(&mut admin, &column), 1);
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// The upgrade adds a missing `tenant_id` and fills it from each
    /// payload that gives a string, an escaped key included, past payloads
    /// that are not JSON or hold a `\u0000`; it builds the index and runs
    /// again finding nothing to do. A missing table is refused and not
    /// created.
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
                 INSERT INTO {table} (request_id, payload) VALUES ('esc', '{{\"tenant\\u005fid\": \"t2\"}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('nultenant', '{{\"tenant_id\": \"t\\u0000\"}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('bad', 'not json \"tenant_id\"');
                 INSERT INTO {table} (request_id, payload) VALUES ('num', '{{\"tenant_id\": 1}}');
                 INSERT INTO {table} (request_id, payload) VALUES ('none', '{{\"request_id\": \"none\"}}');",
                old_api(&table)
            ))
            .unwrap();
        let got = upgrade_tenant_column(&dsn, &table, Stream::Api).unwrap();
        assert_eq!(got, TenantUpgrade { filled: 3, skipped: 4, index_built: true });
        let want: Vec<(String, String)> =
            [("old", "t1"), ("nul", "t1"), ("esc", "t2")].iter().map(|(a, b)| ((*a).into(), (*b).into())).collect();
        assert_eq!(tenants(&mut admin, &table), want);
        assert!(valid_tenant_index(&mut admin, &table));
        assert_eq!(upgrade_tenant_column(&dsn, &table, Stream::Api).unwrap(), TenantUpgrade { filled: 0, skipped: 4, index_built: false });
        let absent = uniq("absent");
        let err = upgrade_tenant_column(&dsn, &absent, Stream::Api).unwrap_err().to_string();
        assert_eq!(err, format!("table {absent} does not exist"));
        assert_eq!(count(&mut admin, &format!("SELECT COUNT(*) FROM pg_class WHERE relname = '{absent}'")), 0);
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// The upgrade adds `tenant_id` once a lock on the table that held it
    /// off is released, and fails after five waits while it is held.
    #[test]
    fn the_upgrade_retries_adding_tenant_id_five_times() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("retry");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 3);
        let (release, holder) = hold_lock(&dsn, &table, "ACCESS SHARE", std::time::Duration::from_secs(3));
        let got = upgrade_tenant_column(&dsn, &table, Stream::Api);
        drop(release);
        holder.join().unwrap();
        assert_eq!(got.unwrap().filled, 3);
        let other = uniq("retry");
        old_table_with_rows(&mut admin, &other, 3);
        let (release, holder) = hold_lock(&dsn, &other, "ACCESS SHARE", std::time::Duration::from_secs(40));
        let started = std::time::Instant::now();
        let err = upgrade_tenant_column(&dsn, &other, Stream::Api).unwrap_err().to_string();
        let took = started.elapsed();
        let _ = release.send(());
        holder.join().unwrap();
        assert!(err.contains("could not add tenant_id") && err.contains("through 5 waits of 2s"), "{err}");
        assert!(took >= std::time::Duration::from_secs(10), "{took:?}");
        admin.batch_execute(&format!("DROP TABLE {table}; DROP TABLE {other}")).unwrap();
    }

    /// Rows an older writer stores while the upgrade runs, with
    /// `tenant_id` NULL, are filled before it returns.
    #[test]
    fn the_upgrade_fills_rows_an_older_writer_stores_while_it_runs() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("older_writer");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 100_000);
        drop(PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap());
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
        let got = upgrade_tenant_column(&dsn, &table, Stream::Api).unwrap();
        writer.join().unwrap();
        let older = count(&mut admin, &format!("SELECT COUNT(*) FROM {table} WHERE request_id = 'older'"));
        assert!(older > 50);
        assert_eq!(count(&mut admin, &format!("SELECT COUNT(*) FROM {table} WHERE tenant_id IS NULL")), 0);
        assert_eq!(got.filled, 100_000 + u64::try_from(older).unwrap());
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// A row an older writer stores after the last fill pass, before the
    /// index build, is filled when the upgrade returns and counted in
    /// `filled`.
    #[test]
    fn the_upgrade_fills_a_row_stored_just_before_the_index_build() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("late");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 10);
        let (late_dsn, late_table) = (dsn.clone(), table.clone());
        super::super::stream::BEFORE_INDEX.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                connect_client(&late_dsn)
                    .unwrap()
                    .batch_execute(&format!(
                        "INSERT INTO {late_table} (request_id, payload) VALUES ('late', '{{\"tenant_id\": \"t9\"}}')"
                    ))
                    .unwrap();
            }));
        });
        let got = upgrade_tenant_column(&dsn, &table, Stream::Api).unwrap();
        assert_eq!(count(&mut admin, &format!("SELECT COUNT(*) FROM {table} WHERE request_id = 'late' AND tenant_id = 't9'")), 1);
        assert_eq!(got, TenantUpgrade { filled: 11, skipped: 0, index_built: true });
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// No upgrade error carries the DSN's password: a wrong one, an
    /// unreachable host, or a DSN that does not parse.
    #[test]
    fn an_upgrade_error_carries_no_password() {
        let Some(dsn) = dsn() else { return };
        let mut bad = vec!["postgres://app:s3cretPW@127.0.0.1:1/app?connect_timeout=2".to_owned(), "postgres://app:s3cretPW@db:notaport/app".to_owned()];
        match with_password(&dsn, "s3cretPW") {
            Some(wrong) => bad.push(wrong),
            None => eprintln!("the test DSN is not a URL with a password: no wrong-password case"),
        }
        for bad in &bad {
            let err = upgrade_tenant_column(bad, "api_log", Stream::Api).unwrap_err().to_string();
            assert!(!err.contains("s3cretPW"), "{err}");
        }
    }

    /// A URL DSN with its password replaced by `password`, or None for one
    /// without a password or not in URL form.
    fn with_password(dsn: &str, password: &str) -> Option<String> {
        dsn.parse::<pg::Config>().ok()?.get_password()?;
        let (scheme, rest) = dsn.split_once("://")?;
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (user, host) = rest[..end].rsplit_once('@')?;
        let (user, _) = user.split_once(':')?;
        let swapped = format!("{scheme}://{user}:{password}@{host}{}", &rest[end..]);
        let config = swapped.parse::<pg::Config>().ok()?;
        (config.get_password() == Some(password.as_bytes())).then_some(swapped)
    }

    #[test]
    fn a_dsn_password_is_swapped_through_the_parsed_url() {
        let swap = |d: &str| with_password(d, "s3cretPW");
        assert_eq!(swap("postgres://u:p%40w@h:5432/db?sslmode=disable").as_deref(), Some("postgres://u:s3cretPW@h:5432/db?sslmode=disable"));
        assert_eq!(swap("postgresql://fasten:%66asten@h/db").as_deref(), Some("postgresql://fasten:s3cretPW@h/db"));
        assert_eq!(swap("postgres://u@h/db"), None);
        assert_eq!(swap("host=h user=u password=p"), None);
    }

    /// An upgrade whose session ends partway through the fill leaves the
    /// batches it committed; running it again fills the rest and builds the
    /// index.
    #[test]
    fn an_upgrade_cut_off_mid_fill_finishes_when_run_again() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("cut");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 200_000);
        drop(PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap());
        let upgrade = {
            let (dsn, table) = (dsn.clone(), table.clone());
            std::thread::spawn(move || upgrade_tenant_column(&dsn, &table, Stream::Api))
        };
        let filled = format!("SELECT COUNT(*) FROM {table} WHERE tenant_id IS NOT NULL");
        let started = std::time::Instant::now();
        while count(&mut admin, &filled) < 10_000 {
            assert!(started.elapsed() < std::time::Duration::from_secs(60));
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let killed = count(
            &mut admin,
            &format!(
                "SELECT COUNT(pg_terminate_backend(pid)) FROM pg_locks WHERE locktype = 'advisory' AND granted \
                 AND objsubid = 1 AND classid = {}::oid AND objid = '{table}'::regclass::oid",
                UPGRADE_LOCK >> 32
            ),
        );
        assert_eq!(killed, 1);
        assert!(upgrade.join().unwrap().is_err());
        let before = count(&mut admin, &filled);
        assert!(before > 0 && before < 200_000, "{before}");
        let got = upgrade_tenant_column(&dsn, &table, Stream::Api).unwrap();
        assert_eq!(got.filled, 200_000 - u64::try_from(before).unwrap());
        assert!(got.index_built);
        assert_eq!(count(&mut admin, &format!("SELECT COUNT(*) FROM {table} WHERE tenant_id IS NULL")), 0);
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// An upgrade that cannot take the table's upgrade lock gives up after
    /// its wait, naming the server pid that holds it.
    #[test]
    fn an_upgrade_waits_for_another_only_so_long() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("held");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 3);
        let mut other = connect_client(&dsn).unwrap();
        let pid: i32 = other
            .query_one(
                &format!("SELECT pg_backend_pid() FROM pg_advisory_lock({UPGRADE_LOCK} | '{table}'::regclass::oid::bigint)")
                    as &str,
                &[],
            )
            .unwrap()
            .get(0);
        let started = std::time::Instant::now();
        let err = upgrade_waiting(&dsn, &table, Stream::Api, std::time::Duration::from_secs(1)).unwrap_err().to_string();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(err.contains(&format!("held its lock for over 1 s (server pid {pid})")), "{err}");
        assert!(err.contains("direct connection"), "{err}");
        drop(other);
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
                    barrier.wait();
                    upgrade_tenant_column(&dsn, &name, Stream::Api)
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
    /// dropped and built again, and until then tenant reads are refused.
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
        let dup = StreamFilter { tenant_id: Some("dup".into()), ..Default::default() };
        assert!(matches!(s.count_matching(&dup), Err(Error::BadFilter(_))));
        assert_eq!(upgrade_tenant_column(&dsn, &table, Stream::Api).unwrap(), TenantUpgrade { filled: 0, skipped: 0, index_built: true });
        assert!(valid_tenant_index(&mut admin, &table));
        assert_eq!(tenant_indexes(&mut admin, &table), 1);
        assert_eq!(s.count_matching(&dup).unwrap(), 10);
        admin.batch_execute(&format!("DROP TABLE {table}")).unwrap();
    }

    /// While the upgrade runs on a large table, another session that waits
    /// at most 50 ms for a lock reads and writes it, through the fill and
    /// the index build, which is concurrent.
    #[test]
    fn the_upgrade_leaves_the_table_readable_and_writable() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("live");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 300_000);
        drop(PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap());
        let upgrade = {
            let (dsn, table) = (dsn.clone(), table.clone());
            std::thread::spawn(move || upgrade_tenant_column(&dsn, &table, Stream::Api))
        };
        let mut live = connect_client(&dsn).unwrap();
        live.batch_execute("SET lock_timeout = '50ms'; SET statement_timeout = '1s'").unwrap();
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
        let got = upgrade_tenant_column(&as_role(&dsn, &role, "pw"), &table, Stream::Api);
        admin.batch_execute(&format!("DROP TABLE {table}; DROP OWNED BY {role}; DROP ROLE {role}")).unwrap();
        let err = got.unwrap_err().to_string();
        assert!(err.starts_with(&format!("upgrading {table} needs SELECT and UPDATE on it: permission denied")), "{err}");
    }

    /// A role with SELECT and UPDATE but not ownership fills the rows, then
    /// is told the index needs the table's owner; the owner's run then
    /// fills nothing and builds it.
    #[test]
    fn a_non_owner_fills_and_the_owner_builds_the_index() {
        let Some(dsn) = dsn() else { return };
        let table = uniq("nonowner");
        let mut admin = connect_client(&dsn).unwrap();
        old_table_with_rows(&mut admin, &table, 5);
        drop(PostgresStreamStore::connect(&dsn, &table, Stream::Api).unwrap());
        let role = limited_role(&mut admin, "public", &table, "public");
        admin.batch_execute(&format!("GRANT UPDATE ON {table} TO {role}")).unwrap();
        let got = upgrade_tenant_column(&as_role(&dsn, &role, "pw"), &table, Stream::Api);
        let filled = count(&mut admin, &format!("SELECT COUNT(*) FROM {table} WHERE tenant_id IS NOT NULL"));
        let owner = upgrade_tenant_column(&dsn, &table, Stream::Api);
        admin.batch_execute(&format!("DROP TABLE {table}; DROP OWNED BY {role}; DROP ROLE {role}")).unwrap();
        let err = got.unwrap_err().to_string();
        assert!(
            err.starts_with(&format!("upgrading {table} needs ownership of it, to build idx_{table}_tnt: must be owner")),
            "{err}"
        );
        assert_eq!(filled, 5);
        assert_eq!(owner.unwrap(), TenantUpgrade { filled: 0, skipped: 0, index_built: true });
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
