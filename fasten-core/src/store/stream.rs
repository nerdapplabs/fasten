//! What the api and sys stream stores share (spec persistent-streams.md):
//! the table layouts, the lifted columns, the read filters and the search
//! pattern. The `SQLite` and Postgres stream stores of every SDK use the same
//! tables, so one SDK can read and append to what another wrote.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::Error;
use crate::validate::validate_table_name;

/// One api or sys row: a JSON object, stored whole as the `payload` text.
pub type StreamRow = Map<String, Value>;

/// The stream a log table holds, which decides its columns (spec §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stream {
    Api,
    Sys,
}

impl Stream {
    /// `"api"` or `"sys"`; any other name is `UnknownStream`.
    pub fn parse(name: &str) -> Result<Self, Error> {
        match name {
            "api" => Ok(Self::Api),
            "sys" => Ok(Self::Sys),
            other => Err(Error::UnknownStream(other.to_owned())),
        }
    }

    pub(crate) fn columns(self) -> &'static [super::schema::Column] {
        match self {
            Self::Api => &super::schema::API_COLUMNS,
            Self::Sys => &super::schema::SYSLOG_COLUMNS,
        }
    }

    pub(crate) fn indexes(self) -> &'static [super::schema::Index] {
        match self {
            Self::Api => &super::schema::API_INDEXES,
            Self::Sys => &super::schema::SYSLOG_INDEXES,
        }
    }

    /// The lifted columns, in table order: every column but `seq` and
    /// `payload`.
    pub fn lifted(self) -> impl Iterator<Item = &'static str> {
        self.columns().iter().map(|c| c.name).filter(|n| !matches!(*n, "seq" | "payload"))
    }
}

/// Filters for a stream read. Every field is an exact match and an empty
/// string is no filter; `since` and `until` bound the timestamp text,
/// inclusive (spec §4).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StreamFilter {
    pub level: Option<String>,
    pub request_id: Option<String>,
    pub service_id: Option<String>,
    pub event: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    /// The status column is a 32-bit INTEGER.
    pub status: Option<i32>,
    /// The row's `tenant_id`, from its own column, so a tenant-scoped read
    /// is served by an index.
    pub tenant_id: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
}

/// A value bound to a stream query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamParam {
    Text(String),
    Int(i32),
}

impl StreamFilter {
    /// The columns the filters that apply match on, `timestamp` for a bound.
    pub(crate) fn columns(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = self.equalities().into_iter().map(|(c, _)| c).collect();
        if self.status.is_some() {
            out.push("status");
        }
        if [&self.since, &self.until].iter().any(|b| b.as_deref().is_some_and(|s| !s.is_empty())) {
            out.push("timestamp");
        }
        out
    }

    /// The text filters that apply, as (column, value).
    pub(crate) fn equalities(&self) -> Vec<(&'static str, &str)> {
        [
            ("level", &self.level),
            ("request_id", &self.request_id),
            ("service_id", &self.service_id),
            ("event", &self.event),
            ("method", &self.method),
            ("path", &self.path),
            ("tenant_id", &self.tenant_id),
        ]
        .into_iter()
        .filter_map(|(col, v)| v.as_deref().filter(|s| !s.is_empty()).map(|s| (col, s)))
        .collect()
    }

    /// The WHERE clause (with a leading space, or empty) and its values.
    /// `placeholder(n)` renders the n-th parameter, counting from 1. The
    /// column names are fixed; every value is a parameter. For the stream
    /// stores of this crate and the SDK; not a stable API.
    #[doc(hidden)]
    pub fn where_clause(&self, placeholder: impl Fn(usize) -> String) -> (String, Vec<StreamParam>) {
        let mut conds = Vec::new();
        let mut params = Vec::new();
        for (col, v) in self.equalities() {
            params.push(StreamParam::Text(v.to_string()));
            conds.push(format!("{col} = {}", placeholder(params.len())));
        }
        if let Some(status) = self.status {
            params.push(StreamParam::Int(status));
            conds.push(format!("status = {}", placeholder(params.len())));
        }
        // A missing timestamp compares as "", as in the ring.
        for (bound, op) in [(&self.since, ">="), (&self.until, "<=")] {
            if let Some(ts) = bound.as_deref().filter(|s| !s.is_empty()) {
                params.push(StreamParam::Text(ts.to_string()));
                conds.push(format!("COALESCE(timestamp, '') {op} {}", placeholder(params.len())));
            }
        }
        let clause = if conds.is_empty() { String::new() } else { format!(" WHERE {}", conds.join(" AND ")) };
        (clause, params)
    }

    /// Whether `row` passes the filters, for a stream kept in memory.
    pub fn matches(&self, row: &StreamRow) -> bool {
        let eq = self.equalities().into_iter().all(|(col, v)| row.get(col).and_then(Value::as_str) == Some(v));
        let status = self.status.is_none_or(|want| lifted_status(row) == Some(want));
        let ts = row_timestamp(row);
        let since = self.since.as_deref().filter(|s| !s.is_empty()).is_none_or(|s| ts.as_str() >= s);
        let until = self.until.as_deref().filter(|s| !s.is_empty()).is_none_or(|s| ts.as_str() <= s);
        eq && status && since && until
    }
}

/// The row's timestamp text, or "" when it has none.
fn row_timestamp(row: &StreamRow) -> String {
    match row.get("timestamp") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// The value of a lifted text column: the field when it is a string, else
/// NULL.
pub fn lifted_text(row: &StreamRow, field: &str) -> Option<String> {
    row.get(field).and_then(Value::as_str).map(str::to_string)
}

/// The value of the status column: the field when it is an integer, or a
/// string of digits, that fits 32 bits; else NULL.
pub fn lifted_status(row: &StreamRow) -> Option<i32> {
    match row.get("status")? {
        Value::Number(n) => n.as_i64().and_then(|n| i32::try_from(n).ok()),
        Value::String(s) => {
            let t = s.trim();
            let digits = t.strip_prefix('-').unwrap_or(t);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            t.parse().ok()
        }
        _ => None,
    }
}

/// The values of `stream`'s lifted columns, in [`Stream::lifted`] order.
/// `None` is NULL.
pub fn lifted_values(stream: Stream, row: &StreamRow) -> Vec<Option<StreamParam>> {
    stream
        .lifted()
        .map(|f| match f {
            "status" => lifted_status(row).map(StreamParam::Int),
            f => lifted_text(row, f).map(StreamParam::Text),
        })
        .collect()
}

/// A row to store: the JSON object and its text, which are the same row by
/// construction.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamPayload {
    row: StreamRow,
    text: String,
}

impl StreamPayload {
    /// A row from JSON text as a writer rendered it, kept as given. Anything
    /// but a JSON object is `BadRow`.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let text = text.trim();
        let Value::Object(row) = serde_json::from_str(text)? else {
            return Err(Error::BadRow("a stream row must be a JSON object".into()));
        };
        Ok(Self { row, text: text.to_owned() })
    }

    /// `row`, rendered as compact JSON.
    pub fn from_row(row: StreamRow) -> Self {
        let text = payload_text(&row);
        Self { row, text }
    }

    pub fn row(&self) -> &StreamRow {
        &self.row
    }

    pub fn text(&self) -> &str {
        &self.text
    }
}

/// One stream's table. A row is stored with its payload text as the writer
/// rendered it. `payloads` and `search_payloads` return that text unchanged,
/// so an integer past 64 bits or a float written `1.0` reads back as
/// written; `query` and `search` decode it, and an integer past 64 bits
/// becomes a float.
pub trait StreamStore: Send + Sync {
    /// Store one row: its text as the payload, its lifted fields in their
    /// columns.
    fn insert(&self, payload: &StreamPayload) -> Result<(), Error>;

    /// The payload texts of up to `limit` rows matching `filter`, newest
    /// first; 0 means no limit.
    fn payloads(&self, filter: &StreamFilter, limit: u32) -> Result<Vec<String>, Error>;

    /// How many rows match `filter`, with no limit.
    fn count_matching(&self, filter: &StreamFilter) -> Result<u64, Error>;

    /// The payload texts of rows within `[since, until]` whose payload holds
    /// `q`, ignoring case, newest first, at most `limit` (0 for all). `%`,
    /// `_` and `\` in `q` match literally; a `q` with a NUL matches no row.
    fn search_payloads(&self, q: &str, since: &str, until: Option<&str>, limit: u32) -> Result<Vec<String>, Error>;

    /// Delete rows with a timestamp before `before` and return how many.
    /// `before` is an RFC 3339 timestamp or a date, compared in the
    /// canonical form. Rows without a timestamp are kept.
    fn purge(&self, before: &str) -> Result<u64, Error>;

    /// [`StreamStore::payloads`], decoded.
    fn query(&self, filter: &StreamFilter, limit: u32) -> Result<Vec<StreamRow>, Error> {
        decode(&self.payloads(filter, limit)?)
    }

    /// [`StreamStore::search_payloads`], decoded.
    fn search(&self, q: &str, since: &str, until: Option<&str>, limit: u32) -> Result<Vec<StreamRow>, Error> {
        decode(&self.search_payloads(q, since, until, limit)?)
    }
}

/// Upgrade a table of `stream` created before `tenant_id`, opening nothing
/// but its own connection: add the column if the table lacks it, fill it
/// from each row's payload, and build its index. `backend` is `"sqlite"`
/// (`connstr` a file path) or `"postgres"` (`connstr` a DSN). A missing
/// table or file is an error; nothing is created. It blocks until done and
/// may be run again at any time, alongside writers and readers. Until it
/// has built the index, a store refuses a tenant-scoped read of the table.
/// See `stream_postgres::upgrade_tenant_column` and
/// `stream_sqlite::upgrade_tenant_column` for each backend.
pub fn upgrade_tenant_column(backend: &str, connstr: &str, table: &str, stream: Stream) -> Result<TenantUpgrade, Error> {
    #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
    let _ = (connstr, table, stream);
    match backend {
        #[cfg(feature = "sqlite")]
        "sqlite" => super::stream_sqlite::upgrade_tenant_column(connstr, table, stream),
        #[cfg(feature = "postgres")]
        "postgres" => super::stream_postgres::upgrade_tenant_column(connstr, table, stream),
        other => Err(Error::UnknownBackend(other.to_owned())),
    }
}

/// What [`upgrade_tenant_column`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TenantUpgrade {
    /// Rows whose `tenant_id` it filled from their payload.
    pub filled: u64,
    /// Rows it left without one, as an insert would: a payload that is not
    /// JSON or has no string `tenant_id` (on `PostgreSQL`, also one holding
    /// a NUL). Rows that never named a tenant are among them.
    pub skipped: u64,
    /// Whether it built the `tenant_id` index.
    pub index_built: bool,
}

/// One table, as a tenant fill reads and writes it.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) trait TenantFill {
    fn last_seq(&mut self) -> Result<Option<i64>, Error>;
    /// The highest `seq` of the next [`FILL_BATCH`] rows after `after`.
    fn window_end(&mut self, after: i64) -> Result<Option<i64>, Error>;
    /// `(seq, payload)` of each row in `(after, end]` without a
    /// `tenant_id`.
    fn unfilled(&mut self, after: i64, end: i64) -> Result<Vec<(i64, String)>, Error>;
    /// Set each row's `tenant_id` that is still NULL; how many it set.
    fn set(&mut self, seqs: &[i64], tenants: &[String]) -> Result<u64, Error>;
}

/// Rows a fill batch spans, by `seq`.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) const FILL_BATCH: i64 = 1000;

/// Passes over the table a fill makes before it gives up on rows that keep
/// arriving without a `tenant_id`.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
const FILL_PASSES: usize = 5;

/// Fill `tenant_id` from each payload, as an insert lifts it (a string
/// that `keep` accepts), pass after pass until one fills nothing, so rows
/// an older writer stored meanwhile are filled too. The filled count, then
/// the last pass's: the rows it skipped and the highest `seq` it covered.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn fill_tenants(t: &mut impl TenantFill, table: &str, keep: impl Fn(&str) -> bool) -> Result<(u64, Pass), Error> {
    let mut filled = 0;
    for _ in 0..FILL_PASSES {
        let pass = fill_pass(t, &keep, i64::MIN)?;
        filled += pass.filled;
        if pass.filled == 0 {
            return Ok((filled, pass));
        }
    }
    Err(Error::Store(format!(
        "{table}: rows without tenant_id kept arriving over {FILL_PASSES} passes ({filled} filled): an older \
         fasten still writes to it; upgrade every writer, then run the upgrade again"
    )))
}

/// What one fill pass did.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pass {
    pub(crate) filled: u64,
    pub(crate) skipped: u64,
    /// The highest `seq` it covered; `after` when the table had no row past
    /// it.
    pub(crate) through: i64,
}

/// One pass of [`fill_tenants`] over the rows after `seq` `after`.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn fill_pass(t: &mut impl TenantFill, keep: &impl Fn(&str) -> bool, after: i64) -> Result<Pass, Error> {
    let mut pass = Pass { filled: 0, skipped: 0, through: after };
    let Some(last) = t.last_seq()? else { return Ok(pass) };
    let mut after = after;
    while after < last {
        let Some(end) = t.window_end(after)? else { break };
        let end = end.min(last);
        let (mut seqs, mut tenants) = (Vec::new(), Vec::new());
        for (seq, payload) in t.unfilled(after, end)? {
            match parse_payload(&payload).ok().and_then(|r| lifted_text(&r, "tenant_id")).filter(|v| keep(v)) {
                Some(v) => {
                    seqs.push(seq);
                    tenants.push(v);
                }
                None => pass.skipped += 1,
            }
        }
        if !seqs.is_empty() {
            pass.filled += t.set(&seqs, &tenants)?;
        }
        after = end;
    }
    pass.through = pass.through.max(last);
    Ok(pass)
}

#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
thread_local! {
    /// Run once by [`before_index`] on this thread, so a test can store a row
    /// between an upgrade's last fill pass and its index build.
    pub(crate) static BEFORE_INDEX: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn before_index() {
    #[cfg(test)]
    if let Some(f) = BEFORE_INDEX.with(|h| h.borrow_mut().take()) {
        f();
    }
}

fn decode(texts: &[String]) -> Result<Vec<StreamRow>, Error> {
    texts.iter().map(|t| parse_payload(t).map_err(Error::from)).collect()
}

/// `SELECT payload` for a read: `clause` from [`StreamFilter::where_clause`],
/// newest first.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn select_sql(table: &str, clause: &str, limit: u32) -> String {
    // LIMIT is an integer, so writing it into the SQL is safe.
    format!("SELECT payload FROM {table}{clause} ORDER BY seq DESC LIMIT {}", super::sql_limit(limit))
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn count_sql(table: &str, clause: &str) -> String {
    format!("SELECT COUNT(*) FROM {table}{clause}")
}

/// The search query and its values. `SQLite` compares `fasten_fold(payload)`
/// (see `register_fold`) with `LIKE`; Postgres uses `ILIKE`, where `E'\\'` is one backslash whatever
/// `standard_conforming_strings` says.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn search_sql(
    table: &str,
    q: &str,
    since: &str,
    until: Option<&str>,
    limit: u32,
    postgres: bool,
) -> (String, Vec<StreamParam>) {
    let p = |n: usize| if postgres { format!("${n}") } else { format!("?{n}") };
    let (matches, pattern) = if postgres {
        (format!("payload ILIKE {} ESCAPE E'\\\\'", p(2)), like_pattern(q))
    } else {
        (format!("fasten_fold(payload) LIKE {} ESCAPE '\\'", p(2)), like_pattern(&q.to_lowercase()))
    };
    let mut conds = vec![format!("COALESCE(timestamp, '') >= {}", p(1)), matches];
    let mut values = vec![StreamParam::Text(since.to_string()), StreamParam::Text(pattern)];
    if let Some(u) = until.filter(|u| !u.is_empty()) {
        conds.push(format!("COALESCE(timestamp, '') <= {}", p(3)));
        values.push(StreamParam::Text(u.to_string()));
    }
    let clause = format!(" WHERE {}", conds.join(" AND "));
    (select_sql(table, &clause, limit), values)
}

/// The purge statement and its cutoff value, from [`StreamStore::purge`]'s
/// `before`.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn purge_sql(table: &str, before: &str, placeholder: &str) -> Result<(String, String), Error> {
    Ok((format!("DELETE FROM {table} WHERE timestamp < {placeholder}"), super::purge_cutoff(before)?))
}

/// The columns of `stream` a table lacks, by `has`, in table order; with
/// `added`, also the ones opening a table for writing adds.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn missing_columns(stream: Stream, added: bool, has: impl Fn(&str) -> bool) -> Vec<&'static str> {
    stream.columns().iter().filter(|c| added || !c.added).map(|c| c.name).filter(|c| !has(c)).collect()
}

/// The `ALTER TABLE` that adds each column of `stream` a table created
/// before it lacks, by `has`.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn add_columns_sql(stream: Stream, table: &str, postgres: bool, has: impl Fn(&str) -> bool) -> Vec<String> {
    stream
        .columns()
        .iter()
        .filter(|c| c.added && !has(c.name))
        .map(|c| {
            let (exists, decl) = if postgres { ("IF NOT EXISTS ", c.postgres) } else { ("", c.sqlite) };
            format!("ALTER TABLE {table} ADD COLUMN {exists}{} {decl}", c.name)
        })
        .collect()
}

/// The lifted columns of `stream` a table has, by `has`.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn present(stream: Stream, has: impl Fn(&str) -> bool) -> Vec<&'static str> {
    stream.lifted().filter(|c| has(c)).collect()
}

/// Refuse a filter on a column of none of `lifted`, the lifted columns the
/// table has.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn check_filter(lifted: &[&str], table: &str, filter: &StreamFilter) -> Result<(), Error> {
    match filter.columns().into_iter().find(|c| !lifted.contains(c)) {
        Some(c) => Err(Error::BadFilter(format!("{table} has no {c} column to filter on"))),
        None => Ok(()),
    }
}

/// The error for a tenant-scoped read of a table whose tenant upgrade has
/// not finished.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn not_upgraded(table: &str) -> Error {
    Error::BadFilter(format!(
        "{table} has not finished its tenant upgrade (no valid tenant_id index): run the tenant upgrade on it \
         before a tenant-scoped read"
    ))
}

/// The error for a write to a store opened read-only.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub(crate) fn read_only(table: &str) -> Error {
    Error::Store(format!("{table} was opened read-only"))
}

/// The row as payload text: compact JSON, non-ASCII left as it is, as the
/// Python and Go stores write it.
pub fn payload_text(row: &StreamRow) -> String {
    Value::Object(row.clone()).to_string()
}

/// A stored payload as a row. A payload that is not a JSON object comes
/// back under the key `payload`, so a read never fails on one odd row.
pub fn parse_payload(text: &str) -> Result<StreamRow, serde_json::Error> {
    match serde_json::from_str::<Value>(text)? {
        Value::Object(map) => Ok(map),
        other => Ok(Map::from_iter([("payload".to_string(), other)])),
    }
}

/// `%q%` for `LIKE` / `ILIKE` with a backslash escape: `%`, `_` and `\` in
/// `q` match literally.
pub fn like_pattern(q: &str) -> String {
    let mut out = String::with_capacity(q.len() + 2);
    out.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// The CREATE statements for `stream`'s table, from spec/store-schema.json:
/// the table, then its indexes.
/// `index_prefix` is the table name without a schema. `table` must be a
/// name or `schema.name` and `index_prefix` a name, each matching
/// `[A-Za-z_][A-Za-z0-9_]*`, as the stores require; anything else is
/// `InvalidTableName`. For the stream stores of this crate and the SDK; not
/// a stable API.
#[doc(hidden)]
pub fn ddl(stream: Stream, table: &str, index_prefix: &str, postgres: bool) -> Result<Vec<String>, Error> {
    validate_table_name(table)?;
    if index_prefix.contains('.') {
        return Err(Error::InvalidTableName(index_prefix.to_owned()));
    }
    validate_table_name(index_prefix)?;
    let columns: Vec<String> = stream
        .columns()
        .iter()
        .map(|c| format!("{} {}", c.name, if postgres { c.postgres } else { c.sqlite }))
        .collect();
    let mut out = vec![format!("CREATE TABLE IF NOT EXISTS {table} (\n    {}\n)", columns.join(",\n    "))];
    for i in stream.indexes() {
        let name = super::object_name("idx", index_prefix, i.suffix, postgres);
        out.push(format!("CREATE INDEX IF NOT EXISTS {name} ON {table}({})", i.columns));
    }
    Ok(out)
}

/// The INSERT for `stream`'s table: its lifted columns, then the payload,
/// with `placeholder(n)` for the n-th value. `table` is checked as in
/// [`ddl`]. For the stream stores of this crate and the SDK; not a stable
/// API.
#[doc(hidden)]
pub fn insert_sql(stream: Stream, table: &str, placeholder: impl Fn(usize) -> String) -> Result<String, Error> {
    validate_table_name(table)?;
    let columns: Vec<&str> = stream.lifted().chain(["payload"]).collect();
    let values: Vec<String> = (1..=columns.len()).map(placeholder).collect();
    Ok(format!("INSERT INTO {table} ({}) VALUES ({})", columns.join(","), values.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(v: Value) -> StreamRow {
        match v {
            Value::Object(m) => m,
            _ => unreachable!(),
        }
    }

    #[test]
    fn like_pattern_escapes_wildcards_and_backslash() {
        assert_eq!(like_pattern(r"50%_a\b"), r"%50\%\_a\\b%");
    }

    #[test]
    fn status_lifts_integers_and_digit_strings_only() {
        assert_eq!(lifted_status(&row(json!({"status": 200}))), Some(200));
        assert_eq!(lifted_status(&row(json!({"status": " 404 "}))), Some(404));
        assert_eq!(lifted_status(&row(json!({"status": "-1"}))), Some(-1));
        assert_eq!(lifted_status(&row(json!({"status": 2.5}))), None);
        assert_eq!(lifted_status(&row(json!({"status": "2xx"}))), None);
        assert_eq!(lifted_status(&row(json!({"status": 3_000_000_000_i64}))), None);
        assert_eq!(lifted_status(&row(json!({"status": true}))), None);
    }

    #[test]
    fn where_clause_skips_empty_filters() {
        let f = StreamFilter {
            level: Some(String::new()),
            request_id: Some("r1".into()),
            status: Some(500),
            since: Some("2026-01-01T00:00:00.000000Z".into()),
            ..Default::default()
        };
        let (sql, params) = f.where_clause(|n| format!("${n}"));
        assert_eq!(sql, " WHERE request_id = $1 AND status = $2 AND COALESCE(timestamp, '') >= $3");
        assert_eq!(params.len(), 3);
    }

    #[test]
    fn tenant_id_lifts_and_filters_on_both_streams() {
        for stream in [Stream::Api, Stream::Sys] {
            let v = lifted_values(stream, &row(json!({"tenant_id": "t1", "event": "e"})));
            let i = stream.lifted().position(|c| c == "tenant_id").unwrap();
            assert_eq!(v[i], Some(StreamParam::Text("t1".into())));
            assert!(stream.indexes().iter().any(|x| x.columns == "tenant_id"));
        }
        let f = StreamFilter { tenant_id: Some("t1".into()), ..Default::default() };
        assert_eq!(f.where_clause(|n| format!("${n}")).0, " WHERE tenant_id = $1");
        assert!(f.matches(&row(json!({"tenant_id": "t1"}))));
        assert!(!f.matches(&row(json!({"tenant_id": "t2"}))));
        assert!(!f.matches(&row(json!({}))));
    }

    #[test]
    fn ring_match_treats_a_missing_timestamp_as_empty() {
        let f = StreamFilter { until: Some("2026".into()), ..Default::default() };
        assert!(f.matches(&row(json!({"event": "x"}))));
        let f = StreamFilter { since: Some("2026".into()), ..Default::default() };
        assert!(!f.matches(&row(json!({"event": "x"}))));
    }

    #[test]
    fn ddl_and_insert_refuse_a_table_name_the_stores_refuse() {
        assert!(ddl(Stream::Sys, "logs.syslog", "syslog", true).is_ok());
        assert!(insert_sql(Stream::Sys, "logs.syslog", |n| format!("${n}")).is_ok());
        for bad in ["x; DROP TABLE y", "a.b.c", "", "1x", "a-b"] {
            assert!(matches!(ddl(Stream::Api, bad, "x", false), Err(Error::InvalidTableName(_))), "{bad}");
            assert!(matches!(insert_sql(Stream::Api, bad, |n| format!("?{n}")), Err(Error::InvalidTableName(_))), "{bad}");
        }
        assert!(matches!(ddl(Stream::Api, "t", "a.b", false), Err(Error::InvalidTableName(_))));
        assert!(matches!(ddl(Stream::Api, "t", "x y", false), Err(Error::InvalidTableName(_))));
    }

    #[test]
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn search_sql_escapes_per_backend() {
        let (sql, v) = search_sql("t", "Ab%", "s", Some("u"), 5, true);
        assert_eq!(
            sql,
            "SELECT payload FROM t WHERE COALESCE(timestamp, '') >= $1 AND payload ILIKE $2 ESCAPE E'\\\\' AND COALESCE(timestamp, '') <= $3 ORDER BY seq DESC LIMIT 5"
        );
        assert_eq!(v[1], StreamParam::Text(r"%Ab\%%".into()));
        let (sql, v) = search_sql("t", "Ab", "s", None, 0, false);
        assert_eq!(sql, "SELECT payload FROM t WHERE COALESCE(timestamp, '') >= ?1 AND fasten_fold(payload) LIKE ?2 ESCAPE '\\' ORDER BY seq DESC LIMIT 9223372036854775807");
        assert_eq!(v[1], StreamParam::Text("%ab%".into()));
    }

    #[test]
    fn a_syslog_table_has_no_api_columns() {
        let sql = ddl(Stream::Sys, "syslog", "syslog", true).unwrap().join(";");
        let insert = insert_sql(Stream::Sys, "syslog", |n| format!("${n}")).unwrap();
        for col in ["method", "path", "status"] {
            assert!(!sql.contains(col), "{sql}");
            assert!(!insert.contains(col), "{insert}");
        }
        assert_eq!(
            insert,
            "INSERT INTO syslog (request_id,timestamp,level,service_id,event,tenant_id,payload) VALUES ($1,$2,$3,$4,$5,$6,$7)"
        );
        assert_eq!(lifted_values(Stream::Sys, &row(json!({"event": "e", "status": 200}))).len(), 6);
        assert!(insert_sql(Stream::Api, "api_log", |n| format!("${n}")).unwrap().contains("method,path,status,tenant_id,payload"));
    }

    #[test]
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn a_syslog_filter_on_an_api_column_is_refused() {
        let sys: Vec<&str> = Stream::Sys.lifted().collect();
        let api: Vec<&str> = Stream::Api.lifted().collect();
        let f = StreamFilter { status: Some(200), ..Default::default() };
        assert!(matches!(check_filter(&sys, "syslog", &f), Err(Error::BadFilter(m)) if m == "syslog has no status column to filter on"));
        assert!(check_filter(&api, "api_log", &f).is_ok());
        let f = StreamFilter { path: Some("/x".into()), ..Default::default() };
        assert!(check_filter(&sys, "syslog", &f).is_err());
        let f = StreamFilter { event: Some("e".into()), tenant_id: Some("t".into()), since: Some("2026".into()), ..Default::default() };
        assert!(check_filter(&sys, "syslog", &f).is_ok());
    }

    /// A table where each pass finds new rows to fill.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    struct Endless(i64);

    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    impl TenantFill for Endless {
        fn last_seq(&mut self) -> Result<Option<i64>, Error> {
            self.0 += 1;
            Ok(Some(self.0))
        }
        fn window_end(&mut self, _after: i64) -> Result<Option<i64>, Error> {
            Ok(Some(self.0))
        }
        fn unfilled(&mut self, _after: i64, end: i64) -> Result<Vec<(i64, String)>, Error> {
            Ok(vec![(end, r#"{"tenant_id": "t"}"#.to_owned())])
        }
        fn set(&mut self, seqs: &[i64], _tenants: &[String]) -> Result<u64, Error> {
            Ok(seqs.len() as u64)
        }
    }

    #[test]
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn a_fill_that_keeps_finding_rows_fails_after_five_passes() {
        let err = fill_tenants(&mut Endless(0), "api_log", |_| true).unwrap_err().to_string();
        assert!(err.contains("api_log: rows without tenant_id kept arriving over 5 passes (5 filled)"), "{err}");
        assert!(err.contains("upgrade every writer"), "{err}");
    }

    #[test]
    fn a_filter_from_json_refuses_unknown_keys() {
        let f: StreamFilter = serde_json::from_str(r#"{"status": 404, "since": "2026"}"#).unwrap();
        assert_eq!((f.status, f.since.as_deref()), (Some(404), Some("2026")));
        assert!(serde_json::from_str::<StreamFilter>(r#"{"lvl": "info"}"#).is_err());
    }

    #[test]
    fn a_non_object_payload_reads_back() {
        assert_eq!(parse_payload("[1]").unwrap().get("payload"), Some(&json!([1])));
    }
}
