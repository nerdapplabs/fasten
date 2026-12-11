use std::fmt::Write as _;
use std::sync::Mutex;

use pg::types::ToSql;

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
    sealed_at, sealed_columns, seq_taken, stored_seq, tip_sql, where_of, detail_column, rendered_detail, wire_row, AuditQuery, AuditSearch, Outcome,
    RedactGate, RedactionCandidates, Source, Store, added_columns, audit_indexes, audit_table_sql, missing_required,
    object_name, select_list, SELECT_COLUMNS,
};

// The live connection and its prepared INSERT. When the connection is lost,
// `with_reconnect` replaces the whole Inner. The INSERT is prepared once per
// connection so hot audit paths skip the parse and plan step. A read-only
// store has none: its session refuses writes, and a table another SDK
// created may lack columns the INSERT names.

struct Inner {
    client: pg::Client,
    stmt: Option<pg::Statement>,
}

impl Inner {
    fn connect(dsn: &str, insert_sql: &str, readonly: bool) -> Result<Self, Error> {
        if readonly {
            return Ok(Self { client: connect_readonly_client(dsn)?, stmt: None });
        }
        let mut client = connect_client(dsn)?;
        let stmt = client.prepare(insert_sql)?;
        Ok(Self { client, stmt: Some(stmt) })
    }
}

/// A client whose session refuses writes, for a read-only store.
pub(crate) fn connect_readonly_client(dsn: &str) -> Result<pg::Client, Error> {
    let mut client = connect_client(dsn)?;
    client.batch_execute("SET default_transaction_read_only = on")?;
    Ok(client)
}

/// A failed reconnect, reported by kind and SQLSTATE only: the driver's
/// message can name the role or the user. The first connect, when a store opens, reports the
/// driver's message, so a misconfigured DSN says what is wrong.
pub(crate) fn reconnect_failed(e: &Error) -> Error {
    let kind = match e {
        // The SQLSTATE names no one and says what failed: 53300 for too
        // many clients, 28000 or 28P01 for a refused login.
        Error::Postgres(pg) => match pg.code() {
            Some(code) => format!("postgres {}", code.code()),
            None => "postgres".to_owned(),
        },
        Error::TlsUnavailable(_) | Error::TlsConnector(_) => "tls".to_owned(),
        _ => "store".to_owned(),
    };
    Error::Store(format!("cannot connect again ({kind})"))
}

/// Whether `e` means the connection is gone, so a new one can help, as the
/// Python and JS stores decide: a closed client, a socket error, or a
/// SQLSTATE of class 08 (connection exception) or 57 (operator
/// intervention, such as a server shutdown or `pg_terminate_backend`).
/// 57014, a statement timeout or a cancel, is not: it comes over a live
/// connection, and another run would be as slow.
pub fn connection_lost(e: &pg::Error) -> bool {
    if e.is_closed() {
        return true;
    }
    if let Some(code) = e.code() {
        let code = code.code();
        return code != "57014" && (code.starts_with("08") || code.starts_with("57"));
    }
    std::error::Error::source(e).is_some_and(<dyn std::error::Error>::is::<std::io::Error>)
}

/// How a `require`-level DSN checks the server certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CertCheck {
    /// The chain and the host name: `require` and `verify-full`.
    Full,
    /// The chain only: `verify-ca`.
    ChainOnly,
}

#[allow(clippy::expect_used)]
static VERIFY_SSLMODE_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"(?i)(sslmode\s*=\s*)(verify-ca|verify-full)\b").expect("sslmode regex is valid")
});

// The driver accepts only sslmode disable, prefer and require. libpq's
// verify-ca and verify-full are rewritten to require, and the check they
// ask for is returned, so one strict value (verify-full) works in every SDK.
fn libpq_sslmode(dsn: &str) -> (std::borrow::Cow<'_, str>, CertCheck) {
    let mut check = CertCheck::Full;
    if let Some(c) = VERIFY_SSLMODE_RE.captures(dsn) {
        if c[2].eq_ignore_ascii_case("verify-ca") {
            check = CertCheck::ChainOnly;
        }
    }
    (VERIFY_SSLMODE_RE.replace_all(dsn, "${1}require"), check)
}

// Parse the DSN before connecting. The error names no part of the string;
// for a bad sslmode it names the option and the accepted values. A DSN with
// only hostaddr also gets it as host, as libpq uses it: TLS needs a host
// name to check, and the driver connects to hostaddr either way.
fn parse_dsn(dsn: &str) -> Result<pg::Config, Error> {
    let mut config = dsn.parse::<pg::Config>().map_err(|e| {
        // The Display text is generic; the cause (in Debug) names the option.
        Error::Store(if format!("{e:?}").contains("\"sslmode\"") {
            "unsupported sslmode in the Postgres connection string: use disable, prefer, \
             require, verify-ca or verify-full"
                .to_owned()
        } else {
            "invalid Postgres connection string".to_owned()
        })
    })?;
    if config.get_hosts().is_empty() {
        let addrs: Vec<String> = config.get_hostaddrs().iter().map(ToString::to_string).collect();
        for a in addrs {
            config.host(&a);
        }
    }
    Ok(config)
}

/// Open a Postgres client for `dsn`.
///
/// With `postgres-tls`, `sslmode` works as in libpq:
/// - `prefer` (the default) uses TLS when the server offers it, without
///   checking the server certificate, and plaintext when it doesn't;
/// - `require` and `verify-full` use TLS and check the certificate and host
///   name;
/// - `verify-ca` uses TLS and checks the certificate but not the host name;
/// - `disable` uses plaintext.
///
/// `verify-full` is strict in every SDK; libpq's `require` (and Go's lib/pq)
/// does not check the certificate.
///
/// Without the feature, connects with `NoTls` and refuses a DSN that asks for
/// TLS instead of connecting in plaintext.
#[cfg(feature = "postgres-tls")]
pub fn connect_client(dsn: &str) -> Result<pg::Client, Error> {
    let (dsn, check) = libpq_sslmode(dsn);
    let config = parse_dsn(&dsn)?;
    let mut builder = native_tls::TlsConnector::builder();
    if !matches!(config.get_ssl_mode(), pg::config::SslMode::Require) {
        builder.danger_accept_invalid_certs(true).danger_accept_invalid_hostnames(true);
    } else if check == CertCheck::ChainOnly {
        builder.danger_accept_invalid_hostnames(true);
    }
    let tls = builder
        .build()
        .map_err(|e| Error::TlsConnector(e.to_string()))?;
    let connector = postgres_native_tls::MakeTlsConnector::new(tls);
    Ok(config.connect(connector)?)
}

/// Open a Postgres client for `dsn`; see the `postgres-tls` variant.
#[cfg(not(feature = "postgres-tls"))]
pub fn connect_client(dsn: &str) -> Result<pg::Client, Error> {
    let config = parse_dsn(&libpq_sslmode(dsn).0)?;
    if requires_tls(dsn) {
        return Err(Error::TlsUnavailable(
            "DSN requests TLS (sslmode=require|verify-ca|verify-full) but \
             fasten-core was built without the `postgres-tls` feature. \
             Rebuild with `--features postgres-tls` (on by default), or \
             remove the sslmode param to accept plaintext explicitly."
                .to_string(),
        ));
    }
    Ok(config.connect(pg::NoTls)?)
}

// True if the DSN's sslmode requires encryption. As in libpq, those are
// `require`, `verify-ca` and `verify-full`; `prefer` and `allow` may fall back
// and `disable` is plaintext.
//
// Only the non-TLS connect_client calls this; tests cover it under every
// feature set, hence allow(dead_code).
#[allow(dead_code)]
fn requires_tls(dsn: &str) -> bool {
    // Cover both URL form (?sslmode=require) and keyword form (sslmode=require).
    for part in dsn.split(|c: char| c == '?' || c == '&' || c.is_whitespace()) {
        let mut kv = part.splitn(2, '=');
        let k = kv.next().unwrap_or("").trim().to_ascii_lowercase();
        let v = kv.next().unwrap_or("").trim().to_ascii_lowercase();
        if k == "sslmode" && (v == "require" || v == "verify-ca" || v == "verify-full") {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tls_tests {
    use super::{libpq_sslmode, parse_dsn, requires_tls, CertCheck};

    /// An sslmode nobody accepts gets an error naming the accepted ones.
    #[test]
    fn unsupported_sslmode_error_names_accepted_values() {
        let err = super::connect_client("host=db password=s3cret sslmode=bogus")
            .err()
            .expect("must fail to parse")
            .to_string();
        assert!(!err.contains("s3cret"), "{err}");
        assert!(err.contains("use disable, prefer, require, verify-ca or verify-full"), "{err}");
    }

    /// verify-full and verify-ca parse as require; verify-ca skips only the
    /// host name check. Other modes and the rest of the DSN are unchanged.
    #[test]
    fn libpq_verify_modes_map_to_require() {
        for (dsn, want, check) in [
            ("host=db sslmode=verify-full", "host=db sslmode=require", CertCheck::Full),
            ("host=db sslmode = VERIFY-CA user=x", "host=db sslmode = require user=x", CertCheck::ChainOnly),
            ("postgres://u:p@db/x?sslmode=verify-full&a=b", "postgres://u:p@db/x?sslmode=require&a=b", CertCheck::Full),
            ("host=db sslmode=require", "host=db sslmode=require", CertCheck::Full),
            ("host=db sslmode=prefer", "host=db sslmode=prefer", CertCheck::Full),
        ] {
            let (got, c) = libpq_sslmode(dsn);
            assert_eq!(got, want);
            assert_eq!(c, check, "{dsn}");
        }
        let cfg = parse_dsn(&libpq_sslmode("host=db sslmode=verify-full").0).expect("parses");
        assert!(matches!(cfg.get_ssl_mode(), pg::config::SslMode::Require));
    }

    /// A DSN with only hostaddr gets it as host too, so TLS has a host name.
    #[test]
    fn hostaddr_alone_becomes_the_host() {
        let cfg = parse_dsn("hostaddr=10.0.0.5 user=x").expect("parses");
        assert_eq!(cfg.get_hosts(), [pg::config::Host::Tcp("10.0.0.5".into())]);
        let cfg = parse_dsn("host=db.internal hostaddr=10.0.0.5 user=x").expect("parses");
        assert_eq!(cfg.get_hosts(), [pg::config::Host::Tcp("db.internal".into())]);
    }

    /// A connection string the driver can't parse gives an error that
    /// quotes none of it.
    #[test]
    fn unparsable_dsn_error_quotes_none_of_it() {
        for dsn in ["host=db password=s3cret port=notaport", "host=db password='s3cret"] {
            let err = super::connect_client(dsn).err().expect("must fail to parse").to_string();
            assert!(!err.contains("s3cret"), "{err}");
            assert_eq!(err, "invalid Postgres connection string");
        }
    }
    /// Without TLS, every mode that needs encryption fails closed.
    #[test]
    fn strict_sslmodes_require_tls() {
        assert!(requires_tls("host=db user=x sslmode=require"));
        assert!(requires_tls("host=db user=x sslmode=verify-full"));
        // Fallback-permitting modes must NOT be treated as requiring TLS.
        assert!(!requires_tls("host=db user=x sslmode=prefer"));
        assert!(!requires_tls("host=db user=x sslmode=disable"));
    }

    #[test]
    fn requires_tls_matches_libpq_ssl_semantics() {
        // Positive: every "must-be-encrypted" sslmode.
        assert!(requires_tls("host=db user=x sslmode=require"));
        assert!(requires_tls("host=db user=x sslmode=verify-ca"));
        assert!(requires_tls("host=db user=x sslmode=verify-full"));
        assert!(requires_tls("postgres://u:p@db/x?sslmode=require"));
        assert!(requires_tls("postgres://u:p@db/x?sslmode=verify-full&application_name=a"));
        // Case-insensitive.
        assert!(requires_tls("host=db sslmode=REQUIRE"));
        // Negative: fallback-allowing modes.
        assert!(!requires_tls("host=db user=x sslmode=prefer"));
        assert!(!requires_tls("host=db user=x sslmode=allow"));
        assert!(!requires_tls("host=db user=x sslmode=disable"));
        assert!(!requires_tls("host=db user=x"));
        assert!(!requires_tls(""));
        // A key that only contains "sslmode" as a substring must not match.
        assert!(!requires_tls("host=db user=x sslmodex=require"));
    }
}

/// Connections a store opens at most when no size is given: one is opened
/// at connect, the rest when calls overlap.
pub const DEFAULT_POOL_SIZE: usize = 4;

/// The largest pool size a store takes: the pool's slots are allocated at
/// connect, and a typo of a huge number would abort the process on the
/// allocation.
pub const MAX_POOL_SIZE: usize = 64;

/// `pool_size` refused when 0 or above [`MAX_POOL_SIZE`], before anything
/// connects, with the message an open's options JSON gets for it.
pub(crate) fn check_pool_size(pool_size: usize) -> Result<(), Error> {
    if pool_size == 0 || pool_size > MAX_POOL_SIZE {
        return Err(Error::BadOption(format!("pool_size must be 1 to {MAX_POOL_SIZE}")));
    }
    Ok(())
}

/// A store's connections: `size` slots, each connected when first used. A
/// call takes a free slot, or waits for one; a slot holds `None` until it
/// connects, and again after its connection is found lost.
pub(crate) struct Pool<T> {
    slots: Vec<Mutex<Option<T>>>,
    next: std::sync::atomic::AtomicUsize,
}

impl<T> Pool<T> {
    /// A pool of `size` slots (at least one), the first holding `first`.
    pub(crate) fn new(size: usize, first: T) -> Self {
        let mut slots: Vec<Mutex<Option<T>>> = (0..size.max(1)).map(|_| Mutex::new(None)).collect();
        slots[0] = Mutex::new(Some(first));
        Self { slots, next: std::sync::atomic::AtomicUsize::new(0) }
    }

    /// A free slot holding a connection; else a free empty one, so a new
    /// connection is opened only when every connected slot is busy; else the
    /// next slot in turn, once it is free.
    pub(crate) fn checkout(&self) -> std::sync::MutexGuard<'_, Option<T>> {
        let mut empty = None;
        for s in &self.slots {
            let slot = match s.try_lock() {
                Ok(slot) => slot,
                Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => continue,
            };
            if slot.is_some() {
                return slot;
            }
            if empty.is_none() {
                empty = Some(slot);
            }
        }
        if let Some(slot) = empty {
            return slot;
        }
        let i = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.slots.len();
        self.slots[i].lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A slot holding a connection `healthy` accepts: the next free slot's
    /// own, or a new one from `connect`. When a new one cannot be opened (the
    /// server is at its connection limit, say) another slot's connection is
    /// taken instead, waiting for it while it is busy, and only a store with
    /// none fails.
    pub(crate) fn take(
        &self,
        healthy: impl Fn(&mut T) -> bool,
        connect: impl FnOnce() -> Result<T, Error>,
    ) -> Result<std::sync::MutexGuard<'_, Option<T>>, Error> {
        let mut slot = self.checkout();
        if slot.as_mut().is_some_and(&healthy) {
            return Ok(slot);
        }
        *slot = None;
        match connect() {
            Ok(c) => {
                *slot = Some(c);
                Ok(slot)
            }
            Err(e) => {
                drop(slot);
                for s in &self.slots {
                    let mut other = s.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if other.as_mut().is_some_and(&healthy) {
                        return Ok(other);
                    }
                }
                Err(e)
            }
        }
    }
}

/// How long a call that must run once waits to learn whether an idle
/// connection still works.
pub(crate) const VALID_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Which time columns are TIMESTAMPTZ, as in Go's own tables, rather than
/// the TEXT the other stores declare.
#[derive(Debug, Clone, Copy)]
struct TzColumns {
    timestamp: bool,
    shipped_at: bool,
}

pub struct PostgresStore {
    pool: Pool<Inner>,
    table: String,
    bare: String,          // bare name used for index identifiers
    dsn: String,           // retained for reconnect
    insert_sql: String,    // retained for re-prepare after reconnect
    readonly: bool,
    columns: String,       // the select list for this table (see `select_list`)
    tz: TzColumns,
    has_hash: bool,        // the table has chain columns
}

impl std::fmt::Debug for PostgresStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresStore").field("table", &self.table).finish_non_exhaustive()
    }
}

impl PostgresStore {
    /// Connect to `PostgreSQL` at `dsn`, auto-create the schema (if schema-
    /// qualified), create the audit table + indexes, and prepare the INSERT
    /// statement.
    ///
    /// `dsn`:   libpq-style connection string or `postgresql://` URI.
    ///           For TLS use `sslmode=verify-full`, which checks the
    ///           certificate and host name (`require` does the same here;
    ///           `verify-ca` skips the host name). See [`connect_client`].
    ///           TLS needs the `postgres-tls` feature (on by default);
    ///           without it a DSN that asks for TLS fails to connect.
    ///           Add `target_session_attrs=read-write` to have the driver
    ///           reject read-only replica endpoints.
    ///           Example: `"host=db.prod.example.com user=audit dbname=audit
    ///                      sslmode=verify-full application_name=fasten_core"`
    ///
    /// `table`: plain name (`"audit_log"`) or schema-qualified
    ///           (`"audit.audit_log"`).  Both parts must match
    ///           `[A-Za-z_][A-Za-z0-9_]*`.
    pub fn connect(dsn: &str, table: &str) -> Result<Self, Error> {
        Self::connect_pooled(dsn, table, DEFAULT_POOL_SIZE)
    }

    /// [`PostgresStore::connect`], with at most `pool_size` connections, 1
    /// to [`MAX_POOL_SIZE`] (any other size is `Error::BadOption`): calls
    /// that overlap run on their own connections.
    pub fn connect_pooled(dsn: &str, table: &str, pool_size: usize) -> Result<Self, Error> {
        validate_table_name(table)?;
        check_pool_size(pool_size)?;

        let (schema, bare) = split_table(table);

        let mut client = connect_client(dsn)?;
        migrate(&mut client, table, bare, schema)?;
        refuse_short_timestamp(&mut client, table, bare, schema)?;
        let types = column_types(&mut client, bare, schema)?;
        let insert_sql = build_insert_sql(table, &types);
        let stmt = client.prepare(&insert_sql)?;
        Ok(Self::new(Inner { client, stmt: Some(stmt) }, table, dsn, insert_sql, false, &types, pool_size))
    }

    /// Connect to an existing audit table read-only: nothing is created or
    /// altered, and the session refuses every write. A missing table is an
    /// error, as is one this role may not read (Postgres's own message) or one
    /// that is not an audit table. The columns are read at connect: connect
    /// again after a writer adds some. A column a current store would add is read as its default, and
    /// a TIMESTAMPTZ `timestamp` or `shipped_at`, as in Go's own tables, is
    /// read in the canonical text form, so a table another SDK created reads
    /// as it is.
    pub fn connect_readonly(dsn: &str, table: &str) -> Result<Self, Error> {
        validate_table_name(table)?;
        let (schema, bare) = split_table(table);
        // A read-only store never inserts, so the statement is not prepared.
        let insert_sql = build_insert_sql(table, &[]);
        let inner = Inner::connect(dsn, &insert_sql, true)?;
        let mut client = inner.client;
        // An audit column the role cannot read would be read as missing: a
        // sealed table would verify with nothing sealed.
        let types = readable_columns(&mut client, table, bare, schema, |n| SELECT_COLUMNS.split(',').any(|c| c == n))?;
        let addable = added_columns(true);
        let missing = missing_required(&addable, |c| types.iter().any(|(n, _)| n == c));
        if !missing.is_empty() {
            return Err(Error::Store(format!("{table} is not an audit table: no {}", missing.join(", "))));
        }
        Ok(Self::new(Inner { client, stmt: None }, table, dsn, insert_sql, true, &types, DEFAULT_POOL_SIZE))
    }

    fn new(
        inner: Inner,
        table: &str,
        dsn: &str,
        insert_sql: String,
        readonly: bool,
        types: &[(String, String)],
        pool_size: usize,
    ) -> Self {
        let tz = |col: &str| is_tz(types, col);
        let addable = added_columns(true);
        let columns = select_list(
            &addable,
            |c| types.iter().any(|(n, _)| n == c),
            |c| {
                (matches!(c, "timestamp" | "shipped_at") && tz(c))
                    .then(|| format!("to_char({c} AT TIME ZONE 'UTC', '{CANONICAL_TS}') AS {c}"))
            },
        );
        let (_, bare) = split_table(table);
        Self {
            pool: Pool::new(pool_size, inner),
            table: table.to_owned(),
            bare: bare.to_owned(),
            dsn: dsn.to_owned(),
            insert_sql,
            readonly,
            columns,
            tz: TzColumns { timestamp: tz("timestamp"), shipped_at: tz("shipped_at") },
            has_hash: types.iter().any(|(n, _)| n == "hash"),
        }
    }

    fn read_only(&self) -> Error {
        Error::Store(format!("{} was opened read-only", self.table))
    }

    /// Refuse a write on a read-only store here, not only in the session:
    /// behind a transaction-mode pooler the session setting may not apply.
    fn writable(&self) -> Result<(), Error> {
        if self.readonly { Err(self.read_only()) } else { Ok(()) }
    }

    /// `$n` for a timestamp cutoff, cast when the column is TIMESTAMPTZ.
    fn ts_param(&self, n: usize) -> String {
        if self.tz.timestamp { format!("${n}::text::timestamptz") } else { format!("${n}") }
    }

    /// Run `f` against the live connection; when the connection is lost
    /// (see [`connection_lost`]), reconnect once and run it again.
    ///
    /// Every `f` here is a read, a statement whose second run does what one
    /// run does, or a whole transaction that first reads what is stored
    /// under the node's lock. Purge, whose count a second run would change,
    /// goes through `once`. A lost connection rolls an open transaction
    /// back. After a COMMIT whose outcome is unknown the second run reads
    /// the row the first one may have stored, and returns it rather than
    /// writing it again.
    fn with_reconnect<F, R>(&self, f: F) -> Result<R, Error>
    where
        F: Fn(&mut Inner) -> Result<R, Error>,
    {
        let mut slot = self.pool.take(
            |i| !i.client.is_closed(),
            || Inner::connect(&self.dsn, &self.insert_sql, self.readonly).map_err(|e| reconnect_failed(&e)),
        )?;
        let Some(inner) = slot.as_mut() else {
            return Err(Error::Store("no connection".into()));
        };
        let r = f(inner);
        if !matches!(&r, Err(Error::Postgres(e)) if connection_lost(e) || inner.client.is_closed()) {
            return r;
        }
        *slot = None;
        let inner = slot.insert(Inner::connect(&self.dsn, &self.insert_sql, self.readonly).map_err(|e| reconnect_failed(&e))?);
        let r = f(inner);
        // Lost again: the next call starts on a new connection, not on one
        // the client has yet to find closed.
        if matches!(&r, Err(Error::Postgres(e)) if connection_lost(e) || inner.client.is_closed()) {
            *slot = None;
        }
        r
    }

    /// Run `f` once on the live connection, replacing a connection that
    /// has ended first. For a statement whose second run would not do what
    /// one run does: a lost connection is an error that says the outcome is
    /// unknown, and the next call connects again.
    fn once<F, R>(&self, what: &str, f: F) -> Result<R, Error>
    where
        F: FnOnce(&mut Inner) -> Result<R, Error>,
    {
        let mut slot = self.pool.take(
            |i| !i.client.is_closed() && i.client.is_valid(VALID_TIMEOUT).is_ok(),
            || Inner::connect(&self.dsn, &self.insert_sql, self.readonly).map_err(|e| reconnect_failed(&e)),
        )?;
        let Some(inner) = slot.as_mut() else {
            return Err(Error::Store(format!("{what}: no connection")));
        };
        let r = f(inner);
        if matches!(&r, Err(Error::Postgres(e)) if connection_lost(e) || inner.client.is_closed()) {
            *slot = None;
            return Err(Error::Store(format!(
                "{what}: the connection was lost while it ran, so its outcome is unknown; run it again"
            )));
        }
        r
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
        let bare = self.bare.as_str();
        // Same lock key as the Python and Go stores, so every writer for
        // this node serialises here. An advisory lock rather than
        // FOR UPDATE: an empty node has no tip row to lock. A row with its
        // own seq takes it too, or it could take the seq a seq-0 insert
        // has just picked and make that insert fail.
        let node_lock = "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))";
        let held_sql = format!("SELECT {cols} FROM {} WHERE id = $1", self.table);
        let seq_sql = format!(
            "SELECT COALESCE(MAX(monotonic_seq), 0) + 1 FROM {} WHERE source_node_id = $1",
            self.table
        );
        let tip_sql = tip_sql(&self.table, "$1");
        let at_seq_sql = at_seq_sql(&self.table, "$1", "$2");
        self.with_reconnect(|inner| {
            let Inner { client, stmt } = inner;
            let stmt = stmt.as_ref().ok_or_else(|| self.read_only())?;
            let mut tx = client.transaction()?;
            tx.execute(node_lock, &[&row.source_node_id])?;
            // A retry after a lost commit ack must not take a new seq.
            if let Some(held) = held_row(&mut tx, &held_sql, &row.id)? {
                tx.commit()?;
                return Ok(held);
            }
            let stored = if row.monotonic_seq == 0 {
                check_originated(row)?;
                let seq: i64 = tx.query_one(seq_sql.as_str(), &[&row.source_node_id])?.try_get(0)?;
                // The seq counts every row on the node; the tip is its last
                // sealed one.
                let tip: Option<String> = match tx.query_opt(tip_sql.as_str(), &[&row.source_node_id])? {
                    Some(r) => Some(r.try_get(0)?),
                    None => None,
                };
                sealed_at(row, seq, tip.as_deref().unwrap_or(crate::chain::GENESIS), given)?
            } else {
                // A table the Python store created, or one from before the
                // UNIQUE constraint, does not stop a second row at this seq.
                let at = tx.query_opt(at_seq_sql.as_str(), &[&row.source_node_id, &column_seq(row)?])?;
                if let Some(r) = at {
                    return Err(seq_taken(row, &r.try_get::<_, String>(0)?));
                }
                row.clone()
            };
            let written = execute_insert(&mut tx, stmt, &stored, column_seq(&stored)?, detail, bare)?;
            if written == 0 {
                // The id was stored under another node's lock meanwhile; or,
                // with no row under it, the database dropped the insert (a
                // trigger, say), and sending it again is dropped too.
                let held = held_row(&mut tx, &held_sql, &row.id)?
                    .ok_or_else(|| Error::RowRejected(format!("row {}: not inserted and not stored", row.id)))?;
                tx.commit()?;
                return Ok(held);
            }
            tx.commit()?;
            Ok(Outcome::Inserted(stored))
        })
    }

    /// A time bound as a TIMESTAMPTZ column compares it: a canonical UTC
    /// time, since Postgres would read a bound without a zone in the
    /// session's zone. Text that is not a time is left for Postgres to
    /// refuse; a TEXT column compares the bound as given.
    fn utc_bound(&self, bound: &str) -> String {
        if self.tz.timestamp { purge_cutoff(bound).unwrap_or_else(|_| bound.to_string()) } else { bound.to_string() }
    }

    fn utc_bounds(&self, q: &AuditQuery) -> AuditQuery {
        let bound = |b: &Option<String>| b.as_deref().filter(|s| !s.is_empty()).map(|s| self.utc_bound(s));
        AuditQuery { since: bound(&q.since), until: bound(&q.until), ..q.clone() }
    }

    /// Chain rows from a statement over this table's select list.
    fn chain_read(&self, sql: &str, values: &[Box<dyn ToSql + Sync>]) -> Result<Vec<ReplicatedRow>, Error> {
        let refs: Vec<&(dyn ToSql + Sync)> = values.iter().map(AsRef::as_ref).collect();
        let rows = self.with_reconnect(|inner| Ok(inner.client.query(sql, &refs)?))?;
        rows.iter().map(flagged_from_pg).collect()
    }

    /// The rows matching `filter`, ordered by `order`.
    fn select(&self, filter: &Filter, order: &str) -> Result<Vec<pg::Row>, Error> {
        if filter_holds_nul(filter) {
            return Ok(Vec::new());
        }
        let (sql, all_params) = self.select_sql(filter, order)?;
        let params_refs: Vec<&(dyn ToSql + Sync)> =
            all_params.iter().map(AsRef::as_ref).collect();

        self.with_reconnect(|inner| {
            inner.client.query(sql.as_str(), &params_refs).map_err(Error::Postgres)
        })
    }

    /// The SELECT for `filter`, ordered by `order`, and its parameters.
    #[allow(clippy::type_complexity)]
    fn select_sql(&self, filter: &Filter, order: &str) -> Result<(String, Vec<Box<dyn ToSql + Sync>>), Error> {
        let cols = &self.columns;
        let (where_clause, mut all_params) = build_filter_where(filter, self.tz.timestamp)?;
        let mut sql = format!(
            "SELECT {cols} FROM {}{} ORDER BY {order}",
            self.table, where_clause
        );
        if filter.limit > 0 {
            let n = all_params.len() + 1;
            let _ = write!(sql, " LIMIT ${n}");
            all_params.push(Box::new(i64::from(filter.limit)));
        }
        if filter.offset > 0 {
            let n = all_params.len() + 1;
            let _ = write!(sql, " OFFSET ${n}");
            all_params.push(Box::new(i64::from(filter.offset)));
        }
        Ok((sql, all_params))
    }

    fn redact_gate(&self, client: &mut pg::Client) -> Result<RedactGate, Error> {
        let (schema, bare) = split_table(&self.table);
        let cols: Vec<String> = column_types(client, bare, schema)?.into_iter().map(|(n, _)| n).collect();
        Ok(RedactGate::from_columns(&cols))
    }
}

impl Store for PostgresStore {
    fn read_rows(&self, q: &AuditQuery) -> Result<Vec<ReplicatedRow>, Error> {
        let q = &self.utc_bounds(q);
        let (mut conds, params) = q.conditions("source_node_id", |n| self.ts_param(n), |n| format!("${n}"));
        if holds_nul(params.iter().map(String::as_str)) {
            return Ok(Vec::new());
        }
        let mut values: Vec<Box<dyn ToSql + Sync>> = params.into_iter().map(|p| Box::new(p) as Box<dyn ToSql + Sync>).collect();
        if q.after_seq > 0 {
            values.push(Box::new(i64::try_from(q.after_seq).unwrap_or(i64::MAX)));
            conds.push(format!("monotonic_seq < ${}", values.len()));
        }
        // LIMIT and OFFSET are integers, so writing them into the SQL is safe.
        let sql = format!(
            "SELECT {} FROM {} {} ORDER BY timestamp DESC, monotonic_seq DESC LIMIT {} OFFSET {}",
            self.columns,
            self.table,
            where_of(&conds),
            q.sql_limit(),
            i64::try_from(q.offset).unwrap_or(i64::MAX)
        );
        self.chain_read(&sql, &values)
    }

    fn count_rows(&self, q: &AuditQuery) -> Result<u64, Error> {
        let q = &self.utc_bounds(q);
        let (conds, params) = q.conditions("source_node_id", |n| self.ts_param(n), |n| format!("${n}"));
        if holds_nul(params.iter().map(String::as_str)) {
            return Ok(0);
        }
        let sql = format!("SELECT COUNT(*) FROM {} {}", self.table, where_of(&conds));
        let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
        let n: i64 = self.with_reconnect(|inner| Ok(inner.client.query_one(sql.as_str(), &refs)?.try_get(0)?))?;
        Ok(n.unsigned_abs())
    }

    fn search_rows(&self, s: &AuditSearch) -> Result<Vec<ReplicatedRow>, Error> {
        if super::term_matches_nothing(&s.q) || holds_nul([s.since.as_str()].into_iter().chain(s.until.as_deref()).chain(s.tenant_id.as_deref())) {
            return Ok(Vec::new());
        }
        // A TIMESTAMPTZ column is never NULL-coalesced to text.
        let ts = if self.tz.timestamp { "timestamp" } else { "COALESCE(timestamp, '')" };
        // E'\\' is one backslash whatever standard_conforming_strings says.
        let mut conds = vec!["detail ILIKE $1 ESCAPE E'\\\\'".to_string()];
        let mut values: Vec<Box<dyn ToSql + Sync>> = vec![Box::new(super::stream::like_pattern(&s.q))];
        // An empty since is no lower bound: cast to TIMESTAMPTZ it is an error.
        if !s.since.is_empty() {
            values.push(Box::new(self.utc_bound(&s.since)));
            conds.push(format!("{ts} >= {}", self.ts_param(values.len())));
        }
        if let Some(u) = s.until.as_deref().filter(|u| !u.is_empty()) {
            values.push(Box::new(self.utc_bound(u)));
            conds.push(format!("{ts} <= {}", self.ts_param(values.len())));
        }
        if let Some(t) = &s.tenant_id {
            values.push(Box::new(t.clone()));
            conds.push(format!("tenant_id = ${}", values.len()));
        }
        let sql = format!(
            "SELECT {} FROM {} {} ORDER BY timestamp DESC, monotonic_seq DESC LIMIT {}",
            self.columns,
            self.table,
            where_of(&conds),
            s.sql_limit()
        );
        self.chain_read(&sql, &values)
    }

    fn sources(&self, since: Option<&str>, until: Option<&str>) -> Result<Vec<Source>, Error> {
        let q = self.utc_bounds(&AuditQuery { since: since.map(str::to_string), until: until.map(str::to_string), ..Default::default() });
        let (conds, params) = q.conditions("source_node_id", |n| self.ts_param(n), |n| format!("${n}"));
        if holds_nul(params.iter().map(String::as_str)) {
            return Ok(Vec::new());
        }
        let (first, last) = if self.tz.timestamp {
            (
                format!("to_char(MIN(timestamp) AT TIME ZONE 'UTC', '{CANONICAL_TS}')"),
                format!("to_char(MAX(timestamp) AT TIME ZONE 'UTC', '{CANONICAL_TS}')"),
            )
        } else {
            ("MIN(timestamp)".to_string(), "MAX(timestamp)".to_string())
        };
        let sql = format!(
            "SELECT source_node_id, service_id, tenant_id, COUNT(*) AS n, {first}, {last} FROM {} {} \
             GROUP BY source_node_id, service_id, tenant_id ORDER BY n DESC, source_node_id, service_id",
            self.table,
            where_of(&conds)
        );
        let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
        let rows = self.with_reconnect(|inner| Ok(inner.client.query(sql.as_str(), &refs)?))?;
        rows.iter()
            .map(|r| {
                Ok(Source {
                    source_node_id: r.try_get(0)?,
                    service_id: r.try_get(1)?,
                    tenant_id: r.try_get(2)?,
                    rows: r.try_get::<_, i64>(3)?.unsigned_abs(),
                    first_seen: r.try_get(4)?,
                    last_seen: r.try_get(5)?,
                })
            })
            .collect()
    }

    fn chain_tail(&self, source_node_id: &str, limit: u32) -> Result<Vec<ReplicatedRow>, Error> {
        if holds_nul([source_node_id]) {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT {} FROM {} WHERE source_node_id = $1 ORDER BY monotonic_seq DESC LIMIT {limit}",
            self.columns, self.table
        );
        let mut rows = self.chain_read(&sql, &[Box::new(source_node_id.to_string()) as Box<dyn ToSql + Sync>])?;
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
        self.with_reconnect(|inner| {
            inner
                .client
                .execute("SELECT 1", &[])
                .map(|_| ())
                .map_err(Error::Postgres)
        })
    }

    fn query(&self, filter: &Filter) -> Result<Vec<Row>, Error> {
        self.select(filter, "monotonic_seq ASC")?.iter().map(row_from_pg).collect()
    }

    fn chain_rows(&self, filter: &Filter) -> Result<Vec<ChainRow>, Error> {
        self.select(filter, "source_node_id, monotonic_seq, id")?.iter().map(chain_row_from_pg).collect()
    }

    /// Every page from one read-only repeatable-read transaction, so from one
    /// snapshot of the table.
    fn chain_pages(
        &self,
        node: &str,
        limit: u32,
        visit: &mut dyn FnMut(&[ChainRow]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.once("chain_pages", |inner| {
            let mut tx = inner
                .client
                .build_transaction()
                .isolation_level(pg::IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .map_err(Error::Postgres)?;
            let r = super::visit_pages(
                node,
                limit,
                |f| {
                    let (sql, params) = self.select_sql(f, "source_node_id, monotonic_seq, id")?;
                    let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(AsRef::as_ref).collect();
                    tx.query(sql.as_str(), &refs).map_err(Error::Postgres)?.iter().map(chain_row_from_pg).collect()
                },
                visit,
            );
            match r {
                Ok(()) => tx.commit().map_err(Error::Postgres),
                Err(e) => {
                    let _ = tx.rollback();
                    Err(e)
                }
            }
        })
    }

    fn chain_nodes(&self) -> Result<Vec<String>, Error> {
        let sql = format!("SELECT DISTINCT source_node_id FROM {} ORDER BY source_node_id", self.table);
        self.with_reconnect(|inner| inner.client.query(sql.as_str(), &[]).map_err(Error::Postgres))?
            .iter()
            .map(|r| column(r, 0, "chain node"))
            .collect()
    }

    fn chain_tips(&self) -> Result<Vec<ChainTip>, Error> {
        if !self.has_hash {
            return Ok(vec![]); // a table from before the chain has no sealed row
        }
        let sql = chain_tips_sql(&self.table);
        self.with_reconnect(|inner| inner.client.query(sql.as_str(), &[]).map_err(Error::Postgres))?
            .iter()
            .map(|r| {
                let node: String = column(r, 0, "chain tip")?;
                let owner = format!("node '{node}'");
                let seq: i64 = column(r, 1, &owner)?;
                let seq = u64::try_from(seq)
                    .map_err(|_| Error::Store(format!("{owner}: monotonic_seq {seq} is negative")))?;
                let hash = column(r, 2, &owner)?;
                Ok(ChainTip { source_node_id: node, monotonic_seq: seq, hash })
            })
            .collect()
    }

    fn count(&self, filter: &Filter) -> Result<u64, Error> {
        if filter_holds_nul(filter) {
            return Ok(0);
        }
        let (where_clause, all_params) = build_filter_where(filter, self.tz.timestamp)?;
        let sql = format!("SELECT COUNT(*) FROM {}{}", self.table, where_clause);
        let params_refs: Vec<&(dyn ToSql + Sync)> =
            all_params.iter().map(AsRef::as_ref).collect();

        self.with_reconnect(|inner| {
            let rows = inner
                .client
                .query(sql.as_str(), &params_refs)
                .map_err(Error::Postgres)?;
            let n: i64 = rows.first().map_or(0, |r| r.get(0));
            Ok(n.unsigned_abs())
        })
    }

    fn list_unshipped(&self, limit: u32) -> Result<Vec<Row>, Error> {
        let cols = &self.columns;
        let effective: i64 = if limit == 0 { i64::MAX } else { i64::from(limit) };
        let sql = format!(
            "SELECT {cols} FROM {} \
             WHERE shipped_at IS NULL ORDER BY monotonic_seq ASC LIMIT $1",
            self.table
        );
        self.with_reconnect(|inner| {
            let rows = inner
                .client
                .query(sql.as_str(), &[&effective as &(dyn ToSql + Sync)])
                .map_err(Error::Postgres)?;
            rows.iter().map(row_from_pg).collect()
        })
    }

    fn list_unshipped_sealed(
        &self,
        limit: u32,
        origin: Option<(&str, &str)>,
    ) -> Result<Vec<ReplicatedRow>, Error> {
        let cols = &self.columns;
        let limit: i64 = if limit == 0 { i64::MAX } else { i64::from(limit) };
        let t = &self.table;
        let rows = if let Some((service_id, node)) = origin {
            let sql = format!(
                "SELECT {cols} FROM {t} WHERE shipped_at IS NULL AND service_id = $1 \
                 AND source_node_id = $2 AND origin_id = id ORDER BY monotonic_seq ASC LIMIT $3"
            );
            self.with_reconnect(|inner| Ok(inner.client.query(sql.as_str(), &[&service_id, &node, &limit])?))?
        } else {
            let sql = format!(
                "SELECT {cols} FROM {t} WHERE shipped_at IS NULL ORDER BY monotonic_seq ASC LIMIT $1"
            );
            self.with_reconnect(|inner| Ok(inner.client.query(sql.as_str(), &[&limit])?))?
        };
        rows.iter().map(flagged_from_pg).collect()
    }

    fn ingest_replicated(&self, rows: &[ReplicatedRow], local_node_id: Option<&str>) -> Result<IngestResult, Error> {
        let node_lock = "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))";
        replication::ingest(
            rows,
            local_node_id,
            |verified| {
                self.with_reconnect(|inner| {
                    let Inner { client, stmt } = inner;
                    let stmt = stmt.as_ref().ok_or_else(|| self.read_only())?;
                    let mut tx = client.transaction()?;
                    // The lock allocation takes, in sorted node order so two
                    // ingests cannot deadlock.
                    for node in verified.nodes() {
                        tx.execute(node_lock, &[&node])?;
                    }
                    let out = replication::ingest_on(
                        &mut Ingest { tx: &mut tx, stmt, table: &self.table, bare: &self.bare },
                        verified,
                    )?;
                    // Dropping the transaction without a commit rolls it back.
                    if out.is_some() {
                        tx.commit()?;
                    }
                    Ok(out)
                })
            },
            || Error::Store(replication::STORED_MEANWHILE.to_string()),
        )
    }

    fn mark_shipped(&self, ids: &[String]) -> Result<(), Error> {
        self.writable()?;
        if ids.is_empty() {
            return Ok(());
        }
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

        // The ids go in one array parameter: Postgres caps a statement at
        // 65,535 parameters.
        let cast = if self.tz.shipped_at { "::text::timestamptz" } else { "" };
        let sql = format!("UPDATE {} SET shipped_at = $1{cast} WHERE id = ANY($2)", self.table);
        self.with_reconnect(|inner| {
            inner
                .client
                .execute(sql.as_str(), &[&now as &(dyn ToSql + Sync), &ids])
                .map(|_| ())
                .map_err(Error::Postgres)
        })
    }

    fn purge(&self, before: &str, respect_unshipped: bool) -> Result<u64, Error> {
        self.writable()?;
        let before = purge_cutoff(before)?;
        let sql = purge_sql(&self.table, &self.ts_param(1), respect_unshipped, true);
        // Not run again after a lost connection: the DELETE may have
        // committed, and a second run would return only what it deleted.
        self.once("purge", |inner| {
            inner
                .client
                .execute(sql.as_str(), &[&before as &(dyn ToSql + Sync)])
                .map_err(Error::Postgres)
        })
    }

    fn max_monotonic_seq(&self) -> Result<u64, Error> {
        let sql = format!(
            "SELECT COALESCE(MAX(monotonic_seq), 0) FROM {}",
            self.table
        );
        self.with_reconnect(|inner| {
            let rows = inner
                .client
                .query(sql.as_str(), &[])
                .map_err(Error::Postgres)?;
            let seq: i64 = rows.first().map_or(0, |r| r.get(0));
            Ok(seq.unsigned_abs())
        })
    }

    fn list_redaction_candidates(
        &self,
        before: &str,
        codes: &[String],
    ) -> Result<RedactionCandidates, Error> {
        let before = purge_cutoff(before)?;
        if codes.is_empty() {
            return Ok(RedactionCandidates::default());
        }
        self.with_reconnect(|inner| {
            let gate = self.redact_gate(&mut inner.client)?;
            let base = format!(
                "FROM {} WHERE timestamp < {} AND code = ANY($2) AND detail <> 'null'",
                self.table,
                self.ts_param(1)
            );
            let allowed = gate.allowed();
            // REPEATABLE READ so the list and the count see the same rows.
            let mut tx = inner
                .client
                .build_transaction()
                .isolation_level(pg::IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()?;
            let rows = tx.query(
                format!("SELECT id, monotonic_seq {base}{allowed} ORDER BY monotonic_seq").as_str(),
                &[&before, &codes],
            )?;
            let skipped: i64 = if let Some(refused) = gate.refused() {
                tx.query_one(
                    format!("SELECT COUNT(*) {base}{refused}").as_str(),
                    &[&before, &codes],
                )?
                .get(0)
            } else {
                0
            };
            tx.commit()?;
            let rows = rows
                .iter()
                .map(|r| {
                    let id: String = column(r, 0, "redaction candidate")?;
                    let seq = stored_seq(&id, column(r, 1, &format!("row {id}"))?)?;
                    Ok((id, seq))
                })
                .collect::<Result<_, Error>>()?;
            Ok(RedactionCandidates { rows, skipped: skipped.unsigned_abs() })
        })
    }

    fn redact_rows(&self, ids: &[String]) -> Result<Vec<String>, Error> {
        self.writable()?;
        if ids.is_empty() {
            return Ok(vec![]);
        }
        self.with_reconnect(|inner| {
            let gate = self.redact_gate(&mut inner.client)?;
            // ids go in one array parameter, so there is no per-id bind limit
            // here.
            let sql = format!(
                "UPDATE {} SET {} WHERE id = ANY($1){}",
                self.table,
                gate.set(),
                gate.allowed()
            );
            inner.client.execute(sql.as_str(), &[&ids])?;
            Ok(ids.to_vec())
        })
    }
}

/// A unique violation on `uq_<bare>_node_seq`. A repeated id never gets
/// here: the insert is `ON CONFLICT (id) DO NOTHING`.
fn seq_clash(e: pg::Error, bare: &str) -> Error {
    let clash = e.as_db_error().is_some_and(|db| {
        *db.code() == pg::error::SqlState::UNIQUE_VIOLATION
            && db.constraint().is_some_and(|c| c.eq_ignore_ascii_case(&object_name("uq", bare, "node_seq", true)))
    });
    if clash {
        Error::SeqClash(e.to_string())
    } else {
        Error::Postgres(e)
    }
}

/// Ingest's reads and inserts on one Postgres transaction.
struct Ingest<'a, 'b> {
    tx: &'a mut pg::Transaction<'b>,
    stmt: &'a pg::Statement,
    table: &'a str,
    bare: &'a str,
}

impl IngestTx for Ingest<'_, '_> {
    type Error = Error;

    fn by_id(&mut self, id: &str) -> Result<Option<String>, Error> {
        let sql = format!("SELECT hash FROM {} WHERE id = $1", self.table);
        Ok(self.tx.query_opt(sql.as_str(), &[&id])?.map(|r| r.try_get(0)).transpose()?)
    }

    fn at_seq(&mut self, node: &str, seq: u64) -> Result<Option<StoredRow>, Error> {
        // A seq past the column's range is not stored.
        let Ok(seq) = i64::try_from(seq) else { return Ok(None) };
        let sql = format!(
            "SELECT id, hash, prev_hash FROM {} WHERE source_node_id = $1 AND monotonic_seq = $2 LIMIT 1",
            self.table
        );
        match self.tx.query_opt(sql.as_str(), &[&node, &seq])? {
            Some(r) => Ok(Some(StoredRow { id: r.try_get(0)?, hash: r.try_get(1)?, prev_hash: r.try_get(2)? })),
            None => Ok(None),
        }
    }

    fn sealed_below(&mut self, node: &str, seq: u64) -> Result<bool, Error> {
        let seq = i64::try_from(seq).unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT 1 FROM {} WHERE source_node_id = $1 AND monotonic_seq < $2 AND hash <> '' LIMIT 1",
            self.table
        );
        Ok(self.tx.query_opt(sql.as_str(), &[&node, &seq])?.is_some())
    }

    fn insert(&mut self, row: &ReplicatedRow) -> Result<u64, Error> {
        let (columns, detail) = sealed_columns(&row.row, row.pii_in_detail)?;
        execute_insert(self.tx, self.stmt, &columns, column_seq(&columns)?, &detail, self.bare)
    }
}

/// The row stored under `id`, if there is one.
fn held_row(tx: &mut pg::Transaction<'_>, held_sql: &str, id: &str) -> Result<Option<Outcome>, Error> {
    match tx.query_opt(held_sql, &[&id])? {
        Some(r) => Ok(Some(Outcome::Held(row_from_pg(&r)?, column(&r, 18, &format!("row {id}"))?))),
        None => Ok(None),
    }
}

/// Run the prepared INSERT for `row` on `tx`, at `seq` and with `detail` as
/// the text of its detail column. Returns the rows written: 0 when the id
/// was already stored.
fn execute_insert(
    tx: &mut pg::Transaction<'_>,
    stmt: &pg::Statement,
    row: &Row,
    seq: i64,
    detail_str: &str,
    bare: &str,
) -> Result<u64, Error> {
    if let Some(field) = nul_field(row) {
        return Err(Error::RowRejected(format!(
            "row {}: {field} holds a NUL byte, which PostgreSQL text cannot store",
            row.id
        )));
    }
    let pii: i16 = i16::from(row.pii_in_detail);
    let tenant: Option<&str> = row.tenant_id.as_deref();
    let shipped: Option<&str> = row.shipped_at.as_deref();
    let prev_hash = row.prev_hash.as_deref().unwrap_or("");
    let hash = row.hash.as_deref().unwrap_or("");
    let form = row.canonical_form_id.as_deref().unwrap_or("1");
    let salt = row.detail_salt.as_deref().unwrap_or("");
    let commitment = row.detail_commitment.as_deref().unwrap_or("");

    let params: &[&(dyn ToSql + Sync)] = &[
        &row.id,             // $1  id
        &row.wire_version,   // $2  wire_version
        &row.origin_id,      // $3  origin_id
        &seq,                // $4  monotonic_seq (BIGINT)
        &row.timestamp,      // $5  timestamp
        &row.code,           // $6  code
        &row.action,         // $7  action
        &row.severity,       // $8  severity
        &row.service_id,     // $9  service_id
        &row.source_node_id, // $10 source_node_id
        &tenant,             // $11 tenant_id     (NULL when None)
        &row.actor,          // $12 actor
        &row.actor_kind,     // $13 actor_kind
        &row.target,         // $14 target
        &row.category,       // $15 category
        &row.domain,         // $16 domain
        &row.method,         // $17 method
        &row.request_id,     // $18 request_id
        &detail_str,         // $19 detail
        &pii,                // $20 pii_in_detail (SMALLINT)
        &shipped,            // $21 shipped_at    (NULL when None)
        &prev_hash,          // $22 prev_hash
        &hash,               // $23 hash
        &form,               // $24 canonical_form_id
        &salt,               // $25 detail_salt
        &commitment,         // $26 detail_commitment
    ];
    tx.execute(stmt, params).map_err(|e| seq_clash(e, bare))
}

fn pg_exec(client: &mut pg::Transaction<'_>, sql: &str) -> Result<(), Error> {
    client.execute(sql, &[]).map(|_| ()).map_err(Error::Postgres)
}

fn migrate(
    client: &mut pg::Client,
    table: &str,
    bare: &str,
    schema: Option<&str>,
) -> Result<(), Error> {
    // Probe first, so opening an up-to-date table runs no DDL and waits on
    // no lock.
    if schema_missing(client, bare, schema)?.is_nothing() {
        return Ok(());
    }

    // Concurrent CREATE ... IF NOT EXISTS on a fresh database can fail with a
    // duplicate key on pg_type. Same lock key as the Python store; the xact
    // lock is released on commit, or on rollback when `tx` drops on error.
    let mut tx = client.transaction()?;
    tx.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
        &[&format!("fasten.bootstrap.{table}")],
    )?;
    let client = &mut tx;

    if let Some(s) = schema {
        pg_exec(client, &format!("CREATE SCHEMA IF NOT EXISTS {s}"))?;
    }

    pg_exec(client, &audit_table_sql(table, bare, true))?;

    let missing = schema_missing(client, bare, schema)?;
    // A table an older fasten-core created has no chain columns, and one the
    // Python store created has no wire_version or pii_in_detail. IF NOT
    // EXISTS: an opener that names the table differently (`t`, `public.t`)
    // takes a different bootstrap lock and may have just added them.
    for (name, def) in missing.columns {
        pg_exec(client, &format!("ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {def}"))?;
    }

    for (_, sql) in audit_indexes(table, bare, missing.pii_index, true) {
        pg_exec(client, &sql)?;
    }

    // A table created before the UNIQUE constraint has no node-seq index and
    // may already repeat seqs on a node, so this one is not unique.
    if missing.node_seq_index {
        pg_exec(
            client,
            &format!(
                "CREATE INDEX IF NOT EXISTS {} ON {table} (source_node_id, monotonic_seq)",
                object_name("idx", bare, "node_seq", true)
            ),
        )?;
    }

    tx.commit()?;
    Ok(())
}

/// Each column of the table, its type as `information_schema` names it (a
/// domain as its base type), and whether this role may read it; none when
/// the table does not exist.
///
/// The table is found as an unqualified name is, along the `search_path`,
/// and its columns are read from `pg_attribute`, which lists every column
/// whatever the grants: `information_schema.columns` leaves out a column the
/// role cannot read, so a table read through such a role would look as if
/// it had no hash columns and verify with nothing sealed.
fn column_info(
    client: &mut impl pg::GenericClient,
    bare: &str,
    schema: Option<&str>,
) -> Result<Vec<(String, String, bool)>, Error> {
    // Unquoted identifiers fold to lower case.
    let rows = client.query(
        "SELECT a.attname::text, \
                format_type(CASE WHEN t.typtype = 'd' THEN t.typbasetype ELSE a.atttypid END, NULL)::text, \
                has_column_privilege(c.oid, a.attnum, 'SELECT') \
         FROM (SELECT to_regclass(CASE WHEN $1::text IS NULL THEN quote_ident($2) \
                                  ELSE quote_ident($1) || '.' || quote_ident($2) END) AS oid) c \
         JOIN pg_attribute a ON a.attrelid = c.oid \
         JOIN pg_type t ON t.oid = a.atttypid \
         WHERE a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum",
        &[&schema.map(str::to_lowercase), &bare.to_lowercase()],
    )?;
    Ok(rows.iter().map(|r| (r.get(0), r.get(1), r.get(2))).collect())
}

/// The columns of an existing `table` and their types, for a read-only
/// store. A missing table, one this role may read no column of, and one
/// with a `needed` column the role may not read are errors.
pub(crate) fn readable_columns(
    client: &mut pg::Client,
    table: &str,
    bare: &str,
    schema: Option<&str>,
    needed: impl Fn(&str) -> bool,
) -> Result<Vec<(String, String)>, Error> {
    let info = column_info(client, bare, schema)?;
    if info.iter().all(|(_, _, readable)| !readable) {
        // Missing, or not granted at all: let Postgres say which.
        let why = match client.batch_execute(&format!("SELECT 1 FROM {table} LIMIT 0")) {
            Err(e) if e.code() == Some(&pg::error::SqlState::UNDEFINED_TABLE) => "does not exist".to_owned(),
            Err(e) => format!("cannot be read: {}", e.as_db_error().map_or_else(|| e.to_string(), |d| d.message().to_owned())),
            Ok(()) => "has no columns this role can see".to_owned(),
        };
        return Err(Error::Store(format!("table {table} {why}")));
    }
    let unreadable: Vec<&str> =
        info.iter().filter(|(n, _, readable)| !readable && needed(n)).map(|(n, _, _)| n.as_str()).collect();
    if !unreadable.is_empty() {
        return Err(Error::Store(format!(
            "this role cannot read column {} of {table}; grant SELECT on the whole table",
            unreadable.join(", ")
        )));
    }
    Ok(info.into_iter().map(|(n, t, _)| (n, t)).collect())
}

/// Refuse a TIMESTAMPTZ `timestamp` that keeps fewer than 6 fractional
/// digits, directly or through a domain: a sealed time would be stored cut
/// short, and the row would no longer verify. `format_type` in
/// [`column_info`] leaves the precision out, so it is read here.
/// `shipped_at` is not hashed (spec §1.1), so its precision does not matter.
fn refuse_short_timestamp(
    client: &mut impl pg::GenericClient,
    table: &str,
    bare: &str,
    schema: Option<&str>,
) -> Result<(), Error> {
    let row = client.query_opt(
        "SELECT CASE WHEN t.typtype = 'd' THEN t.typtypmod ELSE a.atttypmod END, \
                format_type(CASE WHEN t.typtype = 'd' THEN t.typbasetype ELSE a.atttypid END, NULL)::text \
         FROM (SELECT to_regclass(CASE WHEN $1::text IS NULL THEN quote_ident($2) \
                                  ELSE quote_ident($1) || '.' || quote_ident($2) END) AS oid) c \
         JOIN pg_attribute a ON a.attrelid = c.oid \
         JOIN pg_type t ON t.oid = a.atttypid \
         WHERE a.attname = 'timestamp' AND NOT a.attisdropped",
        &[&schema.map(str::to_lowercase), &bare.to_lowercase()],
    )?;
    // For TIMESTAMPTZ the typmod is the precision; -1 is the default, 6.
    if let Some(r) = row {
        let (typmod, ty): (i32, String) = (r.get(0), r.get(1));
        if ty == "timestamp with time zone" && (0..6).contains(&typmod) {
            return Err(Error::Store(format!(
                "{table}: column timestamp is TIMESTAMPTZ({typmod}), which keeps {typmod} fractional digits; \
                 a sealed time has 6, so stored rows would not verify"
            )));
        }
    }
    Ok(())
}

/// [`column_info`] without the privileges.
pub(crate) fn column_types(
    client: &mut impl pg::GenericClient,
    bare: &str,
    schema: Option<&str>,
) -> Result<Vec<(String, String)>, Error> {
    Ok(column_info(client, bare, schema)?.into_iter().map(|(n, t, _)| (n, t)).collect())
}

/// `to_char` pattern for the canonical timestamp (spec 4.3).
const CANONICAL_TS: &str = "YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"";

/// Indexes `migrate` creates whenever it runs but does not run for: a table
/// an older core, Rust or C++ created lacks only these, and building them
/// would need a role that may create in the schema, and would hold off every
/// writer while it ran.
const OPTIONAL_INDEXES: [&str; 2] = ["unshipped", "pii"];

/// Row columns a table the Python store created lacks. `migrate` adds them
/// with the chain columns.
struct Missing {
    indexes: bool,
    node_seq_index: bool,
    /// Whether `pii_in_detail` can take its partial index.
    pii_index: bool,
    columns: Vec<(&'static str, &'static str)>,
}

impl Missing {
    fn is_nothing(&self) -> bool {
        !self.indexes && !self.node_seq_index && self.columns.is_empty()
    }
}

/// What `migrate` still has to create on the table. A missing table lacks
/// everything.
fn schema_missing(
    client: &mut impl pg::GenericClient,
    bare: &str,
    schema: Option<&str>,
) -> Result<Missing, Error> {
    // Unquoted identifiers fold to lower case.
    let bare = bare.to_lowercase();
    let schema = schema.map(str::to_lowercase);
    let names: Vec<String> = client
        .query(
            "SELECT indexname FROM pg_indexes \
             WHERE schemaname = COALESCE($1, current_schema()) AND tablename = $2",
            &[&schema, &bare],
        )?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let types = column_types(client, &bare, schema.as_deref())?;
    let has = |n: &str| names.iter().any(|x| x == n);
    // A missing pii_in_detail is added as SMALLINT; a boolean one, as in an
    // older Go table, takes no partial index on `= 1`.
    let pii_index = types.iter().find(|(n, _)| n == "pii_in_detail").is_none_or(|(_, t)| {
        matches!(t.as_str(), "smallint" | "integer" | "bigint")
    });
    Ok(Missing {
        indexes: !audit_indexes(&bare, &bare, pii_index, true)
            .iter()
            .filter(|(name, _)| !OPTIONAL_INDEXES.iter().any(|s| name.ends_with(&format!("_{s}"))))
            .all(|(name, _)| has(name)),
        node_seq_index: !has(&object_name("uq", &bare, "node_seq", true)) && !has(&object_name("idx", &bare, "node_seq", true)),
        pii_index,
        columns: added_columns(true).into_iter().filter(|(name, _)| !types.iter().any(|(h, _)| h == name)).collect(),
    })
}

/// Whether a read's text value holds a NUL, which a `PostgreSQL` TEXT column
/// never does, so the read matches no row instead of failing with SQLSTATE
/// 22021.
fn holds_nul<'a>(values: impl IntoIterator<Item = &'a str>) -> bool {
    values.into_iter().any(|v| v.contains('\0'))
}

fn filter_holds_nul(f: &Filter) -> bool {
    holds_nul([&f.request_id, &f.code, &f.domain, &f.source_node_id, &f.since, &f.until].into_iter().filter_map(|v| v.as_deref()))
}

/// The first text field of `row` that holds a NUL byte, which a `PostgreSQL`
/// TEXT column refuses; `detail` is JSON, where a NUL is escaped.
fn nul_field(row: &Row) -> Option<&'static str> {
    let opt = |v: &Option<String>| v.as_deref().unwrap_or("").contains('\0');
    [
        ("id", row.id.contains('\0')),
        ("wire_version", row.wire_version.contains('\0')),
        ("origin_id", row.origin_id.contains('\0')),
        ("timestamp", row.timestamp.contains('\0')),
        ("code", row.code.contains('\0')),
        ("action", row.action.contains('\0')),
        ("severity", row.severity.contains('\0')),
        ("service_id", row.service_id.contains('\0')),
        ("source_node_id", row.source_node_id.contains('\0')),
        ("tenant_id", opt(&row.tenant_id)),
        ("actor", row.actor.contains('\0')),
        ("actor_kind", row.actor_kind.contains('\0')),
        ("target", row.target.contains('\0')),
        ("category", row.category.contains('\0')),
        ("domain", row.domain.contains('\0')),
        ("method", row.method.contains('\0')),
        ("request_id", row.request_id.contains('\0')),
        ("shipped_at", opt(&row.shipped_at)),
        ("prev_hash", opt(&row.prev_hash)),
        ("hash", opt(&row.hash)),
        ("canonical_form_id", opt(&row.canonical_form_id)),
        ("detail_salt", opt(&row.detail_salt)),
        ("detail_commitment", opt(&row.detail_commitment)),
    ]
    .into_iter()
    .find_map(|(name, has)| has.then_some(name))
}

/// Whether `col` is TIMESTAMPTZ in `types`, from `column_types`.
fn is_tz(types: &[(String, String)], col: &str) -> bool {
    types.iter().any(|(n, t)| n == col && t == "timestamp with time zone")
}

/// The INSERT for a table with these column types. The canonical timestamp
/// text goes into a TIMESTAMPTZ `timestamp` or `shipped_at`, as in Go's own
/// tables, through an explicit cast: text has no assignment cast to it. A
/// canonical time keeps its microseconds and reads back in the same form.
fn build_insert_sql(table: &str, types: &[(String, String)]) -> String {
    let p = |n: usize, col: &str| if is_tz(types, col) { format!("${n}::text::timestamptz") } else { format!("${n}") };
    let (ts, shipped) = (p(5, "timestamp"), p(21, "shipped_at"));
    format!(
        "INSERT INTO {table} \
         (id, wire_version, origin_id, monotonic_seq, timestamp, \
          code, action, severity, service_id, source_node_id, tenant_id, \
          actor, actor_kind, target, category, domain, method, \
          request_id, detail, pii_in_detail, shipped_at, \
          prev_hash, hash, canonical_form_id, detail_salt, detail_commitment) \
         VALUES \
         ($1,$2,$3,$4,{ts},$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,{shipped},\
          $22,$23,$24,$25,$26) \
         ON CONFLICT (id) DO NOTHING"
    )
}

/// Build `" WHERE col = $1 AND ..."` and matching params for the Postgres
/// extended-query protocol.  Params are assigned `$N` starting at 1.
fn build_filter_where(f: &Filter, ts_tz: bool) -> Result<(String, Vec<Box<dyn ToSql + Sync>>), Error> {
    // A bound compared with a TIMESTAMPTZ column is cast to it, after it is
    // made a canonical UTC time here: Postgres would read a bound without a
    // zone in the session's zone, and take words such as 'now'.
    let cast = if ts_tz { "::text::timestamptz" } else { "" };
    let bound = |v: &String| if ts_tz { purge_cutoff(v) } else { Ok(v.clone()) };
    let mut parts: Vec<String> = Vec::new();
    let mut params: Vec<Box<dyn ToSql + Sync>> = Vec::new();
    let mut n: u32 = 1;

    if let Some(ref v) = f.request_id {
        parts.push(format!("request_id = ${n}"));
        params.push(Box::new(v.clone()));
        n += 1;
    }
    if let Some(ref v) = f.code {
        parts.push(format!("code = ${n}"));
        params.push(Box::new(v.clone()));
        n += 1;
    }
    if let Some(ref v) = f.domain {
        parts.push(format!("domain = ${n}"));
        params.push(Box::new(v.clone()));
        n += 1;
    }
    if let Some(ref v) = f.source_node_id {
        parts.push(format!("source_node_id = ${n}"));
        params.push(Box::new(v.clone()));
        n += 1;
    }
    if let Some(ref v) = f.since {
        parts.push(format!("timestamp >= ${n}{cast}"));
        params.push(Box::new(bound(v)?));
        n += 1;
    }
    if let Some(ref v) = f.until {
        parts.push(format!("timestamp <= ${n}{cast}"));
        params.push(Box::new(bound(v)?));
        n += 1;
    }
    if let Some(v) = f.seq_above {
        parts.push(format!("monotonic_seq > ${n}"));
        params.push(Box::new(i64::try_from(v).unwrap_or(i64::MAX)));
        n += 1;
    }
    if let Some(v) = f.seq_through {
        parts.push(format!("monotonic_seq <= ${n}"));
        params.push(Box::new(i64::try_from(v).unwrap_or(i64::MAX)));
        n += 1;
    }
    let _ = n;

    let clause = if parts.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", parts.join(" AND "))
    };
    Ok((clause, params))
}

/// Column `idx` of `r`, which belongs to the row or node `owner` names. A
/// NULL or a value of another type is an error that names both.
fn column<'a, T: pg::types::FromSql<'a>>(r: &'a pg::Row, idx: usize, owner: &str) -> Result<T, Error> {
    r.try_get(idx).map_err(|e| {
        let name = r.columns().get(idx).map_or("?", pg::Column::name);
        Error::Store(format!("{owner}: column {name}: {e}"))
    })
}

fn row_from_pg(r: &pg::Row) -> Result<Row, Error> {
    let id: String = column(r, 0, "row")?;
    let owner = format!("row {id}");
    let col_str = |idx: usize| column::<String>(r, idx, &owner);
    let col_opt = |idx: usize| column::<Option<String>>(r, idx, &owner);
    let detail_str = col_str(18)?;
    let detail = super::detail_value(&detail_str);
    let pii: i16 = column(r, 19, &owner)?;
    let seq = stored_seq(&id, column(r, 3, &owner)?)?;
    Ok(Row {
        wire_version:   col_str(1)?,
        origin_id:      col_str(2)?,
        monotonic_seq:  seq,
        timestamp:      col_str(4)?,
        code:           col_str(5)?,
        action:         col_str(6)?,
        severity:       col_str(7)?,
        service_id:     col_str(8)?,
        source_node_id: col_str(9)?,
        tenant_id:      col_opt(10)?,
        actor:          col_str(11)?,
        actor_kind:     col_str(12)?,
        target:         col_str(13)?,
        category:       col_str(14)?,
        domain:         col_str(15)?,
        method:         col_str(16)?,
        request_id:     col_str(17)?,
        detail,
        pii_in_detail:  pii != 0,
        shipped_at:     col_opt(20)?,
        prev_hash:         col_opt(21)?,
        hash:              col_opt(22)?,
        canonical_form_id: col_opt(23)?,
        detail_salt:       non_empty(col_opt(24)?),
        detail_commitment: non_empty(col_opt(25)?),
        id,
        ..Default::default()
    })
}

/// A selected row for verification, its `detail` parsed from the column text.
fn chain_row_from_pg(r: &pg::Row) -> Result<ChainRow, Error> {
    Ok(flagged_from_pg(r)?.row)
}

/// A stored row as hashed, with its `pii_in_detail`, which the hash leaves out.
fn flagged_from_pg(r: &pg::Row) -> Result<ReplicatedRow, Error> {
    let row = row_from_pg(r)?;
    let detail: String = column(r, 18, &format!("row {}", row.id))?;
    Ok(ReplicatedRow { row: chain_row(&row, &detail)?, pii_in_detail: row.pii_in_detail })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The DSN of the test database. Without one the Postgres tests return
    // early, unless FASTEN_REQUIRE_POSTGRES=1 says they must run.
    fn dsn() -> Option<String> {
        let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok();
        assert!(
            dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
            "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
        );
        dsn
    }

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
            detail: serde_json::json!({"k": "v"}),
            pii_in_detail: false,
            shipped_at: None,
            ..Default::default()
        }
    }

    #[test]
    fn offset_without_a_limit_skips_rows() {
        let Some(dsn) = dsn() else { return };
        let store = PostgresStore::connect(&dsn, "fasten_sc_pg_offtest").unwrap();
        for n in 0..5 {
            store.insert(&make_row(&format!("evt-pgoff-{n}"), "OFFSET_ONLY")).unwrap();
        }
        let f: Filter = serde_json::from_str(r#"{"code": "OFFSET_ONLY", "offset": 3}"#).unwrap();
        assert_eq!(store.query(&f).unwrap().len(), 2);
    }

    #[test]
    fn a_read_value_holding_a_nul_matches_no_row() {
        let Some(dsn) = dsn() else { return };
        let store = PostgresStore::connect(&dsn, "fasten_sc_pg_nultest").unwrap();
        store.insert(&make_row("evt-pgnul-001", "NUL_READ")).unwrap();
        let filters = [
            Filter { code: Some("NUL_READ\0".into()), ..Default::default() },
            Filter { code: Some("NUL_READ".into()), since: Some("2026\0".into()), ..Default::default() },
            Filter { code: Some("NUL_READ".into()), until: Some("2027\0".into()), ..Default::default() },
        ];
        for f in &filters {
            assert!(store.query(f).unwrap().is_empty(), "{f:?}");
            assert!(store.chain_rows(f).unwrap().is_empty(), "{f:?}");
            assert_eq!(store.count(f).unwrap(), 0, "{f:?}");
        }
        assert!(store.chain_tail("node-1\0", 10).unwrap().is_empty());
        assert!(store.sources(Some("2026\0"), None).unwrap().is_empty());
        assert!(store.sources(None, Some("2027\0")).unwrap().is_empty());
    }

    #[test]
    fn invalid_table_rejected_before_connect() {
        let result = PostgresStore::connect("host=localhost user=nobody", "bad-name!");
        assert!(matches!(result.unwrap_err(), Error::InvalidTableName(_)));
    }

    #[test]
    fn unreachable_host_returns_error() {
        let result = PostgresStore::connect(
            "host=127.0.0.1 port=1 user=nobody dbname=nobody connect_timeout=1",
            "audit_log",
        );
        assert!(result.is_err());
    }

    #[test]
    fn insert_and_idempotent() {
        let Some(dsn) = dsn() else { return };
        let store = PostgresStore::connect(&dsn, "fasten_sc_pg_test").unwrap();
        let row = make_row("evt-sc-pg-001", "TEST");
        store.insert(&row).unwrap();
        store.insert(&row).unwrap(); // ON CONFLICT DO NOTHING
    }

    #[test]
    fn schema_qualified_table() {
        let Some(dsn) = dsn() else { return };
        let store =
            PostgresStore::connect(&dsn, "fasten_sc_test_schema.audit_rows").unwrap();
        store.insert(&make_row("evt-sc-schema-001", "TEST")).unwrap();
    }

    #[test]
    fn ping_ok() {
        let Some(dsn) = dsn() else { return };
        let store = PostgresStore::connect(&dsn, "fasten_sc_pg_test").unwrap();
        store.ping().unwrap();
    }

    #[test]
    fn query_with_code_filter() {
        let Some(dsn) = dsn() else { return };
        let store = PostgresStore::connect(&dsn, "fasten_sc_pg_qtest").unwrap();
        store.insert(&make_row("evt-pgq-001", "MATCH")).unwrap();
        store.insert(&make_row("evt-pgq-002", "OTHER")).unwrap();
        let rows = store
            .query(&Filter { code: Some("MATCH".into()), ..Default::default() })
            .unwrap();
        assert!(rows.iter().any(|r| r.code == "MATCH"));
    }

    #[test]
    fn list_unshipped_and_mark_shipped() {
        let Some(dsn) = dsn() else { return };
        let store = PostgresStore::connect(&dsn, "fasten_sc_pg_shiptest").unwrap();
        store.insert(&make_row("evt-pgship-001", "TEST")).unwrap();
        store.mark_shipped(&["evt-pgship-001".into()]).unwrap();
        // After marking, it should not appear in list_unshipped.
        let unshipped = store.list_unshipped(100).unwrap();
        assert!(!unshipped.iter().any(|r| r.id == "evt-pgship-001"));
    }

    #[test]
    fn max_monotonic_seq_is_positive() {
        let Some(dsn) = dsn() else { return };
        let store = PostgresStore::connect(&dsn, "fasten_sc_pg_seqtest").unwrap();
        store.insert(&make_row("evt-pgseq-001", "TEST")).unwrap();
        assert!(store.max_monotonic_seq().unwrap() >= 1);
    }

    /// A fresh, empty table per test run so seqs start at 1.
    fn fresh(dsn: &str, table: &str) -> PostgresStore {
        let mut c = connect_client(dsn).unwrap();
        c.execute(&format!("DROP TABLE IF EXISTS {table}"), &[]).unwrap();
        PostgresStore::connect(dsn, table).unwrap()
    }

    fn row_on(id: &str, node: &str) -> Row {
        let mut r = make_row(id, "TEST");
        r.source_node_id = node.into();
        r
    }

    fn seqs(store: &PostgresStore, node: &str) -> Vec<u64> {
        let f = Filter { source_node_id: Some(node.into()), ..Default::default() };
        store.query(&f).unwrap().iter().map(|r| r.monotonic_seq).collect()
    }

    #[test]
    fn purge_deletes_only_a_seq_prefix() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_purge");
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
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_purge_unshipped");
        for (id, ts) in [("evt-u1", "2020-01-01"), ("evt-u2", "2020-01-02"), ("evt-u3", "2020-01-03")] {
            let mut r = row_on(id, "node-a");
            r.timestamp = format!("{ts}T00:00:00.000Z");
            store.insert(&r).unwrap();
        }
        store.mark_shipped(&["evt-u1".to_string(), "evt-u3".to_string()]).unwrap();
        assert_eq!(store.purge("2021-01-01T00:00:00.000Z", true).unwrap(), 1);
        assert_eq!(seqs(&store, "node-a"), vec![2, 3]);
    }

    #[test]
    fn purge_rejects_a_cutoff_that_is_not_a_timestamp() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_purge_cutoff");
        store.insert(&row_on("evt-c1", "node-a")).unwrap();
        assert!(matches!(store.purge("tomorrow", false), Err(Error::InvalidTimestamp(_))));
        assert_eq!(seqs(&store, "node-a"), vec![1]);
    }

    #[test]
    fn purge_normalizes_the_cutoff() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_purge_norm");
        for (id, ts) in [("evt-n1", "2025-12-31T23:00:00.000Z"), ("evt-n2", "2026-01-01T03:00:00.000Z")] {
            let mut r = row_on(id, "node-a");
            r.timestamp = ts.into();
            store.insert(&r).unwrap();
        }
        assert_eq!(store.purge("2026-01-01T05:30:00+05:30", false).unwrap(), 1);
        assert_eq!(seqs(&store, "node-a"), vec![2]);
    }

    // More ids than Postgres's 65,535 parameters.
    #[test]
    fn mark_shipped_takes_any_number_of_ids() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_ship_many");
        store.insert(&row_on("evt-m1", "node-a")).unwrap();
        store.insert(&row_on("evt-m2", "node-a")).unwrap();
        let mut ids: Vec<String> = (0..70_000).map(|i| format!("evt-none-{i}")).collect();
        ids.push("evt-m1".into());
        ids.insert(0, "evt-m2".into());
        store.mark_shipped(&ids).unwrap();
        assert!(store.list_unshipped(0).unwrap().is_empty());
    }

    #[test]
    fn seq_zero_is_allocated_per_node() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_alloc");
        store.insert(&row_on("evt-a1", "node-a")).unwrap();
        store.insert(&row_on("evt-a2", "node-a")).unwrap();
        store.insert(&row_on("evt-b1", "node-b")).unwrap();
        let mut r = row_on("evt-rep", "node-a");
        r.monotonic_seq = 7;
        store.insert(&r).unwrap();
        store.insert(&row_on("evt-a3", "node-a")).unwrap();
        assert_eq!(seqs(&store, "node-a"), vec![1, 2, 7, 8]);
        assert_eq!(seqs(&store, "node-b"), vec![1]);
    }

    #[test]
    fn retried_id_does_not_take_a_seq() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_retry");
        let r = row_on("evt-retry-1", "node-a");
        store.insert(&r).unwrap();
        store.insert(&r).unwrap();
        store.insert(&row_on("evt-retry-2", "node-a")).unwrap();
        assert_eq!(seqs(&store, "node-a"), vec![1, 2]);
    }

    #[test]
    fn duplicate_node_seq_is_rejected() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_dup");
        let mut a = row_on("evt-dup-1", "node-a");
        a.monotonic_seq = 3;
        let mut b = row_on("evt-dup-2", "node-a");
        b.monotonic_seq = 3;
        store.insert(&a).unwrap();
        assert!(matches!(store.insert(&b), Err(Error::SeqClash(_))));
    }

    /// A replayed row keeps its id and seq, so storing it again is a no-op;
    /// another row on that node and seq is a clash.
    #[test]
    fn replayed_explicit_seq_row_is_stored_once() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_replay");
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
        let Some(dsn) = dsn() else { return };
        let table = "fasten_sc_pg_old";
        let mut c = connect_client(&dsn).unwrap();
        c.batch_execute(&format!(
            "DROP TABLE IF EXISTS {table};
             CREATE TABLE {table} (
                id TEXT PRIMARY KEY, wire_version TEXT NOT NULL DEFAULT '1',
                origin_id TEXT NOT NULL, monotonic_seq BIGINT NOT NULL DEFAULT 0,
                timestamp TEXT NOT NULL, code TEXT NOT NULL,
                action TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info',
                service_id TEXT NOT NULL DEFAULT '', source_node_id TEXT NOT NULL DEFAULT '',
                tenant_id TEXT, actor TEXT NOT NULL DEFAULT '',
                actor_kind TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT '',
                method TEXT NOT NULL DEFAULT '', request_id TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT '{{}}', pii_in_detail SMALLINT NOT NULL DEFAULT 0,
                shipped_at TEXT);
             INSERT INTO {table} (id, origin_id, monotonic_seq, timestamp, code, source_node_id)
             VALUES ('a', 'a', 1, 't', 'C', 'node-a'), ('b', 'b', 1, 't', 'C', 'node-a');"
        ))
        .unwrap();
        drop(PostgresStore::connect(&dsn, table).unwrap());
        let def: String = c
            .query_one(
                "SELECT indexdef FROM pg_indexes WHERE indexname = $1",
                &[&format!("idx_{table}_node_seq")],
            )
            .unwrap()
            .get(0);
        assert!(!def.contains("UNIQUE"), "{def}");
        assert!(schema_missing(&mut c, table, None).unwrap().is_nothing());
    }

    /// Opening an up-to-date table runs no DDL, so it does not wait for the
    /// bootstrap lock another opener holds.
    #[test]
    fn opening_an_up_to_date_table_skips_the_bootstrap() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_sc_pg_current";
        drop(fresh(&dsn, table));
        let mut holder = connect_client(&dsn).unwrap();
        holder
            .execute(
                "SELECT pg_advisory_lock(hashtextextended($1, 0))",
                &[&format!("fasten.bootstrap.{table}")],
            )
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let opener = std::thread::spawn(move || {
            tx.send(PostgresStore::connect(&dsn, table).is_ok()).unwrap();
        });
        let opened = rx.recv_timeout(std::time::Duration::from_secs(5));
        holder.batch_execute("SELECT pg_advisory_unlock_all()").unwrap();
        opener.join().unwrap();
        assert_eq!(opened, Ok(true));
    }

    /// #92: several stores, one node, inserting at once.
    #[test]
    fn concurrent_stores_allocate_contiguous_seqs() {
        let Some(dsn) = dsn() else { return };
        drop(fresh(&dsn, "fasten_sc_pg_conc"));
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let dsn = dsn.clone();
                std::thread::spawn(move || {
                    let store = PostgresStore::connect(&dsn, "fasten_sc_pg_conc").unwrap();
                    for i in 0..25 {
                        store.insert(&row_on(&format!("evt-{t}-{i}"), "node-1")).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let store = PostgresStore::connect(&dsn, "fasten_sc_pg_conc").unwrap();
        assert_eq!(seqs(&store, "node-1"), (1..=100).collect::<Vec<u64>>());
    }

    /// One writer picks its own seqs (MAX + 1, like another SDK) while
    /// others insert seq 0 on the same node. A seq-0 row never clashes; the
    /// explicit writer retries when its pick was taken first.
    #[test]
    fn explicit_and_allocated_seqs_on_one_node() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_sc_pg_mixed";
        drop(fresh(&dsn, table));
        let explicit = {
            let dsn = dsn.clone();
            std::thread::spawn(move || {
                let store = PostgresStore::connect(&dsn, table).unwrap();
                for i in 0..200 {
                    let mut r = row_on(&format!("evt-x-{i}"), "node-1");
                    loop {
                        r.monotonic_seq = store.max_monotonic_seq().unwrap() + 1;
                        match store.insert(&r) {
                            Ok(()) => break,
                            Err(Error::SeqClash(_)) => continue,
                            Err(e) => panic!("{e}"),
                        }
                    }
                }
            })
        };
        let allocating: Vec<_> = (0..3)
            .map(|t| {
                let dsn = dsn.clone();
                std::thread::spawn(move || {
                    let store = PostgresStore::connect(&dsn, table).unwrap();
                    for i in 0..200 {
                        store.insert(&row_on(&format!("evt-{t}-{i}"), "node-1")).unwrap();
                    }
                })
            })
            .collect();
        explicit.join().unwrap();
        for h in allocating {
            h.join().unwrap();
        }
        let store = PostgresStore::connect(&dsn, table).unwrap();
        assert_eq!(seqs(&store, "node-1"), (1..=800).collect::<Vec<u64>>());
    }

    fn days_ago(days: i64) -> String {
        (chrono::Utc::now() - chrono::Duration::days(days))
            .format("%Y-%m-%dT%H:%M:%S%.6fZ")
            .to_string()
    }

    fn detail_of(store: &PostgresStore, id: &str) -> serde_json::Value {
        let rows = store.query(&Filter::default()).unwrap();
        rows.into_iter().find(|r| r.id == id).unwrap().detail
    }

    #[test]
    fn redaction_blanks_only_expired_pii_rows() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_redact");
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
        assert_eq!(detail_of(&store, "evt-ops-old"), serde_json::json!({"k": "v"}));
        assert_eq!(store.count(&Filter::default()).unwrap(), 2);

        assert_eq!(
            store.list_redaction_candidates(&cutoff, &codes).unwrap(),
            RedactionCandidates::default()
        );
        assert_eq!(store.redact_rows(&ids).unwrap(), ids);
        assert_eq!(detail_of(&store, "evt-pii-old"), serde_json::Value::Null);
        assert_eq!(store.count(&Filter::default()).unwrap(), 2);
    }

    #[test]
    fn redaction_skips_sealed_rows() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_redact_sealed");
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
        store
            .redact_rows(&["evt-sealed".to_string(), "evt-unsealed".to_string()])
            .unwrap();
        assert_eq!(detail_of(&store, "evt-sealed"), serde_json::json!({"k": "v"}));
        assert_eq!(detail_of(&store, "evt-unsealed"), serde_json::Value::Null);
    }

    /// The store picks the seq, so a hash sealed over another one is
    /// replaced by the store's own seal.
    #[test]
    fn allocating_insert_replaces_chain_fields() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_alloc_chain");
        let mut row = make_row("evt-alloc", "TEST");
        row.prev_hash = Some("elsewhere".into());
        row.hash = Some("h1".into());
        row.canonical_form_id = Some("2".into());
        row.detail_salt = Some("salt".into());
        row.detail_commitment = Some("commit".into());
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

    /// #139: a sealed row came back without its hash.
    #[test]
    fn chain_fields_round_trip() {
        let Some(dsn) = dsn() else { return };
        let store = fresh(&dsn, "fasten_sc_pg_chain");
        let mut row = make_row("evt-sealed", "TEST");
        row.monotonic_seq = 1;
        row.prev_hash = Some("genesis".into());
        row.hash = Some("h1".into());
        row.canonical_form_id = Some("2".into());
        row.detail_salt = Some("salt".into());
        row.detail_commitment = Some("commit".into());
        store.insert(&row).unwrap();
        store.insert(&make_row("evt-plain", "TEST")).unwrap();
        let got = store.query(&Filter::default()).unwrap();
        let chain = |r: &Row| {
            [
                r.prev_hash.clone(),
                r.hash.clone(),
                r.canonical_form_id.clone(),
                r.detail_salt.clone(),
                r.detail_commitment.clone(),
            ]
        };
        assert_eq!(chain(&got[0]), chain(&row));
        // The allocated row links to the stored one.
        assert_eq!(got[1].prev_hash.as_deref(), Some("h1"));
        assert_eq!(got[1].canonical_form_id.as_deref(), Some("2"));
    }

    /// A table the Go store created declares salt and commitment NOT NULL.
    #[test]
    fn writes_into_a_go_shaped_table() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_sc_pg_goshape";
        let mut c = connect_client(&dsn).unwrap();
        c.batch_execute(&format!(
            "DROP TABLE IF EXISTS {table};
             CREATE TABLE {table} (
                id TEXT PRIMARY KEY, wire_version TEXT NOT NULL DEFAULT '1',
                origin_id TEXT NOT NULL, monotonic_seq BIGINT NOT NULL,
                timestamp TEXT NOT NULL, code TEXT NOT NULL, action TEXT NOT NULL,
                severity TEXT NOT NULL, service_id TEXT NOT NULL,
                source_node_id TEXT NOT NULL, tenant_id TEXT, actor TEXT NOT NULL,
                actor_kind TEXT NOT NULL, target TEXT NOT NULL, category TEXT NOT NULL,
                domain TEXT NOT NULL, method TEXT NOT NULL, request_id TEXT NOT NULL,
                detail TEXT NOT NULL, pii_in_detail SMALLINT NOT NULL DEFAULT 0,
                shipped_at TEXT, hash TEXT NOT NULL DEFAULT '',
                prev_hash TEXT NOT NULL DEFAULT '',
                canonical_form_id TEXT NOT NULL DEFAULT '1',
                detail_salt TEXT NOT NULL DEFAULT '',
                detail_commitment TEXT NOT NULL DEFAULT '')"
        ))
        .unwrap();
        let store = PostgresStore::connect(&dsn, table).unwrap();
        store.insert(&make_row("evt-go", "TEST")).unwrap();
        let got = store.chain_rows(&Filter::default()).unwrap();
        assert_eq!(got[0].prev_hash, "genesis");
        assert!(got[0].detail_salt.is_some());
        assert!(crate::chain::verify_chain(&got).ok);
    }

    /// The table Go's PostgresStore creates (go/store_postgres.go `migrate`),
    /// with TIMESTAMPTZ `timestamp` and `shipped_at`.
    const GO_PG_DDL: &str = "
CREATE TABLE IF NOT EXISTS {table} (
    id             TEXT PRIMARY KEY,
    origin_id      TEXT NOT NULL,
    monotonic_seq  BIGINT NOT NULL,
    timestamp      TIMESTAMPTZ NOT NULL,
    code           TEXT NOT NULL,
    action         TEXT NOT NULL,
    severity       TEXT NOT NULL,
    service_id     TEXT NOT NULL,
    source_node_id TEXT NOT NULL,
    tenant_id      TEXT,
    actor          TEXT NOT NULL,
    actor_kind     TEXT NOT NULL,
    target         TEXT NOT NULL,
    category       TEXT NOT NULL,
    domain         TEXT NOT NULL,
    method         TEXT NOT NULL,
    request_id     TEXT NOT NULL,
    detail         TEXT NOT NULL,
    pii_in_detail  SMALLINT NOT NULL DEFAULT 0,
    shipped_at     TIMESTAMPTZ,
    wire_version   TEXT NOT NULL DEFAULT '1',
    hash           TEXT NOT NULL DEFAULT '',
    prev_hash      TEXT NOT NULL DEFAULT '',
    canonical_form_id TEXT NOT NULL DEFAULT '1',
    detail_salt       TEXT NOT NULL DEFAULT '',
    detail_commitment TEXT NOT NULL DEFAULT '',
    CONSTRAINT uq_{table}_node_seq UNIQUE (source_node_id, monotonic_seq)
);
CREATE INDEX IF NOT EXISTS idx_{table}_ts ON {table}(timestamp);
CREATE INDEX IF NOT EXISTS idx_{table}_unshipped ON {table}(shipped_at) WHERE shipped_at IS NULL;";

    /// A TIMESTAMPTZ `timestamp` keeping fewer than 6 fractional digits
    /// would store a sealed time cut short, and the row would not verify: the
    /// store refuses the table at open, through a domain too. `shipped_at` is
    /// not hashed, and TIMESTAMPTZ(6) keeps every digit.
    #[test]
    fn a_timestamptz_timestamp_below_microseconds_is_refused_at_open() {
        let Some(dsn) = dsn() else { return };
        let mut c = connect_client(&dsn).unwrap();
        let cases = [
            ("fasten_sc_pg_tz3", "TIMESTAMPTZ(3)", "TIMESTAMPTZ", Some(3)),
            ("fasten_sc_pg_tz0", "TIMESTAMPTZ(0)", "TIMESTAMPTZ", Some(0)),
            ("fasten_sc_pg_tzd", "fasten_sc_ts3", "TIMESTAMPTZ", Some(3)),
            ("fasten_sc_pg_tz6", "TIMESTAMPTZ(6)", "TIMESTAMPTZ(3)", None),
        ];
        c.batch_execute("DROP DOMAIN IF EXISTS fasten_sc_ts3 CASCADE; CREATE DOMAIN fasten_sc_ts3 AS TIMESTAMPTZ(3);").unwrap();
        for (table, ts, shipped, refused) in cases {
            c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
            let ddl = GO_PG_DDL
                .replace("{table}", table)
                .replace("timestamp      TIMESTAMPTZ NOT NULL", &format!("timestamp      {ts} NOT NULL"))
                .replace("shipped_at     TIMESTAMPTZ,", &format!("shipped_at     {shipped},"));
            c.batch_execute(&ddl).unwrap();
            match (PostgresStore::connect(&dsn, table), refused) {
                (Err(e), Some(p)) => {
                    let e = e.to_string();
                    assert!(e.contains("column timestamp") && e.contains(&format!("{p} fractional digits")), "{table}: {e}");
                }
                (Ok(store), None) => {
                    let mut r = make_row("evt-tz6", "TZ6");
                    r.timestamp = "2026-05-07T00:00:00.123456Z".into();
                    store.insert(&r).unwrap();
                    assert!(crate::chain::verify_chain(&store.chain_rows(&Filter::default()).unwrap()).ok, "{table}");
                }
                (got, want) => panic!("{table}: got {:?}, want refused {want:?}", got.err()),
            }
            c.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
        }
        c.batch_execute("DROP DOMAIN IF EXISTS fasten_sc_ts3").unwrap();
    }

    /// Every write lands in Go's own table, the columns stay TIMESTAMPTZ,
    /// and the chain still verifies, in any session time zone.
    #[test]
    fn every_write_lands_in_a_go_table_with_timestamptz_columns() {
        let Some(dsn) = dsn() else { return };
        let (go, src) = ("fasten_sc_pg_go_tz", "fasten_sc_pg_go_tz_src");
        let mut c = connect_client(&dsn).unwrap();
        c.batch_execute(&format!("DROP TABLE IF EXISTS {go}; DROP TABLE IF EXISTS {src};")).unwrap();
        c.batch_execute(&GO_PG_DDL.replace("{table}", go)).unwrap();
        // Writes must not depend on the session's zone.
        let sep = if dsn.contains('?') { '&' } else { '?' };
        let dsn_tz = format!("{dsn}{sep}options=-c%20TimeZone%3DAsia%2FKolkata");
        let dsn_tz = if dsn.starts_with("postgres") { dsn_tz } else { format!("{dsn} options='-c TimeZone=Asia/Kolkata'") };
        let zone: String = connect_client(&dsn_tz).unwrap().query_one("SHOW TimeZone", &[]).unwrap().get(0);
        assert_eq!(zone, "Asia/Kolkata", "the session zone took effect");
        let store = PostgresStore::connect(&dsn_tz, go).unwrap();

        // Allocating inserts, one with an offset and a sub-millisecond time.
        let mut a = make_row("evt-go-1", "GO_TZ");
        a.timestamp = "2026-05-07T00:00:00.000000Z".into();
        store.insert(&a).unwrap();
        let mut b = make_row("evt-go-2", "GO_TZ");
        b.timestamp = "2026-05-07T05:30:00.123456+05:30".into();
        let stored = store.insert_stored(&b).unwrap();
        assert_eq!(stored.timestamp, "2026-05-07T00:00:00.123456Z");

        // Rows sealed elsewhere, through each way in.
        let other = PostgresStore::connect(&dsn, src).unwrap();
        for (id, node) in [("evt-n2-1", "node-2"), ("evt-n2-2", "node-2"), ("evt-n3-1", "node-3")] {
            let mut r = make_row(id, "GO_TZ");
            r.source_node_id = node.into();
            r.timestamp = "2026-05-06T23:59:59.999999Z".into();
            other.insert(&r).unwrap();
        }
        let sealed = other.chain_rows(&Filter::default()).unwrap();
        let by_id = |id: &str| sealed.iter().find(|r| r.id == id).unwrap().clone();
        store.insert_sealed(&by_id("evt-n2-1"), false).unwrap();
        let got = store.ingest_replicated(&[by_id("evt-n2-2").into()], Some("node-1")).unwrap();
        assert_eq!(got.inserted, 1, "{got:?}");
        store.insert_replicated(&by_id("evt-n3-1").into()).unwrap();

        // Shipping stamps a TIMESTAMPTZ shipped_at.
        let unshipped: Vec<String> = store.list_unshipped(100).unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(unshipped.len(), 5);
        store.mark_shipped(&unshipped).unwrap();
        assert!(store.list_unshipped(100).unwrap().is_empty());

        let rows = store.chain_rows(&Filter::default()).unwrap();
        assert_eq!(rows.len(), 5);
        for r in &rows {
            let shipped = r.shipped_at.as_deref().unwrap();
            assert!(shipped.len() == 27 && shipped.ends_with('Z'), "{shipped}");
        }
        let v = crate::chain::verify_chain(&rows);
        assert!(v.ok, "{:?}", v.reason);
        assert_eq!(v.sealed_rows, 5);

        // Redaction and purge compare and keep the column type.
        let codes = vec!["GO_TZ".to_string()];
        let found = store.list_redaction_candidates("2026-05-07T00:00:00.000001Z", &codes).unwrap();
        assert_eq!(found.rows.len(), 4, "{found:?}");
        let ids: Vec<String> = found.rows.iter().map(|(id, _)| id.clone()).collect();
        store.redact_rows(&ids).unwrap();
        let kinds: Vec<String> = c
            .query(
                "SELECT data_type::text FROM information_schema.columns WHERE table_name = $1 AND column_name IN ('timestamp', 'shipped_at')",
                &[&go],
            )
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(kinds, ["timestamp with time zone", "timestamp with time zone"]);
        assert!(crate::chain::verify_chain(&store.chain_rows(&Filter::default()).unwrap()).ok);
        assert_eq!(store.purge("2026-05-07T00:00:00.000001Z", false).unwrap(), 4);
        c.batch_execute(&format!("DROP TABLE IF EXISTS {go}; DROP TABLE IF EXISTS {src};")).unwrap();
    }

    /// A table an older fasten-core created gets the chain columns on connect.
    #[test]
    fn connect_adds_chain_columns_to_an_old_table() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_sc_pg_oldshape";
        let mut c = connect_client(&dsn).unwrap();
        create_pre_chain_table(&mut c, table);
        c.execute(
            &format!(
                "INSERT INTO {table} (id, origin_id, timestamp, code, monotonic_seq) \
                 VALUES ('evt-old', 'evt-old', '2026-05-07T00:00:00.000000Z', 'TEST', 1)"
            ),
            &[],
        )
        .unwrap();
        let store = PostgresStore::connect(&dsn, table).unwrap();
        let mut row = make_row("evt-new", "TEST");
        row.monotonic_seq = 2;
        row.hash = Some("h2".into());
        store.insert(&row).unwrap();
        let got = store.query(&Filter::default()).unwrap();
        assert_eq!(got[0].hash.as_deref(), Some(""));
        assert_eq!(got[0].canonical_form_id.as_deref(), Some("1"));
        assert_eq!(got[1].hash.as_deref(), Some("h2"));
    }

    /// Two stores upgrading one old table, one naming it `t` and the other
    /// `public.t`, take different bootstrap locks.
    #[test]
    fn old_table_upgraded_under_two_names_at_once() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_sc_pg_twonames";
        let mut c = connect_client(&dsn).unwrap();
        for _ in 0..10 {
            create_pre_chain_table(&mut c, table);
            let start = std::sync::Arc::new(std::sync::Barrier::new(2));
            let openers: Vec<_> = [table.to_string(), format!("public.{table}")]
                .into_iter()
                .map(|name| {
                    let (dsn, start) = (dsn.clone(), start.clone());
                    std::thread::spawn(move || {
                        start.wait();
                        PostgresStore::connect(&dsn, &name).map(drop)
                    })
                })
                .collect();
            for h in openers {
                h.join().unwrap().unwrap();
            }
        }
    }

    /// The table shape from before the chain columns and the node-seq index.
    fn create_pre_chain_table(c: &mut pg::Client, table: &str) {
        c.batch_execute(&format!(
            "DROP TABLE IF EXISTS {table};
             CREATE TABLE {table} (
                id TEXT PRIMARY KEY, wire_version TEXT NOT NULL DEFAULT '1',
                origin_id TEXT NOT NULL, monotonic_seq BIGINT NOT NULL DEFAULT 0,
                timestamp TEXT NOT NULL, code TEXT NOT NULL,
                action TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info',
                service_id TEXT NOT NULL DEFAULT '', source_node_id TEXT NOT NULL DEFAULT '',
                tenant_id TEXT, actor TEXT NOT NULL DEFAULT '',
                actor_kind TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT '',
                method TEXT NOT NULL DEFAULT '', request_id TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT '{{}}', pii_in_detail SMALLINT NOT NULL DEFAULT 0,
                shipped_at TEXT);"
        ))
        .unwrap();
    }

    /// Postgres folds unquoted names to lower case, so the column probe must
    /// too, or a mixed-case table looks hash-less and its sealed rows get
    /// redacted.
    #[test]
    fn redaction_skips_sealed_rows_in_mixed_case_table() {
        let Some(dsn) = dsn() else { return };
        let table = "FastenScMixed.AuditLog";
        let store = fresh(&dsn, table);
        let mut c = connect_client(&dsn).unwrap();
        c.batch_execute(&format!("ALTER TABLE {table} ADD COLUMN IF NOT EXISTS hash TEXT NOT NULL DEFAULT ''"))
            .unwrap();
        let mut r = make_row("evt-mixed-sealed", "USER_LOGIN");
        r.timestamp = days_ago(40);
        store.insert(&r).unwrap();
        c.batch_execute(&format!("UPDATE {table} SET hash = 'abc', canonical_form_id = '1'")).unwrap();

        let codes = vec!["USER_LOGIN".to_string()];
        let found = store.list_redaction_candidates(&days_ago(30), &codes).unwrap();
        assert!(found.rows.is_empty());
        assert_eq!(found.skipped, 1);
        store.redact_rows(&["evt-mixed-sealed".to_string()]).unwrap();
        assert_eq!(detail_of(&store, "evt-mixed-sealed"), serde_json::json!({"k": "v"}));
    }

    /// A sealed form-"2" row hashes without its detail, so it is redacted
    /// like an unsealed one; only sealed form-"1" rows are refused.
    #[test]
    fn redaction_covers_sealed_form_2_rows() {
        let Some(dsn) = dsn() else { return };
        let table = "fasten_sc_pg_redact_form2";
        let store = fresh(&dsn, table);
        let mut c = connect_client(&dsn).unwrap();
        c.batch_execute(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS hash TEXT NOT NULL DEFAULT '';
             ALTER TABLE {table} ADD COLUMN IF NOT EXISTS canonical_form_id TEXT NOT NULL DEFAULT '1';
             ALTER TABLE {table} ADD COLUMN IF NOT EXISTS detail_salt TEXT NOT NULL DEFAULT '';"
        ))
        .unwrap();
        for id in ["evt-form1", "evt-form2", "evt-unsealed"] {
            let mut r = make_row(id, "USER_LOGIN");
            r.timestamp = days_ago(40);
            store.insert(&r).unwrap();
        }
        c.batch_execute(&format!(
            "UPDATE {table} SET hash = 'abc', canonical_form_id = '1' WHERE id = 'evt-form1';
             UPDATE {table} SET hash = '' WHERE id = 'evt-unsealed';"
        ))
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
        assert_eq!(detail_of(&store, "evt-form1"), serde_json::json!({"k": "v"}));
        assert_eq!(detail_of(&store, "evt-form2"), serde_json::Value::Null);
        assert_eq!(detail_of(&store, "evt-unsealed"), serde_json::Value::Null);
        let salt: String = c
            .query_one(&format!("SELECT detail_salt FROM {table} WHERE id = 'evt-form2'"), &[])
            .unwrap()
            .get(0);
        assert_eq!(salt, "");
    }
}
