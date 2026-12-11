use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// Table or schema name contains characters outside [A-Za-z_][A-Za-z0-9_]*.
    #[error(
        "invalid table name {0:?}: must match \
         ^[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)?$"
    )]
    InvalidTableName(String),

    /// The `backend` string passed to `fasten_store_connect` is not recognised.
    #[error("unknown backend {0:?}: expected \"sqlite\" or \"postgres\"")]
    UnknownBackend(String),

    /// A pointer argument was null where a non-null value was required.
    #[error("null pointer argument")]
    NullArg,

    /// The store handle is being closed; the call did not run.
    #[error("store handle is closed")]
    StoreClosed,

    /// A C string argument contained invalid UTF-8.
    #[error("argument is not valid UTF-8")]
    InvalidUtf8,

    /// Row JSON passed to `fasten_store_insert` could not be deserialised.
    #[error("row JSON: {0}")]
    Json(#[from] serde_json::Error),

    /// `SQLite` backend error.
    #[cfg(feature = "sqlite")]
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// `PostgreSQL` backend error, with the server's message when it sent
    /// one: the driver's own text for a server error is only "db error".
    #[cfg(feature = "postgres")]
    #[error("postgres: {}", postgres_text(.0))]
    Postgres(#[from] pg::Error),

    // Catalog errors

    /// Code key does not match `UPPER_SNAKE_CASE` (`^[A-Z][A-Z0-9_]*$`).
    #[error(
        "register: code key {0:?} must be UPPER_SNAKE_CASE \
         (letters, digits, underscores; starts with a letter)"
    )]
    InvalidKey(String),

    /// `Meta.id` was set but does not match the dict key.
    #[error(
        "register: dict key {key:?} disagrees with Meta.id={id:?}; \
         drop Meta.id (it fills from the key) or fix the mismatch"
    )]
    IdMismatch { key: String, id: String },

    /// `Meta.domain` does not match the `domain` argument passed to `register`.
    #[error(
        "register: code {key:?} declares domain={declared:?} \
         but registered under {registered:?}"
    )]
    DomainMismatch { key: String, declared: String, registered: String },

    /// A code with this key was already registered.
    #[error("register: duplicate code {0:?}")]
    DuplicateCode(String),

    /// A code key given twice in one batch.
    #[error("register: code {0:?} appears twice in the batch")]
    DuplicateInBatch(String),

    /// A code's `severity` or `retention_class` is outside the spec's set
    /// (spec/row-schema.json): the key, the field, the value, the set.
    #[error("register: code {0:?}: {1}={2:?} is not one of {{{3}}}")]
    InvalidMetaValue(String, &'static str, String, &'static str),

    /// A code's Meta is not an object, lacks a required field, or has a
    /// field of the wrong type: the key, then the fault naming the field.
    #[error("register: code {0:?}: {1}")]
    MetaField(String, String),

    /// A code already in the registry from a catalog document, or from a
    /// register call tagged with another source: the key, the source.
    #[error("register: duplicate code {0:?} (already loaded from {1})")]
    DuplicateFrom(String, String),

    /// A catalog document or reload set breaks the file format; the text
    /// names the source and, for an entry, the code.
    #[error("{0}")]
    CatalogDoc(String),

    /// A catalog document declares a code another document or a register
    /// call already holds; the text names both sources.
    #[error("{0}")]
    CatalogDuplicate(String),

    /// A catalog document's code refused by the register checks: the
    /// document's source, then the refusal, whose error code it keeps.
    #[error("{0}: {1}")]
    InSource(String, Box<Error>),

    /// `fasten_row_build` without a `meta` for a code not in the registry.
    #[error("row: code {0:?} is not registered; register it or pass \"meta\"")]
    UnknownCode(String),

    /// `fasten_drainer_enqueue` called with no drainer installed.
    #[error("no drainer installed; call fasten_drainer_start first")]
    DrainerNotInstalled,

    /// The drainer is stopping, so the row was not queued.
    #[error("drainer stopped; row not queued")]
    DrainerStopped,

    /// A queue call out of turn: a second pump, or a settle for a token
    /// that is not outstanding.
    #[error("{0}")]
    QueueMisuse(&'static str),

    /// A drain thread a timed-out close left inside a store call is still
    /// running on this store, so no new drainer starts.
    #[error("a drainer closed with fasten_drainer_close_within is still in a store call; start again once it returns")]
    DrainerStillRunning,

    /// The DSN requested TLS (`sslmode=require|verify-*`) but this binary
    /// was built without the `postgres-tls` feature, so we refuse rather
    /// than connect in plaintext.
    #[error("{0}")]
    TlsUnavailable(String),

    /// Building the TLS connector failed (missing system CA store, bad
    /// protocol setting). Kept separate from `TlsUnavailable`, which is a
    /// config error.
    #[error("tls connector build failed: {0}")]
    TlsConnector(String),

    /// A host-language insert callback (installed via
    /// `fasten_store_from_callback`) returned a non-zero rc. The details
    /// are on the host side; this only carries the rc.
    #[error("insert callback returned non-zero rc={0}")]
    CallbackFailed(i32),

    /// The store does not implement this operation (e.g. redaction on a
    /// callback-backed store).
    #[error("{0} is not supported by this store")]
    Unsupported(&'static str),

    /// A host-supplied redaction value pattern does not compile: the
    /// pattern, then the regex crate's reason (a syntax error, or a size
    /// limit for a valid but too large pattern).
    #[error("redaction value pattern {0:?} does not compile: {1}")]
    InvalidPattern(String, String),

    /// A purge cutoff that is neither an RFC 3339 timestamp nor a date.
    #[error("purge cutoff {0:?} is not an RFC 3339 timestamp or a date")]
    InvalidTimestamp(String),

    /// Another row already holds this `(source_node_id, monotonic_seq)`.
    /// For a row with its own seq retrying cannot help, so the drainer
    /// dead-letters it at once; for an allocated row (seq 0) it is a race
    /// with another writer, and a retry takes the next seq.
    #[error("seq clash: {0}")]
    SeqClash(String),

    /// A store insert failed. Carries only the error type, as a message can
    /// quote row values. The drainer retries the row.
    #[error("{0}")]
    Store(String),

    /// The store refused the row itself (bad data, a constraint, a size
    /// limit, or another row already stored under its id). Carries the
    /// error type, or a message that names the row by id only. Retrying
    /// cannot help, so the drainer dead-letters the row at once.
    #[error("{0}")]
    RowRejected(String),

    /// The row could not be sealed: no detail salt could be drawn. Nothing
    /// was stored. The drainer retries the row.
    #[error("seal: {0}")]
    Seal(String),

    /// The system random source failed, so no id could be minted.
    #[error("random source unavailable: {0}")]
    Random(String),

    /// `fasten_mint_id` was asked for a kind it does not mint.
    #[error("unknown id kind {0:?}: expected \"event\", \"boot\", \"sched\", \"bg\", \"lib\" or \"orphan\"")]
    UnknownIdKind(String),

    /// A row, checkpoint or batch argument is not the JSON the call takes.
    /// Read with the chain's own parser, so number tokens stay exact.
    #[error("row JSON: {0}")]
    BadRow(String),

    /// The options JSON passed when opening a store is not the object the
    /// open takes.
    #[error("open options: {0}")]
    BadOption(String),

    /// A log store open was given a stream other than api or sys.
    #[error("unknown stream {0:?}: expected \"api\" or \"sys\"")]
    UnknownStream(String),

    /// A log read filters on a column its table does not have.
    #[error("{0}")]
    BadFilter(String),

    /// A tenant-scoped log read of a table, named here, whose tenant
    /// upgrade has not finished, so rows it has not filled would be missed.
    #[error(
        "{0} has not finished its tenant upgrade (no valid tenant_id index): run the tenant upgrade on it before \
         a tenant-scoped read"
    )]
    TenantUpgradePending(String),

    /// `fasten_redact_config` refused its overrides or the environment:
    /// the message names the field or variable.
    #[error("redact config: {0}")]
    RedactConfig(String),

    /// `fasten_redact_marker` was asked for a kind it does not have.
    #[error("unknown marker kind {0:?}: expected \"unredactable\" or \"truncated\"")]
    UnknownMarkerKind(String),
}

impl From<crate::chain::ChainError> for Error {
    fn from(e: crate::chain::ChainError) -> Self {
        match e {
            crate::chain::ChainError::Random(m) => Error::Seal(m),
            other => Error::BadRow(other.to_string()),
        }
    }
}

/// A replicated batch with a row the stores cannot hold is refused whole.
impl From<crate::replication::BatchError> for Error {
    fn from(e: crate::replication::BatchError) -> Self {
        Error::RowRejected(e.to_string())
    }
}

// Without the sqlite or postgres feature the backend variants are absent and
// opening that backend returns UnknownBackend.

/// Typed error codes returned by all `fasten_*` C ABI functions.
///
/// `FASTEN_OK` (0) is success; other values give the error category and
/// `out_err` the message. Values are stable: new variants get new numbers
/// and existing ones are never renumbered.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastenErrorCode {
    Ok              = 0,
    ErrBackend      = 1,   // SQLite or PostgreSQL backend error
    ErrBadTable     = 2,   // invalid table/schema name
    ErrBadJson      = 3,   // JSON parse or schema validation error
    ErrNullArg      = 4,   // null pointer or invalid UTF-8 argument
    ErrBadBackend   = 5,   // unknown backend string
    ErrInvalidKey   = 6,   // code key not UPPER_SNAKE_CASE
    ErrIdMismatch   = 7,   // Meta.id disagrees with dict key
    ErrDomainMismatch = 8, // Meta.domain disagrees with register(domain, ...)
    ErrDuplicateCode  = 9, // duplicate code already registered
    ErrDrainerStopped = 10, // drainer is stopping; the row was not queued
    ErrRowRejected  = 11,  // the store refused the row itself; retrying cannot help
    ErrTenantUpgradePending = 12, // a tenant-scoped read before the table's tenant upgrade
    ErrUnknown      = 99,  // internal panic or unexpected error
}

impl From<&Error> for FastenErrorCode {
    fn from(e: &Error) -> Self {
        match e {
            Error::InvalidTableName(_) => FastenErrorCode::ErrBadTable,
            Error::UnknownBackend(_)   => FastenErrorCode::ErrBadBackend,
            Error::NullArg             => FastenErrorCode::ErrNullArg,
            Error::InvalidUtf8         => FastenErrorCode::ErrNullArg,
            Error::StoreClosed         => FastenErrorCode::ErrNullArg,
            Error::Json(_)             => FastenErrorCode::ErrBadJson,
            Error::InvalidKey(_)       => FastenErrorCode::ErrInvalidKey,
            Error::IdMismatch { .. }   => FastenErrorCode::ErrIdMismatch,
            Error::DomainMismatch { .. } => FastenErrorCode::ErrDomainMismatch,
            Error::DuplicateCode(_)    => FastenErrorCode::ErrDuplicateCode,
            Error::DuplicateInBatch(_) => FastenErrorCode::ErrDuplicateCode,
            // A field value the catalog's schema refuses.
            Error::InvalidMetaValue(..) => FastenErrorCode::ErrBadJson,
            Error::MetaField(..)       => FastenErrorCode::ErrBadJson,
            Error::DuplicateFrom(..)   => FastenErrorCode::ErrDuplicateCode,
            Error::CatalogDoc(_)       => FastenErrorCode::ErrBadJson,
            Error::CatalogDuplicate(_) => FastenErrorCode::ErrDuplicateCode,
            Error::InSource(_, inner)  => FastenErrorCode::from(inner.as_ref()),
            Error::UnknownCode(_)      => FastenErrorCode::ErrBadJson,
            Error::DrainerNotInstalled => FastenErrorCode::ErrNullArg,
            Error::DrainerStopped      => FastenErrorCode::ErrDrainerStopped,
            Error::DrainerStillRunning => FastenErrorCode::ErrDrainerStopped,
            // An invalid argument, like a NULL or non-UTF-8 one.
            Error::QueueMisuse(_)      => FastenErrorCode::ErrNullArg,
            // A negative rc is the host saying the row itself was refused.
            Error::CallbackFailed(rc) if *rc < 0 => FastenErrorCode::ErrRowRejected,
            Error::CallbackFailed(_)   => FastenErrorCode::ErrBackend,
            Error::TlsUnavailable(_)   => FastenErrorCode::ErrBackend,
            Error::TlsConnector(_)     => FastenErrorCode::ErrBackend,
            Error::Unsupported(_)      => FastenErrorCode::ErrBackend,
            Error::SeqClash(_)         => FastenErrorCode::ErrBackend,
            // An invalid argument, like a NULL or non-UTF-8 one.
            Error::InvalidTimestamp(_) => FastenErrorCode::ErrNullArg,
            // The patterns arrive as a JSON argument and fail its validation.
            Error::InvalidPattern(..)  => FastenErrorCode::ErrBadJson,
            Error::Store(_)            => FastenErrorCode::ErrBackend,
            Error::RowRejected(_)      => FastenErrorCode::ErrRowRejected,
            Error::Seal(_)             => FastenErrorCode::ErrBackend,
            Error::BadRow(_)           => FastenErrorCode::ErrBadJson,
            Error::BadOption(_)        => FastenErrorCode::ErrBadJson,
            Error::BadFilter(_)        => FastenErrorCode::ErrBadJson,
            Error::TenantUpgradePending(_) => FastenErrorCode::ErrTenantUpgradePending,
            // An invalid argument, like a NULL or non-UTF-8 one.
            Error::UnknownStream(_)    => FastenErrorCode::ErrNullArg,
            Error::Random(_)           => FastenErrorCode::ErrBackend,
            // An invalid argument, like a NULL or non-UTF-8 one.
            Error::UnknownIdKind(_)    => FastenErrorCode::ErrNullArg,
            Error::RedactConfig(_)     => FastenErrorCode::ErrBadJson,
            Error::UnknownMarkerKind(_) => FastenErrorCode::ErrNullArg,
            // A row the database can never take (a constraint, a data
            // error, a size limit): refused, not retried, as the drainer
            // treats it.
            #[cfg(feature = "sqlite")]
            Error::Sqlite(e) if crate::drainer::sqlite_rejects_row(e) => FastenErrorCode::ErrRowRejected,
            #[cfg(feature = "sqlite")]
            Error::Sqlite(_)           => FastenErrorCode::ErrBackend,
            #[cfg(feature = "postgres")]
            Error::Postgres(pg) if pg.code().is_some_and(|c| crate::drainer::sqlstate_rejects_row(c.code())) => {
                FastenErrorCode::ErrRowRejected
            }
            #[cfg(feature = "postgres")]
            Error::Postgres(_)         => FastenErrorCode::ErrBackend,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ChainError;

    /// A salt that cannot be drawn is the library's failure, not the
    /// caller's input; anything else the chain parser refuses is.
    #[test]
    fn chain_errors_map_to_their_codes() {
        let code = |e: ChainError| FastenErrorCode::from(&Error::from(e));
        assert_eq!(code(ChainError::Random("no entropy".into())), FastenErrorCode::ErrBackend);
        assert_eq!(code(ChainError::Field("row", "not an object")), FastenErrorCode::ErrBadJson);
        assert_eq!(code(ChainError::Json { at: 0, what: "x" }), FastenErrorCode::ErrBadJson);
    }

    /// A caller can tell a row that will never be stored from a failure
    /// worth retrying. A seq clash stays a backend error: the code cannot
    /// tell an allocated row's race, which a retry wins, from a clash at a
    /// row's own seq, which it never does.
    #[test]
    fn a_refused_row_has_its_own_code() {
        let code = |e: Error| FastenErrorCode::from(&e);
        assert_eq!(code(Error::RowRejected("r".into())), FastenErrorCode::ErrRowRejected);
        assert_eq!(FastenErrorCode::ErrRowRejected as i32, 11);
        assert_eq!(code(Error::CallbackFailed(-1)), FastenErrorCode::ErrRowRejected);
        assert_eq!(code(Error::CallbackFailed(-7)), FastenErrorCode::ErrRowRejected);
        assert_eq!(code(Error::CallbackFailed(1)), FastenErrorCode::ErrBackend);
        assert_eq!(code(Error::SeqClash("s".into())), FastenErrorCode::ErrBackend);
    }

    /// A tenant-scoped read before the table's tenant upgrade has a code of
    /// its own, so a reader can tell it from any other failed read without
    /// reading the text.
    #[test]
    fn a_read_before_the_tenant_upgrade_has_its_own_code() {
        let code = FastenErrorCode::from(&Error::TenantUpgradePending("api_log".into()));
        assert_eq!(code, FastenErrorCode::ErrTenantUpgradePending);
        assert_eq!(code as i32, 12);
        assert_eq!(FastenErrorCode::from(&Error::BadFilter("run the tenant upgrade".into())), FastenErrorCode::ErrBadJson);
    }
}

#[cfg(feature = "postgres")]
fn postgres_text(e: &pg::Error) -> String {
    match e.as_db_error() {
        Some(db) => format!("{e}: {} (SQLSTATE {})", db.message(), db.code().code()),
        None => e.to_string(),
    }
}
