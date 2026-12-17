//! fasten: audit and correlation SDK for Rust services.
//!
//! Audit rows carry the 5 Ws + H anchors and a request_id for correlation.
//! The core is sync; stores and yaml catalogs are optional features.
//!
//! See `../README.md` for the full design.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

pub mod engine;
pub use engine::{Engine, DEFAULT};

pub mod retention;
pub use retention::{parse_duration, RedactionCandidate, AUDIT_ROW_REDACTED};

/// Snapshot of the active drainer state. Re-exported from fasten-core.
pub use fasten_core::drainer::QueueStats;

/// Hash-chain verification (spec/chain-replication.md §3), re-exported from
/// fasten-core. Build [`ChainRow`]s with a bundled store's `chain_rows`, or
/// from captured stdout lines with [`ChainRow::from_json`]. [`Json`] is the
/// type of a `ChainRow`'s `detail`, and [`GENESIS`] the `prev_hash` of a
/// node's first sealed row.
pub use fasten_core::chain::{
    verify_chain, ChainError, ChainRow, ChainVerifyResult, Json, JsonString, GENESIS,
};

pub mod dsn;
pub use dsn::{audit_store_from_dsn, parse_dsn, Dsn, DsnError};

/// Replication (spec/chain-replication.md §4, §5), re-exported from
/// fasten-core: the rows a node ships, the result of ingesting a batch, and
/// the error for a batch the stores cannot hold. See [`list_unshipped`],
/// [`mark_shipped`] and [`ingest_replicated`].
pub use fasten_core::replication::{BatchError, IngestResult, ReplicatedRow};
/// Filters and results of the audit reads the HTTP reader uses, re-exported
/// from fasten-core.
pub use fasten_core::store::{AuditQuery, AuditSearch, Source};

pub mod streams;
pub use streams::{
    is_sentinel, mint_sentinel, stream_store_from_dsn, upgrade_tenant_column, StreamFilter, StreamKind, StreamRow, StreamStore,
    TenantUpgrade,
};

pub mod reader;

pub mod checkpoints;
pub use checkpoints::{
    checkpoints_since, load_checkpoints, publish_checkpoints, take_checkpoints,
    verify_chain_with_checkpoints, ChainTip, Checkpoint, CheckpointError, CheckpointFileError,
    CheckpointOptions, CheckpointSink, CheckpointStore, FileCheckpointSink,
};

/// Raised by `EmitBuilder::submit()` in `raise` mode when the store insert fails.
#[derive(Debug, thiserror::Error)]
#[error("fasten audit store: {source}")]
pub struct AuditStoreError {
    #[source]
    pub source: Error,
}

/// Lets `submit()?` work in a function that returns `fasten::Error`.
impl From<AuditStoreError> for Error {
    fn from(e: AuditStoreError) -> Self {
        e.source
    }
}

/// Block until pending audit rows drain (or `timeout` elapses).
/// Returns `true` at once when no drainer is installed.
pub fn flush(timeout: std::time::Duration) -> bool { DEFAULT.flush(timeout) }

/// Flush within `timeout`, then stop background work (see [`Engine::close`]).
pub fn close(timeout: std::time::Duration) -> bool { DEFAULT.close(timeout) }

/// Snapshot of the active drainer, or `None` when none is installed.
pub fn queue_stats() -> Option<QueueStats> { DEFAULT.queue_stats() }

/// Sys events the default engine's queue dropped once 10000 were waiting
/// for its pump; None without a queue.
pub fn queue_events_dropped() -> Option<u64> { DEFAULT.queue_events_dropped() }

// ── FASTEN GENERATED ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Debug,  // Low-level diagnostic, filtered in production
    Info,  // Normal operational event
    Warn,  // Potentially problematic, not yet an error
    Error,  // Operation failed, requires attention
    Critical,  // Severe failure, may impact availability
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Debug => f.write_str("debug"),
            Severity::Info => f.write_str("info"),
            Severity::Warn => f.write_str("warn"),
            Severity::Error => f.write_str("error"),
            Severity::Critical => f.write_str("critical"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetentionClass {
    Short,  // Redacted past the PII retention, never deleted; forced for pii_in_detail
    Medium,  // Kept until a caller purges them; no deletion age
    Long,  // Kept until a caller purges them; no deletion age
}

impl fmt::Display for RetentionClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RetentionClass::Short => f.write_str("short"),
            RetentionClass::Medium => f.write_str("medium"),
            RetentionClass::Long => f.write_str("long"),
        }
    }
}

// WHO anchor wire values.
pub const ACTOR_USER: &str = "user";  // Human user (browser, mobile, CLI on behalf of a user)
pub const ACTOR_SERVICE: &str = "service";  // Internal service or daemon
pub const ACTOR_SCHEDULE: &str = "schedule";  // Cron job or task scheduler
pub const ACTOR_AGENT: &str = "agent";  // AI agent

// HOW anchor wire values.
pub const METHOD_HTTP: &str = "http";  // HTTP/HTTPS request (REST, GraphQL, gRPC-web, webhook)
pub const METHOD_MQTT: &str = "mqtt";  // MQTT message (IoT telemetry, device command)
pub const METHOD_CLI: &str = "cli";  // CLI command typed by a human
pub const METHOD_SCHEDULER: &str = "scheduler";  // Automated cron or task scheduler
pub const METHOD_UI: &str = "ui";  // Web or desktop UI action, human-initiated
pub const METHOD_AGENT_TOOL: &str = "agent_tool";  // AI agent tool call
pub const METHOD_SDK: &str = "sdk";  // Direct SDK call, no transport shim active. Default.

pub use fasten_core::redact::DEFAULT_REPLACEMENT as REDACT_REPLACEMENT;
pub const REDACT_PATTERNS: &[&str] = &[
    "api[_-]?key",
    "password",
    "passwd",
    "token",
    "secret",
    "authorization",
    "bearer",
    "m2m[_-]?key",
    "cert[_-]?private",
    "private[_-]?key",
    "access[_-]?key",
    "session[_-]?id",
    "cookie",
    "credential",
    "[_-]pwd$",
    "passphrase",
    "dsn$",
];
// ── END FASTEN GENERATED ──────────────────────────────────────────────────

// The generated enums have no Default derive; these let callers write
// `Meta { ..Default::default() }`.

#[allow(clippy::derivable_impls)]
impl Default for Severity {
    fn default() -> Self { Severity::Info }
}

#[allow(clippy::derivable_impls)]
impl Default for RetentionClass {
    fn default() -> Self { RetentionClass::Medium }
}

// A plain string; each service defines its own domains ("user", "billing").
pub type Domain = String;

/// Classical audit dimensions.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum Anchor {
    Who,         // actor, actor_kind
    What,        // code, action
    When,        // timestamp, monotonic_seq
    Where,       // source_node_id, service_id, tenant_id
    Whom,        // target, category, domain
    How,         // method
    Correlation, // request_id
}

/// Audit row; the wire shape is spec/row-schema.json, and the fields are
/// generated from it.
///
/// The chain fields are empty on the row `emit` builds; a store that seals
/// sets them inside the insert transaction.
///
/// `Row::default()` is an empty row at the Unix epoch, for struct-update
/// syntax: `Row { id, code, ..Default::default() }`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct Row {
    // ── FASTEN GENERATED: Row ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
    /// Schema version; readers MUST tolerate higher values on best-effort.
    pub wire_version: String,
    /// `evt-<20 hex chars>`
    pub id: String,
    /// Dedup key for replication; equals id on first emission.
    pub origin_id: String,
    /// Per-node counter, allocated by the audit store; orders rows whose
    /// timestamps tie. 0 on a row no store has allocated.
    pub monotonic_seq: u64,
    /// UTC ISO-8601 with a Z suffix and microsecond precision, e.g.
    /// 2026-06-15T10:30:45.123456Z.
    #[serde(with = "canonical_ts_serde")]
    pub timestamp: DateTime<Utc>,
    /// SCREAMING_SNAKE registered code.
    pub code: String,
    /// Denormalised from code.Meta.
    pub action: String,
    /// Ascending severity level.
    #[serde(with = "severity_wire")]
    pub severity: Severity,
    /// The service that emitted the row.
    pub service_id: String,
    /// The node that emitted the row; each node keeps a chain of its own.
    pub source_node_id: String,
    /// The tenant the row belongs to. Always present on the wire; null when
    /// unset.
    pub tenant_id: Option<String>,
    /// Who acted: a user, service or agent id.
    pub actor: String,
    /// WHO anchor — who initiated the action.
    pub actor_kind: String,
    /// WHOM anchor: what the action was done to.
    pub target: String,
    /// Denormalised from code.Meta.
    pub category: String,
    /// Adopter-defined domain, e.g. node, user, billing.
    pub domain: Domain,
    /// HOW anchor — how the event was triggered.
    pub method: String,
    /// Correlation id, never empty. Most SDKs mint 12 hex characters. An HTTP
    /// shim keeps a caller's X-Request-ID when it is 1 to 128 characters of
    /// letters, digits, '.', '_' and '-'. Background work gets
    /// `<kind>-<service_id>-<12 hex>`, and a caller can set any id in code, so
    /// the schema sets no pattern.
    pub request_id: String,
    /// Arbitrary key-value pairs; secret keys are redacted. null once retention
    /// has redacted the row (spec §7.1).
    #[serde(deserialize_with = "detail_or_null")]
    pub detail: HashMap<String, serde_json::Value>,
    /// True when the row's code is registered with pii_in_detail, so retention
    /// redacts its detail.
    #[serde(default)]
    pub pii_in_detail: bool,
    /// On a sealed row, the hash of the node's last sealed row before it in the
    /// source_node_id chain (spec §2.1), or the sentinel 'genesis' when there
    /// is none.
    #[serde(default)]
    pub prev_hash: String,
    /// Hex SHA-256 of canonical JSON of this row with the 'hash' key excluded.
    /// Empty string on unsealed rows (written before hash-chain support, or
    /// allocated without sealing, spec §8.2).
    #[serde(default)]
    pub hash: String,
    /// Which canonical form the hash was computed over (spec §1.4). Absent
    /// means "1".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub canonical_form_id: String,
    /// Form "2": the salt of detail_commitment. Stored, not hashed. Empty, null
    /// and absent are the same: no salt, as on a row not sealed yet or once the
    /// row is redacted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_salt: Option<String>,
    /// Form "2": hex SHA-256 over detail_salt and the canonical JSON of detail.
    /// The row hash covers this in place of detail, so detail can be redacted
    /// without breaking the chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_commitment: Option<String>,
    /// Set once the row has been relayed upstream; null or absent until then.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "canonical_ts_serde::option")]
    pub shipped_at: Option<DateTime<Utc>>,
    // ── END FASTEN GENERATED: Row ──────────────────────────────────────────────────
}

/// Canonical timestamp form shared by every SDK (spec §4.3):
/// `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
pub fn canonical_ts(dt: &DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

// Severity on the wire is the lowercase name (row-schema.json), as the
// store writes it. Reading accepts any case, so older "Info" rows parse.
mod severity_wire {
    use super::Severity;
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(sev: &Severity, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(sev)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Severity, D::Error> {
        let v = String::deserialize(d)?;
        Ok(match v.to_ascii_lowercase().as_str() {
            "debug" => Severity::Debug,
            "info" => Severity::Info,
            "warn" => Severity::Warn,
            "error" => Severity::Error,
            "critical" => Severity::Critical,
            _ => return Err(D::Error::unknown_variant(&v, &["debug", "info", "warn", "error", "critical"])),
        })
    }
}

// A redacted row's detail is null on the wire (spec §7.1). A Row reads it
// as empty and writes it back as null, as C++'s Row does.
fn detail_or_null<'de, D: serde::Deserializer<'de>>(d: D) -> Result<HashMap<String, serde_json::Value>, D::Error> {
    Ok(Option::<HashMap<String, serde_json::Value>>::deserialize(d)?.unwrap_or_default())
}

impl Row {
    // A sealed form "2" row keeps its salt until redaction clears it with
    // the detail, so such a row with neither was redacted.
    fn redacted(&self) -> bool {
        self.detail.is_empty()
            && !self.hash.is_empty()
            && self.canonical_form_id == "2"
            && self.detail_salt.as_deref().unwrap_or("").is_empty()
    }
}

impl Serialize for Row {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !self.redacted() {
            return Row::serialize(self, s);
        }
        let mut v = Row::serialize(self, serde_json::value::Serializer).map_err(serde::ser::Error::custom)?;
        v["detail"] = serde_json::Value::Null;
        v.serialize(s)
    }
}

impl<'de> Deserialize<'de> for Row {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Row::deserialize(d)
    }
}

mod canonical_ts_serde {
    use chrono::{DateTime, Utc};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(dt: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::canonical_ts(dt))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
        DateTime::<Utc>::deserialize(d)
    }

    pub mod option {
        use super::*;

        pub fn serialize<S: Serializer>(dt: &Option<DateTime<Utc>>, s: S) -> Result<S::Ok, S::Error> {
            match dt {
                Some(dt) => s.serialize_str(&crate::canonical_ts(dt)),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<DateTime<Utc>>, D::Error> {
            Option::<DateTime<Utc>>::deserialize(d)
        }
    }
}

/// Per-code metadata.
///
/// `id` may be left empty; `register()` fills it from the key. If set, it
/// must match the key.
#[derive(Debug, Clone, Default)]
pub struct Meta {
    // ── FASTEN GENERATED: Meta ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
    /// The code's key. register fills it from the catalog key and refuses a
    /// value that differs from it.
    pub id: String,
    /// Adopter-defined domain the code belongs to.
    pub domain: Domain,
    /// Groups codes within the domain.
    pub category: String,
    /// What the code records being done.
    pub action: String,
    /// Ascending severity level.
    pub severity: Severity,
    /// What the event means, for people reading the catalog.
    pub description: String,
    /// The component that emits the code.
    pub emitter: String,
    /// How long rows of this code are kept. register makes a pii_in_detail code
    /// short.
    pub retention_class: RetentionClass,
    /// The catalog's high_volume flag, held with the code.
    pub high_volume: bool,
    /// The detail holds personal data: emit keeps only detail_passthrough_keys,
    /// register makes the code short retention, and the row carries
    /// pii_in_detail so retention redacts its detail.
    pub pii_in_detail: bool,
    /// With pii_in_detail, the detail keys emit keeps. Their values still pass
    /// through the redactor.
    pub detail_passthrough_keys: Vec<String>,
    /// The catalog's declared_unused flag, held with the code.
    pub declared_unused: bool,
    // ── END FASTEN GENERATED: Meta ──────────────────────────────────────────────────
}

/// Library error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("duplicate code: {0}")]
    DuplicateCode(String),
    #[error("unknown code: {0}")]
    UnknownCode(String),
    #[error("code {code} declares domain={got:?} but registered under {want:?}")]
    DomainMismatch { code: String, got: Domain, want: Domain },
    #[error("code key {key:?} disagrees with Meta.id={got:?}")]
    IdMismatch { key: String, got: String },
    #[error("code key {0:?} must be UPPER_SNAKE_CASE")]
    InvalidKey(String),
    #[error("yaml catalog: {0}")]
    YamlInvalid(String),
    #[error("missing required anchor: {0:?}")]
    MissingAnchor(Anchor),
    #[error("init not called")]
    NotInitialised,
    #[error("audit_store_failure_strategy must be \"queue\" or \"raise\" (got {0:?})")]
    InvalidStrategy(String),
    /// A store insert failed in a way a retry may fix, such as a lost
    /// connection. In queue mode the row is retried.
    #[error("audit store: {0}")]
    AuditStoreInsert(String),
    /// Reading from the store failed: `chain_rows`, `chain_tips`, or a
    /// stored row that cannot be read back.
    #[error("audit store read: {0}")]
    AuditStoreRead(String),
    /// The row could not be sealed, so nothing was stored. The database was
    /// not the cause. In queue mode the row is retried.
    #[error("seal: {0}")]
    Seal(String),
    /// The store refused the row itself (bad data, a constraint, a size
    /// limit), so retrying cannot help. In queue mode the row is
    /// dead-lettered at once. A custom [`AuditStore`] can return it too.
    #[error("audit store rejected the row: {0}")]
    AuditStoreRejected(String),
    /// [`AuditStore::purge`] failed. When the connection was lost while it
    /// ran, how many rows it deleted is unknown and the text says so: run it
    /// again, and publish checkpoints after it succeeds.
    #[error("audit store purge: {0}")]
    AuditStorePurge(String),
    #[error("not supported: {0}")]
    Unsupported(String),
    #[error("{0}")]
    InvalidRetention(String),
    /// A configuration refused: by `init` (such as `persist_streams` naming
    /// a stream without a store, or a `FASTEN_*_DSN` that does not parse or
    /// whose store cannot be opened), by the reader's builder (no auth
    /// choice, an empty bearer token, a missing tenant scope) or
    /// [`reader::require_bearer`], by [`mint_sentinel`] (an unknown kind),
    /// or by a stream store's constructor (a bad table name). An error for a
    /// DSN names the variable and the scheme only.
    #[error("{0}")]
    InvalidConfig(String),
    /// A stream store write or read failed.
    #[error("stream store: {0}")]
    StreamStore(String),
    /// A fasten stream store refused a tenant-scoped read of the table,
    /// named here, before its tenant upgrade finished, as rows it has not
    /// filled would be missed. The reader answers it with a 503.
    #[error(
        "{0} has not finished its tenant upgrade (no valid tenant_id index): run the tenant upgrade on it before a \
         tenant-scoped read"
    )]
    TenantUpgradePending(String),
    #[error(transparent)]
    Checkpoint(#[from] CheckpointError),
    /// A checkpoint file could not be read or written. Names the path.
    #[error(transparent)]
    CheckpointFile(#[from] CheckpointFileError),
    /// A row or its detail is not what the chain can read, for example a
    /// stdout line that is not a row.
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// An error of the adopter's own, for a custom [`AuditStore`] or
    /// [`CheckpointSink`] to return what none of the variants above fits.
    /// Build it with [`Error::custom`].
    #[error(transparent)]
    Custom(Box<dyn std::error::Error + Send + Sync>),
}

/// A replicated batch with a row the stores cannot hold is refused whole.
impl From<BatchError> for Error {
    fn from(e: BatchError) -> Self {
        Error::AuditStoreRejected(e.to_string())
    }
}

impl Error {
    /// Wrap an adopter's own error as [`Error::Custom`].
    pub fn custom(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Error::Custom(e.into())
    }
}

/// A copy of `row` at `monotonic_seq`, sealed by fasten-core after
/// `prev_hash`. Chain fields `row` came with are replaced, the salt
/// included. Not public: a store gets a [`Sealer`] bound to the row it
/// stores, so no caller can seal content of its choosing.
pub(crate) fn seal_row(prev_hash: &str, row: &Row, monotonic_seq: u64) -> Result<Row, Error> {
    let mut core = engine::sdk_row_to_core(row);
    core.monotonic_seq = monotonic_seq;
    core.detail_salt = None;
    let sealed = fasten_core::chain::seal_row(prev_hash, &core).map_err(|e| Error::Seal(e.to_string()))?;
    Ok(Row {
        monotonic_seq,
        prev_hash: sealed.prev_hash.unwrap_or_default(),
        hash: sealed.hash.unwrap_or_default(),
        canonical_form_id: sealed.canonical_form_id.unwrap_or_default(),
        detail_salt: sealed.detail_salt,
        detail_commitment: sealed.detail_commitment,
        ..row.clone()
    })
}

fn global_registry() -> std::sync::MutexGuard<'static, fasten_core::CodeRegistry> {
    fasten_core::GLOBAL_REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Register a batch of codes for a domain in fasten-core's registry, which
/// validates them. Nothing is added if any code fails. A warning for a code
/// whose `pii_in_detail` forced its retention class goes to stderr.
pub fn register<I>(domain: Domain, codes: I) -> Result<(), Error>
where
    I: IntoIterator<Item = (String, Meta)>,
{
    let codes = codes.into_iter().map(|(id, m)| (id, to_core_meta(&m)));
    let outcome = global_registry()
        .register_from(&domain, codes, fasten_core::catalog::REGISTER_SOURCE)
        .map_err(map_core_catalog_err)?;
    log_catalog_warnings(&outcome.warnings);
    Ok(())
}

pub(crate) fn log_catalog_warnings(warnings: &[fasten_core::catalog::Warning]) {
    use std::io::Write as _;
    for w in warnings {
        let _ = writeln!(std::io::stderr().lock(), "{}", w.message);
    }
}

fn to_core_meta(m: &Meta) -> fasten_core::catalog::Meta {
    fasten_core::catalog::Meta {
        id:                      m.id.clone(),
        domain:                  m.domain.clone(),
        category:                m.category.clone(),
        action:                  m.action.clone(),
        severity:                m.severity.to_string(),
        description:             m.description.clone(),
        emitter:                 m.emitter.clone(),
        retention_class:         m.retention_class.to_string(),
        high_volume:             m.high_volume,
        pii_in_detail:           m.pii_in_detail,
        declared_unused:         m.declared_unused,
        detail_passthrough_keys: m.detail_passthrough_keys.clone(),
    }
}

fn from_core_meta(m: &fasten_core::catalog::Meta) -> Meta {
    let severity = match m.severity.as_str() {
        "debug" => Severity::Debug,
        "warn" => Severity::Warn,
        "error" => Severity::Error,
        "critical" => Severity::Critical,
        _ => Severity::Info,
    };
    let retention_class = match m.retention_class.as_str() {
        "short" => RetentionClass::Short,
        "long" => RetentionClass::Long,
        _ => RetentionClass::Medium,
    };
    Meta {
        id: m.id.clone(),
        domain: m.domain.clone(),
        category: m.category.clone(),
        action: m.action.clone(),
        severity,
        description: m.description.clone(),
        emitter: m.emitter.clone(),
        retention_class,
        high_volume: m.high_volume,
        pii_in_detail: m.pii_in_detail,
        detail_passthrough_keys: m.detail_passthrough_keys.clone(),
        declared_unused: m.declared_unused,
    }
}

fn map_core_catalog_err(e: fasten_core::error::Error) -> Error {
    use fasten_core::error::Error as CE;
    match e {
        CE::InvalidKey(k) => Error::InvalidKey(k),
        CE::IdMismatch { key, id } => Error::IdMismatch { key, got: id },
        CE::DomainMismatch { key, declared, registered } =>
            Error::DomainMismatch { code: key, got: declared, want: registered },
        CE::DuplicateCode(k) | CE::DuplicateFrom(k, _) => Error::DuplicateCode(k),
        other => Error::YamlInvalid(other.to_string()),
    }
}

/// Look up Meta by code.
pub fn meta_of(code: &str) -> Option<Meta> {
    global_registry().meta_of(code).map(from_core_meta)
}

/// Codes whose rows may carry personal data: `pii_in_detail`, or retention
/// class Short. Sorted.
pub fn pii_codes() -> Vec<String> {
    global_registry().pii_codes()
}

/// `id,domain,severity`, sorted, one per line. Used by the cross-language
/// consistency check.
pub fn dump() -> String {
    global_registry().dump()
}

// The request id lives in a thread-local, set by `with_request_id` for the
// length of a closure. That does not survive an `.await` that moves the task
// to another thread, so with the `async` feature a tokio task-local carries
// it too: `scope_request_id` sets it for a future and `spawn` copies the
// current id into a new task. A plain `tokio::spawn` does not copy it.
// While a scoped future is polled the thread-local is cleared, so an id left
// on the thread by the caller does not override the task's id.

thread_local! {
    static REQUEST_ID: RefCell<Option<String>> = const { RefCell::new(None) };
}

#[cfg(feature = "async")]
tokio::task_local! {
    static TASK_REQUEST_ID: String;
}

/// Mint a 12-char request id.
pub fn mint_id() -> String {
    uuid::Uuid::new_v4().simple().to_string().chars().take(12).collect()
}

/// Read the ambient request_id (None if unset). Inside a task, an id set by
/// `with_request_id` wins over the task's id from `scope_request_id`.
pub fn current_request_id() -> Option<String> {
    REQUEST_ID.with(|cell| cell.borrow().clone()).or_else(task_request_id)
}

#[cfg(feature = "async")]
fn task_request_id() -> Option<String> {
    TASK_REQUEST_ID.try_with(|r| r.clone()).ok()
}

#[cfg(not(feature = "async"))]
fn task_request_id() -> Option<String> {
    None
}

/// Puts the previous thread-local id back on drop, so a panic does not leave
/// the id set on the thread.
struct RestoreRequestId(Option<String>);

impl RestoreRequestId {
    // try_with, as in drop: ClearThreadRequestId's destructor calls this and
    // can run during thread-local teardown, when `with` would panic.
    fn set(rid: Option<String>) -> Self {
        Self(REQUEST_ID.try_with(|cell| cell.replace(rid)).unwrap_or(None))
    }
}

impl Drop for RestoreRequestId {
    fn drop(&mut self) {
        let prev = self.0.take();
        let _ = REQUEST_ID.try_with(|cell| *cell.borrow_mut() = prev);
    }
}

/// Run `f` with `rid` set as ambient correlation. Restores prior id on exit,
/// also when `f` panics.
pub fn with_request_id<F, T>(rid: String, f: F) -> T
where
    F: FnOnce() -> T,
{
    let _restore = RestoreRequestId::set(Some(rid));
    f()
}

/// Polls and drops `fut` with the thread-local id cleared, so the task-local
/// id is the one `current_request_id()` sees.
#[cfg(feature = "async")]
struct ClearThreadRequestId<F>(Option<std::pin::Pin<Box<F>>>);

#[cfg(feature = "async")]
impl<F> ClearThreadRequestId<F> {
    fn new(fut: F) -> Self {
        Self(Some(Box::pin(fut)))
    }
}

#[cfg(feature = "async")]
impl<F: std::future::Future> std::future::Future for ClearThreadRequestId<F> {
    type Output = F::Output;

    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<F::Output> {
        let _restore = RestoreRequestId::set(None);
        self.0.as_mut().expect("polled after drop").as_mut().poll(cx)
    }
}

#[cfg(feature = "async")]
impl<F> Drop for ClearThreadRequestId<F> {
    fn drop(&mut self) {
        let _restore = RestoreRequestId::set(None);
        self.0.take();
    }
}

/// Run `fut` with `rid` as its request_id, across every `.await`.
#[cfg(feature = "async")]
pub async fn scope_request_id<F: std::future::Future>(rid: String, fut: F) -> F::Output {
    TASK_REQUEST_ID.scope(rid, ClearThreadRequestId::new(fut)).await
}

/// `tokio::spawn` that carries the current request_id into the new task, or
/// a new id if there is none. Like `tokio::spawn`, it panics outside a tokio
/// runtime.
#[cfg(feature = "async")]
pub fn spawn<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let rid = current_request_id().unwrap_or_else(mint_id);
    tokio::spawn(TASK_REQUEST_ID.scope(rid, ClearThreadRequestId::new(fut)))
}

// NDJSON sys lines on stdout without needing `tracing` or `log`. Each line
// gets request_id from current_request_id() and service_id from the config
// (empty before init()).

pub mod log {
    use serde::Serialize;

    fn write(level: &str, event: &str, fields: serde_json::Value) {
        super::DEFAULT.log_sys(level, event, fields);
    }

    /// Convenience: pass key-value fields as a `serde_json::Value::Object`.
    pub fn info(event: &str, fields: serde_json::Value) { write("info", event, fields); }
    pub fn warn(event: &str, fields: serde_json::Value) { write("warn", event, fields); }
    pub fn error(event: &str, fields: serde_json::Value) { write("error", event, fields); }
    pub fn debug(event: &str, fields: serde_json::Value) { write("debug", event, fields); }

    /// An api row: written to stdout as `{"shape":"api",...}` and kept in
    /// the api stream. See [`crate::Engine::log_api`].
    pub fn api(fields: serde_json::Value) { super::DEFAULT.log_api(fields); }

    /// Variant for callers without serde_json::json! at hand.
    pub fn info_with<T: Serialize>(event: &str, fields: &T) {
        let v = serde_json::to_value(fields).unwrap_or(serde_json::Value::Null);
        write("info", event, v);
    }
}

fn redact_overrides(cfg: Option<&Config>, envelope: Option<&str>) -> String {
    let mut o = serde_json::Map::new();
    if let Some(c) = cfg {
        if let Some(keys) = &c.extra_redact_keys {
            o.insert("extra_keys".into(), keys.clone().into());
        }
        if let Some(r) = &c.redact_replacement {
            o.insert("replacement".into(), r.clone().into());
        }
        if let Some(n) = c.redact_numbers {
            o.insert("check_numbers".into(), n.into());
        }
    }
    if let Some(e) = envelope {
        o.insert("envelope".into(), e.into());
    }
    serde_json::Value::Object(o).to_string()
}

/// fasten-core's redaction options for `cfg`, and `envelope` for a sys or
/// api row. A config has the settings [`resolve_redaction`] gave it at
/// init, so only a line written before init reads the environment.
pub(crate) fn redact_options(cfg: Option<&Config>, envelope: Option<&str>) -> Result<String, Error> {
    let overrides = redact_overrides(cfg, envelope);
    match cfg {
        Some(_) => fasten_core::redact::redact_config(Some(&overrides), &|_| None),
        None => fasten_core::redact::redact_config_from_env(Some(&overrides)),
    }
    .map_err(|e| Error::InvalidConfig(e.to_string()))
}

/// Fill the redaction settings `cfg` leaves unset from the environment,
/// as fasten-core resolves them, once at init.
pub(crate) fn resolve_redaction(cfg: &mut Config) -> Result<(), Error> {
    #[derive(serde::Deserialize)]
    struct Resolved {
        extra_keys: Vec<String>,
        replacement: String,
        check_numbers: bool,
    }
    let out = fasten_core::redact::redact_config_from_env(Some(&redact_overrides(Some(cfg), None)))
        .map_err(|e| Error::InvalidConfig(e.to_string()))?;
    let r: Resolved = serde_json::from_str(&out)?;
    cfg.extra_redact_keys = Some(r.extra_keys);
    cfg.redact_replacement = Some(r.replacement);
    cfg.redact_numbers = Some(r.check_numbers);
    Ok(())
}

/// Seals the row the engine handed to
/// [`AuditStore::allocate_and_insert_originated`], in fasten-core. It seals
/// only that row, so a store cannot mint a hash over content of its own.
///
/// ```compile_fail
/// // Sealing is not public: there is no function that seals a row a caller hands it.
/// let _ = fasten::seal_row;
/// ```
pub struct Sealer<'a> {
    row: &'a Row,
}

impl<'a> Sealer<'a> {
    pub(crate) fn new(row: &'a Row) -> Self {
        Self { row }
    }

    /// The row at `monotonic_seq`, sealed after `prev_hash`: the hash of the
    /// node's last sealed row, or [`GENESIS`] when it has none. It carries
    /// the current `canonical_form_id`, `prev_hash`, a detail salt and
    /// commitment, and its `hash`. The hash covers the timestamp at
    /// microsecond precision and `detail` as `serde_json` renders it, so
    /// store both that way.
    pub fn seal(&self, prev_hash: &str, monotonic_seq: u64) -> Result<Row, Error> {
        seal_row(prev_hash, self.row, monotonic_seq)
    }
}

/// Adopter-supplied store. Sync trait so the core compiles without tokio.
///
/// A store that only keeps rows implements `insert`. A store that seals
/// them overrides `seals` and `allocate_and_insert_originated` together:
/// one without the other either reports rows as chained that are not, or
/// seals them while `init` logs that the chain is unavailable.
pub trait AuditStore: Send + Sync {
    /// Store `row` as it is. The engine does not call this itself: `submit`,
    /// the drainer and redaction all go through
    /// `allocate_and_insert_originated`, whose default calls it. It is the
    /// whole write path of a store that does not seal, and on one that does
    /// it is for callers that hold a store and want no row back.
    fn insert(&self, row: &Row) -> Result<(), Error>;

    /// Whether `allocate_and_insert_originated` seals rows into the node's
    /// hash chain. It controls only what the engine reports: when false,
    /// `init` logs `audit_chain_unavailable`; when true, a seq-0 row that
    /// comes back from the store without a hash is logged as
    /// `audit_chain_row_unsealed`. It does not make the engine seal
    /// anything.
    fn seals(&self) -> bool {
        false
    }

    /// Insert a row this node originated and return it as stored. This is
    /// the method the engine writes through, and what decides whether a row
    /// is sealed.
    ///
    /// A store that seals does this for a row with `monotonic_seq` 0, in one
    /// transaction (spec §2.1): takes the node's lock, returns the stored row
    /// when `row.id` is already stored, reads the node's highest seq
    /// (counting unsealed rows) and the hash of its last sealed row
    /// ([`GENESIS`] when there is none), calls `seal.seal(prev_hash, seq)`,
    /// which fasten-core seals, and stores the row it returns. It returns
    /// the sealed row, which the engine then writes to stdout as the row's
    /// second line. It must also return `true` from `seals`.
    ///
    /// A row that arrives with a seq of its own is stored as given: unsealed
    /// unless it already carries a hash. An unsealed row at or above a
    /// node's sealed rows makes `verify_chain` fail for that node, so do not
    /// mix the two on one node id.
    ///
    /// The default calls `insert` and returns the row unchanged.
    fn allocate_and_insert_originated(&self, row: &Row, _seal: &Sealer<'_>) -> Result<Row, Error> {
        self.insert(row)?;
        Ok(row.clone())
    }

    /// Rows older than `before` with a code in `codes` whose detail can be
    /// redacted, ordered by `monotonic_seq` (spec §7.1).
    fn list_redaction_candidates(
        &self,
        _before: DateTime<Utc>,
        _codes: &[String],
    ) -> Result<Vec<RedactionCandidate>, Error> {
        Err(Error::Unsupported("list_redaction_candidates".into()))
    }

    /// Rows older than `before` with a code in `codes` that still hold
    /// detail but are sealed under a form other than "2", so cannot be
    /// redacted (spec §7.1). Reported, not touched.
    fn count_skipped_legacy_form(
        &self,
        _before: DateTime<Utc>,
        _codes: &[String],
    ) -> Result<u64, Error> {
        Ok(0)
    }

    /// Set `detail` to JSON null on these rows. Returns the ids.
    fn redact_rows(&self, _ids: &[String]) -> Result<Vec<String>, Error> {
        Err(Error::Unsupported("redact_rows".into()))
    }

    /// Unshipped rows exactly as they were sealed, for shipping to another
    /// node (spec §5), ordered by `monotonic_seq`. `limit == 0` returns all.
    ///
    /// With `origin`, `(service_id, source_node_id)`, only the rows that
    /// identity originated (`origin_id == id`), so rows it ingested from
    /// other nodes are not shipped again. Without it, every unshipped row.
    /// [`list_unshipped`] asks for the engine's own identity.
    fn list_unshipped_sealed(
        &self,
        _limit: usize,
        _origin: Option<(&str, &str)>,
    ) -> Result<Vec<ReplicatedRow>, Error> {
        Err(Error::Unsupported("list_unshipped_sealed".into()))
    }

    /// Store one sealed row shipped from another node exactly as it was
    /// sealed (spec §5): the replicated insert, beside the originated one
    /// above. Its chain is not verified here: verify the batch first, or use
    /// [`AuditStore::ingest_replicated`]. The same row again is a no-op; a
    /// different row under its id or at its node and seq is
    /// [`Error::AuditStoreRejected`].
    fn insert_replicated(&self, _row: &ReplicatedRow) -> Result<(), Error> {
        Err(Error::Unsupported("insert_replicated".into()))
    }

    /// Set `shipped_at` to now on the rows in `ids`; unknown ids are
    /// ignored.
    fn mark_shipped(&self, _ids: &[String]) -> Result<(), Error> {
        Err(Error::Unsupported("mark_shipped".into()))
    }

    /// Verify a batch of rows sealed on other nodes and store its verified
    /// prefix exactly as it was sealed, in one transaction (spec §4).
    ///
    /// The batch is verified per node and checked against the stored rows:
    /// a re-delivered row is skipped, and a different row under a stored id
    /// or at a stored node and seq, or one that does not link to the stored
    /// rows before and after it, is a break. Ingest stops at the first
    /// break and reports it in [`IngestResult`], not as an error. With
    /// `local_node_id`, a row from that node is a break too. An error
    /// normally means nothing of the batch was stored, but an error after a
    /// lost connection can leave it stored; sending the batch again is
    /// safe, as a re-delivered row is skipped. A batch with a timestamp the
    /// stores cannot hold is [`Error::AuditStoreRejected`]. A custom store
    /// builds the result with [`IngestResult::stored`] or
    /// [`IngestResult::cut`].
    fn ingest_replicated(
        &self,
        _rows: &[ReplicatedRow],
        _local_node_id: Option<&str>,
    ) -> Result<IngestResult, Error> {
        Err(Error::Unsupported("ingest_replicated".into()))
    }

    /// Delete audit rows older than `before`, per node only a seq prefix
    /// (spec §2.3), so the rows left still verify; with
    /// `respect_unshipped`, unshipped rows and the rows above them are kept.
    /// Returns the rows deleted. The engine never calls it: audit rows are
    /// kept until the operator purges them (spec §7). A failure is
    /// [`Error::AuditStorePurge`]; it is never run a second time on its own,
    /// so a count is that of one DELETE.
    fn purge(&self, _before: DateTime<Utc>, _respect_unshipped: bool) -> Result<u64, Error> {
        Err(Error::Unsupported("purge".into()))
    }

    // The reads below serve the HTTP reader ([`reader::Reader`]). Each
    // returns rows read as stored, so detail numbers are the tokens that
    // were hashed. A store without one returns `Unsupported`, and the
    // reader reports what it cannot serve.

    /// Rows matching `q`, newest first (timestamp, then `monotonic_seq`).
    fn query(&self, _q: &AuditQuery) -> Result<Vec<ChainRow>, Error> {
        Err(Error::Unsupported("query".into()))
    }

    /// How many rows match `q`, ignoring `limit`, `offset` and `after_seq`.
    /// Under a tenant scope the reader trusts only fasten's own stores'
    /// counts: for a store of your own the scoped `/audit` and `/correlate`
    /// audit totals and the `/audit/doctor` rows are null.
    fn count(&self, _q: &AuditQuery) -> Result<u64, Error> {
        Err(Error::Unsupported("count".into()))
    }

    /// Whether `count` honours `tenant_id`, which fasten's own stores
    /// declare.
    #[doc(hidden)]
    fn counts_by_tenant(&self) -> bool {
        false
    }

    /// Case-insensitive substring search of `detail` (spec persistent-streams.md §9).
    fn search(&self, _s: &AuditSearch) -> Result<Vec<ChainRow>, Error> {
        Err(Error::Unsupported("search".into()))
    }

    /// Rows written per node, service and tenant within `[since, until]`
    /// (canonical timestamps), busiest first.
    fn sources(&self, _since: Option<&str>, _until: Option<&str>) -> Result<Vec<Source>, Error> {
        Err(Error::Unsupported("sources".into()))
    }

    /// The node's newest `limit` rows by `monotonic_seq`, oldest first: the
    /// doctor's chain sample.
    fn chain_tail(&self, _source_node_id: &str, _limit: u32) -> Result<Vec<ChainRow>, Error> {
        Err(Error::Unsupported("chain_tail".into()))
    }

    /// A short name for the store, which `/audit/doctor` reports.
    fn kind(&self) -> &str {
        "AuditStore"
    }
}

/// A replicated row read as a [`Row`]: a detail number `serde_json` cannot
/// hold exactly is changed, and a JSON null detail (a redacted row) reads as
/// empty. A timestamp or `shipped_at` a `Row` cannot hold, or a detail that
/// is neither an object nor null, is [`Error::AuditStoreRead`].
#[cfg(all(test, any(feature = "store-sqlite", feature = "store-postgres")))]
pub(crate) fn row_from_replicated(r: &ReplicatedRow) -> Result<Row, Error> {
    let c = &r.row;
    let unreadable = |what: &str| Error::AuditStoreRead(format!("row {}: {what} cannot be read as a Row", c.id));
    let detail = match serde_json::from_str(&c.detail.to_string()) {
        Ok(serde_json::Value::Object(map)) => map.into_iter().collect(),
        Ok(serde_json::Value::Null) => HashMap::new(),
        _ => return Err(unreadable("detail")),
    };
    let timestamp = c.timestamp.parse().map_err(|_| unreadable("timestamp"))?;
    let shipped_at = c.shipped_at.as_deref().map(str::parse).transpose().map_err(|_| unreadable("shipped_at"))?;
    let severity = match c.severity.to_ascii_lowercase().as_str() {
        "debug" => Severity::Debug,
        "warn" => Severity::Warn,
        "error" => Severity::Error,
        "critical" => Severity::Critical,
        _ => Severity::Info,
    };
    Ok(Row {
        wire_version: c.wire_version.clone(),
        id: c.id.clone(),
        origin_id: c.origin_id.clone(),
        monotonic_seq: c.monotonic_seq,
        timestamp,
        code: c.code.clone(),
        action: c.action.clone(),
        severity,
        service_id: c.service_id.clone(),
        source_node_id: c.source_node_id.clone(),
        tenant_id: c.tenant_id.clone(),
        actor: c.actor.clone(),
        actor_kind: c.actor_kind.clone(),
        target: c.target.clone(),
        category: c.category.clone(),
        domain: c.domain.clone(),
        method: c.method.clone(),
        request_id: c.request_id.clone(),
        detail,
        pii_in_detail: r.pii_in_detail,
        prev_hash: c.prev_hash.clone(),
        hash: c.hash.clone(),
        canonical_form_id: c.canonical_form_id.clone(),
        detail_salt: c.detail_salt.clone(),
        detail_commitment: c.detail_commitment.clone(),
        shipped_at,
    })
}

/// Receives each NDJSON line in place of stdout; see [`Config::output`].
pub type Output = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone, Default)]
pub struct Config {
    pub service_id: String,
    pub node_id: String,
    pub tenant_id: Option<String>,
    /// Extra key patterns to redact. None or empty takes the environment's
    /// list at `init`, as fasten-core reads it (see the README).
    pub extra_redact_keys: Option<Vec<String>>,
    /// Custom redaction replacement token. None takes the environment's at
    /// `init`, and without one the built-in "***".
    pub redact_replacement: Option<String>,
    /// Check numbers with no fractional part (integers and whole-number
    /// floats) against the card rule: a match becomes `"***CC***"`. None
    /// takes the environment's setting at `init`; off by default.
    pub redact_numbers: Option<bool>,
    /// Receives each NDJSON line instead of stdout: audit rows and the sys
    /// and api lines written through fasten, one JSON object per call
    /// without a newline. It runs on the thread that wrote the row, so it
    /// must be safe to call from several at once, and fast: in queue mode a
    /// slow one holds up the background writer. Don't emit audit rows from
    /// it: a sealed line is written on the background writer, and once the
    /// queue is full an emit there waits for that same writer. A panic is
    /// caught and
    /// costs only that line (the panic hook still runs, and a build with
    /// `panic = "abort"` aborts). SDK self-reports still go to stderr. None
    /// writes to stdout.
    pub output: Option<Output>,
    /// Durable audit store. With `audit_store_failure_strategy = "queue"`,
    /// `EmitBuilder::submit()` puts rows on a bounded in-memory queue that is
    /// drained in the background.
    pub audit_store: Option<Arc<dyn AuditStore>>,
    /// "queue" (default) or "raise". `raise` makes `submit()` call the
    /// store's `allocate_and_insert_originated` synchronously and wrap
    /// errors in `AuditStoreError`.
    /// Empty / None falls back to `FASTEN_AUDIT_STORE_FAILURE_STRATEGY`.
    pub audit_store_failure_strategy: Option<String>,
    /// Queue capacity (queued + in-flight retry). Default: 100.
    pub queue_capacity: Option<usize>,
    /// Initial retry delay. Default: 100 ms.
    pub queue_retry_initial: Option<Duration>,
    /// Cap on retry delay. Default: 60 s.
    pub queue_retry_max: Option<Duration>,
    /// Disable the +/-20% retry jitter (on by default).
    pub disable_queue_jitter: bool,
    /// Max insert attempts before a row is dead-lettered. Default: 50.
    pub queue_drain_max_attempts: Option<usize>,
    /// PII horizon, e.g. `"30d"`. Rows whose code is in [`pii_codes`] get
    /// their detail redacted once older than this (spec §7). Needs an audit
    /// store. None falls back to `FASTEN_RETENTION_PII`.
    pub retention_pii: Option<String>,
    /// Store for the api stream (spec persistent-streams.md). None falls
    /// back to `FASTEN_API_DSN`; with neither, api rows are kept in memory
    /// only.
    pub api_store: Option<Arc<dyn StreamStore>>,
    /// Store for the sys stream. None falls back to `FASTEN_SYSLOG_DSN`.
    pub syslog_store: Option<Arc<dyn StreamStore>>,
    /// Streams ("api", "sys") that must have a store. When set, `init`
    /// fails unless it names exactly the streams with a store attached.
    /// None falls back to `FASTEN_PERSIST_STREAMS` (comma-separated), and
    /// without that any attached store is used. Audit persistence follows
    /// `audit_store` alone.
    pub persist_streams: Option<Vec<String>>,
    /// Allow free-text search (`/search`, `/sys?q=`), a linear scan. Also on
    /// when `FASTEN_SEARCH_ENABLED` is 1, true or yes.
    pub search_enabled: bool,
    /// Max age of api stream rows, e.g. `"7d"`; older rows are deleted
    /// hourly. Needs an api store. None falls back to `FASTEN_RETENTION_API`.
    /// Audit rows are never deleted for age.
    pub retention_api: Option<String>,
    /// Max age of sys stream rows. None falls back to
    /// `FASTEN_RETENTION_SYSLOG`.
    pub retention_syslog: Option<String>,
}

/// Read env vars; return Config.
pub fn config_from_env() -> Result<Config, Error> {
    let service_id = std::env::var("FASTEN_SERVICE_ID").unwrap_or_default();
    let node_id = std::env::var("FASTEN_NODE_ID").unwrap_or_default();
    if service_id.is_empty() || node_id.is_empty() {
        return Err(Error::NotInitialised);
    }
    Ok(Config {
        service_id,
        node_id,
        tenant_id: std::env::var("FASTEN_TENANT_ID").ok().filter(|s| !s.is_empty()),
        retention_pii: std::env::var("FASTEN_RETENTION_PII").ok().filter(|s| !s.is_empty()),
        ..Default::default()
    })
}

/// Initialise fasten with a Config. Required before `emit()`.
///
/// When `cfg.audit_store` is set and the strategy is `"queue"` (the
/// default), this starts the fasten-core drainer thread (see
/// `fasten_core::drainer`).
pub fn init(cfg: Config) -> Result<(), Error> { DEFAULT.init(cfg) }

/// The default engine's unshipped audit rows, exactly as they were sealed,
/// that it originated (its service and node id), oldest first, for shipping
/// to another node (spec §5). `limit == 0` returns all. Ship each with
/// [`ReplicatedRow::to_json`], then call [`mark_shipped`].
pub fn list_unshipped(limit: usize) -> Result<Vec<ReplicatedRow>, Error> {
    DEFAULT.list_unshipped(limit)
}

/// Mark rows of the default engine's audit store as shipped.
pub fn mark_shipped(ids: &[String]) -> Result<(), Error> {
    DEFAULT.mark_shipped(ids)
}

/// Verify a batch of rows from other nodes and store its verified prefix in
/// the default engine's audit store, refusing rows from the engine's own
/// node; see [`AuditStore::ingest_replicated`].
pub fn ingest_replicated(rows: &[ReplicatedRow]) -> Result<IngestResult, Error> {
    DEFAULT.ingest_replicated(rows)
}

/// Redact PII rows older than `before` and write an `AUDIT_ROW_REDACTED`
/// row for each (spec §7). Returns the redacted ids.
pub fn redact_expired(before: DateTime<Utc>, reason: &str) -> Result<Vec<String>, Error> {
    DEFAULT.redact_expired(before, reason)
}

/// Fluent-style Emit builder. Caller supplies `code`, `target`, optional
/// `actor` / `method` / `detail`. Anchors auto-fill from Meta + ctx + config.
pub struct EmitBuilder {
    code: String,
    target: String,
    actor: String,
    actor_kind: String,
    method: String,
    detail: HashMap<String, serde_json::Value>,
    severity: Option<Severity>,
}

impl EmitBuilder {
    pub fn new(code: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            target: target.into(),
            actor: "system".into(),
            actor_kind: "service".into(),
            method: "sdk".into(),
            detail: HashMap::new(),
            severity: None,
        }
    }

    pub fn actor(mut self, actor: impl Into<String>, kind: impl Into<String>) -> Self {
        self.actor = actor.into();
        self.actor_kind = kind.into();
        self
    }

    pub fn method(mut self, m: impl Into<String>) -> Self {
        self.method = m.into();
        self
    }

    pub fn detail(mut self, d: HashMap<String, serde_json::Value>) -> Self {
        self.detail = d;
        self
    }

    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = Some(s);
        self
    }

    /// Build the row and send it to the configured store. In `queue` mode
    /// it goes to fasten-core's queue; in `raise` mode it is inserted
    /// synchronously and errors are wrapped in [`AuditStoreError`]. In
    /// `queue` mode, a row the queue can't take is inserted synchronously;
    /// if that fails, a sys event reports it and the row is still returned.
    ///
    /// The row is written to stdout (`{"shape":"audit",...}`) in either
    /// mode before it goes to the store, unsealed. A store that seals rows
    /// gives each its `monotonic_seq`, `prev_hash` and `hash` on insert, and
    /// the sealed row is then written to stdout as a second line with the
    /// same `id` (spec §8).
    ///
    /// A row inserted synchronously is returned as stored, so sealed when
    /// the store seals. A queued row is returned as built, with
    /// `monotonic_seq` 0 and no hash: it is sealed when the drainer stores
    /// it.
    pub fn submit(self) -> Result<Row, AuditStoreError> {
        self.submit_to(&DEFAULT)
    }

    pub(crate) fn submit_to(self, engine: &Engine) -> Result<Row, AuditStoreError> {
        let cfg = engine.current_config().map_err(|e| AuditStoreError { source: e })?;
        let row = self
            .build_row(&cfg)
            .map_err(|e| AuditStoreError { source: e })?;

        // Write stdout first: enqueue() blocks while the queue is full, and
        // in raise mode the insert may fail. Either way the row should
        // still reach the log stream.
        Self::write_audit_stdout(&row, cfg.output.as_ref());

        let strategy = cfg
            .audit_store_failure_strategy
            .as_deref()
            .unwrap_or("queue");
        if strategy == "queue" {
            return Ok(engine.submit_queued(&cfg, row));
        } else if let Some(s) = cfg.audit_store.as_ref() {
            return crate::engine::store_row(&**s, &row, cfg.output.as_ref())
                .map_err(|e| AuditStoreError { source: e });
        }
        Ok(row)
    }

    pub(crate) fn build_row(self, cfg: &Config) -> Result<Row, Error> {
        let redact: serde_json::Value = serde_json::from_str(&redact_options(Some(cfg), None)?)?;
        // fasten-core builds the row as every SDK does: the registered Meta,
        // ids, timestamp, the PII passthrough and redaction.
        let input = serde_json::json!({
            "code": self.code,
            "target": self.target,
            "actor": self.actor,
            "actor_kind": self.actor_kind,
            "method": self.method,
            "severity": self.severity.map(|s| s.to_string()),
            "request_id": current_request_id(),
            "service_id": cfg.service_id,
            "source_node_id": cfg.node_id,
            "tenant_id": cfg.tenant_id,
            "redact": redact,
            "detail": self.detail,
        });
        let built = fasten_core::row::build(&input.to_string()).map_err(|e| match e {
            fasten_core::Error::UnknownCode(code) => Error::UnknownCode(code),
            e => Error::InvalidConfig(format!("emit: {e}")),
        })?;
        parse_built_row(&built).map_err(|e| Error::InvalidConfig(format!("emit: {e}")))
    }

    /// Write `row` to stdout as an audit line. A row that cannot be
    /// serialised or written is reported as `audit_stdout_failed` on stderr
    /// and the caller carries on: by then the row may already be stored.
    pub(crate) fn write_audit_stdout(row: &Row, output: Option<&Output>) {
        #[cfg(test)]
        if crate::engine::stdout_closed_for(&row.service_id) {
            return Self::write_audit_line(row, &mut |line: &str| {
                use std::io::Write as _;
                writeln!(crate::engine::ClosedPipe, "{line}")
            });
        }
        Self::write_audit_line(row, &mut |line: &str| crate::engine::write_line(output, line));
    }

    pub(crate) fn write_audit_line(row: &Row, out: &mut dyn FnMut(&str) -> std::io::Result<()>) {
        let written = match serde_json::to_value(row) {
            Ok(mut payload) => {
                if let serde_json::Value::Object(map) = &mut payload {
                    map.insert("shape".into(), serde_json::Value::String("audit".into()));
                }
                let written = out(&payload.to_string()).map_err(|_| "Io");
                #[cfg(test)]
                if written.is_ok() {
                    crate::engine::AUDIT_STDOUT.lock().unwrap_or_else(|e| e.into_inner()).push(payload);
                }
                written
            }
            Err(_) => Err("Json"),
        };
        if let Err(error_type) = written {
            // Type only, and no cfg at hand: service_id comes from the row.
            crate::engine::sys_line(None, "error", "audit_stdout_failed", serde_json::json!({
                "error_type": error_type,
                "row_id": row.id,
                "service_id": row.service_id,
                "sealed": !row.hash.is_empty(),
            }));
        }
    }

}

/// The row fasten-core built, read a detail member at a time: serde's
/// nesting limit counts from where it starts reading, and a detail as deep
/// as fasten-core redacts is one level past it inside the row.
pub(crate) fn parse_built_row(built: &str) -> Result<Row, Box<dyn std::error::Error>> {
    use fasten_core::chain::Json;
    let members = Json::object_members(built)?;
    let mut fields: Vec<&str> = members.iter().filter(|(k, _)| **k != *"detail").map(|(_, (m, _))| *m).collect();
    fields.push(r#""detail":{}"#);
    let mut row: Row = serde_json::from_str(&format!("{{{}}}", fields.join(",")))?;
    let detail = members.get("detail".as_bytes()).map_or("{}", |(_, v)| *v);
    for (key, (_, value)) in Json::object_members(detail)? {
        row.detail.insert(key.to_string_lossy(), serde_json::from_str(value)?);
    }
    Ok(row)
}

/// Query filter for reader implementations.
#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub request_id: Option<String>,
    pub code: Option<String>,
    pub domain: Option<Domain>,
    pub source_node_id: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_request_id_restores_after_panic() {
        with_request_id("outer".into(), || {
            let r = std::panic::catch_unwind(|| with_request_id("inner".into(), || panic!("boom")));
            assert!(r.is_err());
            assert_eq!(current_request_id().as_deref(), Some("outer"));
        });
        assert_eq!(current_request_id(), None);
    }

    fn meta(id: &str, domain: &str) -> Meta {
        Meta {
            id: id.into(),
            domain: domain.into(),
            category: "account".into(),
            action: "create".into(),
            severity: Severity::Info,
            description: "x".into(),
            emitter: "test".into(),
            retention_class: RetentionClass::Long,
            high_volume: false,
            pii_in_detail: false,
            detail_passthrough_keys: Vec::new(),
            declared_unused: false,
        }
    }

    fn redact_detail(
        detail: HashMap<String, serde_json::Value>,
        extra: Option<&[String]>,
        replacement: Option<&str>,
        numbers: bool,
    ) -> serde_json::Map<String, serde_json::Value> {
        let cfg = Config {
            extra_redact_keys: extra.map(<[String]>::to_vec),
            redact_replacement: replacement.map(Into::into),
            redact_numbers: Some(numbers),
            ..Default::default()
        };
        engine::redact_map(detail.into_iter().collect(), Some(&cfg), "sys")
    }

    #[test]
    fn redact_top_level_and_nested() {
        let mut d: HashMap<String, serde_json::Value> = HashMap::new();
        d.insert("email".into(), serde_json::json!("a@b.com"));
        d.insert("api_key".into(), serde_json::json!("sk-abc"));
        d.insert(
            "nested".into(),
            serde_json::json!({"token": "xyz", "ok": "keep"}),
        );
        let out = redact_detail(d, None, None, false);
        assert_eq!(out["email"], serde_json::json!("a@b.com"));
        assert_eq!(out["api_key"], serde_json::json!("***"));
        assert_eq!(out["nested"]["token"], serde_json::json!("***"));
        assert_eq!(out["nested"]["ok"], serde_json::json!("keep"));
    }

    #[test]
    fn redact_custom_replacement_and_extra_keys() {
        let mut d = HashMap::new();
        d.insert("password".into(), serde_json::json!("p"));
        d.insert("badge".into(), serde_json::json!("b"));
        d.insert("ok".into(), serde_json::json!("v"));
        let extra = vec!["badge".to_string()];
        let out = redact_detail(d, Some(&extra), Some("[X]"), false);
        assert_eq!(out["password"], serde_json::json!("[X]"));
        assert_eq!(out["badge"], serde_json::json!("[X]"));
        assert_eq!(out["ok"], serde_json::json!("v"));

        // A custom replacement without extra keys.
        let mut d2 = HashMap::new();
        d2.insert("secret".into(), serde_json::json!("s"));
        d2.insert("ok".into(), serde_json::json!("v"));
        let out2 = redact_detail(d2, None, Some("##"), false);
        assert_eq!(out2["secret"], serde_json::json!("##"));
        assert_eq!(out2["ok"], serde_json::json!("v"));
    }

    #[test]
    fn redact_numbers_only_when_enabled() {
        let detail = || {
            let mut d = HashMap::new();
            d.insert("card".into(), serde_json::json!(4_111_111_111_111_111_u64));
            d.insert("token".into(), serde_json::json!("x"));
            d
        };
        let off = redact_detail(detail(), None, Some("[gone]"), false);
        assert_eq!(off["card"], serde_json::json!(4_111_111_111_111_111_u64));
        let on = redact_detail(detail(), None, Some("[gone]"), true);
        assert_eq!(on["card"], serde_json::json!("***CC***"));
        assert_eq!(on["token"], serde_json::json!("[gone]"));
    }

    #[test]
    fn registry_round_trip() {
        register("test_dom".into(), [("CODE_A".into(), meta("CODE_A", "test_dom"))])
            .unwrap();
        let m = meta_of("CODE_A").unwrap();
        assert_eq!(m.domain, "test_dom");
        let dump = dump();
        assert!(dump.contains("CODE_A,test_dom,info"));
    }

    #[test]
    fn register_fills_id_from_key() {
        register(
            "fill_id".into(),
            [(
                "FILLED_FROM_KEY".into(),
                Meta {
                    domain: "fill_id".into(),
                    category: "x".into(),
                    action: "x".into(),
                    severity: Severity::Info,
                    description: "x".into(),
                    emitter: "t".into(),
                    ..Default::default()
                },
            )],
        )
        .unwrap();
        let m = meta_of("FILLED_FROM_KEY").unwrap();
        assert_eq!(m.id, "FILLED_FROM_KEY");
    }

    #[test]
    fn register_id_mismatch_raises() {
        let result = register(
            "id_mismatch".into(),
            [(
                "ID_MISMATCH_KEY".into(),
                Meta {
                    id: "WRONG_ID".into(),
                    domain: "id_mismatch".into(),
                    severity: Severity::Info,
                    ..Default::default()
                },
            )],
        );
        match result {
            Err(Error::IdMismatch { key, got }) => {
                assert_eq!(key, "ID_MISMATCH_KEY");
                assert_eq!(got, "WRONG_ID");
            }
            other => panic!("expected IdMismatch, got {:?}", other),
        }
    }

    #[test]
    fn register_invalid_key_shape_raises() {
        let result = register(
            "bad_key".into(),
            [(
                "lowercase_bad".into(),
                Meta {
                    domain: "bad_key".into(),
                    severity: Severity::Info,
                    ..Default::default()
                },
            )],
        );
        match result {
            Err(Error::InvalidKey(k)) => assert_eq!(k, "lowercase_bad"),
            other => panic!("expected InvalidKey, got {:?}", other),
        }
    }

    #[test]
    fn pii_register_forces_short() {
        register(
            "pii_force".into(),
            [(
                "PII_FORCE_SHORT".into(),
                Meta {
                    domain: "pii_force".into(),
                    category: "x".into(),
                    action: "x".into(),
                    severity: Severity::Info,
                    description: "x".into(),
                    emitter: "t".into(),
                    pii_in_detail: true,
                    retention_class: RetentionClass::Long,
                    ..Default::default()
                },
            )],
        )
        .expect("register");
        let m = meta_of("PII_FORCE_SHORT").expect("meta");
        assert_eq!(m.retention_class, RetentionClass::Short);
    }

    #[test]
    fn non_pii_keeps_retention() {
        register(
            "nonpii".into(),
            [(
                "NON_PII_LONG".into(),
                Meta {
                    domain: "nonpii".into(),
                    category: "x".into(),
                    action: "x".into(),
                    severity: Severity::Info,
                    description: "x".into(),
                    emitter: "t".into(),
                    pii_in_detail: false,
                    retention_class: RetentionClass::Long,
                    ..Default::default()
                },
            )],
        )
        .expect("register");
        assert_eq!(
            meta_of("NON_PII_LONG").unwrap().retention_class,
            RetentionClass::Long
        );
    }

    // A PII code's detail is dropped except passthrough keys.
    #[test]
    fn pii_emit_keeps_only_passthrough() {
        register(
            "pii_emit".into(),
            [(
                "PII_PARTIAL".into(),
                Meta {
                    domain: "pii_emit".into(),
                    category: "x".into(),
                    action: "x".into(),
                    severity: Severity::Info,
                    description: "x".into(),
                    emitter: "t".into(),
                    pii_in_detail: true,
                    detail_passthrough_keys: vec!["region".into()],
                    ..Default::default()
                },
            )],
        )
        .expect("register");

        init(Config {
            service_id: "svc".into(),
            node_id: "node".into(),
            ..Default::default()
        })
        .expect("init");

        let mut detail: HashMap<String, serde_json::Value> = HashMap::new();
        detail.insert("city".into(), serde_json::json!("Mumbai"));
        detail.insert("region".into(), serde_json::json!("MH"));
        detail.insert("api_key".into(), serde_json::json!("sk-secret"));

        let row = EmitBuilder::new("PII_PARTIAL", "u-42")
            .detail(detail)
            .submit()
            .expect("emit");

        assert!(row.pii_in_detail, "row.pii_in_detail must be true for PII codes");
        assert_eq!(row.detail.get("region"), Some(&serde_json::json!("MH")));
        assert!(!row.detail.contains_key("city"), "city must not survive force-redact");
        assert!(
            !row.detail.contains_key("api_key"),
            "api_key is not a passthrough key"
        );
        assert_eq!(row.detail.get("_redacted"), Some(&serde_json::json!("***")));
        assert_eq!(row.detail.get("_pii_in_detail"), Some(&serde_json::json!(true)));
    }

    // A passthrough key that looks like a secret is still redacted.
    #[test]
    fn pii_passthrough_secret_still_redacted() {
        register(
            "pii_pthsec".into(),
            [(
                "PII_PASSTHROUGH_SECRET".into(),
                Meta {
                    domain: "pii_pthsec".into(),
                    category: "x".into(),
                    action: "x".into(),
                    severity: Severity::Info,
                    description: "x".into(),
                    emitter: "t".into(),
                    pii_in_detail: true,
                    detail_passthrough_keys: vec!["api_key".into()],
                    ..Default::default()
                },
            )],
        )
        .expect("register");
        init(Config {
            service_id: "svc".into(),
            node_id: "node".into(),
            ..Default::default()
        })
        .expect("init");

        let mut detail: HashMap<String, serde_json::Value> = HashMap::new();
        detail.insert("api_key".into(), serde_json::json!("sk-secret"));

        let row = EmitBuilder::new("PII_PASSTHROUGH_SECRET", "u-42")
            .detail(detail)
            .submit()
            .expect("emit");
        assert_eq!(row.detail.get("api_key"), Some(&serde_json::json!("***")));
    }

    #[test]
    fn non_pii_keeps_detail() {
        register(
            "nonpii_detail".into(),
            [(
                "NON_PII_BASIC".into(),
                Meta {
                    domain: "nonpii_detail".into(),
                    category: "x".into(),
                    action: "x".into(),
                    severity: Severity::Info,
                    description: "x".into(),
                    emitter: "t".into(),
                    pii_in_detail: false,
                    ..Default::default()
                },
            )],
        )
        .expect("register");
        init(Config {
            service_id: "svc".into(),
            node_id: "node".into(),
            ..Default::default()
        })
        .expect("init");

        let mut detail: HashMap<String, serde_json::Value> = HashMap::new();
        detail.insert("city".into(), serde_json::json!("Mumbai"));
        detail.insert("api_key".into(), serde_json::json!("sk-secret"));

        let row = EmitBuilder::new("NON_PII_BASIC", "u-42")
            .detail(detail)
            .submit()
            .expect("emit");
        assert!(!row.pii_in_detail);
        assert_eq!(row.detail.get("city"), Some(&serde_json::json!("Mumbai")));
        assert_eq!(row.detail.get("api_key"), Some(&serde_json::json!("***")));
        assert!(!row.detail.contains_key("_redacted"));
        assert!(!row.detail.contains_key("_pii_in_detail"));
    }

    // ── #124: store-assigned seq, PII redaction ───────────────────────────

    fn plain_meta(domain: &str) -> Meta {
        Meta { domain: domain.into(), severity: Severity::Info, ..Default::default() }
    }

    // Spec §8: emit leaves seq, prev_hash and hash to the store.
    #[test]
    fn emit_returns_seq_zero_unsealed() {
        register("seq0".into(), [("SEQ0_EVENT".into(), plain_meta("seq0"))]).unwrap();
        init(Config { service_id: "svc".into(), node_id: "node".into(), ..Default::default() })
            .unwrap();
        for _ in 0..3 {
            let row = EmitBuilder::new("SEQ0_EVENT", "t").submit().expect("emit");
            assert_eq!(row.monotonic_seq, 0);
            assert_eq!(row.prev_hash, "");
            assert_eq!(row.hash, "");
            let v = serde_json::to_value(&row).unwrap();
            assert_eq!(v["prev_hash"], serde_json::json!(""));
            assert_eq!(v["hash"], serde_json::json!(""));
        }
    }

    /// A deeply nested detail never fails an emit: up to the depth
    /// fasten-core redacts it is emitted as given, past it the detail is
    /// the unredactable marker.
    #[test]
    fn deep_detail_is_emitted() {
        register("deep".into(), [("DEEP_EVENT".into(), plain_meta("deep"))]).unwrap();
        let cfg = Config { service_id: "svc-deep".into(), node_id: "n".into(), ..Default::default() };
        let nested = |n: usize| (0..n).fold(serde_json::json!(1), |v, _| serde_json::json!({ "a": v }));
        for n in [100, 125, 126] {
            let detail = HashMap::from([("a".to_string(), nested(n))]);
            let row = EmitBuilder::new("DEEP_EVENT", "t").detail(detail.clone()).build_row(&cfg).unwrap_or_else(|e| panic!("{n}: {e}"));
            assert_eq!(row.detail, detail, "{n}");
        }
        for n in [127, 128, 200, 1000] {
            let detail = HashMap::from([("a".to_string(), nested(n))]);
            let row = EmitBuilder::new("DEEP_EVENT", "t").detail(detail).build_row(&cfg).unwrap_or_else(|e| panic!("{n}: {e}"));
            assert_eq!(serde_json::to_value(&row.detail).unwrap(), serde_json::json!({"_redact_failed": true, "_summary": "<unredactable>"}), "{n}");
        }
    }

    fn sys_events(service_id: &str, event: &str) -> usize {
        engine::SYS_CAPTURE
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["service_id"] == service_id && v["event"] == event)
            .count()
    }

    #[test]
    fn init_logs_chain_unavailable_once() {
        let e = Engine::new();
        let cfg = Config {
            service_id: "svc-chain-log".into(),
            node_id: "n".into(),
            ..Default::default()
        };
        e.init(cfg.clone()).unwrap();
        let line = engine::SYS_CAPTURE
            .lock()
            .unwrap()
            .iter()
            .find(|v| v["service_id"] == "svc-chain-log")
            .cloned()
            .expect("sys line");
        assert_eq!(line["event"], "audit_chain_unavailable");
        assert_eq!(line["level"], "error");
        assert!(line["reason"].as_str().unwrap().contains("no audit store"));
        assert_eq!(sys_events("svc-chain-log", "audit_chain_unavailable"), 1);
        e.init(cfg).unwrap();
        assert_eq!(sys_events("svc-chain-log", "audit_chain_unavailable"), 2);
    }

    /// Seals rows in memory the way a sealing store does in its insert
    /// transaction.
    #[derive(Default)]
    struct SealingStore {
        rows: std::sync::Mutex<Vec<Row>>,
    }

    impl SealingStore {
        fn chain(&self) -> Vec<ChainRow> {
            let rows = self.rows.lock().unwrap();
            rows.iter().map(|r| ChainRow::from(&engine::sdk_row_to_core(r))).collect()
        }
    }

    impl AuditStore for SealingStore {
        fn insert(&self, row: &Row) -> Result<(), Error> {
            self.allocate_and_insert_originated(row, &Sealer::new(row)).map(|_| ())
        }
        fn seals(&self) -> bool {
            true
        }
        fn allocate_and_insert_originated(&self, row: &Row, seal: &Sealer<'_>) -> Result<Row, Error> {
            let mut rows = self.rows.lock().unwrap();
            if let Some(stored) = rows.iter().find(|r| r.id == row.id) {
                return Ok(stored.clone());
            }
            // The sealer the engine hands over is enough to seal.
            let prev = rows.last().map_or(GENESIS.to_string(), |r| r.hash.clone());
            let sealed = seal.seal(&prev, rows.len() as u64 + 1)?;
            rows.push(sealed.clone());
            Ok(sealed)
        }
    }

    fn audit_lines(id: &str) -> Vec<serde_json::Value> {
        engine::AUDIT_STDOUT.lock().unwrap().iter().filter(|v| v["id"] == id).cloned().collect()
    }

    fn chain_config(service_id: &str, store: Arc<dyn AuditStore>, strategy: &str) -> Config {
        Config {
            service_id: service_id.into(),
            node_id: "n".into(),
            audit_store: Some(store),
            audit_store_failure_strategy: Some(strategy.into()),
            ..Default::default()
        }
    }

    // The log is for a store that does not seal, not for one that does.
    #[test]
    fn chain_unavailable_follows_the_store() {
        struct Plain;
        impl AuditStore for Plain {
            fn insert(&self, _: &Row) -> Result<(), Error> { Ok(()) }
        }
        let e = Engine::new();
        e.init(chain_config("svc-chain-plain", Arc::new(Plain), "raise")).unwrap();
        let lines = sys_lines("svc-chain-plain", "audit_chain_unavailable");
        assert_eq!(lines.len(), 1);
        assert!(lines[0]["reason"].as_str().unwrap().contains("does not seal"));

        e.init(chain_config("svc-chain-sealing", Arc::new(SealingStore::default()), "raise")).unwrap();
        assert!(sys_lines("svc-chain-sealing", "audit_chain_unavailable").is_empty());
        e.reset_for_tests();
    }

    // Spec §8: the unsealed row goes to stdout at emit and the sealed row
    // follows once the store has it. Raise mode returns the sealed row.
    #[test]
    fn raise_mode_writes_unsealed_then_sealed_line() {
        register("seal_raise".into(), [("SEAL_RAISE".into(), plain_meta("seal_raise"))]).unwrap();
        let store = Arc::new(SealingStore::default());
        let e = Engine::new();
        e.init(chain_config("svc-seal-raise", store.clone(), "raise")).unwrap();
        let first = EmitBuilder::new("SEAL_RAISE", "t").submit_to(&e).expect("submit");
        let second = EmitBuilder::new("SEAL_RAISE", "t").submit_to(&e).expect("submit");
        assert_eq!((first.monotonic_seq, first.prev_hash.as_str()), (1, "genesis"));
        assert_eq!((second.monotonic_seq, &second.prev_hash), (2, &first.hash));
        assert_eq!(first.canonical_form_id, "2");

        let lines = audit_lines(&first.id);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["monotonic_seq"], 0);
        assert_eq!(lines[0]["hash"], "");
        assert_eq!(lines[0]["prev_hash"], "");
        assert!(lines[0].get("canonical_form_id").is_none());
        assert_eq!(lines[1]["monotonic_seq"], 1);
        assert_eq!(lines[1]["hash"], serde_json::json!(first.hash));
        assert_eq!(lines[1]["shape"], "audit");

        // A capture of stdout verifies: the sealed copy of each id wins.
        let captured: Vec<ChainRow> = [audit_lines(&first.id), audit_lines(&second.id)]
            .concat()
            .iter()
            .map(|l| ChainRow::from_json(&l.to_string()).unwrap())
            .collect();
        assert_eq!(captured.len(), 4);
        assert!(verify_chain(&captured).ok);
        assert!(verify_chain(&store.chain()).ok);
        e.reset_for_tests();
    }

    // Queue mode returns the row as built; the drainer's insert seals it and
    // writes the second line.
    #[test]
    fn queue_mode_writes_sealed_line_when_drained() {
        register("seal_queue".into(), [("SEAL_QUEUE".into(), plain_meta("seal_queue"))]).unwrap();
        let store = Arc::new(SealingStore::default());
        let e = Engine::new();
        e.init(chain_config("svc-seal-queue", store.clone(), "queue")).unwrap();
        let row = EmitBuilder::new("SEAL_QUEUE", "t").submit_to(&e).expect("submit");
        assert_eq!((row.monotonic_seq, row.hash.as_str()), (0, ""));
        assert!(e.flush(Duration::from_secs(5)));

        let lines = audit_lines(&row.id);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["hash"], "");
        let stored = store.rows.lock().unwrap()[0].clone();
        assert_eq!(lines[1]["hash"], serde_json::json!(stored.hash));
        assert_eq!(lines[1]["monotonic_seq"], 1);
        assert!(verify_chain(&store.chain()).ok);

        // A row the stopped drainer refuses is stored inline and returned sealed.
        e.active_queue().unwrap().close(Duration::from_secs(2));
        let inline = EmitBuilder::new("SEAL_QUEUE", "t").submit_to(&e).expect("submit");
        assert_eq!((inline.monotonic_seq, &inline.prev_hash), (2, &stored.hash));
        assert_eq!(audit_lines(&inline.id).len(), 2);
        e.reset_for_tests();
    }

    // A store that does not seal gets one line, as before.
    #[test]
    fn unsealing_store_writes_one_line() {
        register("seal_none".into(), [("SEAL_NONE".into(), plain_meta("seal_none"))]).unwrap();
        let e = Engine::new();
        e.init(chain_config("svc-seal-none", Arc::new(IdStore::default()), "raise")).unwrap();
        let row = EmitBuilder::new("SEAL_NONE", "t").submit_to(&e).expect("submit");
        assert_eq!((row.monotonic_seq, row.hash.as_str()), (0, ""));
        assert_eq!(audit_lines(&row.id).len(), 1);
        e.reset_for_tests();
    }

    /// A sealing store whose first `fail` inserts fail as a lost connection
    /// does.
    struct Flaky {
        store: SealingStore,
        fail: std::sync::atomic::AtomicUsize,
    }

    impl Flaky {
        fn failing(times: usize) -> Self {
            Self { store: SealingStore::default(), fail: times.into() }
        }
    }

    impl AuditStore for Flaky {
        fn insert(&self, row: &Row) -> Result<(), Error> {
            self.allocate_and_insert_originated(row, &Sealer::new(row)).map(|_| ())
        }
        fn seals(&self) -> bool {
            true
        }
        fn allocate_and_insert_originated(&self, row: &Row, seal: &Sealer<'_>) -> Result<Row, Error> {
            use std::sync::atomic::Ordering::SeqCst;
            if self.fail.fetch_update(SeqCst, SeqCst, |n| n.checked_sub(1)).is_ok() {
                return Err(Error::AuditStoreInsert("down".into()));
            }
            self.store.allocate_and_insert_originated(row, seal)
        }
    }

    fn service_lines(service_id: &str) -> Vec<serde_json::Value> {
        engine::AUDIT_STDOUT.lock().unwrap().iter().filter(|v| v["service_id"] == service_id).cloned().collect()
    }

    // Raise mode: a failed insert is an error, the row has its one unsealed
    // line and nothing more, and the failure took no seq.
    #[test]
    fn raise_mode_failed_insert_leaves_one_line_and_no_gap() {
        register("seal_fail".into(), [("SEAL_FAIL".into(), plain_meta("seal_fail"))]).unwrap();
        let store = Arc::new(Flaky::failing(1));
        let e = Engine::new();
        e.init(chain_config("svc-seal-fail", store.clone(), "raise")).unwrap();
        let err = EmitBuilder::new("SEAL_FAIL", "t").submit_to(&e).expect_err("insert fails");
        assert!(matches!(err.source, Error::AuditStoreInsert(_)), "{err:?}");
        let lines = service_lines("svc-seal-fail");
        assert_eq!(lines.len(), 1);
        assert_eq!((&lines[0]["monotonic_seq"], &lines[0]["hash"]), (&0.into(), &"".into()));

        let next = EmitBuilder::new("SEAL_FAIL", "t").submit_to(&e).expect("submit");
        assert_eq!((next.monotonic_seq, next.prev_hash.as_str()), (1, GENESIS));
        assert_eq!(service_lines("svc-seal-fail").len(), 3);
        assert!(verify_chain(&store.store.chain()).ok);
        e.reset_for_tests();
    }

    // Queue mode: the drainer retries the failed insert, and the row ends
    // with exactly two lines, the second sealed at seq 1.
    #[test]
    fn queue_mode_retried_insert_writes_two_lines() {
        register("seal_retry".into(), [("SEAL_RETRY".into(), plain_meta("seal_retry"))]).unwrap();
        let store = Arc::new(Flaky::failing(1));
        let e = Engine::new();
        e.init(Config {
            queue_retry_initial: Some(Duration::from_millis(5)),
            disable_queue_jitter: true,
            ..chain_config("svc-seal-retry", store.clone(), "queue")
        })
        .unwrap();
        let row = EmitBuilder::new("SEAL_RETRY", "t").submit_to(&e).expect("submit");
        assert!(e.flush(Duration::from_secs(10)));

        let lines = audit_lines(&row.id);
        assert_eq!(lines.len(), 2);
        assert_eq!((&lines[0]["monotonic_seq"], &lines[0]["hash"]), (&0.into(), &"".into()));
        assert_eq!(lines[1]["monotonic_seq"], 1);
        assert_eq!(lines[1]["hash"].as_str().map(str::len), Some(64));
        let chain = store.store.chain();
        assert_eq!(chain.len(), 1);
        let result = verify_chain(&chain);
        assert!(result.ok && result.sealed_rows == 1, "{result:?}");
        e.reset_for_tests();
    }

    // A retry of a row that is already stored (its first insert landed but
    // the caller never heard) gets the stored row back and writes the sealed
    // line again: the same line, so a capture still verifies.
    #[test]
    fn a_retry_of_a_stored_row_prints_the_sealed_line_again() {
        register("seal_again".into(), [("SEAL_AGAIN".into(), plain_meta("seal_again"))]).unwrap();
        let store = SealingStore::default();
        let cfg = chain_config("svc-seal-again", Arc::new(SealingStore::default()), "raise");
        let row = EmitBuilder::new("SEAL_AGAIN", "t").build_row(&cfg).unwrap();
        let first = engine::store_row(&store, &row, None).unwrap();
        let again = engine::store_row(&store, &row, None).unwrap();
        assert_eq!((again.monotonic_seq, &again.hash), (1, &first.hash));
        let lines = audit_lines(&row.id);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], lines[1]);
        assert_eq!(lines[0]["hash"], serde_json::json!(first.hash));
        let captured: Vec<ChainRow> =
            lines.iter().map(|l| ChainRow::from_json(&l.to_string()).unwrap()).collect();
        let result = verify_chain(&captured);
        assert!(result.ok && result.sealed_rows == 1, "{result:?}");
    }

    // The row is stored before its sealed line is written, so a stdout that
    // fails then must not turn a stored row into an error or a panic.
    #[test]
    fn a_failed_stdout_write_after_the_insert_is_reported_not_raised() {
        register("seal_pipe".into(), [("SEAL_PIPE".into(), plain_meta("seal_pipe"))]).unwrap();
        let store = Arc::new(SealingStore::default());
        let e = Engine::new();
        e.init(chain_config("svc-seal-pipe", store.clone(), "raise")).unwrap();
        engine::close_stdout_for("svc-seal-pipe");
        let row = EmitBuilder::new("SEAL_PIPE", "t").submit_to(&e).expect("the row is stored");
        assert_eq!((row.monotonic_seq, row.hash.len()), (1, 64));
        assert_eq!(store.rows.lock().unwrap().len(), 1);
        assert!(audit_lines(&row.id).is_empty());
        // One event for the unsealed line and one for the sealed one.
        let failed = sys_lines("svc-seal-pipe", "audit_stdout_failed");
        assert_eq!(failed.len(), 2);
        assert!(failed.iter().all(|l| l["row_id"] == row.id.as_str() && l["error_type"] == "Io"));
        assert_eq!((&failed[0]["sealed"], &failed[1]["sealed"]), (&false.into(), &true.into()));

        // In queue mode the drainer must count the row as stored.
        e.init(chain_config("svc-seal-pipe", store.clone(), "queue")).unwrap();
        let queued = EmitBuilder::new("SEAL_PIPE", "t").submit_to(&e).expect("submit");
        assert!(e.flush(Duration::from_secs(5)));
        let stats = e.queue_stats().unwrap();
        assert_eq!((stats.dead_lettered_total, store.rows.lock().unwrap().len()), (0, 2));
        assert!(sys_lines("svc-seal-pipe", "audit_stdout_failed").iter().any(|l| l["row_id"] == queued.id.as_str()));
        e.reset_for_tests();
    }

    // A store that says it seals but hands rows back unsealed is reported
    // once, with the first such row.
    #[test]
    fn a_store_that_claims_to_seal_but_does_not_is_reported_once() {
        struct Claims;
        impl AuditStore for Claims {
            fn insert(&self, _: &Row) -> Result<(), Error> { Ok(()) }
            fn seals(&self) -> bool { true }
        }
        register("seal_claim".into(), [("SEAL_CLAIM".into(), plain_meta("seal_claim"))]).unwrap();
        let e = Engine::new();
        e.init(chain_config("svc-seal-claim", Arc::new(Claims), "raise")).unwrap();
        // init trusts seals(), so it says nothing.
        assert!(sys_lines("svc-seal-claim", "audit_chain_unavailable").is_empty());
        let first = EmitBuilder::new("SEAL_CLAIM", "t").submit_to(&e).expect("submit");
        EmitBuilder::new("SEAL_CLAIM", "t").submit_to(&e).expect("submit");
        let lines = sys_lines("svc-seal-claim", "audit_chain_row_unsealed");
        assert_eq!(lines.len(), 1);
        assert_eq!((&lines[0]["row_id"], &lines[0]["level"]), (&first.id.as_str().into(), &"error".into()));
        e.reset_for_tests();
    }

    // What a custom sealing store and its errors need is exported; sealing
    // itself is crate-internal, reached through the Sealer.
    #[test]
    fn row_default_and_chain_errors() {
        let row = Row { id: "evt-1".into(), code: "X".into(), ..Default::default() };
        assert_eq!((row.monotonic_seq, row.hash.as_str(), row.detail_salt.as_deref()), (0, "", None));
        let sealed = seal_row(GENESIS, &row, 1).unwrap();
        assert_eq!((sealed.prev_hash.as_str(), sealed.canonical_form_id.as_str()), ("genesis", "2"));
        // Sealing replaces the chain fields the row came with, the salt too.
        let again = seal_row(&sealed.hash, &Row { id: "evt-2".into(), ..sealed.clone() }, 2).unwrap();
        assert_ne!(again.detail_salt, sealed.detail_salt);
        let chain: Vec<ChainRow> = [&sealed, &again]
            .iter()
            .map(|r| ChainRow::from_json(&serde_json::to_string(r).unwrap()).unwrap())
            .collect();
        assert!(verify_chain(&chain).ok);
        assert_eq!(chain[0].detail, Json::parse("{}").unwrap());

        let parse: ChainError = ChainRow::from_json("{").unwrap_err();
        let err: Error = parse.into();
        assert!(matches!(err, Error::Chain(_)), "{err:?}");
        assert_eq!(retention::error_type(&err), "Chain");
        assert_eq!(retention::error_type(&Error::Seal("no entropy".into())), "Seal");
        assert_eq!(retention::error_type(&Error::AuditStoreRead("x".into())), "AuditStoreRead");
        let custom = Error::custom(std::io::Error::other("vault sealed"));
        assert_eq!((custom.to_string().as_str(), retention::error_type(&custom)), ("vault sealed", "Custom"));
    }

    #[test]
    fn pii_codes_lists_pii_and_short() {
        register(
            "piicodes".into(),
            [
                ("PIICODES_PII".into(), Meta { pii_in_detail: true, ..plain_meta("piicodes") }),
                (
                    "PIICODES_SHORT".into(),
                    Meta { retention_class: RetentionClass::Short, ..plain_meta("piicodes") },
                ),
                (
                    "PIICODES_LONG".into(),
                    Meta { retention_class: RetentionClass::Long, ..plain_meta("piicodes") },
                ),
            ],
        )
        .unwrap();
        let codes = pii_codes();
        assert!(codes.contains(&"PIICODES_PII".to_string()));
        assert!(codes.contains(&"PIICODES_SHORT".to_string()));
        assert!(!codes.contains(&"PIICODES_LONG".to_string()));
        let mut sorted = codes.clone();
        sorted.sort();
        assert_eq!(codes, sorted);
    }

    #[test]
    fn init_rejects_bad_retention_pii() {
        let e = Engine::new();
        let r = e.init(Config {
            service_id: "svc".into(),
            node_id: "n".into(),
            retention_pii: Some("30 days".into()),
            ..Default::default()
        });
        assert!(matches!(r, Err(Error::InvalidRetention(_))));
    }

    #[test]
    fn store_without_redaction_is_unsupported() {
        struct InsertOnly;
        impl AuditStore for InsertOnly {
            fn insert(&self, _: &Row) -> Result<(), Error> { Ok(()) }
        }
        register(
            "unsup".into(),
            [("UNSUP_PII".into(), Meta { pii_in_detail: true, ..plain_meta("unsup") })],
        )
        .unwrap();
        let e = Engine::new();
        e.init(Config {
            service_id: "svc".into(),
            node_id: "n".into(),
            audit_store: Some(Arc::new(InsertOnly)),
            audit_store_failure_strategy: Some("raise".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(e.redact_expired(Utc::now(), "x"), Err(Error::Unsupported(_))));
    }

    // Records what the purger does, in order.
    #[derive(Default)]
    struct MemStore {
        log: std::sync::Mutex<Vec<String>>,
    }

    impl AuditStore for MemStore {
        fn insert(&self, row: &Row) -> Result<(), Error> {
            self.log.lock().unwrap().push(format!("insert {} {}", row.code, row.target));
            Ok(())
        }
        fn list_redaction_candidates(
            &self,
            _before: DateTime<Utc>,
            codes: &[String],
        ) -> Result<Vec<RedactionCandidate>, Error> {
            let mut log = self.log.lock().unwrap();
            let first = !log.iter().any(|l| l.starts_with("list"));
            log.push("list".into());
            assert!(codes.contains(&"PURGER_PII".to_string()));
            Ok(if first {
                vec![RedactionCandidate { id: "evt-pii-1".into(), monotonic_seq: 7 }]
            } else {
                vec![]
            })
        }
        fn redact_rows(&self, ids: &[String]) -> Result<Vec<String>, Error> {
            self.log.lock().unwrap().push(format!("redact {}", ids.join(",")));
            Ok(ids.to_vec())
        }
    }

    // retention_pii starts a purger that records, then redacts; reset stops it.
    #[test]
    fn retention_pii_runs_purger() {
        register(
            "purger".into(),
            [("PURGER_PII".into(), Meta { pii_in_detail: true, ..plain_meta("purger") })],
        )
        .unwrap();
        let store = Arc::new(MemStore::default());
        let e = Engine::new();
        e.init(Config {
            service_id: "svc-purger".into(),
            node_id: "n".into(),
            audit_store: Some(store.clone()),
            audit_store_failure_strategy: Some("raise".into()),
            retention_pii: Some("30d".into()),
            ..Default::default()
        })
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !store.log.lock().unwrap().iter().any(|l| l.starts_with("redact")) {
            assert!(std::time::Instant::now() < deadline, "purger never redacted");
            std::thread::sleep(Duration::from_millis(10));
        }
        let started = std::time::Instant::now();
        e.reset_for_tests();
        assert!(started.elapsed() < Duration::from_secs(2), "purger did not stop promptly");
        let log = store.log.lock().unwrap().clone();
        assert_eq!(
            log,
            vec![
                "list".to_string(),
                format!("insert {AUDIT_ROW_REDACTED} evt-pii-1"),
                "redact evt-pii-1".to_string(),
            ]
        );
    }

    // Many candidates, each insert slow.
    #[derive(Default)]
    struct SlowStore {
        log: std::sync::Mutex<Vec<String>>,
    }

    impl AuditStore for SlowStore {
        fn insert(&self, row: &Row) -> Result<(), Error> {
            std::thread::sleep(Duration::from_millis(20));
            self.log.lock().unwrap().push(format!("insert {}", row.target));
            Ok(())
        }
        fn list_redaction_candidates(
            &self,
            _: DateTime<Utc>,
            _: &[String],
        ) -> Result<Vec<RedactionCandidate>, Error> {
            Ok((0..1000)
                .map(|i| RedactionCandidate { id: format!("evt-{i}"), monotonic_seq: i })
                .collect())
        }
        fn redact_rows(&self, ids: &[String]) -> Result<Vec<String>, Error> {
            self.log.lock().unwrap().push(format!("redact {}", ids.join(",")));
            Ok(ids.to_vec())
        }
    }

    fn purger_config(service_id: &str, store: Arc<dyn AuditStore>) -> Config {
        Config {
            service_id: service_id.into(),
            node_id: "n".into(),
            audit_store: Some(store),
            audit_store_failure_strategy: Some("raise".into()),
            retention_pii: Some("30d".into()),
            ..Default::default()
        }
    }

    // reset stops a purger with a backlog after the row it is on.
    #[test]
    fn purger_stops_between_rows() {
        register(
            "slowpurge".into(),
            [("SLOWPURGE_PII".into(), Meta { pii_in_detail: true, ..plain_meta("slowpurge") })],
        )
        .unwrap();
        let store = Arc::new(SlowStore::default());
        let e = Engine::new();
        e.init(purger_config("svc-slowpurge", store.clone())).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !store.log.lock().unwrap().iter().any(|l| l.starts_with("redact")) {
            assert!(std::time::Instant::now() < deadline, "purger never redacted");
            std::thread::sleep(Duration::from_millis(5));
        }
        let started = std::time::Instant::now();
        e.reset_for_tests();
        assert!(started.elapsed() < Duration::from_millis(500), "purger did not stop promptly");
        let log = store.log.lock().unwrap().clone();
        let inserts = log.iter().filter(|l| l.starts_with("insert")).count();
        let redacts = log.iter().filter(|l| l.starts_with("redact")).count();
        assert!(redacts < 1000, "purger ran the whole backlog");
        // Every row it started was recorded, then redacted.
        assert_eq!(inserts, redacts);
        for pair in log.chunks(2) {
            let id = pair[0].strip_prefix("insert ").expect("insert first");
            assert_eq!(pair[1], format!("redact {id}"));
        }
    }

    // A store call that never returns.
    struct HungStore {
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        entered: std::sync::atomic::AtomicBool,
    }

    impl AuditStore for HungStore {
        fn insert(&self, _: &Row) -> Result<(), Error> { Ok(()) }
        fn list_redaction_candidates(
            &self,
            _: DateTime<Utc>,
            _: &[String],
        ) -> Result<Vec<RedactionCandidate>, Error> {
            self.entered.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = self.release.lock().unwrap().recv_timeout(Duration::from_secs(30));
            Ok(vec![])
        }
    }

    #[test]
    fn hung_purger_does_not_block_reset() {
        register(
            "hungpurge".into(),
            [("HUNGPURGE_PII".into(), Meta { pii_in_detail: true, ..plain_meta("hungpurge") })],
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let store = Arc::new(HungStore {
            release: std::sync::Mutex::new(rx),
            entered: std::sync::atomic::AtomicBool::new(false),
        });
        let e = Engine::new();
        e.init(purger_config("svc-hungpurge", store.clone())).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !store.entered.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "purger never listed");
            std::thread::sleep(Duration::from_millis(5));
        }
        let started = std::time::Instant::now();
        e.reset_for_tests();
        assert!(started.elapsed() < Duration::from_secs(3), "reset blocked on a hung purger");
        drop(tx);
    }
    fn ts_row(ts: &str, shipped: serde_json::Value) -> Row {
        serde_json::from_value(serde_json::json!({
            "wire_version": "1", "id": "i", "origin_id": "i", "monotonic_seq": 1,
            "timestamp": ts, "code": "C", "action": "a", "severity": "Info",
            "service_id": "s", "source_node_id": "n", "tenant_id": null,
            "actor": "u", "actor_kind": "user", "target": "t", "category": "c",
            "domain": "d", "method": "m", "request_id": "r", "detail": {},
            "shipped_at": shipped,
        }))
        .unwrap()
    }

    // The README quickstart: `submit()?` in a function that returns
    // fasten::Error. Never called; it only has to compile.
    #[allow(dead_code)]
    fn quickstart_submit_question_mark() -> Result<(), Error> {
        EmitBuilder::new("USER_CREATED", "u-42").actor("admin", "user").submit()?;
        Ok(())
    }

    #[test]
    fn severity_is_lowercase_on_the_wire_and_read_in_any_case() {
        let row = ts_row("2026-01-02T03:04:05Z", serde_json::Value::Null);
        assert_eq!(row.severity, Severity::Info);
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["severity"], "info");
        let mut lower = v.clone();
        lower["severity"] = "critical".into();
        assert_eq!(serde_json::from_value::<Row>(lower).unwrap().severity, Severity::Critical);
        let mut bad = v;
        bad["severity"] = "loud".into();
        assert!(serde_json::from_value::<Row>(bad).is_err());
    }

    #[test]
    fn empty_tenant_env_is_unset() {
        std::env::set_var("FASTEN_SERVICE_ID", "s");
        std::env::set_var("FASTEN_NODE_ID", "n");
        std::env::set_var("FASTEN_TENANT_ID", "");
        let cfg = config_from_env().unwrap();
        std::env::remove_var("FASTEN_TENANT_ID");
        std::env::remove_var("FASTEN_SERVICE_ID");
        std::env::remove_var("FASTEN_NODE_ID");
        assert_eq!(cfg.tenant_id, None);
    }

    #[test]
    fn a_redacted_row_reads_with_an_empty_detail() {
        let mut v = serde_json::to_value(ts_row("2026-01-02T03:04:05Z", serde_json::Value::Null)).unwrap();
        v["detail"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Row>(v.clone()).unwrap().detail.is_empty());
        v["detail"] = serde_json::json!("not an object");
        assert!(serde_json::from_value::<Row>(v).is_err());
    }

    // Each sealed row of these files, read into a Row and written back,
    // still verifies: the redacted one's detail goes back to null.
    #[test]
    fn sealed_rows_verify_after_a_row_round_trip() {
        let read = |file: &str| -> serde_json::Value {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec").join(file);
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
        };
        // Python's file holds one single-row chain per case.
        let python = read("python-sealed-forms.json")["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["label"].as_str().unwrap().to_string(), vec![c["row"].clone()]))
            .collect::<Vec<_>>();
        let files = ["rust-sealed-form2.json", "go-sealed-form2.json"]
            .map(|f| (f.to_string(), read(f).as_array().unwrap().clone()));
        for (file, rows) in files.into_iter().chain(python) {
            let chain: Vec<ChainRow> = rows
                .iter()
                .map(|v| {
                    let row: Row = serde_json::from_value(v.clone()).unwrap();
                    let back = serde_json::to_value(&row).unwrap();
                    assert_eq!(back["detail"].is_null(), v["detail"].is_null(), "{file}: {}", row.id);
                    ChainRow::from_json(&back.to_string()).unwrap()
                })
                .collect();
            let result = verify_chain(&chain);
            assert!(result.ok && result.sealed_rows == rows.len(), "{file}: {result:?}");
        }
    }

    #[test]
    fn an_empty_detail_with_a_salt_stays_an_object() {
        let mut row = ts_row("2026-01-02T03:04:05Z", serde_json::Value::Null);
        row.hash = "h".into();
        row.canonical_form_id = "2".into();
        row.detail_salt = Some("s".into());
        assert_eq!(serde_json::to_value(&row).unwrap()["detail"], serde_json::json!({}));
        row.detail_salt = None;
        assert!(serde_json::to_value(&row).unwrap()["detail"].is_null());
        row.hash.clear();
        assert_eq!(serde_json::to_value(&row).unwrap()["detail"], serde_json::json!({}));
    }

    // Spec §4.3: six fractional digits on the wire, whole seconds included.
    #[test]
    fn row_serializes_canonical_timestamps() {
        let row = ts_row("2026-01-02T03:04:05Z", serde_json::json!("2026-01-02T03:04:05.120Z"));
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["timestamp"], "2026-01-02T03:04:05.000000Z");
        assert_eq!(v["shipped_at"], "2026-01-02T03:04:05.120000Z");

        let row = ts_row("2026-01-02T03:04:05.120Z", serde_json::Value::Null);
        let v = serde_json::to_value(&row).unwrap();
        assert_eq!(v["timestamp"], "2026-01-02T03:04:05.120000Z");
        assert!(v.get("shipped_at").is_none());

        let back: Row = serde_json::from_value(v).unwrap();
        assert_eq!(back.timestamp, row.timestamp);
        assert!(back.shipped_at.is_none());
    }

    #[test]
    fn sys_line_uses_canonical_timestamp() {
        let cfg = Config { service_id: "svc-sys-ts".into(), ..Default::default() };
        engine::sys_line(Some(&cfg), "info", "sys_ts_probe", serde_json::json!({}));
        let line = engine::SYS_CAPTURE
            .lock()
            .unwrap()
            .iter()
            .find(|v| v["service_id"] == "svc-sys-ts")
            .cloned()
            .expect("sys line");
        let ts = line["timestamp"].as_str().unwrap();
        assert_eq!(ts.len(), "2026-01-02T03:04:05.000000Z".len(), "{ts}");
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[19..20], ".");
    }

    // Records inserted row ids, or fails every insert.
    #[derive(Default)]
    struct IdStore {
        fail: bool,
        ids: std::sync::Mutex<Vec<String>>,
    }

    impl AuditStore for IdStore {
        fn insert(&self, row: &Row) -> Result<(), Error> {
            if self.fail {
                return Err(Error::AuditStoreInsert("down".into()));
            }
            self.ids.lock().unwrap().push(row.id.clone());
            Ok(())
        }
    }

    fn sys_lines(service_id: &str, event: &str) -> Vec<serde_json::Value> {
        engine::SYS_CAPTURE
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["service_id"] == service_id && v["event"] == event)
            .cloned()
            .collect()
    }

    /// `sys_lines`, once there is one, waiting up to 10 s.
    fn wait_for_sys_lines(service_id: &str, event: &str) -> Vec<serde_json::Value> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let lines = sys_lines(service_id, event);
            if !lines.is_empty() || std::time::Instant::now() > deadline {
                return lines;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn queue_config(service_id: &str, store: Arc<dyn AuditStore>) -> Config {
        Config {
            service_id: service_id.into(),
            node_id: "n".into(),
            audit_store: Some(store),
            ..Default::default()
        }
    }

    // A row a closed queue refuses is stored inline, quietly.
    #[test]
    fn submit_stores_inline_when_drainer_stopped() {
        register("inline".into(), [("INLINE_EVENT".into(), plain_meta("inline"))]).unwrap();
        let store = Arc::new(IdStore::default());
        let e = Engine::new();
        e.init(queue_config("svc-inline", store.clone())).unwrap();
        e.active_queue().unwrap().close(Duration::from_secs(2));

        let row = EmitBuilder::new("INLINE_EVENT", "t").submit_to(&e).expect("submit");
        assert_eq!(*store.ids.lock().unwrap(), vec![row.id.clone()]);
        assert!(sys_lines("svc-inline", "audit_sync_fallback_failed").is_empty());
        assert!(!e.audit_degraded());
        e.reset_for_tests();
    }

    // In queue mode a failed inline insert is reported and submit returns Ok.
    #[test]
    fn submit_ok_when_drainer_stopped_and_insert_fails() {
        register("inline_fail".into(), [("INLINE_FAIL".into(), plain_meta("inline_fail"))])
            .unwrap();
        let store = Arc::new(IdStore { fail: true, ..Default::default() });
        let e = Engine::new();
        e.init(queue_config("svc-inline-fail", store)).unwrap();
        e.active_queue().unwrap().close(Duration::from_secs(2));

        let row = EmitBuilder::new("INLINE_FAIL", "t").submit_to(&e).expect("submit");
        let lines = sys_lines("svc-inline-fail", "audit_sync_fallback_failed");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["error_type"], "AuditStoreInsert");
        assert_eq!(lines[0]["row_id"], serde_json::json!(row.id));
        assert!(lines[0].get("error").is_none());
        e.reset_for_tests();
    }

    // Same with no drainer installed.
    #[test]
    fn submit_ok_when_no_drainer_and_insert_fails() {
        register("no_drainer".into(), [("NO_DRAINER".into(), plain_meta("no_drainer"))])
            .unwrap();
        let store = Arc::new(IdStore { fail: true, ..Default::default() });
        let e = Engine::new();
        e.init(queue_config("svc-no-drainer", store)).unwrap();
        e.uninstall_drainer();

        let row = EmitBuilder::new("NO_DRAINER", "t").submit_to(&e).expect("submit");
        let lines = sys_lines("svc-no-drainer", "audit_sync_fallback_failed");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["error_type"], "AuditStoreInsert");
        assert_eq!(lines[0]["row_id"], serde_json::json!(row.id));
        e.reset_for_tests();
    }

    // A row still waiting out its backoff when close stops the drainer is
    // lost: close reports false and the engine reports the gap (spec §10).
    #[test]
    fn close_reports_a_row_lost_at_stop() {
        register("close_lost".into(), [("CLOSE_LOST".into(), plain_meta("close_lost"))]).unwrap();
        let store = Arc::new(IdStore { fail: true, ..Default::default() });
        let e = Engine::new();
        e.init(Config {
            queue_retry_initial: Some(Duration::from_secs(60)),
            disable_queue_jitter: true,
            ..queue_config("svc-close-lost", store)
        })
        .unwrap();
        EmitBuilder::new("CLOSE_LOST", "t").submit_to(&e).expect("submit");
        assert!(!e.close(Duration::from_millis(300)));
        assert!(e.audit_degraded());
        e.reset_for_tests();
    }

    // A row dead-lettered while close runs is not stored, so close is false.
    #[test]
    fn close_is_false_for_a_row_dead_lettered_while_it_runs() {
        register("close_dead".into(), [("CLOSE_DEAD".into(), plain_meta("close_dead"))]).unwrap();
        let store = Arc::new(IdStore { fail: true, ..Default::default() });
        let e = Engine::new();
        e.init(Config {
            // The second, last attempt comes once close has begun.
            queue_retry_initial: Some(Duration::from_millis(200)),
            queue_retry_max: Some(Duration::from_millis(200)),
            queue_drain_max_attempts: Some(2),
            disable_queue_jitter: true,
            ..queue_config("svc-close-dead", store)
        })
        .unwrap();
        EmitBuilder::new("CLOSE_DEAD", "t").submit_to(&e).expect("submit");
        assert!(!e.close(Duration::from_secs(2)));
        e.reset_for_tests();
    }

    // A row a retiring queue dead-letters while close runs is not stored
    // either, so close is false.
    #[test]
    fn close_is_false_for_a_row_a_retiring_queue_dead_letters() {
        // Holds the first insert until opened, then fails it.
        #[derive(Default)]
        struct HeldFailure {
            open: std::sync::Mutex<bool>,
            open_cv: std::sync::Condvar,
            started: std::sync::atomic::AtomicBool,
        }
        impl AuditStore for HeldFailure {
            fn insert(&self, _row: &Row) -> Result<(), Error> {
                self.started.store(true, std::sync::atomic::Ordering::SeqCst);
                let mut open = self.open.lock().unwrap();
                while !*open {
                    open = self.open_cv.wait(open).unwrap();
                }
                Err(Error::AuditStoreInsert("down".into()))
            }
        }
        register("retire_dead".into(), [("RETIRE_DEAD".into(), plain_meta("retire_dead"))]).unwrap();
        let held = Arc::new(HeldFailure::default());
        let e = Engine::new();
        e.init(Config { queue_drain_max_attempts: Some(1), ..queue_config("svc-retire-dead", held.clone()) })
            .unwrap();
        EmitBuilder::new("RETIRE_DEAD", "t").submit_to(&e).expect("submit");
        while !held.started.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        e.init(queue_config("svc-retire-dead", Arc::new(IdStore::default()))).unwrap();
        let opener = {
            let held = Arc::clone(&held);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                *held.open.lock().unwrap() = true;
                held.open_cv.notify_all();
            })
        };
        assert!(!e.close(Duration::from_secs(2)));
        opener.join().unwrap();
        e.reset_for_tests();
    }

    // Raise mode returns the insert error.
    #[test]
    fn submit_errors_in_raise_mode_when_insert_fails() {
        register("raise_fail".into(), [("RAISE_FAIL".into(), plain_meta("raise_fail"))])
            .unwrap();
        let store = Arc::new(IdStore { fail: true, ..Default::default() });
        let e = Engine::new();
        e.init(Config {
            audit_store_failure_strategy: Some("raise".into()),
            ..queue_config("svc-raise-fail", store)
        })
        .unwrap();

        let err = EmitBuilder::new("RAISE_FAIL", "t").submit_to(&e).unwrap_err();
        assert!(matches!(err.source, Error::AuditStoreInsert(_)));
        assert!(sys_lines("svc-raise-fail", "audit_sync_fallback_failed").is_empty());
        e.reset_for_tests();
    }

    // Re-init reports a row the old drainer dead-lettered during its flush.
    #[test]
    fn reinit_reports_unstored_rows() {
        register("reinit".into(), [("REINIT_EVENT".into(), plain_meta("reinit"))]).unwrap();
        let store: Arc<dyn AuditStore> = Arc::new(IdStore { fail: true, ..Default::default() });
        let cfg = Config {
            queue_retry_initial: Some(Duration::from_millis(200)),
            queue_drain_max_attempts: Some(3),
            disable_queue_jitter: true,
            ..queue_config("svc-reinit", store)
        };
        let e = Engine::new();
        e.init(cfg.clone()).unwrap();
        EmitBuilder::new("REINIT_EVENT", "t").submit_to(&e).expect("submit");
        e.init(cfg).unwrap();

        // fasten-core retires the old queue in the background.
        let lines = wait_for_sys_lines("svc-reinit", "audit_drain_install_incomplete");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["level"], "warn");
        assert_eq!(lines[0]["flushed"], true);
        assert_eq!(lines[0]["unstored"], 1);
        let streams = e.reader_state().streams.unwrap();
        let filter = crate::streams::StreamFilter {
            event: Some("audit_drain_install_incomplete".into()),
            ..Default::default()
        };
        assert_eq!(streams.sys.query(&filter, 10).unwrap().len(), 1, "queue events reach the sys stream");
        e.reset_for_tests();
    }

    // A clean re-init reports nothing.
    #[test]
    fn reinit_after_clean_flush_is_quiet() {
        let store: Arc<dyn AuditStore> = Arc::new(IdStore::default());
        let e = Engine::new();
        e.init(queue_config("svc-reinit-ok", store.clone())).unwrap();
        e.init(queue_config("svc-reinit-ok", store)).unwrap();
        assert!(e.flush(Duration::from_secs(5)));
        e.uninstall_drainer();
        assert!(sys_lines("svc-reinit-ok", "audit_drain_install_incomplete").is_empty());
        e.reset_for_tests();
    }

    // A failed drainer insert is retried and shows the store error's type.
    #[test]
    fn drainer_reports_store_error_type() {
        register("drain_type".into(), [("DRAIN_TYPE".into(), plain_meta("drain_type"))]).unwrap();
        let store: Arc<dyn AuditStore> = Arc::new(IdStore { fail: true, ..Default::default() });
        let cfg = Config {
            queue_retry_initial: Some(Duration::from_millis(10)),
            queue_retry_max: Some(Duration::from_millis(10)),
            disable_queue_jitter: true,
            ..queue_config("svc-drain-type", store)
        };
        let e = Engine::new();
        e.init(cfg).unwrap();
        EmitBuilder::new("DRAIN_TYPE", "t").submit_to(&e).expect("submit");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while e.queue_stats().unwrap().retry_count_active < 2 {
            assert!(std::time::Instant::now() < deadline, "row was not retried");
            std::thread::sleep(Duration::from_millis(5));
        }
        let stats = e.queue_stats().unwrap();
        assert_eq!(stats.last_error.as_deref(), Some("AuditStoreInsert"));
        assert_eq!(stats.dead_lettered_total, 0);
        e.reset_for_tests();
    }

    // A refused row is not an error when a re-init has dropped the store.
    #[test]
    fn submit_ok_when_drainer_stopped_and_store_gone() {
        register("store_gone".into(), [("STORE_GONE".into(), plain_meta("store_gone"))]).unwrap();
        let e = Engine::new();
        e.init(queue_config("svc-store-gone", Arc::new(IdStore::default()))).unwrap();
        e.active_queue().unwrap().close(Duration::from_secs(2));
        e.config.lock().unwrap().as_mut().unwrap().audit_store = None;

        EmitBuilder::new("STORE_GONE", "t").submit_to(&e).expect("submit");
        assert!(sys_lines("svc-store-gone", "audit_sync_fallback_failed").is_empty());
        assert!(sys_lines("svc-store-gone", "audit_drain_stored_inline").is_empty());
        e.reset_for_tests();
    }

    // Holds the first insert until opened, then stores every row.
    #[derive(Default)]
    struct GateStore {
        open: std::sync::Mutex<bool>,
        open_cv: std::sync::Condvar,
        started: std::sync::atomic::AtomicBool,
        ids: std::sync::Mutex<Vec<String>>,
    }

    impl GateStore {
        fn release(&self) {
            *self.open.lock().unwrap() = true;
            self.open_cv.notify_all();
        }
    }

    impl AuditStore for GateStore {
        fn insert(&self, row: &Row) -> Result<(), Error> {
            if !self.started.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let mut open = self.open.lock().unwrap();
                while !*open {
                    open = self.open_cv.wait(open).unwrap();
                }
            }
            self.ids.lock().unwrap().push(row.id.clone());
            Ok(())
        }
    }

    // A submit blocked on a full queue that a re-init's stop wakes stores
    // its row inline.
    #[test]
    fn blocked_submit_woken_by_reinit_is_stored() {
        register("reinit_blocked".into(), [("REINIT_BLOCKED".into(), plain_meta("reinit_blocked"))])
            .unwrap();
        let store = Arc::new(GateStore::default());
        let cfg = Config {
            queue_capacity: Some(1),
            ..queue_config("svc-reinit-blocked", store.clone())
        };
        let e = Engine::new();
        e.init(cfg.clone()).unwrap();
        // Holds the only slot while its insert waits on the gate.
        let first = EmitBuilder::new("REINIT_BLOCKED", "t").submit_to(&e).expect("submit");

        let (tx, rx) = std::sync::mpsc::channel();
        let submitting = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                submitting.store(true, std::sync::atomic::Ordering::SeqCst);
                tx.send(EmitBuilder::new("REINIT_BLOCKED", "t").submit_to(&e)).unwrap()
            });
            // Wait for the second submit to start on the full queue.
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !submitting.load(std::sync::atomic::Ordering::SeqCst)
                || e.queue_stats().unwrap().depth < 1
            {
                assert!(std::time::Instant::now() < deadline, "submit did not start");
                std::thread::sleep(Duration::from_millis(1));
            }
            std::thread::sleep(Duration::from_millis(20));
            sc.spawn(|| e.init(cfg.clone()).unwrap());
            // The re-init's flush times out after 5s; its stop wakes the submit.
            let blocked = rx.recv_timeout(Duration::from_secs(20));
            store.release();
            let row = blocked.expect("blocked submit returned").expect("submit");
            assert!(store.ids.lock().unwrap().contains(&row.id), "row was dropped");
            let inline = wait_for_sys_lines("svc-reinit-blocked", "audit_drain_stored_inline");
            assert!(inline.iter().any(|l| l["row_id"] == serde_json::json!(row.id)));
        });
        assert!(store.ids.lock().unwrap().contains(&first.id));
        e.reset_for_tests();
    }

    // A close whose deadline passes while the store holds a row returns by
    // its deadline and reports the row lost; the store finishing it later is
    // reported as recovered, by the pump of the closed queue.
    #[test]
    fn close_while_an_insert_hangs_returns_by_its_deadline() {
        register("close_hang".into(), [("CLOSE_HANG".into(), plain_meta("close_hang"))]).unwrap();
        let store = Arc::new(GateStore::default());
        let e = Engine::new();
        e.init(queue_config("svc-close-hang", store.clone())).unwrap();
        let row = EmitBuilder::new("CLOSE_HANG", "t").submit_to(&e).expect("submit");
        while !store.started.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let started = std::time::Instant::now();
        assert!(!e.close(Duration::from_millis(200)));
        assert!(started.elapsed() < Duration::from_secs(2), "close overran: {:?}", started.elapsed());
        assert!(e.audit_degraded());
        store.release();
        let recovered = wait_for_sys_lines("svc-close-hang", "audit_drain_recovered_at_stop");
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0]["row_ids"], serde_json::json!([row.id]));
        assert!(store.ids.lock().unwrap().contains(&row.id));
    }

    // A store that panics costs the row, which is dead-lettered, and not
    // the queue: the next row is still stored.
    #[test]
    fn a_panicking_store_dead_letters_the_row() {
        #[derive(Default)]
        struct PanicOnce {
            panicked: std::sync::atomic::AtomicBool,
            ids: std::sync::Mutex<Vec<String>>,
        }
        impl AuditStore for PanicOnce {
            fn insert(&self, row: &Row) -> Result<(), Error> {
                if !self.panicked.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    panic!("store bug");
                }
                self.ids.lock().unwrap().push(row.id.clone());
                Ok(())
            }
        }
        register("store_panic".into(), [("STORE_PANIC".into(), plain_meta("store_panic"))]).unwrap();
        let store = Arc::new(PanicOnce::default());
        let e = Engine::new();
        e.init(queue_config("svc-store-panic", store.clone())).unwrap();
        let lost = EmitBuilder::new("STORE_PANIC", "t").submit_to(&e).expect("submit");
        let kept = EmitBuilder::new("STORE_PANIC", "t").submit_to(&e).expect("submit");
        assert!(e.flush(Duration::from_secs(5)));
        assert_eq!(*store.ids.lock().unwrap(), vec![kept.id.clone()]);
        assert_eq!(e.queue_stats().unwrap().dead_lettered_total, 1);
        assert!(e.audit_degraded());
        let dead = wait_for_sys_lines("svc-store-panic", "audit_drain_dead_letter");
        assert_eq!(dead[0]["row_id"], serde_json::json!(lost.id));
        e.reset_for_tests();
    }

    // Dropping an engine with rows queued stores them before it returns.
    #[test]
    fn dropping_an_engine_stores_its_queued_rows() {
        struct Slow(std::sync::Mutex<Vec<String>>);
        impl AuditStore for Slow {
            fn insert(&self, row: &Row) -> Result<(), Error> {
                std::thread::sleep(Duration::from_millis(20));
                self.0.lock().unwrap().push(row.id.clone());
                Ok(())
            }
        }
        register("drop_queued".into(), [("DROP_QUEUED".into(), plain_meta("drop_queued"))]).unwrap();
        let store = Arc::new(Slow(std::sync::Mutex::new(Vec::new())));
        let e = Engine::new();
        e.init(queue_config("svc-drop-queued", store.clone())).unwrap();
        let ids: Vec<String> =
            (0..5).map(|_| EmitBuilder::new("DROP_QUEUED", "t").submit_to(&e).expect("submit").id).collect();
        drop(e);
        assert_eq!(*store.0.lock().unwrap(), ids);
    }

    // Queue events go out with the engine's redaction settings.
    #[test]
    fn queue_events_are_redacted_with_the_config() {
        register("pump_redact".into(), [("PUMP_REDACT".into(), plain_meta("pump_redact"))]).unwrap();
        let cfg = Config {
            extra_redact_keys: Some(vec!["row_id".into()]),
            queue_drain_max_attempts: Some(1),
            ..queue_config("svc-pump-redact", Arc::new(IdStore { fail: true, ..Default::default() }))
        };
        let e = Engine::new();
        e.init(cfg).unwrap();
        EmitBuilder::new("PUMP_REDACT", "t").submit_to(&e).expect("submit");
        let dead = wait_for_sys_lines("svc-pump-redact", "audit_drain_dead_letter");
        assert_eq!(dead[0]["row_id"], "***");
        e.reset_for_tests();
    }

    // §11 Pump: after a failed take the pump waits 100 ms and takes again,
    // reporting a run of failures once, so the queue's events still go out.
    #[test]
    fn the_pump_keeps_taking_after_a_failed_take() {
        register("pump_retry".into(), [("PUMP_RETRY".into(), plain_meta("pump_retry"))]).unwrap();
        let cfg = Config {
            queue_drain_max_attempts: Some(1),
            ..queue_config("svc-pump-retry", Arc::new(IdStore { fail: true, ..Default::default() }))
        };
        let e = Engine::new();
        engine::PUMP_NEXT_FAILS.with(|f| f.set(4));
        e.init(cfg).unwrap();
        EmitBuilder::new("PUMP_RETRY", "t").submit_to(&e).expect("submit");
        assert_eq!(wait_for_sys_lines("svc-pump-retry", "audit_drain_dead_letter").len(), 1);
        e.reset_for_tests();
        let log: Vec<_> = engine::PUMP_LOG.lock().unwrap().iter()
            .filter(|(s, _, _)| s == "svc-pump-retry").map(|(_, k, t)| (*k, *t)).collect();
        let at = |kind| log.iter().find(|(k, _)| *k == kind).map(|(_, t)| *t).unwrap();
        assert_eq!(log.iter().filter(|(k, _)| *k == "failed").count(), 4, "{log:?}");
        assert_eq!(log.iter().filter(|(k, _)| *k == "reported").count(), 1, "rate limited: {log:?}");
        // Four failed takes, each followed by a 100 ms wait.
        assert!(at("taken") - at("failed") >= Duration::from_millis(400), "{log:?}");
    }

    // A gap in one store's history says nothing about another: rows the old
    // queue fails to store after a re-init to a different store leave the
    // new store's history whole.
    #[test]
    fn a_retired_queue_of_another_store_leaves_no_gap() {
        register("gap_store".into(), [("GAP_STORE".into(), plain_meta("gap_store"))]).unwrap();
        let failing = Config {
            queue_retry_initial: Some(Duration::from_millis(20)),
            queue_drain_max_attempts: Some(3),
            disable_queue_jitter: true,
            ..queue_config("svc-gap-store", Arc::new(IdStore { fail: true, ..Default::default() }))
        };
        let e = Engine::new();
        e.init(failing).unwrap();
        let old = e.active_queue().unwrap().id();
        EmitBuilder::new("GAP_STORE", "t").submit_to(&e).expect("submit");
        e.init(queue_config("svc-gap-store", Arc::new(IdStore::default()))).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while fasten_core::queue::lookup(old).is_ok() {
            assert!(std::time::Instant::now() < deadline, "the old queue was not released");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(wait_for_sys_lines("svc-gap-store", "audit_drain_install_incomplete")[0]["unstored"], 1);
        assert!(!e.audit_degraded());
        e.reset_for_tests();
    }

    // A close that reports a row the retiring queue of another store lost
    // returns false but leaves the current store's history whole, through
    // a later init with the same store.
    #[test]
    fn close_merging_a_retired_loss_leaves_the_current_store_whole() {
        register("gap_close".into(), [("GAP_CLOSE".into(), plain_meta("gap_close"))]).unwrap();
        let down = Config {
            queue_retry_initial: Some(Duration::from_millis(20)),
            disable_queue_jitter: true,
            ..queue_config("svc-gap-close", Arc::new(IdStore { fail: true, ..Default::default() }))
        };
        let healthy = queue_config("svc-gap-close", Arc::new(IdStore::default()));
        let e = Engine::new();
        e.init(down).unwrap();
        EmitBuilder::new("GAP_CLOSE", "t").submit_to(&e).expect("submit");
        e.init(healthy.clone()).unwrap();
        assert!(!e.close(Duration::from_millis(500)));
        assert!(!e.audit_degraded());
        e.init(healthy).unwrap();
        assert!(!e.audit_degraded());
        e.reset_for_tests();
    }

    // Rows a same-store re-init's retirement loses are a gap as soon as
    // they are reported, while the old pump still waits on a hung insert.
    #[test]
    fn a_retirement_loss_is_a_gap_when_reported() {
        register("gap_hung".into(), [("GAP_HUNG".into(), plain_meta("gap_hung"))]).unwrap();
        let store = Arc::new(GateStore::default());
        let cfg = queue_config("svc-gap-hung", store.clone());
        let e = Engine::new();
        e.init(cfg.clone()).unwrap();
        EmitBuilder::new("GAP_HUNG", "t").submit_to(&e).expect("submit");
        EmitBuilder::new("GAP_HUNG", "t").submit_to(&e).expect("submit");
        while !store.started.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        e.init(cfg).unwrap();
        assert!(!wait_for_sys_lines("svc-gap-hung", "audit_drain_lost_at_stop").is_empty());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !e.audit_degraded() {
            assert!(std::time::Instant::now() < deadline, "the reported loss left no gap");
            std::thread::sleep(Duration::from_millis(5));
        }
        store.release();
        e.reset_for_tests();
    }

    // A queue still retiring after a re-init writes its events to the sys
    // store the re-init configured.
    #[test]
    fn a_retiring_queue_writes_to_the_current_sys_store() {
        #[derive(Default)]
        struct SysRows(std::sync::Mutex<Vec<crate::streams::StreamRow>>);
        impl crate::streams::StreamStore for SysRows {
            fn insert(&self, r: &crate::streams::StreamRow) -> Result<(), Error> {
                self.0.lock().unwrap().push(r.clone());
                Ok(())
            }
            fn query(&self, _: &crate::streams::StreamFilter, _: u32) -> Result<Vec<crate::streams::StreamRow>, Error> {
                Ok(Vec::new())
            }
            fn count_matching(&self, _: &crate::streams::StreamFilter) -> Result<u64, Error> {
                Ok(0)
            }
            fn search(&self, _: &str, _: &str, _: Option<&str>, _: u32) -> Result<Vec<crate::streams::StreamRow>, Error> {
                Ok(Vec::new())
            }
            fn purge(&self, _: DateTime<Utc>) -> Result<u64, Error> {
                Ok(0)
            }
        }
        register("retire_sys".into(), [("RETIRE_SYS".into(), plain_meta("retire_sys"))]).unwrap();
        let sys = Arc::new(SysRows::default());
        let failing = Config {
            queue_retry_initial: Some(Duration::from_millis(200)),
            queue_drain_max_attempts: Some(3),
            disable_queue_jitter: true,
            syslog_store: Some(sys.clone()),
            ..queue_config("svc-retire-sys", Arc::new(IdStore { fail: true, ..Default::default() }))
        };
        let e = Engine::new();
        e.init(failing).unwrap();
        let row = EmitBuilder::new("RETIRE_SYS", "t").submit_to(&e).expect("submit");
        e.init(Config { syslog_store: Some(sys.clone()), ..queue_config("svc-retire-sys", Arc::new(IdStore::default())) })
            .unwrap();
        assert!(!wait_for_sys_lines("svc-retire-sys", "audit_drain_dead_letter").is_empty());
        assert!(e.flush(Duration::from_secs(5)));
        let stored = sys.0.lock().unwrap().iter().any(|r| {
            r.get("event").and_then(|v| v.as_str()) == Some("audit_drain_dead_letter")
                && r.get("row_id").and_then(|v| v.as_str()) == Some(row.id.as_str())
        });
        assert!(stored, "the retiring queue's dead letter did not reach the sys store");
        e.reset_for_tests();
    }

    // A queue a re-init replaced, or a close ended, is gone from fasten-core
    // once its pump has drained it, and a stale handle is refused.
    #[test]
    fn replaced_and_closed_queues_are_released() {
        let store: Arc<dyn AuditStore> = Arc::new(IdStore::default());
        let e = Engine::new();
        let gone = |id: u64| {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while fasten_core::queue::lookup(id).is_ok() {
                assert!(std::time::Instant::now() < deadline, "queue {id} was not released");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        e.init(queue_config("svc-queue-release", store.clone())).unwrap();
        let first = e.active_queue().unwrap();
        e.init(queue_config("svc-queue-release", store)).unwrap();
        let second = e.active_queue().unwrap();
        assert_ne!(first.id(), second.id());
        let row = serde_json::to_string(&Row { id: "evt-stale".into(), ..Default::default() }).unwrap();
        gone(first.id());
        assert!(matches!(first.submit(&row), Err(fasten_core::Error::DrainerStopped)));
        assert!(e.close(Duration::from_secs(2)));
        gone(second.id());
        assert!(matches!(second.submit(&row), Err(fasten_core::Error::DrainerStopped)));
        assert!(e.queue_stats().is_none());
    }

    // Emit and log lines take FASTEN_MAX_DETAIL_BYTES, 64 KiB unset: a detail
    // over it is the truncation marker, and a log line over it keeps its
    // envelope beside the marker.
    #[test]
    fn oversized_detail_and_log_lines_are_truncated() {
        register("oversize".into(), [("OVERSIZE".into(), plain_meta("oversize"))]).unwrap();
        let cfg = Config { service_id: "svc-oversize".into(), node_id: "n".into(), ..Default::default() };
        assert_eq!(serde_json::from_str::<serde_json::Value>(&redact_options(Some(&cfg), None).unwrap()).unwrap()["max_bytes"], "env");
        let big = "x".repeat(70 * 1024);
        let row = EmitBuilder::new("OVERSIZE", "t")
            .detail(HashMap::from([("blob".to_string(), serde_json::json!(big))]))
            .build_row(&cfg)
            .unwrap();
        assert_eq!(row.detail["_truncated"], true);
        assert!(!row.detail.contains_key("blob"));

        let e = Engine::new();
        e.init(cfg).unwrap();
        e.log_sys("info", "huge_line", serde_json::json!({ "blob": big }));
        let line = sys_lines("svc-oversize", "huge_line").pop().expect("envelope keeps the event");
        assert_eq!(line["_truncated"], true);
        assert_eq!(line["level"], "info");
        assert!(line.get("blob").is_none());
    }

    #[test]
    fn log_lines_are_redacted() {
        let e = Engine::new();
        e.init(Config {
            service_id: "svc-log-redact".into(),
            node_id: "n".into(),
            extra_redact_keys: Some(vec!["badge".into()]),
            ..Default::default()
        })
        .unwrap();
        e.log_sys("info", "x", serde_json::json!({
            "password": "p",
            "nested": {"token": "t", "ok": "v"},
            "badge": "b",
        }));
        let line = sys_lines("svc-log-redact", "x").pop().expect("log line");
        assert_eq!(line["password"], "***");
        assert_eq!(line["nested"]["token"], "***");
        assert_eq!(line["nested"]["ok"], "v");
        assert_eq!(line["badge"], "***");
        e.reset_for_tests();
    }

    // Redaction settings come from the environment once, at init: a
    // variable set afterwards changes nothing.
    #[test]
    fn redaction_env_is_read_at_init() {
        register("redact_once".into(), [("REDACT_ONCE".into(), plain_meta("redact_once"))]).unwrap();
        let e = Engine::new();
        e.init(Config { service_id: "svc-redact-once".into(), node_id: "n".into(), ..Default::default() }).unwrap();
        std::env::set_var("FASTEN_REDACT_KEYS", "zz_after_init_key");
        e.log_sys("info", "after_init", serde_json::json!({ "zz_after_init_key": "v" }));
        let row = EmitBuilder::new("REDACT_ONCE", "t")
            .detail(HashMap::from([("zz_after_init_key".to_string(), serde_json::json!("v"))]))
            .build_row(&e.current_config().unwrap())
            .unwrap();
        let later = Engine::new();
        later.init(Config { service_id: "svc-redact-once-later".into(), node_id: "n".into(), ..Default::default() }).unwrap();
        std::env::remove_var("FASTEN_REDACT_KEYS");
        later.log_sys("info", "after_init", serde_json::json!({ "zz_after_init_key": "v" }));
        assert_eq!(sys_lines("svc-redact-once", "after_init").pop().unwrap()["zz_after_init_key"], "v");
        assert_eq!(row.detail["zz_after_init_key"], "v");
        assert_eq!(sys_lines("svc-redact-once-later", "after_init").pop().unwrap()["zz_after_init_key"], "***");
        e.reset_for_tests();
        later.reset_for_tests();
    }

    // The queue's dropped sys events are reported beside its stats.
    #[test]
    fn queue_events_dropped_is_reported() {
        let e = Engine::new();
        assert_eq!(e.queue_events_dropped(), None);
        e.init(queue_config("svc-events-dropped", Arc::new(IdStore::default()))).unwrap();
        assert_eq!(e.queue_events_dropped(), Some(0));
        e.reset_for_tests();
    }

    // Log lines go to stdout; SDK sys events go to stderr.
    #[test]
    fn sys_events_skip_stdout() {
        let e = Engine::new();
        e.init(Config {
            service_id: "svc-streams".into(),
            node_id: "n".into(),
            ..Default::default()
        })
        .unwrap();
        e.log_sys("info", "app_event", serde_json::json!({}));
        let events: Vec<serde_json::Value> = engine::SYS_STDOUT
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["service_id"] == "svc-streams")
            .map(|v| v["event"].clone())
            .collect();
        assert_eq!(events, vec![serde_json::json!("app_event")]);
        assert_eq!(sys_events("svc-streams", "audit_chain_unavailable"), 1);
        e.reset_for_tests();
    }

    fn output_code() {
        register(
            "output_t".into(),
            [(
                "OUTPUT_T".into(),
                Meta {
                    domain: "output_t".into(),
                    category: "x".into(),
                    action: "x".into(),
                    severity: Severity::Info,
                    description: "x".into(),
                    emitter: "t".into(),
                    ..Default::default()
                },
            )],
        )
        .ok();
    }

    type Lines = Arc<std::sync::Mutex<Vec<String>>>;

    fn line_sink() -> (Lines, Output) {
        let lines: Lines = Arc::default();
        let sink = lines.clone();
        (lines, Arc::new(move |l: &str| sink.lock().unwrap().push(l.to_string())))
    }

    fn parsed(lines: &Lines) -> Vec<serde_json::Value> {
        lines
            .lock()
            .unwrap()
            .iter()
            .inspect(|l| assert!(!l.ends_with('\n'), "{l}"))
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn real_stdout_for(service_id: &str) -> Vec<String> {
        let tag = format!("\"service_id\":\"{service_id}\"");
        engine::REAL_STDOUT.lock().unwrap().iter().filter(|l| l.contains(&tag)).cloned().collect()
    }

    // Config::output receives each NDJSON line instead of stdout: audit rows
    // (unsealed, then sealed) and the sys and api lines written through fasten.
    #[test]
    fn output_receives_audit_sys_and_api_lines() {
        output_code();
        let (lines, output) = line_sink();
        let e = Engine::new();
        let store = Arc::new(SealingStore::default());
        e.init(Config { output: Some(output), ..chain_config("svc-output", store, "raise") }).unwrap();
        let row = EmitBuilder::new("OUTPUT_T", "u-1").submit_to(&e).unwrap();
        e.log_sys("info", "worker_tick", serde_json::json!({"n": 1}));
        e.log_api(serde_json::json!({"method": "GET", "path": "/x", "status": 200}));
        let got = parsed(&lines);
        let shapes: Vec<&str> = got.iter().map(|v| v["shape"].as_str().unwrap()).collect();
        assert_eq!(shapes, ["audit", "audit", "sys", "api"]);
        assert_eq!((&got[0]["id"], &got[1]["id"]), (&row.id.as_str().into(), &row.id.as_str().into()));
        assert_eq!((got[0]["hash"].as_str(), got[1]["hash"].as_str().map(str::len)), (Some(""), Some(64)));
        assert_eq!(got[2]["event"], "worker_tick");
        assert_eq!(real_stdout_for("svc-output"), Vec::<String>::new());
        e.reset_for_tests();
    }

    // In queue mode the drainer thread writes the sealed line to the output.
    #[test]
    fn the_drainer_writes_the_sealed_line_to_the_output() {
        output_code();
        let (lines, output) = line_sink();
        let e = Engine::new();
        let store = Arc::new(SealingStore::default());
        e.init(Config { output: Some(output), ..chain_config("svc-output-queue", store, "queue") }).unwrap();
        let row = EmitBuilder::new("OUTPUT_T", "u-1").submit_to(&e).unwrap();
        assert!(e.flush(Duration::from_secs(5)));
        let sealed: Vec<_> = parsed(&lines)
            .into_iter()
            .filter(|v| v["shape"] == "audit" && v["id"] == row.id.as_str() && v["hash"] != "")
            .collect();
        assert_eq!(sealed.len(), 1);
        assert_eq!(real_stdout_for("svc-output-queue"), Vec::<String>::new());
        e.reset_for_tests();
    }

    // A panicking output costs only the line: the row is still stored, each
    // lost audit line is reported, and a lost sys line is said once.
    #[test]
    fn a_panicking_output_costs_only_the_line() {
        output_code();
        let e = Engine::new();
        let store = Arc::new(SealingStore::default());
        e.init(Config {
            output: Some(Arc::new(|_: &str| panic!("sink down"))),
            ..chain_config("svc-output-panic", store.clone(), "raise")
        })
        .unwrap();
        engine::LOG_LINE_FAILED.store(false, std::sync::atomic::Ordering::Relaxed);
        let row = EmitBuilder::new("OUTPUT_T", "u-1").submit_to(&e).unwrap();
        assert_eq!(store.rows.lock().unwrap().iter().map(|r| r.id.clone()).collect::<Vec<_>>(), std::slice::from_ref(&row.id));
        let failed = sys_lines("svc-output-panic", "audit_stdout_failed");
        assert_eq!(failed.iter().map(|l| l["sealed"].clone()).collect::<Vec<_>>(), [serde_json::json!(false), serde_json::json!(true)]);
        e.log_sys("info", "still_logging", serde_json::json!({}));
        assert!(engine::LOG_LINE_FAILED.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(real_stdout_for("svc-output-panic"), Vec::<String>::new());
        e.reset_for_tests();
    }

    #[test]
    fn init_again_without_output_goes_back_to_stdout() {
        let (lines, output) = line_sink();
        let e = Engine::new();
        let cfg = |output| Config { service_id: "svc-output-reinit".into(), node_id: "n".into(), output, ..Default::default() };
        e.init(cfg(Some(output))).unwrap();
        e.log_sys("info", "first", serde_json::json!({}));
        let seen = lines.lock().unwrap().len();
        e.init(cfg(None)).unwrap();
        e.log_sys("info", "second", serde_json::json!({}));
        assert_eq!(lines.lock().unwrap().len(), seen);
        // Without a store each init reports audit_chain_unavailable, on stderr.
        assert_eq!(sys_events("svc-output-reinit", "audit_chain_unavailable"), 2);
        assert!(!lines.lock().unwrap().iter().any(|l| l.contains("audit_chain_unavailable")));
        assert!(real_stdout_for("svc-output-reinit").iter().any(|l| l.contains("\"second\"")));
        e.reset_for_tests();
    }

    #[test]
    fn threads_emitting_at_once_each_get_their_lines() {
        output_code();
        let (lines, output) = line_sink();
        let e = Engine::new();
        let store = Arc::new(SealingStore::default());
        e.init(Config { output: Some(output), ..chain_config("svc-output-threads", store, "raise") }).unwrap();
        let (threads, each) = (8, 25);
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    for _ in 0..each {
                        EmitBuilder::new("OUTPUT_T", "u").submit_to(&e).unwrap();
                    }
                });
            }
        });
        let audit = parsed(&lines).iter().filter(|v| v["shape"] == "audit").count();
        assert_eq!(audit, 2 * threads * each);
        e.reset_for_tests();
    }
}

#[cfg(feature = "store-postgres")]
pub mod postgres_store;
#[cfg(feature = "store-postgres")]
mod pg_runtime;
#[cfg(feature = "store-postgres")]
pub use postgres_store::PostgresStore;

#[cfg(feature = "store-sqlite")]
pub mod sqlite_store;

#[cfg(all(test, feature = "store-sqlite"))]
mod replication_tests;
#[cfg(all(test, feature = "store-sqlite"))]
mod store_conformance_tests;

#[cfg(all(test, feature = "store-postgres", feature = "store-sqlite"))]
mod pg_recovery_tests;
#[cfg(all(test, feature = "store-postgres"))]
mod pg_test_support;
#[cfg(feature = "store-sqlite")]
pub use sqlite_store::SqliteStore;

#[cfg(any(feature = "store-sqlite", feature = "store-postgres"))]
mod core_stream;
#[cfg(any(feature = "store-sqlite", feature = "store-postgres"))]
mod core_audit;

#[cfg(feature = "store-sqlite")]
pub mod stream_sqlite;
#[cfg(feature = "store-sqlite")]
pub use stream_sqlite::SqliteStreamStore;

#[cfg(feature = "store-postgres")]
pub mod stream_postgres;
#[cfg(feature = "store-postgres")]
pub use stream_postgres::PostgresStreamStore;

// Yaml catalogs, behind the `codes-yaml` feature:
//
//   fasten-sdk = { version = "1", features = ["codes-yaml"] }
//   fasten::codes::load("fleet.codes.yaml")?;
//   fasten::codes::reload()?;

#[cfg(all(test, feature = "store-sqlite"))]
mod test_support;
#[cfg(all(test, feature = "store-sqlite"))]
mod reader_tests;
#[cfg(all(test, feature = "store-sqlite"))]
mod stream_tests;

#[cfg(feature = "codes-yaml")]
pub mod codes_yaml;

#[cfg(feature = "codes-yaml")]
pub mod codes {
    pub use super::codes_yaml::{load, reload};
}

#[cfg(all(test, feature = "async"))]
mod async_request_id_tests {
    use super::*;

    // Runs in a spawned task, so the worker threads can move it between polls.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn scope_survives_await() {
        tokio::spawn(scope_request_id("r1".into(), async {
            for _ in 0..200 {
                tokio::task::yield_now().await;
                assert_eq!(current_request_id().as_deref(), Some("r1"));
            }
        }))
        .await
        .unwrap();
        assert_eq!(current_request_id(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn spawn_carries_id() {
        let h = with_request_id("r2".into(), || spawn(async { current_request_id() }));
        assert_eq!(h.await.unwrap().as_deref(), Some("r2"));

        let rid = scope_request_id("r3".into(), async { spawn(async { current_request_id() }).await.unwrap() }).await;
        assert_eq!(rid.as_deref(), Some("r3"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn spawn_without_id_mints_one() {
        let rid = spawn(async { current_request_id() }).await.unwrap();
        assert_eq!(rid.map(|r| r.len()), Some(12));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_tasks_keep_their_ids() {
        let tasks: Vec<_> = (0..32)
            .map(|i| {
                let rid = format!("req-{i}");
                let want = rid.clone();
                tokio::spawn(scope_request_id(rid, async move {
                    for _ in 0..100 {
                        tokio::task::yield_now().await;
                        assert_eq!(current_request_id(), Some(want.clone()));
                    }
                }))
            })
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
    }

    #[tokio::test]
    async fn with_request_id_wins_inside_scope() {
        scope_request_id("outer".into(), async {
            with_request_id("inner".into(), || {
                assert_eq!(current_request_id().as_deref(), Some("inner"));
            });
            assert_eq!(current_request_id().as_deref(), Some("outer"));
        })
        .await;
    }

    #[tokio::test]
    async fn plain_tokio_spawn_has_no_id() {
        let rid = scope_request_id("r4".into(), async { tokio::spawn(async { current_request_id() }).await.unwrap() }).await;
        assert_eq!(rid, None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn panic_does_not_leave_a_stale_id() {
        let crashed = tokio::spawn(async { with_request_id("stale".into(), || panic!("boom")) }).await;
        assert!(crashed.is_err());
        // One worker, so this runs on the thread that panicked.
        let rid = tokio::spawn(async { current_request_id() }).await.unwrap();
        assert_eq!(rid, None);
    }

    // A scoped future dropped before it finishes (a timeout, a select) runs
    // its drop code with the task's id, not the caller's.
    #[test]
    fn dropped_scope_sees_task_id() {
        struct Record(std::sync::Arc<std::sync::Mutex<Option<String>>>);
        impl Drop for Record {
            fn drop(&mut self) {
                *self.0.lock().unwrap() = current_request_id();
            }
        }

        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let record = Record(seen.clone());
        let mut fut = Box::pin(scope_request_id("task".into(), async move {
            let _record = record;
            std::future::pending::<()>().await;
        }));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(fut.as_mut(), &mut cx).is_pending());
        with_request_id("outer".into(), || drop(fut));
        assert_eq!(seen.lock().unwrap().as_deref(), Some("task"));
    }

    #[test]
    fn scope_beats_outer_with_request_id() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        with_request_id("outer".into(), || {
            let rid = rt.block_on(scope_request_id("inner".into(), async { current_request_id() }));
            assert_eq!(rid.as_deref(), Some("inner"));
            assert_eq!(current_request_id().as_deref(), Some("outer"));
        });
    }

    // A scoped future dropped during thread-local teardown, after
    // REQUEST_ID is gone, must not panic in its destructor (that aborts).
    #[test]
    fn drop_after_request_id_teardown_does_not_panic() {
        thread_local! {
            static HELD: RefCell<Option<ClearThreadRequestId<std::future::Ready<()>>>> =
                const { RefCell::new(None) };
        }
        std::thread::spawn(|| {
            // HELD registers its destructor first, so it runs after REQUEST_ID's.
            HELD.with(|h| *h.borrow_mut() = Some(ClearThreadRequestId::new(std::future::ready(()))));
            REQUEST_ID.with(|_| {});
        })
        .join()
        .unwrap();
    }
}
