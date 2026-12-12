//! The audit and stream tables fasten-core creates, from
//! spec/store-schema.json. The stores build their DDL from these, so the
//! tables are declared in one place.

/// One column: its name, its declaration on each backend, and whether a
/// table created before it lacks it, so opening the table adds it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Column {
    pub(crate) name: &'static str,
    pub(crate) sqlite: &'static str,
    pub(crate) postgres: &'static str,
    pub(crate) added: bool,
}

/// One index: the suffix of its name (`idx_{bare}_{suffix}`), its columns,
/// and, for a partial index, its filter.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Index {
    pub(crate) suffix: &'static str,
    pub(crate) columns: &'static str,
    pub(crate) filter: Option<&'static str>,
}

// ── FASTEN GENERATED ─ source: spec/store-schema.json ─ run: python spec/codegen.py ──
/// The audit table's columns, in table order.
pub(crate) const AUDIT_COLUMNS: [Column; 26] = [
    Column { name: "id", sqlite: "TEXT NOT NULL", postgres: "TEXT NOT NULL", added: false },
    Column { name: "wire_version", sqlite: "TEXT NOT NULL DEFAULT '1'", postgres: "TEXT NOT NULL DEFAULT '1'", added: true },
    Column { name: "origin_id", sqlite: "TEXT NOT NULL", postgres: "TEXT NOT NULL", added: false },
    Column { name: "monotonic_seq", sqlite: "INTEGER NOT NULL DEFAULT 0", postgres: "BIGINT NOT NULL DEFAULT 0", added: false },
    Column { name: "timestamp", sqlite: "TEXT NOT NULL", postgres: "TEXT NOT NULL", added: false },
    Column { name: "code", sqlite: "TEXT NOT NULL", postgres: "TEXT NOT NULL", added: false },
    Column { name: "action", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: false },
    Column { name: "severity", sqlite: "TEXT NOT NULL DEFAULT 'info'", postgres: "TEXT NOT NULL DEFAULT 'info'", added: false },
    Column { name: "service_id", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: false },
    Column { name: "source_node_id", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: false },
    Column { name: "tenant_id", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "actor", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: false },
    Column { name: "actor_kind", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: false },
    Column { name: "target", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: false },
    Column { name: "category", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: false },
    Column { name: "domain", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: false },
    Column { name: "method", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: false },
    Column { name: "request_id", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: false },
    Column { name: "detail", sqlite: "TEXT NOT NULL DEFAULT '{}'", postgres: "TEXT NOT NULL DEFAULT '{}'", added: false },
    Column { name: "pii_in_detail", sqlite: "INTEGER NOT NULL DEFAULT 0", postgres: "SMALLINT NOT NULL DEFAULT 0", added: true },
    Column { name: "shipped_at", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "prev_hash", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: true },
    Column { name: "hash", sqlite: "TEXT NOT NULL DEFAULT ''", postgres: "TEXT NOT NULL DEFAULT ''", added: true },
    Column { name: "canonical_form_id", sqlite: "TEXT NOT NULL DEFAULT '1'", postgres: "TEXT NOT NULL DEFAULT '1'", added: true },
    Column { name: "detail_salt", sqlite: "TEXT", postgres: "TEXT", added: true },
    Column { name: "detail_commitment", sqlite: "TEXT", postgres: "TEXT", added: true },
];

/// Every audit column, as the stores read them back.
pub(crate) const SELECT_COLUMNS: &str = "id,wire_version,origin_id,monotonic_seq,timestamp,code,action,severity,service_id,source_node_id,tenant_id,actor,actor_kind,target,category,domain,method,request_id,detail,pii_in_detail,shipped_at,prev_hash,hash,canonical_form_id,detail_salt,detail_commitment";

pub(crate) const AUDIT_PRIMARY_KEY: &str = "id";

/// The constraint that keeps one row per node and seq: the suffix of its
/// name, then its columns.
pub(crate) const AUDIT_UNIQUE: (&str, &str) = ("node_seq", "source_node_id, monotonic_seq");

pub(crate) const AUDIT_INDEXES: [Index; 6] = [
    Index { suffix: "req", columns: "request_id", filter: None },
    Index { suffix: "code", columns: "code", filter: None },
    Index { suffix: "ts", columns: "timestamp", filter: None },
    Index { suffix: "svc", columns: "service_id", filter: None },
    Index { suffix: "unshipped", columns: "shipped_at", filter: Some("shipped_at IS NULL") },
    Index { suffix: "pii", columns: "pii_in_detail", filter: Some("pii_in_detail = 1") },
];

/// The api table's columns, in table order.
pub(crate) const API_COLUMNS: [Column; 11] = [
    Column { name: "seq", sqlite: "INTEGER PRIMARY KEY AUTOINCREMENT", postgres: "BIGSERIAL PRIMARY KEY", added: false },
    Column { name: "request_id", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "timestamp", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "level", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "service_id", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "event", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "method", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "path", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "status", sqlite: "INTEGER", postgres: "INTEGER", added: false },
    Column { name: "tenant_id", sqlite: "TEXT", postgres: "TEXT", added: true },
    Column { name: "payload", sqlite: "TEXT NOT NULL", postgres: "TEXT NOT NULL", added: false },
];

pub(crate) const API_INDEXES: [Index; 9] = [
    Index { suffix: "req", columns: "request_id", filter: None },
    Index { suffix: "ts", columns: "timestamp", filter: None },
    Index { suffix: "lvl", columns: "level", filter: None },
    Index { suffix: "svc", columns: "service_id", filter: None },
    Index { suffix: "evt", columns: "event", filter: None },
    Index { suffix: "mth", columns: "method", filter: None },
    Index { suffix: "pth", columns: "path", filter: None },
    Index { suffix: "sts", columns: "status", filter: None },
    Index { suffix: "tnt", columns: "tenant_id", filter: None },
];

/// The syslog table's columns, in table order.
pub(crate) const SYSLOG_COLUMNS: [Column; 8] = [
    Column { name: "seq", sqlite: "INTEGER PRIMARY KEY AUTOINCREMENT", postgres: "BIGSERIAL PRIMARY KEY", added: false },
    Column { name: "request_id", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "timestamp", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "level", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "service_id", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "event", sqlite: "TEXT", postgres: "TEXT", added: false },
    Column { name: "tenant_id", sqlite: "TEXT", postgres: "TEXT", added: true },
    Column { name: "payload", sqlite: "TEXT NOT NULL", postgres: "TEXT NOT NULL", added: false },
];

pub(crate) const SYSLOG_INDEXES: [Index; 6] = [
    Index { suffix: "req", columns: "request_id", filter: None },
    Index { suffix: "ts", columns: "timestamp", filter: None },
    Index { suffix: "lvl", columns: "level", filter: None },
    Index { suffix: "svc", columns: "service_id", filter: None },
    Index { suffix: "evt", columns: "event", filter: None },
    Index { suffix: "tnt", columns: "tenant_id", filter: None },
];
// ── END FASTEN GENERATED ──────────────────────────────────────────────────
