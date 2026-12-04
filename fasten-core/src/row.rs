use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::Error;

/// Wire-format audit row. Fields map 1-to-1 with the fasten JSON wire spec.
///
/// Timestamps are plain ISO-8601 strings so they survive the C FFI boundary
/// as written. The `SQLite` and Postgres stores refuse one that is not
/// RFC 3339 and store it in the wire form (spec §4.3).
///
/// `detail` is a JSON value (object, array, or scalar) stored as TEXT in
/// both `SQLite` and `PostgreSQL`. The TEXT is valid JSON, so the Postgres column
/// can be altered to JSONB if it needs indexing.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Row {
    // Wire envelope
    pub wire_version: String,    // "1"; persisted for future readers

    // Identity
    pub id: String,              // "evt-<20 hex chars>"
    pub origin_id: String,       // dedup key; equals id on first write

    // When
    pub monotonic_seq: u64,
    pub timestamp: String,       // ISO-8601 UTC, e.g. "2026-05-07T12:00:00.000Z"

    // What
    pub code: String,
    pub action: String,
    pub severity: String,        // "debug" | "info" | "warn" | "error" | "critical"

    // Where
    pub service_id: String,
    pub source_node_id: String,
    #[serde(default)]
    pub tenant_id: Option<String>,

    // Who
    pub actor: String,
    pub actor_kind: String,      // "user" | "service" | "schedule" | "agent"

    // Whom
    pub target: String,
    pub category: String,
    pub domain: String,

    // How
    pub method: String,          // "http" | "mqtt" | "cli" | "sdk" | ...

    // Correlation
    pub request_id: String,

    // Payload
    pub detail: serde_json::Value,  // JSON object; stored as TEXT
    #[serde(default)]
    pub pii_in_detail: bool,

    // Shipping
    #[serde(default)]
    pub shipped_at: Option<String>,  // ISO-8601 UTC; None = not yet shipped

    // Chain fields (spec §1, §2). The stores set them when they allocate
    // the seq, and persist them as given on a row that brings its own seq.
    // Parsing and re-serializing a row keeps an absent field absent. A row
    // read back from a store has prev_hash and hash ("" when unsealed) and
    // canonical_form_id ("1" by default); salt and commitment only on a
    // form "2" row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_form_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_salt: Option<String>,        // form "2" only
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_commitment: Option<String>,  // form "2" only

    // SDK passthrough
    // Other unknown fields are kept here and written back out unchanged, so
    // they survive the round trip through the C ABI drainer.
    #[serde(flatten, default)]
    pub extra: std::collections::HashMap<String, serde_json::Value>,
}

/// Prefixes of the sentinel request ids for rows written outside a request
/// (spec/persistent-streams.md section 7), as the SDKs mint them.
pub const SENTINEL_KINDS: &[&str] = &["boot", "sched", "bg", "lib", "orphan"];

/// `n` random bytes from the system CSPRNG, as lowercase hex.
fn random_hex(n: usize) -> Result<String, Error> {
    let mut bytes = vec![0u8; n];
    getrandom::fill(&mut bytes).map_err(|e| Error::Random(e.to_string()))?;
    Ok(bytes.iter().fold(String::with_capacity(2 * n), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    }))
}

/// An event id: `evt-` and 20 lowercase hex digits, the pattern
/// spec/row-schema.json gives `id` and `origin_id`.
pub fn mint_event_id() -> Result<String, Error> {
    Ok(format!("evt-{}", random_hex(10)?))
}

/// A request id of 12 lowercase hex digits, as the SDKs mint one for a row
/// with none in scope.
pub fn mint_request_id() -> Result<String, Error> {
    random_hex(6)
}

/// A sentinel request id, `<kind>-<service_id>-<12 hex>`, with `svc` for an
/// empty `service_id`. `kind` is one of [`SENTINEL_KINDS`].
pub fn mint_sentinel(kind: &str, service_id: &str) -> Result<String, Error> {
    if !SENTINEL_KINDS.contains(&kind) {
        return Err(Error::UnknownIdKind(kind.to_owned()));
    }
    let service = if service_id.is_empty() { "svc" } else { service_id };
    Ok(format!("{kind}-{service}-{}", mint_request_id()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_fields_are_typed_and_absent_ones_stay_absent() {
        let sealed = serde_json::json!({
            "wire_version": "1", "id": "e", "origin_id": "e", "monotonic_seq": 1,
            "timestamp": "t", "code": "C", "action": "a", "severity": "info",
            "service_id": "s", "source_node_id": "n", "actor": "x", "actor_kind": "user",
            "target": "t", "category": "c", "domain": "d", "method": "sdk",
            "request_id": "r", "detail": {}, "prev_hash": "genesis", "hash": "h",
            "canonical_form_id": "2", "detail_salt": "s", "detail_commitment": "m",
        });
        let row: Row = serde_json::from_value(sealed.clone()).unwrap();
        assert_eq!(row.hash.as_deref(), Some("h"));
        assert!(row.extra.is_empty());
        let back = serde_json::to_value(&row).unwrap();
        assert_eq!(back["hash"], "h");
        assert_eq!(back["detail_commitment"], "m");

        let mut plain = sealed;
        for k in ["prev_hash", "hash", "canonical_form_id", "detail_salt", "detail_commitment"] {
            plain.as_object_mut().unwrap().remove(k);
        }
        let back = serde_json::to_value(serde_json::from_value::<Row>(plain).unwrap()).unwrap();
        assert!(back.get("hash").is_none() && back.get("detail_salt").is_none());
    }

    fn hex_of(s: &str, n: usize) -> bool {
        s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    #[test]
    fn event_ids_match_the_schema_and_do_not_repeat() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..20_000 {
            let id = mint_event_id().unwrap();
            assert!(id.starts_with("evt-") && hex_of(&id[4..], 20), "{id}");
            assert!(seen.insert(id));
        }
    }

    #[test]
    fn sentinels() {
        for kind in SENTINEL_KINDS {
            let id = mint_sentinel(kind, "billing").unwrap();
            let rest = id.strip_prefix(&format!("{kind}-billing-")).unwrap();
            assert!(hex_of(rest, 12), "{id}");
        }
        assert!(mint_sentinel("boot", "").unwrap().starts_with("boot-svc-"));
        assert!(matches!(mint_sentinel("request", "s"), Err(Error::UnknownIdKind(_))));
        let ids: std::collections::HashSet<_> = (0..5000).map(|_| mint_sentinel("bg", "s").unwrap()).collect();
        assert_eq!(ids.len(), 5000);
        assert!(hex_of(&mint_request_id().unwrap(), 12));
    }
}
