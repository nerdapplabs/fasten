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

/// What [`build`] takes, as JSON. `detail` is read apart, as JSON text, so
/// its number tokens and strings reach the row as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildInput {
    code: String,
    target: String,
    #[serde(default = "default_actor")]
    actor: String,
    #[serde(default = "default_actor_kind")]
    actor_kind: String,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
    service_id: String,
    source_node_id: String,
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    meta: Option<crate::catalog::Meta>,
    #[serde(default)]
    redact: crate::redact::RedactOptions,
}

fn default_actor() -> String {
    "system".into()
}
fn default_actor_kind() -> String {
    "service".into()
}
fn default_method() -> String {
    "sdk".into()
}

/// The `_redacted` marker on a PII row's detail: the default replacement,
/// whatever replacement the caller set, as every SDK writes it.
const PII_MARKER: &str = crate::redact::DEFAULT_REPLACEMENT;

/// Build an unsealed audit row from an emit, as the SDKs build one: the
/// JSON row in the wire shape, with `detail` as JSON text whose number
/// tokens and strings are kept as written.
///
/// `input` is a JSON object: `code`, `target`, `service_id`,
/// and `source_node_id` are required; `meta` (the code's Meta, as
/// `fasten_meta_of` returns it) is looked up in [`crate::GLOBAL_REGISTRY`] by
/// `code` when absent; `actor` (default `"system"`), `actor_kind`
/// (`"service"`), `method` (`"sdk"`), `severity` (the meta's when absent),
/// `request_id` (12 hex digits are minted when absent or empty),
/// `tenant_id`, `detail` (an object; absent or null is `{}`) and `redact`
/// (the options of `fasten_redact_opts`) are optional.
///
/// For a `pii_in_detail` code only the meta's `detail_passthrough_keys` are
/// kept, redacted, then `_redacted` (`"***"`) and `_pii_in_detail` (`true`)
/// are set over them. Any other detail is redacted whole. The row gets a new
/// event id as `id` and `origin_id`, the time now in the wire form,
/// `wire_version` "1", `monotonic_seq` 0, `pii_in_detail` from the meta, and
/// empty `prev_hash` and `hash`.
///
/// # Errors
///
/// `Error::Json` or `Error::BadRow` for input that is not that object: a
/// field of the wrong type, a string with an unpaired surrogate outside
/// `detail`, an unknown or repeated key, a detail that is not an object, an
/// empty `code`, `service_id` or `source_node_id`. `Error::UnknownCode` for
/// no `meta` and a code not registered. `Error::IdMismatch` when
/// the meta's `id` names another code. `Error::InvalidMetaValue` for a
/// severity outside the spec's set. A redaction error as from
/// `fasten_redact_opts`, and `Error::Random` when no id can be drawn.
pub fn build(input: &str) -> Result<String, Error> {
    use crate::chain::{plain_json, Json};

    let members = Json::object_members(input)?;
    let detail_text = members.get("detail".as_bytes()).map_or("{}", |(_, value)| *value);
    let fields: Vec<&str> =
        members.iter().filter(|(k, _)| **k != *"detail").map(|(_, (member, _))| *member).collect();
    let b: BuildInput = serde_json::from_str(&format!("{{{}}}", fields.join(",")))?;
    for (field, value) in [("code", &b.code), ("service_id", &b.service_id), ("source_node_id", &b.source_node_id)] {
        if value.is_empty() {
            return Err(Error::BadRow(format!("row field {field:?} is empty")));
        }
    }
    let meta = match b.meta {
        Some(meta) => meta,
        None => crate::catalog::GLOBAL_REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .meta_of(&b.code)
            .cloned()
            .ok_or_else(|| Error::UnknownCode(b.code.clone()))?,
    };
    if !meta.id.is_empty() && meta.id != b.code {
        return Err(Error::IdMismatch { key: b.code, id: meta.id });
    }
    let severity = b.severity.unwrap_or_else(|| meta.severity.clone());
    if !crate::catalog::SEVERITIES.contains(&severity.as_str()) {
        return Err(Error::InvalidMetaValue(b.code, "severity", severity, "debug,info,warn,error,critical"));
    }

    // A detail nested past the limit inside its row goes to redaction as
    // compact text: over max_bytes it is the truncation marker, else the
    // unredactable marker when asked for, else an error.
    let detail = match Json::parse_detail(detail_text) {
        Ok(Json::Null) => Some(Json::Object(std::collections::BTreeMap::new())),
        Ok(d @ Json::Object(_)) => Some(d),
        Ok(_) => return Err(Error::BadRow("detail must be a JSON object".into())),
        Err(_) if detail_text.starts_with('{') => None,
        Err(e) => return Err(e.into()),
    };
    let detail_text = if meta.pii_in_detail {
        let passthrough = |k: &crate::chain::JsonString| k.as_str().is_some_and(|k| meta.detail_passthrough_keys.iter().any(|p| p == k));
        let kept = if let Some(Json::Object(mut kept)) = detail {
            kept.retain(|k, _| passthrough(k));
            plain_json(&Json::Object(kept))
        } else {
            let members = Json::object_members(detail_text)?;
            let kept: Vec<&str> = members.iter().filter(|(k, _)| passthrough(k)).map(|(_, (member, _))| *member).collect();
            let kept = format!("{{{}}}", kept.join(","));
            Json::parse_detail(&kept).map_or_else(|_| compact(&kept), |k| plain_json(&k))
        };
        let redacted = crate::redact::redact_detail_with(&kept, &b.redact)?;
        let mut out = match Json::parse(&redacted)? {
            Json::Object(map) => map,
            _ => std::collections::BTreeMap::new(),
        };
        out.insert("_redacted".into(), Json::String(PII_MARKER.into()));
        out.insert("_pii_in_detail".into(), Json::Bool(true));
        plain_json(&Json::Object(out))
    } else {
        let text = detail.as_ref().map_or_else(|| compact(detail_text), plain_json);
        crate::redact::redact_detail_with(&text, &b.redact)?
    };

    let id = mint_event_id()?;
    let request_id = match b.request_id {
        Some(r) if !r.is_empty() => r,
        _ => mint_request_id()?,
    };
    let row = Row {
        wire_version: "1".into(),
        origin_id: id.clone(),
        id,
        monotonic_seq: 0,
        timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        code: b.code,
        action: meta.action,
        severity,
        service_id: b.service_id,
        source_node_id: b.source_node_id,
        tenant_id: b.tenant_id,
        actor: b.actor,
        actor_kind: b.actor_kind,
        target: b.target,
        category: meta.category,
        domain: meta.domain,
        method: b.method,
        request_id,
        detail: serde_json::Value::Null,
        pii_in_detail: meta.pii_in_detail,
        shipped_at: None,
        prev_hash: Some(String::new()),
        hash: Some(String::new()),
        canonical_form_id: None,
        detail_salt: None,
        detail_commitment: None,
        extra: std::collections::HashMap::new(),
    };
    crate::ffi::row_with_detail(&row, &detail_text)
}

/// Well-formed JSON `text` without the whitespace between its tokens.
fn compact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let (mut in_string, mut escaped) = (false, false);
    for c in text.chars() {
        if in_string {
            in_string = escaped || c != '"';
            escaped = !escaped && c == '\\';
        } else if matches!(c, ' ' | '\t' | '\n' | '\r') {
            continue;
        } else {
            in_string = c == '"';
        }
        out.push(c);
    }
    out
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

    fn meta(pii: bool) -> serde_json::Value {
        serde_json::json!({
            "id": "USER_CREATED", "domain": "user", "category": "auth", "action": "create",
            "severity": "info", "description": "d", "emitter": "svc", "retention_class": "medium",
            "high_volume": false, "pii_in_detail": pii, "declared_unused": false,
            "detail_passthrough_keys": if pii { vec!["plan", "_redacted"] } else { vec![] },
        })
    }

    fn input(pii: bool, detail: &str, extra: &str) -> String {
        format!(
            r#"{{"code":"USER_CREATED","target":"u-1","service_id":"api","source_node_id":"n1","meta":{}{extra},"detail":{detail}}}"#,
            meta(pii)
        )
    }

    /// The built row without its detail, and the detail text.
    fn built(text: &str) -> (serde_json::Value, String) {
        let row = build(text).unwrap();
        let members = crate::chain::Json::object_members(&row).unwrap();
        let detail = members.get("detail".as_bytes()).unwrap().1.to_owned();
        let rest: Vec<&str> = members.iter().filter(|(k, _)| **k != *"detail").map(|(_, (m, _))| *m).collect();
        (serde_json::from_str(&format!("{{{}}}", rest.join(","))).unwrap(), detail)
    }

    #[test]
    fn defaults_ids_and_wire_shape() {
        let (row, detail) = built(&input(false, "{}", ""));
        assert_eq!(detail, "{}");
        for (k, v) in [
            ("wire_version", "1"), ("code", "USER_CREATED"), ("action", "create"), ("severity", "info"),
            ("service_id", "api"), ("source_node_id", "n1"), ("actor", "system"), ("actor_kind", "service"),
            ("target", "u-1"), ("category", "auth"), ("domain", "user"), ("method", "sdk"),
            ("prev_hash", ""), ("hash", ""),
        ] {
            assert_eq!(row[k], v, "{k}");
        }
        assert_eq!(row["monotonic_seq"], 0);
        assert_eq!(row["pii_in_detail"], false);
        assert!(row["tenant_id"].is_null() && row["shipped_at"].is_null());
        assert!(row.get("canonical_form_id").is_none() && row.get("detail_salt").is_none());
        let id = row["id"].as_str().unwrap();
        assert!(id.starts_with("evt-") && id.len() == 24);
        assert_eq!(row["origin_id"], id);
        let rid = row["request_id"].as_str().unwrap();
        assert!(rid.len() == 12 && rid.bytes().all(|b| b.is_ascii_hexdigit()), "{rid}");
        let ts = row["timestamp"].as_str().unwrap();
        assert!(chrono::DateTime::parse_from_rfc3339(ts).is_ok() && ts.len() == 27 && ts.ends_with('Z'), "{ts}");
        assert_ne!(built(&input(false, "{}", "")).0["id"], row["id"]);
    }

    #[test]
    fn given_fields_win() {
        let (row, _) = built(&input(false, "null", r#","actor":"u-9","actor_kind":"user","method":"http","severity":"warn","request_id":"req-1","tenant_id":"t1""#));
        assert_eq!((row["actor"].as_str(), row["actor_kind"].as_str(), row["method"].as_str()), (Some("u-9"), Some("user"), Some("http")));
        assert_eq!((row["severity"].as_str(), row["request_id"].as_str(), row["tenant_id"].as_str()), (Some("warn"), Some("req-1"), Some("t1")));
        let (row, _) = built(&input(false, "{}", r#","request_id":"""#));
        assert_eq!(row["request_id"].as_str().unwrap().len(), 12);
    }

    #[test]
    fn detail_is_redacted_with_tokens_kept() {
        let (_, detail) = built(&input(false, r#"{"big":123456789012345678901234567890,"f":75.0,"password":"p","s":"\udcff","t":"caf\u00e9"}"#, ""));
        assert_eq!(detail, "{\"big\":123456789012345678901234567890,\"f\":75.0,\"password\":\"***\",\"s\":\"\\udcff\",\"t\":\"caf\u{e9}\"}");
        let (_, detail) = built(&input(false, r#"{"card":4111111111111111,"token":"x"}"#, r#","redact":{"check_numbers":true,"replacement":"[gone]"}"#));
        assert_eq!(detail, r#"{"card":"***CC***","token":"[gone]"}"#);
    }

    #[test]
    fn pii_keeps_passthrough_keys_and_markers() {
        let (row, detail) = built(&input(true, r#"{"plan":"pro","email":"a@b.c","_redacted":"mine","token":"t"}"#, r#","redact":{"replacement":"[gone]"}"#));
        assert_eq!(row["pii_in_detail"], true);
        assert_eq!(detail, r#"{"_pii_in_detail":true,"_redacted":"***","plan":"pro"}"#);
    }

    /// A detail nested past the parser's limit is redacted as
    /// fasten_redact_opts treats it: the truncation marker over max_bytes,
    /// the unredactable marker when asked for, an error otherwise. A PII
    /// detail drops it with the other keys it does not pass through.
    #[test]
    fn detail_nested_past_the_parser_limit() {
        let deep = |n: usize| format!("{}1{}", r#"{ "a" : "#.repeat(n), "}".repeat(n));
        let d = deep(200);
        let (_, detail) = built(&input(false, &d, r#","redact":{"unredactable_marker":true}"#));
        assert_eq!(detail, r#"{"_redact_failed":true,"_summary":"<unredactable>"}"#);
        let (_, detail) = built(&input(false, &d, r#","redact":{"max_bytes":100,"unredactable_marker":true}"#));
        assert_eq!(detail, r#"{"_truncated":true,"_truncated_bytes":1201,"_max_detail_bytes":100,"_summary":"<truncated 1201 bytes; cap 100>"}"#);
        assert!(matches!(build(&input(false, &d, "")), Err(Error::BadRow(_))));
        let (_, detail) = built(&input(true, &format!(r#"{{"plan":"pro","x":{d}}}"#), ""));
        assert_eq!(detail, r#"{"_pii_in_detail":true,"_redacted":"***","plan":"pro"}"#);
        let (_, detail) = built(&input(true, &format!(r#"{{"plan":{d}}}"#), r#","redact":{"unredactable_marker":true}"#));
        assert_eq!(detail, r#"{"_pii_in_detail":true,"_redact_failed":true,"_redacted":"***","_summary":"<unredactable>"}"#);
        assert!(build(&input(false, r#"{"a":[1,}"#, "")).is_err());
        assert!(build(&input(false, r#"{"a":1"#, "")).is_err());
    }

    #[test]
    fn oversize_detail_is_the_marker() {
        let (_, detail) = built(&input(false, r#"{"note":"abcdefghij"}"#, r#","redact":{"max_bytes":5}"#));
        assert_eq!(detail, r#"{"_truncated":true,"_truncated_bytes":21,"_max_detail_bytes":5,"_summary":"<truncated 21 bytes; cap 5>"}"#);
        let (_, detail) = built(&input(true, r#"{"plan":"abcdefghij"}"#, r#","redact":{"max_bytes":5}"#));
        assert_eq!(detail, r#"{"_max_detail_bytes":5,"_pii_in_detail":true,"_redacted":"***","_summary":"<truncated 21 bytes; cap 5>","_truncated":true,"_truncated_bytes":21}"#);
    }

    #[test]
    fn refusals() {
        let ok = input(false, "{}", "");
        let cases = [
            ok.replace(r#""target":"u-1""#, r#""target":7"#),
            ok.replace(r#""target":"u-1""#, r#""target":"\udcff""#),
            ok.replace(r#""target":"u-1","#, ""),
            ok.replace(r#""service_id":"api""#, r#""service_id":"""#),
            ok.replace(r#""code":"USER_CREATED""#, r#""code":"""#),
            input(false, "[1]", ""),
            input(false, "{}", r#","colour":"red""#),
            input(false, "{}", r#","target":"again""#),
            input(false, "{}", r#","severity":"fatal""#),
            input(false, "{}", r#","redact":{"max_bytes":0}"#),
            "not json".to_owned(),
        ];
        for bad in &cases {
            let code = build(bad).map_err(|e| crate::error::FastenErrorCode::from(&e)).unwrap_err();
            assert_eq!(code, crate::error::FastenErrorCode::ErrBadJson, "{bad}");
        }
        let other = ok.replace(r#""code":"USER_CREATED""#, r#""code":"USER_DELETED""#);
        assert!(matches!(build(&other), Err(Error::IdMismatch { .. })));
    }
}
