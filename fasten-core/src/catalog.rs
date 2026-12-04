//! Audit code catalog: per-code metadata and per-domain registration.
//!
//! Same validation rules as Python `fasten.codes` and the Go catalog.
//! `GLOBAL_REGISTRY` is the instance the C ABI uses.

use std::collections::{BTreeMap, HashMap};
use std::sync::{LazyLock, Mutex};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::Error;

#[allow(clippy::expect_used)]
static CODE_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z][A-Z0-9_]*$").expect("code key regex is valid"));

/// Per-code metadata (wire-schema compatible with the Python SDK).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Meta {
    pub domain:               String,
    pub category:             String,
    pub action:               String,
    pub severity:             String,  // "debug"|"info"|"warn"|"error"|"critical"
    pub description:          String,
    pub emitter:              String,

    #[serde(default)]
    pub id:                   String,  // filled from the dict key by register()

    #[serde(default = "default_retention")]
    pub retention_class:      String,  // "short"|"medium"|"long"

    #[serde(default)]
    pub high_volume:          bool,

    #[serde(default)]
    pub pii_in_detail:        bool,

    #[serde(default)]
    pub declared_unused:      bool,

    #[serde(default)]
    pub detail_passthrough_keys: Vec<String>,
}

fn default_retention() -> String {
    "medium".to_owned()
}

/// Values `Meta.severity` may take (spec/row-schema.json).
pub const SEVERITIES: &[&str] = &["debug", "info", "warn", "error", "critical"];
/// Values `Meta.retention_class` may take.
pub const RETENTION_CLASSES: &[&str] = &["short", "medium", "long"];

fn one_of(key: &str, field: &'static str, value: &str, allowed: &[&str], listed: &'static str) -> Result<(), Error> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(Error::InvalidMetaValue(key.to_owned(), field, value.to_owned(), listed))
    }
}

/// A codes JSON object as `(key, Meta)` pairs. A key given twice is
/// `Error::DuplicateInBatch`, where a map would keep the last one.
pub fn parse_codes(json: &str) -> Result<Vec<(String, Meta)>, Error> {
    struct Codes {
        pairs: Vec<(String, Meta)>,
        repeated: Option<String>,
    }
    impl<'de> Deserialize<'de> for Codes {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = Codes;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object of codes")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Codes, A::Error> {
                    let mut seen = std::collections::HashSet::new();
                    let mut out = Codes { pairs: Vec::new(), repeated: None };
                    while let Some(key) = map.next_key::<String>()? {
                        if seen.insert(key.clone()) {
                            out.pairs.push((key, map.next_value()?));
                        } else {
                            // The rest is still read, so text that is not
                            // JSON stays a JSON error.
                            map.next_value::<serde::de::IgnoredAny>()?;
                            out.repeated.get_or_insert(key);
                        }
                    }
                    Ok(out)
                }
            }
            d.deserialize_map(V)
        }
    }
    let codes: Codes = serde_json::from_str(json)?;
    match codes.repeated {
        Some(key) => Err(Error::DuplicateInBatch(key)),
        None => Ok(codes.pairs),
    }
}

/// Check a batch of codes for `domain` and normalize them, as
/// [`CodeRegistry::register`] does before it stores them, without a
/// registry:
///
/// - key must match `UPPER_SNAKE_CASE` (`^[A-Z][A-Z0-9_]*$`)
/// - an empty `Meta.id` is filled from the key; a set one must match it
/// - `Meta.domain` must match `domain`
/// - `Meta.severity` must be one of [`SEVERITIES`], and
///   `Meta.retention_class` one of [`RETENTION_CLASSES`]
/// - `pii_in_detail=true` forces `retention_class="short"`
///
/// Keys are checked in sorted order, so a batch with several faults always
/// names the same one.
pub fn check_codes(
    domain: &str,
    codes: impl IntoIterator<Item = (String, Meta)>,
) -> Result<BTreeMap<String, Meta>, Error> {
    let codes: BTreeMap<String, Meta> = codes.into_iter().collect();
    let mut out = BTreeMap::new();
    for (name, mut meta) in codes {
        if !CODE_KEY_RE.is_match(&name) {
            return Err(Error::InvalidKey(name));
        }
        if meta.id.is_empty() {
            meta.id.clone_from(&name);
        } else if meta.id != name {
            return Err(Error::IdMismatch { key: name, id: meta.id });
        }
        if meta.domain != domain {
            return Err(Error::DomainMismatch { key: name, declared: meta.domain, registered: domain.to_owned() });
        }
        one_of(&name, "severity", &meta.severity, SEVERITIES, "debug,info,warn,error,critical")?;
        one_of(&name, "retention_class", &meta.retention_class, RETENTION_CLASSES, "short,medium,long")?;
        if meta.pii_in_detail {
            "short".clone_into(&mut meta.retention_class);
        }
        out.insert(name, meta);
    }
    Ok(out)
}

pub struct CodeRegistry {
    store: HashMap<String, Meta>,
}

impl CodeRegistry {
    pub fn new() -> Self {
        Self { store: HashMap::new() }
    }

    /// [`check_codes`], and a key already in this registry is
    /// `Error::DuplicateCode`: the codes as [`CodeRegistry::register`] would
    /// store them, or the error it would return. Nothing is registered.
    pub fn validate(
        &self,
        domain: &str,
        codes: impl IntoIterator<Item = (String, Meta)>,
    ) -> Result<BTreeMap<String, Meta>, Error> {
        let codes = check_codes(domain, codes)?;
        if let Some(name) = codes.keys().find(|name| self.store.contains_key(*name)) {
            return Err(Error::DuplicateCode(name.clone()));
        }
        Ok(codes)
    }

    /// Register a batch of codes for `domain`, checked as
    /// [`CodeRegistry::validate`] checks them. A batch with any code refused
    /// registers none.
    pub fn register(&mut self, domain: &str, codes: impl IntoIterator<Item = (String, Meta)>) -> Result<(), Error> {
        let codes = self.validate(domain, codes)?;
        self.store.extend(codes);
        Ok(())
    }

    pub fn meta_of(&self, code: &str) -> Option<&Meta> {
        self.store.get(code)
    }

    /// `id,domain,severity`, sorted, one per line. Used by the cross-language
    /// consistency check.
    pub fn dump(&self) -> String {
        let mut rows: Vec<(String, String, String)> = self
            .store
            .values()
            .map(|m| (m.id.clone(), m.domain.clone(), m.severity.clone()))
            .collect();
        rows.sort_unstable();
        rows.iter()
            .map(|(i, d, s)| format!("{i},{d},{s}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn all(&self) -> &HashMap<String, Meta> {
        &self.store
    }

    pub fn clear(&mut self) {
        self.store.clear();
    }
}

impl Default for CodeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

pub static GLOBAL_REGISTRY: LazyLock<Mutex<CodeRegistry>> =
    LazyLock::new(|| Mutex::new(CodeRegistry::new()));

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(domain: &str) -> Meta {
        Meta {
            domain:               domain.to_owned(),
            category:             "auth".to_owned(),
            action:               "create".to_owned(),
            severity:             "info".to_owned(),
            description:          "desc".to_owned(),
            emitter:              "svc".to_owned(),
            id:                   String::new(),
            retention_class:      "medium".to_owned(),
            high_volume:          false,
            pii_in_detail:        false,
            declared_unused:      false,
            detail_passthrough_keys: vec![],
        }
    }

    #[test]
    fn register_fills_id_from_key() {
        let mut reg = CodeRegistry::new();
        let mut codes = HashMap::new();
        codes.insert("USER_CREATED".to_owned(), meta("user"));
        reg.register("user", codes).unwrap();
        assert_eq!(reg.meta_of("USER_CREATED").unwrap().id, "USER_CREATED");
    }

    #[test]
    fn register_rejects_lowercase_key() {
        let mut reg = CodeRegistry::new();
        let mut codes = HashMap::new();
        codes.insert("user_created".to_owned(), meta("user"));
        assert!(matches!(reg.register("user", codes), Err(Error::InvalidKey(_))));
    }

    #[test]
    fn register_rejects_id_mismatch() {
        let mut reg = CodeRegistry::new();
        let mut codes = HashMap::new();
        let mut m = meta("user");
        m.id = "WRONG_ID".to_owned();
        codes.insert("USER_CREATED".to_owned(), m);
        assert!(matches!(reg.register("user", codes), Err(Error::IdMismatch { .. })));
    }

    #[test]
    fn register_rejects_domain_mismatch() {
        let mut reg = CodeRegistry::new();
        let mut codes = HashMap::new();
        codes.insert("ORDER_PLACED".to_owned(), meta("billing"));
        assert!(matches!(
            reg.register("order", codes),
            Err(Error::DomainMismatch { .. })
        ));
    }

    #[test]
    fn register_rejects_duplicate() {
        let mut reg = CodeRegistry::new();
        let mut codes = HashMap::new();
        codes.insert("USER_CREATED".to_owned(), meta("user"));
        reg.register("user", codes).unwrap();
        let mut codes2 = HashMap::new();
        codes2.insert("USER_CREATED".to_owned(), meta("user"));
        assert!(matches!(reg.register("user", codes2), Err(Error::DuplicateCode(_))));
    }

    #[test]
    fn pii_forces_short_retention() {
        let mut reg = CodeRegistry::new();
        let mut m = meta("user");
        m.pii_in_detail = true;
        m.retention_class = "long".to_owned();
        let mut codes = HashMap::new();
        codes.insert("USER_PII".to_owned(), m);
        reg.register("user", codes).unwrap();
        assert_eq!(reg.meta_of("USER_PII").unwrap().retention_class, "short");
    }

    #[test]
    fn refused_batch_registers_nothing() {
        let mut reg = CodeRegistry::new();
        let mut codes = HashMap::new();
        for name in ["A_OK", "B_OK", "C_OK", "D_OK"] {
            codes.insert(name.to_owned(), meta("user"));
        }
        codes.insert("bad_key".to_owned(), meta("user"));
        assert!(matches!(reg.register("user", codes), Err(Error::InvalidKey(_))));
        assert!(reg.all().is_empty());
    }

    #[test]
    fn several_faults_name_the_first_key() {
        for _ in 0..20 {
            let mut codes = HashMap::new();
            codes.insert("Z_WRONG_DOMAIN".to_owned(), meta("other"));
            codes.insert("A_WRONG_DOMAIN".to_owned(), meta("other"));
            codes.insert("M_WRONG_DOMAIN".to_owned(), meta("other"));
            let err = CodeRegistry::new().register("user", codes);
            assert!(matches!(err, Err(Error::DomainMismatch { key, .. }) if key == "A_WRONG_DOMAIN"));
        }
    }

    #[test]
    fn validate_leaves_the_registry_alone() {
        let reg = CodeRegistry::new();
        let mut m = meta("user");
        m.pii_in_detail = true;
        let mut codes = HashMap::new();
        codes.insert("USER_PII".to_owned(), m);
        let out = reg.validate("user", codes).unwrap();
        assert_eq!((out["USER_PII"].id.as_str(), out["USER_PII"].retention_class.as_str()), ("USER_PII", "short"));
        assert!(reg.all().is_empty());
    }

    #[test]
    fn severity_and_retention_must_be_in_the_spec_set() {
        for (field, value) in [("severity", "fatal"), ("severity", "INFO"), ("severity", ""), ("retention_class", "forever"), ("retention_class", "")] {
            let mut m = meta("user");
            if field == "severity" { m.severity = value.into() } else { m.retention_class = value.into() }
            let err = CodeRegistry::new().register("user", HashMap::from([("USER_X".to_owned(), m)]));
            assert!(matches!(&err, Err(Error::InvalidMetaValue(k, f, v, _)) if k == "USER_X" && *f == field && v == value), "{field}={value}: {err:?}");
        }
        for sev in SEVERITIES {
            for rc in RETENTION_CLASSES {
                let mut m = meta("user");
                m.severity = (*sev).into();
                m.retention_class = (*rc).into();
                assert!(check_codes("user", [("USER_X".to_owned(), m)]).is_ok(), "{sev} {rc}");
            }
        }
    }

    #[test]
    fn parse_codes_refuses_a_repeated_key() {
        let one = r#"{"domain":"user","category":"c","action":"a","severity":"info","description":"d","emitter":"e"}"#;
        assert_eq!(parse_codes(&format!(r#"{{"A_X":{one},"B_X":{one}}}"#)).unwrap().len(), 2);
        let err = parse_codes(&format!(r#"{{"A_X":{one},"B_X":{one},"A_X":{one}}}"#));
        assert!(matches!(&err, Err(Error::DuplicateInBatch(k)) if k == "A_X"), "{err:?}");
        assert!(matches!(parse_codes(&format!(r#"{{"A_X":{one},"A_X":{one},"#)), Err(Error::Json(_))));
        assert!(matches!(parse_codes("[]"), Err(Error::Json(_))));
    }

    #[test]
    fn dump_sorted_csv() {
        let mut reg = CodeRegistry::new();
        let mut codes = HashMap::new();
        codes.insert("B_EVENT".to_owned(), {
            let mut m = meta("svc");
            m.severity = "warn".to_owned();
            m
        });
        codes.insert("A_EVENT".to_owned(), meta("svc"));
        reg.register("svc", codes).unwrap();
        let out = reg.dump();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "A_EVENT,svc,info");
        assert_eq!(lines[1], "B_EVENT,svc,warn");
    }

    #[test]
    fn clear_empties_registry() {
        let mut reg = CodeRegistry::new();
        let mut codes = HashMap::new();
        codes.insert("X_EVENT".to_owned(), meta("x"));
        reg.register("x", codes).unwrap();
        reg.clear();
        assert!(reg.meta_of("X_EVENT").is_none());
    }
}
