//! Audit code catalog: per-code metadata and per-domain registration.
//!
//! Same validation rules as Python `fasten.codes` and the Go catalog.
//! `GLOBAL_REGISTRY` is the instance the C ABI uses.

use std::collections::{BTreeMap, HashMap};
use std::sync::{LazyLock, Mutex};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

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
/// `Error::DuplicateInBatch`, where a map would keep the last one; a field
/// given twice in one Meta is `Error::Json` (`duplicate field`). A Meta
/// that is not an object, lacks a required field or has a field of the
/// wrong type is `Error::MetaField`, naming the code and the field; keys
/// are checked in sorted order.
pub fn parse_codes(json: &str) -> Result<Vec<(String, Meta)>, Error> {
    struct Codes {
        pairs: Vec<(String, Value)>,
        repeated: Option<String>,
    }
    struct MetaValue(Value);
    impl<'de> Deserialize<'de> for MetaValue {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = MetaValue;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a Meta")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<MetaValue, A::Error> {
                    let mut obj = serde_json::Map::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if obj.contains_key(&key) {
                            return Err(serde::de::Error::custom(format_args!("duplicate field `{key}`")));
                        }
                        let value = map.next_value()?;
                        obj.insert(key, value);
                    }
                    Ok(MetaValue(Value::Object(obj)))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<MetaValue, A::Error> {
                    let mut out = Vec::new();
                    while let Some(v) = seq.next_element()? {
                        out.push(v);
                    }
                    Ok(MetaValue(Value::Array(out)))
                }
                fn visit_bool<E>(self, v: bool) -> Result<MetaValue, E> {
                    Ok(MetaValue(v.into()))
                }
                fn visit_i64<E>(self, v: i64) -> Result<MetaValue, E> {
                    Ok(MetaValue(v.into()))
                }
                fn visit_u64<E>(self, v: u64) -> Result<MetaValue, E> {
                    Ok(MetaValue(v.into()))
                }
                fn visit_f64<E>(self, v: f64) -> Result<MetaValue, E> {
                    Ok(MetaValue(v.into()))
                }
                fn visit_str<E>(self, v: &str) -> Result<MetaValue, E> {
                    Ok(MetaValue(v.into()))
                }
                fn visit_unit<E>(self) -> Result<MetaValue, E> {
                    Ok(MetaValue(Value::Null))
                }
            }
            d.deserialize_any(V)
        }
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
                            let MetaValue(value) = map.next_value()?;
                            out.pairs.push((key, value));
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
    let mut codes: Codes = serde_json::from_str(json)?;
    if let Some(key) = codes.repeated {
        return Err(Error::DuplicateInBatch(key));
    }
    codes.pairs.sort_by(|a, b| a.0.cmp(&b.0));
    codes
        .pairs
        .into_iter()
        .map(|(key, value)| {
            let Value::Object(obj) = value else {
                return Err(Error::MetaField(key, format!("Meta must be an object, got {}", json_type(&value))));
            };
            if let Some((field, fault)) = meta_field_fault(&obj) {
                return Err(Error::MetaField(key, format!("{field} {fault}")));
            }
            let meta = serde_json::from_value(Value::Object(obj))?;
            Ok((key, meta))
        })
        .collect()
}

/// Meta's string fields in the order they are checked, and whether each is
/// required.
const STR_FIELDS: [(&str, bool); 8] = [
    ("domain", true),
    ("category", true),
    ("action", true),
    ("severity", true),
    ("description", true),
    ("emitter", true),
    ("id", false),
    ("retention_class", false),
];
const BOOL_FIELDS: [&str; 3] = ["high_volume", "pii_in_detail", "declared_unused"];

/// The first field of a Meta object that is missing though required, or of
/// the wrong type, with the fault.
fn meta_field_fault(obj: &serde_json::Map<String, Value>) -> Option<(&'static str, &'static str)> {
    for (field, required) in STR_FIELDS {
        match obj.get(field) {
            None if required => return Some((field, "is required")),
            Some(v) if !v.is_string() => return Some((field, "must be a string")),
            _ => {}
        }
    }
    for field in BOOL_FIELDS {
        if obj.get(field).is_some_and(|v| !v.is_boolean()) {
            return Some((field, "must be a bool"));
        }
    }
    if obj
        .get("detail_passthrough_keys")
        .is_some_and(|v| !v.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
    {
        return Some(("detail_passthrough_keys", "must be a list of strings"));
    }
    None
}

fn json_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// A note about a code the registry accepted but changed.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code:    String,
    pub message: String,
}

/// A warning for each code whose `pii_in_detail` forces a retention class
/// other than `short` to `short`, in key order.
fn pii_warnings(codes: &[(String, Meta)]) -> Vec<Warning> {
    let mut out: Vec<Warning> = codes
        .iter()
        .filter(|(_, m)| m.pii_in_detail && m.retention_class != "short")
        .map(|(code, m)| Warning {
            code:    code.clone(),
            message: format!(
                "fasten: code {code} has pii_in_detail=True; retention_class forced to SHORT (was {}).",
                m.retention_class.to_uppercase()
            ),
        })
        .collect();
    out.sort_by(|a, b| a.code.cmp(&b.code));
    out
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

/// The source a register call tags its codes with when it names none.
pub const REGISTER_SOURCE: &str = "register";

/// Where a registered code came from. Codes from a register call stay until
/// [`CodeRegistry::clear`]; codes from catalog documents are replaced by
/// [`CodeRegistry::reload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A register call, with the source it was tagged with.
    Register(String),
    /// A catalog document, by its source path.
    Doc(String),
}

/// "already ..." for a code held under `origin`, as duplicate messages
/// give it.
fn already(origin: &Origin) -> String {
    match origin {
        Origin::Register(s) if s == REGISTER_SOURCE => "already registered programmatically".to_owned(),
        Origin::Register(s) | Origin::Doc(s) => format!("already loaded from {s}"),
    }
}

/// What a register, load or reload stored: the codes as stored, the
/// warnings, and the codes it dropped (a reload's codes no longer in any
/// document, or a document's codes no longer in it).
#[derive(Debug, Default, Serialize)]
pub struct Outcome {
    pub codes:    BTreeMap<String, Meta>,
    pub warnings: Vec<Warning>,
    pub removed:  Vec<String>,
}

/// `v` with every YAML merge key expanded, as YAML 1.1 has it: a `"<<"`
/// member holds a mapping or a list of mappings whose members the mapping
/// takes where it has no member of that name, earlier mappings in a list
/// winning over later ones. A merged mapping's own merge keys expand first.
/// `at` names `v` in error messages.
fn expand_merges(source: &str, at: &str, v: Value) -> Result<Value, Error> {
    let child = |key: &str| if at.is_empty() { key.to_owned() } else { format!("{at}.{key}") };
    match v {
        Value::Array(items) => Ok(Value::Array(
            items
                .into_iter()
                .enumerate()
                .map(|(i, item)| expand_merges(source, &child(&i.to_string()), item))
                .collect::<Result<_, _>>()?,
        )),
        Value::Object(mut obj) => {
            let merged = obj.remove("<<");
            let mut out = serde_json::Map::with_capacity(obj.len());
            for (key, value) in obj {
                let value = expand_merges(source, &child(&key), value)?;
                out.insert(key, value);
            }
            let from = match merged {
                None => Vec::new(),
                Some(Value::Object(m)) => vec![Value::Object(m)],
                Some(Value::Array(list)) if list.iter().all(Value::is_object) => list,
                Some(other) => {
                    let place = if at.is_empty() { "top-level" } else { at };
                    let got = match &other {
                        Value::Array(list) => {
                            let item = list.iter().find(|v| !v.is_object()).map_or("null", json_type);
                            format!("a list with a {item} item")
                        }
                        v => json_type(v).to_owned(),
                    };
                    return Err(Error::CatalogDoc(format!(
                        "{source}: {place}: merge key '<<' must be a mapping or a list of mappings, got {got}"
                    )));
                }
            };
            for m in from {
                if let Value::Object(m) = expand_merges(source, &child("<<"), m)? {
                    for (key, value) in m {
                        out.entry(key).or_insert(value);
                    }
                }
            }
            Ok(Value::Object(out))
        }
        other => Ok(other),
    }
}

/// A mapping key seen twice while reading a document: the keys leading to
/// the mapping, and the key.
struct Repeated {
    path: Vec<String>,
    key:  String,
}

/// Reads a JSON value as `serde_json` does, but records the first mapping
/// that names a key twice instead of keeping its last value.
struct NoRepeats<'a> {
    path:     Vec<String>,
    repeated: &'a std::cell::RefCell<Option<Repeated>>,
}

impl NoRepeats<'_> {
    fn child(&self, key: String) -> Self {
        let mut path = self.path.clone();
        path.push(key);
        NoRepeats { path, repeated: self.repeated }
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for NoRepeats<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for NoRepeats<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> { Ok(Value::Bool(v)) }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> { Ok(Value::from(v)) }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> { Ok(Value::from(v)) }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> { Ok(Value::from(v)) }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> { Ok(Value::String(v.to_owned())) }
    fn visit_string<E>(self, v: String) -> Result<Value, E> { Ok(Value::String(v)) }
    fn visit_unit<E>(self) -> Result<Value, E> { Ok(Value::Null) }
    fn visit_none<E>(self) -> Result<Value, E> { Ok(Value::Null) }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self.child(items.len().to_string()))? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut obj = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(self.child(key.clone()))?;
            if obj.contains_key(&key) {
                *self.repeated.borrow_mut() = Some(Repeated { path: self.path.clone(), key });
                return Err(serde::de::Error::custom("a key appears twice"));
            }
            obj.insert(key, value);
        }
        Ok(Value::Object(obj))
    }
}

/// `text` as JSON, or the first mapping in it that names a key twice.
fn read_no_repeats(text: &str) -> Result<Value, Result<Repeated, Error>> {
    use serde::de::DeserializeSeed;
    let repeated = std::cell::RefCell::new(None);
    let mut de = serde_json::Deserializer::from_str(text);
    let read = NoRepeats { path: Vec::new(), repeated: &repeated }
        .deserialize(&mut de)
        .and_then(|v| de.end().map(|()| v));
    read.map_err(|e| repeated.into_inner().ok_or_else(|| Error::from(e)))
}

fn repeated_key(source: &str, path: &[String], key: &str) -> Error {
    let place = if path.is_empty() { "top-level".to_owned() } else { path.join(".") };
    let what = if path == ["codes"] { "code" } else { "key" };
    Error::CatalogDoc(format!("{source}: {place}: {what} '{key}' appears twice"))
}

/// A catalog document's JSON text as the value [`Registry::load_doc`]
/// takes. A mapping that names a key twice, which a JSON object read would
/// keep only the last of, is `Error::CatalogDoc` naming the key and where it
/// is, as `x.codes.yaml: codes: code 'X_A' appears twice`.
pub fn read_doc(source: &str, text: &str) -> Result<Value, Error> {
    read_no_repeats(text).map_err(|r| match r {
        Ok(Repeated { path, key }) => repeated_key(source, &path, &key),
        Err(e) => e,
    })
}

/// `fasten_catalog_reload`'s JSON text, `[{"source": ..., "doc": ...}]`, as
/// the `(source, document)` pairs [`Registry::reload`] takes, each document
/// read as [`read_doc`] reads it.
pub fn read_reload_docs(text: &str) -> Result<Vec<(String, Value)>, Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Doc {
        source: String,
        doc:    Value,
    }
    let docs: Vec<Doc> = serde_json::from_str(text)?;
    if let Err(Ok(Repeated { path, key })) = read_no_repeats(text) {
        let doc = path.first().and_then(|i| i.parse::<usize>().ok()).and_then(|i| docs.get(i));
        return Err(match (doc, path.get(1).map(String::as_str)) {
            (Some(d), Some("doc")) => repeated_key(&d.source, &path[2..], &key),
            _ => repeated_key("reload", &path, &key),
        });
    }
    Ok(docs.into_iter().map(|d| (d.source, d.doc)).collect())
}

/// A catalog document: a JSON object, as an SDK parses a codes yaml file.
/// YAML merge keys (`"<<"`) are expanded at every level first (see
/// [`expand_merges`]), so a member a merge supplies counts once.
///
/// - `domain`: required, a non-empty string
/// - `emitter`: optional string, the default for each entry (default `""`)
/// - `codes`: optional object of code key to entry (default `{}`)
///
/// A null `codes` or entry is `{}`, and a null field is taken as absent, as
/// yaml gives `KEY:` with nothing after it. An entry is an object; absent
/// fields take `domain` and `emitter` from the file, `category`, `action`
/// and `description` `""`, `severity` `"info"`, `retention_class`
/// `"medium"`, the bools `false` and `detail_passthrough_keys` `[]`. `id` is always the key. The codes are
/// then checked as [`check_codes`] checks them for the file's domain.
fn parse_doc(source: &str, doc: &Value) -> Result<(BTreeMap<String, Meta>, Vec<Warning>), Error> {
    let doc = &expand_merges(source, "", doc.clone())?;
    let empty = serde_json::Map::new();
    let doc = match doc {
        Value::Null => &empty,
        Value::Object(o) => o,
        _ => return Err(Error::CatalogDoc(format!("{source}: top-level must be a mapping"))),
    };
    let domain = match doc.get("domain") {
        Some(Value::String(d)) if !d.is_empty() => d.as_str(),
        _ => return Err(Error::CatalogDoc(format!("{source}: top-level 'domain' is required (string)"))),
    };
    let emitter = match doc.get("emitter") {
        None | Some(Value::Null) => "",
        Some(Value::String(e)) => e.as_str(),
        Some(_) => return Err(Error::CatalogDoc(format!("{source}: top-level 'emitter' must be a string"))),
    };
    let codes = match doc.get("codes") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(c)) => c,
        Some(_) => return Err(Error::CatalogDoc(format!("{source}: 'codes' must be a mapping"))),
    };
    let mut entries = Vec::with_capacity(codes.len());
    for (code, raw) in codes {
        let mut entry = match raw {
            Value::Null => serde_json::Map::new(),
            Value::Object(raw) => raw.clone(),
            _ => {
                return Err(Error::CatalogDoc(format!("{source}:{code}: entry must be a mapping, got {}", json_type(raw))));
            }
        };
        let defaults: [(&str, Value); 11] = [
            ("domain", domain.into()),
            ("category", "".into()),
            ("action", "".into()),
            ("severity", "info".into()),
            ("description", "".into()),
            ("emitter", emitter.into()),
            ("retention_class", "medium".into()),
            ("high_volume", false.into()),
            ("pii_in_detail", false.into()),
            ("declared_unused", false.into()),
            ("detail_passthrough_keys", Value::Array(Vec::new())),
        ];
        for (field, value) in defaults {
            if entry.get(field).is_none_or(Value::is_null) {
                entry.insert(field.to_owned(), value);
            }
        }
        entry.insert("id".to_owned(), code.as_str().into());
        if let Some((field, fault)) = meta_field_fault(&entry) {
            return Err(Error::CatalogDoc(format!("{source}:{code}: {field} {fault}")));
        }
        entries.push((code.clone(), serde_json::from_value::<Meta>(Value::Object(entry))?));
    }
    let warnings = pii_warnings(&entries);
    let checked = check_codes(domain, entries).map_err(|e| Error::InSource(source.to_owned(), Box::new(e)))?;
    Ok((checked, warnings))
}

pub struct CodeRegistry {
    store:   HashMap<String, Meta>,
    origins: HashMap<String, Origin>,
}

impl CodeRegistry {
    pub fn new() -> Self {
        Self { store: HashMap::new(), origins: HashMap::new() }
    }

    /// [`check_codes`], and a key already in this registry is
    /// `Error::DuplicateCode` (held by a plain register call) or
    /// `Error::DuplicateFrom` (held by a document or a register call tagged
    /// with another source): the codes as [`CodeRegistry::register`] would
    /// store them, or the error it would return. Nothing is registered.
    pub fn validate(
        &self,
        domain: &str,
        codes: impl IntoIterator<Item = (String, Meta)>,
    ) -> Result<BTreeMap<String, Meta>, Error> {
        let codes = check_codes(domain, codes)?;
        if let Some(name) = codes.keys().find(|name| self.store.contains_key(*name)) {
            return Err(match self.origins.get(name) {
                Some(Origin::Register(s) | Origin::Doc(s)) if s != REGISTER_SOURCE => {
                    Error::DuplicateFrom(name.clone(), s.clone())
                }
                _ => Error::DuplicateCode(name.clone()),
            });
        }
        Ok(codes)
    }

    /// Register a batch of codes for `domain`, checked as
    /// [`CodeRegistry::validate`] checks them. A batch with any code refused
    /// registers none.
    pub fn register(&mut self, domain: &str, codes: impl IntoIterator<Item = (String, Meta)>) -> Result<(), Error> {
        self.register_from(domain, codes, REGISTER_SOURCE).map(|_| ())
    }

    /// [`CodeRegistry::register`], tagging the codes with `source` for the
    /// duplicate messages of later calls, and returning the codes as stored
    /// with a warning for each code whose `pii_in_detail` forced its
    /// retention class to `short`.
    pub fn register_from(
        &mut self,
        domain: &str,
        codes: impl IntoIterator<Item = (String, Meta)>,
        source: &str,
    ) -> Result<Outcome, Error> {
        let given: Vec<(String, Meta)> = codes.into_iter().collect();
        let warnings = pii_warnings(&given);
        let codes = self.validate(domain, given)?;
        for (name, meta) in &codes {
            self.store.insert(name.clone(), meta.clone());
            self.origins.insert(name.clone(), Origin::Register(source.to_owned()));
        }
        Ok(Outcome { codes, warnings, removed: Vec::new() })
    }

    /// Load one catalog document (see [`parse_doc`] for its format) under
    /// `source`, its path. A code another document or a register call holds
    /// is `Error::CatalogDuplicate`. Loading a source again replaces the
    /// codes it gave before. Nothing changes on error.
    pub fn load_doc(&mut self, source: &str, doc: &Value) -> Result<Outcome, Error> {
        let (codes, warnings) = parse_doc(source, doc)?;
        for code in codes.keys() {
            match self.origins.get(code) {
                Some(Origin::Doc(p)) if p == source => {}
                Some(origin) => {
                    return Err(Error::CatalogDuplicate(format!("{source}:{code}: duplicate code ({})", already(origin))));
                }
                None => {}
            }
        }
        let removed: Vec<String> = self.doc_codes(Some(source)).filter(|c| !codes.contains_key(c)).collect();
        self.drop_codes(&removed);
        self.insert_doc(source, &codes);
        Ok(Outcome { codes, warnings, removed: sorted(removed) })
    }

    /// Replace every code loaded from documents with the codes of `docs`,
    /// `(source, document)` pairs, in one step. A code in two documents, held
    /// by a register call, or loaded before from another document, is
    /// `Error::CatalogDuplicate`; a source given
    /// twice is `Error::CatalogDoc`. Codes from register calls are kept;
    /// document codes in none of `docs` are dropped. On error the registry
    /// is left as it was.
    pub fn reload(&mut self, docs: &[(String, Value)]) -> Result<Outcome, Error> {
        let mut fresh: BTreeMap<String, (Meta, &str)> = BTreeMap::new();
        let mut warnings = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (source, doc) in docs {
            if !seen.insert(source.as_str()) {
                return Err(Error::CatalogDoc(format!("reload: source {source:?} is given twice")));
            }
            let (codes, doc_warnings) = parse_doc(source, doc)?;
            for (code, meta) in codes {
                if let Some((_, other)) = fresh.get(&code) {
                    return Err(Error::CatalogDuplicate(format!("{source}:{code}: duplicate code (already declared in {other})")));
                }
                match self.origins.get(&code) {
                    Some(Origin::Doc(p)) if p == source => {}
                    Some(origin) => {
                        return Err(Error::CatalogDuplicate(format!("{source}:{code}: duplicate code ({})", already(origin))));
                    }
                    None => {}
                }
                fresh.insert(code, (meta, source.as_str()));
            }
            warnings.extend(doc_warnings);
        }
        let old: Vec<String> = self.doc_codes(None).collect();
        let removed = old.iter().filter(|c| !fresh.contains_key(*c)).cloned().collect();
        self.drop_codes(&old);
        let mut codes = BTreeMap::new();
        for (code, (meta, source)) in fresh {
            self.store.insert(code.clone(), meta.clone());
            self.origins.insert(code.clone(), Origin::Doc(source.to_owned()));
            codes.insert(code, meta);
        }
        Ok(Outcome { codes, warnings, removed: sorted(removed) })
    }

    /// Codes loaded from documents: from `source` only, or from any.
    fn doc_codes<'a>(&'a self, source: Option<&'a str>) -> impl Iterator<Item = String> + 'a {
        self.origins.iter().filter_map(move |(code, origin)| match origin {
            Origin::Doc(p) if source.is_none_or(|s| s == p) => Some(code.clone()),
            _ => None,
        })
    }

    fn drop_codes(&mut self, codes: &[String]) {
        for code in codes {
            self.store.remove(code);
            self.origins.remove(code);
        }
    }

    fn insert_doc(&mut self, source: &str, codes: &BTreeMap<String, Meta>) {
        for (code, meta) in codes {
            self.store.insert(code.clone(), meta.clone());
            self.origins.insert(code.clone(), Origin::Doc(source.to_owned()));
        }
    }

    pub fn meta_of(&self, code: &str) -> Option<&Meta> {
        self.store.get(code)
    }

    pub fn origin_of(&self, code: &str) -> Option<&Origin> {
        self.origins.get(code)
    }

    /// Codes whose rows may carry personal data in `detail`: those with
    /// `pii_in_detail` or retention class `short`, sorted. The PII
    /// retention purger clears their `detail` first.
    pub fn pii_codes(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .store
            .iter()
            .filter(|(_, m)| m.pii_in_detail || m.retention_class == "short")
            .map(|(code, _)| code.clone())
            .collect();
        out.sort_unstable();
        out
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
        self.origins.clear();
    }
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort_unstable();
    v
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
    fn parse_codes_refuses_a_repeated_field_in_one_meta() {
        let err = parse_codes(
            r#"{"USER_X":{"domain":"user","category":"c","action":"a","severity":"info","severity":"error","description":"d","emitter":"e"}}"#,
        );
        assert!(matches!(&err, Err(Error::Json(e)) if e.to_string().contains("duplicate field `severity`")), "{err:?}");
        let err = parse_codes(r#"{"USER_X":[1,{"a":1}],"USER_Y":true,"USER_Z":null}"#);
        assert!(matches!(&err, Err(Error::MetaField(k, m)) if k == "USER_X" && m == "Meta must be an object, got array"), "{err:?}");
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
