//! Key-pattern and value-shape redaction (see spec/redact-conformance):
//!   1. Object keys matching `REDACT_PATTERNS` get the replacement token.
//!   2. String values matching a known secret shape get a typed token.
//!   3. With `check_numbers` on (off by default), numbers with no
//!      fractional part whose digits form a card number get `***CC***`.
//!
//! `REDACTOR` is the default instance used by the C ABI. `Redactor::new`
//! builds one with extra keys, a custom replacement and extra value patterns.
//!
//! [`Redactor::redact_json`] works on JSON text and keeps every number token
//! and string it does not redact as written, an integer past 64 bits, `75.0`,
//! `-0` and an unpaired surrogate included. [`Redactor::redact_value`] works
//! on a `serde_json::Value` for callers that hold one.

use regex::Regex;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::num::NonZeroU64;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use crate::chain::{plain_json, Json, JsonString};
use crate::error::Error;

// Keep in sync with x-fasten-redact.patterns in spec/row-schema.json.

pub const DEFAULT_REPLACEMENT: &str = "***";

static REDACT_PATTERNS: &[&str] = &[
    r"api[_-]?key",
    r"password",
    r"passwd",
    r"token",
    r"secret",
    r"authorization",
    r"bearer",
    r"m2m[_-]?key",
    r"cert[_-]?private",
    r"private[_-]?key",
    r"access[_-]?key",
    r"session[_-]?id",
    r"cookie",
    r"credential",
    // After a separator and at the end: db_pwd, not PWD or OLDPWD.
    r"[_-]pwd$",
    r"passphrase",
    r"dsn$",
];

#[allow(clippy::expect_used)]
fn build_key_re(extra: &[&str]) -> Regex {
    let mut parts: Vec<&str> = REDACT_PATTERNS.to_vec();
    parts.extend_from_slice(extra);
    let combined = parts.join("|");
    Regex::new(&format!("(?i)({combined})")).expect("key pattern is valid regex")
}

// A run of digit groups split by whitespace (the Unicode White_Space set,
// written out so JS and Swift can match it exactly) or dashes. [0-9], not
// \d: \d matches every Unicode digit, and luhn_valid takes ASCII digits only.
#[allow(clippy::expect_used)]
static DIGIT_RUN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"[0-9]+(?:[\t\n\x0B\x0C\r \x{85}\x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\-]+[0-9]+)*",
    )
    .expect("digit run regex is valid")
});

fn is_group_sep(c: char) -> bool {
    matches!(c,
        '\t' | '\n' | '\x0B' | '\x0C' | '\r' | ' ' | '\u{85}' | '\u{A0}' | '\u{1680}'
        | '\u{2000}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}'
        | '\u{3000}' | '-')
}

/// Whether the card number `digits` starts like one: 3 (Amex, Diners,
/// JCB), 4 (Visa), 5 (Mastercard, Maestro), 6 (Discover, Maestro and
/// others), 2200-2205 (Mir), 2221-2720 (Mastercard), 8100-8299 (India),
/// 8600 (Uzcard), 9704 (Napas), 9792 (Troy), 9860 (Humo), 1946, or 1 with
/// 15 digits (UATP). Other years (19xx, 20xx) and counters do not.
fn card_prefix(digits: &str) -> bool {
    let p = digits.get(..4).and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
    match digits.as_bytes().first() {
        Some(b'3' | b'4' | b'5' | b'6') => true,
        Some(b'1') => digits.len() == 15 || p == 1946,
        Some(b'2') => (2200..=2205).contains(&p) || (2221..=2720).contains(&p),
        Some(b'8') => (8100..=8299).contains(&p) || p == 8600,
        Some(b'9') => matches!(p, 9704 | 9792 | 9860),
        _ => false,
    }
}

// Card number layouts printed in groups: 4-4-4-4 with an optional short
// tail, and the 4-6-5 / 4-6-4 layouts. An unbroken group of 13 to 19 digits
// is checked as well.
const CARD_LAYOUTS: &[&[usize]] = &[
    &[4, 4, 4, 4],
    &[4, 4, 4, 4, 1],
    &[4, 4, 4, 4, 2],
    &[4, 4, 4, 4, 3],
    &[4, 6, 5],
    &[4, 6, 4],
];

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whether the digit run starting at `start` is the fraction of a decimal
/// ("7.6", read from the 6).
fn point_before(bytes: &[u8], start: usize) -> bool {
    start >= 2 && bytes[start - 1] == b'.' && bytes[start - 2].is_ascii_digit()
}

/// Whether `s` holds a card number: a group of 13 to 19 digits, or groups in
/// a card layout, that start with a card prefix and pass the Luhn check.
/// Digits joined to a letter or `_` are part of an id, and the unbroken
/// digits after a decimal point are a fraction; both are skipped. A
/// layout is tried only where it starts or ends its run of digit groups,
/// so a long list of 4-digit values is not read as cards in its middle.
fn has_card(s: &str) -> bool {
    let bytes = s.as_bytes();
    for run in DIGIT_RUN_RE.find_iter(s) {
        let groups: Vec<&str> =
            run.as_str().split(is_group_sep).filter(|g| !g.is_empty()).collect();
        let open_start = run.start() == 0 || !is_word_byte(bytes[run.start() - 1]);
        // A fraction is one unbroken group, so after a point only layouts are tried.
        let fraction = point_before(bytes, run.start());
        let open_end = run.end() == bytes.len() || !is_word_byte(bytes[run.end()]);
        for i in 0..groups.len() {
            if i == 0 && !open_start {
                continue;
            }
            let fits_end = |end: usize| end < groups.len() || open_end;
            if (13..=19).contains(&groups[i].len())
                && !(i == 0 && fraction)
                && fits_end(i + 1)
                && card_prefix(groups[i])
                && luhn_valid(groups[i])
            {
                return true;
            }
            for layout in CARD_LAYOUTS {
                let end = i + layout.len();
                if end > groups.len() || !fits_end(end) || (i > 0 && end < groups.len()) {
                    continue;
                }
                if groups[i..end].iter().zip(layout.iter()).all(|(g, &n)| g.len() == n) {
                    let digits = groups[i..end].concat();
                    if card_prefix(&digits) && luhn_valid(&digits) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

// An Authorization header value. Bearer: a credential of 16 or more
// characters that holds a digit or one of + / =, so a sentence that starts
// "Bearer" is not one. Basic: base64 that decodes to UTF-8 text with no
// control characters and a ":" (user:password).
#[allow(clippy::expect_used)]
static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^A-Za-z0-9_])Bearer[ \t]+([A-Za-z0-9._~+/=\-]{16,})")
        .expect("bearer regex is valid")
});
#[allow(clippy::expect_used)]
static BASIC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^A-Za-z0-9_])Basic[ \t]+([A-Za-z0-9+/]+={0,2})").expect("basic regex is valid")
});

fn has_auth_header(s: &str) -> bool {
    let token = |c: regex::Captures<'_>| c.get(1).map(|m| m.as_str().to_owned());
    BEARER_RE
        .captures_iter(s)
        .filter_map(token)
        .any(|t| t.bytes().any(|b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'=')))
        || BASIC_RE.captures_iter(s).filter_map(token).any(|t| is_basic_credential(&t))
}

/// Whether `token` is base64 for `user:password`: its length is a multiple
/// of four, and it decodes to valid UTF-8 with no control characters (C0,
/// DEL or C1) and a ":". With an empty user name (":token", as some access
/// tokens are sent) the password needs 16 or more characters.
fn is_basic_credential(token: &str) -> bool {
    if token.is_empty() || !token.len().is_multiple_of(4) {
        return false;
    }
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut decoded = Vec::with_capacity(token.len() / 4 * 3);
    for b in token.trim_end_matches('=').bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return false,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    let Ok(text) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let user_or_long_password = match text.find(':') {
        Some(0) => text[1..].chars().count() >= 16,
        Some(_) => true,
        None => false,
    };
    user_or_long_password && !text.chars().any(char::is_control)
}

struct Vp {
    re:   &'static str,
    repl: &'static str,
}

static VALUE_SPECS: &[Vp] = &[
    // JWT: three base64url segments starting with eyJ (standard header + payload)
    Vp { re: r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", repl: "***JWT***" },
    // PEM private key block header, encrypted or not
    Vp { re: r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |)PRIVATE KEY-----", repl: "***PRIVATE_KEY***" },
    // AWS access key (permanent AKIA or short-lived ASIA)
    Vp { re: r"(?:AKIA|ASIA)[A-Z0-9]{16}", repl: "***AWS_KEY***" },
    // GitHub personal / OAuth / actions token
    Vp { re: r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}", repl: "***GH_TOKEN***" },
    // Stripe live secret key
    Vp { re: r"sk_live_[A-Za-z0-9]{24,}", repl: "***STRIPE_KEY***" },
    // OpenAI API key (sk-... legacy and sk-proj-... org format), not part
    // of a longer word such as task-<uuid>; a percent-encoded character
    // before it (%3D, %20) counts as a boundary
    Vp {
        re:   r"(?:^|[^A-Za-z0-9_]|%[0-9A-Fa-f]{2})sk-(?:proj-)?[A-Za-z0-9_\-]{32,}",
        repl: "***OPENAI_KEY***",
    },
    // GitHub fine-grained personal access token
    Vp { re: r"github_pat_[A-Za-z0-9_]{22,}", repl: "***GH_TOKEN***" },
    // Slack token
    Vp { re: r"xox[abposr]-[A-Za-z0-9\-]{10,}", repl: "***SLACK_TOKEN***" },
    // Credentials in a URL: scheme://user:password@, user may be empty
    Vp { re: r"[A-Za-z0-9+.\-]+://[^\t\n\x0B\x0C\r /:@?#]*:[^\t\n\x0B\x0C\r /@?#]+@", repl: "***URL_CREDENTIALS***" },
];

struct CompiledVp {
    re:   Regex,
    repl: &'static str,
}

#[allow(clippy::expect_used)]
static VALUE_PATTERNS: LazyLock<Vec<CompiledVp>> = LazyLock::new(|| {
    VALUE_SPECS
        .iter()
        .map(|vp| CompiledVp {
            re:   Regex::new(vp.re).expect("value pattern is valid"),
            repl: vp.repl,
        })
        .collect()
});

fn luhn_valid(digits: &str) -> bool {
    let bytes = digits.as_bytes();
    let len = bytes.len();
    let mut total: u32 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let mut n = u32::from(b - b'0');
        if (len - 1 - i) % 2 == 1 {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        total += n;
    }
    total.is_multiple_of(10)
}

/// The integer digits of a number with no fractional part: an integer, or
/// a finite float below 1e19 in magnitude such as `4111111111111111.0`.
fn whole_number_digits(n: &serde_json::Number) -> Option<String> {
    if n.is_u64() || n.is_i64() {
        return Some(n.to_string());
    }
    let f = n.as_f64()?;
    (f.is_finite() && f.fract() == 0.0 && f.abs() < 1e19).then(|| format!("{f:.0}"))
}

/// [`whole_number_digits`] for a number token, read as `serde_json` reads it:
/// a token that fits a u64 or an i64 is an integer, any other a float.
fn whole_token_digits(tok: &str) -> Option<String> {
    if tok.parse::<u64>().is_ok() || tok.parse::<i64>().is_ok() {
        return Some(tok.to_owned());
    }
    let f = tok.parse::<f64>().ok()?;
    (f.is_finite() && f.fract() == 0.0 && f.abs() < 1e19).then(|| format!("{f:.0}"))
}

/// The text of `s`, an unpaired surrogate as U+FFFD, which no key pattern or
/// value shape matches.
fn text_of(s: &JsonString) -> Cow<'_, str> {
    s.as_str().map_or_else(|| Cow::Owned(s.to_string_lossy()), Cow::Borrowed)
}

pub struct Redactor {
    key_re:      Regex,
    replacement: String,
    /// Custom value patterns appended after the built-in defaults.
    custom_vp:   Vec<(Regex, String)>,
    /// Whether numbers are checked against the card rule.
    check_numbers: bool,
}

impl Default for Redactor {
    fn default() -> Self {
        Self {
            key_re:      build_key_re(&[]),
            replacement: DEFAULT_REPLACEMENT.to_owned(),
            custom_vp:   vec![],
            check_numbers: false,
        }
    }
}

impl Redactor {
    /// `extra_keys`: plain strings, not regexes; they are escaped.
    /// `replacement`: defaults to `"***"` when empty.
    #[must_use]
    pub fn new(extra_keys: &[&str], replacement: &str) -> Self {
        let escaped: Vec<String> = extra_keys.iter().map(|k| regex::escape(k)).collect();
        let extra_refs: Vec<&str> = escaped.iter().map(String::as_str).collect();
        Self {
            key_re:      build_key_re(&extra_refs),
            replacement: if replacement.is_empty() {
                DEFAULT_REPLACEMENT.to_owned()
            } else {
                replacement.to_owned()
            },
            custom_vp:   vec![],
            check_numbers: false,
        }
    }

    /// Checks numbers with no fractional part (integers and whole-number
    /// floats) against the card rule when `on`. Off by default.
    #[must_use]
    pub fn with_check_numbers(mut self, on: bool) -> Self {
        self.check_numbers = on;
        self
    }

    /// Adds `(pattern, replacement_token)` pairs, checked after the built-in
    /// value shapes; first match wins. The patterns come from the host, so a
    /// bad one is an error for the caller, not a panic.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPattern` if a pattern is not a valid regex.
    pub fn with_value_patterns(mut self, patterns: &[(&str, &str)]) -> Result<Self, Error> {
        for (pat, repl) in patterns {
            let re = Regex::new(pat).map_err(|e| Error::InvalidPattern((*pat).to_owned(), e.to_string()))?;
            self.custom_vp.push((re, (*repl).to_owned()));
        }
        Ok(self)
    }

    fn check_value(&self, s: &str) -> Option<String> {
        // The Luhn check keeps order numbers and similar ids from matching.
        if has_card(s) {
            return Some("***CC***".to_owned());
        }
        for vp in VALUE_PATTERNS.iter() {
            if vp.re.is_match(s) {
                return Some(vp.repl.to_owned());
            }
        }
        if has_auth_header(s) {
            return Some("***AUTH_HEADER***".to_owned());
        }
        for (re, repl) in &self.custom_vp {
            if re.is_match(s) {
                return Some(repl.clone());
            }
        }
        None
    }

    pub fn redact_value(&self, value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    if self.key_re.is_match(k) {
                        out.insert(k.clone(), Value::String(self.replacement.clone()));
                    } else {
                        out.insert(k.clone(), self.redact_value(v));
                    }
                }
                Value::Object(out)
            }
            Value::Array(arr) => {
                Value::Array(arr.iter().map(|v| self.redact_value(v)).collect())
            }
            Value::String(s) => self
                .check_value(s)
                .map_or_else(|| value.clone(), Value::String),
            // Only the card rule applies to numbers, and only when enabled.
            Value::Number(n)
                if self.check_numbers && whole_number_digits(n).is_some_and(|d| has_card(&d)) =>
            {
                Value::String("***CC***".to_owned())
            }
            _ => value.clone(),
        }
    }

    /// [`Redactor::redact_value`] for a [`Json`] value: what is not redacted
    /// is kept as it is held.
    pub fn redact_tokens(&self, value: &Json) -> Json {
        match value {
            Json::Object(map) => Json::Object(
                map.iter()
                    .map(|(k, v)| {
                        let out = if self.key_re.is_match(&text_of(k)) {
                            Json::String(self.replacement.as_str().into())
                        } else {
                            self.redact_tokens(v)
                        };
                        (k.clone(), out)
                    })
                    .collect(),
            ),
            Json::Array(items) => Json::Array(items.iter().map(|v| self.redact_tokens(v)).collect()),
            Json::String(s) => self
                .check_value(&text_of(s))
                .map_or_else(|| value.clone(), |t| Json::String(t.into())),
            Json::Number(tok)
                if self.check_numbers && whole_token_digits(tok).is_some_and(|d| has_card(&d)) =>
            {
                Json::String("***CC***".into())
            }
            _ => value.clone(),
        }
    }

    /// Redact JSON text. Object keys come out sorted, with no whitespace;
    /// every number token and string not redacted is written as it was read,
    /// with non-ASCII text unescaped.
    ///
    /// # Errors
    ///
    /// `Error::BadRow` for text that is not JSON, nested deeper than 128, or
    /// holding `NaN`, `Infinity` or a number past the f64 range.
    pub fn redact_json(&self, input: &str) -> Result<String, Error> {
        self.redact_parsed(&Json::parse(input)?)
    }

    fn redact_parsed(&self, v: &Json) -> Result<String, Error> {
        if !v.is_finite() {
            return Err(Error::BadRow("NaN, Infinity or a number out of range".into()));
        }
        Ok(plain_json(&self.redact_tokens(v)))
    }
}

pub static REDACTOR: LazyLock<Redactor> = LazyLock::new(Redactor::default);

/// Extra keys, replacement, value patterns as `(pattern, replacement)`, and
/// whether numbers get the card rule: everything a `Redactor` is built from.
pub(crate) type RedactorArgs = (Vec<String>, String, Vec<(String, String)>, bool);

/// Redactors built, most recently used last. Hosts pass the same settings on
/// every emit and log line, so this skips recompiling the patterns each
/// call; a few entries cover a host that redacts with more than one set.
pub(crate) static REDACTORS: Mutex<Vec<(RedactorArgs, Arc<Redactor>)>> = Mutex::new(Vec::new());
const REDACTORS_KEPT: usize = 16;

pub(crate) fn custom_redactor(
    extra_keys: Vec<String>,
    replacement: &str,
    extra_vp: Vec<ExtraValuePattern>,
    check_numbers: bool,
) -> Result<Arc<Redactor>, Error> {
    let args: RedactorArgs = (
        extra_keys,
        replacement.to_owned(),
        extra_vp.into_iter().map(|p| (p.pattern, p.replacement)).collect(),
        check_numbers,
    );
    let mut cache = REDACTORS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(i) = cache.iter().position(|(built_from, _)| *built_from == args) {
        let hit = cache.remove(i);
        let r = hit.1.clone();
        cache.push(hit);
        return Ok(r);
    }
    let key_refs: Vec<&str> = args.0.iter().map(String::as_str).collect();
    let vp_refs: Vec<(&str, &str)> = args.2.iter().map(|(p, r)| (p.as_str(), r.as_str())).collect();
    let r = Arc::new(
        Redactor::new(&key_refs, &args.1).with_value_patterns(&vp_refs)?.with_check_numbers(args.3),
    );
    if cache.len() == REDACTORS_KEPT {
        cache.remove(0);
    }
    cache.push((args, r.clone()));
    Ok(r)
}

/// An extra value-shape pattern: a regex and the token a match becomes.
#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct ExtraValuePattern {
    pub pattern:     String,
    pub replacement: String,
}

/// The size cap when `FASTEN_MAX_DETAIL_BYTES` is unset or not a size.
pub const MAX_DETAIL_BYTES_DEFAULT: u64 = 64 * 1024;

/// The fields a sys row keeps beside the truncation marker
/// (spec/persistent-streams.md section 1.3).
pub const SYS_ENVELOPE: &[&str] =
    &["timestamp", "level", "event", "service_id", "node_id", "request_id", "logger", "tenant_id"];

/// The fields an api row keeps beside the truncation marker.
pub const API_ENVELOPE: &[&str] =
    &["timestamp", "method", "path", "status", "duration_ms", "request_id", "tenant_id"];

/// How many code points of an envelope text value are kept.
pub const ENVELOPE_TEXT_MAX: usize = 256;

/// What an envelope `event` becomes when it is over the cap on its own or
/// is not a scalar.
pub const ENVELOPE_EVENT_TRUNCATED: &str = "<truncated>";

/// `FASTEN_MAX_DETAIL_BYTES` read from `raw`: surrounding whitespace
/// trimmed, an optional `+`, then ASCII digits for a value in
/// 1..=`u64::MAX`. Anything else, unset or not UTF-8 included, is
/// [`MAX_DETAIL_BYTES_DEFAULT`], so there is always a cap and a bad value
/// never fails a redaction.
pub fn max_detail_bytes_from(raw: Option<&OsStr>) -> u64 {
    size_from(raw).unwrap_or(MAX_DETAIL_BYTES_DEFAULT)
}

fn size_from(raw: Option<&OsStr>) -> Option<u64> {
    raw.and_then(OsStr::to_str)
        .map(str::trim)
        .map(|s| s.strip_prefix('+').unwrap_or(s))
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
}

/// The byte cap on an SDK's in-memory sys or api ring when
/// `FASTEN_RING_MAX_BYTES` is unset or not a size.
pub const RING_MAX_BYTES_DEFAULT: u64 = 64 * 1024 * 1024;

/// `FASTEN_RING_MAX_BYTES` read from `raw` as [`max_detail_bytes_from`]
/// reads its variable, with [`RING_MAX_BYTES_DEFAULT`] for anything else.
pub fn ring_max_bytes_from(raw: Option<&OsStr>) -> u64 {
    size_from(raw).unwrap_or(RING_MAX_BYTES_DEFAULT)
}

/// `FASTEN_RING_MAX_BYTES` from the environment, as
/// [`ring_max_bytes_from`] reads it.
pub fn ring_max_bytes_from_env() -> u64 {
    ring_max_bytes_from(std::env::var_os("FASTEN_RING_MAX_BYTES").as_deref())
}

/// `FASTEN_MAX_DETAIL_BYTES` from the environment, as
/// [`max_detail_bytes_from`] reads it.
pub fn max_detail_bytes_from_env() -> u64 {
    max_detail_bytes_from(std::env::var_os("FASTEN_MAX_DETAIL_BYTES").as_deref())
}

/// The `max_bytes` option: a size, or `"env"` for `FASTEN_MAX_DETAIL_BYTES`
/// read at each call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaxBytes {
    Bytes(NonZeroU64),
    Env,
}

impl MaxBytes {
    /// The cap in bytes.
    pub fn get(self) -> u64 {
        match self {
            MaxBytes::Bytes(n) => n.get(),
            MaxBytes::Env => max_detail_bytes_from_env(),
        }
    }
}

impl<'de> Deserialize<'de> for MaxBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Bytes(NonZeroU64),
            Name(String),
        }
        match Raw::deserialize(d) {
            Ok(Raw::Bytes(n)) => Ok(MaxBytes::Bytes(n)),
            Ok(Raw::Name(s)) if s == "env" => Ok(MaxBytes::Env),
            _ => Err(D::Error::custom("max_bytes must be an integer of 1 or more, or \"env\"")),
        }
    }
}

impl Serialize for MaxBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            MaxBytes::Bytes(n) => s.serialize_u64(n.get()),
            MaxBytes::Env => s.serialize_str("env"),
        }
    }
}

/// The `envelope` option: a list of field names, or `"sys"` or `"api"` for
/// [`SYS_ENVELOPE`] or [`API_ENVELOPE`].
fn envelope_keys<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Keys(Vec<String>),
        Name(String),
    }
    let named = |keys: &[&str]| Ok(Some(keys.iter().map(|k| (*k).to_owned()).collect()));
    match Raw::deserialize(d) {
        Ok(Raw::Keys(keys)) => Ok(Some(keys)),
        Ok(Raw::Name(s)) if s == "sys" => named(SYS_ENVELOPE),
        Ok(Raw::Name(s)) if s == "api" => named(API_ENVELOPE),
        _ => Err(D::Error::custom("envelope must be an array of field names, \"sys\" or \"api\"")),
    }
}

/// The options of `fasten_redact_opts`; every field is optional.
#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct RedactOptions {
    pub extra_keys:           Vec<String>,
    pub replacement:          String,
    pub extra_value_patterns: Vec<ExtraValuePattern>,
    pub check_numbers:        bool,
    pub max_bytes:            Option<MaxBytes>,
    pub unredactable_marker:  bool,
    /// Parse the input as a row's detail, one level down inside its row, so
    /// a detail this redacts is one a row holds and stores.
    pub detail:               bool,
    /// For a sys or api row over `max_bytes` or that cannot be redacted: the
    /// fields put back beside its marker (spec/persistent-streams.md
    /// section 1.3).
    #[serde(deserialize_with = "envelope_keys")]
    pub envelope:             Option<Vec<String>>,
}

/// Which marker, if any, a redaction gave in place of its input.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    None = 0,
    Truncated = 1,
    Unredactable = 2,
}

/// What an input over `max_bytes` becomes, in the SDKs' shape and field
/// order: the marker object for an object, its summary string for any other
/// value. It holds nothing of the input but its size.
fn truncated_marker(size: u64, cap: u64, object: bool) -> String {
    let summary = format!("<truncated {size} bytes; cap {cap}>");
    if object {
        format!(
            r#"{{"_truncated":true,"_truncated_bytes":{size},"_max_detail_bytes":{cap},"_summary":"{summary}"}}"#
        )
    } else {
        format!("\"{summary}\"")
    }
}

/// What an input that cannot be redacted becomes, shaped as
/// [`truncated_marker`].
fn unredactable_marker(object: bool) -> String {
    if object {
        r#"{"_redact_failed":true,"_summary":"<unredactable>"}"#.to_owned()
    } else {
        r#""<unredactable>""#.to_owned()
    }
}

/// The JSON a host writes for a value redaction never saw: `"unredactable"`
/// is the unredactable marker object, for a value the host cannot encode as
/// JSON; `"truncated"` is the text an envelope event over the cap becomes.
pub fn marker_json(kind: &str) -> Result<String, Error> {
    match kind {
        "unredactable" => Ok(unredactable_marker(true)),
        "truncated" => Ok(format!("\"{ENVELOPE_EVENT_TRUNCATED}\"")),
        _ => Err(Error::UnknownMarkerKind(kind.to_owned())),
    }
}

/// Redact JSON text with `opts`, as `fasten_redact_opts` does: input over
/// `max_bytes` is the truncation marker, and with `unredactable_marker`
/// input that cannot be redacted is that marker instead of an error. The
/// redactor built for a set of options is kept for the next call. With
/// `detail` the input is parsed as [`Json::parse_detail`] parses it.
pub fn redact_with(input: &str, opts: &RedactOptions) -> Result<String, Error> {
    redact_marked(input, opts).map(|(out, _)| out)
}

/// [`redact_with`], and which marker, if any, it gave.
pub fn redact_marked(input: &str, opts: &RedactOptions) -> Result<(String, Marker), Error> {
    redact_opts(input, opts, if opts.detail { Json::parse_detail } else { Json::parse })
}

/// [`redact_with`] for a row's detail, whatever `opts.detail` says.
pub(crate) fn redact_detail_with(input: &str, opts: &RedactOptions) -> Result<String, Error> {
    redact_opts(input, opts, Json::parse_detail).map(|(out, _)| out)
}

type Parse = fn(&str) -> Result<Json, crate::chain::ChainError>;

fn redact_opts(input: &str, opts: &RedactOptions, parse: Parse) -> Result<(String, Marker), Error> {
    let redactor = custom_redactor(
        opts.extra_keys.clone(),
        &opts.replacement,
        opts.extra_value_patterns.clone(),
        opts.check_numbers,
    )?;
    let cap = opts.max_bytes.map(MaxBytes::get);
    let (out, marker) = redact_once(input, cap, opts.unredactable_marker, &redactor, parse)?;
    match (&opts.envelope, marker) {
        (Some(keys), Marker::Truncated | Marker::Unredactable) if out.starts_with('{') => {
            let single = |text: &str| redact_once(text, cap, opts.unredactable_marker, &redactor, parse);
            Ok((keep_envelope(input, keys, &out, single), marker))
        }
        _ => Ok((out, marker)),
    }
}

fn redact_once(
    input: &str,
    cap: Option<u64>,
    unredactable: bool,
    redactor: &Redactor,
    parse: Parse,
) -> Result<(String, Marker), Error> {
    let object = input.trim_start_matches([' ', '\t', '\n', '\r']).starts_with('{');
    // The SDKs cap the JSON they send, before redaction, so the size in the
    // marker is the one each of them reports today.
    if let Some(cap) = cap {
        let size = input.len() as u64;
        if size > cap {
            return Ok((truncated_marker(size, cap, object), Marker::Truncated));
        }
    }
    match parse(input).map_err(Error::from).and_then(|v| redactor.redact_parsed(&v)) {
        Ok(out) => Ok((out, Marker::None)),
        Err(_) if unredactable => Ok((unredactable_marker(object), Marker::Unredactable)),
        Err(e) => Err(e),
    }
}

/// `marker`, the truncation or unredactable marker for the row `input`,
/// with the `keys` the row has put back before it, as
/// spec/persistent-streams.md section 1.3 has them: each redacted on its
/// own by `single`, text cut to [`ENVELOPE_TEXT_MAX`] code points, a
/// number, boolean or null as it is, anything else left out. An `event` left out is
/// [`ENVELOPE_EVENT_TRUNCATED`]. The marker's own fields win.
fn keep_envelope(
    input: &str,
    keys: &[String],
    marker: &str,
    single: impl Fn(&str) -> Result<(String, Marker), Error>,
) -> String {
    // Members as written, at any depth, so a field nested past the limit
    // does not cost the row its envelope.
    let members: BTreeMap<JsonString, Cow<'_, str>> = match Json::object_members(input) {
        Ok(m) => m.into_iter().map(|(k, (member, _))| (k, Cow::Borrowed(member))).collect(),
        // A repeated key: the row as redaction read it, last value kept.
        Err(_) => match Json::parse(input) {
            Ok(Json::Object(map)) => map
                .into_iter()
                .map(|(k, v)| {
                    let member = format!("{}:{}", plain_json(&Json::String(k.clone())), plain_json(&v));
                    (k, Cow::Owned(member))
                })
                .collect(),
            _ => return marker.to_owned(),
        },
    };
    let marker_keys = ["_truncated", "_truncated_bytes", "_max_detail_bytes", "_summary", "_redact_failed"];
    let mut head: Vec<String> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for key in keys {
        if seen.contains(&key.as_str()) || marker_keys.contains(&key.as_str()) {
            continue;
        }
        seen.push(key.as_str());
        let Some(member) = members.get(key.as_bytes()) else { continue };
        let redacted = single(&format!("{{{member}}}"))
            .ok()
            .filter(|(_, m)| *m == Marker::None)
            .and_then(|(out, _)| Json::parse(&out).ok())
            .and_then(|v| v.get(key).cloned());
        let kept = match redacted {
            Some(Json::String(s)) => Some(Json::String(s.prefix(ENVELOPE_TEXT_MAX))),
            Some(v @ (Json::Null | Json::Bool(_) | Json::Number(_))) => Some(v),
            _ if key == "event" => Some(Json::String(ENVELOPE_EVENT_TRUNCATED.into())),
            _ => None,
        };
        if let Some(v) = kept {
            head.push(format!("{}:{}", plain_json(&Json::String(key.as_str().into())), plain_json(&v)));
        }
    }
    if head.is_empty() {
        return marker.to_owned();
    }
    format!("{{{},{}", head.join(","), &marker[1..])
}

/// The overrides `fasten_redact_config` takes; every field is optional.
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct ConfigOverrides {
    extra_keys:           Option<Vec<String>>,
    replacement:          Option<String>,
    extra_value_patterns: Vec<ExtraValuePattern>,
    check_numbers:        Option<bool>,
    max_bytes:            Option<MaxBytes>,
    unredactable_marker:  Option<bool>,
    detail:               bool,
    #[serde(deserialize_with = "envelope_keys")]
    envelope:             Option<Vec<String>>,
}

/// The options [`redact_config`] resolves, as `fasten_redact_opts` takes them.
#[derive(Serialize)]
struct ConfigOut {
    extra_keys:           Vec<String>,
    replacement:          String,
    extra_value_patterns: Vec<ExtraValuePattern>,
    check_numbers:        bool,
    max_bytes:            MaxBytes,
    unredactable_marker:  bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    detail:               bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    envelope:             Option<Vec<String>>,
}

/// Whether `v` holds a string with an unpaired surrogate.
fn has_lone_surrogate(v: &Json) -> bool {
    match v {
        Json::String(s) => s.as_str().is_none(),
        Json::Array(items) => items.iter().any(has_lone_surrogate),
        Json::Object(map) => map.iter().any(|(k, v)| k.as_str().is_none() || has_lone_surrogate(v)),
        Json::Null | Json::Bool(_) | Json::Number(_) => false,
    }
}

fn env_text(env: &dyn Fn(&str) -> Option<OsString>, name: &str) -> Result<Option<String>, Error> {
    env(name)
        .map(|v| v.into_string().map_err(|_| Error::RedactConfig(format!("{name} is not valid UTF-8"))))
        .transpose()
}

/// The `fasten_redact_opts` options for a host's redaction settings:
/// `overrides_json` (NULL or empty for none) merged over the environment
/// `env` reads, explicit settings winning, as every SDK resolves them.
/// The value patterns are compiled and the redactor kept for the calls
/// that follow.
pub fn redact_config(
    overrides_json: Option<&str>,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<String, Error> {
    let text = overrides_json.filter(|t| !t.trim().is_empty()).unwrap_or("{}");
    match Json::parse(text) {
        Ok(Json::Object(map)) => {
            if let Some((k, _)) = map.iter().find(|(k, v)| k.as_str().is_none() || has_lone_surrogate(v)) {
                let field = k.to_string_lossy();
                return Err(Error::RedactConfig(format!("{field} is not valid UTF-8 (an unpaired surrogate)")));
            }
        }
        // serde reads a struct from an array too.
        Ok(_) => return Err(Error::RedactConfig("overrides_json is not a JSON object".into())),
        Err(_) => {}
    }
    let o: ConfigOverrides = serde_json::from_str(text).map_err(|e| Error::RedactConfig(e.to_string()))?;

    let trimmed = |keys: Vec<String>| -> Vec<String> {
        keys.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).map(str::to_owned).collect()
    };
    let extra_keys = match o.extra_keys {
        Some(keys) if !keys.is_empty() => trimmed(keys),
        _ => env_text(env, "FASTEN_REDACT_KEYS")?
            .map(|v| trimmed(v.split(',').map(str::to_owned).collect()))
            .unwrap_or_default(),
    };
    let replacement = match o.replacement {
        Some(r) => r,
        None => env_text(env, "FASTEN_REDACT_REPLACEMENT")?.unwrap_or_default(),
    };
    let replacement = if replacement.is_empty() { DEFAULT_REPLACEMENT.to_owned() } else { replacement };
    let check_numbers = o.check_numbers.unwrap_or_else(|| {
        env("FASTEN_REDACT_NUMBERS")
            .and_then(|v| v.into_string().ok())
            .is_some_and(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on"))
    });
    for (i, p) in o.extra_value_patterns.iter().enumerate() {
        if let Err(e) = Regex::new(&p.pattern) {
            return Err(Error::RedactConfig(format!(
                "extra_value_patterns[{i}].pattern {:?} does not compile: {e}",
                p.pattern
            )));
        }
    }
    custom_redactor(extra_keys.clone(), &replacement, o.extra_value_patterns.clone(), check_numbers)?;
    let out = ConfigOut {
        extra_keys,
        replacement,
        extra_value_patterns: o.extra_value_patterns,
        check_numbers,
        max_bytes: o.max_bytes.unwrap_or(MaxBytes::Env),
        unredactable_marker: o.unredactable_marker.unwrap_or(true),
        detail: o.detail,
        envelope: o.envelope,
    };
    Ok(serde_json::to_string(&out)?)
}

/// [`redact_config`] over the process environment.
pub fn redact_config_from_env(overrides_json: Option<&str>) -> Result<String, Error> {
    redact_config(overrides_json, &|name| std::env::var_os(name))
}


#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn r() -> Redactor {
        Redactor::default()
    }

    fn rn() -> Redactor {
        Redactor::default().with_check_numbers(true)
    }

    #[test]
    fn numbers_kept_by_default() {
        let input = json!({"card": 4_111_111_111_111_111_u64, "f": 4_111_111_111_111_111.0, "n": 42});
        assert_eq!(r().redact_value(&input), input);
    }

    #[test]
    fn integer_card_redacted() {
        let out = rn().redact_value(&json!({
            "card": 4_111_111_111_111_111_u64,
            "neg": -4_111_111_111_111_111_i64,
            "long": 9_704_000_000_000_000_008_u64,
            "list": [{"n": 4_539_578_763_621_486_u64}],
        }));
        assert_eq!(out["card"], "***CC***");
        assert_eq!(out["neg"], "***CC***");
        assert_eq!(out["long"], "***CC***");
        assert_eq!(out["list"][0]["n"], "***CC***");
    }

    #[test]
    fn number_not_card_kept() {
        let input = json!({
            "count": 42,
            "luhn_fails": 1_234_567_890_123_456_u64,
            "max": u64::MAX,
            "fraction": 4_222_222_222_222.5,
            "large_float": 4.111_111_111_111_111e19,
            "flag": true,
            "none": null,
        });
        assert_eq!(rn().redact_value(&input), input);
    }

    #[test]
    fn whole_float_card_redacted() {
        let out = rn()
            .redact_json(r#"{"f":4111111111111111.0,"e":4.111111111111111e15,"n":-4111111111111111.0,"m":-9.704000000000016e18}"#)
            .unwrap();
        let out: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(out, json!({"f": "***CC***", "e": "***CC***", "n": "***CC***", "m": "***CC***"}));
    }

    #[test]
    fn number_card_uses_card_token_with_custom_replacement() {
        let rd = Redactor::new(&[], "[gone]")
            .with_value_patterns(&[(r"^\d+$", "***NUM***")])
            .unwrap()
            .with_check_numbers(true);
        let out = rd.redact_value(&json!({"card": 4_111_111_111_111_111_u64, "token": "x", "n": 7}));
        assert_eq!(out, json!({"card": "***CC***", "token": "[gone]", "n": 7}));
    }

    #[test]
    fn key_password_redacted() {
        let out = r().redact_value(&json!({"password": "s3cr3t"}));
        assert_eq!(out["password"], "***");
    }

    #[test]
    fn key_api_key_variants() {
        let out = r().redact_value(&json!({"api_key": "a", "API-KEY": "b", "apikey": "c"}));
        assert_eq!(out["api_key"], "***");
        assert_eq!(out["API-KEY"], "***");
        assert_eq!(out["apikey"], "***");
    }

    #[test]
    fn key_token_redacted() {
        let out = r().redact_value(&json!({"token": "tok123", "name": "Alice"}));
        assert_eq!(out["token"], "***");
        assert_eq!(out["name"], "Alice");
    }

    #[test]
    fn value_jwt_redacted() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.abc123";
        let out = r().redact_value(&json!({"tok": jwt}));
        assert_eq!(out["tok"], "***JWT***");
    }

    #[test]
    fn value_aws_key_redacted() {
        let out = r().redact_value(&json!({"info": "key=AKIAIOSFODNN7EXAMPLE"}));
        assert_eq!(out["info"], "***AWS_KEY***");
    }

    #[test]
    fn value_gh_token_redacted() {
        let tok = format!("ghp_{}", "A".repeat(36));
        let out = r().redact_value(&json!({"info": tok}));
        assert_eq!(out["info"], "***GH_TOKEN***");
    }

    #[test]
    fn value_stripe_key_redacted() {
        let key = format!("sk_live_{}", "A".repeat(24));
        let out = r().redact_value(&json!({"ref": key}));
        assert_eq!(out["ref"], "***STRIPE_KEY***");
    }

    #[test]
    fn value_openai_key_redacted() {
        let key = format!("sk-{}", "A".repeat(32));
        let out = r().redact_value(&json!({"ref": key}));
        assert_eq!(out["ref"], "***OPENAI_KEY***");
    }

    #[test]
    fn value_cc_luhn_redacted() {
        // Visa test number; passes Luhn.
        let out = r().redact_value(&json!({"card": "4539578763621486"}));
        assert_eq!(out["card"], "***CC***");
    }

    #[test]
    fn non_luhn_digits_pass_through() {
        // 1234567890123456 fails Luhn (sum % 10 == 4).
        let out = r().redact_value(&json!({"order_id": "1234567890123456"}));
        assert_eq!(out["order_id"], "1234567890123456");
    }

    #[test]
    fn nested_dict_redacted() {
        let out = r().redact_value(&json!({"user": {"password": "abc", "name": "Alice"}}));
        assert_eq!(out["user"]["password"], "***");
        assert_eq!(out["user"]["name"], "Alice");
    }

    #[test]
    fn array_values_redacted() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.abc123";
        let out = r().redact_value(&json!([jwt, "hello"]));
        assert_eq!(out[0], "***JWT***");
        assert_eq!(out[1], "hello");
    }

    #[test]
    fn json_roundtrip() {
        let input = r#"{"password":"s3cr3t","name":"Alice"}"#;
        let out = REDACTOR.redact_json(input).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["password"], "***");
        assert_eq!(v["name"], "Alice");
    }

    #[test]
    fn extra_keys_custom_redactor() {
        let r = Redactor::new(&["my_secret_field"], "REDACTED");
        let out = r.redact_value(&json!({"my_secret_field": "val", "name": "Bob"}));
        assert_eq!(out["my_secret_field"], "REDACTED");
        assert_eq!(out["name"], "Bob");
    }

    #[test]
    fn extra_value_patterns_applied() {
        let r = Redactor::new(&[], "")
            .with_value_patterns(&[("custom_[A-Z]{8}", "***CUSTOM***")])
            .unwrap();
        let out = r.redact_value(&json!({"ref": "custom_ABCDEFGH"}));
        assert_eq!(out["ref"], "***CUSTOM***");
    }

    #[test]
    fn invalid_value_pattern_is_an_error() {
        let err = Redactor::new(&[], "").with_value_patterns(&[("ok_[0-9]+", "A"), ("([", "B")]);
        assert!(matches!(err, Err(Error::InvalidPattern(p, reason)) if p == "([" && !reason.is_empty()));
    }

    #[test]
    fn luhn_valid_visa() {
        assert!(luhn_valid("4539578763621486"));
    }

    #[test]
    fn luhn_invalid() {
        assert!(!luhn_valid("4539578763621487"));
    }

    #[test]
    fn json_text_keeps_number_tokens() {
        let input = r#"{"big":123456789012345678901234567890,"e":1E+2,"f":75.0,"neg":-123456789012345678901234567890,"z":-0}"#;
        assert_eq!(r().redact_json(input).unwrap(), input);
        assert_eq!(rn().redact_json(input).unwrap(), input);
    }

    #[test]
    fn json_text_keeps_strings_as_written() {
        let input = "{\"d\":\"\\udcff\",\"del\":\"a\u{7f}b\",\"hi\":\"\\ud83d\\ude00\",\"t\":\"caf\u{e9} \u{65e5}\u{672c}\"}";
        let want = "{\"d\":\"\\udcff\",\"del\":\"a\u{7f}b\",\"hi\":\"\u{1f600}\",\"t\":\"caf\u{e9} \u{65e5}\u{672c}\"}";
        assert_eq!(r().redact_json(input).unwrap(), want);
    }

    #[test]
    fn json_text_redacts_next_to_kept_tokens() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.abc123";
        let input = format!(r#"{{"b":[1.50,{{"password":7}}],"\udcff":"{jwt}","a":4111111111111111}}"#);
        assert_eq!(
            rn().redact_json(&input).unwrap(),
            r#"{"a":"***CC***","b":[1.50,{"password":"***"}],"\udcff":"***JWT***"}"#
        );
    }

    #[test]
    fn json_text_number_card_rule_matches_value_rule() {
        for tok in [
            "4111111111111111", "-4111111111111111", "9704000000000000008", "18446744073709551615",
            "4111111111111111.0", "4.111111111111111e15", "-9.704000000000016e18", "4111111111111111.5",
            "1234567890123456", "4.111111111111111e19", "-0", "0",
        ] {
            let via_value = rn().redact_value(&serde_json::from_str(tok).unwrap()).is_string();
            let via_text = rn().redact_json(tok).unwrap().starts_with('"');
            assert_eq!(via_text, via_value, "{tok}");
        }
    }

    #[test]
    fn json_text_refuses_what_serde_refuses() {
        for bad in ["NaN", "[Infinity]", r#"{"n":-Infinity}"#, "1e400", "{", r#"{"a":1}x"#] {
            assert!(matches!(r().redact_json(bad), Err(Error::BadRow(_))), "{bad}");
        }
    }

    // Non-ASCII digits are not card digits, and must not reach luhn_valid.
    #[test]
    fn non_ascii_digits_are_not_a_card() {
        let arabic_indic = "\u{0664}\u{0661}\u{0661}\u{0661}\u{0661}\u{0661}\u{0661}\u{0661}\
                            \u{0661}\u{0661}\u{0661}\u{0661}\u{0661}\u{0661}\u{0661}\u{0661}";
        let out = Redactor::default().redact_value(&json!({"note": arabic_indic}));
        assert_eq!(out["note"], arabic_indic);
    }

    // A float's text, alone or in a space-joined list, is never a card.
    #[test]
    fn float_strings_are_not_cards() {
        let redactor = r();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let f = (x >> 11) as f64 / (1u64 << 53) as f64 * 10f64.powi((x % 13) as i32);
            let texts =
                [format!("{f}"), format!("{f:e}"), format!("-{f}"), format!("{f} 3.2"), format!("[{f} 0.25 1.5]")];
            for s in texts {
                assert_eq!(redactor.redact_value(&json!(s)), json!(s), "{s}");
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod option_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn max_detail_bytes_parsing() {
        let read = |s: &str| max_detail_bytes_from(Some(OsStr::new(s)));
        for (raw, want) in [
            ("1", 1),
            ("20", 20),
            (" 20\n", 20),
            ("+20", 20),
            ("0020", 20),
            ("18446744073709551615", u64::MAX),
            ("", MAX_DETAIL_BYTES_DEFAULT),
            ("0", MAX_DETAIL_BYTES_DEFAULT),
            ("-20", MAX_DETAIL_BYTES_DEFAULT),
            ("++20", MAX_DETAIL_BYTES_DEFAULT),
            ("+", MAX_DETAIL_BYTES_DEFAULT),
            ("2_0", MAX_DETAIL_BYTES_DEFAULT),
            ("2 0", MAX_DETAIL_BYTES_DEFAULT),
            ("20kb", MAX_DETAIL_BYTES_DEFAULT),
            ("1e3", MAX_DETAIL_BYTES_DEFAULT),
            ("\u{0662}\u{0660}", MAX_DETAIL_BYTES_DEFAULT),
            ("18446744073709551616", MAX_DETAIL_BYTES_DEFAULT),
        ] {
            assert_eq!(read(raw), want, "{raw:?}");
        }
        assert_eq!(max_detail_bytes_from(None), MAX_DETAIL_BYTES_DEFAULT);
    }

    #[test]
    fn ring_max_bytes_parsing() {
        let read = |s: &str| ring_max_bytes_from(Some(OsStr::new(s)));
        assert_eq!(RING_MAX_BYTES_DEFAULT, 64 << 20);
        for (raw, want) in [(" +1048576\n", 1 << 20), ("1", 1), ("0", RING_MAX_BYTES_DEFAULT), ("64MiB", RING_MAX_BYTES_DEFAULT)] {
            assert_eq!(read(raw), want, "{raw:?}");
        }
        assert_eq!(ring_max_bytes_from(None), RING_MAX_BYTES_DEFAULT);
    }

    #[cfg(unix)]
    #[test]
    fn max_detail_bytes_not_utf8_is_the_default() {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(max_detail_bytes_from(Some(OsStr::from_bytes(b"2\xff0"))), MAX_DETAIL_BYTES_DEFAULT);
    }

    #[test]
    fn prefix_counts_code_points() {
        let s = JsonString::from("a\u{e9}\u{1f600}b");
        assert_eq!(s.prefix(3), JsonString::from("a\u{e9}\u{1f600}"));
        assert_eq!(s.prefix(10), s);
        let Json::String(lone) = Json::parse(r#""\udcffab""#).unwrap() else { panic!() };
        assert_eq!(plain_json(&Json::String(lone.prefix(2))), r#""\udcffa""#);
    }

    fn config(overrides: Option<&str>, env: &[(&str, &str)]) -> Result<serde_json::Value, Error> {
        let env: HashMap<String, OsString> = env.iter().map(|(k, v)| ((*k).to_owned(), OsString::from(v))).collect();
        let text = redact_config(overrides, &|name| env.get(name).cloned())?;
        Ok(serde_json::from_str(&text).unwrap())
    }

    #[test]
    fn config_defaults() {
        let want = serde_json::json!({
            "extra_keys": [], "replacement": "***", "extra_value_patterns": [],
            "check_numbers": false, "max_bytes": "env", "unredactable_marker": true,
        });
        assert_eq!(config(None, &[]).unwrap(), want);
        assert_eq!(config(Some(""), &[]).unwrap(), want);
        assert_eq!(config(Some("{}"), &[]).unwrap(), want);
    }

    #[test]
    fn config_reads_the_environment() {
        let env = [
            ("FASTEN_REDACT_KEYS", " a , b,, "),
            ("FASTEN_REDACT_REPLACEMENT", "[gone]"),
            ("FASTEN_REDACT_NUMBERS", " Yes "),
        ];
        let got = config(None, &env).unwrap();
        assert_eq!(got["extra_keys"], serde_json::json!(["a", "b"]));
        assert_eq!(got["replacement"], "[gone]");
        assert_eq!(got["check_numbers"], true);
        for off in ["", "0", "no", "y", "true1"] {
            assert_eq!(config(None, &[("FASTEN_REDACT_NUMBERS", off)]).unwrap()["check_numbers"], false, "{off}");
        }
        assert_eq!(config(None, &[("FASTEN_REDACT_REPLACEMENT", "")]).unwrap()["replacement"], "***");
    }

    #[test]
    fn config_explicit_wins() {
        let env = [
            ("FASTEN_REDACT_KEYS", "env_k"),
            ("FASTEN_REDACT_REPLACEMENT", "[env]"),
            ("FASTEN_REDACT_NUMBERS", "1"),
        ];
        let got = config(
            Some(r#"{"extra_keys":[" k1 ",""],"replacement":"[x]","check_numbers":false,"max_bytes":100}"#),
            &env,
        )
        .unwrap();
        assert_eq!(got["extra_keys"], serde_json::json!(["k1"]));
        assert_eq!(got["replacement"], "[x]");
        assert_eq!(got["check_numbers"], false);
        assert_eq!(got["max_bytes"], 100);
        // An empty list or replacement is unset for the keys, and the
        // default for the replacement, as Python resolves them.
        let got = config(Some(r#"{"extra_keys":[],"replacement":""}"#), &env).unwrap();
        assert_eq!(got["extra_keys"], serde_json::json!(["env_k"]));
        assert_eq!(got["replacement"], "***");
    }

    #[test]
    fn config_passes_per_call_options_through() {
        let got = config(
            Some(r#"{"detail":true,"envelope":"api","unredactable_marker":false,"max_bytes":"env"}"#),
            &[],
        )
        .unwrap();
        assert_eq!(got["detail"], true);
        assert_eq!(got["envelope"], serde_json::json!(API_ENVELOPE));
        assert_eq!(got["unredactable_marker"], false);
        assert_eq!(got["max_bytes"], "env");
        let opts: RedactOptions = serde_json::from_value(got).unwrap();
        assert_eq!(opts.max_bytes, Some(MaxBytes::Env));
    }

    #[test]
    fn config_refusals_name_the_field() {
        let err = |o: &str| config(Some(o), &[]).unwrap_err().to_string();
        let msg = err(r#"{"extra_value_patterns":[{"pattern":"ok","replacement":"A"},{"pattern":"([","replacement":"B"}]}"#);
        assert!(msg.contains("extra_value_patterns[1].pattern") && msg.contains("(["), "{msg}");
        let msg = err(r#"{"replacement":"a\udcffb"}"#);
        assert!(msg.contains("replacement") && msg.contains("UTF-8"), "{msg}");
        let msg = err(r#"{"extra_keys":["\ud800"]}"#);
        assert!(msg.contains("extra_keys"), "{msg}");
        let msg = err(r#"{"replacment":"x"}"#);
        assert!(msg.contains("replacment"), "{msg}");
        for bad in [r#"{"max_bytes":0}"#, r#"{"max_bytes":"10"}"#, r#"{"envelope":"web"}"#, r#"{"envelope":[1]}"#, "[]", "{"] {
            assert!(matches!(config(Some(bad), &[]), Err(Error::RedactConfig(_))), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_env_not_utf8_is_refused() {
        use std::os::unix::ffi::OsStringExt;
        for name in ["FASTEN_REDACT_REPLACEMENT", "FASTEN_REDACT_KEYS"] {
            let bad = OsString::from_vec(b"a\xffb".to_vec());
            let err = redact_config(None, &|n| (n == name).then(|| bad.clone())).unwrap_err().to_string();
            assert!(err.contains(name) && err.contains("UTF-8"), "{err}");
        }
    }

    #[test]
    fn config_output_is_accepted_by_redact_with() {
        let text = redact_config(
            Some(r#"{"extra_keys":["k"],"replacement":"[r]","extra_value_patterns":[{"pattern":"custom_[0-9]+","replacement":"***C***"}],"check_numbers":true,"max_bytes":1000}"#),
            &|_| None,
        )
        .unwrap();
        let opts: RedactOptions = serde_json::from_str(&text).unwrap();
        let out = redact_with(r#"{"k":1,"n":"custom_12","c":4111111111111111}"#, &opts).unwrap();
        assert_eq!(out, r#"{"c":"***CC***","k":"[r]","n":"***C***"}"#);
    }

    #[test]
    fn marker_kinds() {
        assert_eq!(marker_json("unredactable").unwrap(), r#"{"_redact_failed":true,"_summary":"<unredactable>"}"#);
        assert_eq!(marker_json("truncated").unwrap(), r#""<truncated>""#);
        assert!(matches!(marker_json("other"), Err(Error::UnknownMarkerKind(_))));
    }
}
