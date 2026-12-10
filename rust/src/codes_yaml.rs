//! Load audit codes from yaml files. Behind the `codes-yaml` feature, so
//! users of [`super::register`] alone don't build `serde_yaml`.
//!
//! ```ignore
//! // in Cargo.toml:
//! // fasten-sdk = { version = "1", features = ["codes-yaml"] }
//! fasten::codes::load("fleet.codes.yaml")?;
//! fasten::codes::reload()?;
//! ```
//!
//! fasten-core applies the file format: defaults, validation, one file per
//! code, and the atomic swap. `reload()` re-reads every loaded file and swaps
//! the catalog in one step, so readers see the old or the new catalog, never
//! a mix. On error the old catalog stays. Codes removed from the yaml are
//! dropped; codes added with `register()` are kept.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::{global_registry, log_catalog_warnings, Error};

static LOADED_PATHS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// `path` read and parsed as a catalog document, with the source name
/// fasten-core gives in its messages.
fn read_doc(path: &Path) -> Result<(String, serde_json::Value), Error> {
    let text = fs::read_to_string(path)
        .map_err(|e| Error::YamlInvalid(format!("reading {}: {e}", path.display())))?;
    let parsing = |e: serde_yaml::Error| Error::YamlInvalid(format!("parsing {}: {e}", path.display()));
    // A serde_yaml mapping refuses a key given twice, a code or a `<<`,
    // which a JSON object read keeps only the last of.
    serde_yaml::from_str::<serde_yaml::Value>(&text).map_err(parsing)?;
    let doc = serde_yaml::from_str(&text).map_err(parsing)?;
    Ok((path.display().to_string(), doc))
}

fn catalog_err(e: fasten_core::Error) -> Error {
    Error::YamlInvalid(e.to_string())
}

/// Load a yaml catalog file and add its codes to the registry.
///
/// [`reload`] re-reads every path passed to `load`. A yaml code can't
/// replace one added with `register()` or loaded from another file.
pub fn load(path: impl Into<PathBuf>) -> Result<(), Error> {
    let path = path.into();
    let (source, doc) = read_doc(&path)?;
    let mut paths = LOADED_PATHS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let outcome = global_registry().load_doc(&source, &doc).map_err(catalog_err)?;
    log_catalog_warnings(&outcome.warnings);
    if !paths.contains(&path) {
        paths.push(path);
    }
    Ok(())
}

/// Re-read every loaded yaml file and swap the yaml codes in one step.
///
/// On error the previous catalog stays. Codes removed from the yaml are
/// dropped; codes added with `register()` are kept.
pub fn reload() -> Result<(), Error> {
    let paths = LOADED_PATHS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if paths.is_empty() {
        return Ok(());
    }
    let docs = paths.iter().map(|p| read_doc(p)).collect::<Result<Vec<_>, _>>()?;
    let outcome = global_registry().reload(&docs).map_err(catalog_err)?;
    log_catalog_warnings(&outcome.warnings);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Meta, RetentionClass, Severity};
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    // fasten-core's registry and LOADED_PATHS are global, so these tests run
    // one at a time.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn fleet_yaml() -> &'static str {
        "domain: fleet
emitter: fleet-service
codes:
  FLEET_NODE_REGISTERED:
    category: node.lifecycle
    action: registered
    severity: info
    description: Node claimed and registered
  FLEET_DEPLOY_FAILED:
    category: deploy
    action: failed
    severity: error
    retention_class: long
    description: Deployment failed on node
"
    }

    /// Temp file removed on drop, so the tests need no `tempfile` dependency.
    /// The name is unique per process and call.
    struct TempYaml(PathBuf);

    impl TempYaml {
        fn new(contents: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fasten-codes-yaml-test-{}-{n}.yaml",
                std::process::id()
            ));
            let mut f = std::fs::File::create(&path).expect("create temp");
            f.write_all(contents.as_bytes()).expect("write temp");
            TempYaml(path)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempYaml {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn write_yaml(contents: &str) -> TempYaml {
        TempYaml::new(contents)
    }

    /// Drops every yaml code from fasten-core's registry. Codes other tests
    /// register stay, since those tests run at the same time.
    fn reset_yaml_state() {
        LOADED_PATHS.lock().unwrap().clear();
        global_registry().reload(&[]).unwrap();
    }

    fn fleet_codes() -> usize {
        global_registry().all().keys().filter(|k| k.starts_with("FLEET_")).count()
    }

    #[test]
    fn load_round_trip() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_yaml_state();
        let f = write_yaml(fleet_yaml());
        load(f.path()).expect("load");

        let m = super::super::meta_of("FLEET_NODE_REGISTERED").unwrap();
        assert_eq!(m.domain, "fleet");
        assert_eq!(m.action, "registered");
        assert_eq!(m.severity, Severity::Info);

        let m2 = super::super::meta_of("FLEET_DEPLOY_FAILED").unwrap();
        assert_eq!(m2.severity, Severity::Error);
        assert_eq!(m2.retention_class, RetentionClass::Long);
    }

    /// A yaml pii_in_detail code is short retention and keeps its
    /// passthrough keys, as one from register() does.
    #[test]
    fn load_pii_code() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_yaml_state();
        let f = write_yaml(
            "domain: fleet\ncodes:\n  FLEET_PII_SEEN:\n    pii_in_detail: true\n    \
             retention_class: long\n    detail_passthrough_keys: [tenant]\n",
        );
        load(f.path()).expect("load");
        let m = super::super::meta_of("FLEET_PII_SEEN").unwrap();
        assert!(m.pii_in_detail);
        assert_eq!(m.retention_class, RetentionClass::Short);
        assert_eq!(m.detail_passthrough_keys, vec!["tenant".to_string()]);
    }

    /// A non-list value or a non-string item is an error, as in the other
    /// loaders, and null or an empty value takes the default as if absent;
    /// a list shared through an anchor is followed.
    #[test]
    fn load_passthrough_keys_rule() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for v in ["null", ""] {
            reset_yaml_state();
            let f = write_yaml(&format!(
                "domain: x\ncodes:\n  NULL_PASS:\n    detail_passthrough_keys: {v}\n"
            ));
            load(f.path()).expect(v);
            assert!(super::super::meta_of("NULL_PASS").unwrap().detail_passthrough_keys.is_empty(), "{v}");
        }
        for v in ["[1, true]", "tenant", "[tenant, 1.5]"] {
            reset_yaml_state();
            let f = write_yaml(&format!(
                "domain: x\ncodes:\n  BAD_PASS:\n    detail_passthrough_keys: {v}\n"
            ));
            let err = load(f.path()).expect_err(v).to_string();
            assert!(err.contains("BAD_PASS: detail_passthrough_keys"), "{v}: {err}");
        }
        reset_yaml_state();
        let f = write_yaml("domain: user\ncodes:\n  USER_A:\n    pii_in_detail: true\n    detail_passthrough_keys: &pt [tenant, region]\n  USER_B:\n    pii_in_detail: true\n    detail_passthrough_keys: *pt\n");
        load(f.path()).expect("load");
        let m = super::super::meta_of("USER_B").unwrap();
        assert_eq!(m.detail_passthrough_keys, vec!["tenant".to_string(), "region".to_string()]);
    }

    /// A merge key takes the aliased defaults, and the entry's own fields win.
    #[test]
    fn load_merge_key() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_yaml_state();
        let f = write_yaml(
            "domain: billing\ndefaults: &defaults\n  severity: warn\n  category: billing\ncodes:\n  \
             BILLING_CHARGED:\n    <<: *defaults\n    action: charged\n  \
             BILLING_REFUNDED:\n    <<: *defaults\n    severity: error\n",
        );
        load(f.path()).expect("load");
        let m = super::super::meta_of("BILLING_CHARGED").unwrap();
        assert_eq!((m.severity, m.category.as_str()), (Severity::Warn, "billing"));
        assert_eq!(super::super::meta_of("BILLING_REFUNDED").unwrap().severity, Severity::Error);
    }

    /// A code given twice, or two merge keys in one mapping, is refused,
    /// naming the file, as the other loaders refuse them.
    #[test]
    fn load_refuses_a_key_given_twice() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for (key, yaml) in [
            (
                "X_TWICE",
                "domain: x\ncodes:\n  X_TWICE:\n    severity: info\n  X_TWICE:\n    severity: error\n",
            ),
            (
                "<<",
                "domain: x\na: &a {severity: warn}\nb: &b {category: billing}\ncodes:\n  \
                 X_MERGED:\n    <<: *a\n    <<: *b\n",
            ),
        ] {
            reset_yaml_state();
            let f = write_yaml(yaml);
            let err = load(f.path()).expect_err(key);
            assert!(matches!(err, Error::YamlInvalid(_)), "{key}: {err}");
            let msg = err.to_string();
            assert!(msg.contains(&f.path().display().to_string()) && msg.contains(key), "{key}: {msg}");
            assert!(super::super::meta_of("X_TWICE").is_none() && super::super::meta_of("X_MERGED").is_none());
        }
    }

    #[test]
    fn load_invalid_severity() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_yaml_state();
        let f = write_yaml(
            "domain: x\ncodes:\n  BAD_CODE:\n    severity: huge\n",
        );
        let err = load(f.path()).unwrap_err();
        match err {
            Error::YamlInvalid(msg) => assert!(msg.contains("severity=\"huge\"")),
            other => panic!("expected YamlInvalid, got {other:?}"),
        }
    }

    #[test]
    fn load_lowercase_key() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_yaml_state();
        let f = write_yaml(
            "domain: x\ncodes:\n  lowercase_bad:\n    severity: info\n",
        );
        let err = load(f.path()).unwrap_err();
        match err {
            Error::YamlInvalid(msg) => assert!(msg.contains("UPPER_SNAKE_CASE")),
            other => panic!("expected YamlInvalid, got {other:?}"),
        }
    }

    #[test]
    fn reload_removes_codes() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_yaml_state();
        let f = write_yaml(fleet_yaml());
        load(f.path()).expect("load");
        assert!(super::super::meta_of("FLEET_DEPLOY_FAILED").is_some());

        // Rewrite with FLEET_DEPLOY_FAILED removed.
        std::fs::write(
            f.path(),
            "domain: fleet\ncodes:\n  FLEET_NODE_REGISTERED:\n    severity: info\n    description: x\n",
        )
        .expect("rewrite");
        reload().expect("reload");

        assert!(super::super::meta_of("FLEET_DEPLOY_FAILED").is_none());
        assert!(super::super::meta_of("FLEET_NODE_REGISTERED").is_some());
    }

    #[test]
    fn reload_fault_tolerant() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_yaml_state();
        let f = write_yaml(fleet_yaml());
        load(f.path()).expect("load");
        let before_size = fleet_codes();

        // Corrupt the yaml.
        std::fs::write(
            f.path(),
            "domain: fleet\ncodes:\n  FLEET_NODE_REGISTERED:\n    severity: completely_bogus\n",
        )
        .expect("rewrite");
        assert!(reload().is_err());

        // Live registry untouched.
        assert_eq!(fleet_codes(), before_size);
        assert!(super::super::meta_of("FLEET_NODE_REGISTERED").is_some());
        assert!(super::super::meta_of("FLEET_DEPLOY_FAILED").is_some());
    }

    #[test]
    fn reload_preserves_programmatic() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_yaml_state();
        let f = write_yaml(fleet_yaml());
        load(f.path()).expect("load");

        super::super::register(
            "extra".into(),
            [(
                "EXTRA_PROG_CODE".into(),
                Meta {
                    domain: "extra".into(),
                    category: "x".into(),
                    action: "x".into(),
                    severity: Severity::Info,
                    description: "x".into(),
                    emitter: "t".into(),
                    ..Default::default()
                },
            )],
        )
        .expect("register");

        std::fs::write(
            f.path(),
            "domain: fleet\ncodes:\n  FLEET_NODE_REGISTERED:\n    severity: info\n    description: x\n",
        )
        .expect("rewrite");
        reload().expect("reload");

        assert!(super::super::meta_of("EXTRA_PROG_CODE").is_some());
        assert!(super::super::meta_of("FLEET_NODE_REGISTERED").is_some());
        assert!(super::super::meta_of("FLEET_DEPLOY_FAILED").is_none());
    }

    #[test]
    fn reload_no_op_without_load() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_yaml_state();
        reload().expect("reload no-op");
    }
}
