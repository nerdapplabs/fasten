//! Catalog documents, reload, register with a result, PII codes, messages
//! naming the code and field, and rows built by code alone.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr::null_mut;
use std::sync::{Mutex, MutexGuard, PoisonError};

use fasten_core::FastenErrorCode;
use serde_json::{json, Value};

extern "C" {
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_register_codes(domain: *const c_char, codes_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_register_codes_ex(
        domain: *const c_char,
        codes_json: *const c_char,
        source: *const c_char,
        out_result_json: *mut *mut c_char,
        out_err: *mut *mut c_char,
    ) -> FastenErrorCode;
    fn fasten_catalog_validate(
        domain: *const c_char,
        codes_json: *const c_char,
        out_normalized_json: *mut *mut c_char,
        out_err: *mut *mut c_char,
    ) -> FastenErrorCode;
    fn fasten_catalog_load_doc(
        source_path: *const c_char,
        doc_json: *const c_char,
        out_result_json: *mut *mut c_char,
        out_err: *mut *mut c_char,
    ) -> FastenErrorCode;
    fn fasten_catalog_reload(docs_json: *const c_char, out_result_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_registry_pii_codes(out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_meta_of(code: *const c_char, out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_registry_dump(out_csv: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_registry_clear();
    fn fasten_row_build(input_json: *const c_char, out_row_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
}

// The registry is one per process; each test holds this while it uses it.
static REGISTRY: Mutex<()> = Mutex::new(());

fn fresh() -> MutexGuard<'static, ()> {
    let held = REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
    unsafe { fasten_registry_clear() };
    held
}

fn take(p: *mut c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
    unsafe { fasten_store_free_str(p) };
    s
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn result(code: FastenErrorCode, out: *mut c_char, err: *mut c_char) -> (FastenErrorCode, String) {
    let (out, err) = (take(out), take(err));
    (code, if code == FastenErrorCode::Ok { out } else { err })
}

fn register_ex(domain: &str, codes: &Value, source: Option<&str>) -> (FastenErrorCode, String) {
    let (d, j) = (c(domain), c(&codes.to_string()));
    let s = source.map(c);
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe {
        fasten_register_codes_ex(d.as_ptr(), j.as_ptr(), s.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()), &mut out, &mut err)
    };
    result(code, out, err)
}

fn register(domain: &str, codes: &str) -> (FastenErrorCode, String) {
    let (d, j) = (c(domain), c(codes));
    let mut err = null_mut();
    let code = unsafe { fasten_register_codes(d.as_ptr(), j.as_ptr(), &mut err) };
    (code, take(err))
}

fn validate(domain: &str, codes: &str) -> (FastenErrorCode, String) {
    let (d, j) = (c(domain), c(codes));
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_catalog_validate(d.as_ptr(), j.as_ptr(), &mut out, &mut err) };
    result(code, out, err)
}

fn load(source: &str, doc: &Value) -> (FastenErrorCode, String) {
    let (s, d) = (c(source), c(&doc.to_string()));
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_catalog_load_doc(s.as_ptr(), d.as_ptr(), &mut out, &mut err) };
    result(code, out, err)
}

fn reload(docs: &[(&str, &Value)]) -> (FastenErrorCode, String) {
    let docs: Vec<Value> = docs.iter().map(|(s, d)| json!({"source": s, "doc": d})).collect();
    let j = c(&Value::Array(docs).to_string());
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_catalog_reload(j.as_ptr(), &mut out, &mut err) };
    result(code, out, err)
}

fn ok(r: (FastenErrorCode, String)) -> Value {
    assert_eq!(r.0, FastenErrorCode::Ok, "{}", r.1);
    serde_json::from_str(&r.1).unwrap()
}

fn dump() -> String {
    let mut out = null_mut();
    assert_eq!(unsafe { fasten_registry_dump(&mut out, null_mut()) }, FastenErrorCode::Ok);
    take(out)
}

fn meta_of(code: &str) -> Value {
    let code = c(code);
    let mut out = null_mut();
    assert_eq!(unsafe { fasten_meta_of(code.as_ptr(), &mut out, null_mut()) }, FastenErrorCode::Ok);
    serde_json::from_str(&take(out)).unwrap()
}

fn meta(domain: &str) -> Value {
    json!({"domain": domain, "category": "auth", "action": "create", "severity": "info",
           "description": "d", "emitter": "svc"})
}

fn fleet() -> Value {
    json!({
        "domain": "fleet",
        "emitter": "fleet-service",
        "codes": {
            "FLEET_NODE_REGISTERED": {"category": "node.lifecycle", "action": "registered",
                                      "severity": "info", "description": "Node claimed and registered"},
            "FLEET_DEPLOY_FAILED": {"category": "deploy", "action": "failed", "severity": "error",
                                    "retention_class": "long", "description": "Deployment failed on node"},
        }
    })
}

// G-a: a field of the wrong type names the code and the field.

#[test]
fn type_errors_name_the_code_and_the_field() {
    let _held = fresh();
    let mut cases: Vec<(Value, &str)> = Vec::new();
    for (field, value, text) in [
        ("severity", json!(5), "severity must be a string"),
        ("category", json!(null), "category must be a string"),
        ("retention_class", json!(["long"]), "retention_class must be a string"),
        ("id", json!(1), "id must be a string"),
        ("high_volume", json!("false"), "high_volume must be a bool"),
        ("pii_in_detail", json!(1), "pii_in_detail must be a bool"),
        ("declared_unused", json!(null), "declared_unused must be a bool"),
        ("detail_passthrough_keys", json!("tenant"), "detail_passthrough_keys must be a list of strings"),
        ("detail_passthrough_keys", json!(["a", 1]), "detail_passthrough_keys must be a list of strings"),
    ] {
        let mut m = meta("user");
        m[field] = value;
        cases.push((m, text));
    }
    let mut missing = meta("user");
    missing.as_object_mut().unwrap().remove("emitter");
    cases.push((missing, "emitter is required"));
    cases.push((json!([1]), "Meta must be an object, got array"));

    for (m, text) in cases {
        let codes = json!({"USER_X": m}).to_string();
        let want = format!("register: code \"USER_X\": {text}");
        assert_eq!(validate("user", &codes), (FastenErrorCode::ErrBadJson, want.clone()));
        assert_eq!(register("user", &codes), (FastenErrorCode::ErrBadJson, want.clone()));
        assert_eq!(register_ex("user", &json!({"USER_X": m}), None), (FastenErrorCode::ErrBadJson, want));
        assert_eq!(dump(), "");
    }

    // The first key in sorted order is named.
    let mut bad = meta("user");
    bad["severity"] = json!(1);
    let codes = json!({"Z_X": bad, "A_X": bad}).to_string();
    assert_eq!(register("user", &codes).1, "register: code \"A_X\": severity must be a string");

    // The refusals that are not about a field's type keep their messages.
    let (code, msg) = register("user", &json!({"user_x": meta("user")}).to_string());
    assert_eq!(code, FastenErrorCode::ErrInvalidKey);
    assert!(msg.starts_with("register: code key \"user_x\" must be UPPER_SNAKE_CASE"), "{msg}");
    assert_eq!(register("user", "[]").0, FastenErrorCode::ErrBadJson);
    assert!(register("user", "[]").1.starts_with("row JSON: "));
}

// G-b: register with a result.

#[test]
fn register_ex_returns_the_codes_and_the_pii_warning() {
    let _held = fresh();
    let mut pii = meta("user");
    pii["pii_in_detail"] = json!(true);
    pii["retention_class"] = json!("long");
    let mut pii_short = meta("user");
    pii_short["pii_in_detail"] = json!(true);
    pii_short["retention_class"] = json!("short");
    let mut pii_default = meta("user");
    pii_default["pii_in_detail"] = json!(true);
    let out = ok(register_ex("user", &json!({"USER_PII": pii, "USER_PII_SHORT": pii_short,
                                            "USER_PII_DEF": pii_default, "USER_PLAIN": meta("user")}), None));
    assert_eq!(out["codes"]["USER_PII"]["retention_class"], "short");
    assert_eq!(out["codes"]["USER_PII"]["id"], "USER_PII");
    assert_eq!(out["codes"]["USER_PLAIN"], meta_of("USER_PLAIN"));
    assert_eq!(out["warnings"], json!([
        {"code": "USER_PII", "message": "fasten: code USER_PII has pii_in_detail=True; retention_class forced to SHORT (was LONG)."},
        {"code": "USER_PII_DEF", "message": "fasten: code USER_PII_DEF has pii_in_detail=True; retention_class forced to SHORT (was MEDIUM)."},
    ]));
    assert_eq!(out["removed"], json!([]));

    // Duplicates name the source that holds the code.
    let again = json!({"USER_PLAIN": meta("user")});
    assert_eq!(register_ex("user", &again, None), (FastenErrorCode::ErrDuplicateCode, "register: duplicate code \"USER_PLAIN\"".into()));
    ok(register_ex("user", &json!({"USER_TAGGED": meta("user")}), Some("users.codes.yaml")));
    assert_eq!(
        register("user", &json!({"USER_TAGGED": meta("user")}).to_string()),
        (FastenErrorCode::ErrDuplicateCode, "register: duplicate code \"USER_TAGGED\" (already loaded from users.codes.yaml)".into())
    );
    assert_eq!(register_ex("user", &again, Some("")).0, FastenErrorCode::ErrNullArg);

    // A refused batch registers none and warns of nothing.
    let mut bad = meta("user");
    bad["severity"] = json!("fatal");
    let (code, _) = register_ex("user", &json!({"USER_PII2": pii, "USER_BAD": bad}), None);
    assert_eq!(code, FastenErrorCode::ErrBadJson);
    assert!(meta_of("USER_PII2").as_object().unwrap().is_empty());
}

// G-c: documents and reload.

#[test]
fn load_applies_the_file_defaults() {
    let _held = fresh();
    let out = ok(load("fleet.codes.yaml", &fleet()));
    assert_eq!(out["warnings"], json!([]));
    let m = meta_of("FLEET_NODE_REGISTERED");
    assert_eq!(m, out["codes"]["FLEET_NODE_REGISTERED"]);
    assert_eq!(
        m,
        json!({"domain": "fleet", "category": "node.lifecycle", "action": "registered", "severity": "info",
               "description": "Node claimed and registered", "emitter": "fleet-service", "id": "FLEET_NODE_REGISTERED",
               "retention_class": "medium", "high_volume": false, "pii_in_detail": false, "declared_unused": false,
               "detail_passthrough_keys": []})
    );
    assert_eq!(meta_of("FLEET_DEPLOY_FAILED")["retention_class"], "long");

    // An entry of no fields takes every default; its own fields win.
    let doc = json!({"domain": "user", "codes": {"USER_BARE": {}, "USER_OWN": {"emitter": "own", "id": "IGNORED"},
                                                 "USER_PII_SEEN": {"pii_in_detail": true, "retention_class": "long",
                                                                   "detail_passthrough_keys": ["tenant"]}}});
    let out = ok(load("user.codes.yaml", &doc));
    assert_eq!(meta_of("USER_BARE")["severity"], "info");
    assert_eq!(meta_of("USER_BARE")["emitter"], "");
    assert_eq!(meta_of("USER_BARE")["domain"], "user");
    assert_eq!(meta_of("USER_OWN")["emitter"], "own");
    assert_eq!(meta_of("USER_OWN")["id"], "USER_OWN");
    assert_eq!(meta_of("USER_PII_SEEN")["retention_class"], "short");
    assert_eq!(meta_of("USER_PII_SEEN")["detail_passthrough_keys"], json!(["tenant"]));
    assert_eq!(out["warnings"][0]["code"], "USER_PII_SEEN");
}

// yaml gives `KEY:` with nothing after it as null.
#[test]
fn load_takes_a_null_as_absent() {
    let _held = fresh();
    ok(load("empty.codes.yaml", &json!({"domain": "x", "emitter": null, "codes": null})));
    assert_eq!(dump(), "");
    let doc = json!({"domain": "fleet", "emitter": "fleet-service", "codes": {
        "FLEET_A": null,
        "FLEET_B": {"description": null, "emitter": null, "severity": null, "retention_class": null,
                    "high_volume": null, "detail_passthrough_keys": null, "category": "c"}}});
    ok(load("fleet.codes.yaml", &doc));
    let bare = json!({"domain": "fleet", "category": "", "action": "", "severity": "info", "description": "",
                      "emitter": "fleet-service", "id": "FLEET_A", "retention_class": "medium", "high_volume": false,
                      "pii_in_detail": false, "declared_unused": false, "detail_passthrough_keys": []});
    assert_eq!(meta_of("FLEET_A"), bare);
    let mut b = bare;
    b["id"] = json!("FLEET_B");
    b["category"] = json!("c");
    assert_eq!(meta_of("FLEET_B"), b);
}

#[test]
fn load_refuses_a_bad_document() {
    let _held = fresh();
    let cases: Vec<(Value, FastenErrorCode, &str)> = vec![
        (json!([]), FastenErrorCode::ErrBadJson, "bad.codes.yaml: top-level must be a mapping"),
        (json!(null), FastenErrorCode::ErrBadJson, "bad.codes.yaml: top-level 'domain' is required (string)"),
        (json!({"domain": ""}), FastenErrorCode::ErrBadJson, "bad.codes.yaml: top-level 'domain' is required (string)"),
        (json!({"domain": 1}), FastenErrorCode::ErrBadJson, "bad.codes.yaml: top-level 'domain' is required (string)"),
        (json!({"domain": "x", "emitter": 3}), FastenErrorCode::ErrBadJson, "bad.codes.yaml: top-level 'emitter' must be a string"),
        (json!({"domain": "x", "codes": []}), FastenErrorCode::ErrBadJson, "bad.codes.yaml: 'codes' must be a mapping"),
        (json!({"domain": "x", "codes": {"BAD": "x"}}), FastenErrorCode::ErrBadJson, "bad.codes.yaml:BAD: entry must be a mapping, got string"),
        (json!({"domain": "x", "codes": {"BAD_SEV": {"severity": 3}}}), FastenErrorCode::ErrBadJson,
         "bad.codes.yaml:BAD_SEV: severity must be a string"),
        (json!({"domain": "x", "codes": {"BAD_PASS": {"detail_passthrough_keys": "tenant"}}}), FastenErrorCode::ErrBadJson,
         "bad.codes.yaml:BAD_PASS: detail_passthrough_keys must be a list of strings"),
        (json!({"domain": "x", "codes": {"BAD_HV": {"high_volume": "yes"}}}), FastenErrorCode::ErrBadJson,
         "bad.codes.yaml:BAD_HV: high_volume must be a bool"),
        (json!({"domain": "x", "codes": {"BAD_CODE": {"severity": "huge"}}}), FastenErrorCode::ErrBadJson,
         "bad.codes.yaml: register: code \"BAD_CODE\": severity=\"huge\" is not one of {debug,info,warn,error,critical}"),
        (json!({"domain": "x", "codes": {"lowercase_bad": {}}}), FastenErrorCode::ErrInvalidKey,
         "bad.codes.yaml: register: code key \"lowercase_bad\" must be UPPER_SNAKE_CASE (letters, digits, underscores; starts with a letter)"),
        (json!({"domain": "x", "codes": {"X_OTHER": {"domain": "y"}}}), FastenErrorCode::ErrDomainMismatch,
         "bad.codes.yaml: register: code \"X_OTHER\" declares domain=\"y\" but registered under \"x\""),
    ];
    for (doc, want, text) in cases {
        assert_eq!(load("bad.codes.yaml", &doc), (want, text.to_owned()), "{doc}");
        assert_eq!(dump(), "", "{doc}");
    }
    let (s, d) = (c(""), c("{}"));
    assert_eq!(unsafe { fasten_catalog_load_doc(s.as_ptr(), d.as_ptr(), null_mut(), null_mut()) }, FastenErrorCode::ErrNullArg);
    let (s, d) = (c("a.yaml"), c("{not json"));
    assert_eq!(unsafe { fasten_catalog_load_doc(s.as_ptr(), d.as_ptr(), null_mut(), null_mut()) }, FastenErrorCode::ErrBadJson);
}

#[test]
fn load_refuses_a_code_from_another_file_or_from_register() {
    let _held = fresh();
    ok(load("fleet.codes.yaml", &fleet()));
    let v2 = json!({"domain": "fleet", "emitter": "fleet-service-v2",
                    "codes": {"FLEET_NODE_REGISTERED": {"severity": "warn"}}});
    assert_eq!(
        load("fleet-v2.codes.yaml", &v2),
        (FastenErrorCode::ErrDuplicateCode,
         "fleet-v2.codes.yaml:FLEET_NODE_REGISTERED: duplicate code (already loaded from fleet.codes.yaml)".into())
    );
    assert_eq!(meta_of("FLEET_NODE_REGISTERED")["emitter"], "fleet-service");

    ok(register_ex("extra", &json!({"EXTRA_PROG": meta("extra")}), None));
    let extra = json!({"domain": "extra", "codes": {"EXTRA_PROG": {}}});
    assert_eq!(
        load("extra.codes.yaml", &extra),
        (FastenErrorCode::ErrDuplicateCode, "extra.codes.yaml:EXTRA_PROG: duplicate code (already registered programmatically)".into())
    );
    assert_eq!(meta_of("EXTRA_PROG")["emitter"], "svc");

    // A register call for a document's code is refused.
    assert_eq!(
        register("fleet", &json!({"FLEET_NODE_REGISTERED": meta("fleet")}).to_string()),
        (FastenErrorCode::ErrDuplicateCode,
         "register: duplicate code \"FLEET_NODE_REGISTERED\" (already loaded from fleet.codes.yaml)".into())
    );
}

#[test]
fn loading_a_file_again_replaces_its_codes() {
    let _held = fresh();
    ok(load("fleet.codes.yaml", &fleet()));
    let out = ok(load("fleet.codes.yaml", &fleet()));
    assert_eq!(out["removed"], json!([]));
    let smaller = json!({"domain": "fleet", "codes": {"FLEET_NODE_REGISTERED": {"severity": "warn"}}});
    let out = ok(load("fleet.codes.yaml", &smaller));
    assert_eq!(out["removed"], json!(["FLEET_DEPLOY_FAILED"]));
    assert_eq!(dump(), "FLEET_NODE_REGISTERED,fleet,warn");
}

#[test]
fn reload_replaces_document_codes_and_keeps_registered_ones() {
    let _held = fresh();
    ok(load("fleet.codes.yaml", &fleet()));
    ok(register_ex("extra", &json!({"EXTRA_PROG": meta("extra")}), None));
    let next = json!({"domain": "fleet", "codes": {"FLEET_NODE_REGISTERED": {"severity": "info"},
                                                   "FLEET_NEW_CODE": {"severity": "warn"}}});
    let out = ok(reload(&[("fleet.codes.yaml", &next)]));
    assert_eq!(out["removed"], json!(["FLEET_DEPLOY_FAILED"]));
    assert_eq!(out["codes"].as_object().unwrap().keys().collect::<Vec<_>>(), ["FLEET_NEW_CODE", "FLEET_NODE_REGISTERED"]);
    assert_eq!(dump(), "EXTRA_PROG,extra,info\nFLEET_NEW_CODE,fleet,warn\nFLEET_NODE_REGISTERED,fleet,info");

    // A file left out of the reload loses its codes; register codes stay.
    let out = ok(reload(&[]));
    assert_eq!(out["removed"], json!(["FLEET_NEW_CODE", "FLEET_NODE_REGISTERED"]));
    assert_eq!(dump(), "EXTRA_PROG,extra,info");
}

#[test]
fn a_failed_reload_keeps_the_old_catalog() {
    let _held = fresh();
    ok(load("fleet.codes.yaml", &fleet()));
    ok(register_ex("extra", &json!({"EXTRA_PROG": meta("extra")}), None));
    let before = dump();
    let good = fleet();
    let bogus = json!({"domain": "fleet", "codes": {"FLEET_NODE_REGISTERED": {"severity": "completely_bogus"}}});
    let other = json!({"domain": "fleet", "codes": {"FLEET_NODE_REGISTERED": {}}});
    let takes_registered = json!({"domain": "extra", "codes": {"EXTRA_PROG": {}}});
    let without_registered = json!({"domain": "fleet", "codes": {"FLEET_DEPLOY_FAILED": {}}});
    type Case<'a> = (Vec<(&'a str, &'a Value)>, FastenErrorCode, String);
    let cases: Vec<Case> = vec![
        (vec![("fleet.codes.yaml", &bogus)], FastenErrorCode::ErrBadJson,
         "fleet.codes.yaml: register: code \"FLEET_NODE_REGISTERED\": severity=\"completely_bogus\" is not one of {debug,info,warn,error,critical}".into()),
        (vec![("fleet.codes.yaml", &good), ("fleet-v2.codes.yaml", &other)], FastenErrorCode::ErrDuplicateCode,
         "fleet-v2.codes.yaml:FLEET_NODE_REGISTERED: duplicate code (already declared in fleet.codes.yaml)".into()),
        (vec![("fleet.codes.yaml", &good), ("extra.codes.yaml", &takes_registered)], FastenErrorCode::ErrDuplicateCode,
         "extra.codes.yaml:EXTRA_PROG: duplicate code (already registered programmatically)".into()),
        (vec![("fleet.codes.yaml", &without_registered), ("fleet-v2.codes.yaml", &other)], FastenErrorCode::ErrDuplicateCode,
         "fleet-v2.codes.yaml:FLEET_NODE_REGISTERED: duplicate code (already loaded from fleet.codes.yaml)".into()),
        (vec![("fleet-v2.codes.yaml", &other)], FastenErrorCode::ErrDuplicateCode,
         "fleet-v2.codes.yaml:FLEET_NODE_REGISTERED: duplicate code (already loaded from fleet.codes.yaml)".into()),
        (vec![("fleet.codes.yaml", &good), ("fleet.codes.yaml", &good)], FastenErrorCode::ErrBadJson,
         "reload: source \"fleet.codes.yaml\" is given twice".into()),
    ];
    for (docs, want, text) in cases {
        assert_eq!(reload(&docs), (want, text));
        assert_eq!(dump(), before);
        assert_eq!(meta_of("EXTRA_PROG")["emitter"], "svc");
    }
    let j = c(r#"[{"source": "", "doc": {}}]"#);
    assert_eq!(unsafe { fasten_catalog_reload(j.as_ptr(), null_mut(), null_mut()) }, FastenErrorCode::ErrBadJson);
    let j = c(r#"{"source": "a", "doc": {}}"#);
    assert_eq!(unsafe { fasten_catalog_reload(j.as_ptr(), null_mut(), null_mut()) }, FastenErrorCode::ErrBadJson);
    assert_eq!(dump(), before);

    // A code moves between documents in two reloads: out of one, then into
    // the other.
    ok(reload(&[("fleet.codes.yaml", &without_registered)]));
    ok(reload(&[("fleet.codes.yaml", &without_registered), ("fleet-v2.codes.yaml", &other)]));
    assert_eq!(dump(), "EXTRA_PROG,extra,info\nFLEET_DEPLOY_FAILED,fleet,info\nFLEET_NODE_REGISTERED,fleet,info");
}

// G-d: PII codes.

#[test]
fn pii_codes_cover_every_source() {
    let _held = fresh();
    let mut short = meta("user");
    short["retention_class"] = json!("short");
    let mut pii = meta("user");
    pii["pii_in_detail"] = json!(true);
    ok(register_ex("user", &json!({"USER_SHORT": short, "USER_PII": pii, "USER_PLAIN": meta("user")}), None));
    ok(load("fleet.codes.yaml", &json!({"domain": "fleet", "codes": {"FLEET_PII": {"pii_in_detail": true}, "FLEET_OK": {}}})));
    let mut out = null_mut();
    assert_eq!(unsafe { fasten_registry_pii_codes(&mut out, null_mut()) }, FastenErrorCode::Ok);
    assert_eq!(take(out), r#"["FLEET_PII","USER_PII","USER_SHORT"]"#);
    unsafe { fasten_registry_clear() };
    let mut out = null_mut();
    assert_eq!(unsafe { fasten_registry_pii_codes(&mut out, null_mut()) }, FastenErrorCode::Ok);
    assert_eq!(take(out), "[]");
}

// G-e: a row built by code alone.

fn build(input: &Value) -> (FastenErrorCode, String) {
    let j = c(&input.to_string());
    let (mut out, mut err) = (null_mut(), null_mut());
    let code = unsafe { fasten_row_build(j.as_ptr(), &mut out, &mut err) };
    result(code, out, err)
}

#[test]
fn row_built_by_code_takes_the_registered_meta() {
    let _held = fresh();
    let input = json!({"code": "USER_PII", "target": "u-1", "service_id": "api", "source_node_id": "n1",
                       "detail": {"tenant": "t", "email": "a@b.c"}});
    assert_eq!(
        build(&input),
        (FastenErrorCode::ErrBadJson, "row: code \"USER_PII\" is not registered; register it or pass \"meta\"".into())
    );

    let mut pii = meta("user");
    pii["pii_in_detail"] = json!(true);
    pii["severity"] = json!("warn");
    pii["detail_passthrough_keys"] = json!(["tenant"]);
    ok(register_ex("user", &json!({"USER_PII": pii}), None));
    let row = ok(build(&input));
    assert_eq!((&row["code"], &row["severity"], &row["domain"], &row["category"]), (&json!("USER_PII"), &json!("warn"), &json!("user"), &json!("auth")));
    assert_eq!(row["pii_in_detail"], true);
    assert_eq!(row["detail"], json!({"tenant": "t", "_redacted": "***", "_pii_in_detail": true}));

    // A meta in the input is used as given, registered or not.
    let mut with_meta = input.clone();
    with_meta["code"] = json!("OTHER_CODE");
    with_meta["meta"] = meta("other");
    let row = ok(build(&with_meta));
    assert_eq!((&row["domain"], &row["detail"]["email"]), (&json!("other"), &json!("a@b.c")));

    // A code loaded from a document is found the same way.
    ok(load("fleet.codes.yaml", &fleet()));
    let mut by_doc = input;
    by_doc["code"] = json!("FLEET_DEPLOY_FAILED");
    let row = ok(build(&by_doc));
    assert_eq!((&row["severity"], &row["action"]), (&json!("error"), &json!("failed")));
}

// YAML merge keys: the parser resolves `*defaults`, so a document carries
// `"<<"` holding the aliased mapping or a list of them.
#[test]
fn load_expands_merge_keys_at_every_level() {
    let _held = fresh();
    let defaults = json!({"category": "billing", "severity": "warn", "retention_class": "long"});
    let loud = json!({"severity": "error", "high_volume": true});
    let doc = json!({
        "<<": {"domain": "billing", "emitter": "merged-emitter"},
        "emitter": "billing-svc",
        "codes": {
            "<<": {"BILLING_FROM_MERGE": {"<<": defaults, "action": "merged"}},
            "BILLING_ONE": {"<<": defaults, "action": "charge"},
            "BILLING_OWN": {"<<": defaults, "severity": "info"},
            "BILLING_LIST": {"<<": [loud, defaults], "action": "list"},
            "BILLING_CHAIN": {"<<": {"<<": defaults, "description": "chained"}},
        }
    });
    let out = ok(load("billing.codes.yaml", &doc));
    let one = meta_of("BILLING_ONE");
    assert_eq!((&one["domain"], &one["emitter"], &one["category"]), (&json!("billing"), &json!("billing-svc"), &json!("billing")));
    assert_eq!((&one["severity"], &one["retention_class"], &one["action"]), (&json!("warn"), &json!("long"), &json!("charge")));
    assert_eq!(meta_of("BILLING_OWN")["severity"], "info");
    let list = meta_of("BILLING_LIST");
    assert_eq!((&list["severity"], &list["high_volume"], &list["category"]), (&json!("error"), &json!(true), &json!("billing")));
    let chain = meta_of("BILLING_CHAIN");
    assert_eq!((&chain["severity"], &chain["description"]), (&json!("warn"), &json!("chained")));
    assert_eq!(meta_of("BILLING_FROM_MERGE")["action"], "merged");
    assert_eq!(out["codes"].as_object().unwrap().len(), 5);
    assert!(out["codes"].get("<<").is_none());

    // An explicit code the codes merge also supplies is one code, not a duplicate.
    let doc = json!({"domain": "billing", "codes": {
        "<<": {"BILLING_ONE": {"severity": "debug"}},
        "BILLING_ONE": {"<<": defaults},
    }});
    let out = ok(reload(&[("billing.codes.yaml", &doc)]));
    assert_eq!(out["codes"]["BILLING_ONE"]["severity"], "warn");
    assert_eq!(dump(), "BILLING_ONE,billing,warn");
}

/// A document's JSON text that repeats a key is refused, naming the key
/// and where it is; a JSON object read would keep only its last value.
#[test]
fn load_refuses_a_key_given_twice() {
    let _held = fresh();
    let raw_load = |text: &str| {
        let (mut out, mut err) = (null_mut(), null_mut());
        let code = unsafe { fasten_catalog_load_doc(c("x.codes.yaml").as_ptr(), c(text).as_ptr(), &mut out, &mut err) };
        result(code, out, err)
    };
    let raw_reload = |doc: &str| {
        let text = format!(r#"[{{"source":"ok.codes.yaml","doc":{{"domain":"ok"}}}},{{"source":"x.codes.yaml","doc":{doc}}}]"#);
        let (mut out, mut err) = (null_mut(), null_mut());
        let code = unsafe { fasten_catalog_reload(c(&text).as_ptr(), &mut out, &mut err) };
        result(code, out, err)
    };
    for (doc, text) in [
        (r#"{"domain":"x","codes":{"X_A":{"severity":"info"},"X_A":{"severity":"error"}}}"#,
         "x.codes.yaml: codes: code 'X_A' appears twice"),
        (r#"{"domain":"x","codes":{"X_A":{"severity":"info","severity":"error"}}}"#,
         "x.codes.yaml: codes.X_A: key 'severity' appears twice"),
        (r#"{"domain":"x","domain":"y"}"#, "x.codes.yaml: top-level: key 'domain' appears twice"),
        (r#"{"domain":"x","codes":{"X_A":{"<<":[{"a":1,"a":2}]}}}"#,
         "x.codes.yaml: codes.X_A.<<.0: key 'a' appears twice"),
    ] {
        assert_eq!(raw_load(doc), (FastenErrorCode::ErrBadJson, text.to_owned()), "{doc}");
        assert_eq!(raw_reload(doc), (FastenErrorCode::ErrBadJson, text.to_owned()), "{doc}");
        assert_eq!(dump(), "", "{doc}");
    }
    let (code, out) = raw_load(r#"{"domain":"x","codes":{"X_A":{},"X_B":{}}}"#);
    assert_eq!(code, FastenErrorCode::Ok, "{out}");
}

#[test]
fn load_refuses_a_merge_key_that_is_not_mappings() {
    let _held = fresh();
    for (doc, text) in [
        (json!({"domain": "x", "<<": "defaults"}), "bad.codes.yaml: top-level: merge key '<<' must be a mapping or a list of mappings, got string"),
        (json!({"domain": "x", "codes": {"X_A": {"<<": [{"severity": "warn"}, 1]}}}),
         "bad.codes.yaml: codes.X_A: merge key '<<' must be a mapping or a list of mappings, got a list with a number item"),
        (json!({"domain": "x", "codes": {"<<": null}}), "bad.codes.yaml: codes: merge key '<<' must be a mapping or a list of mappings, got null"),
    ] {
        assert_eq!(load("bad.codes.yaml", &doc), (FastenErrorCode::ErrBadJson, text.to_owned()), "{doc}");
        assert_eq!(reload(&[("bad.codes.yaml", &doc)]), (FastenErrorCode::ErrBadJson, text.to_owned()), "{doc}");
        assert_eq!(dump(), "", "{doc}");
    }
}
