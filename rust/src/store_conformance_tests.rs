//! spec/store-conformance.json on the SDK's stores, through `AuditStore`:
//! what every audit store does. Every case must pass.
//!
//! Runs on `SqliteStore` and, with `store-postgres` and
//! `FASTEN_TEST_POSTGRES_DSN`, on `PostgresStore`. With
//! `FASTEN_REQUIRE_POSTGRES=1` and no DSN it fails.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::{verify_chain, AuditQuery, AuditSearch, AuditStore, Error, Row, Sealer};

fn corpus() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/store-conformance.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The step's row over the defaults, with `origin_id` the id unless given.
fn row(defaults: &Value, over: &Value) -> Row {
    let mut v = defaults.clone();
    for (k, x) in over.as_object().unwrap() {
        v[k] = x.clone();
    }
    if v.get("origin_id").is_none() {
        v["origin_id"] = v["id"].clone();
    }
    serde_json::from_value(v).unwrap()
}

fn ids<T>(rows: &[T], id: impl Fn(&T) -> &str) -> Value {
    Value::from(rows.iter().map(|r| id(r).to_string()).collect::<Vec<_>>())
}

fn time(step: &Value, key: &str) -> DateTime<Utc> {
    step[key].as_str().unwrap().parse().unwrap()
}

fn strings(v: &Value) -> Vec<String> {
    serde_json::from_value(v.clone()).unwrap()
}

fn query(f: &Value) -> AuditQuery {
    serde_json::from_value(f.clone()).unwrap()
}

/// Runs every case on a fresh store from `open`, and returns each failed
/// step, named.
fn run(label: &str, open: &dyn Fn() -> Arc<dyn AuditStore>) -> Vec<String> {
    let corpus = corpus();
    let defaults = &corpus["row_defaults"];
    let mut failures = Vec::new();
    for case in corpus["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let store = open();
        let mut hashes: HashMap<String, String> = HashMap::new();
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{label}: {name}: step {i} ({})", step["op"]);
            if let Err(e) = run_step(&*store, step, defaults, &mut hashes) {
                failures.push(format!("{at}: {e}"));
            }
        }
    }
    failures
}

fn check(got: Value, want: &Value) -> Result<(), String> {
    if got == *want { Ok(()) } else { Err(format!("got {got}, want {want}")) }
}

fn run_step(store: &dyn AuditStore, step: &Value, defaults: &Value, hashes: &mut HashMap<String, String>) -> Result<(), String> {
    let want = &step["expect"];
    let fail = |e: Error| e.to_string();
    match step["op"].as_str().unwrap() {
        "insert" => {
            let r = row(defaults, &step["row"]);
            match store.allocate_and_insert_originated(&r, &Sealer::new(&r)) {
                Ok(stored) => {
                    if want == &json!("rejected") {
                        return Err("stored, expected a refusal".into());
                    }
                    if let Some(seq) = want.get("monotonic_seq") {
                        check(json!(stored.monotonic_seq), seq)?;
                    }
                    if let Some(prev) = want.get("prev_hash") {
                        check(json!(stored.prev_hash), prev)?;
                    }
                    if let Some(prev) = want.get("prev_is").and_then(Value::as_str) {
                        check(json!(stored.prev_hash), &json!(hashes.get(prev)))?;
                    }
                    if let Some(sealed) = want.get("sealed") {
                        check(json!(!stored.hash.is_empty()), sealed)?;
                    }
                    hashes.insert(r.id.clone(), stored.hash);
                }
                Err(Error::AuditStoreRejected(_)) if want == &json!("rejected") => {}
                Err(e) => return Err(format!("refused ({e:?}), expected {want}")),
            }
        }
        "query" => check(ids(&store.query(&query(&step["filter"])).map_err(fail)?, |r| &r.id), &want["ids"])?,
        "count" => check(json!(store.count(&query(&step["filter"])).map_err(fail)?), &want["count"])?,
        "search" => {
            let s = AuditSearch {
                q: step["q"].as_str().unwrap().into(),
                since: step["since"].as_str().unwrap().into(),
                until: step["until"].as_str().map(str::to_string),
                limit: step["limit"].as_u64().map_or(0, |l| u32::try_from(l).unwrap()),
                tenant_id: step["tenant_id"].as_str().map(str::to_string),
            };
            check(ids(&store.search(&s).map_err(fail)?, |r| &r.id), &want["ids"])?;
        }
        "sources" => check(serde_json::to_value(store.sources(None, None).map_err(fail)?).unwrap(), &want["sources"])?,
        "chain_tail" => {
            let limit = u32::try_from(step["limit"].as_u64().unwrap()).unwrap();
            check(ids(&store.chain_tail(step["node"].as_str().unwrap(), limit).map_err(fail)?, |r| &r.id), &want["ids"])?;
        }
        "list_unshipped" => {
            let limit = usize::try_from(step["limit"].as_u64().unwrap()).unwrap();
            check(ids(&store.list_unshipped_sealed(limit, None).map_err(fail)?, |r| &r.row.id), &want["ids"])?;
        }
        "mark_shipped" => store.mark_shipped(&strings(&step["ids"])).map_err(fail)?,
        "purge" => {
            let n = store.purge(time(step, "before"), step["respect_unshipped"].as_bool().unwrap()).map_err(fail)?;
            check(json!(n), &want["deleted"])?;
        }
        "redaction_candidates" => {
            let (before, codes) = (time(step, "before"), strings(&step["codes"]));
            let found = store.list_redaction_candidates(before, &codes).map_err(fail)?;
            check(ids(&found, |c| &c.id), &want["ids"])?;
            check(json!(store.count_skipped_legacy_form(before, &codes).map_err(fail)?), &want["skipped"])?;
        }
        "redact" => {
            store.redact_rows(&strings(&step["ids"])).map_err(fail)?;
        }
        "detail" => {
            let id = step["id"].as_str().unwrap();
            let rows = store.query(&AuditQuery::default()).map_err(fail)?;
            let r = rows.iter().find(|r| r.id == id).ok_or_else(|| format!("no row {id}"))?;
            let as_read: Value = serde_json::from_str(&r.to_value().to_string()).unwrap();
            check(as_read["detail"].clone(), &want["detail"])?;
        }
        "verify" => {
            let q = AuditQuery { source_node_id: step["node"].as_str().map(str::to_string), ..Default::default() };
            let rows = store.query(&q).map_err(fail)?;
            let v = verify_chain(&rows);
            let sealed = rows.iter().filter(|r| !r.hash.is_empty()).count();
            check(json!({"ok": v.ok, "total": v.total_rows, "sealed": sealed}), want)
                .map_err(|e| format!("{e}: {:?}", v.reason))?;
        }
        other => return Err(format!("unknown op {other}")),
    }
    Ok(())
}

#[test]
fn the_sqlite_store_conforms() {
    let failures = run("SqliteStore", &|| Arc::new(crate::SqliteStore::open(":memory:", "audit_log").unwrap()));
    assert!(failures.is_empty(), "{failures:#?}");
}

#[cfg(feature = "store-postgres")]
#[test]
fn the_postgres_store_conforms() {
    use crate::pg_test_support::{dsn, table, DropTable};
    let Some(dsn) = dsn() else { return };
    let tables = std::sync::Mutex::new(Vec::new());
    let failures = run("PostgresStore", &|| {
        let t = table("conform");
        tables.lock().unwrap().push(DropTable(dsn.clone(), t.clone()));
        Arc::new(crate::PostgresStore::new(&dsn, t).unwrap())
    });
    assert!(failures.is_empty(), "{failures:#?}");
}
