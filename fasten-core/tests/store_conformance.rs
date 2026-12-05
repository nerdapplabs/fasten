//! spec/store-conformance.json on fasten-core's stores: what every audit
//! store does, here on SQLite and Postgres. The SDK stores run the same
//! cases until they are fasten-core's.
//!
//! The Postgres run needs `FASTEN_TEST_POSTGRES_DSN`; without it it is
//! skipped, unless `FASTEN_REQUIRE_POSTGRES=1`, which makes it fail.

#![cfg(feature = "sqlite")]

use std::collections::HashMap;

use fasten_core::chain::verify_chain;
use fasten_core::store::{AuditQuery, AuditSearch, Filter};
use fasten_core::{Row, SqliteStore, Store};
use serde_json::{json, Value};

fn corpus() -> Value {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/store-conformance.json")).unwrap();
    serde_json::from_str(&text).unwrap()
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

/// Run every case on a fresh store from `open`, naming each failure.
fn run(label: &str, open: &dyn Fn(&str) -> Box<dyn Store>) {
    let corpus = corpus();
    let defaults = &corpus["row_defaults"];
    for (n, case) in corpus["cases"].as_array().unwrap().iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let store = open(&format!("conform_{n}"));
        let mut hashes: HashMap<String, String> = HashMap::new();
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{label}: {name}: step {i} ({})", step["op"]);
            let expect = &step["expect"];
            match step["op"].as_str().unwrap() {
                "insert" => {
                    let r = row(defaults, &step["row"]);
                    match store.insert_stored(&r) {
                        Ok(stored) => {
                            assert_ne!(expect, &json!("rejected"), "{at}: stored, expected a refusal");
                            let hash = stored.hash.clone().unwrap_or_default();
                            if let Some(seq) = expect.get("monotonic_seq") {
                                assert_eq!(json!(stored.monotonic_seq), *seq, "{at}");
                            }
                            if let Some(prev) = expect.get("prev_hash") {
                                assert_eq!(json!(stored.prev_hash.clone().unwrap_or_default()), *prev, "{at}");
                            }
                            if let Some(prev) = expect.get("prev_is").and_then(Value::as_str) {
                                assert_eq!(stored.prev_hash.as_deref(), hashes.get(prev).map(String::as_str), "{at}");
                            }
                            if let Some(sealed) = expect.get("sealed").and_then(Value::as_bool) {
                                assert_eq!(!hash.is_empty(), sealed, "{at}");
                            }
                            hashes.insert(r.id.clone(), hash);
                        }
                        Err(e) => {
                            assert_eq!(expect, &json!("rejected"), "{at}: {e}");
                            assert!(fasten_core::drainer::rejected(&e, &r), "{at}: refused, but not as a row that cannot be stored: {e}");
                        }
                    }
                }
                "query" => {
                    let q: AuditQuery = serde_json::from_value(step["filter"].clone()).unwrap();
                    assert_eq!(ids(&store.read_rows(&q).unwrap(), |r| &r.row.id), expect["ids"], "{at}");
                }
                "count" => {
                    let q: AuditQuery = serde_json::from_value(step["filter"].clone()).unwrap();
                    assert_eq!(json!(store.count_rows(&q).unwrap()), expect["count"], "{at}");
                }
                "search" => {
                    let s = AuditSearch {
                        q: step["q"].as_str().unwrap().into(),
                        since: step["since"].as_str().unwrap().into(),
                        until: step["until"].as_str().map(str::to_string),
                        limit: step["limit"].as_u64().map_or(0, |l| u32::try_from(l).unwrap()),
                        tenant_id: step["tenant_id"].as_str().map(str::to_string),
                    };
                    assert_eq!(ids(&store.search_rows(&s).unwrap(), |r| &r.row.id), expect["ids"], "{at}");
                }
                "sources" => {
                    let got = serde_json::to_value(store.sources(None, None).unwrap()).unwrap();
                    assert_eq!(got, expect["sources"], "{at}");
                }
                "chain_tail" => {
                    let limit = u32::try_from(step["limit"].as_u64().unwrap()).unwrap();
                    let rows = store.chain_tail(step["node"].as_str().unwrap(), limit).unwrap();
                    assert_eq!(ids(&rows, |r| &r.row.id), expect["ids"], "{at}");
                }
                "list_unshipped" => {
                    let limit = u32::try_from(step["limit"].as_u64().unwrap()).unwrap();
                    assert_eq!(ids(&store.list_unshipped(limit).unwrap(), |r| &r.id), expect["ids"], "{at}");
                }
                "mark_shipped" => {
                    let list: Vec<String> = serde_json::from_value(step["ids"].clone()).unwrap();
                    store.mark_shipped(&list).unwrap();
                }
                "purge" => {
                    let n = store.purge(step["before"].as_str().unwrap(), step["respect_unshipped"].as_bool().unwrap()).unwrap();
                    assert_eq!(json!(n), expect["deleted"], "{at}");
                }
                "redaction_candidates" => {
                    let codes: Vec<String> = serde_json::from_value(step["codes"].clone()).unwrap();
                    let found = store.list_redaction_candidates(step["before"].as_str().unwrap(), &codes).unwrap();
                    assert_eq!(ids(&found.rows, |(id, _)| id), expect["ids"], "{at}");
                    assert_eq!(json!(found.skipped), expect["skipped"], "{at}");
                }
                "redact" => {
                    let list: Vec<String> = serde_json::from_value(step["ids"].clone()).unwrap();
                    store.redact_rows(&list).unwrap();
                }
                "detail" => {
                    let id = step["id"].as_str().unwrap();
                    let rows = store.chain_rows(&Filter::default()).unwrap();
                    let r = rows.iter().find(|r| r.id == id).unwrap_or_else(|| panic!("{at}: no row {id}"));
                    let as_read: Value = serde_json::from_str(&r.to_value().to_string()).unwrap();
                    assert_eq!(as_read["detail"], expect["detail"], "{at}");
                }
                "verify" => {
                    let node = step["node"].as_str().unwrap();
                    let f = Filter { source_node_id: Some(node.into()), ..Default::default() };
                    let v = verify_chain(&store.chain_rows(&f).unwrap());
                    assert_eq!((json!(v.ok), json!(v.total_rows), json!(v.sealed_rows)), (expect["ok"].clone(), expect["total"].clone(), expect["sealed"].clone()), "{at}: {:?}", v.reason);
                }
                other => panic!("{at}: unknown op {other}"),
            }
        }
    }
}

#[test]
fn sqlite_conforms() {
    run("sqlite", &|_| Box::new(SqliteStore::open(":memory:", "audit_log", false).unwrap()));
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_conforms() {
    let Some(dsn) = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty()) else {
        assert!(std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"), "FASTEN_TEST_POSTGRES_DSN is not set");
        return;
    };
    let run_id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
    run("postgres", &|name| Box::new(fasten_core::PostgresStore::connect(&dsn, &format!("{name}_{run_id}")).unwrap()));
    let mut c = fasten_core::store::postgres::connect_client(&dsn).unwrap();
    for n in 0..corpus()["cases"].as_array().unwrap().len() {
        let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS conform_{n}_{run_id}"));
    }
}
