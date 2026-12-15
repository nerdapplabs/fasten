//! Reader tests, run on every backend (SQLite, and Postgres when a DSN is
//! set). They follow the Python, Go and JS reader tests.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::reader::{require_bearer, Auth, Reader, Request};
use crate::streams::{StreamFilter, StreamRow, StreamStore};
use crate::test_support::{backends, emit, get, get_ok, leak, log_both, setup, uniq, Env};
use crate::{AuditQuery, AuditSearch, AuditStore, ChainRow, Engine, Error, Source};

const ROUTES: [&str; 7] = ["/audit", "/audit/doctor", "/correlate?request_id=r", "/search?q=x&since=2020-01-01T00:00:00Z", "/sys", "/api", "/topology"];

fn sys_events(event: &str) -> Vec<Value> {
    crate::engine::SYS_CAPTURE.lock().unwrap().iter().filter(|v| v["event"] == event).cloned().collect()
}

#[test]
fn auth_is_required() {
    let err = Reader::builder().build().err().unwrap().to_string();
    assert!(err.contains("auth is required"), "{err}");
    assert!(Reader::builder().auth(Auth::bearer("")).build().is_err());
    let r = Reader::builder().auth(Auth::None).engine(leak(Engine::new())).build().unwrap();
    assert_eq!(r.handle(&Request::new("GET", "/audit")).status, 200);
}

#[test]
fn a_reader_without_auth_warns_once_on_a_non_loopback_address() {
    let engine = leak(Engine::new());
    engine.init(crate::Config { service_id: uniq("svc"), node_id: "n".into(), ..Default::default() }).unwrap();
    let warnings = |addr: &str| -> Vec<Value> {
        sys_events("reader_no_auth_exposed").into_iter().filter(|v| v["addr"] == addr).collect()
    };
    let serve = |auth: Auth, addr: &str| {
        let r = Reader::builder().auth(auth).engine(engine).build().unwrap();
        for _ in 0..2 {
            r.handle(&Request::new("GET", "/topology").with_local_addr(addr.parse().unwrap()));
        }
    };

    serve(Auth::None, "10.9.8.7:8081");
    let got = warnings("10.9.8.7:8081");
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["level"], "warn");

    for addr in ["127.0.0.1:8082", "127.9.9.9:8082", "[::1]:8082", "[::ffff:127.0.0.1]:8082"] {
        serve(Auth::None, addr);
        assert!(warnings(addr).is_empty(), "{addr}");
    }
    serve(Auth::bearer("tok"), "10.9.8.6:8081");
    assert!(warnings("10.9.8.6:8081").is_empty());
    serve(Auth::verify(|_| true), "10.9.8.5:8081");
    assert!(warnings("10.9.8.5:8081").is_empty());
}

/// An audit store that fails a query for request_id "boom".
struct Boom(Arc<dyn AuditStore>);

impl AuditStore for Boom {
    fn insert(&self, row: &crate::Row) -> Result<(), Error> {
        self.0.insert(row)
    }
    fn query(&self, q: &AuditQuery) -> Result<Vec<ChainRow>, Error> {
        if q.request_id.as_deref() == Some("boom") {
            return Err(Error::AuditStoreRead("store down".into()));
        }
        self.0.query(q)
    }
    fn count(&self, q: &AuditQuery) -> Result<u64, Error> {
        self.0.count(q)
    }
    fn search(&self, q: &AuditSearch) -> Result<Vec<ChainRow>, Error> {
        self.0.search(q)
    }
    fn sources(&self, since: Option<&str>, until: Option<&str>) -> Result<Vec<Source>, Error> {
        self.0.sources(since, until)
    }
    fn chain_tail(&self, node_id: &str, n: u32) -> Result<Vec<ChainRow>, Error> {
        self.0.chain_tail(node_id, n)
    }
}

#[test]
fn a_reader_without_a_tenant_scope_warns_once_on_an_audit_served_for_a_named_tenant() {
    let env = setup(&backends()[0], None);
    let warnings = || -> Vec<Value> {
        sys_events("reader_tenant_unscoped").into_iter().filter(|v| v["service_id"] == env.service.as_str()).collect()
    };
    // A 401 request goes without the token.
    let serve = |r: &Reader, requests: &[(&str, u16)]| {
        for (target, status) in requests {
            let target = format!("/logs{target}");
            let res = if *status == 401 { r.handle(&Request::new("GET", &target)) } else { get(r, &target) };
            assert_eq!(res.status, *status, "{target}: {}", res.body);
        }
    };
    let unscoped = || {
        let store: Arc<dyn AuditStore> = Arc::new(Boom(Arc::clone(&env.store)));
        env.builder().prefix("/logs").audit_store(Some(store)).build().unwrap()
    };

    serve(&unscoped(), &[
        ("/audit", 200),
        ("/audit?tenant_id=", 200),
        ("/sys?tenant_id=t1", 200),
        ("/audit?tenant_id=t1", 401),
        ("/audit?tenant_id=t1&limit=x", 422),
        ("/audit?tenant_id=t1&request_id=boom", 500),
    ]);
    serve(&env.builder().prefix("/logs").audit_store(None).build().unwrap(), &[("/audit?tenant_id=t1", 200)]);
    serve(&env.builder().prefix("/logs").tenant_scope(|_| Some("t1".into())).build().unwrap(), &[
        ("/audit?tenant_id=t2", 200),
        ("/audit?tenant_id=t1", 200),
    ]);
    assert!(warnings().is_empty(), "{:?}", warnings());

    serve(&unscoped(), &[
        ("/audit?tenant_id=t1", 401),
        ("/audit?tenant_id=t1&limit=x", 422),
        ("/audit?tenant_id=t1&request_id=boom", 500),
        ("/audit?tenant_id=t1", 200),
        ("/audit?tenant_id=t2", 200),
    ]);
    let got = warnings();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["level"], "warn");
    assert_eq!(got[0]["path"], "/logs/audit");
}

#[test]
fn require_bearer_reads_the_environment() {
    let name = uniq("FASTEN_TEST_READER_TOKEN");
    assert!(require_bearer(&name).is_err());
    std::env::set_var(&name, "from-env");
    assert!(matches!(require_bearer(&name), Ok(Auth::Bearer(t)) if t == "from-env"));
    std::env::remove_var(&name);
}

#[test]
fn enforce_tenant_isolation_needs_a_scope() {
    let err = Reader::builder().auth(Auth::None).enforce_tenant_isolation().build().err().unwrap().to_string();
    assert!(err.contains("tenant_scope"), "{err}");
    assert!(Reader::builder().auth(Auth::None).enforce_tenant_isolation().tenant_scope(|_| Some("t".into())).build().is_ok());
}

#[test]
fn every_route_needs_the_token() {
    let r = Reader::builder().auth(Auth::bearer("tok")).engine(leak(Engine::new())).build().unwrap();
    for path in ROUTES {
        for header in [None, Some("Bearer nope"), Some("bearer tok"), Some("Bearer tok "), Some("Basic tok"), Some("Bearer to")] {
            let mut req = Request::new("GET", path);
            if let Some(h) = header {
                req = req.with_header("Authorization", h);
            }
            let res = r.handle(&req);
            assert_eq!(res.status, 401, "{path} {header:?}");
            assert_eq!(res.json(), json!({ "detail": "unauthenticated" }));
        }
        assert_eq!(get(&r, path).status, 200, "{path}");
    }
}

#[test]
fn a_verify_function_decides() {
    let r = Reader::builder()
        .auth(Auth::verify(|req| req.header("x-key") == Some("k")))
        .engine(leak(Engine::new()))
        .build()
        .unwrap();
    assert_eq!(r.handle(&Request::new("GET", "/sys")).status, 401);
    assert_eq!(r.handle(&Request::new("GET", "/sys").with_header("X-Key", "k")).status, 200);
    let panics = Reader::builder().auth(Auth::verify(|_| panic!("secret"))).build().unwrap();
    let res = panics.handle(&Request::new("GET", "/sys"));
    assert_eq!(res.status, 401);
    assert!(!res.body.contains("secret"));
}

#[test]
fn unknown_paths_methods_and_prefix() {
    let r = Reader::builder().auth(Auth::None).engine(leak(Engine::new())).build().unwrap();
    assert!(r.try_handle(&Request::new("GET", "/nope")).is_none());
    assert_eq!(r.handle(&Request::new("GET", "/nope")).json(), json!({ "detail": "Not Found" }));
    for method in ["POST", "HEAD", "PUT", "DELETE", "get"] {
        let res = r.handle(&Request::new(method, "/audit"));
        assert_eq!(res.status, 405, "{method}");
        assert!(res.headers.contains(&("Allow".into(), "GET".into())));
    }
    let p = Reader::builder().auth(Auth::None).engine(leak(Engine::new())).prefix("/api/v1/logs/").build().unwrap();
    assert_eq!(p.handle(&Request::new("GET", "/api/v1/logs/audit")).status, 200);
    assert!(p.try_handle(&Request::new("GET", "/api/v1/logsx/audit")).is_none());
    assert!(p.try_handle(&Request::new("GET", "/audit")).is_none());
}

#[test]
fn paths_are_matched_as_sent() {
    let r = Reader::builder().auth(Auth::None).engine(leak(Engine::new())).prefix("/logs").build().unwrap();
    for path in [
        "/logs//audit", "/logs/./audit", "/logs/x/../audit", "/logs/audit/..", "/logs/audit/.", "/logs\\audit",
        "/logs/%61udit", "/logs%2Faudit", "/logs/%2e/audit", "/logs/audit%5c", "//logs/audit", "/logs/audit/",
    ] {
        assert!(r.try_handle(&Request::new("GET", path)).is_none(), "{path}");
    }
}

#[test]
fn auth_then_tenant_then_parameters() {
    let r = Reader::builder()
        .auth(Auth::bearer("tok"))
        .engine(leak(Engine::new()))
        .tenant_scope(|req| req.header("x-tenant").map(str::to_string))
        .build()
        .unwrap();
    let bad = "/audit?limit=0";
    assert_eq!(r.handle(&Request::new("GET", bad)).status, 401);
    let res = r.handle(&Request::new("GET", bad).with_header("Authorization", "Bearer tok"));
    assert_eq!((res.status, res.json()["detail"].clone()), (401, json!("unauthenticated: tenant scope unresolved")));
    let blank = r.handle(&Request::new("GET", bad).with_header("Authorization", "Bearer tok").with_header("X-Tenant", ""));
    assert_eq!(blank.status, 401);
    let res = r.handle(&Request::new("GET", bad).with_header("Authorization", "Bearer tok").with_header("X-Tenant", "t"));
    assert_eq!(res.status, 422);
}

#[test]
fn bad_parameters_are_422s() {
    let r = Reader::builder().auth(Auth::bearer("tok")).engine(leak(Engine::new())).build().unwrap();
    for (target, detail) in [
        ("/audit?limit=0", "limit must be between 1 and 1000"),
        ("/audit?limit=1001", "limit must be between 1 and 1000"),
        ("/audit?limit=abc", "limit must be an integer"),
        ("/audit?limit=1.5", "limit must be an integer"),
        ("/audit?offset=-1", "offset must be non-negative"),
        ("/audit?offset=9223372036854775808", "offset must be between -9223372036854775808 and 9223372036854775807"),
        ("/audit?after=0", "after must be >= 1 (monotonic_seq starts at 1; 0 is not a valid cursor)"),
        ("/audit?after=99999999999999999999", "after must be between -9223372036854775808 and 9223372036854775807"),
        ("/api?status=2147483648", "status must be between -2147483648 and 2147483647"),
        ("/api?status=-2147483649", "status must be between -2147483648 and 2147483647"),
        ("/api?status=ok", "status must be an integer"),
        ("/sys?event=a%00b", "event must not contain a NUL character"),
        ("/audit?unused=%00", "unused must not contain a NUL character"),
        ("/search?q=x&limit=201&since=2026-01-01T00:00:00Z", "limit must be between 1 and 200"),
        ("/search?since=2026-01-01T00:00:00Z", "q is required"),
        ("/search?q=x", "since is required"),
        ("/search?q=&since=x", "q must not be empty"),
        ("/correlate", "request_id is required"),
        ("/correlate?request_id=", "request_id is required"),
        ("/audit?since=yesterday", "since must be RFC3339 (e.g. 2026-08-21T10:00:00Z): Invalid isoformat string: 'yesterday'"),
        ("/topology?until=0000-01-01T00:00:00Z", "until must be RFC3339 (e.g. 2026-08-21T10:00:00Z): Invalid isoformat string: '0000-01-01T00:00:00Z'"),
    ] {
        let res = get(&r, target);
        assert_eq!(res.status, 422, "{target}: {}", res.body);
        assert_eq!(res.json()["detail"], detail, "{target}");
    }
    let long = "x".repeat(1025);
    assert_eq!(get(&r, &format!("/sys?q={long}")).json()["detail"], "q must be at most 1024 characters");
    for since in ["2026-08-21T10:00:00+24:00", "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00", "2026-08-21"] {
        assert_eq!(get(&r, &format!("/audit?since={}", since.replace('+', "%2B"))).status, 422, "{since}");
    }
}

#[test]
fn without_init_the_routes_say_so() {
    let r = Reader::builder().auth(Auth::None).engine(leak(Engine::new())).build().unwrap();
    let get = |t: &str| r.handle(&Request::new("GET", t)).json();
    let audit = get("/audit");
    assert_eq!(audit["error"], "audit store not initialised — call fasten.init() first");
    assert_eq!((audit["total"].clone(), audit["next_after"].clone()), (json!(0), Value::Null));
    assert_eq!(audit["completeness"], json!({ "audit": "ring" }));
    assert_eq!(get("/sys")["error"], "transport not initialised — call fasten.init() first");
    assert_eq!(get("/api")["error"], "transport not initialised — call fasten.init() first");
    assert_eq!(get("/topology")["error"], "audit store not initialised — call fasten.init() first");
    let search = get("/search?q=x&since=2026-01-01T00:00:00Z");
    assert!(search["error"].as_str().unwrap().starts_with("search disabled"), "{search}");
    let corr = get("/correlate?request_id=r");
    assert_eq!(corr["totals"], json!({ "audit": null, "api": 0, "sys": 0 }));
    let doctor = get("/audit/doctor");
    assert_eq!(doctor["store"]["reachable"], false);
    assert_eq!(doctor["store"]["degraded"], false);
    assert_eq!(doctor["chain"]["verified"], Value::Null);
    assert_eq!(doctor["transport"]["stdout_active"], false);
}

#[test]
fn the_rings_serve_rows_without_a_store() {
    let engine = leak(Engine::new());
    engine.init(crate::Config { service_id: uniq("svc"), node_id: "n".into(), ..Default::default() }).unwrap();
    log_both(engine, "rid-ring", None, "hello");
    let r = Reader::builder().auth(Auth::None).engine(engine).build().unwrap();
    let sys = r.handle(&Request::new("GET", "/sys?event=order_viewed")).json();
    assert_eq!(sys["rows"].as_array().unwrap().len(), 1);
    assert_eq!(sys["completeness"], json!({ "sys": "ring" }));
    let api = r.handle(&Request::new("GET", "/api?status=200&request_id=rid-ring")).json();
    assert_eq!(api["rows"][0]["path"], "/orders");
    let search = r.handle(&Request::new("GET", "/search?q=x&since=2026-01-01T00:00:00Z")).json();
    assert!(search["error"].as_str().unwrap().starts_with("search disabled"));
    let r = Reader::builder().auth(Auth::None).engine(engine).search_enabled(true).build().unwrap();
    let search = r.handle(&Request::new("GET", "/search?q=hello&since=2026-01-01T00:00:00Z&streams=sys,api,audit")).json();
    assert_eq!(search["errors"], json!({
        "sys": "requires sys persistence: configure a syslog store",
        "api": "requires api persistence: configure an api store",
        "audit": "requires an audit store with a search method",
    }));
    assert_eq!(search["counts"], json!({ "sys": 0, "api": 0, "audit": 0 }));
}

#[test]
fn audit_rows_filters_and_paging() {
    for b in backends() {
        let env = setup(&b, Some("t1"));
        let mut rows = Vec::new();
        for i in 0..5 {
            rows.push(emit(env.engine, &format!("tgt-{i}"), &format!("rid-{i}"), json!({ "i": i, "who": "é<&>" })));
        }
        let r = env.reader();
        let all = get_ok(&r, "/audit");
        assert_eq!(all["total"], 5, "{}", b.label());
        assert_eq!(all["completeness"], json!({ "audit": "store" }));
        let first = &all["rows"][0];
        assert_eq!(first["target"], "tgt-4");
        assert_eq!(first["detail"], json!({ "i": 4, "who": "é<&>" }));
        assert_eq!(first["timestamp"].as_str().unwrap().len(), 27);
        assert_eq!(first["canonical_form_id"], "2");
        assert!(first["hash"].as_str().unwrap().len() == 64);
        assert_eq!(first["tenant_id"], "t1");
        // Two paging styles: a cursor and an offset.
        let page = get_ok(&r, "/audit?limit=2");
        assert_eq!(page["rows"].as_array().unwrap().len(), 2);
        let next = page["next_after"].as_u64().unwrap();
        let page2 = get_ok(&r, &format!("/audit?limit=2&after={next}"));
        assert_eq!(page2["rows"][0]["target"], "tgt-2");
        assert_eq!(page2["total"], 5);
        let off = get_ok(&r, "/audit?limit=2&offset=2");
        assert_eq!(off["rows"][0]["target"], "tgt-2");
        assert_eq!(off["offset"], 2);
        for (q, n) in [
            ("target=tgt-1", 1),
            ("request_id=rid-3", 1),
            ("actor=alice", 5),
            ("actor=bob", 0),
            ("code=READER_TEST_EVENT", 5),
            ("domain=readertest", 5),
            ("tenant_id=t1", 5),
            ("tenant_id=other", 0),
            ("tenant_id=", 0),
            (&format!("source_node_id={}", env.node), 5),
            ("since=2000-01-01T00:00:00%2B05:00", 5),
            ("until=2000-01-01T00:00:00Z", 0),
        ] {
            assert_eq!(get_ok(&r, &format!("/audit?{q}"))["total"], n, "{} {q}", b.label());
        }
        // A since in another offset is made canonical.
        let ts = rows[2].timestamp;
        let local = ts.with_timezone(&chrono::FixedOffset::east_opt(5 * 3600 + 1800).unwrap());
        let since = local.format("%Y-%m-%dT%H:%M:%S%.6f%:z").to_string().replace('+', "%2B");
        assert_eq!(get_ok(&r, &format!("/audit?since={since}"))["total"], 3, "{}", b.label());
    }
}

#[test]
fn exact_numbers_and_text_come_back() {
    for b in backends() {
        let env = setup(&b, None);
        let mut row = ChainRow::from(&crate::engine::sdk_row_to_core(&emit(env.engine, "seed", "rid-seed", json!({}))));
        // A row sealed elsewhere with a number serde_json cannot hold.
        row.id = "evt-exact".into();
        row.origin_id = "evt-exact".into();
        row.monotonic_seq += 1;
        row.detail = crate::Json::parse(r#"{"big": 123456789012345678901234567890, "f": 75.0, "s": "é"}"#).unwrap();
        row.detail_salt = Some("aa".repeat(32));
        row.detail_commitment = Some(fasten_core::chain::detail_commitment(row.detail_salt.as_deref().unwrap(), &row.detail));
        let prev = row.hash.clone();
        row.prev_hash = prev.clone();
        let sealed = fasten_core::chain::seal(&prev, &row).unwrap();
        match &b {
            crate::test_support::Backend::Sqlite(path) => {
                crate::SqliteStore::open(path.to_str().unwrap(), &env.tables.0).unwrap().insert_sealed(&sealed, false).unwrap();
            }
            #[cfg(feature = "store-postgres")]
            crate::test_support::Backend::Postgres(dsn) => {
                crate::PostgresStore::new(dsn, &env.tables.0).unwrap().insert_sealed(&sealed, false).unwrap();
            }
        }
        let res = get(&env.reader(), "/audit?limit=1");
        assert!(res.body.contains(r#""big":123456789012345678901234567890"#), "{}", res.body);
        assert!(res.body.contains(r#""f":75.0"#), "{}", res.body);
        let doctor = get_ok(&env.reader(), "/audit/doctor");
        assert_eq!(doctor["chain"]["verified"], true, "{} {doctor}", b.label());
        assert_eq!(doctor["chain"]["sealed_rows"], 2);
    }
}

// Rows another node sealed and this engine ingested are served as stored,
// and the doctor verifies that node's chain.
#[test]
fn replicated_rows_are_read_and_verified() {
    let python = crate::replication_tests::vector("python-sealed-forms.json");
    let sent = python.iter().find(|r| r.row.id == "evt-form2_numbers").unwrap().clone();
    for b in backends() {
        let env = setup(&b, None);
        emit(env.engine, "own", "rid-own", json!({}));
        let result = env.engine.ingest_replicated(std::slice::from_ref(&sent)).unwrap();
        assert_eq!((result.inserted, result.rejected_from_seq), (1, None), "{} {:?}", b.label(), result.reason);

        let audit = get(&env.reader(), "/audit?source_node_id=node-1");
        assert_eq!(audit.status, 200, "{}", audit.body);
        let body = audit.json();
        assert_eq!(body["total"], 1, "{} {body}", b.label());
        assert_eq!(body["rows"][0]["id"], "evt-form2_numbers");
        assert_eq!(body["rows"][0]["hash"], sent.row.hash.as_str());
        assert!(audit.body.contains(r#""bigint":12345678901234567890"#), "{}", audit.body);
        assert!(audit.body.contains(r#""whole":75.0"#), "{}", audit.body);

        let doctor = get_ok(&env.builder().node_id("node-1").build().unwrap(), "/audit/doctor");
        assert_eq!(doctor["chain"]["verified"], true, "{} {doctor}", b.label());
        assert_eq!(doctor["chain"]["sealed_rows"], 1);
        assert_eq!(doctor["store"]["rows"], 2);
        let own = get_ok(&env.reader(), "/audit/doctor");
        assert_eq!(own["chain"]["verified"], true, "{} {own}", b.label());
        assert_eq!(own["chain"]["sealed_rows"], 1);
    }
}

#[test]
fn streams_correlate_topology() {
    for b in backends() {
        let env = setup(&b, None);
        emit(env.engine, "o-1", "rid-c", json!({}));
        emit(env.engine, "o-2", "rid-c", json!({}));
        log_both(env.engine, "rid-c", None, "first");
        log_both(env.engine, "rid-c", None, "second");
        log_both(env.engine, "rid-other", None, "third");
        env.flush();
        let r = env.reader();
        let sys = get_ok(&r, "/sys?event=order_viewed&request_id=rid-c");
        assert_eq!(sys["rows"].as_array().unwrap().len(), 2, "{}", b.label());
        assert_eq!(sys["rows"][0]["note"], "second");
        assert_eq!(sys["completeness"], json!({ "sys": "store" }));
        assert_eq!(sys["rows"][0]["timestamp"].as_str().unwrap().len(), 27);
        let api = get_ok(&r, "/api?method=GET&path=/orders&status=200");
        assert_eq!(api["rows"].as_array().unwrap().len(), 3);
        assert_eq!(get_ok(&r, "/api?status=404")["rows"], json!([]));
        assert_eq!(get_ok(&r, "/sys?level=INFO&event=order_viewed")["rows"], json!([]));

        let c = get_ok(&r, "/correlate?request_id=rid-c&limit=1");
        assert_eq!(c["counts"], json!({ "audit": 1, "api": 1, "sys": 1 }));
        assert_eq!(c["totals"], json!({ "audit": 2, "api": 2, "sys": 2 }));
        assert_eq!(c["truncated"], json!({ "audit": true, "api": true, "sys": true }));
        assert_eq!(c["completeness"], json!({ "audit": "store", "api": "store", "sys": "store" }));
        let c = get_ok(&r, "/correlate?request_id=rid-c");
        assert_eq!(c["truncated"], json!({ "audit": false, "api": false, "sys": false }));
        assert_eq!(c["audit"][0]["target"], "o-2");

        let topo = get_ok(&r, "/topology");
        assert_eq!(topo["nodes"], 1);
        assert_eq!(topo["services"], 1);
        assert_eq!(topo["tenants"], 0);
        assert_eq!(topo["sources"][0]["rows"], 2);
        assert_eq!(topo["sources"][0]["source_node_id"], env.node);
        assert_eq!(get_ok(&r, "/topology?until=2000-01-01T00:00:00Z")["sources"], json!([]));
    }
}

#[test]
fn search_and_q() {
    for b in backends() {
        let env = setup(&b, None);
        let notes = ["100% sure", "plain", "a_b", "axb", r"c\d", "cd", "MiXeD"];
        for n in notes {
            emit(env.engine, "t", "rid-s", json!({ "note": n }));
            env.engine.log_sys("info", "note", json!({ "note": n }));
            env.engine.log_api(json!({ "method": "GET", "path": format!("/n/{n}"), "status": 200 }));
        }
        env.flush();
        let r = env.reader();
        let since = "since=2000-01-01T00:00:00Z";
        // A broken escape would match more rows than these.
        for (q, want) in [("%25", "100% sure"), ("a_b", "a_b"), ("%5C", r"c\d"), ("mixed", "MiXeD")] {
            for stream in ["sys", "api", "audit"] {
                let res = get_ok(&r, &format!("/search?q={q}&{since}&streams={stream}"));
                let m = res["matches"].as_array().unwrap();
                assert_eq!(m.len(), 1, "{} {stream} {q}: {res}", b.label());
                let text = m[0]["row"].to_string();
                assert!(text.contains(&want.replace('\\', "\\\\")), "{text}");
            }
        }
        let res = get_ok(&r, &format!("/search?q=plain&{since}&streams=audit,api,%20sys,sys"));
        let order: Vec<&str> = res["matches"].as_array().unwrap().iter().map(|m| m["stream"].as_str().unwrap()).collect();
        assert_eq!(order, ["sys", "api", "audit"]);
        assert_eq!(res["counts"], json!({ "sys": 1, "api": 1, "audit": 1 }));
        assert_eq!(res["matches"][0]["summary"], "note");
        assert_eq!(res["matches"][1]["summary"], "GET /n/plain");
        assert_eq!(res["matches"][2]["summary"], "READER_TEST_EVENT");
        assert!(res.get("errors").is_none());
        let bad = get(&r, &format!("/search?q=x&{since}&streams=sys,bogus,it's"));
        assert_eq!(bad.status, 400);
        assert_eq!(bad.json()["detail"], r#"streams=['bogus', "it's", 'sys']: unknown stream(s) ['bogus', "it's"]. Valid: ['api', 'audit', 'sys']."#);
        assert_eq!(get_ok(&r, &format!("/search?q=plain&{since}&until=2000-01-02T00:00:00Z"))["matches"], json!([]));

        // q= on /sys.
        assert_eq!(get_ok(&r, &format!("/sys?q=plain&{since}"))["rows"].as_array().unwrap().len(), 1);
        assert_eq!(get_ok(&r, "/sys?q=plain")["error"], "q= search requires a 'since' bound (no unbounded scans)");
        let mixed = get(&r, &format!("/sys?q=plain&{since}&level=info&event=x"));
        assert_eq!(mixed.status, 400);
        assert!(mixed.json()["detail"].as_str().unwrap().contains("(level, event)"));
        let api_q = get(&r, "/api?q=plain");
        assert_eq!(api_q.status, 400);
        assert!(api_q.json()["detail"].as_str().unwrap().starts_with("free-text q= not accepted on /api"));
        let off = env.builder().search_enabled(false).build().unwrap();
        assert!(get_ok(&off, &format!("/sys?q=plain&{since}"))["error"].as_str().unwrap().starts_with("search disabled"));
    }
}

#[test]
fn tenant_scope_applies_to_every_row() {
    for b in backends() {
        let env = setup(&b, Some("t1"));
        let other = env.tenant_engine("t2");
        emit(env.engine, "mine", "rid-shared", json!({ "note": "needle" }));
        emit(other, "theirs", "rid-shared", json!({ "note": "needle" }));
        emit(other, "theirs-2", "rid-theirs", json!({ "note": "needle" }));
        log_both(env.engine, "rid-shared", Some("t1"), "needle");
        log_both(other, "rid-shared", Some("t2"), "needle");
        log_both(other, "rid-shared", None, "needle");
        env.flush();
        assert!(other.flush(std::time::Duration::from_secs(10)));
        let r = env
            .builder()
            .tenant_scope(|req| req.header("x-tenant").map(str::to_string))
            .build()
            .unwrap();
        let get_t = |target: &str| {
            let res = r.handle(&Request::new("GET", target).with_header("Authorization", "Bearer tok").with_header("X-Tenant", "t1"));
            assert_eq!(res.status, 200, "{target}: {}", res.body);
            res.json()
        };
        for path in ROUTES {
            let res = r.handle(&Request::new("GET", path).with_header("Authorization", "Bearer tok"));
            assert_eq!(res.status, 401, "{path}");
        }
        let audit = get_t("/audit?tenant_id=t2");
        assert_eq!(audit["total"], 1, "{} {audit}", b.label());
        assert_eq!(audit["rows"][0]["target"], "mine");
        let c = get_t("/correlate?request_id=rid-shared");
        assert_eq!(c["counts"], json!({ "audit": 1, "api": 1, "sys": 1 }));
        assert_eq!(c["totals"], json!({ "audit": 1, "api": 1, "sys": 1 }));
        assert_eq!(c["truncated"], json!({ "audit": false, "api": false, "sys": false }));
        assert!(c.to_string().matches("t2").count() == 0, "{c}");
        assert_eq!(get_t("/correlate?request_id=rid-theirs")["audit"], json!([]));
        assert_eq!(get_t("/sys?request_id=rid-shared")["rows"].as_array().unwrap().len(), 1);
        assert_eq!(get_t("/api?request_id=rid-shared")["rows"].as_array().unwrap().len(), 1);
        let s = get_t("/search?q=needle&since=2000-01-01T00:00:00Z&streams=sys,api,audit");
        assert_eq!(s["counts"], json!({ "sys": 1, "api": 1, "audit": 1 }), "{} {s}", b.label());
        let topo = get_t("/topology");
        assert_eq!((topo["tenants"].clone(), topo["sources"][0]["rows"].clone()), (json!(1), json!(1)));
        let d = get_t("/audit/doctor");
        assert_eq!(d["store"]["rows"], 1);
        assert_eq!(d["store"]["kind"], Value::Null);
        assert_eq!((d["queue"].clone(), d["transport"].clone()), (Value::Null, Value::Null));
        for k in ["service_id", "node_id", "tenant_id", "worker_pid"] {
            assert_eq!(d["init"][k], Value::Null, "{k}");
        }
        assert_eq!(d["init"]["failure_strategy"], "raise");
        assert_eq!(d["chain"]["verified"], true);
        // Unscoped, the doctor reports the host.
        let d = get_ok(&env.reader(), "/audit/doctor");
        assert_eq!(d["store"]["rows"], 3);
        assert_eq!(d["init"]["tenant_id"], "t1");
        assert!(d["init"]["worker_pid"].is_u64());
        assert!(d["store"]["kind"].is_string());
    }
}

/// A scoped stream read filters on the `tenant_id` column before its limit,
/// so another tenant's newer rows do not crowd the caller's out, and the
/// totals count the caller's rows.
#[test]
fn a_scoped_stream_read_filters_before_its_limit() {
    for b in backends() {
        let env = setup(&b, Some("t1"));
        let other = env.tenant_engine("t2");
        log_both(env.engine, "rid-shared", Some("t1"), "mine");
        for _ in 0..3 {
            log_both(other, "rid-shared", Some("t2"), "theirs");
        }
        env.flush();
        assert!(other.flush(std::time::Duration::from_secs(10)));
        let r = env.builder().tenant_scope(|_| Some("t1".into())).build().unwrap();
        for path in ["/sys?limit=1", "/api?limit=1"] {
            let rows = get_ok(&r, path)["rows"].clone();
            assert_eq!(rows.as_array().unwrap().len(), 1, "{} {path}: {rows}", b.label());
            assert_eq!(rows[0]["tenant_id"], "t1", "{} {path}", b.label());
        }
        let c = get_ok(&r, "/correlate?request_id=rid-shared&limit=1");
        assert_eq!((c["totals"]["api"].clone(), c["totals"]["sys"].clone()), (json!(1), json!(1)), "{} {c}", b.label());
        assert_eq!((c["api"][0]["tenant_id"].clone(), c["sys"][0]["tenant_id"].clone()), (json!("t1"), json!("t1")));
    }
}

/// Returns every row whatever the filter, and can alter its chain sample.
struct Loose {
    rows: Vec<ChainRow>,
    tamper: bool,
    fail: Option<&'static str>,
}

impl AuditStore for Loose {
    fn insert(&self, _: &crate::Row) -> Result<(), Error> {
        Ok(())
    }
    fn seals(&self) -> bool {
        true
    }
    fn query(&self, _: &AuditQuery) -> Result<Vec<ChainRow>, Error> {
        match self.fail {
            Some(m) => Err(Error::AuditStoreRead(m.into())),
            None => Ok(self.rows.clone()),
        }
    }
    fn count(&self, _: &AuditQuery) -> Result<u64, Error> {
        match self.fail {
            Some(m) => Err(Error::AuditStoreRead(m.into())),
            None => Ok(self.rows.len() as u64),
        }
    }
    fn search(&self, _: &AuditSearch) -> Result<Vec<ChainRow>, Error> {
        Ok(self.rows.clone())
    }
    fn sources(&self, _: Option<&str>, _: Option<&str>) -> Result<Vec<Source>, Error> {
        Ok(Vec::new())
    }
    fn chain_tail(&self, _: &str, _: u32) -> Result<Vec<ChainRow>, Error> {
        if let Some(m) = self.fail {
            return Err(Error::AuditStoreRead(m.into()));
        }
        let mut rows = self.rows.clone();
        if self.tamper {
            rows[1].target = "changed".into();
        }
        Ok(rows)
    }
}

fn sealed_rows(env: &Env) -> Vec<ChainRow> {
    for i in 0..3 {
        emit(env.engine, &format!("x{i}"), "rid-l", json!({ "i": i }));
    }
    let other = env.tenant_engine("t2");
    emit(other, "theirs", "rid-l", json!({}));
    env.store.chain_tail(&env.node, 50).unwrap()
}

#[test]
fn rows_from_a_store_that_ignores_the_tenant_are_still_scoped() {
    let b = &backends()[0];
    let env = setup(b, Some("t1"));
    let rows = sealed_rows(&env);
    assert_eq!(rows.len(), 4);
    let store: Arc<dyn AuditStore> = Arc::new(Loose { rows, tamper: false, fail: None });
    let r = env.builder().audit_store(Some(store)).tenant_scope(|_| Some("t1".into())).build().unwrap();
    for target in ["/audit", "/correlate?request_id=rid-l", "/search?q=x&since=2000-01-01T00:00:00Z&streams=audit"] {
        let body = get(&r, target).body;
        assert!(!body.contains("theirs"), "{target}: {body}");
        assert!(body.contains("x2"), "{target}: {body}");
    }
}

/// The /audit total, the /correlate audit total and truncated at limit 1,
/// and the doctor's rows, for request id rid-l.
fn audit_totals(r: &Reader) -> [Value; 4] {
    let a = get_ok(r, "/audit?request_id=rid-l");
    let c = get_ok(r, "/correlate?request_id=rid-l&limit=1");
    let d = get_ok(r, "/audit/doctor");
    [a["total"].clone(), c["totals"]["audit"].clone(), c["truncated"]["audit"].clone(), d["store"]["rows"].clone()]
}

/// An audit store of the app's own may count every tenant's rows, so under
/// a scope the /audit and /correlate audit totals, their truncated and the
/// doctor's rows are null; the rows stay scoped. Unscoped totals are the
/// store's counts.
#[test]
fn audit_totals_from_an_app_store_are_null_under_a_scope() {
    let b = &backends()[0];
    let env = setup(b, Some("t1"));
    let rows = sealed_rows(&env);
    let store: Arc<dyn AuditStore> = Arc::new(Loose { rows, tamper: false, fail: None });
    let r = env.builder().audit_store(Some(Arc::clone(&store))).tenant_scope(|_| Some("t1".into())).build().unwrap();
    assert_eq!(audit_totals(&r), [Value::Null, Value::Null, Value::Null, Value::Null]);
    let a = get_ok(&r, "/audit?request_id=rid-l");
    assert_eq!(a["rows"].as_array().unwrap().len(), 3);
    assert!(!a.to_string().contains("t2"), "{a}");
    let r = env.builder().audit_store(Some(store)).build().unwrap();
    assert_eq!(audit_totals(&r), [json!(4), json!(4), json!(false), json!(4)]);
}

/// fasten's own audit stores count by tenant, so the scoped totals are
/// exact.
#[test]
fn audit_totals_from_fastens_own_store_are_exact() {
    let b = &backends()[0];
    let env = setup(b, Some("t1"));
    sealed_rows(&env);
    let r = env.builder().tenant_scope(|_| Some("t1".into())).build().unwrap();
    assert_eq!(audit_totals(&r), [json!(3), json!(3), json!(true), json!(3)]);
}

/// fasten's own audit store behind an app's own that ignores the tenant in
/// `query`, `count` and `search`.
struct Untenanted(Arc<dyn AuditStore>);

impl AuditStore for Untenanted {
    fn insert(&self, row: &crate::Row) -> Result<(), Error> {
        self.0.insert(row)
    }
    fn query(&self, q: &AuditQuery) -> Result<Vec<ChainRow>, Error> {
        self.0.query(&AuditQuery { tenant_id: None, ..q.clone() })
    }
    fn count(&self, q: &AuditQuery) -> Result<u64, Error> {
        self.0.count(&AuditQuery { tenant_id: None, ..q.clone() })
    }
    fn search(&self, s: &AuditSearch) -> Result<Vec<ChainRow>, Error> {
        self.0.search(&AuditSearch { tenant_id: None, ..s.clone() })
    }
}

/// `a` audit rows of t1, then `b` newer ones of t2, all with request id
/// shared; a t1-scoped reader on an [`Untenanted`] view of the store.
fn untenanted_reader(a: usize, b: usize) -> Reader {
    let env = setup(&backends()[0], Some("t1"));
    for i in 0..a {
        emit(env.engine, &format!("mine{i}"), "shared", json!({ "note": "shared" }));
    }
    let other = env.tenant_engine("t2");
    for i in 0..b {
        emit(other, &format!("theirs{i}"), "shared", json!({ "note": "shared" }));
    }
    let store: Arc<dyn AuditStore> = Arc::new(Untenanted(Arc::clone(&env.store)));
    env.builder().audit_store(Some(store)).tenant_scope(|_| Some("t1".into())).build().unwrap()
}

/// A store of the app's own that ignores the tenant hands back pages of
/// other tenants' rows; the scoped reader drops them but keeps the cursor,
/// so a caller walking next_after gets each of its rows once, through
/// empty pages.
#[test]
fn a_scoped_audit_cursor_walks_past_other_tenants_pages() {
    let r = untenanted_reader(3, 10);
    for limit in [1, 2, 5, 20] {
        let mut seqs = Vec::new();
        let mut target = format!("/audit?request_id=shared&limit={limit}");
        for page in 0.. {
            assert!(page < 100, "limit {limit}: next_after never null");
            let body = get(&r, &target).body;
            assert!(!body.contains("theirs") && !body.contains("\"t2\""), "limit {limit}: {body}");
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["total"], Value::Null);
            seqs.extend(v["rows"].as_array().unwrap().iter().map(|x| x["monotonic_seq"].as_i64().unwrap()));
            match v["next_after"].as_i64() {
                Some(n) => target = format!("/audit?request_id=shared&limit={limit}&after={n}"),
                None => break,
            }
        }
        let distinct: std::collections::HashSet<_> = seqs.iter().collect();
        assert!(seqs.len() == 3 && distinct.len() == 3, "limit {limit}: {seqs:?}");
    }
}

/// A store of the app's own whose `search` and `query` ignore the tenant
/// still gives a scoped caller only its own audit rows on /search and
/// /correlate.
#[test]
fn search_and_correlate_from_an_untenanted_store_are_scoped() {
    let r = untenanted_reader(3, 10);
    for limit in [1, 2, 5, 20] {
        let s = get_ok(&r, &format!("/search?q=shared&since=2000-01-01T00:00:00Z&streams=audit&limit={limit}"));
        let c = get_ok(&r, &format!("/correlate?request_id=shared&limit={limit}"));
        for v in [&s, &c] {
            let body = v.to_string();
            assert!(!body.contains("theirs") && !body.contains("\"t2\""), "limit {limit}: {body}");
        }
        let matches = s["matches"].as_array().unwrap().len();
        assert_eq!(s["counts"]["audit"], json!(matches));
        assert_eq!([&c["totals"]["audit"], &c["truncated"]["audit"]], [&Value::Null, &Value::Null]);
        if limit == 20 {
            assert_eq!([matches, c["audit"].as_array().unwrap().len()], [3, 3]);
        }
    }
}

#[test]
fn doctor_reports_a_break_and_hides_it_from_a_scoped_caller() {
    for b in backends() {
        let env = setup(&b, Some("t1"));
        let rows = sealed_rows(&env);
        let seq = rows[1].monotonic_seq;
        let store: Arc<dyn AuditStore> = Arc::new(Loose { rows, tamper: true, fail: None });
        let r = env.builder().audit_store(Some(Arc::clone(&store))).build().unwrap();
        let chain = get_ok(&r, "/audit/doctor")["chain"].clone();
        assert_eq!(chain["verified"], false);
        assert_eq!(chain["breaks"], 1);
        assert_eq!(chain["first_break_at"], seq);
        assert!(chain["reason"].as_str().unwrap().contains("hash mismatch"), "{chain}");
        let scoped = env.builder().audit_store(Some(store)).tenant_scope(|_| Some("t1".into())).build().unwrap();
        let chain = get_ok(&scoped, "/audit/doctor")["chain"].clone();
        assert_eq!(chain["first_break_at"], Value::Null);
        assert_eq!(chain["reason"], "chain break in this node's recent rows");
    }
}

#[test]
fn doctor_without_sealed_rows_and_with_failures() {
    let b = &backends()[0];
    let env = setup(b, None);
    // No rows: not checked, not clean.
    let d = get_ok(&env.reader(), "/audit/doctor");
    assert_eq!(d["chain"]["verified"], Value::Null);
    assert_eq!(d["chain"]["breaks"], Value::Null);
    assert_eq!(d["chain"]["sealed_rows"], 0);
    assert_eq!(d["chain"]["reason"], "no rows in sample");
    assert_eq!(d["store"]["reachable"], true);
    assert_eq!(d["store"]["rows"], 0);
    // Unsealed rows only: the chain covers none of them, so not verified.
    let mut row = sealed_rows(&env).remove(0);
    row.hash.clear();
    let store: Arc<dyn AuditStore> = Arc::new(Loose { rows: vec![row], tamper: false, fail: None });
    let d = get_ok(&env.builder().audit_store(Some(store)).build().unwrap(), "/audit/doctor");
    assert_eq!((d["chain"]["verified"].clone(), d["chain"]["breaks"].clone()), (json!(false), json!(1)));
    assert_eq!(d["chain"]["sealed_rows"], 0);
    assert!(d["chain"]["reason"].as_str().unwrap().contains("no sealed row"), "{d}");
    // A failing store: fixed text, logged by type, never reachable.
    let failing: Arc<dyn AuditStore> = Arc::new(Loose { rows: vec![], tamper: false, fail: Some("host=db password=hunter2") });
    let r = env.builder().audit_store(Some(failing)).build().unwrap();
    let res = get(&r, "/audit/doctor");
    assert!(!res.body.contains("hunter2"), "{}", res.body);
    let d = res.json();
    assert_eq!(d["store"]["reachable"], false);
    assert_eq!(d["store"]["last_error"], "store check failed; see the service log");
    assert_eq!(d["chain"]["reason"], "chain check failed; see the service log");
    assert_eq!(d["chain"]["error"], "AuditStoreRead");
    assert_eq!(d["chain"]["verified"], Value::Null);
    let logged = sys_events("doctor_check_failed");
    assert!(logged.iter().any(|l| l["error_type"] == "AuditStoreRead" && l["service_id"] == env.service.as_str()));
    assert!(!logged.iter().any(|l| l.to_string().contains("hunter2")));
    // /audit: a 500 logged by type only.
    let res = get(&r, "/audit");
    assert_eq!((res.status, res.json()), (500, json!({ "detail": "internal error" })));
    let logged = sys_events("reader_query_failed");
    assert!(logged.iter().any(|l| l["path"] == "/audit" && l["error_type"] == "AuditStoreRead"));
    assert!(!logged.iter().any(|l| l.to_string().contains("hunter2")));
}

#[test]
fn a_store_that_does_not_seal_is_never_verified() {
    struct Plain;
    impl AuditStore for Plain {
        fn insert(&self, _: &crate::Row) -> Result<(), Error> {
            Ok(())
        }
    }
    let engine = leak(Engine::new());
    engine
        .init(crate::Config { service_id: uniq("svc"), node_id: "n".into(), audit_store: Some(Arc::new(Plain)), ..Default::default() })
        .unwrap();
    let r = Reader::builder().auth(Auth::None).engine(engine).build().unwrap();
    let d = r.handle(&Request::new("GET", "/audit/doctor")).json();
    assert_eq!(d["chain"]["verified"], false);
    assert_eq!(d["chain"]["chain_unavailable"], true);
    assert_eq!(d["chain"]["reason"], "the store has no chain_tail");
    // Nothing succeeded, so not reachable.
    assert_eq!(d["store"]["reachable"], false);
    assert_eq!(d["store"]["kind"], "AuditStore");
    let audit = r.handle(&Request::new("GET", "/audit"));
    assert_eq!(audit.status, 500);
    let topo = r.handle(&Request::new("GET", "/topology")).json();
    assert_eq!(topo["error"], "store does not support topology aggregation");
}

/// A stream store that answers reads from a fixed list and fails writes.
struct Fixed(Vec<StreamRow>);

impl StreamStore for Fixed {
    fn insert(&self, _: &StreamRow) -> Result<(), Error> {
        Err(Error::StreamStore("down".into()))
    }
    fn query(&self, _: &StreamFilter, _: u32) -> Result<Vec<StreamRow>, Error> {
        Ok(self.0.clone())
    }
    fn count_matching(&self, _: &StreamFilter) -> Result<u64, Error> {
        Ok(self.0.len() as u64)
    }
    fn search(&self, _: &str, _: &str, _: Option<&str>, _: u32) -> Result<Vec<StreamRow>, Error> {
        Ok(self.0.clone())
    }
    fn purge(&self, _: chrono::DateTime<chrono::Utc>) -> Result<u64, Error> {
        Ok(0)
    }
    fn degraded(&self) -> bool {
        true
    }
}

#[test]
fn reader_stream_options() {
    let row: StreamRow = serde_json::from_value(json!({ "event": "given", "request_id": "r" })).unwrap();
    let engine = leak(Engine::new());
    engine.init(crate::Config { service_id: uniq("svc"), node_id: "n".into(), ..Default::default() }).unwrap();
    engine.log_api(json!({ "path": "/own" }));
    let r = Reader::builder()
        .auth(Auth::None)
        .engine(engine)
        .syslog_store(Some(Arc::new(Fixed(vec![row]))))
        .audit_store(None)
        .build()
        .unwrap();
    let sys = r.handle(&Request::new("GET", "/sys")).json();
    assert_eq!(sys["rows"][0]["event"], "given");
    assert_eq!(sys["completeness"], json!({ "sys": "store-degraded" }));
    let api = r.handle(&Request::new("GET", "/api")).json();
    assert_eq!(api["rows"][0]["path"], "/own");
    assert_eq!(api["completeness"], json!({ "api": "ring" }));
    assert_eq!(r.handle(&Request::new("GET", "/audit")).json()["error"], "audit store not initialised — call fasten.init() first");
}

#[test]
fn a_repeated_parameter_takes_its_last_value() {
    let b = &backends()[0];
    let env = setup(b, Some("t1"));
    emit(env.engine, "a", "r1", json!({}));
    emit(env.engine, "b", "r2", json!({}));
    let r = env.reader();
    assert_eq!(get_ok(&r, "/audit?target=a&target=b")["rows"][0]["target"], "b");
    assert_eq!(get_ok(&r, "/audit?limit=abc&limit=1")["rows"].as_array().unwrap().len(), 1);
    assert_eq!(get_ok(&r, "/audit?target=a+b")["total"], 0);
}

#[test]
fn request_debug_leaves_out_credential_headers() {
    let req = Request::new("GET", "/audit?limit=5")
        .with_header("Authorization", "Bearer s3cret-token")
        .with_header("COOKIE", "session=s3cret-cookie")
        .with_header("proxy-authorization", "Basic s3cret-proxy")
        .with_header("X-API-Key", "s3cret-key")
        .with_header("x-auth-token", "s3cret-auth-token")
        .with_header("X-Tenant", "t1");
    let text = format!("{req:?}");
    assert!(!text.contains("s3cret"), "{text}");
    let shown = ["Authorization", "COOKIE", "proxy-authorization", "X-API-Key", "x-auth-token", "X-Tenant", "t1"];
    for shown in shown.into_iter().chain(["/audit", "limit=5", "GET"]) {
        assert!(text.contains(shown), "{shown} missing from {text}");
    }
    // The values are still there for the reader.
    assert_eq!(req.header("authorization"), Some("Bearer s3cret-token"));
}

#[test]
fn a_response_leaves_content_length_to_the_server() {
    let r = Reader::builder().auth(Auth::None).engine(leak(Engine::new())).build().unwrap();
    let res = r.handle(&Request::new("GET", "/sys"));
    assert!(res.headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("content-length")), "{:?}", res.headers);
    assert_eq!(res.headers, [("Content-Type".to_string(), "application/json".to_string())]);
}

/// Refuses every insert; reads return nothing.
struct Refusing;

impl AuditStore for Refusing {
    fn insert(&self, _: &crate::Row) -> Result<(), Error> {
        Err(Error::AuditStoreInsert("down".into()))
    }
    fn query(&self, _: &AuditQuery) -> Result<Vec<ChainRow>, Error> {
        Ok(Vec::new())
    }
    fn count(&self, _: &AuditQuery) -> Result<u64, Error> {
        Ok(0)
    }
}

// Audit completeness is store-degraded once the drainer dead-letters a row
// for the engine's own store; a re-init with another store, or a reader
// given its own store, reads as store.
#[test]
fn audit_completeness_follows_dead_lettered_rows_of_the_engines_store() {
    crate::test_support::ensure_code();
    let engine = leak(Engine::new());
    let queued = |store: Arc<dyn AuditStore>| crate::Config {
        service_id: uniq("svc"),
        node_id: "n".into(),
        audit_store: Some(store),
        audit_store_failure_strategy: Some("queue".into()),
        queue_drain_max_attempts: Some(1),
        ..Default::default()
    };
    engine.init(queued(Arc::new(Refusing))).unwrap();
    let r = Reader::builder().auth(Auth::None).engine(engine).build().unwrap();
    let audit = |r: &Reader| r.handle(&Request::new("GET", "/audit")).json()["completeness"]["audit"].clone();
    let degraded = |r: &Reader| r.handle(&Request::new("GET", "/audit/doctor")).json()["store"]["degraded"].clone();
    assert_eq!(audit(&r), "store");
    assert_eq!(degraded(&r), false);

    crate::EmitBuilder::new(crate::test_support::CODE, "t").submit_to(engine).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while engine.queue_stats().is_none_or(|q| q.dead_lettered_total == 0) {
        assert!(std::time::Instant::now() < deadline, "the row was never dead-lettered");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(audit(&r), "store-degraded");
    assert_eq!(degraded(&r), true);
    let own: Arc<dyn AuditStore> = Arc::new(crate::SqliteStore::open(":memory:", "audit_log").unwrap());
    let given = Reader::builder().auth(Auth::None).engine(engine).audit_store(Some(own.clone())).build().unwrap();
    assert_eq!(audit(&given), "store");
    assert_eq!(degraded(&given), false);

    engine.init(queued(own)).unwrap();
    assert_eq!(audit(&r), "store");
    assert_eq!(degraded(&r), false);
    engine.close(std::time::Duration::from_secs(5));
}

// A limit of 0 means no limit, on every audit and stream read.
// Spec persistent-streams §4: a stream read refuses a limit of 0, store and
// ring alike. AuditQuery and AuditSearch keep 0 as their unset default, no
// limit.
#[test]
fn a_limit_of_zero_is_refused_on_stream_reads() {
    for b in backends() {
        let env = setup(&b, None);
        let rid = uniq("r-zero");
        for i in 0..3 {
            emit(env.engine, "t", &rid, json!({ "zero_limit": i }));
            log_both(env.engine, &rid, None, "x");
        }
        env.flush();
        let q = AuditQuery { request_id: Some(rid.clone()), ..Default::default() };
        assert_eq!(env.store.query(&q).unwrap().len(), 3, "{}", b.label());
        let s = AuditSearch { q: "zero_limit".into(), since: "2000-01-01T00:00:00.000000Z".into(), ..Default::default() };
        assert_eq!(env.store.search(&s).unwrap().len(), 3, "{}", b.label());
        let f = StreamFilter { request_id: Some(rid.clone()), ..Default::default() };
        for stream in [&env.api, &env.sys] {
            assert!(stream.query(&f, 0).is_err(), "{}", b.label());
            assert!(stream.search(&rid, "2000-01-01T00:00:00.000000Z", None, 0).is_err(), "{}", b.label());
            assert_eq!(stream.query(&f, 2).unwrap().len(), 2, "{}", b.label());
        }
    }
    let ring = crate::streams::Stream::new("api", None);
    for i in 0..3 {
        ring.push(serde_json::from_value(json!({ "n": i })).unwrap());
    }
    let err = ring.query(&StreamFilter::default(), 0).unwrap_err();
    assert!(err.to_string().contains("limit must be a whole number of 1 or more (got 0)"), "{err}");
    assert_eq!(ring.query(&StreamFilter::default(), 2).unwrap().len(), 2);
}

// Search ignores case over all of Unicode on every backend, audit and
// stream alike.
#[test]
fn search_ignores_case_beyond_ascii() {
    for b in backends() {
        let env = setup(&b, None);
        let rid = uniq("r-fold");
        emit(env.engine, "t", &rid, json!({ "fold_name": "ÉCOLE" }));
        emit(env.engine, "t", &rid, json!({ "fold_name": "école" }));
        env.flush();
        let s = AuditSearch { q: "École".into(), since: "2000-01-01T00:00:00.000000Z".into(), ..Default::default() };
        assert_eq!(env.store.search(&s).unwrap().len(), 2, "{}", b.label());
        for text in ["ÜBER", "über"] {
            env.sys.insert(&serde_json::from_value(json!({ "request_id": rid, "note": text })).unwrap()).unwrap();
        }
        assert_eq!(env.sys.search("Über", "", None, 10).unwrap().len(), 2, "{}", b.label());
    }
}

/// A stream store of the app's own that ignores `tenant_id`.
struct LooseStream(Arc<dyn StreamStore>);

fn untenanted(f: &StreamFilter) -> StreamFilter {
    StreamFilter { tenant_id: None, ..f.clone() }
}

impl StreamStore for LooseStream {
    fn insert(&self, row: &StreamRow) -> Result<(), Error> {
        self.0.insert(row)
    }
    fn query(&self, f: &StreamFilter, limit: u32) -> Result<Vec<StreamRow>, Error> {
        self.0.query(&untenanted(f), limit)
    }
    fn count_matching(&self, f: &StreamFilter) -> Result<u64, Error> {
        self.0.count_matching(&untenanted(f))
    }
    fn search(&self, q: &str, since: &str, until: Option<&str>, limit: u32) -> Result<Vec<StreamRow>, Error> {
        self.0.search(q, since, until, limit)
    }
    fn purge(&self, before: chrono::DateTime<chrono::Utc>) -> Result<u64, Error> {
        self.0.purge(before)
    }
}

/// `a` sys and api rows of t1, then `b` of t2, all with request id shared.
fn log_shared(engine: &Engine, a: usize, b: usize) {
    for (tenant, n) in [("t1", a), ("t2", b)] {
        for _ in 0..n {
            log_both(engine, "rid-shared", Some(tenant), "x");
        }
    }
}

/// (counts, totals) of api and sys for a scoped /correlate.
fn correlate_counts(r: &Reader, limit: u32) -> [Value; 4] {
    let c = get_ok(r, &format!("/correlate?request_id=rid-shared&limit={limit}"));
    [c["counts"]["api"].clone(), c["counts"]["sys"].clone(), c["totals"]["api"].clone(), c["totals"]["sys"].clone()]
}

/// A store of the app's own may count every tenant's rows, so under a scope
/// the /correlate api and sys totals, and their truncated, are null; the
/// rows stay scoped. Unscoped totals are the store's counts.
#[test]
fn correlate_totals_from_an_app_store_are_null_under_a_scope() {
    let b = &backends()[0];
    let env = setup(b, None);
    log_shared(env.engine, 2, 3);
    env.flush();
    let api: Arc<dyn StreamStore> = Arc::new(LooseStream(Arc::clone(&env.api)));
    let sys: Arc<dyn StreamStore> = Arc::new(LooseStream(Arc::clone(&env.sys)));
    let builder = || env.builder().api_store(Some(Arc::clone(&api))).syslog_store(Some(Arc::clone(&sys)));
    let r = builder().tenant_scope(|_| Some("t1".into())).build().unwrap();
    for (limit, kept) in [(1, 0), (4, 1), (10, 2)] {
        assert_eq!(correlate_counts(&r, limit), [json!(kept), json!(kept), Value::Null, Value::Null], "limit {limit}");
        let c = get_ok(&r, &format!("/correlate?request_id=rid-shared&limit={limit}"));
        assert_eq!((c["truncated"]["api"].clone(), c["truncated"]["sys"].clone()), (Value::Null, Value::Null));
    }
    assert_eq!(correlate_counts(&builder().build().unwrap(), 1)[2], json!(5));
}

/// fasten's own stores count by tenant, so the scoped totals are exact even
/// when another tenant is named fasten.no-such-tenant.
#[test]
fn correlate_totals_from_fastens_own_stores_are_exact() {
    let b = &backends()[0];
    let env = setup(b, None);
    log_both(env.engine, "rid-shared", Some("fasten.no-such-tenant"), "x");
    log_shared(env.engine, 2, 3);
    env.flush();
    let r = env.builder().api_store(Some(Arc::clone(&env.api))).syslog_store(Some(Arc::clone(&env.sys)));
    let r = r.tenant_scope(|_| Some("t1".into())).build().unwrap();
    assert_eq!(correlate_counts(&r, 1), [json!(1), json!(1), json!(2), json!(2)]);
}

/// With no store, the ring applies the tenant filter, so the scoped totals
/// count the caller's rows past the limit.
#[test]
fn ring_only_correlate_totals_count_the_callers_rows() {
    let engine = leak(Engine::new());
    engine.init(crate::Config { service_id: uniq("svc"), node_id: "n".into(), ..Default::default() }).unwrap();
    log_shared(engine, 2, 3);
    let r = Reader::builder().auth(Auth::None).engine(engine).tenant_scope(|_| Some("t1".into())).build().unwrap();
    let c = get_ok(&r, "/correlate?request_id=rid-shared&limit=1");
    assert_eq!(
        [c["counts"]["api"].clone(), c["counts"]["sys"].clone(), c["totals"]["api"].clone(), c["totals"]["sys"].clone()],
        [json!(1), json!(1), json!(2), json!(2)],
        "{c}"
    );
    assert_eq!((c["truncated"]["api"].clone(), c["truncated"]["sys"].clone()), (json!(true), json!(true)));
}

/// Before a stream table's tenant upgrade, a tenant-scoped /api, /sys or
/// /correlate answers 503 naming the table and saying to run it, and logs
/// reader_tenant_upgrade_pending with the same text; an unscoped read is
/// served.
#[test]
#[cfg(feature = "store-postgres")]
fn stream_reads_before_the_tenant_upgrade_are_503() {
    use crate::pg_test_support::{client, dsn, table, DropTable};
    let Some(dsn) = dsn() else { return };
    let (api, sys) = (table("api_old"), table("sys_old"));
    let _drop = (DropTable(dsn.clone(), api.clone()), DropTable(dsn.clone(), sys.clone()));
    for t in [&api, &sys] {
        client(&dsn)
            .batch_execute(&format!(
                "CREATE TABLE {t} (seq BIGSERIAL PRIMARY KEY, request_id TEXT, timestamp TEXT, level TEXT, service_id TEXT, \
                 event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL)"
            ))
            .unwrap();
    }
    let open = |t: &str, k| -> Arc<dyn StreamStore> { Arc::new(crate::PostgresStreamStore::new(&dsn, t, k).unwrap()) };
    let service = uniq("svc");
    let engine = leak(Engine::new());
    engine.init(crate::Config { service_id: service.clone(), node_id: "n".into(), ..Default::default() }).unwrap();
    let builder = || {
        Reader::builder()
            .auth(Auth::None)
            .engine(engine)
            .api_store(Some(open(&api, crate::StreamKind::Api)))
            .syslog_store(Some(open(&sys, crate::StreamKind::Sys)))
    };
    let r = builder().tenant_scope(|_| Some("t1".into())).build().unwrap();
    for path in ["/api", "/sys", "/correlate?request_id=r1"] {
        let res = r.handle(&Request::new("GET", path));
        assert_eq!(res.status, 503, "{path}: {}", res.body);
        let tables = if path == "/sys" { vec![&sys] } else if path == "/api" { vec![&api] } else { vec![&api, &sys] };
        let detail: Value = serde_json::from_str(&res.body).unwrap();
        assert!(
            tables.iter().any(|t| detail["detail"] == Error::TenantUpgradePending((*t).clone()).to_string()),
            "{}",
            res.body
        );
    }
    let logged: Vec<Value> =
        sys_events("reader_tenant_upgrade_pending").into_iter().filter(|l| l["service_id"] == service.as_str()).collect();
    assert_eq!(logged.len(), 3, "{logged:?}");
    assert!(logged[0]["error"].as_str().unwrap().contains("run the tenant upgrade"));
    assert_eq!(builder().build().unwrap().handle(&Request::new("GET", "/api")).status, 200);
}

/// A stream store of the app's own whose reads fail with text that reads
/// like the tenant upgrade refusal.
struct Lookalike;

impl StreamStore for Lookalike {
    fn insert(&self, _: &StreamRow) -> Result<(), Error> {
        Ok(())
    }
    fn query(&self, _: &StreamFilter, _: u32) -> Result<Vec<StreamRow>, Error> {
        Err(Error::StreamStore("password=hunter2: run the tenant upgrade".into()))
    }
    fn count_matching(&self, _: &StreamFilter) -> Result<u64, Error> {
        Err(Error::StreamStore("password=hunter2: run the tenant upgrade".into()))
    }
    fn search(&self, _: &str, _: &str, _: Option<&str>, _: u32) -> Result<Vec<StreamRow>, Error> {
        Ok(Vec::new())
    }
    fn purge(&self, _: chrono::DateTime<chrono::Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}

/// Only a fasten store's `Error::TenantUpgradePending` is a 503: another
/// error whose text reads like it is a 500 with the fixed body, and its
/// text is in neither the body nor a sys line.
#[test]
fn only_the_store_refusal_is_503() {
    let service = uniq("svc");
    let engine = leak(Engine::new());
    engine.init(crate::Config { service_id: service.clone(), node_id: "n".into(), ..Default::default() }).unwrap();
    let r = Reader::builder()
        .auth(Auth::None)
        .engine(engine)
        .api_store(Some(Arc::new(Lookalike)))
        .tenant_scope(|_| Some("t1".into()))
        .build()
        .unwrap();
    let res = r.handle(&Request::new("GET", "/api"));
    assert_eq!(res.status, 500, "{}", res.body);
    assert!(!res.body.contains("hunter2"), "{}", res.body);
    let leaked: Vec<Value> = sys_events("reader_tenant_upgrade_pending")
        .into_iter()
        .chain(sys_events("reader_query_failed"))
        .filter(|l| l["service_id"] == service.as_str())
        .filter(|l| l["event"] == "reader_tenant_upgrade_pending" || l.to_string().contains("hunter2"))
        .collect();
    assert!(leaked.is_empty(), "{leaked:?}");
}
