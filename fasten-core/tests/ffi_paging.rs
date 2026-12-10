//! Verifying a node's chain a page at a time over the C ABI: from a store
//! with `fasten_store_verify_node`, and from rows the caller holds with the
//! `fasten_chain_verifier_*` handle. Each gives the result one
//! `fasten_chain_verify` call gives for all the node's rows.
//!
//! The Postgres test needs `FASTEN_TEST_POSTGRES_DSN`; without it it returns
//! early, unless `FASTEN_REQUIRE_POSTGRES=1`.

#![cfg(feature = "sqlite")]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr::{null, null_mut};

use fasten_core::FastenErrorCode;
use serde_json::{json, Value};

#[repr(C)]
struct FastenStore {
    _private: [u8; 0],
}

#[repr(C)]
struct FastenChainVerifier {
    _private: [u8; 0],
}

extern "C" {
    fn fasten_store_connect(backend: *const c_char, connstr: *const c_char, table: *const c_char, options_json: *const c_char, out_store: *mut *mut FastenStore, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_close(store: *mut FastenStore);
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_chain_seal(prev_hash: *const c_char, row_json: *const c_char, out_row_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_chain_verify(rows_json: *const c_char, checkpoints_json: *const c_char, partial: c_int, out_result_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_insert_sealed(store: *mut FastenStore, row_json: *const c_char, pii_in_detail: c_int, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_insert(store: *mut FastenStore, row_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_chain_nodes(store: *mut FastenStore, out_nodes_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_verify_node(store: *mut FastenStore, node: *const c_char, checkpoints_json: *const c_char, partial: c_int, page_rows: u32, out_result_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_chain_verifier_new(node: *const c_char, checkpoints_json: *const c_char, partial: c_int, out_verifier: *mut *mut FastenChainVerifier, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_chain_verifier_feed(verifier: *mut FastenChainVerifier, rows_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_chain_verifier_finish(verifier: *mut FastenChainVerifier, out_result_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_chain_verifier_free(verifier: *mut FastenChainVerifier);
}

fn cs(s: &str) -> CString {
    CString::new(s).unwrap()
}

/// Run an export that writes one string, and take it (or the error).
fn call(f: impl FnOnce(*mut *mut c_char, *mut *mut c_char) -> FastenErrorCode) -> Result<String, (FastenErrorCode, String)> {
    let (mut out, mut err): (*mut c_char, *mut c_char) = (null_mut(), null_mut());
    let rc = f(&mut out, &mut err);
    let take = |p: *mut c_char| {
        if p.is_null() {
            return String::new();
        }
        let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
        unsafe { fasten_store_free_str(p) };
        s
    };
    let (out, err) = (take(out), take(err));
    if rc == FastenErrorCode::Ok { Ok(out) } else { Err((rc, err)) }
}

fn status(f: impl FnOnce(*mut *mut c_char) -> FastenErrorCode) -> Result<(), (FastenErrorCode, String)> {
    call(|_, e| f(e)).map(|_| ())
}

fn wire(seq: u64, id: &str, node: &str) -> String {
    format!(
        r#"{{"wire_version":"1","id":"{id}","origin_id":"{id}","monotonic_seq":{seq},"timestamp":"2026-01-01T00:00:{:02}.000000Z","code":"USER_LOGIN","action":"a","severity":"info","service_id":"svc","source_node_id":"{node}","actor":"u","actor_kind":"user","target":"t","category":"c","domain":"d","method":"sdk","request_id":"r","detail":{{"n":{seq},"f":75.0}}}}"#,
        seq % 60
    )
}

fn seal(prev: &str, row: &str) -> String {
    call(|o, e| unsafe { fasten_chain_seal(cs(prev).as_ptr(), cs(row).as_ptr(), o, e) }).unwrap()
}

fn hash_of(row: &str) -> String {
    serde_json::from_str::<Value>(row).unwrap()["hash"].as_str().unwrap().to_string()
}

fn chain(node: &str, n: u64) -> Vec<String> {
    let mut prev = "genesis".to_string();
    (1..=n)
        .map(|seq| {
            let row = seal(&prev, &wire(seq, &format!("{node}-{seq}"), node));
            prev = hash_of(&row);
            row
        })
        .collect()
}

fn array(rows: &[String]) -> String {
    format!("[{}]", rows.join(","))
}

fn batch(rows: &[String], cps: Option<&str>, partial: bool) -> Value {
    let cp = cps.map(cs);
    let out = call(|o, e| unsafe {
        fasten_chain_verify(cs(&array(rows)).as_ptr(), cp.as_ref().map_or(null(), |c| c.as_ptr()), c_int::from(partial), o, e)
    });
    serde_json::from_str(&out.unwrap()).unwrap()
}

/// The fields a paged verify shares with a batch verify of the same rows.
fn shared(v: &Value) -> Value {
    json!([v["ok"], v["total_rows"], v["sealed_rows"], v["first_break_at"], v["first_break_node"], v["reason"]])
}

struct Store(*mut FastenStore);

impl Drop for Store {
    fn drop(&mut self) {
        unsafe { fasten_store_close(self.0) };
    }
}

fn open(backend: &str, connstr: &str, table: &str) -> Store {
    let mut h = null_mut();
    let rc = unsafe { fasten_store_connect(cs(backend).as_ptr(), cs(connstr).as_ptr(), cs(table).as_ptr(), null(), &mut h, null_mut()) };
    assert_eq!(rc, FastenErrorCode::Ok, "open {backend}");
    Store(h)
}

fn verify_node(s: &Store, node: &str, cps: Option<&str>, partial: bool, page: u32) -> Value {
    let cp = cps.map(cs);
    let out = call(|o, e| unsafe {
        fasten_store_verify_node(s.0, cs(node).as_ptr(), cp.as_ref().map_or(null(), |c| c.as_ptr()), c_int::from(partial), page, o, e)
    });
    serde_json::from_str(&out.unwrap()).unwrap()
}

/// A clean node, a node with a tampered row, a node with unsealed rows
/// below its chain, each paged at several sizes against one batch verify.
fn store_verify_matches_a_batch(s: &Store) {
    let clean = chain("a", 9);
    let mut broken = chain("b", 7);
    broken[3] = broken[3].replace(r#""actor":"u""#, r#""actor":"m""#);
    for r in clean.iter().chain(&broken) {
        status(|e| unsafe { fasten_store_insert_sealed(s.0, cs(r).as_ptr(), 0, e) }).unwrap();
    }
    let legacy: Vec<String> = (1..=2).map(|q| wire(q, &format!("c-u{q}"), "c")).collect();
    let mut prev = "genesis".to_string();
    let mut sealed_c = Vec::new();
    for q in 3..=5 {
        let row = seal(&prev, &wire(q, &format!("c-{q}"), "c"));
        prev = hash_of(&row);
        sealed_c.push(row);
    }
    for r in &legacy {
        status(|e| unsafe { fasten_store_insert(s.0, cs(r).as_ptr(), e) }).unwrap();
    }
    for r in &sealed_c {
        status(|e| unsafe { fasten_store_insert_sealed(s.0, cs(r).as_ptr(), 0, e) }).unwrap();
    }

    let nodes = call(|o, e| unsafe { fasten_store_chain_nodes(s.0, o, e) }).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&nodes).unwrap(), json!(["a", "b", "c"]));

    let cp = format!(r#"[{{"source_node_id":"a","monotonic_seq":12,"hash":"{}","anchored_at":"2026-06-16T00:00:00.000000Z"}}]"#, "f".repeat(64));
    let c_rows: Vec<String> = legacy.iter().chain(&sealed_c).cloned().collect();
    for (node, rows) in [("a", &clean), ("b", &broken), ("c", &c_rows)] {
        // A node is verified against its own checkpoints only.
        let own = if node == "a" { Some(cp.as_str()) } else { None };
        for cps in [None, own] {
            for partial in [false, true] {
                let want = shared(&batch(rows, cps, partial));
                for page in [1, 2, 4, 0] {
                    let got = verify_node(s, node, cps, partial, page);
                    assert_eq!(shared(&got), want, "node {node}, cps {cps:?}, partial {partial}, page {page}");
                }
            }
        }
    }
    let c = verify_node(s, "c", None, false, 2);
    assert_eq!((c["unsealed_below"].clone(), c["first_sealed"]["monotonic_seq"].clone()), (json!(2), json!(3)));
    assert_eq!(c["first_sealed"]["prev_hash"], "genesis");
    assert_eq!(verify_node(s, "nobody", None, false, 0)["total_rows"], 0);
}

#[test]
fn sqlite_store_verify_node() {
    store_verify_matches_a_batch(&open("sqlite", ":memory:", "audit_log"));
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_store_verify_node() {
    let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty());
    assert!(
        dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
        "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
    );
    let Some(dsn) = dsn else { return };
    let table = format!("ffi_paging_{}", std::process::id());
    {
        let s = open("postgres", &dsn, &table);
        store_verify_matches_a_batch(&s);
    }
    let mut c = fasten_core::store::postgres::connect_client(&dsn).unwrap();
    let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS {table}"));
}

fn new_verifier(node: &str, cps: Option<&str>) -> Result<*mut FastenChainVerifier, FastenErrorCode> {
    let cp = cps.map(cs);
    let mut v: *mut FastenChainVerifier = null_mut();
    match status(|e| unsafe { fasten_chain_verifier_new(cs(node).as_ptr(), cp.as_ref().map_or(null(), |c| c.as_ptr()), 0, &mut v, e) }) {
        Ok(()) => Ok(v),
        Err((rc, _)) => Err(rc),
    }
}

#[test]
fn the_feed_handle_matches_a_batch_and_refuses_bad_input() {
    let rows = chain("n", 6);
    let v = new_verifier("n", None).unwrap();
    for page in rows.chunks(4) {
        status(|e| unsafe { fasten_chain_verifier_feed(v, cs(&array(page)).as_ptr(), e) }).unwrap();
    }
    let got: Value = serde_json::from_str(&call(|o, e| unsafe { fasten_chain_verifier_finish(v, o, e) }).unwrap()).unwrap();
    assert_eq!(shared(&got), shared(&batch(&rows, None, false)));
    // Finished: no more pages, no second result, and each says why.
    let (rc, msg) = status(|e| unsafe { fasten_chain_verifier_feed(v, cs("[]").as_ptr(), e) }).unwrap_err();
    assert_eq!((rc, msg.contains("already finished")), (FastenErrorCode::ErrBackend, true), "{msg}");
    let (rc, msg) = call(|o, e| unsafe { fasten_chain_verifier_finish(v, o, e) }).unwrap_err();
    assert_eq!((rc, msg.contains("already finished")), (FastenErrorCode::ErrBackend, true), "{msg}");
    unsafe { fasten_chain_verifier_free(v) };

    // Out of order, or another node's row, is bad JSON; after a refused page
    // the verifier refuses everything, finish included, so a caller that
    // carries on cannot get a result that leaves the page out.
    let w = new_verifier("n", None).unwrap();
    status(|e| unsafe { fasten_chain_verifier_feed(w, cs(&array(&rows[3..])).as_ptr(), e) }).unwrap();
    assert_eq!(status(|e| unsafe { fasten_chain_verifier_feed(w, cs(&array(&rows[..3])).as_ptr(), e) }).unwrap_err().0, FastenErrorCode::ErrBadJson);
    let (rc, msg) = call(|o, e| unsafe { fasten_chain_verifier_finish(w, o, e) }).unwrap_err();
    assert_eq!((rc, msg.contains("refused")), (FastenErrorCode::ErrBackend, true), "{msg}");
    unsafe { fasten_chain_verifier_free(w) };
    let x = new_verifier("n", None).unwrap();
    let other = chain("other", 1);
    assert_eq!(status(|e| unsafe { fasten_chain_verifier_feed(x, cs(&array(&other)).as_ptr(), e) }).unwrap_err().0, FastenErrorCode::ErrBadJson);
    let (rc, _) = status(|e| unsafe { fasten_chain_verifier_feed(x, cs(&array(&rows)).as_ptr(), e) }).unwrap_err();
    assert_eq!(rc, FastenErrorCode::ErrBackend);
    unsafe { fasten_chain_verifier_free(x) };

    // NULL arguments, and checkpoints that are not checkpoints.
    assert_eq!(status(|e| unsafe { fasten_chain_verifier_new(null(), null(), 0, &mut null_mut(), e) }).unwrap_err().0, FastenErrorCode::ErrNullArg);
    assert_eq!(status(|e| unsafe { fasten_chain_verifier_new(cs("n").as_ptr(), null(), 0, null_mut(), e) }).unwrap_err().0, FastenErrorCode::ErrNullArg);
    assert_eq!(new_verifier("n", Some("[{\"x\":1}]")).unwrap_err(), FastenErrorCode::ErrBadJson);
    assert_eq!(status(|e| unsafe { fasten_chain_verifier_feed(null_mut(), cs("[]").as_ptr(), e) }).unwrap_err().0, FastenErrorCode::ErrNullArg);
    assert_eq!(call(|o, e| unsafe { fasten_store_verify_node(null_mut(), cs("n").as_ptr(), null(), 0, 0, o, e) }).unwrap_err().0, FastenErrorCode::ErrNullArg);
    unsafe { fasten_chain_verifier_free(null_mut()) };
}
