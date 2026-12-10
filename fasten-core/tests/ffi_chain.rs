//! The chain over the C ABI, called through the declarations in
//! `include/fasten_core.h`: sealing and verifying rows, and the store
//! functions that read and write sealed rows. Rows cross as JSON text, so
//! these tests also check that `detail` number tokens survive each trip.
//!
//! The Postgres tests need `FASTEN_TEST_POSTGRES_DSN`. Without it they
//! return early, unless `FASTEN_REQUIRE_POSTGRES=1`, which makes them fail.

#![cfg(feature = "sqlite")]

use std::ffi::{c_void, CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr::{null, null_mut};

use fasten_core::chain::{self, ChainRow};
use fasten_core::FastenErrorCode;
use serde_json::{json, Value};

#[repr(C)]
struct FastenStore {
    _private: [u8; 0],
}

type InsertFn = unsafe extern "C" fn(*const c_char, *mut c_void) -> i32;
type RowFn = extern "C" fn(*const c_char, *mut c_void);

extern "C" {
    fn fasten_store_connect(backend: *const c_char, connstr: *const c_char, table: *const c_char, options_json: *const c_char, out_store: *mut *mut FastenStore, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_connect_readonly(backend: *const c_char, connstr: *const c_char, table: *const c_char, out_store: *mut *mut FastenStore, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_from_callback(f: Option<InsertFn>, ud: *mut c_void, out_err: *mut *mut c_char) -> *mut FastenStore;
    fn fasten_store_close(store: *mut FastenStore);
    fn fasten_store_free_str(s: *mut c_char);
    fn fasten_store_insert(store: *mut FastenStore, row_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_insert_returning(store: *mut FastenStore, row_json: *const c_char, out_row_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_redact_rows(store: *mut FastenStore, ids_json: *const c_char, out_ids_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_chain_seal(prev_hash: *const c_char, row_json: *const c_char, out_row_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_chain_verify(rows_json: *const c_char, checkpoints_json: *const c_char, partial: c_int, out_result_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_insert_sealed(store: *mut FastenStore, row_json: *const c_char, pii_in_detail: c_int, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_insert_replicated(store: *mut FastenStore, row_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_ingest_replicated(store: *mut FastenStore, rows_json: *const c_char, local_node_id: *const c_char, out_result_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_chain_rows(store: *mut FastenStore, filter_json: *const c_char, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_chain_tips(store: *mut FastenStore, out_tips_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_list_unshipped_sealed(store: *mut FastenStore, limit: u32, service_id: *const c_char, source_node_id: *const c_char, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_store_search(store: *mut FastenStore, search_json: *const c_char, out_rows_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_start(store: *mut FastenStore, config_json: *const c_char, sys_log: Option<RowFn>, sys_log_userdata: *mut c_void, on_stored: Option<RowFn>, on_stored_userdata: *mut c_void, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_enqueue(store: *mut FastenStore, row_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_flush(store: *mut FastenStore, timeout_ms: u64, out_fully_drained: *mut c_int, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_drainer_close(store: *mut FastenStore);
}

type Out = Result<String, (FastenErrorCode, String)>;

fn cs(s: &str) -> CString {
    CString::new(s).unwrap()
}

/// Run a call with an output string and an error string, taking both.
fn call(f: impl FnOnce(*mut *mut c_char, *mut *mut c_char) -> FastenErrorCode) -> Out {
    let mut out: *mut c_char = null_mut();
    let mut err: *mut c_char = null_mut();
    let rc = f(&mut out, &mut err);
    let take = |p: *mut c_char| {
        if p.is_null() {
            return None;
        }
        let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
        unsafe { fasten_store_free_str(p) };
        Some(s)
    };
    let (out, err) = (take(out), take(err));
    if rc == FastenErrorCode::Ok {
        assert!(err.is_none());
        Ok(out.unwrap_or_default())
    } else {
        assert!(out.is_none(), "output set on failure");
        Err((rc, err.unwrap_or_default()))
    }
}

/// A call with only an error string.
fn status(f: impl FnOnce(*mut *mut c_char) -> FastenErrorCode) -> Out {
    call(|_, err| f(err))
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// The hash of a row, read with the chain's parser: `serde_json` refuses the
/// unpaired surrogate in [`AWKWARD_DETAIL`].
fn hash_of(row: &str) -> String {
    ChainRow::from_json(row).unwrap().hash
}

/// [`hash_of`] for a sealed row whose detail may be a level deeper than
/// sealing takes.
fn hash_of_row(row: &str) -> String {
    ChainRow::from_value(&chain::Json::parse_row(row).unwrap()).unwrap().hash
}

/// An awkward detail: a float with a zero fraction, an integer past 2^53,
/// one past 64 bits, negative zero and an escaped unpaired surrogate. A
/// reader that holds numbers as f64 loses the first two; `serde_json` loses
/// the last three.
const AWKWARD_DETAIL: &str =
    r#"{"f":75.0,"big":9007199254740993,"huge":123456789012345678901234567890,"neg":-0,"s":"\udcff"}"#;

/// Each awkward value as it must appear in any row text that carries it.
const TOKENS: [&str; 5] =
    [r#""f":75.0"#, r#""big":9007199254740993"#, r#""huge":123456789012345678901234567890"#, r#""neg":-0"#, r#""s":"\udcff""#];

fn assert_tokens(row: &str) {
    for token in TOKENS {
        assert!(row.contains(token), "{token} lost: {row}");
    }
}

fn wire(seq: u64, id: &str, node: &str, detail: &str) -> String {
    format!(
        r#"{{"wire_version":"1","id":"{id}","origin_id":"{id}","monotonic_seq":{seq},"timestamp":"2026-01-01T00:00:{:02}.000000Z","code":"USER_LOGIN","action":"a","severity":"info","service_id":"svc","source_node_id":"{node}","actor":"u","actor_kind":"user","target":"t","category":"c","domain":"d","method":"sdk","request_id":"r","detail":{detail}}}"#,
        seq % 60
    )
}

fn seal(prev: &str, row: &str) -> String {
    call(|out, err| unsafe { fasten_chain_seal(cs(prev).as_ptr(), cs(row).as_ptr(), out, err) }).unwrap()
}

fn verify(rows: &str, checkpoints: Option<&str>, partial: bool) -> Value {
    let cp = checkpoints.map(cs);
    let out = call(|out, err| unsafe {
        fasten_chain_verify(cs(rows).as_ptr(), cp.as_ref().map_or(null(), |c| c.as_ptr()), c_int::from(partial), out, err)
    });
    parse(&out.unwrap())
}

fn sealed_chain(node: &str, n: u64, detail: &str) -> Vec<String> {
    let mut prev = "genesis".to_string();
    (1..=n)
        .map(|seq| {
            let row = seal(&prev, &wire(seq, &format!("{node}-{seq}"), node, detail));
            prev = hash_of(&row);
            row
        })
        .collect()
}

fn array(rows: &[String]) -> String {
    format!("[{}]", rows.join(","))
}

// ── fasten_chain_seal / fasten_chain_verify ──────────────────────────────────

/// The ABI seals to the same hash as the crate, given the same salt.
#[test]
fn seal_matches_the_crate() {
    let salt = "0f".repeat(32);
    let row = with_salt(&wire(1, "e1", "n", r#"{"k":"v"}"#), &salt);
    let sealed = parse(&seal("genesis", &row));
    let expected = chain::seal("genesis", &ChainRow::from_json(&row).unwrap()).unwrap();
    assert_eq!(sealed["hash"], expected.hash.as_str());
    assert_eq!(sealed["detail_commitment"], expected.detail_commitment.unwrap().as_str());
    assert_eq!(sealed["canonical_form_id"], "2");
    assert_eq!(sealed["prev_hash"], "genesis");
    assert_eq!(sealed["detail_salt"], salt.as_str());
}

fn with_salt(row: &str, salt: &str) -> String {
    row.replace(r#""detail":"#, &format!(r#""detail_salt":"{salt}","detail":"#))
}

/// Sealing draws a salt when the row has none, and keeps only one in the
/// form the SDKs draw: 64 lowercase hex digits.
#[test]
fn seal_draws_a_salt() {
    let sealed = parse(&seal("genesis", &wire(1, "e1", "n", "{}")));
    let drawn = sealed["detail_salt"].as_str().unwrap();
    assert!(drawn.len() == 64 && drawn.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{drawn}");

    for bad in ["00ff".to_string(), "AB".repeat(32), "g".repeat(64), "ab".repeat(33)] {
        let row = with_salt(&wire(1, "e1", "n", "{}"), &bad);
        let (rc, msg) = call(|o, e| unsafe { fasten_chain_seal(cs("genesis").as_ptr(), cs(&row).as_ptr(), o, e) }).unwrap_err();
        assert_eq!((rc, msg.as_str()), (FastenErrorCode::ErrBadJson, r#"row JSON: row field "detail_salt": not 64 lowercase hex digits"#), "{bad}");
    }
}

/// An empty prev_hash reads back as "genesis", so a row sealed over it could
/// never verify: sealing refuses it.
#[test]
fn seal_refuses_an_empty_prev_hash() {
    let row = wire(1, "e1", "n", "{}");
    let (rc, msg) = call(|o, e| unsafe { fasten_chain_seal(cs("").as_ptr(), cs(&row).as_ptr(), o, e) }).unwrap_err();
    assert_eq!(rc, FastenErrorCode::ErrBadJson);
    assert!(msg.contains(r#"row field "prev_hash""#), "{msg}");
    assert!(verify(&format!("[{}]", seal("genesis", &row)), None, false)["ok"] == true);
}

/// A row as deeply nested as sealing allows also verifies and ingests in a
/// batch, where it sits one level down; one level deeper does not seal.
#[test]
fn a_row_that_seals_verifies_in_a_batch() {
    let nested = |levels: usize| format!("{}0{}", "[".repeat(levels), "]".repeat(levels));
    let sealed = seal("genesis", &wire(1, "deep-1", "deep", &nested(127)));
    let r = verify(&format!("[{sealed}]"), None, false);
    assert_eq!((r["ok"].clone(), r["sealed_rows"].clone()), (json!(true), json!(1)));

    let h = open("sqlite", ":memory:", "audit_log");
    let out = call(|o, e| unsafe { fasten_store_ingest_replicated(h.0, cs(&format!("[{sealed}]")).as_ptr(), null(), o, e) });
    assert_eq!(parse(&out.unwrap())["inserted"], 1);

    let too_deep = wire(1, "deep-2", "deep", &nested(128));
    let (rc, msg) = call(|o, e| unsafe { fasten_chain_seal(cs("genesis").as_ptr(), cs(&too_deep).as_ptr(), o, e) }).unwrap_err();
    assert_eq!(rc, FastenErrorCode::ErrBadJson);
    assert!(msg.contains("nested too deeply"), "{msg}");
}

/// A row sealed with its detail one level deeper than fasten_chain_seal
/// takes, as an older writer or another node sealed it, verifies, ingests,
/// stores through insert_sealed and reads back through chain_rows and
/// list_unshipped_sealed. A level deeper still is unreadable.
#[test]
fn a_row_sealed_one_level_deeper_still_reads_and_replicates() {
    let sealed = |id: &str, levels: usize| {
        let mut row = ChainRow::from_json(&wire(1, id, "older", "{}")).unwrap();
        row.detail = (0..levels).fold(chain::Json::Number("0".into()), |v, _| chain::Json::Array(vec![v]));
        let mut v = chain::seal("genesis", &row).unwrap().to_value();
        if let chain::Json::Object(m) = &mut v {
            m.insert("pii_in_detail".into(), chain::Json::Bool(false));
        }
        v.to_string()
    };
    let older = sealed("older-1", 128);
    let r = verify(&format!("[{older}]"), None, false);
    assert_eq!((r["ok"].clone(), r["sealed_rows"].clone()), (json!(true), json!(1)), "{r}");

    let h = open("sqlite", ":memory:", "audit_log");
    let out = call(|o, e| unsafe { fasten_store_ingest_replicated(h.0, cs(&format!("[{older}]")).as_ptr(), null(), o, e) });
    let out = parse(&out.unwrap());
    assert_eq!((out["inserted"].clone(), out["reason"].clone()), (json!(1), Value::Null), "{out}");
    let stored = chain_rows(&h);
    assert_eq!(stored.len(), 1);
    assert_eq!(ChainRow::from_value(&chain::Json::parse_row(&stored[0]).unwrap()).unwrap().hash, hash_of_row(&older));
    let unshipped = call(|o, e| unsafe { fasten_store_list_unshipped_sealed(h.0, 0, null(), null(), o, e) }).unwrap();
    assert_eq!(chain::Json::parse_list(&unshipped).unwrap().len(), 1);

    let h2 = open("sqlite", ":memory:", "audit_log");
    status(|e| unsafe { fasten_store_insert_sealed(h2.0, cs(&older).as_ptr(), 0, e) }).unwrap();
    status(|e| unsafe { fasten_store_insert_replicated(h2.0, cs(&older).as_ptr(), e) }).unwrap();
    assert_eq!(chain_rows(&h2).len(), 1);

    let too_deep = sealed("older-2", 129);
    let (rc, msg) = status(|e| unsafe { fasten_store_insert_sealed(h2.0, cs(&too_deep).as_ptr(), 0, e) }).unwrap_err();
    assert_eq!(rc, FastenErrorCode::ErrBadJson);
    assert!(msg.contains("nested too deeply"), "{msg}");
}

/// A row that cannot be read is a break at its seq, with the rows below it
/// stored, as a row that does not verify is. One with no readable seq
/// refuses the batch.
#[test]
fn ingest_breaks_at_an_unreadable_row() {
    let h = open("sqlite", ":memory:", "audit_log");
    let ingest = |rows: &[String]| {
        call(|o, e| unsafe { fasten_store_ingest_replicated(h.0, cs(&array(rows)).as_ptr(), null(), o, e) })
    };
    let mut rows = sealed_chain("u", 4, "{}");
    rows[2] = rows[2].replace(r#""actor_kind":"user""#, r#""actor_kind":5"#);
    let mut no_seq = rows.clone();
    no_seq[3] = no_seq[3].replace(r#""monotonic_seq":4"#, r#""monotonic_seq":-4"#);
    assert_eq!(ingest(&no_seq).unwrap_err().0, FastenErrorCode::ErrBadJson);

    rows.reverse();  // by seq, not by place in the batch
    let r = parse(&ingest(&rows).unwrap());
    assert_eq!((r["inserted"].clone(), r["rejected_from_seq"].clone()), (json!(2), json!(3)));
    assert_eq!(r["reason"], json!(r#"row u-3: row field "actor_kind": not a string"#));
    let stored: Vec<_> = chain_rows(&h).iter().map(|r| ChainRow::from_json(r).unwrap().id).collect();
    assert_eq!(stored, ["u-1", "u-2"]);
}

/// Each awkward token leaves the seal as it went in, and the sealed row
/// verifies after another trip through the ABI.
#[test]
fn seal_and_verify_keep_number_tokens() {
    let rows = sealed_chain("n", 2, AWKWARD_DETAIL);
    rows.iter().for_each(|r| assert_tokens(r));
    let r = verify(&array(&rows), None, false);
    assert_eq!(r, json!({"ok": true, "total_rows": 2, "sealed_rows": 2, "first_break_at": null, "first_break_node": null, "reason": null}));
}

/// The ABI result matches the crate's for rows of two nodes, shuffled, with
/// a break on each: the lower seq is reported, whichever node it is on.
#[test]
fn verify_matches_the_crate() {
    let mut a = sealed_chain("a", 4, r#"{"k":"v"}"#);
    let mut b = sealed_chain("b", 3, r#"{"k":"v"}"#);
    a[2] = a[2].replace(r#""actor":"u""#, r#""actor":"m""#);
    b[1] = b[1].replace(r#""actor":"u""#, r#""actor":"m""#);
    let rows = vec![a[3].clone(), b[2].clone(), a[0].clone(), b[1].clone(), a[2].clone(), b[0].clone(), a[1].clone()];
    let parsed: Vec<_> = rows.iter().map(|r| ChainRow::from_json(r).unwrap()).collect();
    let expected = chain::verify_chain(&parsed);
    let r = verify(&array(&rows), None, false);
    assert_eq!(r["ok"], false);
    assert_eq!(r["first_break_at"], 2);
    assert_eq!(r["first_break_node"], "b");
    assert_eq!(r["ok"], expected.ok);
    assert_eq!(r["sealed_rows"], expected.sealed_rows);
    assert_eq!(r["total_rows"], expected.total_rows);
    assert_eq!(r["first_break_at"], expected.first_break_at.unwrap());
    assert_eq!(r["first_break_node"], expected.first_break_node.unwrap().as_str());
    assert_eq!(r["reason"], expected.reason.unwrap().as_str());
}

#[test]
fn verify_reports_a_break() {
    let mut rows = sealed_chain("n", 3, AWKWARD_DETAIL);
    // 75.0 and 75 are different tokens, so a different detail.
    rows[1] = rows[1].replace("75.0", "75");
    let r = verify(&array(&rows), None, false);
    assert_eq!(r["ok"], false);
    assert_eq!(r["first_break_at"], 2);
    assert_eq!(r["first_break_node"], "n");
    assert_eq!(r["reason"], "row n-2: detail does not match its commitment");
    assert_eq!(r["sealed_rows"], 3);
}

/// A node with rows but none sealed breaks; partial, nothing was checked.
#[test]
fn verify_breaks_on_a_node_with_no_sealed_row() {
    let rows = format!("[{},{}]", wire(4, "e4", "n", "{}"), wire(5, "e5", "n", "{}"));
    let r = verify(&rows, None, false);
    assert_eq!(r["ok"], false);
    assert_eq!(r["sealed_rows"], 0);
    assert_eq!(r["total_rows"], 2);
    assert_eq!(r["first_break_at"], 4);
    assert_eq!(r["first_break_node"], "n");
    assert_eq!(r["reason"], "node 'n': no sealed row, so the chain covers none of its rows");
    let partial = verify(&rows, None, true);
    assert_eq!((partial["ok"].clone(), partial["sealed_rows"].clone()), (json!(true), json!(0)));
    assert_eq!(verify("[]", None, false)["ok"], true);
}

#[test]
fn verify_checks_checkpoints() {
    let rows = array(&sealed_chain("n", 2, "{}"));
    let tip = parse(&sealed_chain("n", 2, "{}")[1]);
    let on = |node: &str, seq: u64, hash: &str| {
        json!([{"source_node_id": node, "monotonic_seq": seq, "hash": hash, "anchored_at": "2026-01-02T00:00:00.000000Z"}]).to_string()
    };
    let at = |seq: u64, hash: &str| on("n", seq, hash);
    let real_tip = parse(&rows)[1]["hash"].as_str().unwrap().to_string();
    assert_eq!(verify(&rows, Some(&at(2, &real_tip)), false)["ok"], true);
    assert_eq!(verify(&rows, Some(&at(2, &real_tip)), true)["ok"], true);

    // A tip from a different chain at the same seq breaks for a page too.
    let wrong = at(2, tip["hash"].as_str().unwrap());
    for partial in [false, true] {
        let r = verify(&rows, Some(&wrong), partial);
        assert_eq!(r["ok"], false, "partial={partial}");
        assert_eq!(r["first_break_at"], 2);
        assert_eq!(r["first_break_node"], "n");
        assert_eq!(r["reason"], "row n-2: hash differs from checkpoint at seq 2");
    }

    // Above the newest row: a cut-off tail for the whole chain, skipped for a page.
    let beyond = at(5, &real_tip);
    let r = verify(&rows, Some(&beyond), false);
    assert_eq!((r["ok"].clone(), r["first_break_node"].clone()), (json!(false), json!("n")));
    assert_eq!(r["reason"], "node 'n': chain ends at seq 2 before checkpoint at seq 5");
    assert_eq!(verify(&rows, Some(&beyond), true)["ok"], true);

    // A checkpointed node with no rows: missing for the whole chain, outside a page.
    let absent = on("zz", 1, &real_tip);
    let r = verify(&rows, Some(&absent), false);
    assert_eq!((r["ok"].clone(), r["first_break_node"].clone()), (json!(false), json!("zz")));
    assert_eq!(r["reason"], "node 'zz': no rows, but checkpointed at seq 1");
    assert_eq!(verify(&rows, Some(&absent), true)["ok"], true);
}

#[test]
fn chain_calls_refuse_bad_arguments() {
    let row = wire(1, "e1", "n", "{}");
    let bad_json = |r: Out| assert_eq!(r.unwrap_err().0, FastenErrorCode::ErrBadJson);
    let null_arg = |r: Out| assert_eq!(r.unwrap_err().0, FastenErrorCode::ErrNullArg);

    bad_json(call(|o, e| unsafe { fasten_chain_seal(cs("genesis").as_ptr(), cs("{").as_ptr(), o, e) }));
    bad_json(call(|o, e| unsafe { fasten_chain_seal(cs("genesis").as_ptr(), cs("[]").as_ptr(), o, e) }));
    bad_json(call(|o, e| unsafe { fasten_chain_seal(cs("genesis").as_ptr(), cs(r#"{"id":"x"}"#).as_ptr(), o, e) }));
    null_arg(call(|o, e| unsafe { fasten_chain_seal(null(), cs(&row).as_ptr(), o, e) }));
    null_arg(call(|o, e| unsafe { fasten_chain_seal(cs("genesis").as_ptr(), null(), o, e) }));
    null_arg(status(|e| unsafe { fasten_chain_seal(cs("genesis").as_ptr(), cs(&row).as_ptr(), null_mut(), e) }));

    bad_json(call(|o, e| unsafe { fasten_chain_verify(cs(&row).as_ptr(), null(), 0, o, e) }));
    bad_json(call(|o, e| unsafe { fasten_chain_verify(cs("[1]").as_ptr(), null(), 0, o, e) }));
    bad_json(call(|o, e| unsafe { fasten_chain_verify(cs("[]").as_ptr(), cs(r#"[{"x":1}]"#).as_ptr(), 0, o, e) }));
    null_arg(call(|o, e| unsafe { fasten_chain_verify(null(), null(), 0, o, e) }));
    null_arg(status(|e| unsafe { fasten_chain_verify(cs("[]").as_ptr(), null(), 0, null_mut(), e) }));
    let err = call(|o, e| unsafe { fasten_chain_seal(cs("genesis").as_ptr(), cs(r#"{"id":"x"}"#).as_ptr(), o, e) }).unwrap_err();
    assert_eq!(err.1, r#"row JSON: row field "monotonic_seq": missing"#);
}

// ── Store functions, on each backend ─────────────────────────────────────────

struct Handle(*mut FastenStore);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { fasten_store_close(self.0) };
    }
}

fn open(backend: &str, connstr: &str, table: &str) -> Handle {
    let (mut h, mut err): (*mut FastenStore, *mut c_char) = (null_mut(), null_mut());
    let rc = unsafe { fasten_store_connect(cs(backend).as_ptr(), cs(connstr).as_ptr(), cs(table).as_ptr(), std::ptr::null(), &mut h, &mut err) };
    assert_eq!(rc, FastenErrorCode::Ok, "open {backend}");
    Handle(h)
}

fn insert(h: &Handle, row: &str) -> Out {
    call(|o, e| unsafe { fasten_store_insert_returning(h.0, cs(row).as_ptr(), o, e) })
}

fn chain_rows(h: &Handle) -> Vec<String> {
    let out = call(|o, e| unsafe { fasten_store_chain_rows(h.0, null(), o, e) }).unwrap();
    // Split the array back into row texts with the crate's parser, which keeps tokens.
    chain::Json::parse_list(&out).unwrap().iter().map(ToString::to_string).collect()
}

fn unshipped(h: &Handle, origin: Option<(&str, &str)>) -> Out {
    let (svc, node) = (origin.map(|o| cs(o.0)), origin.map(|o| cs(o.1)));
    call(|o, e| unsafe {
        fasten_store_list_unshipped_sealed(
            h.0, 0, svc.as_ref().map_or(null(), |c| c.as_ptr()), node.as_ref().map_or(null(), |c| c.as_ptr()), o, e,
        )
    })
}

/// Insert with `out_row_json`: the store allocates, seals and returns the row.
fn insert_returns_the_stored_row(h: &Handle) {
    let first = parse(&insert(h, &wire(0, "a-1", "a", r#"{"k":1}"#)).unwrap());
    let second = parse(&insert(h, &wire(0, "a-2", "a", r#"{"k":2}"#)).unwrap());
    assert_eq!(first["monotonic_seq"], 1);
    assert_eq!(first["canonical_form_id"], "2");
    assert_eq!(first["prev_hash"], "genesis");
    assert_eq!(second["monotonic_seq"], 2);
    assert_eq!(second["prev_hash"], first["hash"]);
    assert_eq!(first["hash"].as_str().unwrap().len(), 64);

    // A retry comes back as first stored.
    let again = parse(&insert(h, &wire(0, "a-1", "a", r#"{"k":1}"#)).unwrap());
    assert_eq!((again["monotonic_seq"].clone(), again["hash"].clone()), (json!(1), first["hash"].clone()));
    // A different event under a stored id is refused with the output pointer,
    // and ignored without it.
    let (rc, msg) = insert(h, &wire(0, "a-1", "a", r#"{"k":99}"#)).unwrap_err();
    assert_eq!(rc, FastenErrorCode::ErrRowRejected, "{msg}");
    let ignored = status(|e| unsafe { fasten_store_insert(h.0, cs(&wire(0, "a-1", "a", r#"{"k":99}"#)).as_ptr(), e) });
    assert_eq!(ignored, Ok(String::new()));

    // The returned rows are the sealed rows: they verify, and match the store.
    assert!(first["detail_salt"].is_string() && first["detail_commitment"].is_string());
    let returned = verify(&format!("[{first},{second}]"), None, false);
    assert_eq!((returned["ok"].clone(), returned["sealed_rows"].clone()), (json!(true), json!(2)));
    let rows = chain_rows(h);
    assert_eq!(rows.len(), 2);
    assert_eq!(hash_of(&rows[0]), first["hash"].as_str().unwrap());
    assert_eq!(hash_of(&rows[1]), second["hash"].as_str().unwrap());
    assert_eq!(verify(&array(&rows), None, false)["sealed_rows"], 2);
    let tips = call(|o, e| unsafe { fasten_store_chain_tips(h.0, o, e) }).unwrap();
    assert_eq!(parse(&tips), json!([{"source_node_id": "a", "monotonic_seq": 2, "hash": second["hash"]}]));

    // A row with its own seq comes back as given; another hash under its id
    // is refused.
    let own = sealed_chain("a2", 1, r#"{"k":3}"#).remove(0);
    let back = parse(&insert(h, &own).unwrap());
    assert_eq!((back["monotonic_seq"].clone(), back["hash"].as_str().unwrap()), (json!(1), hash_of(&own).as_str()));
    let other = own.replace(&hash_of(&own)[..8], "00000000");
    assert_eq!(insert(h, &other).unwrap_err().0, FastenErrorCode::ErrRowRejected);

    // A row this node did not originate is refused, with or without the
    // output pointer.
    let foreign = wire(0, "a-9", "a", "{}").replace(r#""origin_id":"a-9""#, r#""origin_id":"elsewhere""#);
    assert_eq!(insert(h, &foreign).unwrap_err().0, FastenErrorCode::ErrRowRejected);
    let without = status(|e| unsafe { fasten_store_insert(h.0, cs(&foreign).as_ptr(), e) });
    assert_eq!(without.unwrap_err().0, FastenErrorCode::ErrRowRejected);
}

/// An allocated row is sealed and stored with its detail as written: every
/// awkward token survives the insert, the retry and the chain read, and the
/// rows verify. Non-ASCII text is stored unescaped, however the writer
/// escaped it (Python's json.dumps escapes it), so search finds it.
fn insert_keeps_the_detail_as_written(h: &Handle) {
    let detail = AWKWARD_DETAIL.replace('}', r#","city":"Z\u00fcrich"}"#);
    let first = insert(h, &wire(0, "x-1", "x", &detail)).unwrap();
    assert_tokens(&first);
    let again = insert(h, &wire(0, "x-1", "x", &detail)).unwrap();
    assert_tokens(&again);
    assert_eq!(hash_of(&again), hash_of(&first));
    // The same event with the long integer rounded is another event.
    let rounded = detail.replace("123456789012345678901234567890", "1.2345678901234568e+29");
    assert_eq!(insert(h, &wire(0, "x-1", "x", &rounded)).unwrap_err().0, FastenErrorCode::ErrRowRejected);
    let back: Vec<String> = chain_rows(h).into_iter().filter(|r| r.contains(r#""source_node_id":"x""#)).collect();
    assert_eq!(back.len(), 1);
    assert_tokens(&back[0]);
    let v = verify(&array(&back), None, false);
    assert_eq!((v["ok"].clone(), v["sealed_rows"].clone()), (json!(true), json!(1)), "{v}");
    let found = call(|o, e| unsafe { fasten_store_search(h.0, cs(r#"{"q":"zürich","since":"","limit":0}"#).as_ptr(), o, e) }).unwrap();
    assert!(found.contains(r#""id":"x-1""#), "{found}");

    // A timestamp is stored in the wire form; one that is not RFC 3339 is refused.
    let offset = wire(0, "x-2", "x", "{}").replace("2026-01-01T00:00:00.000000Z", "2026-01-01T02:00:00.5+02:00");
    assert_eq!(parse(&insert(h, &offset).unwrap())["timestamp"], json!("2026-01-01T00:00:00.500000Z"));
    let undated = wire(0, "x-3", "x", "{}").replace("2026-01-01T00:00:00.000000Z", "yesterday");
    assert_eq!(insert(h, &undated).unwrap_err().0, FastenErrorCode::ErrRowRejected);
    let without = status(|e| unsafe { fasten_store_insert(h.0, cs(&undated).as_ptr(), e) });
    assert_eq!(without.unwrap_err().0, FastenErrorCode::ErrRowRejected);

    // Without the output pointer too: an allocated row, and one its writer
    // sealed over its own seq.
    let plain = |row: &str| status(|e| unsafe { fasten_store_insert(h.0, cs(row).as_ptr(), e) });
    plain(&wire(0, "x-4", "x4", &detail)).unwrap();
    plain(&sealed_chain("x5", 1, &detail).remove(0)).unwrap();
    for node in ["x4", "x5"] {
        let back: Vec<String> =
            chain_rows(h).into_iter().filter(|r| r.contains(&format!(r#""source_node_id":"{node}""#))).collect();
        assert_eq!(back.len(), 1, "{node}");
        assert_tokens(&back[0]);
        let v = verify(&array(&back), None, false);
        assert_eq!((v["ok"].clone(), v["sealed_rows"].clone()), (json!(true), json!(1)), "{node}: {v}");
    }
}

/// A row `serde` would refuse is bad JSON on every insert path, and on
/// enqueue, where it is not queued.
#[test]
fn inserts_refuse_what_serde_refuses() {
    let base = wire(0, "z-1", "z", "{}");
    let rows = [
        wire(0, "z-1", "z", r#"{"v":NaN}"#),
        wire(0, "z-1", "z", "[Infinity]"),
        wire(0, "z-1", "z", "-Infinity"),
        wire(0, "z-1", "z", r#"{"v":1e400}"#),
        base.replace(r#","detail":{}"#, ""),
        base.replace(r#""actor":"u""#, r#""actor":"u","actor":"v""#),
        base.replace(r#""detail":{}"#, r#""detail":{},"detail":{}"#),
        "{}".to_owned(),
    ];
    let h = open("sqlite", ":memory:", "audit_log");
    assert_eq!(unsafe { fasten_drainer_start(h.0, null(), None, null_mut(), None, null_mut(), null_mut()) }, FastenErrorCode::Ok);
    for row in &rows {
        let paths = [
            insert(&h, row),
            status(|e| unsafe { fasten_store_insert(h.0, cs(row).as_ptr(), e) }),
            status(|e| unsafe { fasten_drainer_enqueue(h.0, cs(row).as_ptr(), e) }),
        ];
        for got in paths {
            assert_eq!(got.unwrap_err().0, FastenErrorCode::ErrBadJson, "{row}");
        }
    }
    let msg = status(|e| unsafe { fasten_store_insert(h.0, cs("{}").as_ptr(), e) }).unwrap_err().1;
    assert!(msg.contains("missing field `wire_version`"), "{msg}");
    let mut drained: c_int = 0;
    assert_eq!(unsafe { fasten_drainer_flush(h.0, 5_000, &mut drained, null_mut()) }, FastenErrorCode::Ok);
    unsafe { fasten_drainer_close(h.0) };
    assert!(chain_rows(&h).is_empty());
}

/// Queue `rows` through a drainer on `h`, with `on_stored` when given, and
/// wait until they are written.
fn drain(h: &Handle, rows: &[String], on_stored: Option<RowFn>, userdata: *mut c_void) {
    let rc = unsafe { fasten_drainer_start(h.0, null(), None, null_mut(), on_stored, userdata, null_mut()) };
    assert_eq!(rc, FastenErrorCode::Ok);
    for row in rows {
        assert_eq!(status(|e| unsafe { fasten_drainer_enqueue(h.0, cs(row).as_ptr(), e) }), Ok(String::new()));
    }
    let mut drained: c_int = 0;
    assert_eq!(unsafe { fasten_drainer_flush(h.0, 10_000, &mut drained, null_mut()) }, FastenErrorCode::Ok);
    assert_eq!(drained, 1);
    unsafe { fasten_drainer_close(h.0) };
}

extern "C" fn record(row: *const c_char, userdata: *mut c_void) {
    let rows = unsafe { &*userdata.cast::<std::sync::Mutex<Vec<String>>>() };
    rows.lock().unwrap().push(unsafe { CStr::from_ptr(row) }.to_str().unwrap().to_owned());
}

/// The rows of `h` hold every awkward token and verify.
fn assert_kept(h: &Handle, n: usize) {
    let back = chain_rows(h);
    assert_eq!(back.len(), n);
    back.iter().for_each(|r| assert_tokens(r));
    let v = verify(&array(&back), None, false);
    assert_eq!((v["ok"].clone(), v["sealed_rows"].clone()), (json!(true), json!(n)), "{v}");
}

/// Rows queued through the drainer keep every awkward token: in a SQLite
/// store, in the rows `on_stored` gets, and through a callback store whose
/// callback stores the row in its own store, as Python's and Go's do.
#[test]
fn the_drainer_keeps_the_detail_as_written() {
    let rows = |node: &str| [wire(0, &format!("{node}-1"), node, AWKWARD_DETAIL), sealed_chain(&format!("{node}o"), 1, AWKWARD_DETAIL).remove(0)];

    let h = open("sqlite", ":memory:", "audit_log");
    drain(&h, &rows("q"), None, null_mut());
    assert_kept(&h, 2);

    let h = open("sqlite", ":memory:", "audit_log");
    let stored = std::sync::Mutex::new(Vec::<String>::new());
    drain(&h, &rows("s"), Some(record), std::ptr::from_ref(&stored).cast_mut().cast());
    assert_kept(&h, 2);
    let stored = stored.into_inner().unwrap();
    assert_eq!(stored.len(), 2);
    stored.iter().for_each(|r| assert_tokens(r));

    unsafe extern "C" fn store_into(row: *const c_char, userdata: *mut c_void) -> i32 {
        let (mut out, mut err): (*mut c_char, *mut c_char) = (null_mut(), null_mut());
        let rc = unsafe { fasten_store_insert_returning(userdata.cast(), row, &mut out, &mut err) };
        for p in [out, err] {
            if !p.is_null() {
                unsafe { fasten_store_free_str(p) };
            }
        }
        i32::from(rc != FastenErrorCode::Ok)
    }
    let target = open("sqlite", ":memory:", "audit_log");
    let h = Handle(unsafe { fasten_store_from_callback(Some(store_into), target.0.cast(), null_mut()) });
    drain(&h, &rows("c"), None, null_mut());
    assert_kept(&target, 2);
}

/// A row redacted after it was stored comes back from a retry as stored:
/// detail null and no salt, so it still verifies.
fn insert_returning_gives_a_redacted_row_as_stored(h: &Handle) {
    let first = parse(&insert(h, &wire(0, "r-1", "r", r#"{"k":1}"#)).unwrap());
    call(|o, e| unsafe { fasten_store_redact_rows(h.0, cs(r#"["r-1"]"#).as_ptr(), o, e) }).unwrap();
    let again = parse(&insert(h, &wire(0, "r-1", "r", r#"{"k":1}"#)).unwrap());
    assert_eq!(again["detail"], json!(null), "{again}");
    assert_eq!(again["hash"], first["hash"]);
    let v = verify(&format!("[{again}]"), None, false);
    assert_eq!((v["ok"].clone(), v["sealed_rows"].clone()), (json!(true), json!(1)), "{v}");
    // The out pointer is required.
    let rc = unsafe { fasten_store_insert_returning(h.0, cs(&wire(0, "r-2", "r", "{}")).as_ptr(), null_mut(), null_mut()) };
    assert_eq!(rc, FastenErrorCode::ErrNullArg);
}

/// A row sealed over the ABI goes in with `insert_sealed` and comes back
/// from `chain_rows` with every token, still verifying.
fn sealed_rows_round_trip(h: &Handle) {
    let rows = sealed_chain("b", 2, AWKWARD_DETAIL);
    for row in &rows {
        assert_eq!(status(|e| unsafe { fasten_store_insert_sealed(h.0, cs(row).as_ptr(), 1, e) }), Ok(String::new()));
    }
    // Again is a no-op; a different hash under the id is refused.
    assert!(status(|e| unsafe { fasten_store_insert_sealed(h.0, cs(&rows[0]).as_ptr(), 1, e) }).is_ok());
    let other = rows[0].replace(&hash_of(&rows[0])[..8], "00000000");
    assert_eq!(status(|e| unsafe { fasten_store_insert_sealed(h.0, cs(&other).as_ptr(), 1, e) }).unwrap_err().0, FastenErrorCode::ErrRowRejected);
    // An unsealed row is refused.
    let unsealed = wire(9, "b-9", "b", "{}");
    assert_eq!(status(|e| unsafe { fasten_store_insert_sealed(h.0, cs(&unsealed).as_ptr(), 0, e) }).unwrap_err().0, FastenErrorCode::ErrRowRejected);
    // So is a timestamp that is not RFC 3339.
    let undated = seal("genesis", &wire(1, "b-t", "bt", "{}")).replace("2026-01-01T00:00:01.000000Z", "yesterday");
    assert_eq!(status(|e| unsafe { fasten_store_insert_sealed(h.0, cs(&undated).as_ptr(), 0, e) }).unwrap_err().0, FastenErrorCode::ErrRowRejected);
    // Another row at a taken seq can never be stored there: refused.
    let clash = seal("genesis", &wire(1, "b-x", "b", "{}"));
    assert_eq!(status(|e| unsafe { fasten_store_insert_sealed(h.0, cs(&clash).as_ptr(), 0, e) }).unwrap_err().0, FastenErrorCode::ErrRowRejected);

    let back: Vec<String> = chain_rows(h).into_iter().filter(|r| r.contains(r#""source_node_id":"b""#)).collect();
    assert_eq!(back.len(), 2);
    for (sent, got) in rows.iter().zip(&back) {
        assert_eq!(hash_of(sent), hash_of(got));
        assert_tokens(got);
    }
    let r = verify(&array(&back), None, false);
    assert_eq!((r["ok"].clone(), r["sealed_rows"].clone()), (json!(true), json!(2)));

    // The flag is stored from the argument, and the rows ship with it.
    let chain::Json::Array(listed) = chain::Json::parse(&unshipped(h, Some(("svc", "b"))).unwrap()).unwrap() else {
        panic!("not an array");
    };
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().all(|r| r.get("pii_in_detail") == Some(&chain::Json::Bool(true))));
    listed.iter().for_each(|r| assert_tokens(&r.to_string()));

    // A flag in the row text is ignored: the argument, 0, is stored.
    let flagged = sealed_chain("b0", 1, "{}")[0].replacen('{', r#"{"pii_in_detail":true,"#, 1);
    assert!(status(|e| unsafe { fasten_store_insert_sealed(h.0, cs(&flagged).as_ptr(), 0, e) }).is_ok());
    assert_eq!(parse(&unshipped(h, Some(("svc", "b0"))).unwrap())[0]["pii_in_detail"], false);
}

/// The texts of a JSON array of rows, split with the chain's parser.
fn items(array: &str) -> Vec<String> {
    match chain::Json::parse(array).unwrap() {
        chain::Json::Array(items) => items.iter().map(ToString::to_string).collect(),
        other => panic!("not an array: {other}"),
    }
}

/// Rows listed for shipping from one store ingest into another with every
/// token intact, a break is reported at its seq with the prefix kept, and
/// the local node's own rows are refused.
fn rows_replicate(src: &Handle, dst: &Handle) {
    for row in sealed_chain("c", 5, AWKWARD_DETAIL) {
        assert!(status(|e| unsafe { fasten_store_insert_sealed(src.0, cs(&row).as_ptr(), 0, e) }).is_ok());
    }
    insert(src, &wire(0, "o-1", "other", "{}")).unwrap();
    assert_eq!(items(&unshipped(src, None).unwrap()).len(), 6);
    assert_eq!(items(&unshipped(src, Some(("", ""))).unwrap()).len(), 6);
    let mine = items(&unshipped(src, Some(("svc", "c"))).unwrap());
    assert_eq!(mine.len(), 5);
    mine.iter().for_each(|r| assert_tokens(r));
    assert_eq!(unshipped(src, Some(("svc", "nobody"))).unwrap(), "[]");

    let ingest = |rows: &[String], local: Option<&str>| {
        let local = local.map(cs);
        call(|o, e| unsafe {
            fasten_store_ingest_replicated(dst.0, cs(&array(rows)).as_ptr(), local.as_ref().map_or(null(), |c| c.as_ptr()), o, e)
        })
        .map(|s| parse(&s))
    };
    let stored = || chain_rows(dst).iter().map(|r| ChainRow::from_json(r).unwrap().id).collect::<Vec<_>>();

    // With no result pointer nothing is stored.
    let no_out = status(|e| unsafe { fasten_store_ingest_replicated(dst.0, cs(&array(&mine)).as_ptr(), null(), null_mut(), e) });
    assert_eq!(no_out.unwrap_err().0, FastenErrorCode::ErrNullArg);
    assert!(stored().is_empty());

    // A timestamp the stores cannot hold is a break at its seq (spec §4):
    // the rows below it are stored.
    let mut undated = mine.clone();
    undated[1] = undated[1].replace("2026-01-01T00:00:02.000000Z", "yesterday");
    let cut = ingest(&undated, None).unwrap();
    assert_eq!((cut["inserted"].clone(), cut["rejected_from_seq"].clone()), (json!(1), json!(2)), "{cut}");
    assert!(cut["reason"].as_str().unwrap().ends_with(": timestamp is not an RFC 3339 timestamp"), "{cut}");
    assert_eq!(stored().len(), 1);

    // This node's own rows never arrive by replication.
    let refused = ingest(&mine, Some("c")).unwrap();
    assert_eq!(refused, json!({"inserted": 0, "rejected_from_seq": 1, "reason": "row c-1: source_node_id 'c' is this node"}));

    // A break is reported at its seq, not its place in the batch, and the
    // rows before it are kept.
    assert_eq!(ingest(&mine[..2], None).unwrap(), json!({"inserted": 2, "rejected_from_seq": null, "reason": null}));
    let mut tail = mine[2..].to_vec();
    tail[2] = tail[2].replace(r#""actor":"u""#, r#""actor":"m""#);
    let cut = ingest(&tail, None).unwrap();
    assert_eq!(cut, json!({"inserted": 2, "rejected_from_seq": 5, "reason": "row c-5: hash mismatch"}));
    assert_eq!(stored(), ["c-1", "c-2", "c-3", "c-4"]);

    // A re-delivered row counts as inserted.
    assert_eq!(ingest(&mine, None).unwrap(), json!({"inserted": 5, "rejected_from_seq": null, "reason": null}));
    let landed = chain_rows(dst);
    for (sent, got) in mine.iter().zip(&landed) {
        assert_eq!(hash_of(sent), hash_of(got));
        assert_tokens(got);
    }
    let r = verify(&array(&landed), None, false);
    assert_eq!((r["ok"].clone(), r["sealed_rows"].clone()), (json!(true), json!(5)));

    // insert_replicated takes the flag from the row.
    let row = sealed_chain("d", 1, "{}")[0].replacen('{', r#"{"pii_in_detail":true,"#, 1);
    assert!(status(|e| unsafe { fasten_store_insert_replicated(dst.0, cs(&row).as_ptr(), e) }).is_ok());
    let listed = parse(&unshipped(dst, Some(("svc", "d"))).unwrap());
    assert_eq!(listed[0]["pii_in_detail"], true);
}

fn store_calls_refuse_bad_arguments(h: &Handle) {
    let null_arg = |r: Out| assert_eq!(r.unwrap_err().0, FastenErrorCode::ErrNullArg);
    let bad_json = |r: Out| assert_eq!(r.unwrap_err().0, FastenErrorCode::ErrBadJson);
    null_arg(unshipped_half(h));
    // Empty is unset, so half an identity is refused however it is left out.
    null_arg(unshipped(h, Some(("svc", ""))));
    null_arg(unshipped(h, Some(("", "a"))));
    null_arg(status(|e| unsafe { fasten_store_list_unshipped_sealed(h.0, 0, null(), null(), null_mut(), e) }));
    null_arg(status(|e| unsafe { fasten_store_chain_rows(h.0, null(), null_mut(), e) }));
    null_arg(status(|e| unsafe { fasten_store_chain_tips(h.0, null_mut(), e) }));
    null_arg(status(|e| unsafe { fasten_store_ingest_replicated(h.0, cs("[]").as_ptr(), null(), null_mut(), e) }));
    null_arg(call(|o, e| unsafe { fasten_store_chain_tips(null_mut(), o, e) }));
    null_arg(status(|e| unsafe { fasten_store_insert_sealed(null_mut(), cs("{}").as_ptr(), 0, e) }));
    bad_json(status(|e| unsafe { fasten_store_insert_sealed(h.0, cs("{").as_ptr(), 0, e) }));
    bad_json(status(|e| unsafe { fasten_store_insert_replicated(h.0, cs(r#"{"monotonic_seq":1,"pii_in_detail":"yes"}"#).as_ptr(), e) }));
    bad_json(call(|o, e| unsafe { fasten_store_ingest_replicated(h.0, cs("{}").as_ptr(), null(), o, e) }));
    bad_json(call(|o, e| unsafe { fasten_store_chain_rows(h.0, cs(r#"{"nope":1}"#).as_ptr(), o, e) }));
}

/// A service id without a node id.
fn unshipped_half(h: &Handle) -> Out {
    call(|o, e| unsafe { fasten_store_list_unshipped_sealed(h.0, 0, cs("svc").as_ptr(), null(), o, e) })
}

#[test]
fn sqlite_store_chain_calls() {
    let h = open("sqlite", ":memory:", "audit_log");
    insert_returns_the_stored_row(&h);
    insert_returning_gives_a_redacted_row_as_stored(&h);
    insert_keeps_the_detail_as_written(&h);
    sealed_rows_round_trip(&h);
    store_calls_refuse_bad_arguments(&h);
    rows_replicate(&open("sqlite", ":memory:", "audit_log"), &open("sqlite", ":memory:", "audit_log"));
}

/// A verifier opens an existing table read-only over the ABI, reads and
/// verifies its chain, and cannot write; a missing table is an error.
#[test]
fn readonly_open_reads_and_verifies_and_refuses_writes() {
    let dir = std::env::temp_dir().join(format!("fasten-ffi-ro-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.db").to_str().unwrap().to_string();
    let writer = open("sqlite", &path, "audit_log");
    insert(&writer, &wire(0, "w-1", "n", r#"{"k":1.5}"#)).unwrap();
    insert(&writer, &wire(0, "w-2", "n", "{}")).unwrap();

    let (mut h, mut err): (*mut FastenStore, *mut c_char) = (null_mut(), null_mut());
    let rc = unsafe { fasten_store_connect_readonly(cs("sqlite").as_ptr(), cs(&path).as_ptr(), cs("audit_log").as_ptr(), &mut h, &mut err) };
    assert_eq!(rc, FastenErrorCode::Ok);
    let reader = Handle(h);
    let rows = chain_rows(&reader);
    let r = verify(&array(&rows), None, false);
    assert_eq!((r["ok"].clone(), r["sealed_rows"].clone()), (json!(true), json!(2)));
    assert!(insert(&reader, &wire(0, "w-3", "n", "{}")).is_err());
    assert_eq!(chain_rows(&reader).len(), 2);

    let mut missing: *mut FastenStore = null_mut();
    let rc = unsafe { fasten_store_connect_readonly(cs("sqlite").as_ptr(), cs(&path).as_ptr(), cs("other").as_ptr(), &mut missing, &mut err) };
    assert_eq!(rc, FastenErrorCode::ErrBackend);
    assert!(missing.is_null());
    assert_eq!(unsafe { CStr::from_ptr(err) }.to_str().unwrap(), "table other does not exist");
    unsafe { fasten_store_free_str(err) };
    drop((reader, writer));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A callback store cannot return rows: insert with `out_row_json` fails
/// and the row never reaches the callback.
#[test]
fn callback_store_cannot_return_rows() {
    unsafe extern "C" fn ok(_: *const c_char, _: *mut c_void) -> i32 {
        0
    }
    let h = Handle(unsafe { fasten_store_from_callback(Some(ok), null_mut(), null_mut()) });
    let row = wire(0, "e1", "n", "{}");
    assert_eq!(insert(&h, &row).unwrap_err(), (FastenErrorCode::ErrBackend, "insert_stored is not supported by this store".into()));
    assert!(status(|e| unsafe { fasten_store_insert(h.0, cs(&row).as_ptr(), e) }).is_ok());
    assert_eq!(call(|o, e| unsafe { fasten_store_chain_tips(h.0, o, e) }).unwrap_err().0, FastenErrorCode::ErrBackend);
}

/// A callback's FASTEN_INSERT_REJECTED (any negative rc) is a refused row;
/// a positive rc is a failure worth retrying.
#[test]
fn callback_rejection_is_a_refused_row() {
    unsafe extern "C" fn refuse(_: *const c_char, _: *mut c_void) -> i32 {
        -1
    }
    unsafe extern "C" fn fail(_: *const c_char, _: *mut c_void) -> i32 {
        2
    }
    let row = wire(0, "e1", "n", "{}");
    let insert_with = |f: InsertFn| {
        let h = Handle(unsafe { fasten_store_from_callback(Some(f), null_mut(), null_mut()) });
        status(|e| unsafe { fasten_store_insert(h.0, cs(&row).as_ptr(), e) }).unwrap_err().0
    };
    assert_eq!(insert_with(refuse), FastenErrorCode::ErrRowRejected);
    assert_eq!(insert_with(fail), FastenErrorCode::ErrBackend);
    // With the output pointer the refusing callback is never called.
    let h = Handle(unsafe { fasten_store_from_callback(Some(refuse), null_mut(), null_mut()) });
    assert_eq!(insert(&h, &row).unwrap_err().0, FastenErrorCode::ErrBackend);
}

#[cfg(feature = "postgres")]
mod postgres {
    use super::*;
    use fasten_core::store::postgres::connect_client;

    fn dsn() -> Option<String> {
        let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty());
        assert!(
            dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
            "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
        );
        dsn
    }

    /// Tables named for this run, dropped at the end.
    struct Tables(String, Vec<String>);

    impl Tables {
        fn name(&mut self, prefix: &str) -> String {
            use std::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u32(std::process::id());
            let name = format!("{prefix}_{}", h.finish() & 0xff_ffff);
            self.1.push(name.clone());
            name
        }
    }

    impl Drop for Tables {
        fn drop(&mut self) {
            if let Ok(mut c) = connect_client(&self.0) {
                for t in &self.1 {
                    let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS {t}"));
                }
            }
        }
    }

    #[test]
    fn postgres_store_chain_calls() {
        let Some(dsn) = dsn() else { return };
        let mut t = Tables(dsn.clone(), Vec::new());
        let (a, b, c) = (t.name("ffi_chain_a"), t.name("ffi_chain_b"), t.name("ffi_chain_c"));
        let h = open("postgres", &dsn, &a);
        insert_returns_the_stored_row(&h);
        insert_returning_gives_a_redacted_row_as_stored(&h);
        insert_keeps_the_detail_as_written(&h);
        sealed_rows_round_trip(&h);
        store_calls_refuse_bad_arguments(&h);
        rows_replicate(&open("postgres", &dsn, &b), &open("postgres", &dsn, &c));
    }
}
