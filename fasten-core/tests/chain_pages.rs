//! A node verified page by page gives the result a batch verify of all its
//! rows gives, for every page size, and a store reads its chain in pages
//! that never split a seq.

#![cfg(feature = "sqlite")]

use fasten_core::chain::{seal, verify_chain_with_checkpoints, ChainRow};
use fasten_core::chain_pages::{verify_store_node, NodeVerifier};
use fasten_core::checkpoint::{Checkpoint, CheckpointOptions};
use fasten_core::{Filter, SqliteStore, Store};

fn base_row(seq: u64, id: &str) -> ChainRow {
    ChainRow::from_json(&format!(
        r#"{{"wire_version": "1", "id": "{id}", "origin_id": "{id}",
            "monotonic_seq": {seq}, "timestamp": "2026-06-15T10:30:00.000000Z",
            "code": "ORDER_PLACED", "action": "create", "severity": "info",
            "service_id": "gateway", "source_node_id": "n", "tenant_id": null,
            "actor": "alice", "actor_kind": "user", "target": "order/{seq}",
            "category": "order", "domain": "sales", "method": "http",
            "request_id": "req-{seq}", "detail": {{"qty": {seq}}}}}"#
    ))
    .unwrap()
}

fn chain(from: u64, to: u64) -> Vec<ChainRow> {
    let mut out: Vec<ChainRow> = Vec::new();
    for seq in from..=to {
        let prev = out.last().map_or("genesis", |r| r.hash.as_str()).to_string();
        out.push(seal(&prev, &base_row(seq, &format!("e{seq}"))).unwrap());
    }
    out
}

fn cp(row: &ChainRow, seq: u64, hash: &str) -> Checkpoint {
    Checkpoint::from_json(&format!(
        r#"{{"source_node_id": "{}", "monotonic_seq": {seq}, "hash": "{hash}", "anchored_at": "2026-06-16T00:00:00.000000Z"}}"#,
        row.source_node_id
    ))
    .unwrap()
}

/// Split rows (sorted by seq) into pages of about `size` rows, never inside a seq.
fn pages(rows: &[ChainRow], size: usize) -> Vec<Vec<ChainRow>> {
    let mut out: Vec<Vec<ChainRow>> = Vec::new();
    let mut cur: Vec<ChainRow> = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        cur.push(r.clone());
        let next_same = rows.get(i + 1).is_some_and(|n| n.monotonic_seq == r.monotonic_seq);
        if cur.len() >= size && !next_same {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Every case below, verified whole and partial, at every page size, must
/// match one batch verify.
fn assert_same(name: &str, rows: &[ChainRow], cps: &[Checkpoint]) {
    let mut sorted = rows.to_vec();
    sorted.sort_by(|a, b| a.monotonic_seq.cmp(&b.monotonic_seq).then_with(|| a.id.cmp(&b.id)));
    for partial in [false, true] {
        let opts = if partial { CheckpointOptions::partial() } else { CheckpointOptions::whole() };
        let want = verify_chain_with_checkpoints(&sorted, cps, opts);
        for size in 1..=sorted.len().max(1) + 1 {
            let mut v = NodeVerifier::new("n", cps, partial);
            for page in pages(&sorted, size) {
                v.feed(&page).unwrap();
            }
            let got = v.finish();
            assert_eq!(
                (got.ok, got.total_rows, got.sealed_rows, got.first_break_at, got.reason.as_deref()),
                (want.ok, want.total_rows, want.sealed_rows, want.first_break_at, want.reason.as_deref()),
                "{name}, partial {partial}, page size {size}"
            );
        }
    }
}

#[test]
fn pages_match_a_batch_verify() {
    let clean = chain(1, 8);
    assert_same("clean", &clean, &[]);
    assert_same("empty", &[], &[]);

    let mut tampered = clean.clone();
    tampered[4].actor = "mallory".into();
    assert_same("tampered", &tampered, &[]);

    let mut gap = clean.clone();
    gap.remove(3);
    assert_same("row removed", &gap, &[]);

    let head_purged = clean[3..].to_vec();
    assert_same("head purged", &head_purged, &[]);

    // Unsealed rows below the chain are skipped; one after it is a break.
    let mut below: Vec<ChainRow> = (1..=2).map(|s| base_row(s, &format!("u{s}"))).collect();
    below.extend(chain(3, 6));
    assert_same("unsealed below", &below, &[]);
    let mut after = clean.clone();
    after[5].hash.clear();
    assert_same("unsealed after the start", &after, &[]);

    // A node with no sealed row breaks at its lowest seq, unless partial.
    let unsealed: Vec<ChainRow> = (2..=6).map(|s| base_row(s, &format!("u{s}"))).collect();
    assert_same("no sealed row", &unsealed, &[]);
    assert_same("no sealed row, checkpoint below", &unsealed, &[cp(&unsealed[0], 1, &clean[0].hash)]);
    assert_same("no sealed row, checkpoint on a row", &unsealed, &[cp(&unsealed[0], 4, &clean[3].hash)]);

    // Two sealed rows at one seq, and unsealed rows sharing seq 0.
    let mut dup = clean.clone();
    let mut other = dup[2].clone();
    other.id = "other".into();
    dup.push(seal(&dup[1].hash, &other).unwrap());
    assert_same("duplicate seq", &dup, &[]);
    let mut zeros: Vec<ChainRow> = (0..4).map(|i| base_row(0, &format!("z{i}"))).collect();
    zeros.extend(chain(1, 5));
    assert_same("seq 0 repeated", &zeros, &[]);

    // Checkpoints: matching, mismatching, missing row, below, above, no rows.
    let r = &clean[0];
    let good = [cp(r, 3, &clean[2].hash), cp(r, 8, &clean[7].hash)];
    assert_same("checkpoints match", &clean, &good);
    assert_same("checkpoint mismatch", &clean, &[cp(r, 5, &"f".repeat(64))]);
    assert_same("checkpoint on a missing row", &gap, &[cp(r, 4, &clean[3].hash)]);
    assert_same("checkpoint below", &head_purged, &[cp(r, 2, &clean[1].hash)]);
    assert_same("checkpoint above (cut tail)", &clean[..5], &[cp(r, 8, &clean[7].hash)]);
    assert_same("no rows", &[], &[cp(r, 3, &clean[2].hash)]);
    // A tie at one seq: the chain break is reported, as in a batch.
    assert_same("tie", &tampered, &[cp(r, 5, &"f".repeat(64))]);
    // A checkpoint below the rows and a mismatch at the first row break at
    // one seq: the range break, checked first, is the one a batch reports.
    assert_same(
        "checkpoint below and mismatch at the first row",
        &head_purged,
        &[cp(r, 2, &clean[1].hash), cp(r, 4, &"f".repeat(64))],
    );
}

#[test]
fn a_node_with_no_sealed_row_does_not_verify() {
    let rows: Vec<ChainRow> = (3..=7).map(|s| base_row(s, &format!("u{s}"))).collect();
    let mut v = NodeVerifier::new("n", &[], false);
    for page in pages(&rows, 2) {
        v.feed(&page).unwrap();
    }
    let got = v.finish();
    assert_eq!((got.ok, got.sealed_rows, got.first_break_at), (false, 0, Some(3)));
    assert_eq!(got.reason.as_deref(), Some("node 'n': no sealed row, so the chain covers none of its rows"));
}

#[test]
fn pages_out_of_order_are_refused() {
    let rows = chain(1, 4);
    let mut v = NodeVerifier::new("n", &[], false);
    v.feed(&rows[2..]).unwrap();
    assert!(v.feed(&rows[..2]).is_err());
    let mut w = NodeVerifier::new("other-node", &[], false);
    assert!(w.feed(&rows).is_err());
}

#[test]
fn the_first_sealed_row_and_unsealed_rows_below_it_are_reported() {
    let mut rows: Vec<ChainRow> = (1..=2).map(|s| base_row(s, &format!("u{s}"))).collect();
    rows.extend(chain(3, 5));
    let mut v = NodeVerifier::new("n", &[], false);
    for page in pages(&rows, 2) {
        v.feed(&page).unwrap();
    }
    let got = v.finish();
    assert_eq!((got.unsealed_below, got.first_sealed.map(|r| r.monotonic_seq)), (2, Some(3)));
}

#[test]
fn a_store_reads_its_chain_in_pages_that_keep_each_seq_whole() {
    let dir = std::env::temp_dir().join(format!("fasten-pages-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.db");
    let store = SqliteStore::open(path.to_str().unwrap(), "audit_log", true).unwrap();
    let rows = chain(1, 25);
    for r in &rows {
        store.insert_sealed(r, false).unwrap();
    }
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = store.chain_page("n", after, 7).unwrap();
        let Some(last) = page.last() else { break };
        after = Some(last.monotonic_seq);
        seen.extend(page.into_iter().map(|r| r.monotonic_seq));
    }
    assert_eq!(seen, (1..=25).collect::<Vec<_>>());
    assert_eq!(store.chain_nodes().unwrap(), vec!["n".to_string()]);
    let all = store.chain_rows(&Filter::default()).unwrap();
    let want = verify_chain_with_checkpoints(&all, &[], CheckpointOptions::whole());
    for size in [1, 3, 0] {
        let got = verify_store_node(&store, "n", &[], false, size).unwrap();
        assert_eq!((got.ok, got.total_rows, got.sealed_rows), (want.ok, want.total_rows, want.sealed_rows));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Insert `n` more sealed rows on node "n" after `last`, from another handle.
fn append(store: &dyn Store, from: u64, to: u64, prev: &str) {
    let mut prev = prev.to_string();
    for seq in from..=to {
        let r = seal(&prev, &base_row(seq, &format!("late{seq}"))).unwrap();
        prev = r.hash.clone();
        store.insert_sealed(&r, false).unwrap();
    }
}

/// A row written while a node's pages are read does not show in a later
/// page: every page comes from one snapshot.
fn later_writes_are_not_seen(reader: &dyn Store, writer: &dyn Store) {
    let rows = chain(1, 20);
    for r in &rows {
        writer.insert_sealed(r, false).unwrap();
    }
    let mut seen = 0;
    let mut first = true;
    reader
        .chain_pages("n", 5, &mut |page| {
            if first {
                first = false;
                append(writer, 21, 30, &rows[19].hash);
            }
            seen += page.len();
            Ok(())
        })
        .unwrap();
    assert_eq!(seen, 20, "a row written after the read began was seen");
    let all = verify_store_node(reader, "n", &[], false, 5).unwrap();
    assert_eq!(all.total_rows, 30, "the next verify sees the new rows");
}

#[test]
fn sqlite_wal_pages_come_from_one_snapshot() {
    let dir = std::env::temp_dir().join(format!("fasten-snap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.db").to_str().unwrap().to_owned();
    let writer = SqliteStore::open(&path, "audit_log", true).unwrap();
    let reader = SqliteStore::open_readonly(&path, "audit_log").unwrap();
    later_writes_are_not_seen(&reader, &writer);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_pages_come_from_one_snapshot() {
    use fasten_core::PostgresStore;
    let Some(dsn) = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty()) else {
        assert!(std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"), "FASTEN_TEST_POSTGRES_DSN is not set");
        return;
    };
    let table = format!("pages_snap_{}", std::process::id());
    let writer = PostgresStore::connect(&dsn, &table).unwrap();
    let reader = PostgresStore::connect_readonly(&dsn, &table).unwrap();
    later_writes_are_not_seen(&reader, &writer);
    drop(reader);
    if let Ok(mut c) = fasten_core::store::postgres::connect_client(&dsn) {
        let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS {table}"));
    }
}

/// In rollback-journal mode a node is read in one read transaction too, and
/// the result matches a batch verify.
#[test]
fn sqlite_rollback_journal_pages_match_a_batch_verify() {
    let dir = std::env::temp_dir().join(format!("fasten-journal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.db").to_str().unwrap().to_owned();
    let writer = SqliteStore::open(&path, "audit_log", false).unwrap();
    let rows = chain(1, 20);
    for r in &rows {
        writer.insert_sealed(r, false).unwrap();
    }
    drop(writer);
    let reader = SqliteStore::open_readonly(&path, "audit_log").unwrap();
    let want = verify_chain_with_checkpoints(&rows, &[], CheckpointOptions::whole());
    for size in [1, 3, 7] {
        let got = verify_store_node(&reader, "n", &[], false, size).unwrap();
        assert_eq!((got.ok, got.total_rows, got.sealed_rows), (want.ok, want.total_rows, want.sealed_rows));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
