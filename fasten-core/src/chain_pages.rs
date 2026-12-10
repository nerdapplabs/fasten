//! Verifying one node's chain a page at a time, so memory holds one page
//! whatever the chain's length.
//!
//! Each page is checked by [`verify_chain_with_checkpoints`], the same
//! verify as a whole batch, with the previous page's last row in front of
//! it so the link between pages is checked too. Checkpoints within a page's
//! span are checked with that page; at the end, unless the verify is
//! partial, the checkpoint range rules (one below the node's oldest row or
//! above its newest, or a node with no rows) are checked by the same code as
//! a whole batch. Only the rule that a node with rows needs a sealed row is
//! applied here, at the end, since a page may hold none.
//!
//! Pages come in `monotonic_seq` order and never split the rows that share a
//! seq: [`crate::Store::chain_page`] reads them so. The rows must hold one
//! copy per id, as a store's rows do.

use std::collections::BTreeMap;

use crate::chain::{no_sealed_row, verify_chain_with_checkpoints, ChainRow};
use crate::checkpoint::{checkpoint_break, Checkpoint, CheckpointOptions};
use crate::error::Error;
use crate::store::Store;

/// Rows per page when the caller gives none.
pub const DEFAULT_PAGE_ROWS: u32 = 1000;

/// The result of verifying one node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeVerifyResult {
    /// No break: every row and checkpoint checked agrees.
    pub ok: bool,
    pub total_rows: usize,
    pub sealed_rows: usize,
    /// The seq of the first break, with its reason.
    pub first_break_at: Option<u64>,
    pub reason: Option<String>,
    /// The node's first sealed row by seq, whose `prev_hash` says whether the
    /// chain starts at genesis.
    pub first_sealed: Option<ChainRow>,
    /// Seqs below the first sealed row that hold only unsealed rows: rows the
    /// chain does not cover.
    pub unsealed_below: usize,
}

/// One node's chain, verified as its pages arrive.
#[derive(Debug)]
pub struct NodeVerifier {
    node: String,
    checkpoints: Vec<Checkpoint>,
    partial: bool,
    lowest: Option<ChainRow>,
    highest: Option<ChainRow>,
    total: usize,
    sealed: usize,
    first_sealed: Option<ChainRow>,
    unsealed_below: usize,
    found: Option<(u64, String)>,
    /// Whether `found` is a break in the chain itself rather than against a
    /// checkpoint: only a chain break wins a tie with a range break.
    found_in_chain: bool,
}

impl NodeVerifier {
    /// A verifier for `node`, checked against the checkpoints given for it.
    /// `partial` is as in [`CheckpointOptions`]: the rows are not the whole
    /// chain, so checkpoints outside them are skipped.
    pub fn new(node: &str, checkpoints: &[Checkpoint], partial: bool) -> Self {
        Self {
            node: node.to_string(),
            checkpoints: checkpoints.iter().filter(|c| c.source_node_id == node).cloned().collect(),
            partial,
            lowest: None,
            highest: None,
            total: 0,
            sealed: 0,
            first_sealed: None,
            unsealed_below: 0,
            found: None,
            found_in_chain: false,
        }
    }

    /// Check the next page: rows of this node in `monotonic_seq` order, every
    /// row of each seq in it, all above the previous page.
    pub fn feed(&mut self, page: &[ChainRow]) -> Result<(), Error> {
        let Some(first) = page.first() else { return Ok(()) };
        if let Some(row) = page.iter().find(|r| r.source_node_id != self.node) {
            return Err(Error::BadRow(format!("row {}: not on node '{}'", row.id, self.node)));
        }
        // In seq order, and above the previous page: a page holds every row
        // of each seq in it.
        let after_previous = self.highest.as_ref().is_none_or(|h| first.monotonic_seq > h.monotonic_seq);
        if let Some(w) = page.windows(2).find(|w| w[1].monotonic_seq < w[0].monotonic_seq) {
            return Err(Error::BadRow(format!("row {}: pages are not in monotonic_seq order", w[1].id)));
        }
        if !after_previous {
            return Err(Error::BadRow(format!("row {}: pages are not in monotonic_seq order", first.id)));
        }
        self.total += page.len();
        self.sealed += page.iter().filter(|r| !r.hash.is_empty()).count();
        if self.first_sealed.is_none() {
            let mut i = 0;
            while i < page.len() && self.first_sealed.is_none() {
                let s = page[i].monotonic_seq;
                let group: Vec<&ChainRow> = page[i..].iter().take_while(|r| r.monotonic_seq == s).collect();
                match group.iter().find(|r| !r.hash.is_empty()) {
                    Some(sealed) => self.first_sealed = Some((*sealed).clone()),
                    None => self.unsealed_below += 1,
                }
                i += group.len();
            }
        }
        if self.found.is_none() {
            // The previous page's last row in front, so the link to it is
            // checked; it was checked itself with that page.
            let rows: Vec<ChainRow> = self.highest.iter().cloned().chain(page.iter().cloned()).collect();
            let r = verify_chain_with_checkpoints(&rows, &self.checkpoints, CheckpointOptions::partial());
            if let (Some(at), Some(reason)) = (r.first_break_at, r.reason) {
                // Once: is the break the chain's own? Checked without the
                // checkpoints, as a batch ranks a chain break first.
                let plain = verify_chain_with_checkpoints(&rows, &[], CheckpointOptions::partial());
                self.found_in_chain = plain.first_break_at == Some(at);
                self.found = Some((at, reason));
            }
        }
        if self.lowest.is_none() {
            self.lowest = Some(first.clone());
        }
        self.highest = page.last().cloned();
        Ok(())
    }

    /// The node's result, with the checkpoint range rules of a whole-chain
    /// verify applied unless it is partial.
    pub fn finish(self) -> NodeVerifyResult {
        let mut found = self.found;
        let mut found_in_chain = self.found_in_chain;
        // Each page is checked as partial, so a node with no sealed row is
        // caught here, once its last page is in.
        if let (false, 0, Some(low)) = (self.partial, self.sealed, &self.lowest) {
            if found.as_ref().is_none_or(|(at, _)| low.monotonic_seq <= *at) {
                found = Some((low.monotonic_seq, no_sealed_row(&self.node)));
                found_in_chain = true;
            }
        }
        if !self.partial {
            let ends: Vec<&ChainRow> = self.lowest.iter().chain(self.highest.iter()).collect();
            let (lo, hi) = (ends.first().map(|r| r.monotonic_seq), ends.last().map(|r| r.monotonic_seq));
            // Only the checkpoints outside the rows: those inside were checked
            // with their page, and the two end rows alone would read as gaps.
            let outside: Vec<Checkpoint> = self
                .checkpoints
                .iter()
                .filter(|c| match (lo, hi) {
                    (Some(lo), Some(hi)) => c.monotonic_seq < lo || c.monotonic_seq > hi,
                    _ => true,
                })
                .cloned()
                .collect();
            let mut by_node: BTreeMap<&str, Vec<&ChainRow>> = BTreeMap::new();
            if !ends.is_empty() {
                by_node.insert(self.node.as_str(), ends);
            }
            if let Some(b) = checkpoint_break(&by_node, &outside, false) {
                // At one seq a batch reports a chain break before a checkpoint
                // break, and among checkpoint breaks the one checked first,
                // which is a range break below the rows.
                if found.as_ref().is_none_or(|(at, _)| b.seq < *at || (b.seq == *at && !found_in_chain)) {
                    found = Some((b.seq, b.reason));
                }
            }
        }
        let (first_break_at, reason) = match found {
            Some((at, reason)) => (Some(at), Some(reason)),
            None => (None, None),
        };
        NodeVerifyResult {
            ok: first_break_at.is_none(),
            total_rows: self.total,
            sealed_rows: self.sealed,
            first_break_at,
            reason,
            first_sealed: self.first_sealed,
            unsealed_below: self.unsealed_below,
        }
    }
}

/// Verify `node`'s chain in `store`, reading it `page_rows` rows at a time
/// (0 for [`DEFAULT_PAGE_ROWS`]) with [`Store::chain_pages`], from one
/// snapshot where the store can give one.
pub fn verify_store_node(
    store: &dyn Store,
    node: &str,
    checkpoints: &[Checkpoint],
    partial: bool,
    page_rows: u32,
) -> Result<NodeVerifyResult, Error> {
    let limit = if page_rows == 0 { DEFAULT_PAGE_ROWS } else { page_rows };
    let mut v = NodeVerifier::new(node, checkpoints, partial);
    store.chain_pages(node, limit, &mut |page| v.feed(page))?;
    Ok(v.finish())
}
