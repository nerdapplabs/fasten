package fasten

/*
#include "fasten_core.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Sealing and verification are fasten-core's (fasten_chain_seal and
// fasten_chain_verify), so every SDK hashes the same bytes and accepts the
// same older encodings. The forms and encodings are in
// ../spec/chain-replication.md and fasten_core.h.

// sealRow returns a copy of row sealed into the chain after prevHash by
// fasten-core: the current CanonicalFormID, PrevHash, a detail salt and
// commitment, and Hash. A DetailSalt the row already has is kept, so a row
// seals again to the same hash. It is not exported: a store of your own
// gets a Sealer bound to the row it stores, so no caller can seal content
// of its choosing.
//
// sealRow returns an error, and row unchanged, for a row fasten-core cannot
// seal: an empty prevHash, a malformed DetailSalt, a negative MonotonicSeq,
// a timestamp year outside 1 to 9999, or a Detail that does not encode as
// JSON.
func sealRow(prevHash string, row Row) (Row, error) {
	refused := func(err error) (Row, error) {
		return row, fmt.Errorf("fasten: seal row %s: %s", row.ID, strings.TrimPrefix(err.Error(), "fasten: "))
	}
	if err := noNUL("the prev hash", prevHash); err != nil {
		return refused(err)
	}
	text, err := chainRowJSON(row, true)
	if err != nil {
		return refused(err)
	}
	var cs cstrings
	defer cs.free()
	out, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_chain_seal(cs.of(prevHash), cs.of(string(text)), out, cerr)
	})
	if err != nil {
		return refused(err)
	}
	var sealed struct {
		CanonicalFormID  string `json:"canonical_form_id"`
		PrevHash         string `json:"prev_hash"`
		Hash             string `json:"hash"`
		DetailSalt       string `json:"detail_salt"`
		DetailCommitment string `json:"detail_commitment"`
	}
	if err := json.Unmarshal([]byte(out), &sealed); err != nil {
		return refused(err)
	}
	row.CanonicalFormID = sealed.CanonicalFormID
	row.PrevHash = sealed.PrevHash
	row.Hash = sealed.Hash
	row.DetailSalt = sealed.DetailSalt
	row.DetailCommitment = sealed.DetailCommitment
	return row, nil
}

// chainRowJSON is coreRowJSON with a nil Detail sent as {} where Go always
// hashed it so: on a row to seal, and on a sealed form "1" row. A nil Detail
// on a form "2" row is a redacted one, which core reads from null.
func chainRowJSON(row Row, sealing bool) ([]byte, error) {
	if row.Detail == nil && (sealing || row.CanonicalFormID != "2") {
		row.Detail = map[string]any{}
	}
	return coreRowJSON(row)
}

// VerifyResult is the outcome of VerifyChain.
//
// OK is true when every hash-bearing row's recomputed hash matches its stored
// hash AND each row's PrevHash matches the preceding row's Hash. FirstBreakAt
// is the MonotonicSeq of the first row that fails either check (0 when OK).
// SealedRows counts the rows with a hash, once per node and id: the rows
// the walk checked.
type VerifyResult struct {
	OK           bool   `json:"ok"`
	TotalRows    int    `json:"total_rows"`
	SealedRows   int    `json:"sealed_rows"`
	FirstBreakAt int64  `json:"first_break_at"`
	Reason       string `json:"reason"`
}

// VerifyChain checks the hash chain over rows and reports whether it is
// intact. Rows sealed by any SDK verify here. The hashed form and rendering
// rules are specified in ../spec/chain-replication.md.
//
//   - Rows are sorted by MonotonicSeq and walked per SourceNodeID, one copy
//     per id. A sealed copy wins over an unsealed one; two sealed copies
//     must have the same hash, and each must check out.
//   - Rows with an empty Hash (written before hash-chain support, or in
//     stdout-only mode) are skipped below their node's first sealed seq; one
//     at or above it breaks the chain.
//   - A node with rows but no sealed row breaks at its lowest seq: the chain
//     covers none of its rows.
//   - For each hash-bearing row the canonical row hash is recomputed and
//     compared to the stored Hash.
//   - Each row's PrevHash is compared to the preceding row's Hash on its
//     node, or to "genesis" when that row is unsealed and directly precedes it.
//   - With several nodes, FirstBreakAt is the lowest seq at which any breaks.
//
// A row fasten-core cannot read, such as one with a negative MonotonicSeq,
// is reported as a break with the reason.
//
// Tail truncation and a re-seal from genesis are detected only against
// checkpoints; see VerifyChainWithCheckpoints.
func VerifyChain(rows []Row) VerifyResult {
	return VerifyChainWithCheckpoints(rows, nil, CheckpointOptions{})
}

// CheckpointOptions configures VerifyChainWithCheckpoints.
type CheckpointOptions struct {
	// Partial marks rows as a page, one node or a sample rather than the
	// whole chain: a checkpoint below a node's oldest row or above its newest,
	// or for a node with no rows, is then skipped, as is a node with no
	// sealed row. Only a whole-chain verify detects a cut-off tail.
	Partial bool
}

// VerifyChainWithCheckpoints is VerifyChain, with rows also checked against
// checkpoints published earlier outside the store (spec §9). Each
// checkpoint within a node's rows must match the row at its seq. Unless
// opts.Partial is set, rows are taken as the whole chain: every
// checkpointed node must have rows, and no checkpoint may be below its
// node's oldest row or above its newest. Rows after a node's newest checkpoint are not covered
// by it. Under retention, pass only the checkpoints taken since the latest
// purge (CheckpointsSince): an older one below the purged rows fails.
// With opts.Partial, a node with no sealed row among rows is not a break:
// they may be a page below its first sealed row. FirstBreakAt is the lowest
// seq of any break.
func VerifyChainWithCheckpoints(rows []Row, checkpoints []Checkpoint, opts CheckpointOptions) VerifyResult {
	total := len(rows)
	// VerifyResult has no error, so input core refuses is a break at the
	// row that caused it, or at the lowest seq when core does not say.
	refused := func(at int64, err error) VerifyResult {
		return VerifyResult{OK: false, TotalRows: total, FirstBreakAt: at, Reason: strings.TrimPrefix(err.Error(), "fasten: ")}
	}
	var lowest int64
	var b strings.Builder
	b.WriteByte('[')
	for i, row := range rows {
		if i == 0 || row.MonotonicSeq < lowest {
			lowest = row.MonotonicSeq
		}
		text, err := chainRowJSON(row, false)
		if err != nil {
			return refused(row.MonotonicSeq, err)
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(text)
	}
	b.WriteByte(']')

	var cs cstrings
	defer cs.free()
	var cps *C.char
	if len(checkpoints) > 0 {
		text, err := json.Marshal(checkpoints)
		if err != nil {
			return refused(lowest, err)
		}
		cps = cs.of(string(text))
	}
	partial := C.int(0)
	if opts.Partial {
		partial = 1
	}
	out, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_chain_verify(cs.of(b.String()), cps, partial, out, cerr)
	})
	if err != nil {
		return refused(lowest, err)
	}
	var r struct {
		OK           bool    `json:"ok"`
		SealedRows   int     `json:"sealed_rows"`
		FirstBreakAt *int64  `json:"first_break_at"`
		Reason       *string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		return refused(lowest, err)
	}
	res := VerifyResult{OK: r.OK, TotalRows: total, SealedRows: r.SealedRows}
	if r.FirstBreakAt != nil {
		res.FirstBreakAt = *r.FirstBreakAt
	}
	if r.Reason != nil {
		res.Reason = *r.Reason
	}
	return res
}
