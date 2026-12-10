package fasten

import (
	"context"
	"errors"
	"fmt"
	"sort"
)

// IngestResult reports the outcome of an IngestReplicated call.
//
// IngestReplicated inserts the longest verified prefix of the batch (from the
// chain start up to, but not including, the first break) in a single
// transaction and never returns a chain-break error. Inserted counts the rows
// committed. When the chain breaks partway, RejectedFromSeq carries the
// MonotonicSeq of the first broken row (rows at/after it are not inserted) and
// Reason explains where it diverged, so the sender resyncs from that point
// instead of re-shipping a poison-pilled batch forever. IngestReplicatedFor
// also reports a row from the local node this way. On a fully-verified batch
// RejectedFromSeq is 0 and Reason is "".
type IngestResult struct {
	Inserted        int    `json:"inserted"`
	RejectedFromSeq int64  `json:"rejected_from_seq"`
	Reason          string `json:"reason"`
}

// verifiedPrefix returns the longest verified run of rows from the chain start.
//
// Rows are sorted by MonotonicSeq, then the hash chain is verified:
//   - intact -> (the sealed rows, rejectedFromSeq=0, reason="")
//   - broken -> (the sealed rows with MonotonicSeq < firstBreakAt, firstBreakAt, reason)
//
// Unsealed rows, which replication does not insert, are left out, and
// identical copies of a row on a node (a re-delivery, spec §4) appear once.
//
// No I/O; the caller inserts the prefix and reports firstBreakAt as
// RejectedFromSeq.
func verifiedPrefix(rows []Row) (prefix []Row, rejectedFromSeq int64, reason string) {
	sorted := make([]Row, len(rows))
	copy(sorted, rows)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].MonotonicSeq < sorted[j].MonotonicSeq
	})

	// Partial: a batch can hold only rows below a node's first sealed row.
	res := VerifyChainWithCheckpoints(sorted, nil, CheckpointOptions{Partial: true})
	type copyKey struct{ id, node, hash string }
	seen := map[copyKey]bool{}
	for _, row := range sorted {
		if !res.OK && row.MonotonicSeq >= res.FirstBreakAt {
			continue
		}
		key := copyKey{row.ID, row.SourceNodeID, row.Hash}
		if row.Hash != "" && !seen[key] {
			seen[key] = true
			prefix = append(prefix, row)
		}
	}
	return prefix, res.FirstBreakAt, res.Reason
}

// LocalIngester is an audit store that ingests on behalf of a given node.
// SQLiteStore and PostgresStore implement it.
type LocalIngester interface {
	IngestReplicatedFor(ctx context.Context, localNode string, rows []Row) (IngestResult, error)
}

// ingestWithoutLocalNode runs ingest on the rows before the lowest-seq row
// from localNode and reports that row as the break.
func ingestWithoutLocalNode(
	ctx context.Context,
	localNode string,
	rows []Row,
	ingest func(context.Context, []Row) (IngestResult, error),
) (IngestResult, error) {
	var first *Row
	for i := range rows {
		r := &rows[i]
		if localNode != "" && r.SourceNodeID == localNode && (first == nil || r.MonotonicSeq < first.MonotonicSeq) {
			first = r
		}
	}
	if first == nil {
		return ingest(ctx, rows)
	}
	// RejectedFromSeq 0 means no break, so it can't report this row.
	if first.MonotonicSeq < 1 {
		return IngestResult{}, fmt.Errorf("fasten IngestReplicated: row %s: source_node_id '%s' is this node and monotonic_seq is %d",
			first.ID, localNode, first.MonotonicSeq)
	}
	kept := make([]Row, 0, len(rows))
	for _, r := range rows {
		if r.MonotonicSeq < first.MonotonicSeq {
			kept = append(kept, r)
		}
	}
	res, err := ingest(ctx, kept)
	if err != nil || res.RejectedFromSeq != 0 {
		return res, err
	}
	res.RejectedFromSeq = first.MonotonicSeq
	res.Reason = fmt.Sprintf("row %s: source_node_id '%s' is this node", first.ID, localNode)
	return res, nil
}

// IngestReplicated ingests a replicated batch into this Engine's audit store,
// stopping at the first row from this Engine's NodeID (see
// SQLiteStore.IngestReplicatedFor). A store with only IngestReplicated gets
// the same check.
func (e *Engine) IngestReplicated(ctx context.Context, rows []Row) (IngestResult, error) {
	switch s := e.currentAuditStore().(type) {
	case nil:
		return IngestResult{}, errors.New("fasten IngestReplicated: requires an audit store: call Init with AuditStore first")
	case LocalIngester:
		return s.IngestReplicatedFor(ctx, e.config().nodeID, rows)
	case interface {
		IngestReplicated(context.Context, []Row) (IngestResult, error)
	}:
		return ingestWithoutLocalNode(ctx, e.config().nodeID, rows, s.IngestReplicated)
	default:
		return IngestResult{}, errors.New("fasten IngestReplicated: the audit store has no IngestReplicated method")
	}
}

// IngestReplicated ingests a replicated batch into the default Engine's audit
// store; see Engine.IngestReplicated.
func IngestReplicated(ctx context.Context, rows []Row) (IngestResult, error) {
	return Default.IngestReplicated(ctx, rows)
}
