package fasten

/*
#cgo CFLAGS: -I${SRCDIR}/../fasten-core/include
#cgo LDFLAGS: -L${SRCDIR}/../fasten-core/target/release -lfasten_core
#include "fasten_core.h"
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

// The audit and stream stores are fasten-core's: every SDK numbers, seals,
// reads and purges rows the same way. These are the calls over its C ABI.

// coreError is an error fasten-core returned, with its FastenErrorCode.
type coreError struct {
	code C.FastenErrorCode
	msg  string
}

func (e *coreError) Error() string { return "fasten: " + e.msg }

// coreRowRejected reports whether err is fasten-core refusing the row
// itself (FASTEN_ERR_ROW_REJECTED): sending it again cannot succeed.
func coreRowRejected(err error) bool {
	var ce *coreError
	return errors.As(err, &ce) && ce.code == C.FASTEN_ERR_ROW_REJECTED
}

// coreBadTable reports whether err is fasten-core refusing a table name
// (FASTEN_ERR_BAD_TABLE).
func coreBadTable(err error) bool {
	var ce *coreError
	return errors.As(err, &ce) && ce.code == C.FASTEN_ERR_BAD_TABLE
}

// coreResult turns a return code and its error string into an error,
// freeing the string.
func coreResult(rc C.FastenErrorCode, cerr *C.char) error {
	if cerr != nil {
		defer C.fasten_store_free_str(cerr)
	}
	if rc == C.FASTEN_OK {
		return nil
	}
	msg := "fasten-core error"
	if cerr != nil {
		msg = C.GoString(cerr)
	}
	return &coreError{code: rc, msg: msg}
}

// takeString copies and frees a string fasten-core returned.
func takeString(p *C.char) string {
	if p == nil {
		return ""
	}
	defer C.fasten_store_free_str(p)
	return C.GoString(p)
}

// cstrings holds C copies of Go strings until free.
type cstrings []unsafe.Pointer

func (c *cstrings) of(s string) *C.char {
	p := C.CString(s)
	*c = append(*c, unsafe.Pointer(p))
	return p
}

// orNil is of(s), or NULL for "".
func (c *cstrings) orNil(s string) *C.char {
	if s == "" {
		return nil
	}
	return c.of(s)
}

func (c cstrings) free() {
	for _, p := range c {
		C.free(p)
	}
}

// StoreOption sets an option on a store from fasten-core.
type StoreOption func(map[string]any)

// WithoutWAL turns off SQLite's WAL journal, which is on by default.
func WithoutWAL() StoreOption { return func(o map[string]any) { o["wal"] = false } }

// WithPoolSize lets a PostgreSQL store hold up to n connections (n above 0;
// fasten-core's default is 4), opened as calls overlap.
func WithPoolSize(n int) StoreOption { return func(o map[string]any) { o["pool_size"] = n } }

func optionsJSON(opts []StoreOption) (string, error) {
	if len(opts) == 0 {
		return "", nil
	}
	o := map[string]any{}
	for _, opt := range opts {
		opt(o)
	}
	b, err := json.Marshal(o)
	return string(b), err
}

// coreRowJSON is row as fasten-core takes it, with its times in the
// canonical form, truncated to the microseconds a stored time keeps.
// A year with no canonical form is errTimestampOutOfRange, which the
// drainer dead-letters.
func coreRowJSON(row Row) ([]byte, error) {
	ts, err := textTS(row.Timestamp.Truncate(time.Microsecond))
	if err != nil {
		return nil, err
	}
	var shipped string
	if row.ShippedAt != nil {
		if shipped, err = textTS(row.ShippedAt.Truncate(time.Microsecond)); err != nil {
			return nil, err
		}
	}
	// Marshalled with times json can render; the canonical ones replace them.
	row.Timestamp, row.ShippedAt = time.Time{}, nil
	b, err := json.Marshal(row)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	m["timestamp"], _ = json.Marshal(ts)
	if shipped != "" {
		m["shipped_at"], _ = json.Marshal(shipped)
	}
	return json.Marshal(m)
}

func rowsFrom(text string) ([]Row, error) {
	var rows []Row
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

// coreAudit is a fasten-core audit store.
type coreAudit struct {
	p *C.FastenStore
}

func openCoreAudit(backend, connstr, table string, opts []StoreOption) (*coreAudit, error) {
	o, err := optionsJSON(opts)
	if err != nil {
		return nil, err
	}
	var cs cstrings
	defer cs.free()
	var p *C.FastenStore
	var cerr *C.char
	rc := C.fasten_store_connect(cs.of(backend), cs.of(connstr), cs.of(table), cs.orNil(o), &p, &cerr)
	if err := coreResult(rc, cerr); err != nil {
		return nil, err
	}
	return &coreAudit{p: p}, nil
}

func (c *coreAudit) close() { C.fasten_store_close(c.p) }

// jsonOut runs call, which sets *out on success, and returns *out.
func jsonOut(call func(out, cerr **C.char) C.FastenErrorCode) (string, error) {
	var out, cerr *C.char
	rc := call(&out, &cerr)
	text := takeString(out)
	if err := coreResult(rc, cerr); err != nil {
		return "", err
	}
	return text, nil
}

func countOut(call func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode) (int64, error) {
	var n C.uint64_t
	var cerr *C.char
	rc := call(&n, &cerr)
	if err := coreResult(rc, cerr); err != nil {
		return 0, err
	}
	return int64(n), nil
}

func errOut(call func(cerr **C.char) C.FastenErrorCode) error {
	var cerr *C.char
	return coreResult(call(&cerr), cerr)
}

func (c *coreAudit) insertReturning(row Row) (Row, error) {
	b, err := coreRowJSON(row)
	if err != nil {
		return Row{}, err
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(string(b))
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_insert_returning(c.p, in, out, cerr)
	})
	if err != nil {
		return Row{}, err
	}
	var stored Row
	err = json.Unmarshal([]byte(text), &stored)
	return stored, err
}

func (c *coreAudit) insertReplicated(row Row) error {
	b, err := coreRowJSON(row)
	if err != nil {
		return err
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(string(b))
	return errOut(func(cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_insert_replicated(c.p, in, cerr)
	})
}

func (c *coreAudit) ingestReplicated(rows []Row, localNode string) (IngestResult, error) {
	parts := make([]json.RawMessage, 0, len(rows))
	for _, r := range rows {
		b, err := coreRowJSON(r)
		if err != nil {
			return IngestResult{}, err
		}
		parts = append(parts, b)
	}
	batch, err := json.Marshal(parts)
	if err != nil {
		return IngestResult{}, err
	}
	var cs cstrings
	defer cs.free()
	in, node := cs.of(string(batch)), cs.orNil(localNode)
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_ingest_replicated(c.p, in, node, out, cerr)
	})
	if err != nil {
		return IngestResult{}, err
	}
	var res struct {
		Inserted        int     `json:"inserted"`
		RejectedFromSeq *int64  `json:"rejected_from_seq"`
		Reason          *string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(text), &res); err != nil {
		return IngestResult{}, err
	}
	out := IngestResult{Inserted: res.Inserted}
	if res.RejectedFromSeq != nil {
		// RejectedFromSeq 0 means no break, so a break at seq 0 (a local
		// row with no seq) is an error.
		if *res.RejectedFromSeq == 0 {
			reason := "a row at seq 0 stopped the batch"
			if res.Reason != nil {
				reason = *res.Reason
			}
			return IngestResult{}, errors.New("fasten IngestReplicated: " + reason)
		}
		out.RejectedFromSeq = *res.RejectedFromSeq
	}
	if res.Reason != nil {
		out.Reason = *res.Reason
	}
	return out, nil
}

// listUnshipped lists unshipped rows as sealed, each with its PiiInDetail;
// with serviceID and node, only the rows that identity originated.
func (c *coreAudit) listUnshipped(limit int, serviceID, node string) ([]Row, error) {
	var cs cstrings
	defer cs.free()
	svc, n := cs.orNil(serviceID), cs.orNil(node)
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_list_unshipped_sealed(c.p, C.uint32_t(clampU32(limit)), svc, n, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return rowsFrom(text)
}

func (c *coreAudit) markShipped(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	b, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(string(b))
	return errOut(func(cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_mark_shipped(c.p, in, cerr)
	})
}

func (c *coreAudit) purge(before time.Time, respectUnshipped bool) (int64, error) {
	var cs cstrings
	defer cs.free()
	b := cs.of(canonicalTS(before))
	keep := C.int(0)
	if respectUnshipped {
		keep = 1
	}
	return countOut(func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_purge(c.p, b, keep, n, cerr)
	})
}

func (c *coreAudit) redactionCandidates(before time.Time, codes []Code) ([]RedactionCandidate, int, error) {
	b, err := json.Marshal(codes)
	if err != nil {
		return nil, 0, err
	}
	var cs cstrings
	defer cs.free()
	bf, in := cs.of(canonicalTS(before)), cs.of(string(b))
	var skipped C.uint64_t
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_list_redaction_candidates(c.p, bf, in, out, &skipped, cerr)
	})
	if err != nil {
		return nil, 0, err
	}
	var found []struct {
		ID           string `json:"id"`
		MonotonicSeq int64  `json:"monotonic_seq"`
	}
	if err := json.Unmarshal([]byte(text), &found); err != nil {
		return nil, 0, err
	}
	out := make([]RedactionCandidate, len(found))
	for i, f := range found {
		out[i] = RedactionCandidate{ID: f.ID, MonotonicSeq: f.MonotonicSeq}
	}
	return out, int(skipped), nil
}

func (c *coreAudit) redactRows(ids []string) ([]string, error) {
	b, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(string(b))
	_, err = jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_redact_rows(c.p, in, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// queryJSON is f as fasten-core's reader query. TenantID "" is no filter.
func queryJSON(f Filter, paging bool) string {
	q := map[string]any{}
	for k, v := range map[string]string{
		"request_id": f.RequestID, "code": string(f.Code), "domain": string(f.Domain),
		"source_node_id": f.SourceNodeID, "tenant_id": f.TenantID, "actor": f.Actor, "target": f.Target,
	} {
		if v != "" {
			q[k] = v
		}
	}
	if !f.Since.IsZero() {
		q["since"] = canonicalTS(f.Since)
	}
	if !f.Until.IsZero() {
		q["until"] = canonicalTS(f.Until)
	}
	if paging {
		limit := f.Limit
		if limit <= 0 {
			limit = 100
		}
		q["limit"] = limit
		if f.Offset > 0 {
			q["offset"] = f.Offset
		}
		if f.AfterSeq > 0 {
			q["after_seq"] = f.AfterSeq
		}
	}
	b, _ := json.Marshal(q)
	return string(b)
}

func (c *coreAudit) read(f Filter) ([]Row, error) {
	var cs cstrings
	defer cs.free()
	q := cs.of(queryJSON(f, true))
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_read(c.p, q, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return rowsFrom(text)
}

func (c *coreAudit) readCount(f Filter) (int64, error) {
	var cs cstrings
	defer cs.free()
	q := cs.of(queryJSON(f, false))
	return countOut(func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_read_count(c.p, q, n, cerr)
	})
}

func (c *coreAudit) search(q, since, until, tenantID string, limit int) ([]Row, error) {
	s := map[string]any{"q": q, "since": since, "limit": limit}
	if until != "" {
		s["until"] = until
	}
	if tenantID != "" {
		s["tenant_id"] = tenantID
	}
	b, _ := json.Marshal(s)
	var cs cstrings
	defer cs.free()
	in := cs.of(string(b))
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_search(c.p, in, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return rowsFrom(text)
}

func (c *coreAudit) sources(since, until time.Time) ([]map[string]any, error) {
	var cs cstrings
	defer cs.free()
	var s, u *C.char
	if !since.IsZero() {
		s = cs.of(canonicalTS(since))
	}
	if !until.IsZero() {
		u = cs.of(canonicalTS(until))
	}
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_sources(c.p, s, u, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *coreAudit) chainTail(node string, limit int) ([]Row, error) {
	var cs cstrings
	defer cs.free()
	n := cs.of(node)
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_chain_tail(c.p, n, C.uint32_t(clampU32(limit)), out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return rowsFrom(text)
}

func (c *coreAudit) chainTips() ([]Row, error) {
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_chain_tips(c.p, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return rowsFrom(text)
}

func (c *coreAudit) maxSeq() (int64, error) {
	return countOut(func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_max_monotonic_seq(c.p, n, cerr)
	})
}

// clampU32 is n for a uint32 argument: 0 (no limit) for n <= 0.
func clampU32(n int) uint32 {
	if n <= 0 {
		return 0
	}
	if n > int(^uint32(0)) {
		return ^uint32(0)
	}
	return uint32(n)
}

// coreStream is a fasten-core stream store.
type coreStream struct {
	p *C.FastenStreamStore
}

func openCoreStream(backend, connstr, table string, opts []StoreOption) (*coreStream, error) {
	o, err := optionsJSON(opts)
	if err != nil {
		return nil, err
	}
	var cs cstrings
	defer cs.free()
	var p *C.FastenStreamStore
	var cerr *C.char
	rc := C.fasten_stream_open(cs.of(backend), cs.of(connstr), cs.of(table), cs.orNil(o), &p, &cerr)
	if err := coreResult(rc, cerr); err != nil {
		return nil, err
	}
	return &coreStream{p: p}, nil
}

func (c *coreStream) close() { C.fasten_stream_close(c.p) }

// insert stores one row, given as its JSON text.
func (c *coreStream) insert(payload []byte) error {
	var cs cstrings
	defer cs.free()
	in := cs.of(string(payload))
	return errOut(func(cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_insert(c.p, in, cerr)
	})
}

// streamFilter is the stream filter JSON for eq and [since, until]. Keys
// that are not indexed columns are left out, as the stores always did;
// match is false for a status that is not an integer, which no row has.
func streamFilter(eq map[string]string, since, until string) (f string, match bool) {
	m := map[string]any{}
	for k, v := range eq {
		if v == "" || !isStreamIndexed(k) || k == "timestamp" {
			continue
		}
		if k == "status" {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 32)
			if err != nil {
				return "", false
			}
			m[k] = n
			continue
		}
		m[k] = v
	}
	if since != "" {
		m["since"] = since
	}
	if until != "" {
		m["until"] = until
	}
	b, _ := json.Marshal(m)
	return string(b), true
}

func payloads(text string) ([]map[string]any, error) {
	var out []map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *coreStream) query(limit int, eq map[string]string, since, until string) ([]map[string]any, error) {
	f, match := streamFilter(eq, since, until)
	if !match {
		return []map[string]any{}, nil
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(f)
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_query(c.p, in, C.uint32_t(clampU32(limit)), out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return payloads(text)
}

func (c *coreStream) count(eq map[string]string, since, until string) (int64, error) {
	f, match := streamFilter(eq, since, until)
	if !match {
		return 0, nil
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(f)
	return countOut(func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_count(c.p, in, n, cerr)
	})
}

func (c *coreStream) search(q, since, until string, limit int) ([]map[string]any, error) {
	var cs cstrings
	defer cs.free()
	cq, s, u := cs.of(q), cs.of(since), cs.orNil(until)
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_search(c.p, cq, s, u, C.uint32_t(clampU32(limit)), out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return payloads(text)
}

func (c *coreStream) purge(before string) (int64, error) {
	var cs cstrings
	defer cs.free()
	b := cs.of(before)
	return countOut(func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_purge(c.p, b, n, cerr)
	})
}
