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
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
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

// coreDrainerStopped reports whether err is fasten-core's
// FASTEN_ERR_DRAINER_STOPPED: the queue is closed, or the id names none.
func coreDrainerStopped(err error) bool {
	var ce *coreError
	return errors.As(err, &ce) && ce.code == C.FASTEN_ERR_DRAINER_STOPPED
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

// free has a pointer receiver because callers defer it before any of():
// a value receiver would be the empty slice as it stood at the defer.
func (c *cstrings) free() {
	for _, p := range *c {
		C.free(p)
	}
	*c = nil
}

// noNUL refuses a string argument C would cut short at its first NUL byte.
func noNUL(what string, ss ...string) error {
	for _, s := range ss {
		if strings.IndexByte(s, 0) >= 0 {
			return errors.New("fasten: " + what + " holds a NUL byte")
		}
	}
	return nil
}

// StoreOption sets an option on a store from fasten-core.
type StoreOption func(map[string]any)

// WithoutWAL turns off SQLite's WAL journal, which is on by default.
func WithoutWAL() StoreOption { return func(o map[string]any) { o["wal"] = false } }

// WithPoolSize lets a PostgreSQL store hold up to n connections (1 to 64;
// fasten-core's default is 4), opened as calls overlap.
func WithPoolSize(n int) StoreOption { return func(o map[string]any) { o["pool_size"] = n } }

// maxPoolSize is fasten-core's MAX_POOL_SIZE.
const maxPoolSize = 64

func optionsJSON(opts []StoreOption) (string, error) {
	if len(opts) == 0 {
		return "", nil
	}
	o := map[string]any{}
	for _, opt := range opts {
		opt(o)
	}
	if n, ok := o["pool_size"].(int); ok && (n < 1 || n > maxPoolSize) {
		return "", fmt.Errorf("fasten: WithPoolSize(%d): the pool size must be 1 to %d", n, maxPoolSize)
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

var errStoreClosed = errors.New("fasten: the store is closed")

// coreAudit is a fasten-core audit store.
type coreAudit struct {
	// mu is held shared across each call into C and exclusively by close,
	// which frees the handle, so a call racing or following close gets
	// errStoreClosed instead of a freed handle.
	mu sync.RWMutex
	p  *C.FastenStore
}

func openCoreAudit(backend, connstr, table string, opts []StoreOption) (*coreAudit, error) {
	o, err := optionsJSON(opts)
	if err != nil {
		return nil, err
	}
	if err := noNUL("the store location or table name", connstr, table); err != nil {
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

func (c *coreAudit) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.p != nil {
		C.fasten_store_close(c.p)
		c.p = nil
	}
}

// acquire returns the handle with c.mu read-locked; the caller unlocks.
func (c *coreAudit) acquire() (*C.FastenStore, error) {
	c.mu.RLock()
	if c.p == nil {
		c.mu.RUnlock()
		return nil, errStoreClosed
	}
	return c.p, nil
}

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
	p, err := c.acquire()
	if err != nil {
		return Row{}, err
	}
	defer c.mu.RUnlock()
	// Sealing commits a nil Detail as {}; stored as null, the row would
	// reseal to another hash, and form 2 reads null as a redacted detail.
	if row.Detail == nil {
		row.Detail = map[string]any{}
	}
	b, err := coreRowJSON(row)
	if err != nil {
		return Row{}, err
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(string(b))
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_insert_returning(p, in, out, cerr)
	})
	if err != nil {
		return Row{}, err
	}
	var stored Row
	err = json.Unmarshal([]byte(text), &stored)
	return stored, err
}

func (c *coreAudit) insertReplicated(row Row) error {
	p, err := c.acquire()
	if err != nil {
		return err
	}
	defer c.mu.RUnlock()
	b, err := coreRowJSON(row)
	if err != nil {
		return err
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(string(b))
	return errOut(func(cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_insert_replicated(p, in, cerr)
	})
}

func (c *coreAudit) ingestReplicated(rows []Row, localNode string) (IngestResult, error) {
	p, err := c.acquire()
	if err != nil {
		return IngestResult{}, err
	}
	defer c.mu.RUnlock()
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
		return C.fasten_store_ingest_replicated(p, in, node, out, cerr)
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
	p, err := c.acquire()
	if err != nil {
		return nil, err
	}
	defer c.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	var cs cstrings
	defer cs.free()
	svc, n := cs.orNil(serviceID), cs.orNil(node)
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_list_unshipped_sealed(p, C.uint32_t(clampU32(limit)), svc, n, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return rowsFrom(text)
}

func (c *coreAudit) markShipped(ids []string) error {
	p, err := c.acquire()
	if err != nil {
		return err
	}
	defer c.mu.RUnlock()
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
		return C.fasten_store_mark_shipped(p, in, cerr)
	})
}

func (c *coreAudit) purge(before time.Time, respectUnshipped bool) (int64, error) {
	p, err := c.acquire()
	if err != nil {
		return 0, err
	}
	defer c.mu.RUnlock()
	var cs cstrings
	defer cs.free()
	b := cs.of(canonicalTS(before))
	keep := C.int(0)
	if respectUnshipped {
		keep = 1
	}
	return countOut(func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_purge(p, b, keep, n, cerr)
	})
}

func (c *coreAudit) redactionCandidates(before time.Time, codes []Code) ([]RedactionCandidate, int, error) {
	p, err := c.acquire()
	if err != nil {
		return nil, 0, err
	}
	defer c.mu.RUnlock()
	b, err := json.Marshal(codes)
	if err != nil {
		return nil, 0, err
	}
	var cs cstrings
	defer cs.free()
	bf, in := cs.of(canonicalTS(before)), cs.of(string(b))
	var skipped C.uint64_t
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_list_redaction_candidates(p, bf, in, out, &skipped, cerr)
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
	p, err := c.acquire()
	if err != nil {
		return nil, err
	}
	defer c.mu.RUnlock()
	b, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(string(b))
	_, err = jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_redact_rows(p, in, out, cerr)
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

// readLimit refuses a read limit below 1 (spec persistent-streams §4).
func readLimit(limit int) error {
	if limit < 1 {
		return fmt.Errorf("fasten: limit must be a whole number of 1 or more (got %d)", limit)
	}
	return nil
}

func (c *coreAudit) read(f Filter) ([]Row, error) {
	// A zero Limit is the default, 100; a negative one is refused.
	if f.Limit < 0 {
		return nil, readLimit(f.Limit)
	}
	p, err := c.acquire()
	if err != nil {
		return nil, err
	}
	defer c.mu.RUnlock()
	var cs cstrings
	defer cs.free()
	q := cs.of(queryJSON(f, true))
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_read(p, q, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return rowsFrom(text)
}

func (c *coreAudit) readCount(f Filter) (int64, error) {
	p, err := c.acquire()
	if err != nil {
		return 0, err
	}
	defer c.mu.RUnlock()
	var cs cstrings
	defer cs.free()
	q := cs.of(queryJSON(f, false))
	return countOut(func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_read_count(p, q, n, cerr)
	})
}

func (c *coreAudit) search(q, since, until, tenantID string, limit int) ([]Row, error) {
	p, err := c.acquire()
	if err != nil {
		return nil, err
	}
	defer c.mu.RUnlock()
	if err := readLimit(limit); err != nil {
		return nil, err
	}
	// fasten-core's match stops at a NUL in q, which would match every
	// row; a stored row is JSON, which escapes NUL, so none holds q.
	if strings.IndexByte(q, 0) >= 0 {
		return []Row{}, nil
	}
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
		return C.fasten_store_search(p, in, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return rowsFrom(text)
}

func (c *coreAudit) sources(since, until time.Time) ([]map[string]any, error) {
	p, err := c.acquire()
	if err != nil {
		return nil, err
	}
	defer c.mu.RUnlock()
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
		return C.fasten_store_sources(p, s, u, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	var found []struct {
		SourceNodeID string  `json:"source_node_id"`
		ServiceID    string  `json:"service_id"`
		TenantID     *string `json:"tenant_id"`
		Rows         int     `json:"rows"`
		FirstSeen    *string `json:"first_seen"`
		LastSeen     *string `json:"last_seen"`
	}
	if err := json.Unmarshal([]byte(text), &found); err != nil {
		return nil, err
	}
	orNil := func(s *string) any {
		if s == nil {
			return nil
		}
		return *s
	}
	var out []map[string]any
	for _, f := range found {
		out = append(out, map[string]any{
			"source_node_id": f.SourceNodeID,
			"service_id":     f.ServiceID,
			"tenant_id":      orNil(f.TenantID),
			"rows":           f.Rows,
			"first_seen":     orNil(f.FirstSeen),
			"last_seen":      orNil(f.LastSeen),
		})
	}
	return out, nil
}

func (c *coreAudit) chainTail(node string, limit int) ([]Row, error) {
	p, err := c.acquire()
	if err != nil {
		return nil, err
	}
	defer c.mu.RUnlock()
	if limit <= 0 {
		return []Row{}, nil
	}
	if err := noNUL("the node", node); err != nil {
		return nil, err
	}
	var cs cstrings
	defer cs.free()
	n := cs.of(node)
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_chain_tail(p, n, C.uint32_t(clampU32(limit)), out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return rowsFrom(text)
}

func (c *coreAudit) chainTips() ([]Row, error) {
	p, err := c.acquire()
	if err != nil {
		return nil, err
	}
	defer c.mu.RUnlock()
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_chain_tips(p, out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return rowsFrom(text)
}

func (c *coreAudit) maxSeq() (int64, error) {
	p, err := c.acquire()
	if err != nil {
		return 0, err
	}
	defer c.mu.RUnlock()
	return countOut(func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode {
		return C.fasten_store_max_monotonic_seq(p, n, cerr)
	})
}

// clampU32 is a limit n > 0 as a uint32, capped. fasten-core reads 0 as no
// limit, so callers settle n <= 0 before they get here.
func clampU32(n int) uint32 {
	if n <= 0 {
		return 1
	}
	if n > int(^uint32(0)) {
		return ^uint32(0)
	}
	return uint32(n)
}

// coreStream is a fasten-core stream store, locked as coreAudit is.
type coreStream struct {
	mu     sync.RWMutex
	p      *C.FastenStreamStore
	stream Stream
	table  string
}

// TenantUpgradePendingError is a fasten stream store refusing a
// tenant-scoped read of Table before the table's tenant upgrade has
// finished, since rows it has not filled would be missed. The reader
// answers it with a 503.
type TenantUpgradePendingError struct{ Table string }

func (e *TenantUpgradePendingError) Error() string {
	return e.Table + " has not finished its tenant upgrade (no valid tenant_id index): " +
		"run the tenant upgrade on it before a tenant-scoped read"
}

// read is a read's error, with fasten-core's
// FASTEN_ERR_TENANT_UPGRADE_PENDING as a TenantUpgradePendingError.
func (c *coreStream) read(err error) error {
	var ce *coreError
	if errors.As(err, &ce) && ce.code == C.FASTEN_ERR_TENANT_UPGRADE_PENDING {
		return &TenantUpgradePendingError{Table: c.table}
	}
	return err
}

func openCoreStream(backend, connstr, table string, stream Stream, opts []StoreOption) (*coreStream, error) {
	o, err := optionsJSON(opts)
	if err != nil {
		return nil, err
	}
	if err := noNUL("the store location or table name", connstr, table); err != nil {
		return nil, err
	}
	var cs cstrings
	defer cs.free()
	var p *C.FastenStreamStore
	var cerr *C.char
	rc := C.fasten_stream_open(cs.of(backend), cs.of(connstr), cs.of(table), cs.of(string(stream)), cs.orNil(o), &p, &cerr)
	if err := coreResult(rc, cerr); err != nil {
		return nil, err
	}
	return &coreStream{p: p, stream: stream, table: table}, nil
}

func (c *coreStream) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.p != nil {
		C.fasten_stream_close(c.p)
		c.p = nil
	}
}

// acquire returns the handle with c.mu read-locked; the caller unlocks.
func (c *coreStream) acquire() (*C.FastenStreamStore, error) {
	c.mu.RLock()
	if c.p == nil {
		c.mu.RUnlock()
		return nil, errStoreClosed
	}
	return c.p, nil
}

// insert stores one row, given as its JSON text.
func (c *coreStream) insert(payload []byte) error {
	p, err := c.acquire()
	if err != nil {
		return err
	}
	defer c.mu.RUnlock()
	var cs cstrings
	defer cs.free()
	in := cs.of(string(payload))
	return errOut(func(cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_insert(p, in, cerr)
	})
}

// streamFilter is the stream filter JSON for eq and [since, until]. A key
// with a value that is not a filterable column of stream is an error, as
// in fasten-core; match is false for a status that is not an integer,
// which no row has.
func streamFilter(stream Stream, eq map[string]string, since, until string) (f string, match bool, err error) {
	m := map[string]any{}
	for k, v := range eq {
		if v == "" {
			continue
		}
		if !slices.Contains(stream.indexedFields(), k) || k == "timestamp" {
			return "", false, fmt.Errorf("fasten: the %s stream has no %s column to filter on", stream, k)
		}
		if k == "status" {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 32)
			if err != nil {
				return "", false, nil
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
	return string(b), true, nil
}

func payloads(text string) ([]map[string]any, error) {
	var out []map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *coreStream) query(limit int, eq map[string]string, since, until string) ([]map[string]any, error) {
	p, err := c.acquire()
	if err != nil {
		return nil, err
	}
	defer c.mu.RUnlock()
	f, match, err := streamFilter(c.stream, eq, since, until)
	if err != nil {
		return nil, err
	}
	if err := readLimit(limit); err != nil {
		return nil, err
	}
	if !match {
		return []map[string]any{}, nil
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(f)
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_query(p, in, C.uint32_t(clampU32(limit)), out, cerr)
	})
	if err != nil {
		return nil, c.read(err)
	}
	return payloads(text)
}

func (c *coreStream) count(eq map[string]string, since, until string) (int64, error) {
	p, err := c.acquire()
	if err != nil {
		return 0, err
	}
	defer c.mu.RUnlock()
	f, match, err := streamFilter(c.stream, eq, since, until)
	if err != nil || !match {
		return 0, err
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(f)
	n, err := countOut(func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_count(p, in, n, cerr)
	})
	return n, c.read(err)
}

func (c *coreStream) search(q, since, until string, limit int) ([]map[string]any, error) {
	p, err := c.acquire()
	if err != nil {
		return nil, err
	}
	defer c.mu.RUnlock()
	if err := readLimit(limit); err != nil {
		return nil, err
	}
	// As in coreAudit.search: C would cut q at the NUL.
	if strings.IndexByte(q, 0) >= 0 {
		return []map[string]any{}, nil
	}
	if err := noNUL("the time bound", since, until); err != nil {
		return nil, err
	}
	var cs cstrings
	defer cs.free()
	cq, s, u := cs.of(q), cs.of(since), cs.orNil(until)
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_search(p, cq, s, u, C.uint32_t(clampU32(limit)), out, cerr)
	})
	if err != nil {
		return nil, err
	}
	return payloads(text)
}

// coreUpgrade runs fasten-core's tenant upgrade of table, on a connection
// of its own.
func coreUpgrade(backend, connstr, table string, stream Stream) (TenantUpgrade, error) {
	if err := noNUL("the store location or table name", connstr, table); err != nil {
		return TenantUpgrade{}, err
	}
	var cs cstrings
	defer cs.free()
	b, c, t, s := cs.of(backend), cs.of(connstr), cs.of(table), cs.of(string(stream))
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_upgrade(b, c, t, s, out, cerr)
	})
	if err != nil {
		return TenantUpgrade{}, err
	}
	var u TenantUpgrade
	err = json.Unmarshal([]byte(text), &u)
	return u, err
}

func (c *coreStream) purge(before string) (int64, error) {
	p, err := c.acquire()
	if err != nil {
		return 0, err
	}
	defer c.mu.RUnlock()
	if err := noNUL("the time bound", before); err != nil {
		return 0, err
	}
	var cs cstrings
	defer cs.free()
	b := cs.of(before)
	return countOut(func(n *C.uint64_t, cerr **C.char) C.FastenErrorCode {
		return C.fasten_stream_purge(p, b, n, cerr)
	})
}
