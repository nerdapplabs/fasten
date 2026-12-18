package fasten

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
)

// RingBuffer is a thread-safe, fixed-capacity circular buffer. The oldest
// entries are dropped while it holds more than its capacity, or more bytes
// than its byte cap when it has one. Queries return newest-first.
type RingBuffer[T any] struct {
	buf      []T
	sizes    []int
	mu       sync.RWMutex
	cap      int
	head     int // index of next-write slot in buf
	count    int // entries currently stored (<= cap)
	bytes    int
	maxBytes int
	size     func(T) int
}

func newRingBuffer[T any](capacity int) *RingBuffer[T] {
	return &RingBuffer[T]{cap: capacity, buf: make([]T, capacity), sizes: make([]int, capacity), maxBytes: math.MaxInt}
}

// withByteCap caps the bytes rb holds, each entry counted as size gives.
func (rb *RingBuffer[T]) withByteCap(maxBytes uint64, size func(T) int) *RingBuffer[T] {
	rb.maxBytes, rb.size = math.MaxInt, size
	if maxBytes < math.MaxInt {
		rb.maxBytes = int(maxBytes)
	}
	return rb
}

func (rb *RingBuffer[T]) Push(item T) {
	if rb.cap == 0 {
		// Capacity 0 keeps nothing, like Python's deque(maxlen=0). cap never
		// changes, so no lock is needed here.
		return
	}
	n := 0
	if rb.size != nil {
		n = rb.size(item)
	}
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.count == rb.cap {
		rb.bytes -= rb.sizes[rb.head]
		rb.count--
	}
	rb.buf[rb.head], rb.sizes[rb.head] = item, n
	rb.bytes += n
	rb.head = (rb.head + 1) % rb.cap
	rb.count++
	var zero T
	for rb.count > 0 && rb.bytes > rb.maxBytes {
		oldest := (rb.head - rb.count + rb.cap) % rb.cap
		rb.bytes -= rb.sizes[oldest]
		rb.buf[oldest], rb.sizes[oldest] = zero, 0
		rb.count--
	}
}

// rowSize is a sys or api row's size in a ring: its JSON length, with
// & < > U+2028 U+2029 unescaped as the other SDKs write them.
func rowSize[R ~map[string]any](row R) int {
	var n byteCounter
	enc := json.NewEncoder(&n)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(row); err != nil {
		return 0
	}
	return int(n) - 1
}

// byteCounter counts the bytes written to it. Encode ends with a newline.
// encoding/json escapes U+2028 and U+2029 even with SetEscapeHTML(false);
// each such escape counts as the character's 3 UTF-8 bytes, not 6.
type byteCounter int

func (c *byteCounter) Write(p []byte) (int, error) {
	n := len(p)
	for i := 0; i+1 < len(p); i++ {
		if p[i] != '\\' {
			continue
		}
		if e := p[i+1:]; len(e) >= 5 && string(e[:4]) == "u202" && (e[4] == '8' || e[4] == '9') {
			n -= 3
		}
		i++
	}
	*c += byteCounter(n)
	return len(p), nil
}

// All returns a snapshot newest-first.
func (rb *RingBuffer[T]) All() []T {
	rb.mu.RLock()
	defer rb.mu.RUnlock()
	out := make([]T, rb.count)
	for i := 0; i < rb.count; i++ {
		idx := (rb.head - 1 - i + rb.cap) % rb.cap
		out[i] = rb.buf[idx]
	}
	return out
}

func (rb *RingBuffer[T]) Len() int {
	rb.mu.RLock()
	defer rb.mu.RUnlock()
	return rb.count
}

// SyslogRow is a structured syslog entry.
type SyslogRow map[string]any

// APIRow is a structured API request log entry.
type APIRow map[string]any

// Transport owns the ring buffers and stdout writes. Sys and api rows go to
// the rings only (the caller owns stdout); audit rows are also printed to
// stdout.
//
// If a stream has a store attached, rows are written to both the ring and
// the store, and reads for that stream come from the store.
type Transport struct {
	Syslog      *RingBuffer[SyslogRow]
	API         *RingBuffer[APIRow]
	SyslogStore StreamRepository
	APIStore    StreamRepository

	// tenantID is the engine's configured tenant, put on every stream row.
	tenantID string

	// Sentinel invariant: rows written before the first real request belong to
	// one stable boot window; context-less rows after that are orphans.
	serviceID     string
	bootRequestID string
	bootMu        sync.Mutex
	bootOver      bool

	// redact is set by Init to the Engine's redactLine and applied to sys
	// and api rows before they are stored anywhere. Nil before Init.
	redact func(row map[string]any, kind string) map[string]any

	// output receives each NDJSON line instead of stdout (Config.Output).
	// Nil writes to stdout.
	output func(line string)

	// pushes counts the pushes running on this transport's stores, so they
	// are not closed under one. Once the engine replaces the transport,
	// retired is set and later pushes go to next instead (the ring only
	// when next is nil). mu guards retired and next.
	mu      sync.RWMutex
	retired bool
	next    *Transport
	pushes  sync.WaitGroup
	// replaced, set by the engine, is closed once the pushes on the
	// transports this one replaced have returned. Nil when there were none.
	replaced <-chan struct{}
}

// NewTransport returns a Transport whose rings hold at most maxlen rows
// each, and at most FASTEN_RING_MAX_BYTES of their JSON (64 MiB unset).
func NewTransport(maxlen int) *Transport {
	maxBytes := coreRingMaxBytes()
	return &Transport{
		Syslog: newRingBuffer[SyslogRow](maxlen).withByteCap(maxBytes, rowSize[SyslogRow]),
		API:    newRingBuffer[APIRow](maxlen).withByteCap(maxBytes, rowSize[APIRow]),
	}
}

// withStores returns a Transport that shares t's rings and settings and
// writes to the given stores.
func (t *Transport) withStores(api, syslog StreamRepository) *Transport {
	t.bootMu.Lock()
	over := t.bootOver
	t.bootMu.Unlock()
	return &Transport{
		Syslog:        t.Syslog,
		API:           t.API,
		SyslogStore:   syslog,
		APIStore:      api,
		serviceID:     t.serviceID,
		tenantID:      t.tenantID,
		bootRequestID: t.bootRequestID,
		bootOver:      over,
		redact:        t.redact,
		output:        t.output,
	}
}

// outputFailed is set once a line could not be written, so stderr says so
// once per process.
var outputFailed atomic.Bool

// writeLine hands one NDJSON line to the output, or prints it to stdout. A
// panicking output costs only the line (spec §4): the row is still stored.
func (t *Transport) writeLine(line string) {
	if t == nil || t.output == nil {
		fmt.Println(line)
		return
	}
	defer func() {
		if r := recover(); r != nil && outputFailed.CompareAndSwap(false, true) {
			fmt.Fprintf(os.Stderr, "fasten: output write failed (%T); rows are still stored\n", r)
		}
	}()
	t.output(line)
}

// stampRequestID guarantees a non-empty request_id on every stream row (the
// sentinel invariant). A real id ends the boot window; a missing id is filled
// with the shared boot sentinel during startup, else a unique orphan id.
func (t *Transport) stampRequestID(row map[string]any) {
	if rid, _ := row["request_id"].(string); rid != "" {
		if !IsSentinel(rid) {
			t.bootMu.Lock()
			t.bootOver = true
			t.bootMu.Unlock()
		}
		return
	}
	t.bootMu.Lock()
	useBoot := t.bootRequestID != "" && !t.bootOver
	t.bootMu.Unlock()
	if useBoot {
		row["request_id"] = t.bootRequestID
	} else {
		row["request_id"] = MintSentinel("orphan", t.serviceID)
	}
}

// stampTenant puts the configured tenant on a stream row, over a tenant_id
// the row carries, as on audit rows (spec persistent-streams §2.1). With none
// configured the row keeps its own. Done after redaction, so the redactor
// never rewrites the tenant and a row cut to its envelope keeps it whole.
func (t *Transport) stampTenant(row map[string]any) {
	if t != nil && t.tenantID != "" {
		row["tenant_id"] = t.tenantID
	}
}

// PushSyslog adds a syslog row to the ring and, if attached, the store. It
// doesn't write to stdout; the slog handler does that.
//
// A store failure is reported on stderr and not returned, so logging never
// fails. It is also counted on the store, which marks the stream
// "store-degraded"; reads come from the store, so they would otherwise
// miss the row without saying so.
func (t *Transport) PushSyslog(row SyslogRow) {
	next, current := t.enter()
	if next != nil {
		next.PushSyslog(row)
		return
	}
	if current {
		defer t.pushes.Done()
	}
	t.stampRequestID(row)
	row = SyslogRow(t.redactRow(row, "sys"))
	t.stampTenant(row)
	t.Syslog.Push(row)
	if current && t.SyslogStore != nil {
		if err := t.SyslogStore.Insert(row); err != nil {
			t.SyslogStore.NoteWriteFailure()
			// Type-only stderr: a Postgres INSERT error message can carry
			// the offending row value (NotNullViolation cites the column),
			// and stderr is not redacted.
			fmt.Fprintf(os.Stderr, "fasten: syslog persist failed: %T\n", err)
		}
	}
}

// PushAPI adds an API request row to the ring and, if attached, the store.
// Store failures are handled as in PushSyslog.
func (t *Transport) PushAPI(row APIRow) {
	next, current := t.enter()
	if next != nil {
		next.PushAPI(row)
		return
	}
	if current {
		defer t.pushes.Done()
	}
	t.stampRequestID(row)
	row = APIRow(t.redactRow(row, "api"))
	t.stampTenant(row)
	t.API.Push(row)
	if current && t.APIStore != nil {
		if err := t.APIStore.Insert(row); err != nil {
			t.APIStore.NoteWriteFailure()
			// Type-only stderr; see PushSyslog for why.
			fmt.Fprintf(os.Stderr, "fasten: api persist failed: %T\n", err)
		}
	}
}

// enter counts a push on t and reports true while t is current. Once t is
// retired it reports false, with the transport that replaced it, if any.
func (t *Transport) enter() (next *Transport, current bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.retired {
		return t.next, false
	}
	t.pushes.Add(1)
	return nil, true
}

// retire sends later pushes on t to next, and returns a channel closed once
// the pushes running on t's stores have returned.
func (t *Transport) retire(next *Transport) <-chan struct{} {
	t.mu.Lock()
	t.retired, t.next = true, next
	t.mu.Unlock()
	return insertsDone(&t.pushes)
}

// redactRow applies the redact hook, if set, to a line of kind "sys" or
// "api".
func (t *Transport) redactRow(row map[string]any, kind string) map[string]any {
	if t.redact == nil {
		return row
	}
	return t.redact(row, kind)
}

// SyslogDepth returns the current number of syslog rows in the ring buffer.
func (t *Transport) SyslogDepth() int { return t.Syslog.Len() }

// APIDepth returns the current number of API-log rows in the ring buffer.
func (t *Transport) APIDepth() int { return t.API.Len() }

// WriteAudit writes an audit row as one {"shape":"audit",...} JSON line, to
// Config.Output or stdout.
func (t *Transport) WriteAudit(row map[string]any) {
	row["shape"] = "audit"
	b, err := json.Marshal(row)
	if err != nil {
		return
	}
	t.writeLine(string(b))
}

// StreamQuery holds the optional filters for a sys/api stream read. Empty
// fields are ignored. Ring and store reads apply them the same way.
//
// Since and Until are compared as strings, which only works for timestamps
// in the canonical form (see canonical_ts.go, spec §4.3).
type StreamQuery struct {
	Level     string // sys
	ServiceID string // sys
	Event     string // sys
	Method    string // api
	Path      string // api
	Status    string // api ("" = no filter; matched against the row's value)
	RequestID string // common
	TenantID  string // common: the row's tenant_id, from its own column in a store
	Since     string // common: timestamp >= Since
	Until     string // common: timestamp <= Until
}

func tsOf(r map[string]any) string { s, _ := r["timestamp"].(string); return s }

func inWindow(ts, since, until string) bool {
	if since != "" && ts < since {
		return false
	}
	if until != "" && ts > until {
		return false
	}
	return true
}

// syslogMatches applies q's sys filters to a ring row.
func syslogMatches(r SyslogRow, q StreamQuery) bool {
	if q.Level != "" && r["level"] != q.Level {
		return false
	}
	if q.RequestID != "" && r["request_id"] != q.RequestID {
		return false
	}
	if q.ServiceID != "" && r["service_id"] != q.ServiceID {
		return false
	}
	if q.Event != "" && r["event"] != q.Event {
		return false
	}
	if q.TenantID != "" && r["tenant_id"] != q.TenantID {
		return false
	}
	return inWindow(tsOf(r), q.Since, q.Until)
}

// apiMatches applies q's api filters to a ring row.
func apiMatches(r APIRow, q StreamQuery) bool {
	if q.Method != "" && r["method"] != q.Method {
		return false
	}
	if q.Path != "" {
		if p, _ := r["path"].(string); q.Path != p {
			return false
		}
	}
	if q.RequestID != "" && r["request_id"] != q.RequestID {
		return false
	}
	if q.Status != "" && !statusEquals(r["status"], q.Status) {
		return false
	}
	if q.TenantID != "" && r["tenant_id"] != q.TenantID {
		return false
	}
	return inWindow(tsOf(r), q.Since, q.Until)
}

// QuerySyslog returns up to limit syslog rows, newest-first, from the store
// if one is attached, otherwise from the ring.
func (t *Transport) QuerySyslog(limit int, q StreamQuery) ([]SyslogRow, error) {
	if err := readLimit(limit); err != nil {
		return nil, err
	}
	if t.SyslogStore != nil {
		rows, err := t.SyslogStore.Query(limit, map[string]string{
			"level": q.Level, "request_id": q.RequestID,
			"service_id": q.ServiceID, "event": q.Event, "tenant_id": q.TenantID,
		}, q.Since, q.Until)
		if err != nil {
			return nil, err
		}
		out := make([]SyslogRow, len(rows))
		for i, r := range rows {
			out[i] = SyslogRow(r)
		}
		return out, nil
	}
	var out []SyslogRow
	for _, r := range t.Syslog.All() {
		if !syslogMatches(r, q) {
			continue
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// CountSyslog counts all syslog rows matching q, so a capped QuerySyslog can
// report truncation.
func (t *Transport) CountSyslog(q StreamQuery) (int, error) {
	if t.SyslogStore != nil {
		return t.SyslogStore.CountMatching(map[string]string{
			"level": q.Level, "request_id": q.RequestID,
			"service_id": q.ServiceID, "event": q.Event, "tenant_id": q.TenantID,
		}, q.Since, q.Until)
	}
	n := 0
	for _, r := range t.Syslog.All() {
		if syslogMatches(r, q) {
			n++
		}
	}
	return n, nil
}

// SearchSyslog runs a free-text search over stored sys rows. Search only
// covers stored history, so with no store it returns (nil, false, nil); the
// bool tells "no store" apart from "no matches".
func (t *Transport) SearchSyslog(q, since, until string, limit int) ([]SyslogRow, bool, error) {
	if err := readLimit(limit); err != nil {
		return nil, t.SyslogStore != nil, err
	}
	if t.SyslogStore == nil {
		return nil, false, nil
	}
	rows, err := t.SyslogStore.Search(q, since, until, limit)
	if err != nil {
		return nil, true, err
	}
	out := make([]SyslogRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, SyslogRow(r))
	}
	return out, true, nil
}

// SearchAPI is SearchSyslog for the api stream.
func (t *Transport) SearchAPI(q, since, until string, limit int) ([]APIRow, bool, error) {
	if err := readLimit(limit); err != nil {
		return nil, t.APIStore != nil, err
	}
	if t.APIStore == nil {
		return nil, false, nil
	}
	rows, err := t.APIStore.Search(q, since, until, limit)
	if err != nil {
		return nil, true, err
	}
	out := make([]APIRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, APIRow(r))
	}
	return out, true, nil
}

// QueryAPI returns up to limit API rows, newest-first, from the store if one
// is attached, otherwise from the ring.
func (t *Transport) QueryAPI(limit int, q StreamQuery) ([]APIRow, error) {
	if err := readLimit(limit); err != nil {
		return nil, err
	}
	if t.APIStore != nil {
		rows, err := t.APIStore.Query(limit, map[string]string{
			"method": q.Method, "path": q.Path,
			"request_id": q.RequestID, "status": q.Status, "tenant_id": q.TenantID,
		}, q.Since, q.Until)
		if err != nil {
			return nil, err
		}
		out := make([]APIRow, len(rows))
		for i, r := range rows {
			out[i] = APIRow(r)
		}
		return out, nil
	}
	var out []APIRow
	for _, r := range t.API.All() {
		if !apiMatches(r, q) {
			continue
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// CountAPI counts all API rows matching q, so a capped QueryAPI can report
// truncation.
func (t *Transport) CountAPI(q StreamQuery) (int, error) {
	if t.APIStore != nil {
		return t.APIStore.CountMatching(map[string]string{
			"method": q.Method, "path": q.Path,
			"request_id": q.RequestID, "status": q.Status, "tenant_id": q.TenantID,
		}, q.Since, q.Until)
	}
	n := 0
	for _, r := range t.API.All() {
		if apiMatches(r, q) {
			n++
		}
	}
	return n, nil
}

// statusEquals compares a ring row's status to a query string numerically,
// so "0502", 502 and "502" are equal as they are in the stores (spec §4).
// If either side isn't an integer it falls back to string equality.
func statusEquals(rowStatus any, queryStatus string) bool {
	qi, qerr := strconv.Atoi(queryStatus)
	switch v := rowStatus.(type) {
	case int:
		return qerr == nil && v == qi
	case int64:
		return qerr == nil && v == int64(qi)
	case float64:
		return qerr == nil && int(v) == qi
	case string:
		if qerr == nil {
			if ri, err := strconv.Atoi(v); err == nil {
				return ri == qi
			}
		}
		return v == queryStatus
	default:
		return fmt.Sprint(rowStatus) == queryStatus
	}
}
