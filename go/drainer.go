package fasten

/*
#cgo CFLAGS: -I${SRCDIR}/../fasten-core/include
#cgo LDFLAGS: -L${SRCDIR}/../fasten-core/target/release -lfasten_core
#include "fasten_core.h"
#include <stdlib.h>
#include <stdint.h>

// cgo generates char* (not const char*) for *C.char parameters.
extern int32_t goInsertCallback(char* row_json, void* userdata);
extern void goSysLogCallback(char* event_json, void* userdata);

// Passes a cgo.Handle as the void* userdata. Doing the cast in C avoids the
// unsafe.Pointer(uintptr(...)) conversion that go vet warns about.
static inline FastenStore* fasten_store_from_handle(
    FastenInsertCallbackFn fn, uintptr_t h, char** out_err) {
    return fasten_store_from_callback(fn, (void*)h, out_err);
}

static inline FastenErrorCode fasten_drainer_install_with_handle(
    FastenStore* store, const char* config_json, uintptr_t h, char** out_err) {
    return fasten_drainer_start(store, config_json,
        (FastenSysLogFn)goSysLogCallback, (void*)h, NULL, NULL, out_err);
}
*/
import "C"
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime/cgo"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// goInsertCallback is called by the fasten-core drainer to insert one row
// through the *cFastenDrainer passed as a cgo.Handle in userdata. Each row
// crosses cgo twice, which is fine at audit volumes.
//
//export goInsertCallback
func goInsertCallback(rowJSON *C.char, userdata unsafe.Pointer) (rc C.int32_t) {
	// A Go panic must not unwind through the C frames.
	defer func() {
		if recover() != nil {
			rc = 1
		}
	}()
	d, ok := cgo.Handle(uintptr(userdata)).Value().(*cFastenDrainer)
	if !ok {
		return 1
	}
	return d.insert(C.GoString(rowJSON))
}

// goSysLogCallback puts a fasten-core drainer event on the sys stream
// (spec drainer-conformance §4). userdata is the same cgo.Handle.
//
//export goSysLogCallback
func goSysLogCallback(eventJSON *C.char, userdata unsafe.Pointer) {
	// A sys event must not fail the drainer; say on stderr that one was lost.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "fasten: drainer sys event dropped: %T\n", r)
		}
	}()
	d, ok := cgo.Handle(uintptr(userdata)).Value().(*cFastenDrainer)
	if !ok {
		return
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(C.GoString(eventJSON)), &fields); err != nil {
		fmt.Fprintf(os.Stderr, "fasten: drainer sys event dropped: %T\n", err)
		return
	}
	level, _ := fields["level"].(string)
	event, _ := fields["event"].(string)
	stopEvent := event == "audit_drain_dead_letter" || event == "audit_drain_lost_at_stop"
	if id, _ := fields["row_id"].(string); stopEvent && d.isPending(id) {
		// A row still pending failed its one try at stop; retire then stores
		// it or reports it lost, so this would count it twice.
		return
	}
	for _, k := range []string{"shape", "level", "event", "timestamp"} {
		delete(fields, k)
	}
	d.engine.sysLogTo(d.out, level, event, fields)
}

// pendingRow is a row the drainer holds. The callback stores this row, not
// fasten-core's JSON copy, so the store seals what was emitted (spec §2.1).
type pendingRow struct {
	row      Row
	order    uint64
	attempts int
}

// cFastenDrainer holds the C store and drainer, plus the cgo.Handle the
// callbacks use to reach it.
type cFastenDrainer struct {
	handle      unsafe.Pointer // *FastenStoreHandle
	goHandle    cgo.Handle
	engine      *Engine
	store       AuditRepository
	maxAttempts int
	// Captured at install: the drainer's rows and events keep the config
	// they were emitted under, and Init can change the engine's meanwhile.
	out sysOut
	gen int64

	pendingMu sync.Mutex
	pending   map[string]*pendingRow
	next      uint64
	lost      atomic.Int64 // rows dead-lettered or lost at stop
	// Close gave up waiting and reported the pending rows lost; retire still
	// stores what it can, but does not report those rows again.
	reported bool

	// Inserts run under ctx; retire cancels it at its deadline.
	ctx    context.Context
	cancel context.CancelFunc

	// use guards the handle: calls hold it for reading, and retire takes it
	// for writing before it closes the handle.
	use    sync.RWMutex
	closed bool
}

func newCFastenDrainer(
	e *Engine,
	store AuditRepository,
	capacity int,
	retryInitialMs, retryMaxMs int64,
	retryJitter bool,
	maxAttempts int,
) (*cFastenDrainer, error) {
	d := &cFastenDrainer{
		engine:      e,
		store:       store,
		maxAttempts: maxAttempts,
		out:         e.out(),
		gen:         e.storeGen.Load(),
		pending:     map[string]*pendingRow{},
	}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	h := cgo.NewHandle(d)

	var errStr *C.char
	storePtr := C.fasten_store_from_handle(
		C.FastenInsertCallbackFn(C.goInsertCallback),
		C.uintptr_t(h),
		&errStr,
	)
	if storePtr == nil {
		h.Delete()
		msg := "unknown"
		if errStr != nil {
			msg = C.GoString(errStr)
			C.fasten_store_free_str(errStr)
		}
		return nil, fmt.Errorf("fasten_store_from_callback: %s", msg)
	}

	// 0 means the default: left out of the config.
	config := map[string]any{"retry_jitter": retryJitter}
	for k, v := range map[string]uint64{
		"capacity": uint64(capacity), "retry_initial_ms": uint64(retryInitialMs),
		"retry_max_ms": uint64(retryMaxMs), "max_attempts": uint64(maxAttempts),
	} {
		if v > 0 {
			config[k] = v
		}
	}
	configJSON, err := json.Marshal(config)
	if err != nil {
		C.fasten_store_close(storePtr)
		h.Delete()
		return nil, fmt.Errorf("fasten_drainer_start: %w", err)
	}
	cConfig := C.CString(string(configJSON))
	defer C.free(unsafe.Pointer(cConfig))
	rc := C.fasten_drainer_install_with_handle(storePtr, cConfig, C.uintptr_t(h), &errStr)
	if rc != C.FASTEN_OK {
		msg := "unknown"
		if errStr != nil {
			msg = C.GoString(errStr)
			C.fasten_store_free_str(errStr)
		}
		C.fasten_store_close(storePtr)
		h.Delete()
		return nil, fmt.Errorf("fasten_drainer_start: %s", msg)
	}

	d.handle = unsafe.Pointer(storePtr)
	d.goHandle = h
	return d, nil
}

// insert stores the pending row named in rowJSON and returns the callback
// result: 0 when stored, FASTEN_INSERT_REJECTED when the store refused the
// row itself, and 1 otherwise so the drainer retries it (dead-lettering it
// at maxAttempts).
func (d *cFastenDrainer) insert(rowJSON string) C.int32_t {
	var head struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(rowJSON), &head); err != nil {
		return 1
	}
	d.pendingMu.Lock()
	p := d.pending[head.ID]
	if p != nil {
		p.attempts++
	}
	d.pendingMu.Unlock()
	if p == nil {
		// Already settled here; nothing to store.
		d.engine.sysLogTo(d.out, "error", "audit_drain_row_not_pending", map[string]any{"row_id": head.ID})
		return 0
	}
	if err := d.storeRow(p.row); err != nil {
		rejected := rejectsRow(err)
		if rejected || p.attempts >= d.maxAttempts {
			// The drainer dead-letters it now. If Close already reported it
			// lost, keep it pending so the dead letter is not reported too.
			d.pendingMu.Lock()
			reported := d.reported
			if !reported {
				delete(d.pending, head.ID)
			}
			d.pendingMu.Unlock()
			if !reported {
				d.lost.Add(1)
				d.engine.markWriteLost(d.store, d.gen)
			}
		}
		if rejected {
			return C.FASTEN_INSERT_REJECTED
		}
		return 1
	}
	d.settle(head.ID)
	return 0
}

// rejectsRow reports whether the store refused the row itself, so retrying
// cannot help. fasten-core's stores say so with FASTEN_ERR_ROW_REJECTED; a
// timestamp with no canonical text form is refused too. A store of the
// caller's own says so with a Postgres error in SQLSTATE class 22 (data
// exception), 23 (integrity violation) or 54 (program limit, such as a value
// too long for an index), from lib/pq or pgx, or a SQLite constraint or
// datatype mismatch (modernc.org/sqlite). Class 42 is retried: a revoked
// grant or a renamed table is the deploy, not the row. Same classes as
// fasten-core's sqlstate_rejects_row.
func rejectsRow(err error) bool {
	if coreRowRejected(err) || errors.Is(err, errTimestampOutOfRange) {
		return true
	}
	var pg interface{ SQLState() string }
	if errors.As(err, &pg) {
		s := pg.SQLState()
		for _, class := range []string{"22", "23", "54"} {
			if strings.HasPrefix(s, class) {
				return true
			}
		}
		return false
	}
	var lite interface{ Code() int }
	if errors.As(err, &lite) {
		// Primary result code SQLITE_CONSTRAINT or SQLITE_MISMATCH.
		c := lite.Code() & 0xff
		return c == 19 || c == 20
	}
	return false
}

func (d *cFastenDrainer) loseAtStop(row Row, err error) {
	d.lost.Add(1)
	d.engine.markWriteLost(d.store, d.gen)
	d.engine.sysLogTo(d.out, "error", "audit_drain_lost_at_stop", map[string]any{
		"error_type": fmt.Sprintf("%T", err),
		"row_id":     row.ID,
	})
}

// reportUnstored reports the rows d still holds as lost, once. Close calls it
// when its deadline passes with a store call still running.
func (d *cFastenDrainer) reportUnstored() {
	d.pendingMu.Lock()
	if d.reported {
		d.pendingMu.Unlock()
		return
	}
	d.reported = true
	d.pendingMu.Unlock()
	for _, p := range d.pendingRows() {
		d.loseAtStop(p.row, context.DeadlineExceeded)
	}
}

// pendingRows returns the rows d holds, oldest first.
func (d *cFastenDrainer) pendingRows() []*pendingRow {
	d.pendingMu.Lock()
	rows := make([]*pendingRow, 0, len(d.pending))
	for _, p := range d.pending {
		rows = append(rows, p)
	}
	d.pendingMu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].order < rows[j].order })
	return rows
}

func (d *cFastenDrainer) isPending(id string) bool {
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	return d.pending[id] != nil
}

func (d *cFastenDrainer) pendingLen() int {
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	return len(d.pending)
}

func (d *cFastenDrainer) settle(id string) {
	d.pendingMu.Lock()
	delete(d.pending, id)
	d.pendingMu.Unlock()
}

// storeRow seals and stores row; a panicking store counts as a failed insert.
// Past retire's deadline it does not try.
func (d *cFastenDrainer) storeRow(row Row) (err error) {
	if err := d.ctx.Err(); err != nil {
		return err
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("store panicked: %v", r)
		}
	}()
	_, err = d.engine.allocateAndStore(d.ctx, d.store, d.out, row)
	return err
}

// testHookEnqueue, when set, runs at the start of enqueue.
var testHookEnqueue func()

// enqueue hands row to the drainer. queued is false when it was not, and the
// caller stores it itself; reported is true when fasten-core already emitted
// audit_drain_abandoned for it.
func (d *cFastenDrainer) enqueue(row Row) (queued, reported bool) {
	if testHookEnqueue != nil {
		testHookEnqueue()
	}
	d.use.RLock()
	defer d.use.RUnlock()
	if d.closed {
		return false, false
	}
	b, err := json.Marshal(row)
	if err != nil {
		return false, false
	}
	d.pendingMu.Lock()
	d.next++
	d.pending[row.ID] = &pendingRow{row: row, order: d.next}
	d.pendingMu.Unlock()

	cs := C.CString(string(b))
	defer C.free(unsafe.Pointer(cs))
	var errStr *C.char
	rc := C.fasten_drainer_enqueue((*C.FastenStore)(d.handle), cs, &errStr)
	if errStr != nil {
		C.fasten_store_free_str(errStr)
	}
	if rc != C.FASTEN_OK {
		d.settle(row.ID)
		return false, rc == C.FASTEN_ERR_DRAINER_STOPPED
	}
	return true, false
}

// flush blocks until the queue drains or timeout elapses.
func (d *cFastenDrainer) flush(timeout time.Duration) bool {
	d.use.RLock()
	defer d.use.RUnlock()
	if d.closed {
		return true
	}
	// Round up to at least 1 ms: fasten-core reads 0 as no timeout.
	ms := C.uint64_t(1)
	if timeout > time.Millisecond {
		ms = C.uint64_t((timeout + time.Millisecond - 1) / time.Millisecond)
	}
	var drained C.int
	C.fasten_drainer_flush((*C.FastenStore)(d.handle), ms, &drained, nil)
	return drained != 0
}

// statsJSON returns the drainer stats as JSON, or "null" if there are none.
func (d *cFastenDrainer) statsJSON() string {
	d.use.RLock()
	defer d.use.RUnlock()
	if d.closed {
		return "null"
	}
	var outJSON, errStr *C.char
	C.fasten_drainer_stats_json((*C.FastenStore)(d.handle), &outJSON, &errStr)
	if errStr != nil {
		C.fasten_store_free_str(errStr)
	}
	if outJSON == nil {
		return "null"
	}
	result := C.GoString(outJSON)
	C.fasten_store_free_str(outJSON)
	return result
}

// retire stops a drainer that is no longer installed and stores the rows it
// did not write. flushFor > 0 gives it that long to drain first. A non-zero
// deadline cancels the inserts still running at that point, and a row not
// stored by then is reported lost.
func (d *cFastenDrainer) retire(flushFor time.Duration, deadline time.Time) {
	defer d.cancel()
	if !deadline.IsZero() {
		defer time.AfterFunc(time.Until(deadline), d.cancel).Stop()
	}
	if flushFor > 0 {
		d.flush(flushFor)
	}
	// Close refuses new rows and waits for the drain thread, so the callback
	// is not called after it returns. Calls still using the handle get an
	// error and store their row inline.
	C.fasten_drainer_close((*C.FastenStore)(d.handle))
	// Held until the leftovers are stored, so a call waiting on the handle
	// sees closed only once nothing more will be written.
	d.use.Lock()
	defer d.use.Unlock()
	d.closed = true
	d.goHandle.Delete()
	C.fasten_store_close((*C.FastenStore)(d.handle))

	// Rows still pending were not stored: the drainer abandoned them or gave
	// them one try at shutdown, and may have reported them lost. Each stays
	// pending until it is handled, so a Close that stops waiting meanwhile
	// reports it.
	var recovered []string
	for _, p := range d.pendingRows() {
		err := d.storeRow(p.row)
		d.pendingMu.Lock()
		reported := d.reported
		delete(d.pending, p.row.ID)
		d.pendingMu.Unlock()
		if reported {
			continue
		}
		if err != nil {
			d.loseAtStop(p.row, err)
			continue
		}
		recovered = append(recovered, p.row.ID)
	}
	if len(recovered) > 0 {
		d.engine.sysLogTo(d.out, "info", "audit_drain_recovered_at_stop", map[string]any{"row_ids": recovered})
	}
}
