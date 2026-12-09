package fasten

/*
#cgo CFLAGS: -I${SRCDIR}/../fasten-core/include
#cgo LDFLAGS: -L${SRCDIR}/../fasten-core/target/release -lfasten_core
#include "fasten_core.h"
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// auditQueue is a fasten-core queue (spec drainer-conformance §11) and the
// goroutine that pumps it. Retry, backoff, dead-letter, the drain events and
// the bounded close are core's. Over a fasten-core store (SQLiteStore,
// PostgresStore) core writes the rows itself; over any other store the pump
// writes each row core hands it and settles the outcome.
type auditQueue struct {
	id     C.uint64_t
	engine *Engine
	store  AuditRepository
	// Captured at open: the queue's rows and events keep the config they
	// were emitted under, and Init can change the engine's meanwhile.
	out sysOut
	gen int64

	// ctx is the context the pump's inserts run under; close cancels it
	// once its deadline has passed.
	ctx    context.Context
	cancel context.CancelFunc

	// done is closed once the pump has been handed "closed" and every
	// sealed line is written: the id is gone and nothing more will be
	// written.
	done chan struct{}
	// unstored is the last unstored_total the pump read; once done is
	// closed it is the queue's final count.
	unstored atomic.Int64

	// wake gets the pump out of its idle wait: a submit, a settle, a flush
	// or a close may give core something for it to take.
	wake    chan struct{}
	closing atomic.Bool
	nexts   atomic.Int64 // fasten_queue_next calls made
	// replaced are the queues this one replaced, directly or through the
	// queue it replaced, whose pumps were not done at open. Core retires
	// them meanwhile, and its flush and close of this queue cover them.
	replaced atomic.Pointer[[]*auditQueue]
	// inserts counts the pull-mode inserts handed out whose sealed line is
	// not written yet.
	inserts atomic.Int64
	// storing counts the pull-mode inserts whose store call has not been
	// settled.
	storing atomic.Int64

	// waiters wait for the pump to find the outbox empty (caughtUp).
	// sealed is closed once the last insert handed out has written its
	// sealed line; each insert waits for the one before, so the lines
	// keep the store's order.
	waitMu  sync.Mutex
	waiters []chan struct{}
	sealed  chan struct{}
}

const (
	// pumpBusyWait is how long one fasten_queue_next waits while rows are
	// queued or a close runs: a row can finish without an item to wake it,
	// and a caughtUp call registered meanwhile waits this long at most.
	pumpBusyWait = 50 * time.Millisecond
	// pumpIdleWait is how long an idle pump sleeps unless woken. Only a
	// replaced queue's retirement can send an item without a call that
	// wakes it: its install-incomplete event, just as its pump is done.
	pumpIdleWait = 5 * time.Second
	// queueRetireTimeout is fasten-core's retirement of a replaced queue:
	// a flush of up to 5 s, then a close within 2 s.
	queueRetireTimeout = 7 * time.Second
	// pumpRetryWait is how long the pump waits after a failed
	// fasten_queue_next before it takes again, and pumpReportEvery how
	// often it reports a run of such failures.
	pumpRetryWait   = 100 * time.Millisecond
	pumpReportEvery = 10 * time.Second
)

// coreQueueNext and coreQueueFlush are fasten_queue_next and
// fasten_queue_flush; tests replace them to make a call fail.
var (
	coreQueueNext = func(id, waitMs uint64) (string, error) {
		return jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
			return C.fasten_queue_next(C.uint64_t(id), C.uint64_t(waitMs), out, cerr)
		})
	}
	coreQueueFlush = func(id, ms uint64) (bool, error) {
		var drained C.int
		err := errOut(func(cerr **C.char) C.FastenErrorCode {
			return C.fasten_queue_flush(C.uint64_t(id), C.uint64_t(ms), &drained, cerr)
		})
		return drained != 0, err
	}
)

// errKind describes err for stderr without its message, which can quote
// row values: fasten-core's error code, or the Go type.
func errKind(err error) string {
	var ce *coreError
	if errors.As(err, &ce) {
		return fmt.Sprintf("fasten-core error %d", int(ce.code))
	}
	return fmt.Sprintf("%T", err)
}

func openQueue(e *Engine, store AuditRepository, config map[string]any, old *auditQueue) (*auditQueue, error) {
	q := &auditQueue{
		engine: e,
		store:  store,
		out:    e.out(),
		gen:    e.storeGen.Load(),
		done:   make(chan struct{}),
		wake:   make(chan struct{}, 1),
		sealed: make(chan struct{}),
	}
	close(q.sealed)
	var replaces C.uint64_t
	if old != nil {
		replaces = old.id
		chain := append(old.retiring(), old)
		q.replaced.Store(&chain)
	}
	var c *coreAudit
	switch s := store.(type) {
	case *SQLiteStore:
		c = s.c
	case *PostgresStore:
		c = s.c
	}
	var rc C.FastenErrorCode
	var cerr *C.char
	var cs cstrings
	defer cs.free()
	if c != nil {
		p, err := c.acquire()
		if err != nil {
			return nil, err
		}
		if q.out.xport != nil {
			config["notify_stored"] = true
		}
		b, err := json.Marshal(config)
		if err != nil {
			c.mu.RUnlock()
			return nil, err
		}
		rc = C.fasten_queue_open(p, cs.of(string(b)), replaces, &q.id, &cerr)
		c.mu.RUnlock()
	} else {
		b, err := json.Marshal(config)
		if err != nil {
			return nil, err
		}
		rc = C.fasten_queue_open_pull(cs.of(string(b)), replaces, &q.id, &cerr)
	}
	if err := coreResult(rc, cerr); err != nil {
		return nil, err
	}
	q.ctx, q.cancel = context.WithCancel(context.Background())
	if old != nil {
		// Core closes it on a thread of its own, which wakes no pump.
		old.closing.Store(true)
		old.poke()
		// Core gives up on the old queue's rows after its retirement; an
		// insert still blocked in a store that heeds its context returns.
		time.AfterFunc(queueRetireTimeout, old.cancel)
	}
	go q.pump()
	return q, nil
}

// queueItem is one item fasten_queue_next hands the pump.
type queueItem struct {
	Kind  string          `json:"kind"`
	Token C.uint64_t      `json:"token"`
	Row   json.RawMessage `json:"row"`
	Line  json.RawMessage `json:"line"`
}

// poke wakes the pump if it is idle.
func (q *auditQueue) poke() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// retiring is the queues this one replaced whose pumps are not done.
func (q *auditQueue) retiring() []*auditQueue {
	p := q.replaced.Load()
	if p == nil {
		return nil
	}
	var live []*auditQueue
	for _, old := range *p {
		select {
		case <-old.done:
		default:
			live = append(live, old)
		}
	}
	switch {
	case len(live) == 0:
		q.replaced.CompareAndSwap(p, nil)
	case len(live) < len(*p):
		q.replaced.CompareAndSwap(p, &live)
	}
	return live
}

// busy reports whether core may hand the pump an item no call of the
// engine's wakes it for: a queued row can finish, fail or be retried.
// Every event a finished row sends is in the outbox before stats stop
// counting the row queued.
func (q *auditQueue) busy() bool {
	if q.closing.Load() || q.inserts.Load() > 0 {
		return true
	}
	if len(q.retiring()) > 0 {
		return true
	}
	s := q.stats()
	return s == nil || s.Depth > 0
}

func (q *auditQueue) pump() {
	defer close(q.done)
	defer q.cancel()
	// idle: the last fasten_queue_next found the outbox empty, and began
	// after busy reported false. Until something wakes the pump, core has
	// nothing for it.
	idle := false
	var lastReport time.Time
	for {
		if idle {
			t := time.NewTimer(pumpIdleWait)
			select {
			case <-q.wake:
			case <-t.C:
			}
			t.Stop()
		}
		// Waiters registered before this call are answered if it finds the
		// outbox empty.
		q.waitMu.Lock()
		waiting := q.waiters
		q.waiters = nil
		q.waitMu.Unlock()
		busy := q.busy()
		wait := pumpBusyWait
		if len(waiting) > 0 || !busy {
			wait = 0
		}
		q.nexts.Add(1)
		text, err := coreQueueNext(uint64(q.id), uint64(wait/time.Millisecond))
		var it queueItem
		if err == nil {
			err = json.Unmarshal([]byte(text), &it)
		}
		if coreDrainerStopped(err) {
			q.waitSealed(time.Time{})
			return
		}
		if err != nil {
			// The queue is still open: rows stay queued until a take
			// succeeds, so the pump keeps taking.
			q.waitMu.Lock()
			q.waiters = append(waiting, q.waiters...)
			q.waitMu.Unlock()
			if time.Since(lastReport) >= pumpReportEvery {
				lastReport = time.Now()
				fmt.Fprintf(os.Stderr, "fasten: audit queue pump failed: %s\n", errKind(err))
			}
			idle = false
			time.Sleep(pumpRetryWait)
			continue
		}
		idle = it.Kind == "timeout" && !busy
		if it.Kind == "timeout" {
			for _, w := range waiting {
				close(w)
			}
		} else if len(waiting) > 0 {
			q.waitMu.Lock()
			q.waiters = append(waiting, q.waiters...)
			q.waitMu.Unlock()
		}
		switch it.Kind {
		case "insert":
			// Off the pump, so a store that hangs does not hold up the
			// queue's events; core hands out the next insert only once
			// this one is settled, so one runs at a time.
			q.inserts.Add(1)
			q.storing.Add(1)
			q.waitMu.Lock()
			prev := q.sealed
			mine := make(chan struct{})
			q.sealed = mine
			q.waitMu.Unlock()
			go q.insert(it.Token, it.Row, prev, mine)
		case "sys":
			q.sysLine(it.Line)
		case "stored":
			var sealed Row
			if json.Unmarshal(it.Row, &sealed) == nil {
				q.engine.writeSealed(q.out, sealed)
			}
		case "closed":
			q.waitSealed(time.Time{})
			return
		}
	}
}

// insert writes a row core handed out, settles its token, then writes the
// sealed line once the insert before it has written its own.
func (q *auditQueue) insert(token C.uint64_t, rowJSON []byte, prev, mine chan struct{}) {
	defer q.poke()
	defer q.inserts.Add(-1)
	defer close(mine)
	var row Row
	err := json.Unmarshal(rowJSON, &row)
	write := func() {}
	if err == nil {
		_, write, err = q.engine.storeSettling(q.ctx, q.store, q.out, row)
	}
	q.settle(token, err)
	q.storing.Add(-1)
	<-prev
	write()
}

// waitSealed waits until every insert handed out has written its sealed
// line, or until deadline unless it is zero, and reports whether they had.
func (q *auditQueue) waitSealed(deadline time.Time) bool {
	q.waitMu.Lock()
	last := q.sealed
	q.waitMu.Unlock()
	if deadline.IsZero() {
		<-last
		return true
	}
	return waitUntil(last, deadline)
}

// settle reports the outcome of an insert token.
func (q *auditQueue) settle(token C.uint64_t, err error) {
	b, _ := json.Marshal(settleResult(err))
	var cs cstrings
	defer cs.free()
	in := cs.of(string(b))
	_ = errOut(func(cerr **C.char) C.FastenErrorCode {
		return C.fasten_queue_settle(q.id, token, in, cerr)
	})
	q.poke()
}

// settleResult is the outcome fasten_queue_settle takes for a store error:
// its type, whether fasten-core's store refused the row itself, and its
// SQLSTATE (lib/pq, pgx) or SQLite code (modernc.org/sqlite), from which
// core tells a rejected row from an outage.
func settleResult(err error) map[string]any {
	if err == nil {
		return map[string]any{"ok": true}
	}
	res := map[string]any{"ok": false, "error_type": fmt.Sprintf("%T", err)}
	if coreRowRejected(err) || errors.Is(err, errTimestampOutOfRange) {
		res["rejected"] = true
	}
	var pg interface{ SQLState() string }
	if errors.As(err, &pg) {
		res["sqlstate"] = pg.SQLState()
	}
	var lite interface{ Code() int }
	if errors.As(err, &lite) {
		res["sqlite_code"] = lite.Code()
	}
	return res
}

// sysLine puts a queue event on the sys stream (spec drainer-conformance
// §4), and marks the store degraded when core counts another row unstored.
func (q *auditQueue) sysLine(line []byte) {
	var fields map[string]any
	if err := json.Unmarshal(line, &fields); err != nil {
		fmt.Fprintf(os.Stderr, "fasten: queue sys event dropped: %T\n", err)
		return
	}
	level, _ := fields["level"].(string)
	event, _ := fields["event"].(string)
	for _, k := range []string{"shape", "level", "event", "timestamp"} {
		delete(fields, k)
	}
	q.engine.sysLogTo(q.out, level, event, fields)
	if n := q.unstoredTotal(); n > q.unstored.Load() {
		q.unstored.Store(n)
		q.engine.markWriteLost(q.store, q.gen)
	}
}

// submitResult is fasten_queue_submit's result.
type submitResult struct {
	Queued      bool            `json:"queued"`
	Stored      bool            `json:"stored"`
	Row         json.RawMessage `json:"row"`
	InsertToken *C.uint64_t     `json:"insert_token"`
}

// submit hands row to the queue. An error means the queue is gone, or
// refused the row, and reported nothing: the caller stores it.
func (q *auditQueue) submit(row Row) (submitResult, error) {
	// As fasten-core's stores seal a nil Detail: as {}.
	if row.Detail == nil {
		row.Detail = map[string]any{}
	}
	b, err := coreRowJSON(row)
	if err != nil {
		return submitResult{}, err
	}
	var cs cstrings
	defer cs.free()
	in := cs.of(string(b))
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_queue_submit(q.id, in, out, cerr)
	})
	q.poke()
	if err != nil {
		return submitResult{}, err
	}
	var res submitResult
	err = json.Unmarshal([]byte(text), &res)
	return res, err
}

// caughtUp waits until the pump has taken every item core queued before
// the call, so their events are on the sys stream, and the inserts settled
// before it have written their sealed lines, or until deadline.
func (q *auditQueue) caughtUp(deadline time.Time) bool {
	w := make(chan struct{})
	q.waitMu.Lock()
	q.waiters = append(q.waiters, w)
	q.waitMu.Unlock()
	q.poke()
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case <-w:
		return q.waitSealed(deadline)
	case <-q.done:
		return true
	case <-t.C:
		return false
	}
}

// flush blocks until the queue drains, and the pump has taken the events
// that came with it, or timeout elapses. A queue that is gone has nothing
// left to drain.
func (q *auditQueue) flush(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	// Round up to at least 1 ms: fasten-core reads 0 as no timeout.
	ms := C.uint64_t(1)
	if timeout > time.Millisecond {
		ms = C.uint64_t((timeout + time.Millisecond - 1) / time.Millisecond)
	}
	drained, err := coreQueueFlush(uint64(q.id), uint64(ms))
	if coreDrainerStopped(err) {
		// Closed: every row is stored or reported lost.
		return true
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "fasten: audit queue flush failed: %s\n", errKind(err))
		return false
	}
	if !drained {
		return false
	}
	// Core's flush covers the queues this one replaced; their pumps write
	// their events and sealed lines.
	ok := q.caughtUp(deadline)
	for _, old := range q.retiring() {
		ok = old.caughtUp(deadline) && ok
	}
	return ok
}

func (q *auditQueue) statsJSON() (string, error) {
	return jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_queue_stats_json(q.id, out, cerr)
	})
}

// stats returns the queue stats, or nil once the queue is gone.
func (q *auditQueue) stats() *QueueStats {
	text, err := q.statsJSON()
	if err != nil {
		return nil
	}
	var s QueueStats
	if err := json.Unmarshal([]byte(text), &s); err != nil {
		return nil
	}
	return &s
}

// unstoredTotal is core's count of rows dead-lettered or lost, or the last
// count the pump read once the queue is gone.
func (q *auditQueue) unstoredTotal() int64 {
	if s := q.stats(); s != nil {
		return int64(s.UnstoredTotal)
	}
	return q.unstored.Load()
}

// closeReport is fasten_queue_close's report.
type closeReport struct {
	Stopped    bool     `json:"stopped"`
	LostRowIDs []string `json:"lost_row_ids"`
}

// close closes the queue within timeout: each queued row gets one more
// attempt, and a row not stored by then is reported lost. The pump keeps
// taking the queue's last events until done is closed.
func (q *auditQueue) close(timeout time.Duration) closeReport {
	defer q.cancel()
	q.closing.Store(true)
	q.poke()
	ms := C.uint64_t(0)
	if timeout > 0 {
		ms = C.uint64_t((timeout + time.Millisecond - 1) / time.Millisecond)
	}
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_queue_close(q.id, ms, out, cerr)
	})
	var rep closeReport
	if err != nil || json.Unmarshal([]byte(text), &rep) != nil {
		return closeReport{Stopped: true}
	}
	return rep
}

// retire stops a queue Init no longer uses, as fasten-core retires one a
// new queue replaces: a flush of up to 5 s, then a close within 2 s.
func (q *auditQueue) retire() {
	q.flush(5 * time.Second)
	q.close(2 * time.Second)
}
