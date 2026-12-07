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

	// done is closed once the pump has been handed "closed": the id is
	// gone and nothing more will be written.
	done chan struct{}
	// unstored is the last unstored_total the pump read; once done is
	// closed it is the queue's final count.
	unstored atomic.Int64

	// waiters wait for the pump to find the outbox empty (caughtUp).
	waitMu  sync.Mutex
	waiters []chan struct{}
}

// pumpWait is how long one fasten_queue_next waits. Any item wakes it; the
// bound is how soon a caughtUp call registered meanwhile is answered.
const pumpWait = 50 * time.Millisecond

func openQueue(e *Engine, store AuditRepository, config map[string]any, old *auditQueue) (*auditQueue, error) {
	q := &auditQueue{
		engine: e,
		store:  store,
		out:    e.out(),
		gen:    e.storeGen.Load(),
		done:   make(chan struct{}),
	}
	var replaces C.uint64_t
	if old != nil {
		replaces = old.id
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

func (q *auditQueue) pump() {
	defer close(q.done)
	defer q.cancel()
	for {
		// Waiters registered before this call are answered if it finds the
		// outbox empty.
		q.waitMu.Lock()
		waiting := q.waiters
		q.waiters = nil
		q.waitMu.Unlock()
		wait := pumpWait
		if len(waiting) > 0 {
			wait = 0
		}
		text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
			return C.fasten_queue_next(q.id, C.uint64_t(wait/time.Millisecond), out, cerr)
		})
		var it queueItem
		if err != nil || json.Unmarshal([]byte(text), &it) != nil {
			return
		}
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
			// this one is settled.
			go q.insert(it.Token, it.Row)
		case "sys":
			q.sysLine(it.Line)
		case "stored":
			var sealed Row
			if json.Unmarshal(it.Row, &sealed) == nil {
				q.engine.writeSealed(q.out, sealed)
			}
		case "closed":
			return
		}
	}
}

// insert writes a row core handed out and settles its token.
func (q *auditQueue) insert(token C.uint64_t, rowJSON []byte) {
	var row Row
	err := json.Unmarshal(rowJSON, &row)
	if err == nil {
		err = q.storeRow(row)
	}
	q.settle(token, err)
}

// storeRow seals and stores row; a panicking store counts as a failed insert.
func (q *auditQueue) storeRow(row Row) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("store panicked: %v", r)
		}
	}()
	_, err = q.engine.allocateAndStore(q.ctx, q.store, q.out, row)
	return err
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
	if err != nil {
		return submitResult{}, err
	}
	var res submitResult
	err = json.Unmarshal([]byte(text), &res)
	return res, err
}

// caughtUp waits until the pump has taken every item core queued before
// the call, so their events are on the sys stream, or until deadline.
func (q *auditQueue) caughtUp(deadline time.Time) bool {
	w := make(chan struct{})
	q.waitMu.Lock()
	q.waiters = append(q.waiters, w)
	q.waitMu.Unlock()
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case <-w:
		return true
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
	var drained C.int
	if err := errOut(func(cerr **C.char) C.FastenErrorCode {
		return C.fasten_queue_flush(q.id, ms, &drained, cerr)
	}); err != nil {
		return true
	}
	return drained != 0 && q.caughtUp(deadline)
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
