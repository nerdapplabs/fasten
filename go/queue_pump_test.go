package fasten

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The pump over fasten-core's queues (spec drainer-conformance §11).

func TestQueueOverACoreStoreWritesTheSealedLineOnce(t *testing.T) {
	registerTestCodes(t)
	store := fileSQLiteStore(t, filepath.Join(t.TempDir(), "audit.db"), "fasten_audit")
	sink := initWithSink(t, Config{AuditStore: store, AuditStoreFailureStrategy: "queue"})
	r := emitN(t, 1)[0]
	if !Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	var unsealed, sealed int
	for _, m := range auditLines(t, sink) {
		if m["id"] != r.ID {
			continue
		}
		if m["hash"] == "" {
			unsealed++
		} else {
			sealed++
		}
	}
	if unsealed != 1 || sealed != 1 {
		t.Fatalf("lines for the row: %d unsealed, %d sealed; want one of each", unsealed, sealed)
	}
	rows, err := store.Query(context.Background(), Filter{Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].Hash == "" {
		t.Fatalf("stored %v, %v; want the row sealed", rows, err)
	}
}

func TestQueueReinitReplacesTheQueueOverACoreStore(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := fileSQLiteStore(t, filepath.Join(t.TempDir(), "audit.db"), "fasten_audit")
	initQueue(t, store, Config{})
	old := Default.activeDrainer()
	emitN(t, 20)
	initQueue(t, store, Config{})
	emitN(t, 5)
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	rows, err := store.Query(context.Background(), Filter{Limit: 100})
	if err != nil || len(rows) != 25 {
		t.Fatalf("stored %d rows, %v; want 25", len(rows), err)
	}
	select {
	case <-old.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the replaced queue's pump never got closed")
	}
	if res := VerifyChain(rows); !res.OK {
		t.Fatalf("chain must verify: %+v", res)
	}
}

// Flush after a re-Init waits for the sealed lines of the replaced queue's
// rows, which that queue's pump writes.
func TestQueueFlushAfterReinitWaitsForTheReplacedQueuesLines(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := fileSQLiteStore(t, filepath.Join(t.TempDir(), "audit.db"), "fasten_audit")
	sink := &lineSink{}
	output := func(line string) {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["shape"] == "audit" && m["hash"] != "" {
			time.Sleep(5 * time.Millisecond)
		}
		sink.write(line)
	}
	initQueue(t, store, Config{Output: output})
	rows := emitN(t, 30)
	initQueue(t, store, Config{Output: output})
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	sealed := map[any]bool{}
	for _, m := range auditLines(t, sink) {
		if m["hash"] != "" {
			sealed[m["id"]] = true
		}
	}
	for _, r := range rows {
		if !sealed[r.ID] {
			t.Fatalf("%d of %d sealed lines written when Flush returned", len(sealed), len(rows))
		}
	}
}

// A replaced queue's pump, idle when Init replaces it, is woken to take
// the close fasten-core makes on a thread of its own.
func TestQueueReinitWakesAnIdleReplacedPump(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := fileSQLiteStore(t, filepath.Join(t.TempDir(), "audit.db"), "fasten_audit")
	initQueue(t, store, Config{})
	old := Default.activeDrainer()
	emitN(t, 1)
	if !Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	time.Sleep(200 * time.Millisecond)
	initQueue(t, store, Config{})
	select {
	case <-old.done:
	case <-time.After(2 * time.Second):
		t.Fatal("the replaced queue's pump was not woken for its close")
	}
}

func TestQueueCloseWhileAnInsertIsInFlight(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.gate = make(chan struct{})
	initQueue(t, store, Config{})
	r := emitN(t, 1)[0]
	waitForTries(t, store, 1)
	time.AfterFunc(100*time.Millisecond, func() { close(store.gate) })
	if !Close(5 * time.Second) {
		t.Fatal("Close reported a loss, but the insert in flight stored its row")
	}
	if rows := store.rows(t); len(rows) != 1 || rows[0].ID != r.ID {
		t.Fatalf("stored %+v, want %s", rows, r.ID)
	}
	if ev := sysEvents(t, "audit_drain_lost_at_stop"); len(ev) != 0 {
		t.Fatalf("lost events = %v", ev)
	}
}

// An insert still running at the close deadline is reported lost. When it
// then stores the row, fasten-core sends audit_drain_recovered_at_stop
// naming it; when it fails, nothing follows the loss (spec
// drainer-conformance §11, Close).
func TestQueueInsertPastTheCloseDeadline(t *testing.T) {
	for _, stores := range []bool{true, false} {
		t.Run(fmt.Sprintf("stores=%v", stores), func(t *testing.T) {
			registerTestCodes(t)
			resetGlobals(t)
			store := newFlakyStore(t, 0)
			store.gate = make(chan struct{})
			store.failIf = func(Row) bool { return !stores }
			initQueue(t, store, Config{})
			q := Default.activeDrainer()
			r := emitN(t, 1)[0]
			waitForTries(t, store, 1)
			if Close(400 * time.Millisecond) {
				t.Fatal("Close reported no loss for a row still being stored")
			}
			if ev := sysEvents(t, "audit_drain_lost_at_stop"); len(ev) != 1 || ev[0]["row_id"] != r.ID {
				t.Fatalf("lost events = %v", ev)
			}
			close(store.gate)
			select {
			case <-q.done:
			case <-time.After(10 * time.Second):
				t.Fatal("the pump did not finish once the insert returned")
			}
			recovered := sysEvents(t, "audit_drain_recovered_at_stop")
			rows := store.rows(t)
			if !stores {
				if len(recovered) != 0 || len(rows) != 0 {
					t.Fatalf("a failed late insert: recovered = %v, rows = %d", recovered, len(rows))
				}
				return
			}
			if len(rows) != 1 || rows[0].ID != r.ID {
				t.Fatalf("stored %+v, want %s", rows, r.ID)
			}
			if len(recovered) != 1 || fmt.Sprint(recovered[0]["row_ids"]) != fmt.Sprint([]any{r.ID}) {
				t.Fatalf("recovered events = %v, want one naming %s", recovered, r.ID)
			}
		})
	}
}

// A settle fasten-core refuses is reported on stderr by its code, not
// dropped.
func TestQueueSettleFailureIsReported(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	initQueue(t, newFlakyStore(t, 0), Config{})
	q := Default.activeDrainer()
	stderr := captureStderr(t, func() { q.settle(1<<40, nil) })
	if !strings.Contains(stderr, "fasten: audit queue settle failed: fasten-core error 4") {
		t.Fatalf("stderr = %q, want the refused settle reported", stderr)
	}
	Close(2 * time.Second)
}

func TestQueueStoreReturningErrorsDeadLettersAndCloseReportsIt(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	initQueue(t, newFlakyStore(t, 1<<30), Config{QueueDrainMaxAttempts: 2,
		QueueRetryInitial: time.Millisecond, QueueRetryMax: 5 * time.Millisecond})
	emitN(t, 1)
	if Close(2 * time.Second) {
		t.Fatal("Close reported no loss, but the row was dead-lettered")
	}
	if !Default.auditWriteSwallowed.Load() {
		t.Fatal("a dead-lettered row must mark the engine degraded")
	}
}

// A row a retiring queue dead-letters while Close runs is not stored
// either, so Close is false.
func TestQueueCloseIsFalseForARowARetiringQueueDeadLetters(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	old := newFlakyStore(t, 1)
	old.gate = make(chan struct{})
	initQueue(t, old, Config{QueueDrainMaxAttempts: 1})
	emitN(t, 1)
	waitForTries(t, old, 1)
	initQueue(t, newFlakyStore(t, 0), Config{})
	time.AfterFunc(100*time.Millisecond, func() { close(old.gate) })
	if Close(2 * time.Second) {
		t.Fatal("Close reported no loss, but the retiring queue dead-lettered its row")
	}
}

func TestQueueStaleHandleIsRefused(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	initQueue(t, store, Config{})
	q := Default.activeDrainer()
	r := emitN(t, 1)[0]
	if !Close(time.Second) {
		t.Fatal("Close reported a loss")
	}
	<-q.done
	if _, err := q.submit(r); err == nil {
		t.Fatal("a closed queue took a row")
	}
	if !q.flush(time.Second) {
		t.Fatal("flush of a closed queue waited")
	}
	if s := q.stats(); s != nil {
		t.Fatalf("stats of a closed queue = %+v", s)
	}
	if rep := q.close(time.Second); !rep.Stopped || len(rep.LostRowIDs) != 0 {
		t.Fatalf("close of a closed queue = %+v", rep)
	}
	q.settle(1, nil)
	// The engine stores later rows inline.
	if r := emitN(t, 1)[0]; r.Hash == "" {
		t.Fatal("row should be stored synchronously after Close")
	}
	if got := len(store.rows(t)); got != 2 {
		t.Fatalf("rows = %d, want 2", got)
	}
}

// TestQueueProcessExitWithRowsQueued runs in a child process: rows still
// queued, and an insert in flight, must not hang or crash the exit.
func TestQueueProcessExitWithRowsQueued(t *testing.T) {
	if os.Getenv("FASTEN_QUEUE_EXIT_CHILD") == "1" {
		registerTestCodes(t)
		store := newFlakyStore(t, 0)
		store.delay = time.Second
		initQueue(t, store, Config{})
		emitN(t, 5)
		waitForTries(t, store, 1)
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestQueueProcessExitWithRowsQueued$", "-test.count=1")
	cmd.Env = append(os.Environ(), "FASTEN_QUEUE_EXIT_CHILD=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("the child did not exit: %s", out)
	}
	if err != nil {
		t.Fatalf("child exit: %v\n%s", err, out)
	}
}

// An Output that emits from a row's sealed line, with the queue full: the
// row's insert is settled before its line is written, so the emit gets the
// slot that row held.
func testOutputEmittingFromTheSealedLine(t *testing.T, store AuditRepository) {
	registerTestCodes(t)
	resetGlobals(t)
	sink := &lineSink{}
	var once sync.Once
	emitted := make(chan error, 1)
	output := func(line string) {
		sink.write(line)
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil || m["shape"] != "audit" || m["target"] != "u" || m["hash"] == "" {
			return
		}
		once.Do(func() {
			_, err := Emit(context.Background(), "USER_CREATED", Target("v"))
			emitted <- err
		})
	}
	initQueue(t, store, Config{QueueCapacity: 1, Output: output})
	emitN(t, 1)
	select {
	case err := <-emitted:
		if err != nil {
			t.Fatalf("Emit from Output: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the emit from Output stalled")
	}
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	sealed := map[any]bool{}
	for _, m := range auditLines(t, sink) {
		if m["hash"] != "" {
			sealed[m["target"]] = true
		}
	}
	if !sealed["u"] || !sealed["v"] {
		t.Fatalf("sealed lines for %v; want u and v", sealed)
	}
}

func TestQueueOutputEmittingFromTheSealedLineDoesNotStall(t *testing.T) {
	t.Run("pull", func(t *testing.T) {
		testOutputEmittingFromTheSealedLine(t, newFlakyStore(t, 0))
	})
	t.Run("core", func(t *testing.T) {
		testOutputEmittingFromTheSealedLine(t,
			fileSQLiteStore(t, filepath.Join(t.TempDir(), "audit.db"), "fasten_audit"))
	})
}

// An idle pump waits for a call that can give it work instead of polling
// fasten-core, and Flush still returns with the drained rows' events on
// the sys stream (spec drainer-conformance §7 V-10).
func TestQueueIdlePumpDoesNotPollAndFlushStillGetsTheEvents(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	initQueue(t, store, Config{QueueDrainMaxAttempts: 1})
	q := Default.activeDrainer()
	emitN(t, 1)
	if !Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	time.Sleep(100 * time.Millisecond)
	before := q.nexts.Load()
	time.Sleep(500 * time.Millisecond)
	if n := q.nexts.Load() - before; n > 1 {
		t.Fatalf("an idle pump called fasten_queue_next %d times in 500 ms", n)
	}
	start := time.Now()
	if !Flush(2*time.Second) || time.Since(start) > time.Second {
		t.Fatalf("Flush of an idle queue took %v", time.Since(start))
	}
	for i := range 3 {
		store.mu.Lock()
		store.failIf = func(Row) bool { return true }
		store.mu.Unlock()
		r := emitN(t, 1)[0]
		start := time.Now()
		if !Flush(2 * time.Second) {
			t.Fatal("Flush timed out")
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("Flush took %v", d)
		}
		found := false
		for _, ev := range sysEvents(t, "audit_drain_dead_letter") {
			if ev["row_id"] == r.ID {
				found = true
			}
		}
		if !found {
			t.Fatalf("round %d: the dead letter event is not on the sys stream when Flush returns", i)
		}
		time.Sleep(200 * time.Millisecond)
	}
	Close(2 * time.Second)
}

// A row waiting out its backoff gives the pump nothing to do: it waits in
// fasten-core, which wakes it when the row finishes, instead of polling,
// and Flush returns as soon as the row is stored.
func TestQueuePumpWaitsInCoreWhileARowIsInFlight(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 1)
	initQueue(t, store, Config{QueueRetryInitial: time.Second, QueueRetryMax: time.Second})
	q := Default.activeDrainer()
	emitN(t, 1)
	time.Sleep(200 * time.Millisecond)
	if s := q.stats(); s == nil || s.Depth != 1 {
		t.Fatalf("stats %+v; want the row still queued", s)
	}
	before := q.nexts.Load()
	time.Sleep(500 * time.Millisecond)
	if n := q.nexts.Load() - before; n > 1 {
		t.Fatalf("the pump called fasten_queue_next %d times in 500 ms while the row waited", n)
	}
	if !Flush(3 * time.Second) {
		t.Fatal("Flush timed out")
	}
	// From the insert's return, so the bound is the wake alone: a pump that
	// polled would wait out its minute in fasten_queue_next.
	store.mu.Lock()
	storedAt := store.storedAt
	store.mu.Unlock()
	if d := time.Since(storedAt); storedAt.IsZero() || d > time.Second {
		t.Fatalf("Flush returned %v after the row was stored; want soon after", d)
	}
	if got := len(store.rows(t)); got != 1 {
		t.Fatalf("rows = %d, want 1", got)
	}
	Close(2 * time.Second)
}

// Flush waits for the sealed line of a row whose insert is settled.
func TestQueueFlushWaitsForTheSealedLineOfASettledRow(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	sink := &lineSink{}
	gate := make(chan struct{})
	var release sync.Once
	open := func() { release.Do(func() { close(gate) }) }
	t.Cleanup(open)
	output := func(line string) {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["shape"] == "audit" && m["hash"] != "" {
			<-gate
		}
		sink.write(line)
	}
	store := newFlakyStore(t, 0)
	initQueue(t, store, Config{Output: output})
	r := emitN(t, 1)[0]
	if Flush(300 * time.Millisecond) {
		t.Fatal("Flush returned before the sealed line was written")
	}
	if got := len(store.rows(t)); got != 1 {
		t.Fatalf("rows = %d, want the row stored", got)
	}
	open()
	if !Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	for _, m := range auditLines(t, sink) {
		if m["id"] == r.ID && m["hash"] != "" {
			return
		}
	}
	t.Fatal("no sealed line once Flush returned")
}

// A store that panics on a row the queue refused at its close still has
// the row's token settled, so the close finishes and the emit returns.
func TestQueueInlineStoreThatPanicsSettlesItsToken(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.gate = make(chan struct{})
	initQueue(t, store, Config{QueueCapacity: 1})
	first := emitN(t, 1)[0] // the held row takes the only slot
	store.mu.Lock()
	store.panicIf = func(r Row) bool { return r.ID != first.ID }
	store.mu.Unlock()
	submitting := make(chan struct{})
	testHookEnqueue = func() { close(submitting) }
	t.Cleanup(func() { testHookEnqueue = nil })
	emitted := make(chan any, 1)
	go func() {
		defer func() { emitted <- recover() }()
		emitN(t, 1)
	}()
	<-submitting
	testHookEnqueue = nil
	time.Sleep(50 * time.Millisecond) // the emit waits for the slot
	closed := make(chan struct{})
	go func() { defer close(closed); Default.Close(5 * time.Second) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(sysEvents(t, "audit_drain_abandoned")) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(store.gate)
	if p := <-emitted; p != nil {
		t.Fatalf("Emit panicked: %v", p)
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return: the refused row's token was never settled")
	}
	if ev := sysEvents(t, "audit_sync_fallback_failed"); len(ev) != 1 {
		t.Fatalf("sync fallback failed events = %v, want one", ev)
	}
}

// Close keeps within its timeout while the queue's sealed output is
// blocked; the pump writes the line once the output returns.
func TestQueueCloseKeepsItsBoundWhileSealedOutputIsBlocked(t *testing.T) {
	for _, kind := range []struct {
		name  string
		store func(t *testing.T) AuditRepository
	}{
		{"core store", func(t *testing.T) AuditRepository {
			return fileSQLiteStore(t, filepath.Join(t.TempDir(), "audit.db"), "fasten_audit")
		}},
		{"custom store", func(t *testing.T) AuditRepository { return newFlakyStore(t, 0) }},
	} {
		t.Run(kind.name, func(t *testing.T) {
			registerTestCodes(t)
			resetGlobals(t)
			blocked, unblock := make(chan struct{}), make(chan struct{})
			var once sync.Once
			output := func(line string) {
				var m map[string]any
				if json.Unmarshal([]byte(line), &m) == nil && m["shape"] == "audit" && m["hash"] != "" {
					once.Do(func() { close(blocked) })
					<-unblock
				}
			}
			initQueue(t, kind.store(t), Config{Output: output})
			t.Cleanup(func() { close(unblock) })
			emitN(t, 1)
			<-blocked
			start := time.Now()
			Default.Close(25 * time.Millisecond)
			if took := time.Since(start); took > 2*time.Second {
				t.Fatalf("Close(25ms) took %v", took)
			}
		})
	}
}

// Flush and Close after two re-inits wait for the sealed lines of the
// first queue's rows as well as the second's.
func TestQueueFlushAndCloseAfterTwoReinitsCoverEveryReplacedQueue(t *testing.T) {
	for _, finish := range []struct {
		name string
		call func() bool
	}{
		{"Flush", func() bool { return Flush(10 * time.Second) }},
		{"Close", func() bool { return Default.Close(10 * time.Second) }},
	} {
		t.Run(finish.name, func(t *testing.T) {
			registerTestCodes(t)
			resetGlobals(t)
			store := fileSQLiteStore(t, filepath.Join(t.TempDir(), "audit.db"), "fasten_audit")
			sink := &lineSink{}
			output := func(line string) {
				var m map[string]any
				if json.Unmarshal([]byte(line), &m) == nil && m["shape"] == "audit" && m["hash"] != "" {
					time.Sleep(10 * time.Millisecond)
				}
				sink.write(line)
			}
			initQueue(t, store, Config{Output: output})
			rows := emitN(t, 30)
			initQueue(t, store, Config{Output: output})
			initQueue(t, store, Config{Output: output})
			if !finish.call() {
				t.Fatalf("%s returned false", finish.name)
			}
			sealed := map[any]bool{}
			for _, m := range auditLines(t, sink) {
				if m["hash"] != "" {
					sealed[m["id"]] = true
				}
			}
			for _, r := range rows {
				if !sealed[r.ID] {
					t.Fatalf("%d of %d sealed lines written when %s returned", len(sealed), len(rows), finish.name)
				}
			}
		})
	}
}

// ctxStore is a custom store whose insert waits for its context.
type ctxStore struct {
	*SQLiteStore
	entered  chan struct{}
	returned chan struct{}
}

func (s *ctxStore) AllocateAndInsertOriginated(ctx context.Context, row Row, seal Sealer) (Row, error) {
	close(s.entered)
	<-ctx.Done()
	close(s.returned)
	return row, ctx.Err()
}

// A re-init cancels the replaced queue's context once fasten-core's
// retirement of it is over, so an insert blocked in a store that heeds it
// returns.
func TestQueueReinitCancelsTheReplacedQueuesContextAfterRetirement(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	old := &ctxStore{
		SQLiteStore: fileSQLiteStore(t, filepath.Join(t.TempDir(), "old.db"), "fasten_audit"),
		entered:     make(chan struct{}),
		returned:    make(chan struct{}),
	}
	initQueue(t, old, Config{QueueDrainMaxAttempts: 1})
	emitN(t, 1)
	<-old.entered
	start := time.Now()
	initQueue(t, newFlakyStore(t, 0), Config{})
	select {
	case <-old.returned:
		if took := time.Since(start); took < queueRetireTimeout-time.Second {
			t.Fatalf("the old insert was cancelled after %v, before the retirement ended", took)
		}
	case <-time.After(queueRetireTimeout + 3*time.Second):
		t.Fatal("the old queue's insert is still blocked after its retirement")
	}
}
