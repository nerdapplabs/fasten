package fasten

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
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
	case <-time.After(10 * time.Second):
		t.Fatal("the replaced queue's pump never got closed")
	}
	if res := VerifyChain(rows); !res.OK {
		t.Fatalf("chain must verify: %+v", res)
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
