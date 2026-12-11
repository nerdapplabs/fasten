package fasten

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Queue mode: rows go through the fasten-core drainer and the store seals
// them (spec/drainer-conformance.md §7 vectors, chain-replication §2.1).

type flakyStore struct {
	*SQLiteStore
	mu       sync.Mutex
	fail     int
	failIf   func(Row) bool
	panicIf  func(Row) bool
	delay    time.Duration
	gate     chan struct{} // when set, the first insert waits for it to close
	failWith error         // returned by failing inserts instead of "store down"
	attempts int
	storedAt time.Time // when the last insert that stored its row returned
}

func (s *flakyStore) AllocateAndInsertOriginated(ctx context.Context, row Row, seal Sealer) (Row, error) {
	s.mu.Lock()
	s.attempts++
	failing := s.attempts <= s.fail || (s.failIf != nil && s.failIf(row))
	panicking := s.panicIf != nil && s.panicIf(row)
	delay := s.delay
	failWith := s.failWith
	gate := s.gate
	if s.attempts > 1 {
		gate = nil
	}
	s.mu.Unlock()
	if gate != nil {
		<-gate
		// A held insert outlives the close that cancels its context, as a
		// store call already past its own cancellation checks does.
		ctx = context.WithoutCancel(ctx)
	}
	time.Sleep(delay)
	if panicking {
		panic("store bug")
	}
	if failing {
		if failWith != nil {
			return row, failWith
		}
		return row, errors.New("store down")
	}
	sealed, err := s.SQLiteStore.AllocateAndInsertOriginated(ctx, row, seal)
	if err == nil {
		s.mu.Lock()
		s.storedAt = time.Now()
		s.mu.Unlock()
	}
	return sealed, err
}

func (s *flakyStore) tries() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts
}

func newFlakyStore(t *testing.T, fail int) *flakyStore {
	t.Helper()
	inner := fileSQLiteStore(t, filepath.Join(t.TempDir(), "audit.db"), "fasten_audit")
	return &flakyStore{SQLiteStore: inner, fail: fail}
}

func (s *flakyStore) rows(t *testing.T) []Row {
	t.Helper()
	rows, err := s.SQLiteStore.Query(context.Background(), Filter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func initQueue(t *testing.T, store AuditRepository, cfg Config) {
	t.Helper()
	cfg.ServiceID, cfg.NodeID, cfg.AuditStore = "svc", "node", store
	cfg.AuditStoreFailureStrategy = "queue"
	cfg.DisableQueueJitter = true
	if cfg.QueueRetryInitial == 0 {
		cfg.QueueRetryInitial = 10 * time.Millisecond
	}
	if cfg.QueueRetryMax == 0 {
		cfg.QueueRetryMax = 50 * time.Millisecond
	}
	if err := Init(cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
}

func emitN(t *testing.T, n int) []Row {
	t.Helper()
	out := make([]Row, n)
	for i := range out {
		r, err := Emit(context.Background(), "USER_CREATED", Target("u"))
		if err != nil {
			t.Fatalf("Emit: %v", err)
		}
		out[i] = r
	}
	return out
}

func waitForTries(t *testing.T, s *flakyStore, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.tries() < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.tries() < n {
		t.Fatalf("store saw %d attempts, want %d", s.tries(), n)
	}
}

// waitInBackoff waits until a failed row is in backoff, not still inside
// its attempt.
func waitInBackoff(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := GetQueueStats(); s != nil && s.RetryCountActive >= 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no row went into backoff")
}

func sysEvents(t *testing.T, event string) []SyslogRow {
	t.Helper()
	rows, err := Default.GetTransport().QuerySyslog(1000, StreamQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var out []SyslogRow
	for _, r := range rows {
		if r["event"] == event {
			out = append(out, r)
		}
	}
	return out
}

func TestQueueOutageThenRecovery(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 2)
	initQueue(t, store, Config{})
	emitN(t, 1)
	if !Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	if got := len(store.rows(t)); got != 1 {
		t.Fatalf("rows = %d, want 1", got)
	}
	if store.tries() < 3 {
		t.Fatalf("attempts = %d, want >= 3", store.tries())
	}
	if s := GetQueueStats(); s == nil || s.DeadLetteredTotal != 0 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestQueueDeadLetterAfterMaxAttempts(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, math.MaxInt32)
	initQueue(t, store, Config{QueueDrainMaxAttempts: 3})
	emitN(t, 1)
	Flush(2 * time.Second)
	if s := GetQueueStats(); s == nil || s.DeadLetteredTotal != 1 || s.Depth != 0 {
		t.Fatalf("stats = %+v", s)
	}
	if store.tries() != 3 {
		t.Fatalf("attempts = %d, want 3", store.tries())
	}
	if !Default.auditWriteSwallowed.Load() {
		t.Fatal("a dead-lettered row must mark the engine degraded")
	}
}

func TestQueueDrainedRowsAreSealedInEmitOrder(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 1)
	initQueue(t, store, Config{})
	emitted := emitN(t, 3)
	if !Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	rows := store.rows(t)
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(rows))
	}
	bySeq := map[int64]string{}
	for _, r := range rows {
		if r.Hash == "" {
			t.Fatalf("row %s stored unsealed", r.ID)
		}
		bySeq[r.MonotonicSeq] = r.ID
	}
	for i, e := range emitted {
		if bySeq[int64(i+1)] != e.ID {
			t.Fatalf("seq %d = %s, want %s", i+1, bySeq[int64(i+1)], e.ID)
		}
		if e.Hash != "" {
			t.Fatal("Emit cannot know the seal in queue mode (spec §8)")
		}
	}
	if res := VerifyChain(rows); !res.OK {
		t.Fatalf("chain must verify: %+v", res)
	}
}

func TestQueueFullQueueLosesNothingUnderConcurrentEmits(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.delay = 10 * time.Millisecond
	initQueue(t, store, Config{QueueCapacity: 2})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); emitN(t, 1) }()
	}
	wg.Wait()
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	if got := len(store.rows(t)); got != 8 {
		t.Fatalf("rows = %d, want 8", got)
	}
	if s := GetQueueStats(); s == nil || s.HighWater > 2 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestQueueEmitsRacingUninstallAreAllStored(t *testing.T) {
	registerTestCodes(t)
	for round := 0; round < 20; round++ {
		resetGlobals(t)
		store := newFlakyStore(t, 0)
		store.delay = time.Millisecond
		initQueue(t, store, Config{QueueCapacity: 2})
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); emitN(t, 1) }()
		}
		Default.uninstallDrainer()
		wg.Wait()
		if got := len(store.rows(t)); got != 16 {
			t.Fatalf("round %d: rows = %d, want 16", round, got)
		}
		if Default.auditWriteSwallowed.Load() {
			t.Fatalf("round %d: engine marked degraded", round)
		}
	}
}

func TestQueueRowsAtStopAreStoredOrReportedLost(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 1) // "good" fails its first try; its try at stop stores it
	store.failIf = func(r Row) bool { return r.Target == "bad" }
	initQueue(t, store, Config{QueueRetryInitial: 10 * time.Second, QueueRetryMax: 10 * time.Second})
	good, _ := Emit(context.Background(), "USER_CREATED", Target("good"))
	bad, _ := Emit(context.Background(), "USER_CREATED", Target("bad"))
	waitInBackoff(t) // "good" failed once
	Default.uninstallDrainer()
	rows := store.rows(t)
	if len(rows) != 1 || rows[0].ID != good.ID {
		t.Fatalf("stored %+v, want only %s", rows, good.ID)
	}
	// "bad" is reported lost, so not also as dead-lettered.
	if ev := sysEvents(t, "audit_drain_dead_letter"); len(ev) != 0 {
		t.Fatalf("dead_letter events = %v", ev)
	}
	if !Default.auditWriteSwallowed.Load() {
		t.Fatal("a row lost at stop must mark the engine degraded")
	}
	if ev := sysEvents(t, "audit_drain_lost_at_stop"); len(ev) != 1 || ev[0]["row_id"] != bad.ID {
		t.Fatalf("lost events = %v", ev)
	}
}

func TestQueueEmitAfterDrainerStoppedIsStored(t *testing.T) { // V-12
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	initQueue(t, store, Config{})
	Default.uninstallDrainer()
	r := emitN(t, 1)[0]
	if r.Hash == "" {
		t.Fatal("row should be stored synchronously")
	}
	if len(sysEvents(t, "audit_drain_abandoned")) != 1 || len(sysEvents(t, "audit_drain_stored_inline")) != 1 {
		t.Fatal("want audit_drain_abandoned then audit_drain_stored_inline")
	}
}

func TestQueueReinitWhileDrainingDoesNotOverlapTheDrainThread(t *testing.T) {
	// The drain thread runs engine code while Init rewrites engine fields;
	// it must use only what it captured at install (caught by -race otherwise).
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.delay = 5 * time.Millisecond
	initQueue(t, store, Config{})
	emitN(t, 20)
	initQueue(t, store, Config{})
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	if got := len(store.rows(t)); got != 20 {
		t.Fatalf("rows = %d, want 20", got)
	}
}

func TestQueueReinitKeepsTheFlagForTheSameStore(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, math.MaxInt32)
	initQueue(t, store, Config{QueueDrainMaxAttempts: 2})
	emitN(t, 1)
	Flush(2 * time.Second)
	initQueue(t, store, Config{})
	if !Default.auditWriteSwallowed.Load() {
		t.Fatal("a re-init on the same store must keep its hole reported")
	}
	initQueue(t, newFlakyStore(t, 0), Config{})
	if Default.auditWriteSwallowed.Load() {
		t.Fatal("a re-init on a new store clears the flag")
	}
}

// valueStore is a store whose dynamic type is not comparable.
type valueStore struct {
	*flakyStore
	tags []string
}

func (s valueStore) AllocateAndInsertOriginated(ctx context.Context, row Row, seal Sealer) (Row, error) {
	return s.flakyStore.AllocateAndInsertOriginated(ctx, row, seal)
}

func TestQueueNonComparableStoreUsesTheDrainerAndReportsLoss(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	inner := newFlakyStore(t, math.MaxInt32)
	initQueue(t, valueStore{flakyStore: inner, tags: []string{"x"}}, Config{QueueDrainMaxAttempts: 2})
	emitN(t, 1)
	Flush(2 * time.Second)
	if s := GetQueueStats(); s == nil || s.DeadLetteredTotal != 1 {
		t.Fatalf("stats = %+v, want the row dead-lettered by the drainer", s)
	}
	if !Default.auditWriteSwallowed.Load() {
		t.Fatal("a dead-lettered row must mark the engine degraded")
	}
}

func TestQueuePanickingStoreIsAFailedInsert(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.panicIf = func(Row) bool { return true }
	initQueue(t, store, Config{QueueDrainMaxAttempts: 2})
	emitN(t, 1)
	Flush(2 * time.Second)
	if s := GetQueueStats(); s == nil || s.DeadLetteredTotal != 1 {
		t.Fatalf("stats = %+v", s)
	}
	if !Default.auditWriteSwallowed.Load() {
		t.Fatal("a dead-lettered row must mark the engine degraded")
	}
}

// countsLate makes unstored_total read as fasten-core's stats do between a
// row's dead-letter or lost-at-stop event and its count: without the row.
func countsLate(t *testing.T) {
	orig := coreQueueStats
	t.Cleanup(func() { coreQueueStats = orig })
	coreQueueStats = func(id uint64) (string, error) {
		text, err := orig(id)
		if err != nil {
			return text, err
		}
		var s map[string]any
		if err := json.Unmarshal([]byte(text), &s); err != nil {
			return "", err
		}
		s["unstored_total"] = 0
		b, err := json.Marshal(s)
		return string(b), err
	}
}

func TestQueueRowReportedBeforeItIsCountedMarksDegraded(t *testing.T) {
	t.Run("dead-lettered", func(t *testing.T) {
		registerTestCodes(t)
		countsLate(t)
		resetGlobals(t)
		initQueue(t, newFlakyStore(t, math.MaxInt32), Config{QueueDrainMaxAttempts: 2})
		emitN(t, 1)
		Flush(2 * time.Second)
		if len(sysEvents(t, "audit_drain_dead_letter")) != 1 {
			t.Fatal("want one audit_drain_dead_letter")
		}
		if !Default.auditWriteSwallowed.Load() {
			t.Fatal("a dead-lettered row must mark the engine degraded")
		}
	})
	t.Run("lost at stop", func(t *testing.T) {
		registerTestCodes(t)
		countsLate(t)
		resetGlobals(t)
		initQueue(t, newFlakyStore(t, math.MaxInt32), Config{QueueRetryInitial: 10 * time.Second, QueueRetryMax: 10 * time.Second})
		emitN(t, 1)
		waitInBackoff(t)
		Default.uninstallDrainer()
		if len(sysEvents(t, "audit_drain_lost_at_stop")) != 1 {
			t.Fatal("want one audit_drain_lost_at_stop")
		}
		if !Default.auditWriteSwallowed.Load() {
			t.Fatal("a row lost at stop must mark the engine degraded")
		}
	})
}

func TestQueueFlushWaitsForARetiringDrainer(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 1) // the first try fails
	initQueue(t, store, Config{QueueRetryInitial: 10 * time.Second, QueueRetryMax: 10 * time.Second})
	emitN(t, 1)
	waitForTries(t, store, 1)
	store.mu.Lock()
	store.delay = 200 * time.Millisecond // the try at stop is slow
	store.mu.Unlock()
	go Default.uninstallDrainer()
	for Default.activeDrainer() != nil {
		time.Sleep(time.Millisecond)
	}
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	if got := len(store.rows(t)); got != 1 {
		t.Fatalf("Flush returned before the row was stored: rows = %d", got)
	}
}

func TestQueueOldStoreLosingRowsDoesNotDegradeTheNewOne(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	old := newFlakyStore(t, math.MaxInt32)
	initQueue(t, old, Config{QueueDrainMaxAttempts: 3})
	emitN(t, 1)
	waitForTries(t, old, 1)
	initQueue(t, newFlakyStore(t, 0), Config{})
	// The new queue's flush covers the old one it replaced.
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	if old.tries() != 3 {
		t.Fatalf("old store attempts = %d, want 3", old.tries())
	}
	if Default.auditWriteSwallowed.Load() {
		t.Fatal("rows lost by the old store must not degrade the new one")
	}
}

func TestQueueMaxAttemptsOverflowIsRejected(t *testing.T) {
	if math.MaxInt <= math.MaxUint32 {
		t.Skip("int cannot exceed MaxUint32 here")
	}
	registerTestCodes(t)
	resetGlobals(t)
	err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: newFlakyStore(t, 0),
		QueueDrainMaxAttempts: math.MaxUint32 + 1})
	if err == nil {
		t.Fatal("want an error for QueueDrainMaxAttempts > MaxUint32")
	}
}

func TestQueueEmitReachingARetiredDrainerStoresInline(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	initQueue(t, store, Config{})
	entered, release := make(chan struct{}), make(chan struct{})
	testHookEnqueue = func() { close(entered); <-release }
	t.Cleanup(func() { testHookEnqueue = nil })
	done := make(chan Row)
	go func() { done <- emitN(t, 1)[0] }()
	<-entered
	testHookEnqueue = nil
	Default.uninstallDrainer() // closes the drainer this emit already holds
	close(release)
	r := <-done
	if r.Hash == "" {
		t.Fatal("row should be stored inline once the drainer is closed")
	}
	if ev := sysEvents(t, "audit_drain_stored_inline"); len(ev) != 1 || ev[0]["row_id"] != r.ID {
		t.Fatalf("stored-inline events = %v", ev)
	}
	// The handle was closed under it, so fasten-core reported nothing.
	if ev := sysEvents(t, "audit_drain_abandoned"); len(ev) != 1 || ev[0]["reason"] != "enqueue_refused" {
		t.Fatalf("abandoned events = %v", ev)
	}
	if got := len(store.rows(t)); got != 1 {
		t.Fatalf("rows = %d, want 1", got)
	}
}

// drainOrder returns the drain-state events, oldest first.
func drainOrder(t *testing.T) []string {
	t.Helper()
	rows, err := Default.GetTransport().QuerySyslog(1000, StreamQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := len(rows) - 1; i >= 0; i-- { // the ring returns newest first
		switch ev, _ := rows[i]["event"].(string); ev {
		case "audit_drain_failed", "audit_drain_degraded", "audit_drain_recovered":
			out = append(out, ev)
		}
	}
	return out
}

func TestQueueV8ThresholdEventsAreDebounced(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.gate = make(chan struct{})
	initQueue(t, store, Config{QueueCapacity: 10})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); emitN(t, 1) }()
	}
	wg.Wait()
	close(store.gate) // depth rose 1..8 with no dip below 50 %
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	if n := len(sysEvents(t, "audit_queue_high_water")); n != 1 {
		t.Fatalf("audit_queue_high_water x%d, want 1", n)
	}
	if n := len(sysEvents(t, "audit_queue_near_full")); n != 1 {
		t.Fatalf("audit_queue_near_full x%d, want 1", n)
	}
}

func TestQueueV10DeadLetterReachesTheSysStream(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, math.MaxInt32)
	initQueue(t, store, Config{QueueDrainMaxAttempts: 3,
		QueueRetryInitial: time.Millisecond, QueueRetryMax: 5 * time.Millisecond})
	emitN(t, 1)
	Flush(2 * time.Second)
	if len(sysEvents(t, "audit_drain_dead_letter")) != 1 {
		t.Fatal("want one audit_drain_dead_letter on the sys stream")
	}
}

func TestQueueV11DrainStateEventsFireInOrder(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 5)
	initQueue(t, store, Config{QueueRetryInitial: 10 * time.Millisecond, QueueRetryMax: 20 * time.Millisecond})
	emitN(t, 1)
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	got := drainOrder(t)
	want := []string{"audit_drain_failed", "audit_drain_degraded", "audit_drain_recovered"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

func TestQueueV1HappyPath(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	initQueue(t, store, Config{QueueCapacity: 100})
	emitN(t, 2)
	if !Flush(time.Second) {
		t.Fatal("Flush timed out")
	}
	if got := len(store.rows(t)); got != 2 {
		t.Fatalf("rows = %d, want 2", got)
	}
}

func TestQueueV2V3V6RaiseMode(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: newFlakyStore(t, math.MaxInt32),
		AuditStoreFailureStrategy: "raise"}); err != nil {
		t.Fatal(err)
	}
	_, err := Emit(context.Background(), "USER_CREATED", Target("u-1"))
	var ase *AuditStoreError
	if !errors.As(err, &ase) || !strings.Contains(err.Error(), "store down") { // V-2
		t.Fatalf("err = %v, want an AuditStoreError with \"store down\"", err)
	}
	if GetQueueStats() != nil { // V-3
		t.Fatal("raise mode has no drainer")
	}
	if !Flush(100 * time.Millisecond) { // V-6
		t.Fatal("Flush is a no-op in raise mode")
	}
}

func TestQueueV5StatsAfterDrain(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	initQueue(t, newFlakyStore(t, 0), Config{QueueCapacity: 100})
	emitN(t, 1)
	if !Flush(time.Second) {
		t.Fatal("Flush timed out")
	}
	s := GetQueueStats()
	if s == nil || s.Depth != 0 || s.Capacity != 100 || s.HighWater < 1 || s.DrainedTotal != 1 ||
		s.RetryCountActive != 0 || s.LastError != "" {
		t.Fatalf("stats = %+v", s)
	}
}

func TestQueueV7HighWaterNeverDecreases(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.gate = make(chan struct{})
	initQueue(t, store, Config{QueueCapacity: 10})
	emitN(t, 5)
	close(store.gate)
	Flush(time.Second)
	hw1 := GetQueueStats().HighWater
	emitN(t, 1)
	Flush(time.Second)
	if hw1 != 5 || GetQueueStats().HighWater < hw1 {
		t.Fatalf("high_water %d then %d, want 5 then >= 5", hw1, GetQueueStats().HighWater)
	}
}

func TestQueueV9SyncFallbackFailureIsReported(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	initQueue(t, newFlakyStore(t, math.MaxInt32), Config{})
	Default.uninstallDrainer()
	emitN(t, 1)
	if len(sysEvents(t, "audit_sync_fallback_failed")) != 1 {
		t.Fatal("want audit_sync_fallback_failed")
	}
}

func TestQueueDoctorReportsTheDeadLetter(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	initQueue(t, newFlakyStore(t, math.MaxInt32), Config{QueueDrainMaxAttempts: 2,
		QueueRetryInitial: time.Millisecond, QueueRetryMax: 5 * time.Millisecond})
	emitN(t, 1)
	Flush(2 * time.Second)
	body, code := getJSON(t, NewReader(WithoutAuth()), "/audit/doctor")
	q, _ := body["queue"].(map[string]any)
	if code != 200 || q["dead_lettered_total"] != float64(1) || q["drained_total"] != float64(0) {
		t.Fatalf("doctor queue = %v (status %d)", q, code)
	}
}

func TestQueueEmitsWhileTheOldDrainerRetiresAreQueued(t *testing.T) {
	// Init swaps in the new drainer before it retires the old one, so a row
	// emitted while the old one drains is retried, not written once inline.
	registerTestCodes(t)
	resetGlobals(t)
	initQueue(t, newFlakyStore(t, 0), Config{})
	next := newFlakyStore(t, 2)
	var emitted []Row
	testHookRetire = func() { emitted = emitN(t, 1) }
	t.Cleanup(func() { testHookRetire = nil })
	initQueue(t, next, Config{})
	testHookRetire = nil
	if !Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	rows := next.rows(t)
	if len(emitted) != 1 || len(rows) != 1 || rows[0].ID != emitted[0].ID {
		t.Fatalf("stored %v, want the row emitted during re-init", rows)
	}
	if Default.auditWriteSwallowed.Load() {
		t.Fatal("nothing was lost")
	}
}

func TestQueueFlushWaitsForEveryQueueARetiredQueueReplaced(t *testing.T) {
	// Retiring the second queue also retires the first, which it replaced
	// in fasten-core and which may still be storing its row.
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.gate = make(chan struct{})
	initQueue(t, store, Config{})
	first := Default.activeDrainer()
	emitN(t, 1)
	deadline := time.Now().Add(5 * time.Second)
	for store.tries() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	initQueue(t, newFlakyStore(t, 0), Config{})
	if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: store,
		AuditStoreFailureStrategy: "raise"}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if Flush(200*time.Millisecond) && !isClosed(first.done) {
		close(store.gate)
		t.Fatal("Flush returned true while the first queue was still storing its row")
	}
	close(store.gate)
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	if !isClosed(first.done) {
		t.Fatal("Flush returned before the first queue was done")
	}
}

func TestQueueRowRefusedAtStopGetsOneAbandonedEvent(t *testing.T) {
	// fasten-core reports a row it refuses at stop; the engine must not
	// report it again.
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.gate = make(chan struct{})
	initQueue(t, store, Config{QueueCapacity: 1})
	emitN(t, 1) // the held row takes the only slot
	blocked, submitting := make(chan struct{}), make(chan struct{})
	testHookEnqueue = func() { close(submitting) }
	t.Cleanup(func() { testHookEnqueue = nil })
	go func() { defer close(blocked); emitN(t, 1) }()
	<-submitting
	testHookEnqueue = nil
	time.Sleep(50 * time.Millisecond) // the emit waits for the slot
	deadline := time.Now().Add(5 * time.Second)
	closed := make(chan struct{})
	go func() { defer close(closed); Default.uninstallDrainer() }()
	for len(sysEvents(t, "audit_drain_abandoned")) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(store.gate)
	<-blocked
	<-closed
	ev := sysEvents(t, "audit_drain_abandoned")
	if len(ev) != 1 || ev[0]["reason"] != "drainer_stopped" {
		t.Fatalf("abandoned events = %v, want one from fasten-core", ev)
	}
	if got := len(store.rows(t)); got != 2 {
		t.Fatalf("rows = %d, want 2", got)
	}
}

// sqlStateErr is a Postgres error as lib/pq and pgx report it.
type sqlStateErr string

func (e sqlStateErr) Error() string    { return "pq: " + string(e) }
func (e sqlStateErr) SQLState() string { return string(e) }

// sqliteErr is a SQLite error as modernc.org/sqlite reports it.
type sqliteErr int

func (e sqliteErr) Error() string { return "sqlite error" }
func (e sqliteErr) Code() int     { return int(e) }

func TestSettleResultCarriesTheStoreErrorCodes(t *testing.T) {
	// fasten-core classifies the codes (tests/queue.rs); the pump only
	// passes them on.
	for _, c := range []struct {
		err  error
		want map[string]any
	}{
		{nil, map[string]any{"ok": true}},
		{sqlStateErr("22021"), map[string]any{"ok": false, "error_type": "fasten.sqlStateErr", "sqlstate": "22021"}},
		{fmt.Errorf("insert: %w", sqlStateErr("23502")), map[string]any{"ok": false, "error_type": "*fmt.wrapError", "sqlstate": "23502"}},
		{sqliteErr(2067), map[string]any{"ok": false, "error_type": "fasten.sqliteErr", "sqlite_code": 2067}},
		{errTimestampOutOfRange, map[string]any{"ok": false, "error_type": "*errors.errorString", "rejected": true}},
		{errors.New("store down"), map[string]any{"ok": false, "error_type": "*errors.errorString"}},
	} {
		if got := settleResult(c.err); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("settleResult(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestQueueSQLiteMismatchIsDeadLetteredAtOnce(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, math.MaxInt32)
	store.failWith = sqliteErr(20) // SQLITE_MISMATCH
	initQueue(t, store, Config{QueueRetryInitial: 10 * time.Second, QueueRetryMax: 10 * time.Second})
	emitN(t, 1)
	if !Flush(2 * time.Second) {
		t.Fatal("a rejected row was retried")
	}
	if s := GetQueueStats(); s.DeadLetteredTotal != 1 || s.UnstoredTotal != 1 || store.tries() != 1 {
		t.Fatalf("stats = %+v after %d tries, want one dead letter after one try", s, store.tries())
	}
}

type leakyStoreErr struct{ msg string }

func (e leakyStoreErr) Error() string { return e.msg }

func TestQueueDrainEventErrorsNameTheTypeNeverTheMessage(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	const secret = "insert failed: bearer eyJhbGciOiJIUzI1NiJ9.c2VjcmV0"
	store := newFlakyStore(t, math.MaxInt32)
	store.failWith = leakyStoreErr{secret}
	initQueue(t, store, Config{QueueDrainMaxAttempts: 6})
	emitN(t, 1)
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	// fasten-core records an error_type only when it is an identifier, so
	// a Go type name such as fasten.leakyStoreErr is recorded as Store.
	const want = "Store"
	got := map[string]any{}
	for _, ev := range []string{"audit_drain_failed", "audit_drain_degraded", "audit_drain_dead_letter"} {
		for _, r := range sysEvents(t, ev) {
			for _, k := range []string{"error", "last_error"} {
				if v, ok := r[k]; ok {
					got[ev+"."+k] = v
				}
			}
			if strings.Contains(fmt.Sprint(r), "bearer") {
				t.Fatalf("%s carries the store's message: %v", ev, r)
			}
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(map[string]any{
		"audit_drain_failed.error": want, "audit_drain_degraded.last_error": want, "audit_drain_dead_letter.last_error": want,
	}) {
		t.Fatalf("event errors = %v, want each %q", got, want)
	}
	if s := GetQueueStats(); s.LastError != want {
		t.Fatalf("stats last_error = %q, want %q", s.LastError, want)
	}
}

func TestQueueRejectedRowIsDeadLetteredAtOnce(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.failIf = func(r Row) bool { return r.Target == "bad" }
	store.failWith = sqlStateErr("22021")
	initQueue(t, store, Config{QueueRetryInitial: 10 * time.Second, QueueRetryMax: 10 * time.Second})
	Emit(context.Background(), "USER_CREATED", Target("bad"))
	good, _ := Emit(context.Background(), "USER_CREATED", Target("good"))
	if !Flush(2 * time.Second) {
		t.Fatal("the row behind a rejected one was held up")
	}
	if rows := store.rows(t); len(rows) != 1 || rows[0].ID != good.ID {
		t.Fatalf("stored %+v, want only %s", rows, good.ID)
	}
	if s := GetQueueStats(); s.DeadLetteredTotal != 1 {
		t.Fatalf("dead_lettered_total = %d, want 1", s.DeadLetteredTotal)
	}
	if !Default.auditWriteSwallowed.Load() {
		t.Fatal("a rejected row must mark the engine degraded")
	}
}

func TestQueueFlushWithNoTimeLeftDoesNotWait(t *testing.T) {
	// fasten-core reads 0 ms as no timeout.
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, math.MaxInt32)
	initQueue(t, store, Config{QueueRetryInitial: 10 * time.Second, QueueRetryMax: 10 * time.Second})
	emitN(t, 1)
	start := time.Now()
	if Flush(0) || Flush(500*time.Microsecond) {
		t.Fatal("flush reported drained during an outage")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("flush waited %v", time.Since(start))
	}
}

func TestQueueCloseStoresARowStillRetrying(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 1) // fails once, then works
	initQueue(t, store, Config{QueueRetryInitial: 10 * time.Second, QueueRetryMax: 10 * time.Second})
	r := emitN(t, 1)[0]
	waitInBackoff(t)
	// The flush times out while the row is in backoff; its try at stop stores it.
	if !Close(time.Second) {
		t.Fatal("Close reported a loss, but the row was stored")
	}
	if rows := store.rows(t); len(rows) != 1 || rows[0].ID != r.ID {
		t.Fatalf("stored %+v, want %s", rows, r.ID)
	}
	if Default.activeDrainer() != nil {
		t.Fatal("Close left the drainer installed")
	}
}

// hangingStore blocks every insert until ctx is done or release is closed.
type hangingStore struct {
	*SQLiteStore
	release chan struct{}
}

func (s hangingStore) AllocateAndInsertOriginated(ctx context.Context, row Row, seal Sealer) (Row, error) {
	select {
	case <-ctx.Done():
		return row, ctx.Err()
	case <-s.release:
		return row, errors.New("released")
	}
}

func TestQueueCloseReturnsByTimeoutWhenTheStoreHangs(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := hangingStore{newFlakyStore(t, 0).SQLiteStore, make(chan struct{})}
	initQueue(t, store, Config{})
	rows := emitN(t, 3)
	start := time.Now()
	result := make(chan bool, 1)
	go func() { result <- Close(300 * time.Millisecond) }()
	select {
	case ok := <-result:
		if ok {
			t.Fatal("Close reported no loss, but no row was stored")
		}
	case <-time.After(3 * time.Second):
		close(store.release)
		<-result
		t.Fatalf("Close still running after %v", time.Since(start))
	}
	lost := sysEvents(t, "audit_drain_lost_at_stop")
	if len(lost) != len(rows) {
		t.Fatalf("lost events = %v, want %d", lost, len(rows))
	}
}

// stuckStore ignores ctx, like lib/pq waiting on a server that has stopped
// answering: an insert returns err, or "released", only once release is
// closed.
type stuckStore struct {
	*SQLiteStore
	release chan struct{}
	err     error
}

func (s stuckStore) AllocateAndInsertOriginated(_ context.Context, row Row, seal Sealer) (Row, error) {
	<-s.release
	if s.err != nil {
		return row, s.err
	}
	return row, errors.New("released")
}

func TestQueueCloseReturnsByTimeoutWhenTheStoreIgnoresCtx(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := stuckStore{SQLiteStore: newFlakyStore(t, 0).SQLiteStore, release: make(chan struct{})}
	initQueue(t, store, Config{})
	rows := emitN(t, 3)
	start := time.Now()
	ok := Close(300 * time.Millisecond)
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("Close took %v with a 300ms timeout", took)
	}
	if ok {
		t.Fatal("Close reported no loss, but no row was stored")
	}
	if lost := sysEvents(t, "audit_drain_lost_at_stop"); len(lost) != len(rows) {
		t.Fatalf("lost events = %v, want %d", lost, len(rows))
	}
	// The stuck call finishing later must not report its rows again.
	close(store.release)
	time.Sleep(200 * time.Millisecond)
	if lost := sysEvents(t, "audit_drain_lost_at_stop"); len(lost) != len(rows) {
		t.Fatalf("lost events after release = %v, want %d", lost, len(rows))
	}
}

func TestQueueFlushAfterTimedOutCloseAndInitDoesNotWait(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	stuck := stuckStore{SQLiteStore: newFlakyStore(t, 0).SQLiteStore, release: make(chan struct{})}
	defer close(stuck.release)
	initQueue(t, stuck, Config{})
	emitN(t, 1)
	if Close(200 * time.Millisecond) {
		t.Fatal("Close reported no loss, but no row was stored")
	}
	initQueue(t, newFlakyStore(t, 0), Config{})
	emitN(t, 1)
	start := time.Now()
	if !Flush(2 * time.Second) {
		t.Fatal("Flush waited on the drainer the timed-out Close gave up on")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("Flush took %v with an empty queue", took)
	}
}

func TestQueueRowFailingAfterTimedOutCloseIsNotDeadLettered(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := stuckStore{
		SQLiteStore: newFlakyStore(t, 0).SQLiteStore,
		release:     make(chan struct{}),
		err:         sqlStateErr("22021"),
	}
	initQueue(t, store, Config{})
	rows := emitN(t, 2)
	if Close(200 * time.Millisecond) {
		t.Fatal("Close reported no loss, but no row was stored")
	}
	close(store.release)
	time.Sleep(200 * time.Millisecond)
	if ev := sysEvents(t, "audit_drain_dead_letter"); len(ev) != 0 {
		t.Fatalf("dead letter events = %v, want none after lost_at_stop", ev)
	}
	if lost := sysEvents(t, "audit_drain_lost_at_stop"); len(lost) != len(rows) {
		t.Fatalf("lost events = %v, want %d", lost, len(rows))
	}
}

func TestQueueConcurrentCloseWaitsForTheFirst(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := hangingStore{newFlakyStore(t, 0).SQLiteStore, make(chan struct{})}
	initQueue(t, store, Config{})
	rows := emitN(t, 2)
	results := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		go func() { results <- Close(time.Second) }()
	}
	for i := 0; i < 2; i++ {
		if <-results {
			t.Fatal("a Close reported no loss, but no row was stored")
		}
	}
	if lost := sysEvents(t, "audit_drain_lost_at_stop"); len(lost) != len(rows) {
		t.Fatalf("lost events = %v, want %d", lost, len(rows))
	}
}

func TestQueueEmitAfterCloseIsStoredWithoutAbandonedEvent(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	initQueue(t, store, Config{})
	if !Close(time.Second) {
		t.Fatal("Close reported a loss")
	}
	if r := emitN(t, 1)[0]; r.Hash == "" {
		t.Fatal("row should be stored synchronously")
	}
	if ev := sysEvents(t, "audit_drain_abandoned"); len(ev) != 0 {
		t.Fatalf("abandoned events after Close = %v", ev)
	}
	if ev := sysEvents(t, "audit_drain_stored_inline"); len(ev) != 0 {
		t.Fatalf("stored_inline events after Close = %v", ev)
	}
}

func TestQueueDrainEventsOverAGoStoreNameStoreOrRowRejected(t *testing.T) {
	// The Go type a settle carries, such as *errors.errorString, is not an
	// identifier, so fasten-core records the error by its kind.
	registerTestCodes(t)
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	store.failIf = func(r Row) bool { return r.Target == "down" && store.attempts <= 2 }
	initQueue(t, store, Config{QueueRetryInitial: 500 * time.Millisecond, QueueRetryMax: 500 * time.Millisecond})
	Emit(context.Background(), "USER_CREATED", Target("down"))
	waitInBackoff(t)
	if s := GetQueueStats(); s == nil || s.LastError != "Store" {
		t.Fatalf("last_error = %+v, want Store", s)
	}
	if !Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
	failed := sysEvents(t, "audit_drain_failed")
	if len(failed) == 0 {
		t.Fatal("no audit_drain_failed event")
	}
	for _, ev := range failed {
		if ev["error"] != "Store" {
			t.Fatalf("audit_drain_failed error = %v, want Store", ev["error"])
		}
	}

	store.mu.Lock()
	store.failIf = func(r Row) bool { return r.Target == "bad" }
	store.failWith = sqlStateErr("22021")
	store.mu.Unlock()
	Emit(context.Background(), "USER_CREATED", Target("bad"))
	if !Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	dead := sysEvents(t, "audit_drain_dead_letter")
	if len(dead) != 1 || dead[0]["last_error"] != "RowRejected" {
		t.Fatalf("audit_drain_dead_letter = %v, want one with last_error RowRejected", dead)
	}
}

func TestQueueFlushIsFalseWhenCoreFlushFails(t *testing.T) {
	registerTestCodes(t)
	orig := coreQueueFlush
	t.Cleanup(func() { coreQueueFlush = orig })
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	var flushed bool
	stderr := captureStderr(t, func() {
		initQueue(t, store, Config{})
		emitN(t, 1)
		coreQueueFlush = func(id, ms uint64) (bool, error) {
			return false, errors.New("flush failed")
		}
		flushed = Flush(2 * time.Second)
		coreQueueFlush = orig
		Default.ResetForTests()
	})
	if flushed {
		t.Fatal("Flush reported drained when fasten-core's flush failed")
	}
	if !strings.Contains(stderr, "fasten: audit queue flush failed: *errors.errorString") {
		t.Fatalf("stderr does not report the failed flush:\n%s", stderr)
	}
}

func TestQueuePumpKeepsTakingAfterANextError(t *testing.T) {
	registerTestCodes(t)
	orig := coreQueueNext
	t.Cleanup(func() { coreQueueNext = orig })
	var calls atomic.Int64
	var firstFailure, firstTake atomic.Int64
	coreQueueNext = func(id, waitMs uint64) (string, error) {
		switch calls.Add(1) {
		case 1:
			firstFailure.Store(time.Now().UnixNano())
			return "", errors.New("next failed")
		case 2, 3:
			return "", errors.New("next failed")
		case 4:
			return "not json", nil
		case 5:
			firstTake.Store(time.Now().UnixNano())
		}
		return orig(id, waitMs)
	}
	resetGlobals(t)
	store := newFlakyStore(t, 0)
	stderr := captureStderr(t, func() {
		initQueue(t, store, Config{})
		emitN(t, 1)
		if !Flush(5 * time.Second) {
			// Before the reset, which waits on the pump.
			t.Error("Flush timed out: the pump stopped taking after a failed take")
		}
		Default.ResetForTests()
	})
	if got := len(store.rows(t)); got != 1 {
		t.Fatalf("rows = %d, want 1", got)
	}
	if n := strings.Count(stderr, "fasten: audit queue pump failed: *errors.errorString"); n != 1 {
		t.Fatalf("pump failure reported %d times, want once (rate limited):\n%s", n, stderr)
	}
	// Four failed takes, each followed by a 100 ms wait.
	if d := time.Duration(firstTake.Load() - firstFailure.Load()); d < 400*time.Millisecond {
		t.Fatalf("the pump took again %v after its first failure, want at least 400ms", d)
	}
}
