package fasten

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// lineSink collects the lines Config.Output receives.
type lineSink struct {
	mu    sync.Mutex
	lines []string
}

func (s *lineSink) write(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, line)
}

func (s *lineSink) objects(t *testing.T) []map[string]any {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, l := range s.lines {
		if strings.HasSuffix(l, "\n") {
			t.Errorf("line ends in a newline: %q", l)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not one JSON object: %q", l)
		}
		out = append(out, m)
	}
	return out
}

func TestOutput_ReceivesAuditAndSysLines(t *testing.T) {
	resetGlobals(t)
	registerTestCodes(t)
	store := memSQLiteStore(t, "audit_output")
	sink := &lineSink{}
	if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: store,
		AuditStoreFailureStrategy: "raise", Output: sink.write}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	var row Row
	stdout := captureStdout(t, func() {
		var err error
		if row, err = Emit(context.Background(), "USER_CREATED", Target("u")); err != nil {
			t.Fatalf("Emit: %v", err)
		}
		LogInfo(context.Background(), "worker.tick", "n", 1)
	})
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing", stdout)
	}
	objs := sink.objects(t)
	if len(objs) != 3 {
		t.Fatalf("lines = %v, want unsealed audit, sealed audit, sys", sink.lines)
	}
	for i, want := range []string{"audit", "audit", "sys"} {
		if objs[i]["shape"] != want {
			t.Fatalf("line %d shape = %v, want %s", i, objs[i]["shape"], want)
		}
	}
	if objs[0]["id"] != row.ID || objs[1]["id"] != row.ID {
		t.Errorf("audit ids = %v, %v, want %s", objs[0]["id"], objs[1]["id"], row.ID)
	}
	if h, _ := objs[0]["hash"].(string); h != "" {
		t.Errorf("first audit line hash = %q, want unsealed", h)
	}
	if h, _ := objs[1]["hash"].(string); h == "" {
		t.Error("second audit line is not sealed")
	}
	if objs[2]["event"] != "worker.tick" {
		t.Errorf("sys event = %v", objs[2]["event"])
	}
}

func TestOutput_APanicCostsOnlyTheLine(t *testing.T) {
	resetGlobals(t)
	registerTestCodes(t)
	outputFailed.Store(false)
	store := memSQLiteStore(t, "audit_output_panic")
	if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: store,
		AuditStoreFailureStrategy: "raise", Output: func(string) { panic("sink down") }}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	var row Row
	stderr := captureStderr(t, func() {
		var err error
		if row, err = Emit(context.Background(), "USER_CREATED", Target("u")); err != nil {
			t.Fatalf("Emit: %v", err)
		}
		LogInfo(context.Background(), "a")
		LogInfo(context.Background(), "b")
	})
	got, err := store.Query(context.Background(), Filter{RequestID: row.RequestID})
	if err != nil || len(got) != 1 {
		t.Fatalf("row not stored: %v, %v", got, err)
	}
	if n := strings.Count(stderr, "fasten: output write failed"); n != 1 {
		t.Errorf("warnings = %d, want 1; stderr: %s", n, stderr)
	}
}

func TestOutput_InitAgainWithoutOutputGoesBackToStdout(t *testing.T) {
	resetGlobals(t)
	sink := &lineSink{}
	if err := Init(Config{ServiceID: "svc", NodeID: "node", Output: sink.write}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	LogInfo(context.Background(), "first")
	seen := len(sink.objects(t))
	if err := Init(Config{ServiceID: "svc", NodeID: "node"}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	stdout := captureStdout(t, func() { LogInfo(context.Background(), "second") })
	if len(sink.objects(t)) != seen {
		t.Errorf("the old output got a line after re-init: %v", sink.lines)
	}
	if !strings.Contains(stdout, `"event":"second"`) {
		t.Errorf("stdout = %q, want the second line", stdout)
	}
}

// unsealingStore hides AllocateAndInsertOriginated, so the SDK reports
// audit_chain_unavailable.
type unsealingStore struct{ AuditRepository }

func TestOutput_SelfReportsStayOffTheOutput(t *testing.T) {
	resetGlobals(t)
	registerTestCodes(t)
	store := memSQLiteStore(t, "audit_output_self")
	sink := &lineSink{}
	if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: unsealingStore{store},
		AuditStoreFailureStrategy: "raise", Output: sink.write}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	stderr := captureStderr(t, func() {
		if _, err := Emit(context.Background(), "USER_CREATED", Target("u")); err != nil {
			t.Fatalf("Emit: %v", err)
		}
	})
	if !strings.Contains(stderr, "audit_chain_unavailable") {
		t.Fatalf("stderr = %q, want audit_chain_unavailable", stderr)
	}
	for _, o := range sink.objects(t) {
		if o["event"] == "audit_chain_unavailable" {
			t.Errorf("self-report reached the output: %v", o)
		}
	}
}

// audit_chain_unavailable is logged once per init (spec §8.2), so a re-init
// onto another store that does not seal logs it again.
func TestOutput_ChainUnavailableIsLoggedOncePerInit(t *testing.T) {
	resetGlobals(t)
	registerTestCodes(t)
	for _, table := range []string{"audit_unsealed_a", "audit_unsealed_b"} {
		stderr := captureStderr(t, func() {
			store := unsealingStore{memSQLiteStore(t, table)}
			if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: store,
				AuditStoreFailureStrategy: "raise"}); err != nil {
				t.Fatalf("Init: %v", err)
			}
			for range 2 {
				if _, err := Emit(context.Background(), "USER_CREATED", Target("u")); err != nil {
					t.Fatalf("Emit: %v", err)
				}
			}
		})
		if n := strings.Count(stderr, `"audit_chain_unavailable"`); n != 1 {
			t.Fatalf("%s: audit_chain_unavailable logged %d times, want 1:\n%s", table, n, stderr)
		}
	}
}

// gatedUnsealingStore does not seal, and its first Insert waits for gate.
type gatedUnsealingStore struct {
	AuditRepository
	gate    chan struct{}
	waiting chan struct{}
	once    sync.Once
}

func (s *gatedUnsealingStore) Insert(ctx context.Context, row Row) error {
	s.once.Do(func() {
		close(s.waiting)
		<-s.gate
	})
	return s.AuditRepository.Insert(ctx, row)
}

// A row the previous queue stores on the old store after a re-init belongs
// to the old init: it must not use up, or make, the new init's
// audit_chain_unavailable.
func TestOutput_ChainUnavailableIsNotTakenByTheOldQueue(t *testing.T) {
	resetGlobals(t)
	registerTestCodes(t)
	a := &gatedUnsealingStore{AuditRepository: memSQLiteStore(t, "audit_unsealed_old"),
		gate: make(chan struct{}), waiting: make(chan struct{})}
	stderr := captureStderr(t, func() {
		initQueue(t, a, Config{})
		emitN(t, 2) // the first row holds the store, the second waits in the queue
		<-a.waiting
		initQueue(t, unsealingStore{memSQLiteStore(t, "audit_unsealed_new")}, Config{})
		close(a.gate)
		if !Flush(5 * time.Second) {
			t.Fatal("Flush timed out")
		}
		emitN(t, 2)
		if !Flush(5 * time.Second) {
			t.Fatal("Flush timed out")
		}
	})
	var stores []string
	for _, line := range strings.Split(stderr, "\n") {
		var o map[string]any
		if json.Unmarshal([]byte(line), &o) == nil && o["event"] == "audit_chain_unavailable" {
			stores = append(stores, fmt.Sprint(o["store"]))
		}
	}
	want := []string{"*fasten.gatedUnsealingStore", "fasten.unsealingStore"}
	if fmt.Sprint(stores) != fmt.Sprint(want) {
		t.Fatalf("audit_chain_unavailable stores = %v, want %v:\n%s", stores, want, stderr)
	}
}

// oldUnsealingStore is unsealingStore under another type name.
type oldUnsealingStore struct{ AuditRepository }

// A row bound to a store before a re-init, and written to it after, logs
// audit_chain_unavailable for the init that attached that store, even when
// it is the store's first row.
func TestOutput_ChainUnavailableForAStoreReplacedBeforeItsFirstRow(t *testing.T) {
	resetGlobals(t)
	registerTestCodes(t)
	switched := make(chan struct{})
	initErr := make(chan error, 1)
	stderr := captureStderr(t, func() {
		initQueue(t, oldUnsealingStore{memSQLiteStore(t, "audit_unsealed_first_old")}, Config{})
		testHookStoreSwitched = func() { close(switched) }
		testHookEnqueue = func() {
			// The emit holds the old store; Init switches to the new one.
			testHookEnqueue = nil
			go func() {
				initErr <- Init(Config{ServiceID: "svc", NodeID: "node",
					AuditStore:                unsealingStore{memSQLiteStore(t, "audit_unsealed_first_new")},
					AuditStoreFailureStrategy: "queue", DisableQueueJitter: true})
			}()
			<-switched
		}
		t.Cleanup(func() { testHookStoreSwitched, testHookEnqueue = nil, nil })
		emitN(t, 1)
		if err := <-initErr; err != nil {
			t.Fatalf("Init: %v", err)
		}
		testHookStoreSwitched = nil
		if !Flush(5 * time.Second) {
			t.Fatal("Flush timed out")
		}
		emitN(t, 1)
		if !Flush(5 * time.Second) {
			t.Fatal("Flush timed out")
		}
	})
	var stores []string
	for _, line := range strings.Split(stderr, "\n") {
		var o map[string]any
		if json.Unmarshal([]byte(line), &o) == nil && o["event"] == "audit_chain_unavailable" {
			stores = append(stores, fmt.Sprint(o["store"]))
		}
	}
	want := []string{"fasten.oldUnsealingStore", "fasten.unsealingStore"}
	if fmt.Sprint(stores) != fmt.Sprint(want) {
		t.Fatalf("audit_chain_unavailable stores = %v, want %v:\n%s", stores, want, stderr)
	}
}

func TestOutput_ConcurrentEmits(t *testing.T) {
	resetGlobals(t)
	registerTestCodes(t)
	store := fileSQLiteStore(t, filepath.Join(t.TempDir(), "audit.db"), "audit_output_conc")
	sink := &lineSink{}
	if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: store,
		AuditStoreFailureStrategy: "raise", Output: sink.write}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	const goroutines, each = 8, 25
	var wg sync.WaitGroup
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range each {
				if _, err := Emit(context.Background(), "USER_CREATED", Target("u")); err != nil {
					t.Errorf("Emit: %v", err)
				}
			}
		}()
	}
	wg.Wait()
	audit := 0
	for _, o := range sink.objects(t) {
		if o["shape"] == "audit" {
			audit++
		}
	}
	if audit != 2*goroutines*each {
		t.Errorf("audit lines = %d, want %d", audit, 2*goroutines*each)
	}
}
