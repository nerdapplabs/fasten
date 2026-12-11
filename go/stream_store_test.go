package fasten

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// Opt-in persistence for the api/sys streams. When a StreamStore is
// attached the ring stays the hot write path and the store is a write-through
// sink; reads come from the store (durable history) and the completeness flag
// flips ring -> store. With no store, behaviour is unchanged (ring-only).

func newStreamStore(t *testing.T, table string) *StreamStore {
	t.Helper()
	return fileStreamStore(t, ":memory:", table)
}

func TestStreamStore_RoundtripAndFilter(t *testing.T) {
	s := newStreamStore(t, "api_log")
	must(t, s.Insert(map[string]any{"method": "POST", "path": "/v1/checkout", "status": 502, "request_id": "r-A"}))
	must(t, s.Insert(map[string]any{"method": "GET", "path": "/v1/health", "status": 200, "request_id": "r-B"}))

	all, err := s.Query(100, nil, "", "")
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	// newest-first
	if got := []string{all[0]["request_id"].(string), all[1]["request_id"].(string)}; got[0] != "r-B" || got[1] != "r-A" {
		t.Fatalf("order: got %v, want [r-B r-A]", got)
	}
	// request_id filter
	one, _ := s.Query(100, map[string]string{"request_id": "r-A"}, "", "")
	if len(one) != 1 || one[0]["path"] != "/v1/checkout" {
		t.Fatalf("request_id filter: got %v", one)
	}
	// method/path are exact-match, as in the ring.
	if got, _ := s.Query(100, map[string]string{"method": "POST"}, "", ""); len(got) != 1 {
		t.Errorf("method=POST exact: got %d, want 1", len(got))
	}
	if got, _ := s.Query(100, map[string]string{"method": "post"}, "", ""); len(got) != 0 {
		t.Errorf("method=post must not case-fold: got %d, want 0", len(got))
	}
	if got, _ := s.Query(100, map[string]string{"path": "/v1/checkout"}, "", ""); len(got) != 1 {
		t.Errorf("path exact: got %d, want 1", len(got))
	}
	if got, _ := s.Query(100, map[string]string{"path": "checkout"}, "", ""); len(got) != 0 {
		t.Errorf("path must not substring-match: got %d, want 0", len(got))
	}
}

func TestStreamStore_SurvivesBeyondRingCapacity(t *testing.T) {
	s := newStreamStore(t, "syslog")
	for i := 0; i < 5000; i++ {
		must(t, s.Insert(map[string]any{"level": "info", "event": fmt.Sprintf("e%d", i), "request_id": fmt.Sprintf("r-%d", i)}))
	}
	if n, _ := s.Count(); n != 5000 {
		t.Fatalf("count: got %d, want 5000", n)
	}
	// a request_id from long before a 2000-row ring would still hold
	old, _ := s.Query(100, map[string]string{"request_id": "r-0"}, "", "")
	if len(old) != 1 {
		t.Fatalf("old request_id: got %d rows, want 1", len(old))
	}
}

func TestStreamStore_APIPersistedReportsStoreAndServesFromStore(t *testing.T) {
	resetGlobals(t)
	store := newStreamStore(t, "api_log")
	if err := Init(Config{ServiceID: "svc", NodeID: "node", APIStore: store}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if got := Default.streamSource("api"); got != "store" {
		t.Fatalf("api source: got %q, want store", got)
	}
	GetTransport().PushAPI(APIRow{"method": "POST", "path": "/v1/checkout", "status": 502, "request_id": "r-1"})

	body, comp := getCompleteness(t, NewReader(WithoutAuth()), "/api?request_id=r-1")
	if comp["api"] != "store" {
		t.Errorf("completeness flipped? got %v", comp)
	}
	rows, _ := body["rows"].([]any)
	if len(rows) != 1 {
		t.Fatalf("served from store: got %d rows, want 1", len(rows))
	}
}

func TestStreamStore_SysPersistedDepthBeyondRing(t *testing.T) {
	resetGlobals(t)
	store := newStreamStore(t, "syslog")
	if err := Init(Config{ServiceID: "svc", NodeID: "node", SyslogStore: store}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	tr := GetTransport()
	for i := 0; i < 3000; i++ { // > default ring maxlen (2000)
		tr.PushSyslog(SyslogRow{"level": "error", "event": "db.timeout", "request_id": fmt.Sprintf("r-%d", i)})
	}
	body, comp := getCompleteness(t, NewReader(WithoutAuth()), "/sys?request_id=r-0")
	if comp["sys"] != "store" {
		t.Errorf("sys source: got %v, want store", comp)
	}
	if rows, _ := body["rows"].([]any); len(rows) != 1 {
		t.Fatalf("survived ring churn: got %d rows, want 1", len(rows))
	}
}

func TestStreamStore_UnpersistedStaysRing(t *testing.T) {
	resetGlobals(t)
	if err := Init(Config{ServiceID: "svc", NodeID: "node"}); err != nil { // audit only
		t.Fatalf("Init: %v", err)
	}
	GetTransport().PushAPI(APIRow{"method": "GET", "path": "/x", "request_id": "r-9"})
	body, comp := getCompleteness(t, NewReader(WithoutAuth()), "/api")
	if comp["api"] != "ring" {
		t.Errorf("unpersisted api: got %v, want ring", comp)
	}
	if rows, _ := body["rows"].([]any); len(rows) != 1 {
		t.Fatalf("served from ring: got %d rows, want 1", len(rows))
	}
}

func TestStreamStore_WriteThroughKeepsRingAndStoreInSync(t *testing.T) {
	resetGlobals(t)
	store := newStreamStore(t, "api_log")
	if err := Init(Config{ServiceID: "svc", NodeID: "node", APIStore: store}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	tr := GetTransport()
	tr.PushAPI(APIRow{"method": "GET", "path": "/y", "request_id": "r-7"})

	if n, _ := store.Count(); n != 1 {
		t.Errorf("store write-through: got %d, want 1", n)
	}
	if tr.API.Len() != 1 {
		t.Errorf("ring hot-path: got %d, want 1", tr.API.Len())
	}
}

// roundtrip sanity for the JSON shape returned by the reader
func TestStreamStore_StoredRowMatchesPushed(t *testing.T) {
	s := newStreamStore(t, "api_log")
	in := map[string]any{"method": "PUT", "path": "/v1/x", "status": 204, "request_id": "r-z", "extra": "kept"}
	must(t, s.Insert(in))
	out, _ := s.Query(1, nil, "", "")
	b1, _ := json.Marshal(in)
	b2, _ := json.Marshal(out[0])
	// status round-trips through JSON as float64; compare via re-marshal of normalised maps
	var m1, m2 map[string]any
	_ = json.Unmarshal(b1, &m1)
	_ = json.Unmarshal(b2, &m2)
	if fmt.Sprint(m1) != fmt.Sprint(m2) {
		t.Fatalf("row not byte-stable: in=%v out=%v", m1, m2)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestPersistFailureDegradesCompletenessFlag(t *testing.T) {
	// Reads for a store-backed stream come only from the store, so a row
	// that failed to persist is missing. The flag degrades to
	// "store-degraded" and stays there after the sink recovers.
	resetGlobals(t)
	apiPath := filepath.Join(t.TempDir(), "api.db")
	apiStore := fileStreamStore(t, apiPath, "api_log")
	// A real audit store on its own DB, so "audit unaffected" below checks
	// a store-backed audit stream.
	auditStore := memSQLiteStore(t, "audit_degrade_test")
	if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: auditStore, APIStore: apiStore}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	tr := GetTransport()

	body, _ := getJSON(t, NewReader(WithoutAuth()), "/api")
	if comp, _ := body["completeness"].(map[string]any); comp["api"] != "store" {
		t.Fatalf("healthy sink: completeness=%v, want store", comp["api"])
	}

	// The sink fails from here on: every Insert errors.
	sqliteExec(t, apiPath, "CREATE TRIGGER fail_all BEFORE INSERT ON api_log BEGIN SELECT RAISE(ABORT, 'sink down'); END")
	tr.PushAPI(APIRow{"method": "GET", "path": "/lost", "request_id": "r1"}) // must not panic

	if !apiStore.Degraded() || apiStore.WriteFailures() != 1 {
		t.Fatalf("degraded=%v failures=%d, want true/1", apiStore.Degraded(), apiStore.WriteFailures())
	}
	// The /correlate response shape is covered elsewhere.
	if got := Default.streamSource("api"); got != "store-degraded" {
		t.Fatalf("streamSource(api)=%q, want store-degraded", got)
	}
	if got := Default.streamSource("audit"); got != "store" {
		t.Fatalf("streamSource(audit)=%q, want store (audit unaffected)", got)
	}
}

// A sqlite DSN with a host but no path gives a fixed error that quotes
// none of it.
func TestParseStreamDSN_ErrorQuotesNoPartOfTheDSN(t *testing.T) {
	for _, dsn := range []string{"sqlite://app:s3cret", "sqlite://app:pa%ss@host"} {
		_, err := parseStreamDSN(dsn, "t")
		if err == nil {
			t.Fatalf("%q: want an error", dsn)
		}
		if msg := err.Error(); strings.Contains(msg, "s3cret") || strings.Contains(msg, "pa%ss") || !strings.Contains(msg, "no path") {
			t.Errorf("%q: error %q", dsn, msg)
		}
	}
}

// A sys store's table has no method, path or status, and a filter on one
// is an error, as for any key that is not one of the stream's columns.
func TestStreamStore_SysTableHasNoAPIColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	s := fileStreamStore(t, path, "syslog")
	must(t, s.Insert(map[string]any{"event": "e", "method": "GET", "status": 200, "request_id": "r"}))
	rows := sqliteExec(t, path, "SELECT name FROM pragma_table_info('syslog')")
	var cols []string
	for _, r := range rows {
		cols = append(cols, fmt.Sprint(r[0]))
	}
	if want := "seq,request_id,timestamp,level,service_id,event,tenant_id,payload"; strings.Join(cols, ",") != want {
		t.Fatalf("columns %v, want %s", cols, want)
	}
	got, err := s.Query(10, nil, "", "")
	must(t, err)
	if len(got) != 1 || got[0]["method"] != "GET" {
		t.Fatalf("rows %v", got)
	}
	for _, k := range []string{"status", "method", "timestamp", "nope"} {
		if _, err := s.Query(10, map[string]string{k: "404"}, "", ""); err == nil || !strings.Contains(err.Error(), "no "+k+" column") {
			t.Errorf("Query on %s: %v", k, err)
		}
		if _, err := s.CountMatching(map[string]string{k: "404"}, "", ""); err == nil {
			t.Errorf("CountMatching on %s: no error", k)
		}
	}
	if n, err := s.CountMatching(map[string]string{"status": ""}, "", ""); err != nil || n != 1 {
		t.Errorf("an empty value is no filter: %d, %v", n, err)
	}
}

// UpgradeTenantColumn fills tenant_id on a table created before it, so a
// tenant-scoped read finds the older rows.
func TestStreamStore_UpgradeTenantColumnFillsAnOldTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	must(t, err)
	_, err = db.Exec(`CREATE TABLE api_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT, timestamp TEXT,
		level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL);
		INSERT INTO api_log (payload) VALUES ('{"tenant_id": "t1"}');`)
	must(t, err)
	must(t, db.Close())
	s := fileStreamStore(t, path, "api_log")
	t1 := map[string]string{"tenant_id": "t1"}
	var pending *TenantUpgradePendingError
	if _, err := s.CountMatching(t1, "", ""); !errors.As(err, &pending) || pending.Table != "api_log" {
		t.Fatalf("before the upgrade: %v; want a TenantUpgradePendingError for api_log", err)
	}
	if _, err := s.Query(10, t1, "", ""); !errors.As(err, &pending) {
		t.Fatalf("a query before the upgrade: %v; want a TenantUpgradePendingError", err)
	}
	got, err := UpgradeTenantColumn("sqlite:///"+path, "", StreamAPI)
	must(t, err)
	if want := (TenantUpgrade{Filled: 1, IndexBuilt: true}); got != want {
		t.Fatalf("UpgradeTenantColumn() = %+v, want %+v", got, want)
	}
	if _, err := UpgradeTenantColumn(path, "syslog", StreamSys); err == nil || !strings.Contains(err.Error(), "table syslog does not exist") {
		t.Fatalf("a missing table: %v", err)
	}
	if n, err := s.CountMatching(t1, "", ""); err != nil || n != 1 {
		t.Fatalf("after the upgrade: %d, %v; want 1", n, err)
	}
}
