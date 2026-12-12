package fasten

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// Cross-tenant isolation on reader endpoints (Go).
//
// Pins the enforcement contract: when NewReader(WithoutAuth(), WithTenantScope(fn)) is
// wired, every reader endpoint (/audit, /correlate, /search, /sys, /api,
// /topology) IGNORES any caller-supplied ?tenant_id= and scopes the
// result to the resolved tenant. Tenant B cannot see tenant A's rows via
// any known attack vector.

// initSharedStore returns the audit store and its file.
func initSharedStore(t *testing.T) (*SQLiteStore, string) {
	t.Helper()
	resetGlobals(t)
	registerTestCodes(t)
	// Two tenants writing to the same physical store — mirror a hosted
	// multi-tenant deployment where each tenant's process has its own
	// Engine.tenantID but all write into a shared audit table.
	path := filepath.Join(t.TempDir(), "audit.db")
	audit := fileSQLiteStore(t, path, "audit_shared")
	sysStore := newStreamStore(t, "sys_shared")
	apiStore := newStreamStore(t, "api_shared")

	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		rid := "req-" + tenant
		if err := Init(Config{ServiceID: "svc", NodeID: "node",
			TenantID: tenant, AuditStore: audit,
			APIStore: apiStore, SyslogStore: sysStore,
			AuditStoreFailureStrategy: "raise", SearchEnabled: true,
		}); err != nil {
			t.Fatalf("Init(%s): %v", tenant, err)
		}
		ctx := WithRequestID(context.Background(), rid)
		if _, err := Emit(ctx, "USER_CREATED",
			Target("u-"+tenant), Actor("op", "user"),
			WithDetail(map[string]any{"marker": "marker-" + tenant})); err != nil {
			t.Fatalf("Emit(%s): %v", tenant, err)
		}
		tr := GetTransport()
		tr.PushSyslog(SyslogRow{"event": "auth", "message": "marker-" + tenant,
			"tenant_id": tenant, "request_id": rid,
			"timestamp": "2026-08-22T10:00:00.000000Z"})
		tr.PushAPI(APIRow{"method": "GET", "path": "/" + tenant, "status": 200,
			"tenant_id": tenant, "request_id": rid,
			"timestamp": "2026-08-22T10:00:00.000000Z"})
	}
	// Final Init with no tenant so /audit/doctor + helpers that read the
	// Engine's own tenant don't stick on tenant-b.
	Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: audit,
		APIStore: apiStore, SyslogStore: sysStore,
		AuditStoreFailureStrategy: "raise", SearchEnabled: true})
	return audit, path
}

// ── baseline: no scope hook, behaviour unchanged ─────────────────────────

func TestTenantScope_NoHookKeepsCurrentBehaviour(t *testing.T) {
	initSharedStore(t)
	body, _ := getJSON(t, NewReader(WithoutAuth()), "/audit?limit=10")
	rows, _ := body["rows"].([]any)
	seen := map[string]bool{}
	for _, r := range rows {
		tid, _ := r.(map[string]any)["tenant_id"].(string)
		seen[tid] = true
	}
	if !seen["tenant-a"] || !seen["tenant-b"] {
		t.Fatalf("no-hook baseline must see both tenants; got %v", seen)
	}
}

// ── EnforceTenantIsolation requires WithTenantScope ──────────────────────

func TestTenantScope_EnforceWithoutHookPanics(t *testing.T) {
	resetGlobals(t)
	registerTestCodes(t)
	Init(Config{ServiceID: "svc", NodeID: "node"})
	defer func() {
		if recover() == nil {
			t.Fatal("EnforceTenantIsolation() with no WithTenantScope must panic")
		}
	}()
	NewReader(WithoutAuth(), EnforceTenantIsolation())
}

// ── with scope: audit endpoint filters ───────────────────────────────────

func TestTenantScope_AuditScopesToResolvedTenant(t *testing.T) {
	initSharedStore(t)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	body, _ := getJSON(t, h, "/audit?limit=10")
	rows, _ := body["rows"].([]any)
	if len(rows) == 0 {
		t.Fatal("scoped read must return tenant-a's rows")
	}
	for _, r := range rows {
		if r.(map[string]any)["tenant_id"] != "tenant-a" {
			t.Errorf("row tenant_id != tenant-a: %v", r)
		}
	}
}

func TestTenantScope_AuditIgnoresCallerTenantIDOverride(t *testing.T) {
	// Attack: A caller passes ?tenant_id=tenant-b hoping to read B's rows.
	initSharedStore(t)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	body, _ := getJSON(t, h, "/audit?tenant_id=tenant-b&limit=10")
	rows, _ := body["rows"].([]any)
	for _, r := range rows {
		if r.(map[string]any)["tenant_id"] != "tenant-a" {
			t.Errorf("?tenant_id=tenant-b must not override the resolved scope; got %v", r)
		}
	}
}

func TestTenantScope_401WhenScopeReturnsFalse(t *testing.T) {
	initSharedStore(t)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "", false }))
	code := status(t, h, "/audit?limit=10")
	if code != 401 {
		t.Errorf("scope returning ok=false must 401; got %d", code)
	}
}

// ── /correlate: X-Request-ID pivot attack blocked ────────────────────────

func TestTenantScope_CorrelateBlocksCrossTenantRequestID(t *testing.T) {
	initSharedStore(t)
	// Tenant B knows A's request_id and hits /correlate.
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-b", true }))
	body, _ := getJSON(t, h, "/correlate?request_id=req-tenant-a&limit=10")
	if audit, _ := body["audit"].([]any); len(audit) != 0 {
		t.Errorf("audit must be empty when scoped to a different tenant; got %v", audit)
	}
	for _, key := range []string{"api", "sys"} {
		if rows, _ := body[key].([]any); len(rows) != 0 {
			for _, r := range rows {
				if r.(map[string]any)["tenant_id"] != "tenant-b" {
					t.Errorf("%s leaked cross-tenant row: %v", key, r)
				}
			}
		}
	}
}

// ── /search: substring-across-tenants blocked ───────────────────────────

func TestTenantScope_SearchAuditBlocksCrossTenantSubstring(t *testing.T) {
	initSharedStore(t)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-b", true }))
	body, _ := getJSON(t, h,
		"/search?q=marker-tenant-a&since=2026-01-01T00:00:00Z&streams=audit")
	counts, _ := body["counts"].(map[string]any)
	if counts["audit"] != float64(0) {
		t.Errorf("cross-tenant audit substring must return 0; got %v", counts["audit"])
	}
}

func TestTenantScope_SearchSysBlocksCrossTenantSubstring(t *testing.T) {
	initSharedStore(t)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-b", true }))
	body, _ := getJSON(t, h,
		"/search?q=marker-tenant-a&since=2026-01-01T00:00:00Z&streams=sys")
	counts, _ := body["counts"].(map[string]any)
	if counts["sys"] != float64(0) {
		t.Errorf("cross-tenant sys substring must return 0; got %v", counts["sys"])
	}
}

// ── /sys and /api: post-filter blocks cross-tenant rows ──────────────────

func TestTenantScope_SysPostFilters(t *testing.T) {
	initSharedStore(t)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	body, _ := getJSON(t, h, "/sys?limit=10")
	for _, r := range body["rows"].([]any) {
		if r.(map[string]any)["tenant_id"] != "tenant-a" {
			t.Errorf("/sys leaked cross-tenant row: %v", r)
		}
	}
}

func TestTenantScope_APIPostFilters(t *testing.T) {
	initSharedStore(t)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	body, _ := getJSON(t, h, "/api?limit=10")
	for _, r := range body["rows"].([]any) {
		if r.(map[string]any)["tenant_id"] != "tenant-a" {
			t.Errorf("/api leaked cross-tenant row: %v", r)
		}
	}
}

// ── /topology: fleet enumeration blocked ────────────────────────────────

func TestTenantScope_TopologyPostFilters(t *testing.T) {
	initSharedStore(t)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	body, _ := getJSON(t, h, "/topology")
	for _, s := range body["sources"].([]any) {
		if s.(map[string]any)["tenant_id"] != "tenant-a" {
			t.Errorf("/topology leaked cross-tenant source: %v", s)
		}
	}
}

// Silence unused-import for strings when Go elides.
var _ = strings.ToLower

// ── /audit/doctor ────────────────────────────────────────────────────────

func TestTenantScope_DoctorCountsOnlyTheCallersRows(t *testing.T) {
	audit, _ := initSharedStore(t)
	Init(Config{ServiceID: "svc", NodeID: "node", TenantID: "tenant-b",
		AuditStore: audit, AuditStoreFailureStrategy: "raise"})

	body, _ := getJSON(t, NewReader(WithoutAuth()), "/audit/doctor")
	if rows := body["store"].(map[string]any)["rows"]; rows != float64(2) {
		t.Errorf("unscoped doctor must count every row; got %v", rows)
	}
	if tid := body["init"].(map[string]any)["tenant_id"]; tid != "tenant-b" {
		t.Errorf("unscoped doctor must report the host tenant_id; got %v", tid)
	}

	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	body, _ = getJSON(t, h, "/audit/doctor")
	if rows := body["store"].(map[string]any)["rows"]; rows != float64(1) {
		t.Errorf("scoped doctor must count only tenant-a's rows; got %v", rows)
	}
	if tid := body["init"].(map[string]any)["tenant_id"]; tid != nil {
		t.Errorf("scoped doctor must not report the host tenant_id; got %v", tid)
	}
	if chain := body["chain"].(map[string]any); chain["verified"] != true || chain["reason"] != "" {
		t.Errorf("scoped doctor must report a clean chain as clean; got %v", chain)
	}
}

func TestTenantScope_DoctorHidesTheBrokenRowFromAScopedCaller(t *testing.T) {
	_, path := initSharedStore(t)
	id := sqliteExec(t, path, `SELECT id FROM audit_shared WHERE tenant_id = 'tenant-b'`)[0][0].(string)
	sqliteExec(t, path, `UPDATE audit_shared SET hash = 'x' WHERE id = ?`, id)

	body, _ := getJSON(t, NewReader(WithoutAuth()), "/audit/doctor")
	chain := body["chain"].(map[string]any)
	if reason, _ := chain["reason"].(string); !strings.Contains(reason, id) {
		t.Fatalf("unscoped doctor must name the broken row; got %v", chain)
	}

	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	body, _ = getJSON(t, h, "/audit/doctor")
	chain = body["chain"].(map[string]any)
	if chain["verified"] != false || chain["breaks"] != float64(1) {
		t.Errorf("scoped doctor must still report the break; got %v", chain)
	}
	if reason, _ := chain["reason"].(string); strings.Contains(reason, id) {
		t.Errorf("scoped doctor must not name tenant-b's row; got %q", reason)
	}
	if chain["first_break_at"] != nil {
		t.Errorf("scoped doctor must not report first_break_at; got %v", chain["first_break_at"])
	}
}

// A scoped read filters on the tenant_id column before its limit, so the
// newest rows of another tenant do not crowd the caller's out, and the
// totals count the caller's rows only.
func TestTenantScope_StreamReadsFilterBeforeTheLimit(t *testing.T) {
	initSharedStore(t)
	tr := GetTransport()
	for i := 0; i < 3; i++ {
		tr.PushSyslog(SyslogRow{"event": "auth", "tenant_id": "tenant-b", "request_id": "req-tenant-a",
			"timestamp": "2026-08-22T11:00:00.000000Z"})
		tr.PushAPI(APIRow{"method": "GET", "path": "/b", "status": 200, "tenant_id": "tenant-b",
			"request_id": "req-tenant-a", "timestamp": "2026-08-22T11:00:00.000000Z"})
	}
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	for _, path := range []string{"/api?limit=1", "/sys?limit=1"} {
		body, code := getJSON(t, h, path)
		rows, _ := body["rows"].([]any)
		if code != http.StatusOK || len(rows) != 1 || rows[0].(map[string]any)["tenant_id"] != "tenant-a" {
			t.Fatalf("%s: %d %v", path, code, body)
		}
	}
	body, _ := getJSON(t, h, "/correlate?request_id=req-tenant-a&limit=1")
	totals := body["totals"].(map[string]any)
	if totals["api"] != float64(1) || totals["sys"] != float64(1) {
		t.Fatalf("totals %v", totals)
	}
	for _, s := range []string{"api", "sys"} {
		rows := body[s].([]any)
		if len(rows) != 1 || rows[0].(map[string]any)["tenant_id"] != "tenant-a" {
			t.Fatalf("%s: %v", s, body[s])
		}
	}
}

// looseRepo is a stream store of the app's own that ignores tenant_id.
type looseRepo struct{ StreamRepository }

func withoutTenant(eq map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range eq {
		if k != "tenant_id" {
			out[k] = v
		}
	}
	return out
}

func (l looseRepo) Query(limit int, eq map[string]string, since, until string) ([]map[string]any, error) {
	return l.StreamRepository.Query(limit, withoutTenant(eq), since, until)
}

func (l looseRepo) CountMatching(eq map[string]string, since, until string) (int, error) {
	return l.StreamRepository.CountMatching(withoutTenant(eq), since, until)
}

// pushShared pushes a api and sys rows of tenant-a, then b of tenant-b,
// all with request_id shared.
func pushShared(tr *Transport, a, b int) {
	for _, p := range []struct {
		tenant string
		n      int
	}{{"tenant-a", a}, {"tenant-b", b}} {
		for i := 0; i < p.n; i++ {
			tr.PushSyslog(SyslogRow{"event": "e", "tenant_id": p.tenant, "request_id": "shared"})
			tr.PushAPI(APIRow{"method": "GET", "path": "/", "tenant_id": p.tenant, "request_id": "shared"})
		}
	}
}

func correlateCounts(t *testing.T, h http.Handler, limit int) (counts, totals map[string]any) {
	t.Helper()
	body, code := getJSON(t, h, "/correlate?request_id=shared&limit="+strconv.Itoa(limit))
	if code != http.StatusOK {
		t.Fatalf("limit %d: %d %v", limit, code, body)
	}
	return body["counts"].(map[string]any), body["totals"].(map[string]any)
}

// A store of the app's own may count every tenant's rows, so under a scope
// the /correlate api and sys totals are null, as is their truncated; the
// rows stay scoped. Unscoped totals are the store's counts.
func TestTenantScope_CorrelateTotalsFromAnAppStoreAreNull(t *testing.T) {
	resetGlobals(t)
	must(t, Init(Config{ServiceID: "svc", NodeID: "node",
		APIStore:    looseRepo{newStreamStore(t, "api_loose")},
		SyslogStore: looseRepo{newStreamStore(t, "sys_loose")}}))
	pushShared(GetTransport(), 2, 3)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	for _, c := range []struct{ limit, kept int }{{1, 0}, {4, 1}, {10, 2}} {
		body, code := getJSON(t, h, "/correlate?request_id=shared&limit="+strconv.Itoa(c.limit))
		if code != http.StatusOK {
			t.Fatalf("limit %d: %d %v", c.limit, code, body)
		}
		counts, totals, truncated := body["counts"].(map[string]any), body["totals"].(map[string]any), body["truncated"].(map[string]any)
		for _, s := range []string{"api", "sys"} {
			if counts[s] != float64(c.kept) || totals[s] != nil || truncated[s] != nil {
				t.Errorf("limit %d %s: counts %v totals %v truncated %v", c.limit, s, counts, totals, truncated)
			}
		}
	}
	if _, totals := correlateCounts(t, NewReader(WithoutAuth()), 1); totals["api"] != float64(5) {
		t.Errorf("unscoped totals %v", totals)
	}
}

// fasten's own stores count by tenant, so the scoped totals are exact even
// when another tenant is named fasten.no-such-tenant.
func TestTenantScope_CorrelateTotalsFromFastenStoresAreExact(t *testing.T) {
	resetGlobals(t)
	must(t, Init(Config{ServiceID: "svc", NodeID: "node",
		APIStore:    newStreamStore(t, "api_exact"),
		SyslogStore: newStreamStore(t, "sys_exact")}))
	tr := GetTransport()
	tr.PushSyslog(SyslogRow{"event": "e", "tenant_id": "fasten.no-such-tenant", "request_id": "shared"})
	tr.PushAPI(APIRow{"method": "GET", "path": "/", "tenant_id": "fasten.no-such-tenant", "request_id": "shared"})
	pushShared(tr, 2, 3)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	counts, totals := correlateCounts(t, h, 1)
	for _, s := range []string{"api", "sys"} {
		if counts[s] != float64(1) || totals[s] != float64(2) {
			t.Errorf("%s: counts %v totals %v", s, counts, totals)
		}
	}
}

// With no store, the ring applies the tenant filter, so the scoped totals
// count the caller's rows past the limit.
func TestTenantScope_RingOnlyCorrelateTotalsCountTheCallersRows(t *testing.T) {
	resetGlobals(t)
	must(t, Init(Config{ServiceID: "svc", NodeID: "node"}))
	pushShared(GetTransport(), 2, 3)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	counts, totals := correlateCounts(t, h, 1)
	for _, s := range []string{"api", "sys"} {
		if counts[s] != float64(1) || totals[s] != float64(2) {
			t.Errorf("%s: counts %v totals %v", s, counts, totals)
		}
	}
}

// looseAudit is an audit store of the app's own that ignores TenantID.
type looseAudit struct{ *SQLiteStore }

func (l looseAudit) Query(ctx context.Context, f Filter) ([]Row, error) {
	f.TenantID = ""
	return l.SQLiteStore.Query(ctx, f)
}

func (l looseAudit) CountFiltered(ctx context.Context, f Filter) (int, error) {
	f.TenantID = ""
	return l.SQLiteStore.CountFiltered(ctx, f)
}

func (l looseAudit) Search(ctx context.Context, q, since, until, _ string, limit int) ([]Row, error) {
	return l.SQLiteStore.Search(ctx, q, since, until, "", limit)
}

// initAuditShared stores 2 audit rows of tenant-a, then 3 of tenant-b, all
// with request_id shared, in store.
func initAuditShared(t *testing.T, store AuditRepository) {
	t.Helper()
	initAuditTenants(t, store, 2, 3)
}

// initAuditTenants stores na audit rows of tenant-a, then nb newer ones of
// tenant-b, all with request_id shared and detail note shared, in store.
func initAuditTenants(t *testing.T, store AuditRepository, na, nb int) {
	t.Helper()
	resetGlobals(t)
	registerTestCodes(t)
	for _, p := range []struct {
		tenant string
		n      int
	}{{"tenant-a", na}, {"tenant-b", nb}} {
		must(t, Init(Config{ServiceID: "svc", NodeID: "node", TenantID: p.tenant,
			AuditStore: store, AuditStoreFailureStrategy: "raise"}))
		for i := 0; i < p.n; i++ {
			if _, err := Emit(WithRequestID(context.Background(), "shared"), "USER_CREATED",
				Target("u"), Actor("op", "user"), WithDetail(map[string]any{"note": "shared"})); err != nil {
				t.Fatal(err)
			}
		}
	}
	must(t, Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: store,
		AuditStoreFailureStrategy: "raise", SearchEnabled: true}))
}

// walkAudit follows /audit next_after from the first page until it is null
// and returns every row's seq, failing on any page that names tenant-b.
func walkAudit(t *testing.T, h http.Handler, limit int) []int64 {
	t.Helper()
	var seqs []int64
	path := "/audit?request_id=shared&limit=" + strconv.Itoa(limit)
	for page := 0; page < 100; page++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if strings.Contains(rec.Body.String(), "tenant-b") {
			t.Fatalf("limit %d page %d names tenant-b: %s", limit, page, rec.Body)
		}
		var body struct {
			Rows []struct {
				Seq int64 `json:"monotonic_seq"`
			} `json:"rows"`
			Total     *int   `json:"total"`
			NextAfter *int64 `json:"next_after"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v: %s", err, rec.Body)
		}
		if body.Total != nil {
			t.Errorf("limit %d page %d total %d, want null", limit, page, *body.Total)
		}
		for _, r := range body.Rows {
			seqs = append(seqs, r.Seq)
		}
		if body.NextAfter == nil {
			return seqs
		}
		path = "/audit?request_id=shared&limit=" + strconv.Itoa(limit) + "&after=" + strconv.FormatInt(*body.NextAfter, 10)
	}
	t.Fatalf("limit %d: next_after never null", limit)
	return nil
}

// A store of the app's own that ignores TenantID hands back pages of other
// tenants' rows; the scoped reader drops them but keeps the cursor, so a
// caller walking next_after gets each of its rows once, through empty pages.
func TestTenantScope_AuditCursorWalksPastOtherTenantsPages(t *testing.T) {
	initAuditTenants(t, looseAudit{fileSQLiteStore(t, filepath.Join(t.TempDir(), "a.db"), "audit_walk")}, 3, 10)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	for _, limit := range []int{1, 2, 5, 20} {
		seqs := walkAudit(t, h, limit)
		seen := map[int64]bool{}
		for _, s := range seqs {
			seen[s] = true
		}
		if len(seqs) != 3 || len(seen) != 3 {
			t.Errorf("limit %d: rows %v, want tenant-a's 3 once each", limit, seqs)
		}
	}
}

// auditTotals reads /audit, /correlate and /audit/doctor for request_id
// shared: the audit rows each returned, their tenants, and the totals.
func auditTotals(t *testing.T, h http.Handler) (rows map[string]int, tenants map[string]bool, totals map[string]any) {
	t.Helper()
	rows, tenants, totals = map[string]int{}, map[string]bool{}, map[string]any{}
	body, _ := getJSON(t, h, "/audit?request_id=shared&limit=10")
	list, _ := body["rows"].([]any)
	rows["audit"], totals["audit"] = len(list), body["total"]
	for _, r := range list {
		tid, _ := r.(map[string]any)["tenant_id"].(string)
		tenants[tid] = true
	}
	if len(list) > 0 && body["next_after"] != list[len(list)-1].(map[string]any)["monotonic_seq"] {
		t.Errorf("next_after %v is not the last row's seq", body["next_after"])
	}
	body, _ = getJSON(t, h, "/correlate?request_id=shared&limit=1")
	list, _ = body["audit"].([]any)
	rows["correlate"] = len(list)
	totals["correlate"] = body["totals"].(map[string]any)["audit"]
	totals["truncated"] = body["truncated"].(map[string]any)["audit"]
	for _, r := range list {
		tid, _ := r.(map[string]any)["tenant_id"].(string)
		tenants[tid] = true
	}
	body, _ = getJSON(t, h, "/audit/doctor")
	totals["doctor"] = body["store"].(map[string]any)["rows"]
	return rows, tenants, totals
}

// An audit store of the app's own may count every tenant's rows, so under a
// scope its rows are scoped here and the /audit, /correlate and doctor
// totals are null. Unscoped totals are the store's counts.
func TestTenantScope_AuditTotalsFromAnAppStoreAreNull(t *testing.T) {
	initAuditShared(t, looseAudit{fileSQLiteStore(t, filepath.Join(t.TempDir(), "a.db"), "audit_loose")})
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	rows, tenants, totals := auditTotals(t, h)
	if rows["audit"] != 2 || len(tenants) != 1 || !tenants["tenant-a"] {
		t.Errorf("scoped rows %v tenants %v", rows, tenants)
	}
	for k, v := range totals {
		if v != nil {
			t.Errorf("scoped %s %v, want null", k, v)
		}
	}
	_, _, totals = auditTotals(t, NewReader(WithoutAuth()))
	if totals["audit"] != float64(5) || totals["correlate"] != float64(5) || totals["doctor"] != float64(5) {
		t.Errorf("unscoped totals %v", totals)
	}
}

// fasten's own audit stores count by tenant, so the scoped totals are
// exact.
func TestTenantScope_AuditTotalsFromFastenStoresAreExact(t *testing.T) {
	initAuditShared(t, fileSQLiteStore(t, filepath.Join(t.TempDir(), "a.db"), "audit_exact"))
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	rows, tenants, totals := auditTotals(t, h)
	if rows["audit"] != 2 || rows["correlate"] != 1 || len(tenants) != 1 || !tenants["tenant-a"] {
		t.Errorf("scoped rows %v tenants %v", rows, tenants)
	}
	want := map[string]any{"audit": float64(2), "correlate": float64(2), "truncated": true, "doctor": float64(2)}
	for k, v := range want {
		if totals[k] != v {
			t.Errorf("scoped %s %v, want %v", k, totals[k], v)
		}
	}
}

// A store of the app's own whose Search and Query ignore TenantID still
// gives a scoped caller only its own audit rows on /search and /correlate.
func TestTenantScope_SearchAndCorrelateFromALooseStoreAreScoped(t *testing.T) {
	initAuditTenants(t, looseAudit{fileSQLiteStore(t, filepath.Join(t.TempDir(), "a.db"), "audit_search")}, 3, 10)
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	for _, limit := range []int{1, 2, 5, 20} {
		n := strconv.Itoa(limit)
		for _, path := range []string{
			"/search?q=shared&since=2000-01-01T00:00:00Z&streams=audit&limit=" + n,
			"/correlate?request_id=shared&limit=" + n,
		} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "tenant-b") {
				t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
			}
		}
		search, _ := getJSON(t, h, "/search?q=shared&since=2000-01-01T00:00:00Z&streams=audit&limit="+n)
		corr, _ := getJSON(t, h, "/correlate?request_id=shared&limit="+n)
		matches, _ := search["matches"].([]any)
		audit, _ := corr["audit"].([]any)
		if got := search["counts"].(map[string]any)["audit"]; got != float64(len(matches)) {
			t.Errorf("limit %d: search counts.audit %v, matches %d", limit, got, len(matches))
		}
		if corr["totals"].(map[string]any)["audit"] != nil || corr["truncated"].(map[string]any)["audit"] != nil {
			t.Errorf("limit %d: correlate totals %v truncated %v", limit, corr["totals"], corr["truncated"])
		}
		if limit == 20 && (len(matches) != 3 || len(audit) != 3) {
			t.Errorf("limit 20: search %d correlate %d rows, want 3 each", len(matches), len(audit))
		}
	}
}

// Before a stream table's tenant upgrade, a tenant-scoped /api, /sys or
// /correlate answers 503 naming the table and saying to run it, and logs
// reader_tenant_upgrade_pending with the same text; an unscoped read is
// served.
func TestTenantScope_StreamReadsBeforeTheTenantUpgradeAre503(t *testing.T) {
	resetGlobals(t)
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	must(t, err)
	for _, table := range []string{"api_old", "sys_old"} {
		_, err = db.Exec(`CREATE TABLE ` + table + ` (seq INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT,
			timestamp TEXT, level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER,
			payload TEXT NOT NULL)`)
		must(t, err)
	}
	must(t, db.Close())
	must(t, Init(Config{ServiceID: "svc", NodeID: "node",
		APIStore: fileStreamStore(t, path, "api_old"), SyslogStore: fileStreamStore(t, path, "sys_old")}))
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	for _, p := range []string{"/api", "/sys", "/correlate?request_id=r1"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		body := rec.Body.String()
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(body, "run the tenant upgrade") || !strings.Contains(body, "_old") {
			t.Errorf("%s: %d %q", p, rec.Code, body)
		}
	}
	if _, code := getJSON(t, NewReader(WithoutAuth()), "/api"); code != http.StatusOK {
		t.Errorf("unscoped /api: %d", code)
	}
	logged, err := GetTransport().QuerySyslog(50, StreamQuery{Event: "reader_tenant_upgrade_pending"})
	must(t, err)
	if len(logged) != 3 || !strings.Contains(logged[0]["error"].(string), "run the tenant upgrade") {
		t.Errorf("sys lines: %v", logged)
	}
}

// lookalikeStore is an app's stream repository whose reads fail with text
// that reads like the tenant upgrade refusal.
type lookalikeStore struct{}

var errLookalike = errors.New("password=hunter2: run the tenant upgrade")

func (lookalikeStore) Insert(map[string]any) error { return nil }
func (lookalikeStore) Query(int, map[string]string, string, string) ([]map[string]any, error) {
	return nil, errLookalike
}
func (lookalikeStore) CountMatching(map[string]string, string, string) (int, error) {
	return 0, errLookalike
}
func (lookalikeStore) Count() (int, error)                                          { return 0, nil }
func (lookalikeStore) Purge(string) (int64, error)                                  { return 0, nil }
func (lookalikeStore) Search(string, string, string, int) ([]map[string]any, error) { return nil, nil }
func (lookalikeStore) NoteWriteFailure()                                            {}
func (lookalikeStore) Degraded() bool                                               { return false }

// Only a fasten store's TenantUpgradePendingError is a 503: another error
// whose text reads like it is a 500 with the fixed body, and its text is
// in neither the body nor a sys line.
func TestTenantScope_OnlyTheStoreRefusalIs503(t *testing.T) {
	resetGlobals(t)
	must(t, Init(Config{ServiceID: "svc", NodeID: "node", APIStore: lookalikeStore{}}))
	h := NewReader(WithoutAuth(), WithTenantScope(func(*http.Request) (string, bool) { return "tenant-a", true }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api", nil))
	if body := rec.Body.String(); rec.Code != http.StatusInternalServerError || strings.Contains(body, "hunter2") {
		t.Errorf("/api: %d %q", rec.Code, body)
	}
	logged, err := GetTransport().QuerySyslog(50, StreamQuery{})
	must(t, err)
	for _, row := range logged {
		if row["event"] == "reader_tenant_upgrade_pending" || strings.Contains(fmt.Sprint(row), "hunter2") {
			t.Errorf("sys line: %v", row)
		}
	}
}
