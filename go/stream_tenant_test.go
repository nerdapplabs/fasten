package fasten

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Spec persistent-streams §2.1: the configured tenant goes on every sys and
// api row, on the line and in the ring, over a tenant_id the row carries.
func TestStreamRowsCarryTheConfiguredTenant(t *testing.T) {
	resetGlobals(t)
	sink := &lineSink{}
	if err := Init(Config{ServiceID: "svc", NodeID: "node", TenantID: "t-a", Output: sink.write}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	ctx := context.Background()
	LogInfo(ctx, "worker.tick", "tenant_id", "t-other")
	slog.New(NewSlogHandler(slog.NewTextHandler(io.Discard, nil))).Info("slog.tick")
	APILogger()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))

	for _, l := range sink.objects(t) {
		if l["shape"] == "sys" && l["tenant_id"] != "t-a" {
			t.Errorf("sys line tenant_id = %v, want t-a: %v", l["tenant_id"], l)
		}
	}
	x := Default.xport.Load()
	sys, _ := x.QuerySyslog(10, StreamQuery{TenantID: "t-a"})
	if len(sys) != 2 {
		t.Errorf("t-a sys rows = %d, want 2 (LogInfo and slog): %v", len(sys), x.Syslog.All())
	}
	if api, _ := x.QueryAPI(10, StreamQuery{TenantID: "t-a"}); len(api) != 1 {
		t.Errorf("t-a api rows = %d, want 1", len(api))
	}
}

// With no tenant configured a row keeps its own tenant_id and gets none
// otherwise.
func TestStreamRowsWithoutAConfiguredTenantKeepTheirOwn(t *testing.T) {
	resetGlobals(t)
	t.Setenv("FASTEN_TENANT_ID", "")
	if err := Init(Config{ServiceID: "svc", NodeID: "node", Output: func(string) {}}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	LogInfo(context.Background(), "own", "tenant_id", "t-own")
	LogInfo(context.Background(), "none")
	for _, r := range Default.xport.Load().Syslog.All() {
		want := map[string]any{"own": "t-own", "none": nil}[r["event"].(string)]
		if r["tenant_id"] != want {
			t.Errorf("%v: tenant_id = %v, want %v", r["event"], r["tenant_id"], want)
		}
	}
}

// The tenant is stamped after redaction, so a tenant the redactor would
// match is kept whole on the line, in the ring and in a scoped read.
func TestATenantTheRedactorMatchesIsKeptWhole(t *testing.T) {
	resetGlobals(t)
	const tenant = "4111111111111111"
	sink := &lineSink{}
	if err := Init(Config{ServiceID: "svc", NodeID: "node", TenantID: tenant, Output: sink.write}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	LogInfo(context.Background(), "worker.tick")
	APILogger()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))

	for _, l := range sink.objects(t) {
		if l["shape"] == "sys" && l["tenant_id"] != tenant {
			t.Errorf("sys line tenant_id = %v, want %s", l["tenant_id"], tenant)
		}
	}
	x := Default.xport.Load()
	if sys, _ := x.QuerySyslog(10, StreamQuery{TenantID: tenant}); len(sys) != 1 {
		t.Errorf("sys rows for the tenant = %d, want 1: %v", len(sys), x.Syslog.All())
	}
	if api, _ := x.QueryAPI(10, StreamQuery{TenantID: tenant}); len(api) != 1 {
		t.Errorf("api rows for the tenant = %d, want 1: %v", len(api), x.API.All())
	}
}
