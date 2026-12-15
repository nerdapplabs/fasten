package fasten

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func noAuthEngine(t *testing.T) *Engine {
	t.Helper()
	e := &Engine{}
	if err := e.Init(Config{ServiceID: "svc", NodeID: "node"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(time.Second) })
	return e
}

func exposedWarnings(t *testing.T, e *Engine) []SyslogRow {
	t.Helper()
	rows, err := e.GetTransport().QuerySyslog(1000, StreamQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var got []SyslogRow
	for _, r := range rows {
		if r["event"] == "reader_no_auth_exposed" {
			got = append(got, r)
		}
	}
	return got
}

// serve starts h on ln, with the server's Addr set to addr as
// ListenAndServe(addr) sets it, and makes two requests.
func serve(t *testing.T, h http.Handler, ln net.Listener, addr string) {
	t.Helper()
	ts := httptest.NewUnstartedServer(h)
	ts.Listener.Close()
	ts.Listener = ln
	ts.Config.Addr = addr
	ts.Start()
	t.Cleanup(ts.Close)
	for range 2 {
		resp, err := http.Get(ts.URL + "/topology")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
}

func listen(t *testing.T, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// get calls h twice as a server would for a connection whose local address
// is local.
func get(h http.Handler, local *net.TCPAddr) {
	for range 2 {
		r := httptest.NewRequest(http.MethodGet, "/topology", nil)
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, local))
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
}

func TestReaderWithoutAuthWarnsOnceForANonLoopbackLocalAddress(t *testing.T) {
	e := noAuthEngine(t)
	get(e.NewReader(WithoutAuth()), &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 8000})
	got := exposedWarnings(t, e)
	if len(got) != 1 {
		t.Fatalf("want one reader_no_auth_exposed warning, got %v", got)
	}
	if got[0]["level"] != "warn" || got[0]["addr"] != "10.1.2.3:8000" {
		t.Fatalf("warning: %v", got[0])
	}
}

func TestReaderWithoutAuthBoundToAllInterfacesDoesNotWarnOverLoopback(t *testing.T) {
	e := noAuthEngine(t)
	ln := listen(t, "0.0.0.0:0")
	serve(t, e.NewReader(WithoutAuth()), ln, ln.Addr().String())
	if got := exposedWarnings(t, e); len(got) != 0 {
		t.Fatalf("a loopback connection warned: %v", got)
	}
}

func TestReaderWithoutAuthWarnsForTheConnectionsNonLoopbackAddress(t *testing.T) {
	var ip net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			ip = n.IP
			break
		}
	}
	if ip == nil {
		t.Skip("no non-loopback IPv4 address")
	}
	e := noAuthEngine(t)
	serve(t, e.NewReader(WithoutAuth()), listen(t, net.JoinHostPort(ip.String(), "0")), "")
	if got := exposedWarnings(t, e); len(got) != 1 {
		t.Fatalf("want one reader_no_auth_exposed warning, got %v", got)
	}
}

func TestReaderWithoutAuthOnLoopbackDoesNotWarn(t *testing.T) {
	e := noAuthEngine(t)
	ln := listen(t, "127.0.0.1:0")
	serve(t, e.NewReader(WithoutAuth()), ln, "localhost:0")
	serve(t, e.NewReader(WithoutAuth()), listen(t, "127.0.0.1:0"), "")
	if got := exposedWarnings(t, e); len(got) != 0 {
		t.Fatalf("a loopback address warned: %v", got)
	}
}

func TestReaderWithAuthOnANonLoopbackAddressDoesNotWarn(t *testing.T) {
	e := noAuthEngine(t)
	pass := func(next http.Handler) http.Handler { return next }
	get(e.NewReader(WithAuth(pass)), &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 8000})
	if got := exposedWarnings(t, e); len(got) != 0 {
		t.Fatalf("a reader with auth warned: %v", got)
	}
}

// tenantWarnings mounts a reader built with opts under /logs, serves each
// request with the status it expects (a 401 request has no x-ok header),
// and returns the reader_tenant_unscoped rows.
func tenantWarnings(t *testing.T, withStore bool, reqs []tenantReq, opts ...ReaderOption) []SyslogRow {
	t.Helper()
	cfg := Config{ServiceID: "svc", NodeID: "node"}
	if withStore {
		cfg.AuditStore = boomStore{memSQLiteStore(t, "audit_tenant_unscoped")}
	}
	e := &Engine{}
	if err := e.Init(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(time.Second) })
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("x-ok") != "1" {
				http.Error(w, "unauthenticated", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	mux := http.NewServeMux()
	mux.Handle("/logs/", http.StripPrefix("/logs", e.NewReader(append([]ReaderOption{WithAuth(auth)}, opts...)...)))
	for _, q := range reqs {
		req := httptest.NewRequest(http.MethodGet, "/logs"+q.target, nil)
		if q.status != http.StatusUnauthorized {
			req.Header.Set("x-ok", "1")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != q.status {
			t.Fatalf("%s: status %d, want %d", q.target, rec.Code, q.status)
		}
	}
	rows, err := e.GetTransport().QuerySyslog(1000, StreamQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var got []SyslogRow
	for _, r := range rows {
		if r["event"] == "reader_tenant_unscoped" {
			got = append(got, r)
		}
	}
	return got
}

// boomStore fails a query for request_id "boom".
type boomStore struct{ AuditRepository }

func (s boomStore) Query(ctx context.Context, f Filter) ([]Row, error) {
	if f.RequestID == "boom" {
		return nil, errors.New("store down")
	}
	return s.AuditRepository.Query(ctx, f)
}

type tenantReq struct {
	target string
	status int
}

func TestReaderWithoutTenantScopeWarnsOnceForATenantID(t *testing.T) {
	got := tenantWarnings(t, true, []tenantReq{
		{"/audit?tenant_id=acme", http.StatusUnauthorized},
		{"/audit?tenant_id=acme&limit=x", http.StatusUnprocessableEntity},
		{"/audit?tenant_id=acme&request_id=boom", http.StatusInternalServerError},
		{"/audit?tenant_id=acme", http.StatusOK},
		{"/audit?tenant_id=beta", http.StatusOK},
	})
	if len(got) != 1 {
		t.Fatalf("want one reader_tenant_unscoped warning, got %v", got)
	}
	if got[0]["level"] != "warn" || got[0]["path"] != "/logs/audit" {
		t.Fatalf("warning: %v", got[0])
	}
}

func TestReaderWithoutTenantScopeDoesNotWarnUnlessAuditIsServed(t *testing.T) {
	got := tenantWarnings(t, true, []tenantReq{
		{"/audit", http.StatusOK},
		{"/audit?tenant_id=", http.StatusOK},
		{"/sys?tenant_id=acme", http.StatusOK},
		{"/audit?tenant_id=acme", http.StatusUnauthorized},
		{"/audit?tenant_id=acme&limit=x", http.StatusUnprocessableEntity},
		{"/audit?tenant_id=acme&request_id=boom", http.StatusInternalServerError},
	})
	if len(got) != 0 {
		t.Fatalf("warned: %v", got)
	}
}

func TestReaderWithoutTenantScopeOrStoreDoesNotWarn(t *testing.T) {
	if got := tenantWarnings(t, false, []tenantReq{{"/audit?tenant_id=acme", http.StatusOK}}); len(got) != 0 {
		t.Fatalf("a reader without a store warned: %v", got)
	}
}

func TestReaderWithTenantScopeDoesNotWarn(t *testing.T) {
	scope := func(*http.Request) (string, bool) { return "acme", true }
	got := tenantWarnings(t, true, []tenantReq{
		{"/audit?tenant_id=beta", http.StatusOK},
		{"/audit?tenant_id=acme", http.StatusOK},
	}, WithTenantScope(scope))
	if len(got) != 0 {
		t.Fatalf("a scoped reader warned: %v", got)
	}
}
