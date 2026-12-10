package fasten

import (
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

func TestReaderWithoutAuthWarnsOnceOnANonLoopbackBind(t *testing.T) {
	e := noAuthEngine(t)
	ln := listen(t, "0.0.0.0:0")
	serve(t, e.NewReader(WithoutAuth()), ln, ln.Addr().String())
	got := exposedWarnings(t, e)
	if len(got) != 1 {
		t.Fatalf("want one reader_no_auth_exposed warning, got %v", got)
	}
	if got[0]["level"] != "warn" || got[0]["addr"] != ln.Addr().String() {
		t.Fatalf("warning: %v", got[0])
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
		t.Fatalf("loopback bind warned: %v", got)
	}
}

func TestReaderWithAuthOnANonLoopbackBindDoesNotWarn(t *testing.T) {
	e := noAuthEngine(t)
	pass := func(next http.Handler) http.Handler { return next }
	ln := listen(t, "0.0.0.0:0")
	serve(t, e.NewReader(WithAuth(pass)), ln, ln.Addr().String())
	if got := exposedWarnings(t, e); len(got) != 0 {
		t.Fatalf("a reader with auth warned: %v", got)
	}
}
