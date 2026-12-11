package fasten

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// rssBytes is the process's resident set size, read from /proc.
func rssBytes(t *testing.T) int64 {
	t.Helper()
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		t.Skip("no /proc/self/statm:", err)
	}
	f := strings.Fields(string(b))
	pages, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return pages * int64(os.Getpagesize())
}

func TestCoreCallsFreeTheirCStrings(t *testing.T) {
	s := newStreamStore(t, "api_log")
	q := strings.Repeat("z", 8<<20)
	search := func() {
		if _, err := s.Search(q, "2000-01-01T00:00:00Z", "", 1); err != nil {
			t.Fatal(err)
		}
	}
	search()
	runtime.GC()
	before := rssBytes(t)
	for i := 0; i < 40; i++ {
		search()
	}
	runtime.GC()
	if grew := rssBytes(t) - before; grew > 64<<20 {
		t.Fatalf("RSS grew %d MB over 40 searches of an 8 MB string; the C copies are not freed", grew>>20)
	}
}

func TestSQLiteDSN_RefusesDriverParameters(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "streams.db") + "?_pragma=busy_timeout(100)&table=api_log"
	if s, err := OpenStreamStore(dsn, "api_log", StreamAPI); err == nil {
		s.Close()
		t.Fatal("OpenStreamStore took a driver parameter")
	} else if !strings.Contains(err.Error(), "_pragma") {
		t.Fatalf("error does not name the parameter: %v", err)
	}
	if _, err := parseStoreDSN(dsn, "audit_log"); err == nil || !strings.Contains(err.Error(), "_pragma") {
		t.Fatalf("audit DSN: %v", err)
	}
	if _, err := parseStoreDSN("./a.db?x#y?table=t", "audit_log"); err == nil || !strings.Contains(err.Error(), "parameter x ") {
		t.Fatalf("./a.db?x: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("a refused DSN created %v", entries[0].Name())
	}
	s, err := OpenStreamStore(filepath.Join(dir, "streams.db")+"?table=t2&wal=false", "api_log", StreamAPI)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

func TestSources_RowsIsAnInt(t *testing.T) {
	ctx := context.Background()
	a := memSQLiteStore(t, "sources_int")
	start := time.Now().UTC().Add(-time.Hour)
	for i := int64(1); i <= 3; i++ {
		if _, err := a.AllocateAndInsertOriginated(ctx, orderRow(i, start.Add(time.Duration(i)*time.Second), "svc", "n1"), nil); err != nil {
			t.Fatal(err)
		}
	}
	src, err := a.Sources(ctx, time.Time{}, time.Time{})
	if err != nil || len(src) != 1 {
		t.Fatalf("Sources: %v, %v", src, err)
	}
	if n, ok := src[0]["rows"].(int); !ok || n != 3 {
		t.Fatalf("rows = %#v (%T), want int 3", src[0]["rows"], src[0]["rows"])
	}
	if src[0]["tenant_id"] != nil {
		t.Fatalf("tenant_id = %#v, want nil", src[0]["tenant_id"])
	}
}

func TestListUnshippedOriginated_EmptyIdentityListsNothing(t *testing.T) {
	ctx := context.Background()
	a := memSQLiteStore(t, "unshipped_empty")
	start := time.Now().UTC().Add(-time.Hour)
	if _, err := a.AllocateAndInsertOriginated(ctx, orderRow(1, start, "svc", "n1"), nil); err != nil {
		t.Fatal(err)
	}
	ingested := orderRow(1, start, "svc", "n2")
	ingested.OriginID = "evt-elsewhere"
	if _, err := a.IngestReplicated(ctx, []Row{ingested}); err != nil {
		t.Fatal(err)
	}
	for _, id := range [][2]string{{"", ""}, {"svc", ""}, {"", "n1"}} {
		rows, err := a.ListUnshippedOriginated(ctx, id[0], id[1], 10)
		if err != nil || len(rows) != 0 {
			t.Fatalf("ListUnshippedOriginated(%q, %q): %d rows, %v; want none", id[0], id[1], len(rows), err)
		}
	}
	if rows, err := a.ListUnshippedOriginated(ctx, "svc", "n1", 10); err != nil || len(rows) != 1 {
		t.Fatalf("ListUnshippedOriginated(svc, n1): %d rows, %v", len(rows), err)
	}
}

func TestInsertOriginated_NilDetailResealsToItsHash(t *testing.T) {
	ctx := context.Background()
	a := memSQLiteStore(t, "nil_detail")
	row := orderRow(1, time.Now().UTC(), "svc", "n1")
	row.Detail = nil
	if _, err := a.AllocateAndInsertOriginated(ctx, row, nil); err != nil {
		t.Fatal(err)
	}
	got, err := a.Query(ctx, Filter{})
	if err != nil || len(got) != 1 {
		t.Fatalf("Query: %d rows, %v", len(got), err)
	}
	stored := got[0]
	resealed, err := sealRow(stored.PrevHash, stored)
	if err != nil {
		t.Fatal(err)
	}
	if resealed.Hash != stored.Hash {
		t.Errorf("resealed hash %s, stored %s", resealed.Hash, stored.Hash)
	}
	if stored.Detail == nil {
		t.Error("stored Detail is null, want {}")
	}
}

func TestCStringArguments_RefuseNUL(t *testing.T) {
	ctx := context.Background()
	s := newStreamStore(t, "api_log")
	must(t, s.Insert(map[string]any{"request_id": "r", "message": "hello", "timestamp": "2026-08-01T00:00:00Z"}))
	if rows, err := s.Search("\x00nomatch", "2000-01-01T00:00:00Z", "", 10); err != nil || len(rows) != 0 {
		t.Errorf("stream Search(NUL): %d rows, %v; want none", len(rows), err)
	}
	if _, err := s.Search("hello", "2000-01-01T00:00:00Z\x00x", "", 10); err == nil {
		t.Error("stream Search took a NUL in since")
	}
	if _, err := s.Purge("2030-01-01T00:00:00Z\x00"); err == nil {
		t.Error("stream Purge took a NUL")
	}

	a := memSQLiteStore(t, "nul_args")
	if _, err := a.AllocateAndInsertOriginated(ctx, orderRow(1, time.Now().UTC(), "svc", "n1"), nil); err != nil {
		t.Fatal(err)
	}
	if rows, err := a.Search(ctx, "\x00nomatch", "2000-01-01T00:00:00Z", "", "", 10); err != nil || len(rows) != 0 {
		t.Errorf("audit Search(NUL): %d rows, %v; want none", len(rows), err)
	}
	if rows, err := a.ChainTail(ctx, "n1\x00x", 10); err == nil {
		t.Errorf("ChainTail took a NUL: %d rows", len(rows))
	}
	if _, err := sealRow("genesis\x00x", orderRow(2, time.Now().UTC(), "svc", "n1")); err == nil {
		t.Error("Seal took a NUL in prevHash")
	}

	dir := t.TempDir()
	if st, err := NewStreamStore(filepath.Join(dir, "a.db")+"\x00x", "api_log", StreamAPI); err == nil {
		st.Close()
		t.Error("NewStreamStore took a NUL in the path")
	}
	if st, err := NewSQLiteStore(filepath.Join(dir, "b.db"), "audit_log\x00x"); err == nil {
		st.Close()
		t.Error("NewSQLiteStore took a NUL in the table name")
	}
	if err := Register("billing\x00x", map[Code]Meta{}); err == nil {
		t.Error("Register took a NUL in the domain")
	}
}

func TestWithPoolSize_OutOfRangeNamesTheOption(t *testing.T) {
	for _, n := range []int{0, -1, 65} {
		_, err := NewPostgresStore("postgres://fasten@127.0.0.1:1/none?sslmode=disable", "t", WithPoolSize(n))
		if err == nil || !strings.Contains(err.Error(), "WithPoolSize") || !strings.Contains(err.Error(), "1 to 64") {
			t.Fatalf("WithPoolSize(%d): %v", n, err)
		}
	}
}
