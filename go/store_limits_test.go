package fasten

import (
	"context"
	"testing"
	"time"
)

// fasten-core reads a limit of 0 as no limit. Spec persistent-streams §4
// refuses a read limit below 1, so Search, the stream reads and the ring
// reads return an error. ListUnshipped defaults to 100 and ChainTail returns
// none: they are the drainer's and the doctor's, not reads a caller pages.

func TestStoreLimits_NonPositive(t *testing.T) {
	ctx := context.Background()
	a := memSQLiteStore(t, "limits")
	start := time.Now().UTC().Add(-time.Hour)
	for i := 1; i <= 101; i++ {
		row := orderRow(int64(i), start.Add(time.Duration(i)*time.Second), "svc", "n1")
		row.Detail = map[string]any{"k": "needle"}
		if _, err := a.AllocateAndInsertOriginated(ctx, row, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, limit := range []int{0, -1} {
		if rows, err := a.ListUnshipped(ctx, limit); err != nil || len(rows) != 100 {
			t.Fatalf("ListUnshipped(%d): %d rows, %v; want 100", limit, len(rows), err)
		}
		if rows, err := a.ListUnshippedOriginated(ctx, "svc", "n1", limit); err != nil || len(rows) != 100 {
			t.Fatalf("ListUnshippedOriginated(%d): %d rows, %v; want 100", limit, len(rows), err)
		}
		if rows, err := a.Search(ctx, "needle", "2000-01-01T00:00:00Z", "", "", limit); err == nil {
			t.Fatalf("Search(%d): %d rows; want an error", limit, len(rows))
		}
		if rows, err := a.ChainTail(ctx, "n1", limit); err != nil || len(rows) != 0 {
			t.Fatalf("ChainTail(%d): %d rows, %v; want none", limit, len(rows), err)
		}
	}
	if rows, err := a.Query(ctx, Filter{Limit: -1}); err == nil {
		t.Fatalf("Query(Limit -1): %d rows; want an error", len(rows))
	}
	if rows, err := a.Query(ctx, Filter{}); err != nil || len(rows) != 100 {
		t.Fatalf("Query(Limit 0): %d rows, %v; want the default 100", len(rows), err)
	}
	if rows, err := a.Search(ctx, "needle", "2000-01-01T00:00:00Z", "", "", 5); err != nil || len(rows) != 5 {
		t.Fatalf("Search(5): %d rows, %v", len(rows), err)
	}

	s := newStreamStore(t, "api_log")
	for i := 0; i < 3; i++ {
		must(t, s.Insert(map[string]any{"request_id": "r", "message": "needle", "timestamp": "2026-08-01T00:00:00Z"}))
	}
	for _, limit := range []int{0, -1} {
		if rows, err := s.Query(limit, nil, "", ""); err == nil {
			t.Fatalf("stream Query(%d): %d rows; want an error", limit, len(rows))
		}
		if rows, err := s.Search("needle", "2000-01-01T00:00:00Z", "", limit); err == nil {
			t.Fatalf("stream Search(%d): %d rows; want an error", limit, len(rows))
		}
	}
	if rows, err := s.Query(2, nil, "", ""); err != nil || len(rows) != 2 {
		t.Fatalf("stream Query(2): %d rows, %v", len(rows), err)
	}
}

// The ring takes the same limit rule as the stores: it used to return one
// row for a limit of 0.
func TestRingReads_RefuseALimitBelowOne(t *testing.T) {
	x := NewTransport(10)
	x.PushSyslog(SyslogRow{"event": "e"})
	x.PushAPI(APIRow{"path": "/x"})
	for _, limit := range []int{0, -1} {
		if rows, err := x.QuerySyslog(limit, StreamQuery{}); err == nil {
			t.Errorf("QuerySyslog(%d) = %v; want an error", limit, rows)
		}
		if rows, err := x.QueryAPI(limit, StreamQuery{}); err == nil {
			t.Errorf("QueryAPI(%d) = %v; want an error", limit, rows)
		}
	}
	if rows, err := x.QuerySyslog(1, StreamQuery{}); err != nil || len(rows) != 1 {
		t.Errorf("QuerySyslog(1) = %v, %v", rows, err)
	}
}
