package fasten

import (
	"context"
	"testing"
	"time"
)

// fasten-core reads a limit of 0 as no limit; Go's stores keep their own
// meanings: ListUnshipped defaults to 100, and the other reads return none.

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
		if rows, err := a.Search(ctx, "needle", "2000-01-01T00:00:00Z", "", "", limit); err != nil || len(rows) != 0 {
			t.Fatalf("Search(%d): %d rows, %v; want none", limit, len(rows), err)
		}
		if rows, err := a.ChainTail(ctx, "n1", limit); err != nil || len(rows) != 0 {
			t.Fatalf("ChainTail(%d): %d rows, %v; want none", limit, len(rows), err)
		}
	}
	if rows, err := a.Search(ctx, "needle", "2000-01-01T00:00:00Z", "", "", 5); err != nil || len(rows) != 5 {
		t.Fatalf("Search(5): %d rows, %v", len(rows), err)
	}

	s := newStreamStore(t, "api_log")
	for i := 0; i < 3; i++ {
		must(t, s.Insert(map[string]any{"request_id": "r", "message": "needle", "timestamp": "2026-08-01T00:00:00Z"}))
	}
	for _, limit := range []int{0, -1} {
		if rows, err := s.Query(limit, nil, "", ""); err != nil || len(rows) != 0 {
			t.Fatalf("stream Query(%d): %d rows, %v; want none", limit, len(rows), err)
		}
		if rows, err := s.Search("needle", "2000-01-01T00:00:00Z", "", limit); err != nil || len(rows) != 0 {
			t.Fatalf("stream Search(%d): %d rows, %v; want none", limit, len(rows), err)
		}
	}
	if rows, err := s.Query(2, nil, "", ""); err != nil || len(rows) != 2 {
		t.Fatalf("stream Query(2): %d rows, %v", len(rows), err)
	}
}
