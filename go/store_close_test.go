package fasten

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// fasten-core's close frees the store, so Close must close it once and a
// call after it must fail in Go rather than reach the freed handle.

// A second Close must not reach the freed handle, which a store opened in
// between may have been given.
func TestStoreClose_TwiceIsHarmless(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	a, err := NewSQLiteStore(filepath.Join(dir, "a.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewStreamStore(filepath.Join(dir, "s.db"), "api_log", StreamAPI)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	a2 := fileSQLiteStore(t, filepath.Join(dir, "a2.db"), "")
	s2 := fileStreamStore(t, filepath.Join(dir, "s2.db"), "api_log")
	if err := a.Close(); err != nil {
		t.Fatalf("audit Close again: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("stream Close again: %v", err)
	}
	if _, err := a2.Query(ctx, Filter{}); err != nil {
		t.Fatalf("the store opened after the first Close: %v", err)
	}
	if _, err := s2.Query(10, nil, "", ""); err != nil {
		t.Fatalf("the stream store opened after the first Close: %v", err)
	}
}

func TestStoreClose_CallAfterCloseFails(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	a, err := NewSQLiteStore(filepath.Join(dir, "a.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	if _, err := a.Query(ctx, Filter{}); !errors.Is(err, errStoreClosed) {
		t.Fatalf("audit Query after Close: %v", err)
	}
	if _, err := a.AllocateAndInsertOriginated(ctx, orderRow(1, time.Now().UTC(), "svc", "n1"), nil); !errors.Is(err, errStoreClosed) {
		t.Fatalf("audit insert after Close: %v", err)
	}
	if _, err := a.ChainTips(ctx); !errors.Is(err, errStoreClosed) {
		t.Fatalf("audit ChainTips after Close: %v", err)
	}

	s, err := NewStreamStore(filepath.Join(dir, "s.db"), "api_log", StreamAPI)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := s.Insert(map[string]any{"request_id": "r-1"}); !errors.Is(err, errStoreClosed) {
		t.Fatalf("stream Insert after Close: %v", err)
	}
	if _, err := s.Query(10, nil, "", ""); !errors.Is(err, errStoreClosed) {
		t.Fatalf("stream Query after Close: %v", err)
	}
	if _, err := s.Count(); !errors.Is(err, errStoreClosed) {
		t.Fatalf("stream Count after Close: %v", err)
	}
}

// Readers racing Close each get rows or errStoreClosed, never a freed
// handle.
func TestStoreClose_RacingCalls(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	for round := 0; round < 20; round++ {
		a, err := NewSQLiteStore(filepath.Join(dir, "a.db"), "")
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewStreamStore(filepath.Join(dir, "s.db"), "api_log", StreamAPI)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		errs := make(chan error, 64)
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 50; i++ {
					if _, err := a.Query(ctx, Filter{}); err != nil {
						errs <- err
						return
					}
					if _, err := s.Query(10, nil, "", ""); err != nil {
						errs <- err
						return
					}
				}
			}()
		}
		time.Sleep(time.Millisecond)
		wg.Add(2)
		go func() { defer wg.Done(); a.Close() }()
		go func() { defer wg.Done(); s.Close() }()
		wg.Wait()
		close(errs)
		for err := range errs {
			if !errors.Is(err, errStoreClosed) {
				t.Fatalf("round %d: %v", round, err)
			}
		}
	}
}
