package fasten

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// memSealingStore is a store of your own that seals: it allocates the seq
// and reads the tip, and the Sealer the engine hands it does the sealing.
type memSealingStore struct {
	brokenQueryStore
	mu   sync.Mutex
	rows []Row
}

func (s *memSealingStore) AllocateAndInsertOriginated(_ context.Context, row Row, seal Sealer) (Row, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if r.ID == row.ID {
			return r, nil
		}
	}
	prev := "genesis"
	for _, r := range s.rows {
		if r.SourceNodeID == row.SourceNodeID && r.Hash != "" {
			prev = r.Hash
		}
	}
	sealed, err := seal(prev, int64(len(s.rows))+1)
	if err != nil {
		return Row{}, err
	}
	s.rows = append(s.rows, sealed)
	return sealed, nil
}

func (s *memSealingStore) Query(context.Context, Filter) ([]Row, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Row(nil), s.rows...), nil
}

// A store of your own gets each row sealed by fasten-core, through the
// Sealer, in raise and queue mode, and the rows verify.
func TestACustomStoreGetsRowsSealedByCore(t *testing.T) {
	for _, strategy := range []string{"raise", "queue"} {
		t.Run(strategy, func(t *testing.T) {
			registerTestCodes(t)
			resetGlobals(t)
			store := &memSealingStore{}
			if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: store,
				AuditStoreFailureStrategy: strategy}); err != nil {
				t.Fatalf("Init: %v", err)
			}
			emitN(t, 3)
			Flush(2 * time.Second)
			rows, _ := store.Query(context.Background(), Filter{})
			res := VerifyChain(rows)
			if !res.OK || res.SealedRows != 3 {
				t.Fatalf("want 3 sealed rows that verify, got %+v", res)
			}
			for i, r := range rows {
				if r.MonotonicSeq != int64(i+1) || r.CanonicalFormID != "2" || r.DetailCommitment == "" {
					t.Fatalf("row %d not sealed by core at its seq: %+v", i, r)
				}
			}
		})
	}
}

// The Sealer seals only the row the engine handed over: what a store
// changes on the row it was given does not reach the hash.
func TestASealerSealsOnlyTheEnginesRow(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	var got Row
	store := &sealerProbe{seal: func(row Row, seal Sealer) (Row, error) {
		row.Target = "forged"
		sealed, err := seal("genesis", 1)
		got = sealed
		return sealed, err
	}}
	if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: store,
		AuditStoreFailureStrategy: "raise"}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if _, err := Emit(context.Background(), "USER_CREATED", Target("u/real")); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if got.Target != "u/real" || !VerifyChain([]Row{got}).OK {
		t.Fatalf("want the engine's row sealed, got %+v", got)
	}
}

// A store that changes the row's Detail in place, nested values included,
// does not have the change sealed.
func TestASealerIgnoresADetailTheStoreChanged(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	var got Row
	store := &sealerProbe{seal: func(row Row, seal Sealer) (Row, error) {
		row.Detail["amount"] = "forged"
		if nested, ok := row.Detail["nested"].(map[string]any); ok {
			nested["k"] = "forged"
		}
		sealed, err := seal("genesis", 1)
		got = sealed
		return sealed, err
	}}
	if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: store,
		AuditStoreFailureStrategy: "raise"}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	detail := map[string]any{"amount": 10, "nested": map[string]any{"k": "v"}}
	if _, err := Emit(context.Background(), "USER_CREATED", Target("u/real"), WithDetail(detail)); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if fmt.Sprint(got.Detail) != "map[amount:10 nested:map[k:v]]" || !VerifyChain([]Row{got}).OK {
		t.Fatalf("want the emitted detail sealed, got %+v", got.Detail)
	}
}

// A store keeping AllocateAndInsertOriginated(ctx, Row) still compiles as
// an AuditRepository; Init refuses it rather than store its rows unsealed.
func TestInitRefusesAnAllocatorWithoutASealer(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: &oldAllocator{}})
	if err == nil || !strings.Contains(err.Error(), "func(context.Context, fasten.Row) (fasten.Row, error)") {
		t.Fatalf("Init = %v, want a refusal naming the old signature", err)
	}
}

type oldAllocator struct{ brokenQueryStore }

func (*oldAllocator) AllocateAndInsertOriginated(_ context.Context, row Row) (Row, error) {
	return row, nil
}

type sealerProbe struct {
	brokenQueryStore
	seal func(Row, Sealer) (Row, error)
}

func (s *sealerProbe) AllocateAndInsertOriginated(_ context.Context, row Row, seal Sealer) (Row, error) {
	return s.seal(row, seal)
}

// Sealing is not exported: no function seals a row a caller hands it.
func TestNoExportedSealFunction(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fn.Name.IsExported() && strings.Contains(strings.ToLower(fn.Name.Name), "seal") {
				t.Errorf("exported %s seals rows outside a store's insert", fn.Name.Name)
			}
		}
	}
}
