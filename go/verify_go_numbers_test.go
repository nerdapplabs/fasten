package fasten

import (
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

func numbersRow() Row {
	return Row{
		WireVersion:  "1",
		ID:           "evt-go-numbers",
		OriginID:     "evt-go-numbers",
		MonotonicSeq: 1,
		Timestamp:    time.Date(2026, 6, 15, 10, 30, 45, 123456000, time.UTC),
		Code:         "SENSOR_READ",
		Action:       "read",
		Severity:     "info",
		ServiceID:    "gateway",
		SourceNodeID: "node-1",
		Actor:        "plc-7",
		ActorKind:    "device",
		Target:       "sensor/42",
		Category:     "telemetry",
		Domain:       "plant",
		Method:       "mqtt",
		RequestID:    "req-num",
		Detail: map[string]any{
			"tiny":     0.00005,
			"tinier":   1e-7,
			"neg_zero": math.Copysign(0, -1),
			"big":      1e16,
			"huge":     1e21,
			"frac":     12.5,
			"whole":    75.0,
			"count":    7,
			"max_int":  int64(math.MaxInt64),
			"text":     "café ✓",
			"empty":    "",
			"nested":   map[string]any{"list": []any{1, 2.5, map[string]any{"x": 0.0001}}},
		},
		DetailSalt: strings.Repeat("c", 64),
	}
}

// A row older Go releases sealed, with numbers as encoding/json writes them,
// still verifies.
func TestVerify_AcceptsRowsSealedWithGoNumbers(t *testing.T) {
	row := numbersRow()
	row.CanonicalFormID = "2"
	row.PrevHash = "genesis"
	row.DetailCommitment = oracleCommitment(row.DetailSalt, row.Detail, goNumbersJSON)
	row.Hash = oracleRowHash(row, goNumbersJSON)
	if mustSeal("genesis", numbersRow()).DetailCommitment == row.DetailCommitment {
		t.Fatal("the row has no number Go's old rendering and CPython's disagree on")
	}
	if res := VerifyChain([]Row{row}); !res.OK {
		t.Fatalf("a row sealed with Go's old number rendering no longer verifies: %s", res.Reason)
	}
}

// The fallback to Go's old number rendering accepts only the values that were
// sealed: a changed number fails under every encoding.
func TestVerify_ChangedNumberOnARowSealedWithGoNumbersFails(t *testing.T) {
	row := numbersRow()
	row.CanonicalFormID = "2"
	row.PrevHash = "genesis"
	row.DetailCommitment = oracleCommitment(row.DetailSalt, row.Detail, goNumbersJSON)
	row.Hash = oracleRowHash(row, goNumbersJSON)
	changed := map[string]any{}
	for k, v := range row.Detail {
		changed[k] = v
	}
	changed["tiny"] = 0.00006
	row.Detail = changed
	if res := VerifyChain([]Row{row}); res.OK {
		t.Fatal("a changed detail number verified on a row sealed with Go's old rendering")
	}
}

// spec/go-sealed-numbers.json is a Go-sealed row whose detail has the numbers
// Go and CPython used to render differently. Python verifies it in
// test_canonical_form_2.py. FASTEN_WRITE_GO_VECTORS=1 rewrites it.
func TestCrossLanguage_GoSealedNumbersVector(t *testing.T) {
	const path = "../spec/go-sealed-numbers.json"
	sealed := mustSeal("genesis", numbersRow())
	if os.Getenv("FASTEN_WRITE_GO_VECTORS") == "1" {
		out, err := json.MarshalIndent([]Row{sealed}, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var rows []Row
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d want 1", len(rows))
	}
	if rows[0].Hash != sealed.Hash || rows[0].DetailCommitment != sealed.DetailCommitment {
		t.Fatalf("the vector drifted from Seal; regenerate it with FASTEN_WRITE_GO_VECTORS=1 and check Python")
	}
	if res := VerifyChain(rows); !res.OK {
		t.Fatalf("Go cannot verify its own vector: %s", res.Reason)
	}
}
