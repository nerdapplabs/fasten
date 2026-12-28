package fasten

import (
	"encoding/json"
	"os"
	"testing"
)

// spec/swift-sealed-form2.json is the Swift->Go direction: four rows the
// Swift SDK sealed through its SQLite store, with float, large-integer,
// non-ASCII, DEL and nested detail, and one row redacted after sealing.
func TestCrossLanguage_GoVerifiesASwiftSealedChain(t *testing.T) {
	raw, err := os.ReadFile("../spec/swift-sealed-form2.json")
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var rows []Row
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("rows = %d want 4", len(rows))
	}
	redacted := 0
	for _, r := range rows {
		if r.CanonicalFormID != "2" || len(r.Hash) != 64 {
			t.Errorf("%s: form = %q hash = %q, want a sealed form-2 row", r.ID, r.CanonicalFormID, r.Hash)
		}
		if r.Detail == nil {
			redacted++
			if r.DetailSalt != "" || r.DetailCommitment == "" {
				t.Errorf("%s: a redacted row keeps its commitment and loses its salt", r.ID)
			}
			continue
		}
		got := mustSeal(r.PrevHash, r)
		if got.DetailCommitment != r.DetailCommitment {
			t.Errorf("%s: commitment disagrees with Swift:\n got %s\nwant %s", r.ID, got.DetailCommitment, r.DetailCommitment)
		}
		if got.Hash != r.Hash {
			t.Errorf("%s: hash disagrees with Swift:\n got %s\nwant %s", r.ID, got.Hash, r.Hash)
		}
	}
	if redacted != 1 {
		t.Errorf("redacted rows = %d want 1", redacted)
	}
	if res := VerifyChain(rows); !res.OK {
		t.Fatalf("Go rejects a Swift-sealed chain: %s", res.Reason)
	}

	// A changed detail on a Swift-sealed row is caught.
	rows[0].Detail = map[string]any{"setpoint": json.Number("76.0")}
	if res := VerifyChain(rows); res.OK {
		t.Fatal("Go accepted a tampered detail on a Swift-sealed row")
	}
}
