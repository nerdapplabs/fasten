package fasten

import (
	"strings"
	"testing"
	"time"
)

// bareRow is an unsealed row used by the seal/form-id tests.
func bareRow(seq int64, id string) Row {
	return Row{
		WireVersion:  "1",
		ID:           id,
		OriginID:     id,
		MonotonicSeq: seq,
		Timestamp:    time.Date(2026, 6, 15, 10, 30, 45, 0, time.UTC),
		Code:         "USER_CREATED",
		Action:       "create",
		Severity:     "info",
		ServiceID:    "svc",
		SourceNodeID: "node",
		Actor:        "a",
		ActorKind:    "user",
		Target:       "u/1",
		Category:     "account",
		Domain:       "user",
		Method:       "sdk",
		RequestID:    "req-1",
		Detail:       map[string]any{"k": "v"},
	}
}

// mustSeal is sealRow for test rows that are valid as built; a refusal is a
// bug in the test, so it panics rather than threading t through builders.
func mustSeal(prevHash string, row Row) Row {
	sealed, err := sealRow(prevHash, row)
	if err != nil {
		panic(err)
	}
	return sealed
}

// TestSeal_RoundTrip proves a sealed row verifies under VerifyChain.
func TestSeal_RoundTrip(t *testing.T) {
	row, err := sealRow("genesis", bareRow(1, "evt-1"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if row.Hash == "" {
		t.Fatal("Seal must compute a hash")
	}
	if row.PrevHash != "genesis" {
		t.Fatalf("PrevHash = %q, want genesis", row.PrevHash)
	}
	if row.CanonicalFormID != "2" {
		t.Fatalf("CanonicalFormID = %q, want \"2\"", row.CanonicalFormID)
	}
	if res := VerifyChain([]Row{row}); !res.OK {
		t.Fatalf("Seal-sealed row must verify, got: %+v", res)
	}
}

// TestSeal_TwoRowChain proves a chain sealed entirely with Seal verifies.
func TestSeal_TwoRowChain(t *testing.T) {
	r1 := mustSeal("genesis", bareRow(1, "evt-1"))
	r2 := mustSeal(r1.Hash, bareRow(2, "evt-2"))
	if res := VerifyChain([]Row{r1, r2}); !res.OK {
		t.Fatalf("two-row Seal chain must verify, got: %+v", res)
	}
}

// TestVerifyChain_UnknownCanonicalFormID proves a row carrying an unknown
// canonical_form_id is rejected, with the reason naming the offending id.
func TestVerifyChain_UnknownCanonicalFormID(t *testing.T) {
	row := mustSeal("genesis", bareRow(1, "evt-1"))
	// Set an unknown form id without recomputing the hash; the rejection must
	// be on the unknown id, ahead of any hash recompute.
	row.CanonicalFormID = "99"
	res := VerifyChain([]Row{row})
	if res.OK {
		t.Fatalf("unknown canonical_form_id must reject, got OK: %+v", res)
	}
	if res.FirstBreakAt != row.MonotonicSeq {
		t.Fatalf("FirstBreakAt = %d, want %d", res.FirstBreakAt, row.MonotonicSeq)
	}
	if !strings.Contains(res.Reason, `"99"`) ||
		!strings.Contains(res.Reason, "unknown canonical_form_id") {
		t.Fatalf("reason must name the unknown id, got: %q", res.Reason)
	}
}

// Seal is fasten-core's, which refuses a kept salt that is not the 64
// lowercase hex digits every SDK draws, and an empty prev hash.
func TestSeal_ReturnsCoreRefusal(t *testing.T) {
	badSalt := bareRow(1, "evt-1")
	badSalt.DetailSalt = "not-a-salt"
	cases := map[string]struct {
		prev string
		row  Row
	}{
		"malformed salt":  {"genesis", badSalt},
		"empty prev hash": {"", bareRow(1, "evt-1")},
		"negative seq":    {"genesis", bareRow(-1, "evt-1")},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sealed, err := sealRow(c.prev, c.row)
			if err == nil || !strings.Contains(err.Error(), "fasten: seal row evt-1") {
				t.Fatalf("Seal error = %v, want a refusal naming the row", err)
			}
			if sealed.Hash != "" {
				t.Fatalf("a refused row came back sealed: %s", sealed.Hash)
			}
		})
	}
}

// A row fasten-core cannot read is a break with core's reason, not a row
// whose hash is checked.
func TestVerifyChain_NegativeSeqIsABreak(t *testing.T) {
	row := bareRow(-1, "evt-neg")
	row.CanonicalFormID = "1"
	row.PrevHash = "genesis"
	row.Hash = oracleRowHash(row, goNumbersJSON)
	res := VerifyChain([]Row{row})
	if res.OK || res.FirstBreakAt != -1 || !strings.Contains(res.Reason, "monotonic_seq") {
		t.Fatalf("got %+v, want a break at seq -1 naming monotonic_seq", res)
	}
}
