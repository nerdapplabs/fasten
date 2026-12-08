package fasten

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// One decode of fasten_row_build's output serves the Row and its stdout
// line; decoding it a second time into the Row cost about a hundred
// allocations per emit.
func TestEmitAllocs(t *testing.T) {
	registerTestCodes(t)
	resetGlobals(t)
	if err := Init(Config{ServiceID: "svc", NodeID: "node", Output: func(string) {}}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	ctx := WithRequestID(context.Background(), "req-1")
	opt := WithDetail(map[string]any{"user": "u-1", "n": 3})
	got := testing.AllocsPerRun(200, func() {
		if _, err := Emit(ctx, "USER_CREATED", opt); err != nil {
			t.Fatal(err)
		}
	})
	if limit := 200.0; got > limit {
		t.Errorf("Emit with no store allocates %v times, want at most %v", got, limit)
	}
}

func TestRowFromCoreMapMatchesRowJSON(t *testing.T) {
	ts := time.Date(2026, 6, 15, 10, 30, 45, 123456789, time.UTC)
	tenant := "t-1"
	want := mustSeal("genesis", bareRow(7, "evt-1"))
	want.Timestamp, want.ShippedAt, want.TenantID, want.PiiInDetail = ts, &ts, &tenant, true
	want.Detail = map[string]any{"n": json.Number("75.0"), "s": "v"}
	v := reflect.ValueOf(want)
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).IsZero() {
			t.Fatalf("fixture leaves Row.%s unset", v.Type().Field(i).Name)
		}
	}
	b, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	m, err := decodeDetail(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := rowFromCoreMap(m)
	if err != nil {
		t.Fatal(err)
	}
	var viaJSON Row
	if err := json.Unmarshal(b, &viaJSON); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, viaJSON) {
		t.Errorf("rowFromCoreMap = %+v\nwant %+v", got, viaJSON)
	}
}
