package fasten

import (
	"strings"
	"testing"
	"time"
)

func TestPgTimeScan(t *testing.T) {
	want := time.Date(2026, 11, 30, 10, 0, 0, 500000000, time.UTC)
	ist := time.FixedZone("IST", 5*3600+1800)
	for _, c := range []struct {
		name string
		in   any
	}{
		{"canonical string", "2026-11-30T10:00:00.500000Z"},
		{"canonical bytes", []byte("2026-11-30T10:00:00.500000Z")},
		{"time in another zone", want.In(ist)},
	} {
		var p pgTime
		if err := p.Scan(c.in); err != nil || !p.valid || !p.t.Equal(want) || p.t.Location() != time.UTC {
			t.Fatalf("%s: got %v valid=%v err=%v, want %v in UTC", c.name, p.t, p.valid, err, want)
		}
	}

	var p pgTime
	if err := p.Scan(nil); err != nil || p.valid {
		t.Fatalf("NULL: valid=%v err=%v, want not valid and no error", p.valid, err)
	}
	if err := p.Scan("2026-11-30T10:00:00+00:00"); err == nil {
		t.Fatal("a non-canonical string scanned without error")
	}
	if err := p.Scan(int64(5)); err == nil || !strings.Contains(err.Error(), "int64") {
		t.Fatalf("int64: err=%v, want a type error", err)
	}
}
