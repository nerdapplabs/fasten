package fasten

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRingKeepsTheNewestRowsWithin64MiB(t *testing.T) {
	t.Setenv("FASTEN_RING_MAX_BYTES", "")
	ring := NewTransport(2000).Syslog
	big := strings.Repeat("x", 10_000_000)
	for i := range 10 {
		ring.Push(SyslogRow{"n": i, "event": big})
	}
	var ns []int
	total := 0
	for _, r := range ring.All() {
		ns = append(ns, r["n"].(int))
		b, _ := json.Marshal(r)
		total += len(b)
	}
	if len(ns) != 6 || ns[0] != 9 || ns[5] != 4 || total > 64<<20 {
		t.Fatalf("ring holds rows %v, %d bytes", ns, total)
	}
}

// The same row measures 52 bytes in every SDK: two fit in 104, not in 103.
func TestRingRowMeasuresItsJSONBytes(t *testing.T) {
	for _, c := range []struct {
		cap  uint64
		kept int
	}{{104, 2}, {103, 1}} {
		ring := newRingBuffer[SyslogRow](2000).withByteCap(c.cap, rowSize[SyslogRow])
		for range 3 {
			ring.Push(SyslogRow{"event": "a\nb\u0001\u00e9\u2028\u2029", "path": "/q?a=1&b=<x>"})
		}
		if got := ring.Len(); got != c.kept {
			t.Fatalf("cap %d holds %d rows, want %d", c.cap, got, c.kept)
		}
	}
}

func TestRowSizeCountsLineSeparatorsAsTheirUTF8Bytes(t *testing.T) {
	if got := rowSize(SyslogRow{"e": "\u2028\u2029"}); got != len(`{"e":""}`)+6 {
		t.Fatalf("U+2028 U+2029 measure %d", got)
	}
	if got := rowSize(SyslogRow{"e": `\u2028`}); got != len(`{"e":"\\u2028"}`) {
		t.Fatalf("an escaped backslash before u2028 measures %d", got)
	}
}

func TestRingByteCapReadsFastenRingMaxBytes(t *testing.T) {
	t.Setenv("FASTEN_RING_MAX_BYTES", "100")
	ring := NewTransport(2000).API
	for i := range 10 {
		ring.Push(APIRow{"n": i, "path": strings.Repeat("x", 30)})
	}
	if got := ring.All(); len(got) != 2 || got[0]["n"] != 9 || got[1]["n"] != 8 {
		t.Fatalf("ring holds %v", got)
	}
}
