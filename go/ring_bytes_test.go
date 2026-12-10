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
