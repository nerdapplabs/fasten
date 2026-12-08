package fasten

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// An oversize sys line keeps its envelope beside the truncation marker, as
// in Python and JS (spec persistent-streams §1.3).
func TestOversizeSysLineKeepsItsEnvelope(t *testing.T) {
	resetGlobals(t)
	if err := Init(Config{ServiceID: "svc", NodeID: "node"}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	ctx := WithRequestID(context.Background(), "req-big")
	out := captureStdout(t, func() {
		LogWarn(ctx, "big.payload", "blob", strings.Repeat("x", 100_000))
	})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var line map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &line); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if line["_truncated"] != true || line["blob"] != nil {
		t.Fatalf("not the marker: %v", line)
	}
	for k, want := range map[string]any{"event": "big.payload", "level": "warn", "request_id": "req-big", "service_id": "svc"} {
		if line[k] != want {
			t.Errorf("%s = %v, want %v", k, line[k], want)
		}
	}
	if line["timestamp"] == nil {
		t.Error("no timestamp")
	}
	var found map[string]any
	for _, r := range Default.GetTransport().Syslog.All() {
		if r["event"] == "big.payload" {
			found = r
		}
	}
	if found == nil || found["request_id"] != "req-big" || found["_truncated"] != true {
		t.Errorf("ring row lost its envelope: %v", found)
	}
}

func TestOversizeAPIRowKeepsItsEnvelope(t *testing.T) {
	resetGlobals(t)
	if err := Init(Config{ServiceID: "svc", NodeID: "node"}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	x := Default.GetTransport()
	x.PushAPI(APIRow{"method": "GET", "path": "/x", "status": 200, "request_id": "r-1",
		"timestamp": "2026-01-01T00:00:00.000000Z", "extra": strings.Repeat("y", 100_000)})
	ring := x.API.All()
	row := ring[len(ring)-1]
	if row["_truncated"] != true || row["extra"] != nil {
		t.Fatalf("not the marker: %v", row)
	}
	if row["method"] != "GET" || row["path"] != "/x" || row["request_id"] != "r-1" || row["status"] == nil {
		t.Errorf("api row lost its envelope: %v", row)
	}
}

func TestOnlyScalarEnvelopeValuesArePutBack(t *testing.T) {
	redact := func(m map[string]any) map[string]any {
		b, _ := json.Marshal(m)
		if len(b) > 1000 {
			return map[string]any{"_truncated": true, "_truncated_bytes": len(b), "_max_detail_bytes": 1000}
		}
		return m
	}
	row := map[string]any{"event": strings.Repeat("e", 300), "service_id": []any{strings.Repeat("s", 2000)},
		"node_id": map[string]any{"k": "v"}, "blob": strings.Repeat("x", 5000)}
	got := redactKeepingEnvelope(redact, row, sysEnvelope)
	if _, ok := got["service_id"]; ok {
		t.Errorf("a list was put back: %v", got["service_id"])
	}
	if _, ok := got["node_id"]; ok {
		t.Errorf("a map was put back: %v", got["node_id"])
	}
	if e, _ := got["event"].(string); len([]rune(e)) != envelopeTextMax {
		t.Errorf("event not cut to %d characters: %d", envelopeTextMax, len(e))
	}
}
