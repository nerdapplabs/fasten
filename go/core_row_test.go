package fasten

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// Rows, catalogs and sentinels come from fasten-core (fasten_row_build,
// fasten_catalog_validate, fasten_mint_id); these pin what Go hands out.

func initWithSink(t *testing.T, cfg Config) *lineSink {
	t.Helper()
	resetGlobals(t)
	sink := &lineSink{}
	cfg.ServiceID, cfg.NodeID, cfg.Output = "svc", "node", sink.write
	if err := Init(cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return sink
}

// auditLines are the audit lines the sink received.
func auditLines(t *testing.T, sink *lineSink) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, m := range sink.objects(t) {
		if m["shape"] == "audit" {
			out = append(out, m)
		}
	}
	return out
}

func registerPIICode(t *testing.T, passthrough ...string) {
	t.Helper()
	if err := Register("pii", map[Code]Meta{
		"PII_CORE_ROW": {Domain: "pii", Category: "c", Action: "a", Severity: SevInfo,
			Description: "d", Emitter: "e", PiiInDetail: true, DetailPassthroughKeys: passthrough},
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
}

// checkAgainstRowSchema checks line against spec/row-schema.json: the
// required fields, no field the schema does not name, and each field's
// type, const, enum and pattern.
func checkAgainstRowSchema(t *testing.T, line map[string]any) {
	t.Helper()
	b, err := os.ReadFile("../spec/row-schema.json")
	if err != nil {
		t.Fatalf("reading the row schema: %v", err)
	}
	var schema struct {
		Required   []string `json:"required"`
		Properties map[string]struct {
			Type    any      `json:"type"`
			Const   any      `json:"const"`
			Enum    []string `json:"enum"`
			Pattern string   `json:"pattern"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatalf("row schema: %v", err)
	}
	for _, k := range schema.Required {
		if _, ok := line[k]; !ok {
			t.Errorf("row lacks required field %q", k)
		}
	}
	typeOf := func(v any) string {
		switch x := v.(type) {
		case nil:
			return "null"
		case string:
			return "string"
		case bool:
			return "boolean"
		case map[string]any:
			return "object"
		case float64:
			if x == math.Trunc(x) {
				return "integer"
			}
			return "number"
		}
		return fmt.Sprintf("%T", v)
	}
	for k, v := range line {
		p, ok := schema.Properties[k]
		if !ok {
			t.Errorf("row field %q is not in the schema", k)
			continue
		}
		var types []string
		switch x := p.Type.(type) {
		case string:
			types = []string{x}
		case []any:
			for _, s := range x {
				types = append(types, s.(string))
			}
		}
		got := typeOf(v)
		okType := false
		for _, want := range types {
			okType = okType || got == want || (want == "number" && got == "integer")
		}
		if !okType {
			t.Errorf("row field %q is %s, schema wants %v", k, got, types)
		}
		if p.Const != nil && v != p.Const {
			t.Errorf("row field %q = %v, schema wants %v", k, v, p.Const)
		}
		if s, isStr := v.(string); isStr {
			if len(p.Enum) > 0 && !strings.Contains(","+strings.Join(p.Enum, ",")+",", ","+s+",") {
				t.Errorf("row field %q = %q is not one of %v", k, s, p.Enum)
			}
			if p.Pattern != "" && !regexp.MustCompile(p.Pattern).MatchString(s) {
				t.Errorf("row field %q = %q does not match %s", k, s, p.Pattern)
			}
		}
	}
}

func TestEmitRowMatchesRowSchema(t *testing.T) {
	registerTestCodes(t)
	registerPIICode(t, "plan")
	sink := initWithSink(t, Config{TenantID: "t1"})
	for _, code := range []Code{"USER_CREATED", "PII_CORE_ROW"} {
		if _, err := Emit(context.Background(), code, Target("u-1"),
			WithDetail(map[string]any{"plan": "pro", "password": "hunter2"})); err != nil {
			t.Fatalf("Emit(%s): %v", code, err)
		}
	}
	lines := auditLines(t, sink)
	if len(lines) != 2 {
		t.Fatalf("got %d audit lines, want 2", len(lines))
	}
	for _, line := range lines {
		checkAgainstRowSchema(t, line)
	}
	if d := lines[0]["detail"].(map[string]any); d["password"] != "***" || d["plan"] != "pro" {
		t.Errorf("detail = %v, want the password redacted and plan kept", d)
	}
	pii := lines[1]
	if pii["pii_in_detail"] != true {
		t.Errorf("pii_in_detail = %v, want true", pii["pii_in_detail"])
	}
	want := map[string]any{"plan": "pro", "_redacted": "***", "_pii_in_detail": true}
	if d := pii["detail"].(map[string]any); fmt.Sprint(d) != fmt.Sprint(want) {
		t.Errorf("PII detail = %v, want %v", d, want)
	}
}

// An unsealed row carries empty prev_hash and hash and no
// canonical_form_id, on stdout and as returned.
func TestEmitUnsealedChainFields(t *testing.T) {
	registerTestCodes(t)
	sink := initWithSink(t, Config{})
	row, err := Emit(context.Background(), "USER_CREATED", Target("u"))
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if row.PrevHash != "" || row.Hash != "" || row.CanonicalFormID != "" || row.MonotonicSeq != 0 {
		t.Errorf("returned row is not unsealed: %+v", row)
	}
	line := auditLines(t, sink)[0]
	if line["prev_hash"] != "" || line["hash"] != "" {
		t.Errorf("stdout prev_hash, hash = %v, %v; want both empty", line["prev_hash"], line["hash"])
	}
	if v, ok := line["canonical_form_id"]; ok {
		t.Errorf("an unsealed stdout line carries canonical_form_id %v", v)
	}
	if v, ok := line["shipped_at"]; !ok || v != nil {
		t.Errorf("stdout shipped_at = %v (present %v), want null", v, ok)
	}
}

var microTS = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$`)

func TestEmitTimestampIsMicroseconds(t *testing.T) {
	registerTestCodes(t)
	sink := initWithSink(t, Config{})
	for i := 0; i < 5; i++ {
		row, err := Emit(context.Background(), "USER_CREATED", Target("u"))
		if err != nil {
			t.Fatalf("Emit: %v", err)
		}
		if row.Timestamp.Nanosecond()%1000 != 0 || row.Timestamp.Location() != time.UTC {
			t.Fatalf("returned timestamp %v is not UTC microseconds", row.Timestamp)
		}
		if d := time.Since(row.Timestamp); d < 0 || d > time.Minute {
			t.Fatalf("timestamp %v is not now", row.Timestamp)
		}
	}
	for _, line := range auditLines(t, sink) {
		if ts, _ := line["timestamp"].(string); !microTS.MatchString(ts) {
			t.Errorf("stdout timestamp %q is not the canonical form", ts)
		}
	}
}

func TestEmitEmptyMethodIsSDK(t *testing.T) {
	registerTestCodes(t)
	initWithSink(t, Config{})
	row, err := Emit(context.Background(), "USER_CREATED", WithMethod(""))
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if row.Method != MethodSDK {
		t.Errorf("method = %q, want %q", row.Method, MethodSDK)
	}
	row, _ = Emit(context.Background(), "USER_CREATED", WithMethod(MethodCLI))
	if row.Method != MethodCLI {
		t.Errorf("method = %q, want %q", row.Method, MethodCLI)
	}
}

func TestEmitNilDetailIsEmptyObject(t *testing.T) {
	registerTestCodes(t)
	sink := initWithSink(t, Config{})
	row, err := Emit(context.Background(), "USER_CREATED", WithDetail(nil))
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if row.Detail == nil || len(row.Detail) != 0 {
		t.Errorf("detail = %#v, want an empty map", row.Detail)
	}
	if d, ok := auditLines(t, sink)[0]["detail"].(map[string]any); !ok || len(d) != 0 {
		t.Errorf("stdout detail = %v, want {}", auditLines(t, sink)[0]["detail"])
	}
}

// An EmitOption sets the fields an emit takes; ids, timestamp and the
// meta's fields come from fasten-core and the catalog.
func TestEmitOptionCannotSetCoreFields(t *testing.T) {
	registerTestCodes(t)
	initWithSink(t, Config{})
	forge := func(r *Row) {
		r.ID, r.OriginID, r.Action, r.Category = "evt-forged", "evt-forged", "forged", "forged"
		r.Timestamp = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
		r.Hash = "forged"
		r.Code = "USER_DELETED"
	}
	row, err := Emit(context.Background(), "USER_CREATED", forge)
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if !regexp.MustCompile(`^evt-[0-9a-f]{20}$`).MatchString(row.ID) || row.OriginID != row.ID {
		t.Errorf("id, origin_id = %q, %q; want a minted event id twice", row.ID, row.OriginID)
	}
	if row.Code != "USER_CREATED" || row.Action != "create" || row.Category != "account" || row.Hash != "" || row.Timestamp.Year() == 2001 {
		t.Errorf("an option overrode a core field: %+v", row)
	}
}

func TestEmitSeverityIsChecked(t *testing.T) {
	registerTestCodes(t)
	initWithSink(t, Config{})
	sev := func(s Severity) EmitOption { return func(r *Row) { r.Severity = s } }
	_, err := Emit(context.Background(), "USER_CREATED", sev("loud"))
	if err == nil {
		t.Fatal("Emit with severity loud succeeded")
	}
	if msg := err.Error(); strings.Contains(msg, "register") || !strings.Contains(msg, `severity="loud"`) ||
		!strings.HasPrefix(msg, "fasten: emit: ") {
		t.Errorf("error = %q, want an emit error naming the severity", msg)
	}
	row, err := Emit(context.Background(), "USER_CREATED", sev(SevCritical))
	if err != nil || row.Severity != SevCritical {
		t.Errorf("Emit with severity critical = %v, %v", row.Severity, err)
	}
}

func TestEmitRequestIDs(t *testing.T) {
	registerTestCodes(t)
	initWithSink(t, Config{})
	row, _ := Emit(context.Background(), "USER_CREATED")
	if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(row.RequestID) {
		t.Errorf("minted request id %q is not 12 hex digits", row.RequestID)
	}
	row, _ = Emit(WithRequestID(context.Background(), "req-1"), "USER_CREATED")
	if row.RequestID != "req-1" {
		t.Errorf("request id = %q, want req-1", row.RequestID)
	}
	row, _ = Emit(Background(context.Background()), "USER_CREATED")
	if !regexp.MustCompile(`^bg-svc-[0-9a-f]{12}$`).MatchString(row.RequestID) {
		t.Errorf("background request id = %q", row.RequestID)
	}
}

// A detail Go cannot encode reaches the row and the store as the
// unredactable marker; for a PII code only the kept keys count.
func TestEmitUnencodableDetailIsTheMarker(t *testing.T) {
	registerTestCodes(t)
	registerPIICode(t, "plan")
	resetGlobals(t)
	store := memSQLiteStore(t, "audit_unencodable")
	if err := Init(Config{ServiceID: "svc", NodeID: "node", AuditStore: store,
		AuditStoreFailureStrategy: "raise"}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	marker := map[string]any{"_redact_failed": true, "_summary": "<unredactable>"}
	piiMarker := map[string]any{"_redact_failed": true, "_summary": "<unredactable>",
		"_redacted": "***", "_pii_in_detail": true}
	cases := []struct {
		code   Code
		detail map[string]any
		want   map[string]any
	}{
		{"USER_CREATED", map[string]any{"x": math.NaN()}, marker},
		{"USER_CREATED", map[string]any{"ch": make(chan int)}, marker},
		{"PII_CORE_ROW", map[string]any{"plan": math.Inf(1)}, piiMarker},
		{"PII_CORE_ROW", map[string]any{"plan": "pro", "other": math.NaN()},
			map[string]any{"plan": "pro", "_redacted": "***", "_pii_in_detail": true}},
	}
	for _, c := range cases {
		row, err := Emit(context.Background(), c.code, WithDetail(c.detail))
		if err != nil {
			t.Fatalf("Emit(%s): %v", c.code, err)
		}
		if fmt.Sprint(row.Detail) != fmt.Sprint(c.want) {
			t.Errorf("%s detail = %v, want %v", c.code, row.Detail, c.want)
		}
		stored, err := store.Query(context.Background(), Filter{Code: c.code, Limit: 1})
		if err != nil || len(stored) != 1 || fmt.Sprint(stored[0].Detail) != fmt.Sprint(c.want) {
			t.Errorf("%s stored = %v, %v; want detail %v", c.code, stored, err, c.want)
		}
	}
}

// _truncated_bytes counts the detail as compact JSON with '<', '>' and '&'
// as one byte each.
func TestEmitCapMarkerCountsUnescapedBytes(t *testing.T) {
	registerTestCodes(t)
	t.Setenv("FASTEN_MAX_DETAIL_BYTES", "64")
	initWithSink(t, Config{})
	detail := map[string]any{"q": strings.Repeat("<&>", 30)}
	row, err := Emit(context.Background(), "USER_CREATED", WithDetail(detail))
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	size := len(`{"q":""}`) + 90
	want := fmt.Sprintf(`map[_max_detail_bytes:64 _summary:<truncated %d bytes; cap 64> _truncated:true _truncated_bytes:%d]`, size, size)
	if got := fmt.Sprint(row.Detail); got != want {
		t.Errorf("detail = %s, want %s", got, want)
	}
	if got := fmt.Sprint(RedactDetail(detail)); got != want {
		t.Errorf("RedactDetail = %s, want %s", got, want)
	}
}

// A FASTEN_MAX_DETAIL_BYTES Go cannot read as a positive int gives the
// default cap; it never breaks an emit or a log line.
func TestMaxDetailBytesOutOfRangeIsTheDefault(t *testing.T) {
	registerTestCodes(t)
	big := map[string]any{"blob": strings.Repeat("x", MaxDetailBytesDefault)}
	for _, v := range []string{"18446744073709551616", "9223372036854775808", "0", "-5", "abc", " 100", "1e3"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv("FASTEN_MAX_DETAIL_BYTES", v)
			sink := initWithSink(t, Config{})
			row, err := Emit(context.Background(), "USER_CREATED", WithDetail(big))
			if err != nil {
				t.Fatalf("Emit: %v", err)
			}
			if fmt.Sprint(row.Detail["_max_detail_bytes"]) != fmt.Sprint(MaxDetailBytesDefault) {
				t.Errorf("cap = %v, want the default", row.Detail["_max_detail_bytes"])
			}
			LogInfo(context.Background(), "tick", "n", 1)
			found := false
			for _, m := range sink.objects(t) {
				found = found || m["event"] == "tick"
			}
			if !found {
				t.Error("the log line was not written")
			}
		})
	}
}

func TestMintSentinelFromCore(t *testing.T) {
	for _, kind := range SentinelKinds {
		if s := MintSentinel(kind, "api"); !regexp.MustCompile(`^` + kind + `-api-[0-9a-f]{12}$`).MatchString(s) {
			t.Errorf("MintSentinel(%q) = %q", kind, s)
		}
	}
	if s := MintSentinel("bg", ""); !strings.HasPrefix(s, "bg-svc-") {
		t.Errorf("MintSentinel with no service id = %q", s)
	}
	for _, kind := range []string{"event", "nope"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("MintSentinel(%q) did not panic", kind)
				}
			}()
			MintSentinel(kind, "svc")
		}()
	}
}

func goodMeta(domain Domain) Meta {
	return Meta{Domain: domain, Category: "c", Action: "a", Severity: SevInfo, Description: "d", Emitter: "e"}
}

// A refused batch registers none of its codes, so each one registers
// after the batch is fixed.
func TestRegisterRefusedBatchKeepsNothing(t *testing.T) {
	clearBothRegistries()
	t.Cleanup(clearBothRegistries)
	bad := goodMeta("cat")
	bad.Severity = "loud"
	err := Register("cat", map[Code]Meta{"CAT_GOOD": goodMeta("cat"), "CAT_BAD": bad})
	if err == nil || !strings.Contains(err.Error(), `"CAT_BAD"`) || !strings.Contains(err.Error(), `severity="loud"`) {
		t.Fatalf("Register = %v, want a refusal naming CAT_BAD and its severity", err)
	}
	if _, ok := metaOf("CAT_GOOD"); ok {
		t.Fatal("a code of the refused batch is in the Go catalog")
	}
	if err := Register("cat", map[Code]Meta{"CAT_GOOD": goodMeta("cat")}); err != nil {
		t.Fatalf("Register after the refusal: %v", err)
	}
	badRet := goodMeta("cat")
	badRet.RetentionClass = "forever"
	if err := Register("cat", map[Code]Meta{"CAT_RET": badRet}); err == nil ||
		!strings.Contains(err.Error(), `retention_class="forever"`) {
		t.Errorf("Register with retention_class forever = %v", err)
	}
}

func TestLoadErrorsNameFileCodeAndField(t *testing.T) {
	cases := []struct{ name, yaml, want string }{
		{"severity", "domain: d\ncodes:\n  D_ONE:\n    severity: loud\n", `"D_ONE": severity="loud"`},
		{"retention", "domain: d\ncodes:\n  D_ONE:\n    retention_class: forever\n", `"D_ONE": retention_class="forever"`},
		{"key", "domain: d\ncodes:\n  d_one:\n    severity: info\n", `"d_one" must be UPPER_SNAKE_CASE`},
		{"domain", "domain: d\ncodes:\n  D_ONE:\n    domain: other\n", `"D_ONE" declares domain="other"`},
		{"type", "domain: d\ncodes:\n  D_ONE:\n    high_volume: maybe\n", "D_ONE: high_volume: yaml: unmarshal errors:\n  line 4:"},
		{"later field", "domain: d\ncodes:\n  D_TWO:\n    category: [a]\n  D_ONE:\n    severity: info\n    pii_in_detail: often\n",
			"D_ONE: pii_in_detail: yaml: unmarshal errors:\n  line 7:"},
		{"passthrough", "domain: d\ncodes:\n  D_ONE:\n    detail_passthrough_keys: [1]\n", "D_ONE: detail_passthrough_keys must be a list of strings"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetYAMLState(t)
			path := writeYAML(t, c.yaml)
			err := Load(path)
			if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Load = %v, want an error naming %s and %s", err, path, c.want)
			}
			if strings.Contains(err.Error(), "register:") {
				t.Errorf("Load error reads as a register error: %v", err)
			}
		})
	}
}

func TestLoadNormalizesThroughCore(t *testing.T) {
	resetYAMLState(t)
	path := writeYAML(t, "domain: d\nemitter: e\ncodes:\n  D_PII:\n    retention_class: long\n    pii_in_detail: true\n  D_PLAIN: {}\n")
	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	pii, _ := metaOf("D_PII")
	plain, _ := metaOf("D_PLAIN")
	if pii.RetentionClass != RetShort || pii.ID != "D_PII" || pii.Emitter != "e" {
		t.Errorf("D_PII = %+v, want retention short, id and emitter filled", pii)
	}
	if plain.Severity != SevInfo || plain.RetentionClass != RetMedium {
		t.Errorf("D_PLAIN = %+v, want severity info and retention medium", plain)
	}
}

// Reload refuses a file that now holds a code added with Register, as Load
// does, and keeps the catalog it had.
func TestReloadRefusesARegisteredCode(t *testing.T) {
	resetYAMLState(t)
	path := writeYAML(t, fleetYAML)
	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := Register("fleet", map[Code]Meta{"FLEET_EXTRA": goodMeta("fleet")}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := os.WriteFile(path, []byte(fleetYAML+"  FLEET_EXTRA:\n    severity: critical\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := Reload()
	if err == nil || !strings.Contains(err.Error(), `duplicate code "FLEET_EXTRA" (already registered with Register)`) {
		t.Fatalf("Reload = %v, want a duplicate-code error", err)
	}
	if m, _ := metaOf("FLEET_EXTRA"); m.Severity != SevInfo {
		t.Errorf("FLEET_EXTRA severity = %q, want the registered info", m.Severity)
	}
}
