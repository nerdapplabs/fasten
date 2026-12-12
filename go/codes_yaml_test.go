package fasten

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fleetYAML = `
domain: fleet
emitter: fleet-service
codes:
  FLEET_NODE_REGISTERED:
    category: node.lifecycle
    action: registered
    severity: info
    description: Node claimed and registered
  FLEET_DEPLOY_FAILED:
    category: deploy
    action: failed
    severity: error
    retention_class: long
    description: Deployment failed on node
`

// resetYAMLState clears yaml-loader state between tests.
func resetYAMLState(t *testing.T) {
	t.Helper()
	clearBothRegistries()
	t.Cleanup(clearBothRegistries)
}

func writeYAML(t *testing.T, contents string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "fleet.codes.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatalf("writeYAML: %v", err)
	}
	return path
}

func TestLoad_RoundTrip(t *testing.T) {
	resetYAMLState(t)
	path := writeYAML(t, fleetYAML)
	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	m, ok := metaOf("FLEET_NODE_REGISTERED")
	if !ok {
		t.Fatal("FLEET_NODE_REGISTERED not in registry")
	}
	if m.Domain != "fleet" || m.Action != "registered" || m.Severity != SevInfo {
		t.Fatalf("unexpected meta: %+v", m)
	}
	m2, _ := metaOf("FLEET_DEPLOY_FAILED")
	if m2.Severity != SevError || m2.RetentionClass != RetLong {
		t.Fatalf("unexpected meta: %+v", m2)
	}
}

func TestLoad_InvalidSeverity(t *testing.T) {
	resetYAMLState(t)
	path := writeYAML(t, `
domain: x
codes:
  BAD_CODE:
    severity: huge
`)
	err := Load(path)
	if err == nil || !strings.Contains(err.Error(), `severity="huge"`) {
		t.Fatalf("expected severity error, got %v", err)
	}
}

func TestLoad_LowercaseKey(t *testing.T) {
	resetYAMLState(t)
	path := writeYAML(t, `
domain: x
codes:
  lowercase_bad:
    severity: info
`)
	err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "UPPER_SNAKE_CASE") {
		t.Fatalf("expected key-shape error, got %v", err)
	}
}

func TestReload_RemovesCodes(t *testing.T) {
	resetYAMLState(t)
	path := writeYAML(t, fleetYAML)
	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, ok := metaOf("FLEET_DEPLOY_FAILED"); !ok {
		t.Fatal("FLEET_DEPLOY_FAILED missing pre-reload")
	}

	// Rewrite the file: drop FLEET_DEPLOY_FAILED.
	trimmed := `
domain: fleet
codes:
  FLEET_NODE_REGISTERED:
    category: node.lifecycle
    action: registered
    severity: info
    description: x
`
	if err := os.WriteFile(path, []byte(trimmed), 0o644); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if err := Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if _, ok := metaOf("FLEET_DEPLOY_FAILED"); ok {
		t.Fatal("FLEET_DEPLOY_FAILED should be gone after reload")
	}
	if _, ok := metaOf("FLEET_NODE_REGISTERED"); !ok {
		t.Fatal("FLEET_NODE_REGISTERED missing after reload")
	}
}

func TestReload_FaultTolerant(t *testing.T) {
	resetYAMLState(t)
	path := writeYAML(t, fleetYAML)
	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	snapshot := map[Code]Meta{}
	for _, k := range []Code{"FLEET_NODE_REGISTERED", "FLEET_DEPLOY_FAILED"} {
		m, ok := metaOf(k)
		if !ok {
			t.Fatalf("%s not loaded", k)
		}
		snapshot[k] = m
	}

	// Corrupt the yaml with an invalid severity
	if err := os.WriteFile(path, []byte(`
domain: fleet
codes:
  FLEET_NODE_REGISTERED:
    severity: completely_bogus
`), 0o644); err != nil {
		t.Fatalf("corrupt write: %v", err)
	}
	if err := Reload(); err == nil {
		t.Fatal("expected reload to error on bad severity")
	}

	// Live registry must be unchanged.
	for k, v := range snapshot {
		if got, ok := metaOf(k); !ok || got.Severity != v.Severity {
			t.Fatalf("registry mutated by failed reload: key=%s", k)
		}
	}
}

func TestReload_PreservesProgrammatic(t *testing.T) {
	resetYAMLState(t)
	path := writeYAML(t, fleetYAML)
	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}

	// Add a programmatic code (different domain, not in yaml)
	if err := Register("extra", map[Code]Meta{
		"EXTRA_PROG_CODE": {Domain: "extra", Category: "x", Action: "x",
			Severity: SevInfo, Description: "x", Emitter: "t"},
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Modify yaml + reload
	if err := os.WriteFile(path, []byte(`
domain: fleet
codes:
  FLEET_NODE_REGISTERED:
    severity: info
    description: x
`), 0o644); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if err := Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	if _, ok := metaOf("EXTRA_PROG_CODE"); !ok {
		t.Fatal("programmatic EXTRA_PROG_CODE lost across reload")
	}
	if _, ok := metaOf("FLEET_NODE_REGISTERED"); !ok {
		t.Fatal("FLEET_NODE_REGISTERED lost across reload")
	}
	if _, ok := metaOf("FLEET_DEPLOY_FAILED"); ok {
		t.Fatal("FLEET_DEPLOY_FAILED should be removed by reload")
	}
}

func TestReload_NoOpWithoutLoad(t *testing.T) {
	resetYAMLState(t)
	if err := Reload(); err != nil {
		t.Fatalf("Reload with no prior Load should be no-op, got %v", err)
	}
}

// Load and Reload took yamlMu and regMu in opposite orders, so running them
// at once could deadlock, and Reload could publish a registry built from a
// path list that a Load had just extended, dropping that Load's codes.
func TestLoadRacingReloadNeitherDeadlocksNorDropsCodes(t *testing.T) {
	resetYAMLState(t)
	if err := Load(writeYAML(t, fleetYAML)); err != nil {
		t.Fatalf("Load: %v", err)
	}
	const n = 20
	paths := make([]string, n)
	for i := range paths {
		code := "RACE_CODE_" + itoa(i)
		paths[i] = writeYAML(t, "domain: race\nemitter: race\ncodes:\n  "+code+
			":\n    category: race\n    action: run\n    severity: info\n    description: race\n")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		finished := make(chan struct{}, 2*n)
		for i := 0; i < n; i++ {
			go func(p string) { _ = Load(p); finished <- struct{}{} }(paths[i])
			go func() { _ = Reload(); finished <- struct{}{} }()
		}
		for i := 0; i < 2*n; i++ {
			<-finished
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Load and Reload deadlocked")
	}
	for i := 0; i < n; i++ {
		if _, ok := metaOf(Code("RACE_CODE_" + itoa(i))); !ok {
			t.Fatalf("RACE_CODE_%d was loaded but is missing after the reloads", i)
		}
	}
}

// A yaml code is not in fasten-core, so core would accept a Register of it;
// Register refuses it instead, as Load refuses a registered code, and the
// yaml code stays.
func TestRegisterRefusesACodeLoadedFromYAML(t *testing.T) {
	resetYAMLState(t)
	if err := Load(writeYAML(t, fleetYAML)); err != nil {
		t.Fatalf("Load: %v", err)
	}
	err := Register("fleet", map[Code]Meta{
		"FLEET_DEPLOY_FAILED":   {Domain: "fleet", Category: "c", Action: "a", Severity: SevInfo},
		"FLEET_NODE_REGISTERED": {Domain: "fleet", Category: "c", Action: "a", Severity: SevInfo},
	})
	if err == nil || !strings.Contains(err.Error(), `duplicate code "FLEET_DEPLOY_FAILED" (already loaded from `) {
		t.Fatalf("Register of yaml codes = %v, want a duplicate-code error naming the file", err)
	}
	if m, _ := metaOf("FLEET_DEPLOY_FAILED"); m.Severity != SevError || m.Action != "failed" {
		t.Fatalf("the yaml code was replaced: %+v", m)
	}
	if err := Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if _, ok := metaOf("FLEET_DEPLOY_FAILED"); !ok {
		t.Fatal("FLEET_DEPLOY_FAILED gone after Reload")
	}
}

// Register and Load of one code racing: exactly one of them wins, never both.
func TestRegisterAndLoadOfOneCodeRacing(t *testing.T) {
	for range 20 {
		resetYAMLState(t)
		path := writeYAML(t, fleetYAML)
		errs := make(chan error, 2)
		go func() { errs <- Load(path) }()
		go func() {
			errs <- Register("fleet", map[Code]Meta{
				"FLEET_DEPLOY_FAILED": {Domain: "fleet", Category: "c", Action: "a", Severity: SevInfo},
			})
		}()
		a, b := <-errs, <-errs
		if (a == nil) == (b == nil) {
			t.Fatalf("Load and Register of one code: %v, %v; want exactly one error", a, b)
		}
	}
}

// Meta's own JSON form is Go's default; fasten-core's keys stay internal.
func TestMetaJSONKeepsGoFieldNames(t *testing.T) {
	b, err := json.Marshal(Meta{ID: "X_Y", HighVolume: true, RetentionClass: RetShort})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["ID"] != "X_Y" || m["HighVolume"] != true || m["RetentionClass"] != "short" || m["high_volume"] != nil {
		t.Fatalf("Meta JSON = %s", b)
	}
	var back Meta
	if err := json.Unmarshal(b, &back); err != nil || !back.HighVolume || back.RetentionClass != RetShort {
		t.Fatalf("round trip = %+v, %v", back, err)
	}
}

// DeclaredUnused and HighVolume go to fasten-core with the code and come
// back from it, from Register and from a catalog file.
func TestMeta_DeclaredUnusedRoundTrips(t *testing.T) {
	resetYAMLState(t)
	if err := Register("probe", map[Code]Meta{
		"PROBE_UNUSED": {Domain: "probe", Category: "c", Action: "a", DeclaredUnused: true, HighVolume: true},
		"PROBE_USED":   {Domain: "probe", Category: "c", Action: "a"},
	}); err != nil {
		t.Fatal(err)
	}
	if m, _ := metaOf("PROBE_UNUSED"); !m.DeclaredUnused || !m.HighVolume {
		t.Fatalf("PROBE_UNUSED: %+v", m)
	}
	if m, _ := metaOf("PROBE_USED"); m.DeclaredUnused {
		t.Fatalf("PROBE_USED: %+v", m)
	}
	path := writeYAML(t, "domain: yprobe\ncodes:\n  YPROBE_UNUSED:\n    category: c\n    action: a\n    severity: info\n    description: d\n    emitter: e\n    declared_unused: true\n")
	if err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if m, _ := metaOf("YPROBE_UNUSED"); !m.DeclaredUnused {
		t.Fatalf("YPROBE_UNUSED: %+v", m)
	}
}
