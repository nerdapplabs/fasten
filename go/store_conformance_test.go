package fasten

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// spec/store-conformance.json on Go's stores: what every audit store does.
// fasten-core's stores pass every case; knownDifferences lists where Go's
// own stores differ today. Each entry goes when Go's stores are
// fasten-core's, and the list must then be empty.

// conformStore is what the corpus drives; Sources is optional.
type conformStore interface {
	AllocateAndInsertOriginated(ctx context.Context, row Row) (Row, error)
	InsertOriginated(ctx context.Context, row Row) error
	Query(ctx context.Context, f Filter) ([]Row, error)
	CountFiltered(ctx context.Context, f Filter) (int, error)
	Search(ctx context.Context, q, since, until, tenantID string, limit int) ([]Row, error)
	ChainTail(ctx context.Context, sourceNodeID string, limit int) ([]Row, error)
	ListUnshipped(ctx context.Context, limit int) ([]Row, error)
	MarkShipped(ctx context.Context, ids []string) error
	Purge(ctx context.Context, before time.Time, respectUnshipped bool) (int, error)
	ListRedactionCandidates(ctx context.Context, before time.Time, codes []Code) ([]RedactionCandidate, int, error)
	RedactRows(ctx context.Context, ids []string) ([]string, error)
}

type conformSources interface {
	Sources(ctx context.Context, since, until time.Time) ([]map[string]any, error)
}

// "backend|case|step": what Go's store does there instead.
var knownDifferences = map[string]string{
	"sqlite|" + conformDupID + "|2":             "a different row under a stored id is taken without an error, and lost",
	"postgres|" + conformDupID + "|2":           "a different row under a stored id is taken without an error, and lost",
	"sqlite|" + conformOwnSeq + "|1":            "a row at a taken seq is taken without an error, and lost",
	"sqlite|" + conformReads + "|10":            "an empty TenantID is no tenant filter, so rows without a tenant cannot be asked for",
	"postgres|" + conformReads + "|10":          "an empty TenantID is no tenant filter, so rows without a tenant cannot be asked for",
	"sqlite|search ignores case beyond ASCII|2": "SQLite's lower() folds ASCII letters only",
	"postgres|" + conformSourcesCase + "|3":     "PostgresStore has no Sources",
}

const (
	conformDupID       = "the same row again is stored once; a different row under its id is refused"
	conformOwnSeq      = "a row with a seq of its own is stored as given; one at a taken seq is refused"
	conformReads       = "reads are newest first, with exact filters and paging"
	conformSourcesCase = "sources count rows per node, service and tenant"
)

type conformCorpus struct {
	RowDefaults map[string]any `json:"row_defaults"`
	Cases       []struct {
		Name  string           `json:"name"`
		Steps []map[string]any `json:"steps"`
	} `json:"cases"`
}

func loadConformCorpus(t *testing.T) conformCorpus {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "spec", "store-conformance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c conformCorpus
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// noLimit stands for the corpus' 0, which is no limit, as in fasten-core.
const noLimit = 1_000_000

func conformTime(v any) time.Time {
	s, _ := v.(string)
	if s == "" {
		return time.Time{}
	}
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return ts
}

func conformInt(v any) int {
	f, _ := v.(float64)
	return int(f)
}

func conformStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func conformRow(defaults, over map[string]any) Row {
	m := map[string]any{}
	for k, v := range defaults {
		m[k] = v
	}
	for k, v := range over {
		m[k] = v
	}
	if _, ok := m["origin_id"]; !ok {
		m["origin_id"] = m["id"]
	}
	b, _ := json.Marshal(m)
	var r Row
	if err := json.Unmarshal(b, &r); err != nil {
		panic(err)
	}
	return r
}

func conformFilter(v any) Filter {
	m, _ := v.(map[string]any)
	str := func(k string) string { s, _ := m[k].(string); return s }
	f := Filter{
		RequestID:    str("request_id"),
		Code:         Code(str("code")),
		SourceNodeID: str("source_node_id"),
		TenantID:     str("tenant_id"),
		Actor:        str("actor"),
		Since:        conformTime(m["since"]),
		Until:        conformTime(m["until"]),
		Limit:        conformInt(m["limit"]),
		Offset:       conformInt(m["offset"]),
		AfterSeq:     int64(conformInt(m["after_seq"])),
	}
	if f.Limit == 0 {
		f.Limit = noLimit
	}
	return f
}

func rowIDs(rows []Row) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return out
}

// sameJSON compares two values as JSON sees them.
func sameJSON(a, b any) bool {
	norm := func(v any) any {
		buf, _ := json.Marshal(v)
		var out any
		_ = json.Unmarshal(buf, &out)
		return out
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

func findRow(ctx context.Context, s conformStore, id string) (Row, error) {
	rows, err := s.Query(ctx, Filter{Limit: noLimit})
	if err != nil {
		return Row{}, err
	}
	for _, r := range rows {
		if r.ID == id {
			return r, nil
		}
	}
	return Row{}, fmt.Errorf("no row %s", id)
}

// conformStep runs one step; a non-nil error is a difference from the corpus.
func conformStep(ctx context.Context, s conformStore, defaults, step map[string]any, hashes map[string]string) error {
	expect := step["expect"]
	want, _ := expect.(map[string]any)
	switch step["op"] {
	case "insert":
		r := conformRow(defaults, step["row"].(map[string]any))
		var stored Row
		var err error
		if r.MonotonicSeq == 0 {
			stored, err = s.AllocateAndInsertOriginated(ctx, r)
		} else if err = s.InsertOriginated(ctx, r); err == nil {
			stored, err = findRow(ctx, s, r.ID)
		}
		if err != nil {
			if expect != "rejected" {
				return fmt.Errorf("refused: %v", err)
			}
			if !rejectsRow(err) {
				return fmt.Errorf("refused, but not as a row that cannot be stored: %v", err)
			}
			return nil
		}
		if expect == "rejected" {
			return fmt.Errorf("stored, expected a refusal")
		}
		if v, ok := want["monotonic_seq"]; ok && stored.MonotonicSeq != int64(conformInt(v)) {
			return fmt.Errorf("seq %d, want %v", stored.MonotonicSeq, v)
		}
		if v, ok := want["prev_hash"]; ok && stored.PrevHash != v {
			return fmt.Errorf("prev_hash %q, want %v", stored.PrevHash, v)
		}
		if v, ok := want["prev_is"].(string); ok && stored.PrevHash != hashes[v] {
			return fmt.Errorf("prev_hash %q, want %s's hash", stored.PrevHash, v)
		}
		if v, ok := want["sealed"].(bool); ok && (stored.Hash != "") != v {
			return fmt.Errorf("sealed %v, want %v", stored.Hash != "", v)
		}
		hashes[r.ID] = stored.Hash
		return nil
	case "query":
		rows, err := s.Query(ctx, conformFilter(step["filter"]))
		if err != nil {
			return err
		}
		if got := rowIDs(rows); !sameJSON(got, want["ids"]) {
			return fmt.Errorf("ids %v, want %v", got, want["ids"])
		}
	case "count":
		n, err := s.CountFiltered(ctx, conformFilter(step["filter"]))
		if err != nil {
			return err
		}
		if n != conformInt(want["count"]) {
			return fmt.Errorf("count %d, want %v", n, want["count"])
		}
	case "search":
		q, _ := step["q"].(string)
		since, _ := step["since"].(string)
		until, _ := step["until"].(string)
		tenant, _ := step["tenant_id"].(string)
		limit := conformInt(step["limit"])
		if limit == 0 {
			limit = noLimit
		}
		rows, err := s.Search(ctx, q, since, until, tenant, limit)
		if err != nil {
			return err
		}
		if got := rowIDs(rows); !sameJSON(got, want["ids"]) {
			return fmt.Errorf("ids %v, want %v", got, want["ids"])
		}
	case "sources":
		src, ok := s.(conformSources)
		if !ok {
			return fmt.Errorf("the store has no Sources")
		}
		all, err := src.Sources(ctx, time.Time{}, time.Time{})
		if err != nil {
			return err
		}
		keys := []string{"source_node_id", "service_id", "tenant_id", "rows", "first_seen", "last_seen"}
		got := []map[string]any{}
		for _, m := range all {
			g := map[string]any{}
			for _, k := range keys {
				g[k] = m[k]
			}
			got = append(got, g)
		}
		if !sameJSON(got, want["sources"]) {
			return fmt.Errorf("sources %v, want %v", got, want["sources"])
		}
	case "chain_tail":
		rows, err := s.ChainTail(ctx, step["node"].(string), conformInt(step["limit"]))
		if err != nil {
			return err
		}
		if got := rowIDs(rows); !sameJSON(got, want["ids"]) {
			return fmt.Errorf("ids %v, want %v", got, want["ids"])
		}
	case "list_unshipped":
		rows, err := s.ListUnshipped(ctx, conformInt(step["limit"]))
		if err != nil {
			return err
		}
		if got := rowIDs(rows); !sameJSON(got, want["ids"]) {
			return fmt.Errorf("ids %v, want %v", got, want["ids"])
		}
	case "mark_shipped":
		return s.MarkShipped(ctx, conformStrings(step["ids"]))
	case "purge":
		n, err := s.Purge(ctx, conformTime(step["before"]), step["respect_unshipped"].(bool))
		if err != nil {
			return err
		}
		if n != conformInt(want["deleted"]) {
			return fmt.Errorf("deleted %d, want %v", n, want["deleted"])
		}
	case "redaction_candidates":
		var codes []Code
		for _, c := range conformStrings(step["codes"]) {
			codes = append(codes, Code(c))
		}
		found, skipped, err := s.ListRedactionCandidates(ctx, conformTime(step["before"]), codes)
		if err != nil {
			return err
		}
		got := []string{}
		for _, c := range found {
			got = append(got, c.ID)
		}
		if !sameJSON(got, want["ids"]) || skipped != conformInt(want["skipped"]) {
			return fmt.Errorf("ids %v skipped %d, want %v skipped %v", got, skipped, want["ids"], want["skipped"])
		}
	case "redact":
		_, err := s.RedactRows(ctx, conformStrings(step["ids"]))
		return err
	case "detail":
		r, err := findRow(ctx, s, step["id"].(string))
		if err != nil {
			return err
		}
		if !sameJSON(r.Detail, want["detail"]) {
			return fmt.Errorf("detail %v, want %v", r.Detail, want["detail"])
		}
	case "verify":
		rows, err := s.ChainTail(ctx, step["node"].(string), noLimit)
		if err != nil {
			return err
		}
		v := VerifyChain(rows)
		sealed := 0
		for _, r := range rows {
			if r.Hash != "" {
				sealed++
			}
		}
		if v.OK != want["ok"] || v.TotalRows != conformInt(want["total"]) || sealed != conformInt(want["sealed"]) {
			return fmt.Errorf("ok %v total %d sealed %d (%s), want %v", v.OK, v.TotalRows, sealed, v.Reason, want)
		}
	default:
		return fmt.Errorf("unknown op %v", step["op"])
	}
	return nil
}

func runConformance(t *testing.T, backend string, open func(t *testing.T, table string) conformStore) {
	t.Helper()
	c := loadConformCorpus(t)
	ctx := context.Background()
	var failures, noLongerDiffer []string
	for n, cs := range c.Cases {
		s := open(t, fmt.Sprintf("conform_%d_%d", n, time.Now().UnixNano()))
		hashes := map[string]string{}
		for i, step := range cs.Steps {
			key := fmt.Sprintf("%s|%s|%d", backend, cs.Name, i)
			err := conformStep(ctx, s, c.RowDefaults, step, hashes)
			why, known := knownDifferences[key]
			switch {
			case err != nil && !known:
				failures = append(failures, fmt.Sprintf("%s: step %d (%v): %v", cs.Name, i, step["op"], err))
			case err == nil && known:
				noLongerDiffer = append(noLongerDiffer, fmt.Sprintf("%s: step %d: %s", cs.Name, i, why))
			}
		}
	}
	if len(failures) > 0 {
		t.Errorf("%s:\n%s", backend, strings.Join(failures, "\n"))
	}
	if len(noLongerDiffer) > 0 {
		t.Errorf("%s: known differences that no longer differ:\n%s", backend, strings.Join(noLongerDiffer, "\n"))
	}
}

func TestSQLiteStoreConforms(t *testing.T) {
	runConformance(t, "sqlite", func(t *testing.T, table string) conformStore {
		db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), table+".db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		s, err := NewSQLiteStore(db, table)
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}
