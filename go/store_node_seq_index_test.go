package fasten

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"modernc.org/sqlite"
)

// pythonAuditDDL is the audit table the Python store creates (Python's
// store/sqlite.py and store/postgres.py), with seqType INTEGER on SQLite and
// BIGINT on Postgres. It has no pii_in_detail or wire_version column.
const pythonAuditDDL = `CREATE TABLE %[1]s (
    id               TEXT PRIMARY KEY,
    origin_id        TEXT NOT NULL,
    monotonic_seq    %[2]s NOT NULL,
    timestamp        TEXT NOT NULL,
    code             TEXT NOT NULL,
    action           TEXT NOT NULL,
    severity         TEXT NOT NULL,
    service_id       TEXT NOT NULL,
    source_node_id   TEXT NOT NULL,
    tenant_id        TEXT,
    actor            TEXT NOT NULL,
    actor_kind       TEXT NOT NULL,
    target           TEXT NOT NULL,
    category         TEXT NOT NULL,
    domain           TEXT NOT NULL,
    method           TEXT NOT NULL,
    request_id       TEXT NOT NULL,
    detail           TEXT NOT NULL,
    shipped_at       TEXT,
    canonical_form_id TEXT NOT NULL DEFAULT '1',
    detail_salt       TEXT,
    detail_commitment TEXT,
    prev_hash        TEXT NOT NULL DEFAULT 'genesis',
    hash             TEXT NOT NULL DEFAULT ''
)`

// pythonTable creates a table as the Python store does, with its plain
// node-seq index when withIndex is set, and two unchained rows on one node.
// Python writes unchained rows at seq 0, so the table repeats a seq.
func pythonTable(t *testing.T, db *sql.DB, table, bare, seqType string, withIndex bool) {
	t.Helper()
	stmts := []string{fmt.Sprintf(pythonAuditDDL, table, seqType)}
	if withIndex {
		stmts = append(stmts, fmt.Sprintf(
			"CREATE INDEX idx_%s_node_seq ON %s(source_node_id, monotonic_seq)", bare, table))
	}
	for _, id := range []string{"evt-00000000000000000001", "evt-00000000000000000002"} {
		stmts = append(stmts, fmt.Sprintf(`INSERT INTO %s (id, origin_id, monotonic_seq, timestamp,
			code, action, severity, service_id, source_node_id, actor, actor_kind, target,
			category, domain, method, request_id, detail)
			VALUES ('%s', '%s', 0, '2026-11-30T10:00:00.000000Z', 'X', 'a', 'info', 'svc',
			'node-1', 'u', 'user', 't', 'c', 'd', 'sdk', 'abcdef012345', '{}')`, table, id, id))
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// nodeSeqRow is a row for AllocateAndInsertOriginated on node-1.
func nodeSeqRow(id string) Row {
	return Row{
		ID: id, OriginID: id, Timestamp: time.Now().UTC(),
		Code: "USER_CREATED", Action: "create", Severity: SevInfo,
		ServiceID: "svc", SourceNodeID: "node-1", Actor: "alice", ActorKind: "user",
		Target: "u-42", Category: "account", Domain: "user", Method: "sdk",
		RequestID: "abcdef012345", Detail: map[string]any{"k": "v"},
	}
}

// allocatesAChain checks that a store allocates and chains two new rows on
// node-1, which already holds unchained rows at seq 0.
func allocatesAChain(t *testing.T, alloc func(context.Context, Row) (Row, error)) {
	t.Helper()
	ctx := context.Background()
	first, err := alloc(ctx, nodeSeqRow("evt-a0000000000000000001"))
	if err != nil {
		t.Fatalf("first insert: %v", err)
	}
	second, err := alloc(ctx, nodeSeqRow("evt-a0000000000000000002"))
	if err != nil {
		t.Fatalf("second insert: %v", err)
	}
	if first.MonotonicSeq != 1 || second.MonotonicSeq != 2 {
		t.Fatalf("seqs = %d, %d, want 1, 2", first.MonotonicSeq, second.MonotonicSeq)
	}
	if first.PrevHash != "genesis" || second.PrevHash != first.Hash || first.Hash == "" {
		t.Fatalf("chain: first prev=%q hash=%q, second prev=%q",
			first.PrevHash, first.Hash, second.PrevHash)
	}
}

// sqliteNodeSeqIndexes maps each index on table whose first two columns are
// (source_node_id, monotonic_seq) to whether it is unique.
func sqliteNodeSeqIndexes(t *testing.T, db *sql.DB, table string) map[string]bool {
	t.Helper()
	rows, err := db.Query(`SELECT l.name, l."unique" FROM pragma_index_list(?, 'main') l
		WHERE (SELECT name FROM pragma_index_info(l.name, 'main') WHERE seqno = 0) = 'source_node_id'
		  AND (SELECT name FROM pragma_index_info(l.name, 'main') WHERE seqno = 1) = 'monotonic_seq'`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		var unique int
		if err := rows.Scan(&name, &unique); err != nil {
			t.Fatal(err)
		}
		out[name] = unique == 1
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// onlyUnique fails unless got holds exactly one index, and it is unique.
func onlyUnique(t *testing.T, got map[string]bool) {
	t.Helper()
	if len(got) != 1 {
		t.Fatalf("node-seq indexes = %v, want exactly one, unique", got)
	}
	for _, unique := range got {
		if !unique {
			t.Fatalf("node-seq indexes = %v, want exactly one, unique", got)
		}
	}
}

// onlyPlain fails unless got holds exactly the plain index name.
func onlyPlain(t *testing.T, got map[string]bool, name string) {
	t.Helper()
	if unique, ok := got[name]; len(got) != 1 || !ok || unique {
		t.Fatalf("node-seq indexes = %v, want only a plain %s", got, name)
	}
}

func openMemSQLite(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

func TestSQLiteStoreNewTableGetsUniqueNodeSeqIndex(t *testing.T) {
	db := openMemSQLite(t)
	// The second open finds the table's own unique index, as it would one
	// fasten-core created, and adds nothing.
	for range 2 {
		if _, err := NewSQLiteStore(db, "audit_new"); err != nil {
			t.Fatal(err)
		}
	}
	onlyUnique(t, sqliteNodeSeqIndexes(t, db, "audit_new"))
}

func TestSQLiteStoreOpensPythonTableThatRepeatsASeq(t *testing.T) {
	db := openMemSQLite(t)
	pythonTable(t, db, "audit_py", "audit_py", "INTEGER", true)
	store, err := NewSQLiteStore(db, "audit_py")
	if err != nil {
		t.Fatalf("NewSQLiteStore on a Python table: %v", err)
	}
	onlyPlain(t, sqliteNodeSeqIndexes(t, db, "audit_py"), "idx_audit_py_node_seq")
	allocatesAChain(t, store.AllocateAndInsertOriginated)
}

func TestSQLiteStoreAddsAPlainNodeSeqIndexToATableWithout(t *testing.T) {
	db := openMemSQLite(t)
	pythonTable(t, db, "audit_old", "audit_old", "INTEGER", false)
	if _, err := NewSQLiteStore(db, "audit_old"); err != nil {
		t.Fatalf("NewSQLiteStore on a table with no node-seq index: %v", err)
	}
	onlyPlain(t, sqliteNodeSeqIndexes(t, db, "audit_old"), "idx_audit_old_node_seq")
}

func TestSQLiteStoreDuplicateSeqFailsOnATableItCreated(t *testing.T) {
	db := openMemSQLite(t)
	if _, err := NewSQLiteStore(db, "audit_dup"); err != nil {
		t.Fatal(err)
	}
	insert := `INSERT INTO audit_dup (id, origin_id, monotonic_seq, timestamp, code, action,
		severity, service_id, source_node_id, actor, actor_kind, target, category, domain,
		method, request_id, detail) VALUES (?, ?, 7, 't', 'X', 'a', 'info', 's', 'node-1',
		'u', 'user', 't', 'c', 'd', 'sdk', 'r', '{}')`
	if _, err := db.Exec(insert, "evt-a", "evt-a"); err != nil {
		t.Fatal(err)
	}
	_, err := db.Exec(insert, "evt-b", "evt-b")
	var se *sqlite.Error
	if !errors.As(err, &se) || se.Code() != 2067 { // SQLITE_CONSTRAINT_UNIQUE
		t.Fatalf("second row at the same (node, seq) = %v, want SQLITE_CONSTRAINT_UNIQUE", err)
	}
}

func TestSQLiteStoreKeepsAnOlderGoTablesUniqueIndex(t *testing.T) {
	// Go used to add a named unique index on every open, not a table
	// constraint.
	db := openMemSQLite(t)
	for _, q := range []string{
		fmt.Sprintf(pythonAuditDDL, "audit_oldgo", "INTEGER"),
		"CREATE UNIQUE INDEX uq_audit_oldgo_node_seq ON audit_oldgo(source_node_id, monotonic_seq)",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if _, err := NewSQLiteStore(db, "audit_oldgo"); err != nil {
			t.Fatal(err)
		}
	}
	got := sqliteNodeSeqIndexes(t, db, "audit_oldgo")
	if len(got) != 1 || !got["uq_audit_oldgo_node_seq"] {
		t.Fatalf("node-seq indexes = %v, want only unique uq_audit_oldgo_node_seq", got)
	}
}

func TestSQLiteStoreAReversedIndexIsNotANodeSeqIndex(t *testing.T) {
	db := openMemSQLite(t)
	pythonTable(t, db, "audit_rev", "audit_rev", "INTEGER", false)
	if _, err := db.Exec("CREATE INDEX rev_audit ON audit_rev(monotonic_seq, source_node_id)"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSQLiteStore(db, "audit_rev"); err != nil {
		t.Fatal(err)
	}
	onlyPlain(t, sqliteNodeSeqIndexes(t, db, "audit_rev"), "idx_audit_rev_node_seq")
}

func TestSQLiteStoreAnIndexHoldingTheNameIsAnError(t *testing.T) {
	db := openMemSQLite(t)
	pythonTable(t, db, "audit_squat", "audit_squat", "INTEGER", false)
	if _, err := db.Exec("CREATE INDEX idx_audit_squat_node_seq ON audit_squat(source_node_id, monotonic_seq) " +
		"WHERE monotonic_seq > 0"); err != nil {
		t.Fatal(err)
	}
	_, err := NewSQLiteStore(db, "audit_squat")
	if err == nil || !strings.Contains(err.Error(), "drop or rename it") {
		t.Fatalf("NewSQLiteStore = %v, want an error naming the index", err)
	}
}

func TestIndexNameFitsPostgresLimit(t *testing.T) {
	if got := indexName("audit", "node_seq"); got != "idx_audit_node_seq" {
		t.Fatalf("short name = %q", got)
	}
	long := strings.Repeat("a", 70)
	got := indexName(long, "node_seq")
	if len(got) != 63 || !strings.HasSuffix(got, "_node_seq") || got == indexName(strings.Repeat("a", 69)+"b", "node_seq") {
		t.Fatalf("long name = %q (%d bytes)", got, len(got))
	}
	if indexName(strings.ToUpper(long), "node_seq")[63-17:] != got[63-17:] {
		t.Fatal("unquoted names that fold to one table must hash alike")
	}
}
