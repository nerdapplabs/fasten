package fasten

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"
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
func allocatesAChain(t *testing.T, alloc func(context.Context, Row, Sealer) (Row, error)) {
	t.Helper()
	ctx := context.Background()
	first, err := alloc(ctx, nodeSeqRow("evt-a0000000000000000001"), nil)
	if err != nil {
		t.Fatalf("first insert: %v", err)
	}
	second, err := alloc(ctx, nodeSeqRow("evt-a0000000000000000002"), nil)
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

// refusesASecondRowAtASeq checks that a row carrying its own seq is refused
// at a (node, seq) another row holds.
func refusesASecondRowAtASeq(t *testing.T, insert func(context.Context, Row) error) {
	t.Helper()
	ctx := context.Background()
	a := nodeSeqRow("evt-e0000000000000000001")
	a.MonotonicSeq = 7
	if err := insert(ctx, a); err != nil {
		t.Fatal(err)
	}
	b := nodeSeqRow("evt-e0000000000000000002")
	b.MonotonicSeq = 7
	if err := insert(ctx, b); settleResult(err)["rejected"] != true {
		t.Fatalf("second row at the same (node, seq) = %v, want it refused", err)
	}
}

// sqlitePythonTable creates a Python store's table in a new SQLite file and
// returns the file's path.
func sqlitePythonTable(t *testing.T, table string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "py.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	pythonTable(t, db, table, table, "INTEGER", true)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSQLiteStoreOpensPythonTableThatRepeatsASeq(t *testing.T) {
	store := fileSQLiteStore(t, sqlitePythonTable(t, "audit_py"), "audit_py")
	allocatesAChain(t, store.AllocateAndInsertOriginated)
}

func TestSQLiteStoreDuplicateSeqFailsOnATableItCreated(t *testing.T) {
	refusesASecondRowAtASeq(t, memSQLiteStore(t, "audit_dup").InsertOriginated)
}
