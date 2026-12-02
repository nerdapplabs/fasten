//go:build integration

package fasten

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/lib/pq"
)

// pgNodeSeqIndexes maps each index on table whose first two columns are
// (source_node_id, monotonic_seq) to whether it is unique. table resolves
// as the stores resolve it: schema-qualified, or through search_path.
func pgNodeSeqIndexes(t *testing.T, db *sql.DB, table string) map[string]bool {
	t.Helper()
	rows, err := db.Query(`
SELECT c.relname, i.indisunique
FROM pg_index i
JOIN pg_class c ON c.oid = i.indexrelid
WHERE i.indrelid = to_regclass($1)
  AND i.indkey[0] = (SELECT attnum FROM pg_attribute WHERE attrelid = i.indrelid AND attname = 'source_node_id')
  AND i.indkey[1] = (SELECT attnum FROM pg_attribute WHERE attrelid = i.indrelid AND attname = 'monotonic_seq')`,
		table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		var unique bool
		if err := rows.Scan(&name, &unique); err != nil {
			t.Fatal(err)
		}
		out[name] = unique
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPostgresStoreNewTableGetsUniqueNodeSeqIndex(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_new")
	t.Cleanup(func() { dropTable(t, db, table) })
	for range 2 { // the second open must not add another index
		if _, err := NewPostgresStore(db, table); err != nil {
			t.Fatal(err)
		}
	}
	got := pgNodeSeqIndexes(t, db, table)
	if len(got) != 1 || !got["uq_"+table+"_node_seq"] {
		t.Fatalf("node-seq indexes = %v, want only unique uq_%s_node_seq", got, table)
	}
}

func TestPostgresStoreLongTableNameReopensWithOneNodeSeqIndex(t *testing.T) {
	// Postgres shortens the index name to 63 bytes, so a name match would miss
	// it on reopen and add a second index.
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_long_name_to_pass_fifty_one_c")
	t.Cleanup(func() { dropTable(t, db, table) })
	for range 2 {
		if _, err := NewPostgresStore(db, table); err != nil {
			t.Fatal(err)
		}
	}
	if got := pgNodeSeqIndexes(t, db, table); len(got) != 1 {
		t.Fatalf("node-seq indexes on %q = %v, want exactly one", table, got)
	}
}

func TestPostgresStoreDuplicateSeqFailsOnATableItCreated(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_dup")
	t.Cleanup(func() { dropTable(t, db, table) })
	if _, err := NewPostgresStore(db, table); err != nil {
		t.Fatal(err)
	}
	insert := fmt.Sprintf(`INSERT INTO %s (id, origin_id, monotonic_seq, timestamp, code, action,
		severity, service_id, source_node_id, actor, actor_kind, target, category, domain,
		method, request_id, detail) VALUES ($1, $1, 7, now(), 'X', 'a', 'info', 's', 'node-1',
		'u', 'user', 't', 'c', 'd', 'sdk', 'r', '{}')`, table)
	if _, err := db.Exec(insert, "evt-a"); err != nil {
		t.Fatal(err)
	}
	_, err := db.Exec(insert, "evt-b")
	// fasten-core recognises a seq clash by this constraint name.
	var pe *pq.Error
	if !errors.As(err, &pe) || pe.Code != "23505" || pe.Constraint != "uq_"+table+"_node_seq" {
		t.Fatalf("second row at the same (node, seq) = %v, want 23505 on uq_%s_node_seq", err, table)
	}
}

func TestPostgresStoreOpensPythonTableThatRepeatsASeq(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_py")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", true)
	store, err := NewPostgresStore(db, table)
	if err != nil {
		t.Fatalf("NewPostgresStore on a Python table: %v", err)
	}
	onlyPlain(t, pgNodeSeqIndexes(t, db, table), "idx_"+table+"_node_seq")
	pgMigrated(t, db, "public", table)
	allocatesAChain(t, store.AllocateAndInsertOriginated)
}

func TestPostgresStoreAddsAPlainNodeSeqIndexToATableWithout(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_old")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", false)
	if _, err := NewPostgresStore(db, table); err != nil {
		t.Fatalf("NewPostgresStore on a table with no node-seq index: %v", err)
	}
	onlyPlain(t, pgNodeSeqIndexes(t, db, table), "idx_"+table+"_node_seq")
}

func TestPostgresStoreMixedCaseTableIsNotTakenForNew(t *testing.T) {
	// Unquoted identifiers fold to lower case, so the upper-case name is the
	// Python table.
	db := pgDB(t)
	lower := uniqueTable("pg_nodeseq_mixed")
	t.Cleanup(func() { dropTable(t, db, lower) })
	pythonTable(t, db, lower, lower, "BIGINT", true)
	if _, err := NewPostgresStore(db, strings.ToUpper(lower)); err != nil {
		t.Fatalf("NewPostgresStore with a mixed-case name: %v", err)
	}
	onlyPlain(t, pgNodeSeqIndexes(t, db, lower), "idx_"+lower+"_node_seq")
}

// pgSchema creates a schema for one test and drops it afterwards.
func pgSchema(t *testing.T, db *sql.DB, prefix string) string {
	t.Helper()
	schema := uniqueTable(prefix)
	if _, err := db.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Logf("drop schema %s: %v", schema, err)
		}
	})
	return schema
}

// pgMigrated fails unless Go added its columns to schema.table, which shows
// migrate read that table's columns and not another table's.
func pgMigrated(t *testing.T, db *sql.DB, schema, table string) {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = $1 AND table_name = $2
		  AND column_name IN ('pii_in_detail', 'wire_version')`,
		strings.ToLower(schema), strings.ToLower(table)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("%s.%s has %d of pii_in_detail and wire_version, want both", schema, table, n)
	}
}

func TestPostgresStoreOpensASchemaQualifiedPythonTable(t *testing.T) {
	db := pgDB(t)
	schema := pgSchema(t, db, "fasten_nodeseq_sch")
	table := schema + ".audit"
	pythonTable(t, db, table, "audit", "BIGINT", true)
	if _, err := NewPostgresStore(db, table); err != nil {
		t.Fatalf("NewPostgresStore on %s: %v", table, err)
	}
	onlyPlain(t, pgNodeSeqIndexes(t, db, table), "idx_audit_node_seq")
	pgMigrated(t, db, schema, "audit")
}

func TestPostgresStoreUpperCaseSchemaIsTheSameSchema(t *testing.T) {
	db := pgDB(t)
	schema := pgSchema(t, db, "fasten_nodeseq_upper")
	pythonTable(t, db, schema+".audit", "audit", "BIGINT", true)
	if _, err := NewPostgresStore(db, strings.ToUpper(schema)+".audit"); err != nil {
		t.Fatalf("NewPostgresStore with an upper-case schema: %v", err)
	}
	onlyPlain(t, pgNodeSeqIndexes(t, db, schema+".audit"), "idx_audit_node_seq")
	pgMigrated(t, db, schema, "audit")
}

func TestPostgresStoreFindsAPythonTableThroughSearchPath(t *testing.T) {
	// An unqualified name resolves through search_path. A Go table of the same
	// name in public must not be mistaken for it.
	admin := pgDB(t)
	schema := pgSchema(t, admin, "fasten_nodeseq_path")
	name := uniqueTable("fasten_nodeseq_t")
	if _, err := NewPostgresStore(admin, "public."+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dropTable(t, admin, "public."+name) })
	pythonTable(t, admin, schema+"."+name, name, "BIGINT", true)

	db, err := sql.Open("postgres", pgDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1) // SET applies to one session
	if _, err := db.Exec("SET search_path TO " + schema + ", public"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPostgresStore(db, name); err != nil {
		t.Fatalf("NewPostgresStore through search_path: %v", err)
	}
	onlyPlain(t, pgNodeSeqIndexes(t, admin, schema+"."+name), "idx_"+name+"_node_seq")
	pgMigrated(t, admin, schema, name)
}

func TestPostgresStoreKeepsAnOlderGoTablesUniqueIndex(t *testing.T) {
	// Go used to add a named unique index on every open, not a constraint.
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_oldgo")
	t.Cleanup(func() { dropTable(t, db, table) })
	for _, q := range []string{
		fmt.Sprintf(pythonAuditDDL, table, "BIGINT"),
		fmt.Sprintf("CREATE UNIQUE INDEX uq_%s_node_seq ON %s(source_node_id, monotonic_seq)", table, table),
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if _, err := NewPostgresStore(db, table); err != nil {
			t.Fatal(err)
		}
	}
	got := pgNodeSeqIndexes(t, db, table)
	if len(got) != 1 || !got["uq_"+table+"_node_seq"] {
		t.Fatalf("node-seq indexes = %v, want only unique uq_%s_node_seq", got, table)
	}
}

func TestPostgresStoreAReversedIndexIsNotANodeSeqIndex(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_rev")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", false)
	if _, err := db.Exec(fmt.Sprintf(
		"CREATE INDEX rev_%s ON %s(monotonic_seq, source_node_id)", table, table)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPostgresStore(db, table); err != nil {
		t.Fatal(err)
	}
	onlyPlain(t, pgNodeSeqIndexes(t, db, table), "idx_"+table+"_node_seq")
}

func TestPostgresStoreLongPythonTableGetsANodeSeqIndex(t *testing.T) {
	// With a bare name of 58 bytes or more, idx_<t>_node_seq and idx_<t>_req
	// shorten to the same 63 bytes, so IF NOT EXISTS would add nothing.
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_long_python_name_to_collide_x")
	if len(table) < 58 {
		t.Fatalf("table name %q is too short to collide", table)
	}
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", false)
	if _, err := db.Exec(fmt.Sprintf("CREATE INDEX idx_%s_req ON %s(request_id)", table, table)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPostgresStore(db, table); err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	got := pgNodeSeqIndexes(t, db, table)
	if len(got) != 1 || !hasKey(got, indexName(table, "node_seq")) || len(indexName(table, "node_seq")) > 63 {
		t.Fatalf("node-seq indexes = %v, want %s", got, indexName(table, "node_seq"))
	}
}

func TestPostgresStoreBrinOrIncludeIsNotANodeSeqIndex(t *testing.T) {
	for _, tc := range []struct{ name, index string }{
		{"brin", "USING brin (source_node_id, monotonic_seq)"},
		{"include", "(source_node_id) INCLUDE (monotonic_seq)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := pgDB(t)
			table := uniqueTable("pg_nodeseq_" + tc.name)
			t.Cleanup(func() { dropTable(t, db, table) })
			pythonTable(t, db, table, table, "BIGINT", false)
			if _, err := db.Exec(fmt.Sprintf("CREATE INDEX other_%s ON %s %s", table, table, tc.index)); err != nil {
				t.Fatal(err)
			}
			if _, err := NewPostgresStore(db, table); err != nil {
				t.Fatalf("NewPostgresStore: %v", err)
			}
			got := pgNodeSeqIndexes(t, db, table)
			if len(got) != 2 || !hasKey(got, "other_"+table) || !hasKey(got, "idx_"+table+"_node_seq") {
				t.Fatalf("node-seq indexes = %v, want other_%s and a btree idx_%s_node_seq", got, table, table)
			}
		})
	}
}

func TestPostgresStoreAnIndexHoldingTheNameIsAnError(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_squat")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", false)
	if _, err := db.Exec(fmt.Sprintf(
		"CREATE INDEX idx_%s_node_seq ON %s(source_node_id, monotonic_seq) WHERE monotonic_seq > 0",
		table, table)); err != nil {
		t.Fatal(err)
	}
	_, err := NewPostgresStore(db, table)
	if err == nil || !strings.Contains(err.Error(), "drop or rename it") {
		t.Fatalf("NewPostgresStore = %v, want an error naming the index", err)
	}
}

func hasKey(m map[string]bool, k string) bool {
	_, ok := m[k]
	return ok
}
