//go:build integration

package fasten

import (
	"database/sql"
	"net/url"
	"strings"
	"testing"
)

func TestPostgresStoreDuplicateSeqFailsOnATableItCreated(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_dup")
	t.Cleanup(func() { dropTable(t, db, table) })
	refusesASecondRowAtASeq(t, pgStore(t, table).InsertOriginated)
}

func TestPostgresStoreOpensPythonTableThatRepeatsASeq(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_nodeseq_py")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", true)
	store := pgStore(t, table)
	pgMigrated(t, db, "public", table)
	allocatesAChain(t, store.AllocateAndInsertOriginated)
}

func TestPostgresStoreMixedCaseTableIsNotTakenForNew(t *testing.T) {
	// Unquoted identifiers fold to lower case, so the upper-case name is the
	// Python table.
	db := pgDB(t)
	lower := uniqueTable("pg_nodeseq_mixed")
	t.Cleanup(func() { dropTable(t, db, lower) })
	pythonTable(t, db, lower, lower, "BIGINT", true)
	pgStore(t, strings.ToUpper(lower))
	pgMigrated(t, db, "public", lower)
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

// pgMigrated fails unless the store added its columns to schema.table,
// which shows migrate read that table's columns and not another table's.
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
	pgStore(t, table)
	pgMigrated(t, db, schema, "audit")
}

func TestPostgresStoreUpperCaseSchemaIsTheSameSchema(t *testing.T) {
	db := pgDB(t)
	schema := pgSchema(t, db, "fasten_nodeseq_upper")
	pythonTable(t, db, schema+".audit", "audit", "BIGINT", true)
	pgStore(t, strings.ToUpper(schema)+".audit")
	pgMigrated(t, db, schema, "audit")
}

func TestPostgresStoreFindsAPythonTableThroughSearchPath(t *testing.T) {
	// An unqualified name resolves through search_path. A Go table of the same
	// name in public must not be mistaken for it.
	admin := pgDB(t)
	schema := pgSchema(t, admin, "fasten_nodeseq_path")
	name := uniqueTable("fasten_nodeseq_t")
	t.Cleanup(func() { dropTable(t, admin, "public."+name) })
	pgStore(t, "public."+name)
	pythonTable(t, admin, schema+"."+name, name, "BIGINT", true)

	u, err := url.Parse(pgDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	if u.RawQuery != "" {
		u.RawQuery += "&"
	}
	u.RawQuery += "options=-c%20search_path%3D" + schema + ",public"
	s, err := NewPostgresStore(u.String(), name)
	if err != nil {
		t.Fatalf("NewPostgresStore through search_path: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	pgMigrated(t, admin, schema, name)
}
