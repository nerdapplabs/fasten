//go:build integration

package fasten

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// pgColumnType is the data_type of table.column in the current schema.
func pgColumnType(t *testing.T, db *sql.DB, table, column string) string {
	t.Helper()
	var dtype string
	if err := db.QueryRow(`SELECT data_type FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`,
		table, column).Scan(&dtype); err != nil {
		t.Fatalf("type of %s.%s: %v", table, column, err)
	}
	return dtype
}

// textTimestamps fails unless timestamp and shipped_at are still TEXT.
func textTimestamps(t *testing.T, db *sql.DB, table string) {
	t.Helper()
	for _, col := range []string{"timestamp", "shipped_at"} {
		if got := pgColumnType(t, db, table, col); got != "text" {
			t.Fatalf("%s.%s is %q, want text: Go converted another SDK's column", table, col, got)
		}
	}
}

func TestPostgresStoreLeavesTextTimestampColumnsAsTheyAre(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_textts_keep")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", true)
	for range 2 { // and again on reopen
		if _, err := NewPostgresStore(db, table); err != nil {
			t.Fatal(err)
		}
	}
	textTimestamps(t, db, table)
}

func TestPostgresStoreNewTableStillUsesTimestamptz(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_textts_new")
	t.Cleanup(func() { dropTable(t, db, table) })
	if _, err := NewPostgresStore(db, table); err != nil {
		t.Fatal(err)
	}
	for _, col := range []string{"timestamp", "shipped_at"} {
		if got := pgColumnType(t, db, table, col); got != "timestamp with time zone" {
			t.Fatalf("%s.%s is %q, want timestamp with time zone", table, col, got)
		}
	}
}

func TestPostgresStoreReadsRowsPythonWrote(t *testing.T) {
	// The Python rows have NULL detail_salt and detail_commitment, a TEXT
	// timestamp, and numbers JSON keeps exactly only if read with UseNumber.
	db := pgDB(t)
	table := uniqueTable("pg_textts_read")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", true)
	if _, err := db.Exec(fmt.Sprintf(`UPDATE %s SET detail = $1, shipped_at = $2 WHERE id = $3`, table),
		`{"setpoint":75.0,"snowflake":9007199254740993}`, "2026-11-30T10:00:01.500000Z",
		"evt-00000000000000000001"); err != nil {
		t.Fatal(err)
	}
	store, err := NewPostgresStore(db, table)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := store.Query(context.Background(), Filter{Limit: 10})
	if err != nil {
		t.Fatalf("Query on a Python table: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
	var r Row
	for _, x := range rows {
		if x.ID == "evt-00000000000000000001" {
			r = x
		}
	}
	want := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	if !r.Timestamp.Equal(want) {
		t.Fatalf("timestamp = %v, want %v", r.Timestamp, want)
	}
	if r.ShippedAt == nil || !r.ShippedAt.Equal(want.Add(1500*time.Millisecond)) {
		t.Fatalf("shipped_at = %v, want %v", r.ShippedAt, want.Add(1500*time.Millisecond))
	}
	if r.DetailSalt != "" || r.DetailCommitment != "" {
		t.Fatalf("NULL salt/commitment read as %q/%q, want empty", r.DetailSalt, r.DetailCommitment)
	}
	b, err := json.Marshal(r.Detail)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(b); got != `{"setpoint":75.0,"snowflake":9007199254740993}` {
		t.Fatalf("detail = %s, want the numbers as stored", got)
	}
}

func TestPostgresStoreWritesTheCanonicalFormToTextColumns(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_textts_write")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", true)
	store, err := NewPostgresStore(db, table)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	row := nodeSeqRow("evt-b0000000000000000001")
	row.Timestamp = time.Date(2026, 12, 1, 9, 30, 0, 250000000, time.UTC)
	sealed, err := store.AllocateAndInsertOriginated(ctx, row)
	if err != nil {
		t.Fatal(err)
	}
	var ts string
	if err := db.QueryRow(fmt.Sprintf(`SELECT timestamp FROM %s WHERE id = $1`, table),
		sealed.ID).Scan(&ts); err != nil {
		t.Fatal(err)
	}
	if ts != "2026-12-01T09:30:00.250000Z" {
		t.Fatalf("stored timestamp = %q, want the canonical form", ts)
	}

	if err := store.MarkShipped(ctx, []string{sealed.ID}); err != nil {
		t.Fatal(err)
	}
	var shipped string
	if err := db.QueryRow(fmt.Sprintf(`SELECT shipped_at FROM %s WHERE id = $1`, table),
		sealed.ID).Scan(&shipped); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCanonicalTS(shipped); err != nil {
		t.Fatalf("stored shipped_at = %q: %v", shipped, err)
	}

	// Filters compare as text: the Python rows are on 30 Nov, Go's on 1 Dec.
	got, err := store.Query(ctx, Filter{Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != sealed.ID {
		t.Fatalf("Since 1 Dec returned %d rows, want only %s", len(got), sealed.ID)
	}
	n, err := store.CountFiltered(ctx, Filter{Until: time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("Until 30 Nov counted %d rows, want the 2 Python rows", n)
	}

	// The cutoff, not the code, must decide: a third Python row on 2 Dec.
	if _, err := db.Exec(fmt.Sprintf(`INSERT INTO %s (id, origin_id, monotonic_seq, timestamp,
		code, action, severity, service_id, source_node_id, actor, actor_kind, target,
		category, domain, method, request_id, detail) VALUES ('evt-00000000000000000003',
		'evt-00000000000000000003', 0, '2026-12-02T08:00:00.000000Z', 'X', 'a', 'info', 'svc',
		'node-2', 'u', 'user', 't', 'c', 'd', 'sdk', 'abcdef012345', '{}')`, table)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		before time.Time
		want   int
	}{
		{time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), 2},
		{time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), 3},
	} {
		cands, _, err := store.ListRedactionCandidates(ctx, c.before, []Code{"X"})
		if err != nil {
			t.Fatalf("ListRedactionCandidates on TEXT timestamps: %v", err)
		}
		if len(cands) != c.want {
			t.Fatalf("redaction candidates before %v = %d, want %d", c.before, len(cands), c.want)
		}
	}

	found, err := store.Search(ctx, "", "2026-12-01T00:00:00.000000Z", "2026-12-01T23:59:59.000000Z", "", 10)
	if err != nil {
		t.Fatalf("Search on TEXT timestamps: %v", err)
	}
	if len(found) != 1 || found[0].ID != sealed.ID {
		t.Fatalf("Search on 1 Dec returned %d rows, want only %s", len(found), sealed.ID)
	}

	// Purge before 1 Dec takes the two Python rows (seq 0, ahead of Go's
	// seq 1) and keeps Go's.
	purged, err := store.Purge(ctx, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), false)
	if err != nil {
		t.Fatalf("Purge on TEXT timestamps: %v", err)
	}
	if purged != 2 {
		t.Fatalf("purged %d rows, want 2", purged)
	}
	left, err := store.Query(ctx, Filter{SourceNodeID: "node-1", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || left[0].ID != sealed.ID {
		t.Fatalf("after purge node-1 has %d rows, want only Go's %s", len(left), sealed.ID)
	}
	textTimestamps(t, db, table)
}

func TestPostgresStoreChainReadFromTextVerifies(t *testing.T) {
	// The hash covers the timestamp, so what a TEXT column keeps must be
	// exactly what was sealed, even for a time finer than a microsecond.
	db := pgDB(t)
	table := uniqueTable("pg_textts_chain")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", true)
	store, err := NewPostgresStore(db, table)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i, ns := range []int{250000789, 999999999} {
		row := nodeSeqRow(fmt.Sprintf("evt-c000000000000000000%d", i+1))
		row.Timestamp = time.Date(2026, 12, 1, 9, 30, i, ns, time.UTC)
		if _, err := store.AllocateAndInsertOriginated(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	tail, err := store.ChainTail(ctx, "node-1", 10)
	if err != nil {
		t.Fatalf("ChainTail on TEXT timestamps: %v", err)
	}
	if res := VerifyChain(tail); !res.OK || len(tail) < 2 {
		t.Fatalf("chain read from TEXT: %d rows, %+v", len(tail), res)
	}
}

func TestPostgresStoreRefusesANonCanonicalTextTimestamp(t *testing.T) {
	// The Python SDK reads only the canonical form, and so does Go: a row in
	// another form is an error, never a zero time.
	db := pgDB(t)
	table := uniqueTable("pg_textts_bad")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", true)
	if _, err := db.Exec(fmt.Sprintf(`UPDATE %s SET timestamp = '2026-11-30T10:00:00+00:00'
		WHERE id = 'evt-00000000000000000001'`, table)); err != nil {
		t.Fatal(err)
	}
	store, err := NewPostgresStore(db, table)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := store.Query(context.Background(), Filter{Limit: 10})
	if err == nil || !strings.Contains(err.Error(), "not the canonical timestamp form") {
		t.Fatalf("Query = %d rows, %v; want a canonical-form error", len(rows), err)
	}
}

func TestPostgresStoreRefusesAnUnknownTimestampType(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_textts_type")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", true)
	if _, err := db.Exec(fmt.Sprintf(
		`ALTER TABLE %s ALTER COLUMN shipped_at TYPE BIGINT USING NULL`, table)); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPostgresStore(db, table); err == nil ||
		!strings.Contains(err.Error(), "shipped_at has type") {
		t.Fatalf("NewPostgresStore = %v, want an unsupported-type error", err)
	}
}

func TestPostgresStoreHandlesMixedTimestampColumnTypes(t *testing.T) {
	// An older Go converted the two columns in separate statements, so one
	// can be TIMESTAMPTZ and the other still TEXT.
	for _, converted := range []string{"timestamp", "shipped_at"} {
		t.Run(converted, func(t *testing.T) {
			db := pgDB(t)
			table := uniqueTable("pg_textts_mixed")
			t.Cleanup(func() { dropTable(t, db, table) })
			pythonTable(t, db, table, table, "BIGINT", true)
			if _, err := db.Exec(fmt.Sprintf(
				`ALTER TABLE %[1]s ALTER COLUMN %[2]s TYPE TIMESTAMPTZ USING %[2]s::TIMESTAMPTZ`,
				table, converted)); err != nil {
				t.Fatal(err)
			}
			store, err := NewPostgresStore(db, table)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			row := nodeSeqRow("evt-d0000000000000000001")
			row.Timestamp = time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)
			sealed, err := store.AllocateAndInsertOriginated(ctx, row)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.MarkShipped(ctx, []string{sealed.ID}); err != nil {
				t.Fatal(err)
			}
			got, err := store.Query(ctx, Filter{Since: row.Timestamp, Limit: 10})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].ID != sealed.ID || got[0].ShippedAt == nil ||
				!got[0].Timestamp.Equal(row.Timestamp) {
				t.Fatalf("Since 1 Dec returned %+v, want only %s, shipped", got, sealed.ID)
			}
			if res := VerifyChain(got); !res.OK {
				t.Fatalf("chain: %+v", res)
			}
		})
	}
}

func TestPostgresStoreTableAnOlderGoConverted(t *testing.T) {
	// A Python table an older Go already converted stays TIMESTAMPTZ and
	// reads the same instants.
	db := pgDB(t)
	table := uniqueTable("pg_textts_conv")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", true)
	for _, col := range []string{"timestamp", "shipped_at"} {
		if _, err := db.Exec(fmt.Sprintf(
			`ALTER TABLE %[1]s ALTER COLUMN %[2]s TYPE TIMESTAMPTZ USING %[2]s::TIMESTAMPTZ`,
			table, col)); err != nil {
			t.Fatal(err)
		}
	}
	store, err := NewPostgresStore(db, table)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := store.Query(context.Background(),
		Filter{Since: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	if len(rows) != 2 || !rows[0].Timestamp.Equal(want) {
		t.Fatalf("rows = %+v, want 2 at %v", rows, want)
	}
	if got := pgColumnType(t, db, table, "timestamp"); got != "timestamp with time zone" {
		t.Fatalf("timestamp is %q after reopen", got)
	}
}

// A year past 9999 has no canonical text form: stored, it would stop every
// read that reaches it. The insert is refused and the table still reads.
func TestPostgresStoreRefusesATextTimestampPastYear9999(t *testing.T) {
	db := pgDB(t)
	table := uniqueTable("pg_textts_year")
	t.Cleanup(func() { dropTable(t, db, table) })
	pythonTable(t, db, table, table, "BIGINT", true)
	store, err := NewPostgresStore(db, table)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, ts := range []time.Time{
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC),
	} {
		row := nodeSeqRow("evt-c0000000000000000001")
		row.Timestamp = ts
		_, err := store.AllocateAndInsertOriginated(ctx, row)
		if !errors.Is(err, errTimestampOutOfRange) || !rejectsRow(err) {
			t.Fatalf("insert at %v = %v, want a refused errTimestampOutOfRange", ts, err)
		}
	}
	if _, err := store.Query(ctx, Filter{}); err != nil {
		t.Fatalf("the table no longer reads: %v", err)
	}
}
