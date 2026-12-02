package fasten

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// envOr reads an env var with a fallback default.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// SQLiteStore is an AuditRepository backed by a *sql.DB.
// The caller is responsible for importing the SQLite driver and opening the DB.
//
// Usage:
//
//	import _ "github.com/mattn/go-sqlite3" // or modernc.org/sqlite
//	db, _ := sql.Open("sqlite3", "./fasten.db")
//	store := fasten.NewSQLiteStore(db, "fasten_audit")
type SQLiteStore struct {
	db    *sql.DB
	table string
	noWAL bool // opened from a DSN with ?wal=false

	// writeFailures counts swallowed write errors. Non-zero marks the audit
	// stream "store-degraded" for the life of the store.
	writeFailures atomic.Int64
}

// NoteWriteFailure records a swallowed write error. Callers that return the
// Insert error themselves don't call it.
func (s *SQLiteStore) NoteWriteFailure() { s.writeFailures.Add(1) }

// Degraded reports whether any write error was swallowed, which makes the
// audit stream "store-degraded".
func (s *SQLiteStore) Degraded() bool { return s.writeFailures.Load() > 0 }

// validIdentifierRe gates tableName against SQL injection. Every Insert /
// Query / migrate string-substitutes `s.table` into the SQL via fmt.Sprintf
// (parameterized identifiers aren't supported by SQLite's API), so a
// hostile or accidentally-attacker-controlled table name would punch
// through. Multi-tenant adopters who derive a suffix from a JWT claim
// or env var without their own validation are the realistic blast radius.
var validIdentifierRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// errInsertIgnored: the store dropped the row without an error and holds no
// row with its id. The store refused it, so the drainer does not retry it.
var errInsertIgnored = errors.New("insert was ignored and no row with that id is stored")

// auditCols is the column order for every SELECT and INSERT, so scanRows
// doesn't depend on the table's physical column order.
const auditCols = `id, origin_id, monotonic_seq, timestamp, code, action, severity,` +
	` service_id, source_node_id, tenant_id, actor, actor_kind,` +
	` target, category, domain, method, request_id, detail,` +
	` pii_in_detail, shipped_at, wire_version, hash, prev_hash, canonical_form_id,` +
	// Form "2" columns (spec §1.4).
	` detail_salt, detail_commitment`

// NewSQLiteStore creates and migrates the audit table, then returns the store.
// tableName must be a plain SQL identifier (^[A-Za-z_][A-Za-z0-9_]*$); any
// other value is rejected to prevent SQL injection (see validIdentifierRe).
func NewSQLiteStore(db *sql.DB, tableName string) (*SQLiteStore, error) {
	return newSQLiteStore(db, tableName, true)
}

func newSQLiteStore(db *sql.DB, tableName string, wal bool) (*SQLiteStore, error) {
	if tableName == "" {
		tableName = "fasten_audit"
	}
	if !validIdentifierRe.MatchString(tableName) {
		return nil, fmt.Errorf(
			"fasten SQLiteStore: tableName %q is not a valid SQL identifier "+
				"(must match %s): table names are string-substituted into SQL "+
				"because SQLite's API does not parameterize identifiers",
			tableName, validIdentifierRe.String())
	}
	s := &SQLiteStore{db: db, table: tableName, noWAL: !wal}
	if err := s.migrate(); err != nil {
		return nil, fmt.Errorf("fasten SQLiteStore migrate: %w", err)
	}
	return s, nil
}

func (s *SQLiteStore) migrate() error {
	pragma := "PRAGMA journal_mode=WAL;\n"
	if s.noWAL {
		pragma = ""
	}
	ddl := pragma + fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS %s (
    id            TEXT PRIMARY KEY,
    origin_id     TEXT NOT NULL,
    monotonic_seq INTEGER NOT NULL,
    timestamp     TEXT NOT NULL,
    code          TEXT NOT NULL,
    action        TEXT NOT NULL,
    severity      TEXT NOT NULL,
    service_id    TEXT NOT NULL,
    source_node_id TEXT NOT NULL,
    tenant_id     TEXT,
    actor         TEXT NOT NULL,
    actor_kind    TEXT NOT NULL,
    target        TEXT NOT NULL,
    category      TEXT NOT NULL,
    domain        TEXT NOT NULL,
    method        TEXT NOT NULL,
    request_id    TEXT NOT NULL,
    detail        TEXT NOT NULL,
    pii_in_detail INTEGER NOT NULL DEFAULT 0,
    shipped_at    TEXT,
    wire_version  TEXT NOT NULL DEFAULT '1',
    hash          TEXT NOT NULL DEFAULT '',
    prev_hash     TEXT NOT NULL DEFAULT '',
    canonical_form_id TEXT NOT NULL DEFAULT '1',
    detail_salt       TEXT NOT NULL DEFAULT '',
    detail_commitment TEXT NOT NULL DEFAULT '',
    -- One node, one chain (spec §2). A duplicate seq fails on insert instead
    -- of showing up later in verify_chain as tampering. Declared with the
    -- table, as fasten-core does, so only a table this store creates has it.
    UNIQUE (source_node_id, monotonic_seq)
);
CREATE INDEX IF NOT EXISTS idx_%s_req ON %s(request_id);
CREATE INDEX IF NOT EXISTS idx_%s_code ON %s(code);
CREATE INDEX IF NOT EXISTS idx_%s_ts ON %s(timestamp);
CREATE INDEX IF NOT EXISTS idx_%s_seq ON %s(monotonic_seq);
CREATE INDEX IF NOT EXISTS idx_%s_unshipped ON %s(shipped_at) WHERE shipped_at IS NULL;
`, s.table,
		s.table, s.table,
		s.table, s.table,
		s.table, s.table,
		s.table, s.table,
		s.table, s.table,
	)
	if _, err := s.db.Exec(ddl); err != nil {
		return err
	}
	if err := s.nodeSeqIndex(); err != nil {
		return err
	}

	// Add columns missing from tables created by older versions.
	existing, err := s.existingColumns()
	if err != nil {
		return err
	}
	type colDef struct {
		name string
		ddl  string
	}
	for _, col := range []colDef{
		{"pii_in_detail", "INTEGER NOT NULL DEFAULT 0"},
		{"wire_version", "TEXT NOT NULL DEFAULT '1'"},
		{"hash", "TEXT NOT NULL DEFAULT ''"},
		{"prev_hash", "TEXT NOT NULL DEFAULT ''"},
		{"canonical_form_id", "TEXT NOT NULL DEFAULT '1'"},
		{"detail_salt", "TEXT NOT NULL DEFAULT ''"},
		{"detail_commitment", "TEXT NOT NULL DEFAULT ''"},
	} {
		if !existing[col.name] {
			if _, err := s.db.Exec(fmt.Sprintf(
				"ALTER TABLE %s ADD COLUMN %s %s", s.table, col.name, col.ddl,
			)); err != nil {
				return err
			}
		}
	}

	// Created after the column migration, since older tables may only now
	// have pii_in_detail.
	for _, idx := range []string{
		fmt.Sprintf("CREATE INDEX IF NOT EXISTS idx_%s_pii ON %s(pii_in_detail) WHERE pii_in_detail = 1", s.table, s.table),
	} {
		if _, err := s.db.Exec(idx); err != nil {
			return err
		}
	}
	return nil
}

// nodeSeqIndex gives a table this store did not create (another SDK's, or
// one from before the unique constraint) a plain index on
// (source_node_id, monotonic_seq) when it has none, as fasten-core and the JS
// store do. It is not unique: such a table may already repeat a seq on a node
// (Python's unchained rows all sit at seq 0), so it is never upgraded. A
// partial index does not count.
func (s *SQLiteStore) nodeSeqIndex() error {
	if has, err := s.hasNodeSeqIndex(); err != nil || has {
		return err
	}
	name := "idx_" + s.table + "_node_seq"
	if _, err := s.db.Exec(fmt.Sprintf(
		"CREATE INDEX IF NOT EXISTS %s ON %s(source_node_id, monotonic_seq)", name, s.table)); err != nil {
		return err
	}
	// IF NOT EXISTS goes by name: an index already holding it is an error,
	// not a silent miss.
	if has, err := s.hasNodeSeqIndex(); err != nil || has {
		return err
	}
	return fmt.Errorf("fasten: %s has no usable (source_node_id, monotonic_seq) index, and an index "+
		"named %s that is not one already exists; drop or rename it", s.table, name)
}

func (s *SQLiteStore) hasNodeSeqIndex() (bool, error) {
	var has bool
	err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pragma_index_list(?, 'main') l
		WHERE l.partial = 0
		  AND (SELECT name FROM pragma_index_info(l.name, 'main') WHERE seqno = 0) = 'source_node_id'
		  AND (SELECT name FROM pragma_index_info(l.name, 'main') WHERE seqno = 1) = 'monotonic_seq')`,
		s.table).Scan(&has)
	return has, err
}

// existingColumns returns the table's column names.
func (s *SQLiteStore) existingColumns() (map[string]bool, error) {
	rows, err := s.db.Query(fmt.Sprintf("PRAGMA table_info(%s)", s.table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

// insertRowExec inserts a row (INSERT OR IGNORE) on a *sql.DB, *sql.Conn or
// *sql.Tx and returns the rows inserted: 0 when the id was already stored.
// The originated and replicated checks are in the callers.
func (s *SQLiteStore) insertRowExec(ctx context.Context, exec execContext, row Row) (int64, error) {
	detail, err := json.Marshal(row.Detail)
	if err != nil {
		detail = []byte("{}")
	}
	ts, err := textTS(row.Timestamp)
	if err != nil {
		return 0, err
	}
	var shippedAt *string
	if row.ShippedAt != nil {
		v, err := textTS(*row.ShippedAt)
		if err != nil {
			return 0, err
		}
		shippedAt = &v
	}
	piiFlag := 0
	if row.PiiInDetail {
		piiFlag = 1
	}
	wv := row.WireVersion
	if wv == "" {
		wv = "1"
	}
	formID := row.CanonicalFormID
	if formID == "" {
		formID = "1"
	}
	res, err := exec.ExecContext(ctx,
		fmt.Sprintf(`INSERT OR IGNORE INTO %s (%s) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, s.table, auditCols),
		row.ID, row.OriginID, row.MonotonicSeq,
		ts,
		string(row.Code), row.Action, string(row.Severity),
		row.ServiceID, row.SourceNodeID, row.TenantID,
		row.Actor, row.ActorKind,
		row.Target, row.Category, string(row.Domain),
		row.Method, row.RequestID,
		string(detail),
		piiFlag,
		shippedAt,
		wv, row.Hash, row.PrevHash, formID,
		row.DetailSalt, row.DetailCommitment,
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// insertRow inserts one row outside a transaction.
func (s *SQLiteStore) insertRow(ctx context.Context, row Row) error {
	_, err := s.insertRowExec(ctx, s.db, row)
	return err
}

// InsertOriginated inserts a row this node originated (origin_id == id).
func (s *SQLiteStore) InsertOriginated(ctx context.Context, row Row) error {
	if row.OriginID != row.ID {
		return fmt.Errorf(
			"fasten InsertOriginated: requires origin_id == id (got origin_id=%q, id=%q); "+
				"use InsertReplicated for rows from another origin", row.OriginID, row.ID)
	}
	return s.insertRow(ctx, row)
}

// AllocateAndInsertOriginated allocates monotonic_seq and prev_hash, seals
// the row and inserts it in one transaction (spec §2.1), and returns the
// sealed row.
//
// The seq comes from the store rather than engine memory, so several engines
// sharing a store (services, forked workers) don't both write seq 1. BEGIN
// IMMEDIATE takes the write lock before the read, so two writers can't read
// the same tip.
func (s *SQLiteStore) AllocateAndInsertOriginated(ctx context.Context, row Row) (Row, error) {
	if row.OriginID != row.ID {
		return Row{}, fmt.Errorf(
			"fasten AllocateAndInsertOriginated: requires origin_id == id (got origin_id=%q, id=%q)",
			row.OriginID, row.ID)
	}
	// Truncate to microseconds before sealing, the same as PostgresStore,
	// so the hash covers only what the stored timestamp keeps.
	row.Timestamp = row.Timestamp.Truncate(time.Microsecond)
	if row.ShippedAt != nil {
		t := row.ShippedAt.Truncate(time.Microsecond)
		row.ShippedAt = &t
	}

	// BeginTx can't start an IMMEDIATE transaction and the caller owns the
	// DSN (so no _txlock=immediate), so run BEGIN IMMEDIATE by hand on a
	// dedicated connection.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return Row{}, err
	}
	defer conn.Close()

	restore, err := beginImmediate(ctx, conn)
	if err != nil {
		return Row{}, err
	}
	defer restore() // after the ROLLBACK below, before conn.Close
	committed := false
	defer func() {
		if !committed {
			// Not ctx: if ctx is cancelled the ROLLBACK wouldn't run and the
			// connection would go back to the pool holding the write lock.
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		}
	}()

	// Two queries: seq counts every row on the node, sealed or not (an
	// unsealed row still holds its number), while prev_hash comes from the
	// last sealed row.
	var nextSeq int64
	if err := conn.QueryRowContext(ctx,
		"SELECT COALESCE(MAX(monotonic_seq), 0) FROM "+s.table+" WHERE source_node_id = ?",
		row.SourceNodeID).Scan(&nextSeq); err != nil {
		return Row{}, err
	}
	nextSeq++

	prevHash := "genesis"
	var tip string
	err = conn.QueryRowContext(ctx,
		"SELECT hash FROM "+s.table+" WHERE source_node_id = ? AND hash != '' "+
			"ORDER BY monotonic_seq DESC LIMIT 1", row.SourceNodeID).Scan(&tip)
	if err == nil && tip != "" {
		prevHash = tip
	} else if err != nil && err != sql.ErrNoRows {
		return Row{}, err
	}

	row.MonotonicSeq = nextSeq
	sealed := Seal(prevHash, row)
	n, err := s.insertRowExec(ctx, conn, sealed)
	if err != nil {
		return Row{}, err
	}
	if n == 0 {
		// The id is already stored (a retry after a commit whose result was
		// lost). Return the stored row, as PostgresStore does, not the one
		// just sealed, which INSERT OR IGNORE dropped.
		sealed = row
		if err := conn.QueryRowContext(ctx,
			"SELECT monotonic_seq, prev_hash, hash, canonical_form_id, detail_salt, detail_commitment FROM "+
				s.table+" WHERE id = ?", row.ID).Scan(&sealed.MonotonicSeq, &sealed.PrevHash, &sealed.Hash,
			&sealed.CanonicalFormID, &sealed.DetailSalt, &sealed.DetailCommitment); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				// Ignored for another constraint, such as a taken (node, seq):
				// nothing with this id was written.
				return Row{}, fmt.Errorf("fasten: insert of %s: %w", row.ID, errInsertIgnored)
			}
			return Row{}, fmt.Errorf("fasten: reading back the ignored insert of %s: %w", row.ID, err)
		}
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return Row{}, err
	}
	committed = true
	return sealed, nil
}

// InsertReplicated inserts a sealed row replicated from another origin,
// outside a transaction. IngestReplicated uses insertReplicatedTx instead.
func (s *SQLiteStore) InsertReplicated(ctx context.Context, row Row) error {
	if row.Hash == "" {
		return fmt.Errorf("fasten InsertReplicated: requires a sealed row (non-empty hash); row %q has no hash", row.ID)
	}
	return s.insertRow(ctx, row)
}

// insertReplicatedTx is InsertReplicated on the caller's transaction;
// IngestReplicated commits once for the batch. It returns the rows inserted:
// 0 when the id was already stored.
func (s *SQLiteStore) insertReplicatedTx(ctx context.Context, exec execContext, row Row) (int64, error) {
	if row.Hash == "" {
		return 0, fmt.Errorf("fasten insertReplicatedTx: requires a sealed row (non-empty hash); row %q has no hash", row.ID)
	}
	return s.insertRowExec(ctx, exec, row)
}

// sqliteBusyTimeoutMs is how long a writer waits for SQLite's write lock before
// failing with SQLITE_BUSY, matching Python's sqlite3 default of 5 s.
const sqliteBusyTimeoutMs = 5000

// beginImmediate starts a write transaction on conn that holds SQLite's write
// lock before its first read, waiting for another writer rather than failing.
// It raises busy_timeout for the transaction, never lowering what the caller
// set. busy_timeout belongs to the connection, which goes back to the
// caller's pool, so call restore once the transaction has ended.
func beginImmediate(ctx context.Context, conn *sql.Conn) (restore func(), err error) {
	restore = func() {}
	var current int
	if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&current); err != nil {
		return restore, fmt.Errorf("fasten: busy_timeout: %w", err)
	}
	if current < sqliteBusyTimeoutMs {
		if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", sqliteBusyTimeoutMs)); err != nil {
			return restore, fmt.Errorf("fasten: busy_timeout: %w", err)
		}
		restore = func() {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), fmt.Sprintf("PRAGMA busy_timeout = %d", current))
		}
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		restore()
		return func() {}, fmt.Errorf("fasten: BEGIN IMMEDIATE: %w", err)
	}
	return restore, nil
}

// Insert calls InsertOriginated. The drainer writes through it.
func (s *SQLiteStore) Insert(ctx context.Context, row Row) error {
	return s.InsertOriginated(ctx, row)
}

func (s *SQLiteStore) Query(ctx context.Context, f Filter) ([]Row, error) {
	where, args := filterToSQL(f)
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	// Cursor pagination: results are newest-first, so the next page is
	// monotonic_seq < AfterSeq. It's applied here rather than in filterToSQL
	// so CountFiltered still counts every match.
	//
	// Known limitation: seq is per origin, so on a store holding rows from
	// several origins, paging can skip or repeat rows. Fixing it needs a
	// (timestamp, seq) cursor, which would change the API.
	if f.AfterSeq > 0 {
		if where == "" {
			where = "WHERE monotonic_seq < ?"
		} else {
			where += " AND monotonic_seq < ?"
		}
		args = append(args, f.AfterSeq)
	}
	// monotonic_seq is per source_node_id, so it only breaks
	// ties between equal timestamps (#68).
	rows, err := s.db.QueryContext(ctx,
		fmt.Sprintf(`SELECT %s FROM %s %s ORDER BY timestamp DESC, monotonic_seq DESC LIMIT ? OFFSET ?`, auditCols, s.table, where),
		append(args, limit, offset)...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRows(rows)
}

// CountFiltered counts rows matching f, ignoring Limit, so a capped read
// (e.g. /correlate) can report truncation.
func (s *SQLiteStore) CountFiltered(ctx context.Context, f Filter) (int, error) {
	where, args := filterToSQL(f)
	var n int
	err := s.db.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT COUNT(*) FROM %s %s`, s.table, where), args...,
	).Scan(&n)
	return n, err
}

// Search does a case-insensitive substring match of q against detail
// (persistent-streams §9), from since, newest-first, up to limit, with no
// ranking. LIKE wildcards in q match literally.
// A non-empty tenantID scopes the query to one tenant (SQL WHERE
// tenant_id=?); the reader wires the caller's authenticated tenant here
// so a shared multi-tenant store doesn't leak substring matches across
// tenants.
func (s *SQLiteStore) Search(ctx context.Context, q, since, until, tenantID string, limit int) ([]Row, error) {
	esc := escapeLikeLiteral(strings.ToLower(q))
	conds := []string{"COALESCE(timestamp, '') >= ?", "lower(detail) LIKE ? ESCAPE '\\'"}
	args := []any{since, "%" + esc + "%"}
	if until != "" {
		conds = append(conds, "COALESCE(timestamp, '') <= ?")
		args = append(args, until)
	}
	if tenantID != "" {
		conds = append(conds, "tenant_id = ?")
		args = append(args, tenantID)
	}
	args = append(args, limit)
	sql := fmt.Sprintf(
		`SELECT %s FROM %s WHERE %s ORDER BY timestamp DESC, monotonic_seq DESC LIMIT ?`,
		auditCols, s.table, strings.Join(conds, " AND "),
	)
	rows, err := s.db.QueryContext(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRows(rows)
}

// escapeLikeLiteral escapes LIKE metacharacters (%, _, \) so they match
// as data under an ESCAPE '\' clause.
func escapeLikeLiteral(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func (s *SQLiteStore) ListUnshipped(ctx context.Context, limit int) ([]Row, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		fmt.Sprintf(`SELECT %s FROM %s WHERE shipped_at IS NULL ORDER BY monotonic_seq ASC LIMIT ?`, auditCols, s.table),
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRows(rows)
}

// ListUnshippedOriginated returns unshipped rows this node originated, for
// (serviceID, sourceNodeID) with origin_id = id. Replicated rows are left out
// so they aren't shipped upstream again. ListUnshipped returns every
// unshipped row.
func (s *SQLiteStore) ListUnshippedOriginated(ctx context.Context, serviceID, sourceNodeID string, limit int) ([]Row, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		fmt.Sprintf(`SELECT %s FROM %s WHERE shipped_at IS NULL AND service_id = ? AND source_node_id = ? AND origin_id = id ORDER BY monotonic_seq ASC LIMIT ?`, auditCols, s.table),
		serviceID, sourceNodeID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRows(rows)
}

func (s *SQLiteStore) MarkShipped(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	now := canonicalTS(time.Now())
	placeholders := make([]string, len(ids))
	args := make([]any, 0, len(ids)+1)
	args = append(args, now)
	for i, id := range ids {
		placeholders[i] = "?"
		args = append(args, id)
	}
	q := fmt.Sprintf(
		`UPDATE %s SET shipped_at=? WHERE id IN (%s)`,
		s.table, strings.Join(placeholders, ","),
	)
	_, err := s.db.ExecContext(ctx, q, args...)
	return err
}

// purgeSQL is the age purge (spec §2.3). Per node it deletes only the rows
// below the lowest seq it keeps, a row at or after the cutoff or, with
// respectUnshipped, an unshipped row, so what is left is a seq suffix. Rows
// at seq 0 are not chained and go by age alone. param is the cutoff's
// placeholder; bind the cutoff once per occurrence.
//
// Each node's lowest kept seq is one walk up the (source_node_id,
// monotonic_seq) index, and the LIMIT keeps the planner from repeating it
// per row. Postgres deletes with USING; SQLite has no USING, so it matches
// ids.
func purgeSQL(table, param string, respectUnshipped, postgres bool) string {
	keep, shipped := "timestamp >= "+param, ""
	if respectUnshipped {
		keep += " OR shipped_at IS NULL"
		shipped = " AND d.shipped_at IS NOT NULL"
	}
	bound := fmt.Sprintf(`WITH RECURSIVE nodes(node) AS (`+
		`SELECT MIN(source_node_id) FROM %[1]s UNION ALL `+
		`SELECT (SELECT MIN(source_node_id) FROM %[1]s WHERE source_node_id > node) FROM nodes WHERE node IS NOT NULL), `+
		`bound AS (SELECT node, COALESCE((SELECT monotonic_seq FROM %[1]s WHERE source_node_id = node `+
		`AND monotonic_seq > 0 AND (%[2]s) ORDER BY monotonic_seq LIMIT 1), %[3]d) AS keep_from `+
		`FROM nodes WHERE node IS NOT NULL LIMIT %[3]d) `, table, keep, int64(math.MaxInt64))
	match := "d.source_node_id = bound.node AND d.monotonic_seq < bound.keep_from AND d.timestamp < " + param + shipped
	if postgres {
		return bound + "DELETE FROM " + table + " AS d USING bound WHERE " + match
	}
	return "DELETE FROM " + table + " WHERE id IN (" + bound + "SELECT d.id FROM bound, " + table + " AS d WHERE " + match + ")"
}

// Purge deletes rows older than before, per node only a seq prefix (spec
// §2.3), so the rows left still verify.
func (s *SQLiteStore) Purge(ctx context.Context, before time.Time, respectUnshipped bool) (int, error) {
	q := purgeSQL(s.table, "?", respectUnshipped, false)
	args := make([]any, strings.Count(q, "?"))
	for i := range args {
		args[i] = canonicalTS(before)
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// Count returns the number of rows in the audit table. /audit/doctor uses it
// to check the store is reachable.
func (s *SQLiteStore) Count(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM %s`, s.table)).Scan(&n)
	return n, err
}

// chainTipsSQL selects each node's highest sealed seq, as (node, seq). It
// walks the (source_node_id, monotonic_seq) index: the next node id after
// the last, then that node's sealed row with the highest seq. Same in
// SQLite and Postgres.
func chainTipsSQL(table string) string {
	return fmt.Sprintf(`WITH RECURSIVE nodes(node) AS (`+
		`SELECT MIN(source_node_id) FROM %[1]s UNION ALL `+
		`SELECT (SELECT MIN(source_node_id) FROM %[1]s WHERE source_node_id > node) FROM nodes WHERE node IS NOT NULL) `+
		`SELECT node, (SELECT monotonic_seq FROM %[1]s WHERE source_node_id = node AND hash <> '' `+
		`ORDER BY monotonic_seq DESC LIMIT 1) AS seq FROM nodes WHERE node IS NOT NULL`, table)
}

// ChainTips returns each node's sealed row with the highest monotonic_seq,
// by node id.
func (s *SQLiteStore) ChainTips(ctx context.Context) ([]Row, error) {
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(
		`SELECT %s FROM %s JOIN (%s) AS tip ON source_node_id = tip.node AND monotonic_seq = tip.seq `+
			`WHERE hash <> '' ORDER BY source_node_id, id`, auditCols, s.table, chainTipsSQL(s.table)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRows(rows)
}

// ChainTail returns the node's newest limit rows by monotonic_seq, oldest
// first. It is the doctor's chain sample: Query orders by timestamp, so after
// a clock step back its newest rows can skip a seq and read as a break.
func (s *SQLiteStore) ChainTail(ctx context.Context, sourceNodeID string, limit int) ([]Row, error) {
	rows, err := s.db.QueryContext(ctx,
		fmt.Sprintf(`SELECT %s FROM %s WHERE source_node_id = ? ORDER BY monotonic_seq DESC LIMIT ?`, auditCols, s.table),
		sourceNodeID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, err := scanRows(rows)
	slices.Reverse(out)
	return out, err
}

// MaxMonotonicSeq returns the highest monotonic_seq for (serviceID,
// sourceNodeID). The engine no longer uses it; the store allocates seq on
// insert. If either id is empty
// it returns the MAX over the whole table.
func (s *SQLiteStore) MaxMonotonicSeq(ctx context.Context, serviceID, sourceNodeID string) (int64, error) {
	var n sql.NullInt64
	var err error
	if serviceID != "" && sourceNodeID != "" {
		err = s.db.QueryRowContext(ctx,
			fmt.Sprintf(`SELECT MAX(monotonic_seq) FROM %s WHERE service_id = ? AND source_node_id = ?`, s.table),
			serviceID, sourceNodeID,
		).Scan(&n)
	} else {
		err = s.db.QueryRowContext(ctx, fmt.Sprintf(`SELECT MAX(monotonic_seq) FROM %s`, s.table)).Scan(&n)
	}
	if err != nil || !n.Valid {
		return 0, err
	}
	return n.Int64, nil
}

// Sources returns one entry per (source_node_id, service_id, tenant_id) in
// the audit rows, with row count and first and last timestamps, largest
// first. since and until, if set, limit the rows counted.
func (s *SQLiteStore) Sources(ctx context.Context, since, until time.Time) ([]map[string]any, error) {
	var conds []string
	var args []any
	if !since.IsZero() {
		conds = append(conds, "timestamp >= ?")
		args = append(args, canonicalTS(since))
	}
	if !until.IsZero() {
		conds = append(conds, "timestamp <= ?")
		args = append(args, canonicalTS(until))
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	query := fmt.Sprintf(
		"SELECT source_node_id, service_id, tenant_id, COUNT(*) AS n, "+
			"MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen "+
			"FROM %s %s GROUP BY source_node_id, service_id, tenant_id ORDER BY n DESC",
		s.table, where,
	)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var node, svc string
		var tenant, first, last sql.NullString
		var n int
		if err := rows.Scan(&node, &svc, &tenant, &n, &first, &last); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{
			"source_node_id": node,
			"service_id":     svc,
			"tenant_id":      nullStrOrNil(tenant),
			"rows":           n,
			"first_seen":     nullStrOrNil(first),
			"last_seen":      nullStrOrNil(last),
		})
	}
	return out, rows.Err()
}

func nullStrOrNil(ns sql.NullString) any {
	if ns.Valid {
		return ns.String
	}
	return nil
}

func filterToSQL(f Filter) (string, []any) {
	var conds []string
	var args []any
	if f.RequestID != "" {
		conds = append(conds, "request_id = ?")
		args = append(args, f.RequestID)
	}
	if f.Code != "" {
		conds = append(conds, "code = ?")
		args = append(args, string(f.Code))
	}
	if f.Domain != "" {
		conds = append(conds, "domain = ?")
		args = append(args, string(f.Domain))
	}
	if f.SourceNodeID != "" {
		conds = append(conds, "source_node_id = ?")
		args = append(args, f.SourceNodeID)
	}
	if f.TenantID != "" {
		conds = append(conds, "tenant_id = ?")
		args = append(args, f.TenantID)
	}
	if f.Actor != "" {
		conds = append(conds, "actor = ?")
		args = append(args, f.Actor)
	}
	if f.Target != "" {
		conds = append(conds, "target = ?")
		args = append(args, f.Target)
	}
	if !f.Since.IsZero() {
		conds = append(conds, "timestamp >= ?")
		args = append(args, canonicalTS(f.Since))
	}
	if !f.Until.IsZero() {
		conds = append(conds, "timestamp <= ?")
		args = append(args, canonicalTS(f.Until))
	}
	// AfterSeq is applied in Query, so CountFiltered counts every match.
	if len(conds) == 0 {
		return "", args
	}
	where := "WHERE " + strings.Join(conds, " AND ")
	return where, args
}

func scanRows(rows *sql.Rows) ([]Row, error) {
	var out []Row
	for rows.Next() {
		var r Row
		var ts, code, sev, domain string
		var detail string
		var piiFlag int
		var shippedAt *string
		var wv, hash, prevHash, formID string
		// NULL in tables another SDK created with nullable columns: older
		// Python rows, and rows the Rust SDK redacted.
		var salt, commitment sql.NullString
		if err := rows.Scan(
			&r.ID, &r.OriginID, &r.MonotonicSeq,
			&ts, &code, &r.Action, &sev,
			&r.ServiceID, &r.SourceNodeID, &r.TenantID,
			&r.Actor, &r.ActorKind,
			&r.Target, &r.Category, &domain,
			&r.Method, &r.RequestID, &detail, &piiFlag, &shippedAt,
			&wv, &hash, &prevHash, &formID,
			&salt, &commitment,
		); err != nil {
			return nil, err
		}
		r.DetailSalt, r.DetailCommitment = salt.String, commitment.String
		// A timestamp or detail that doesn't parse is an error. A zero time
		// would sort to the top of every newest-first query.
		parsedTs, err := parseCanonicalTS(ts)
		if err != nil {
			return nil, fmt.Errorf("scanRows: row %q: %w", r.ID, err)
		}
		r.Timestamp = parsedTs
		r.Code = Code(code)
		r.Severity = Severity(sev)
		r.Domain = Domain(domain)
		if r.Detail, err = decodeDetail([]byte(detail)); err != nil {
			return nil, fmt.Errorf("scanRows: row %q detail: %w", r.ID, err)
		}
		r.PiiInDetail = piiFlag != 0
		if shippedAt != nil {
			t, err := parseCanonicalTS(*shippedAt)
			if err != nil {
				return nil, fmt.Errorf("scanRows: row %q shipped_at: %w", r.ID, err)
			}
			r.ShippedAt = &t
		}
		if wv != "" {
			r.WireVersion = wv
		} else {
			r.WireVersion = "1"
		}
		r.Hash = hash
		r.PrevHash = prevHash
		if formID != "" {
			r.CanonicalFormID = formID
		} else {
			r.CanonicalFormID = "1"
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListRedactionCandidates implements RedactionRepository (spec §7.1).
//
// Lists form-"2" rows and unsealed rows (empty hash): no hash covers their
// detail. Skips sealed form-"1" rows: their detail IS hashed, so redacting one
// changes its hash and cascades a re-seal down the chain. Counted and logged rather than
// skipped quietly — on a pre-form-"2" store, silence lets an operator watch
// redaction "succeed" while the personal data survives.
func (s *SQLiteStore) ListRedactionCandidates(
	ctx context.Context, before time.Time, codes []Code,
) ([]RedactionCandidate, int, error) {
	if len(codes) == 0 {
		return nil, 0, nil
	}
	args := make([]any, 0, len(codes)+1)
	args = append(args, canonicalTS(before))
	ph := ""
	for i, c := range codes {
		if i > 0 {
			ph += ","
		}
		ph += "?"
		args = append(args, string(c))
	}

	var skipped int64
	if err := s.db.QueryRowContext(ctx, fmt.Sprintf(
		"SELECT COUNT(*) FROM %s WHERE timestamp < ? AND code IN (%s) "+
			"AND canonical_form_id <> '2' AND hash <> '' AND detail <> 'null'", s.table, ph),
		args...).Scan(&skipped); err != nil {
		return nil, 0, err
	}

	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(
		"SELECT id, monotonic_seq FROM %s WHERE timestamp < ? AND code IN (%s) "+
			"AND (canonical_form_id = '2' OR hash = '') AND detail <> 'null' "+
			"ORDER BY monotonic_seq", s.table, ph),
		args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []RedactionCandidate
	for rows.Next() {
		var c RedactionCandidate
		if err := rows.Scan(&c.ID, &c.MonotonicSeq); err != nil {
			return nil, 0, err
		}
		out = append(out, c)
	}
	return out, int(skipped), rows.Err()
}

// RedactRows implements RedactionRepository (spec §7.1). Destroys detail and
// detail_salt on an explicit id list; the hash, prev_hash and monotonic_seq are
// untouched, so the chain still verifies. It is idempotent: a retry with the
// same ids returns the same list.
func (s *SQLiteStore) RedactRows(ctx context.Context, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(ids))
	ph := ""
	for i, id := range ids {
		if i > 0 {
			ph += ","
		}
		ph += "?"
		args = append(args, id)
	}
	// 'null' (the JSON literal), not SQL NULL: detail is NOT NULL and dropping
	// that on SQLite needs a full table rebuild. Reads back as nil either way.
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(
		"UPDATE %s SET detail = 'null', detail_salt = '' "+
			"WHERE id IN (%s) AND (canonical_form_id = '2' OR hash = '')", s.table, ph),
		args...); err != nil {
		return nil, err
	}
	return ids, nil
}
