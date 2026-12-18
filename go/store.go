package fasten

import (
	"context"
	"os"
	"regexp"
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

// validIdentifierRe is a SQLite table name; validPgIdentifierRe a
// PostgreSQL one, optionally schema-qualified. fasten-core checks them too;
// a DSN is checked before anything is opened.
var (
	validIdentifierRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	validPgIdentifierRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)
)

// auditStore is an AuditRepository over a fasten-core audit store: every
// SDK numbers, seals, reads and purges rows the same way. SQLiteStore and
// PostgresStore are it. Safe for concurrent use. A call checks its ctx
// before it starts; once in fasten-core it runs to the end whatever the
// ctx's deadline or cancellation.
type auditStore struct {
	c *coreAudit
	// writeFailures counts inserts the caller dropped (see NoteWriteFailure).
	// Any marks the store degraded for the life of the store.
	writeFailures atomic.Int64
}

// SQLiteStore is fasten-core's SQLite audit store.
type SQLiteStore struct{ auditStore }

// PostgresStore is fasten-core's PostgreSQL audit store. It holds up to 4
// connections (see WithPoolSize), opened as calls overlap; writes on one
// node still make one chain.
type PostgresStore struct{ auditStore }

// NewSQLiteStore opens the audit table tableName ("fasten_audit" when
// empty) in the SQLite file at path, creating both if absent. A new file is
// created owner-only (0600). WAL is on unless WithoutWAL is passed.
//
// fasten-core carries its own SQLite: do not open the file through another
// SQLite library in the same process, such as a database/sql driver, while
// the store is open. The two do not see each other's file locks.
func NewSQLiteStore(path, tableName string, opts ...StoreOption) (*SQLiteStore, error) {
	if tableName == "" {
		tableName = "fasten_audit"
	}
	createOwnerOnly(path)
	c, err := openCoreAudit("sqlite", path, tableName, opts)
	if err != nil {
		return nil, err
	}
	s := &SQLiteStore{}
	s.c = c
	return s, nil
}

// NewPostgresStore opens the audit table tableName ("fasten_audit" when
// empty, "schema.table" allowed) at the PostgreSQL DSN dsn, creating it if
// absent. Set sslmode in the DSN; see docs/security.md.
func NewPostgresStore(dsn, tableName string, opts ...StoreOption) (*PostgresStore, error) {
	if tableName == "" {
		tableName = "fasten_audit"
	}
	c, err := openCoreAudit("postgres", dsn, tableName, opts)
	if err != nil {
		return nil, err
	}
	s := &PostgresStore{}
	s.c = c
	return s, nil
}

// Close closes the store, after any call still running. Closing again does
// nothing, and a call after Close returns an error.
func (s *auditStore) Close() error {
	s.c.close()
	return nil
}

// NoteWriteFailure records an insert failure the caller dropped.
func (s *auditStore) NoteWriteFailure() { s.writeFailures.Add(1) }

// Degraded reports whether any write failure has been recorded.
func (s *auditStore) Degraded() bool { return s.writeFailures.Load() > 0 }

// AllocateAndInsertOriginated numbers, seals and stores a row this node
// originated, in one transaction (spec §2.1), and returns it as stored. Any
// seq the row carries is replaced. The same row again returns the stored
// one; a different row under its id is refused. fasten-core seals the row
// inside the insert, so seal is not called and may be nil.
func (s *auditStore) AllocateAndInsertOriginated(ctx context.Context, row Row, _ Sealer) (Row, error) {
	if err := ctx.Err(); err != nil {
		return Row{}, err
	}
	row.MonotonicSeq = 0
	return s.c.insertReturning(row)
}

// InsertOriginated stores a row this node originated: at seq 0 numbered and
// sealed, else unsealed at its own seq, which no other row on its node may
// hold.
func (s *auditStore) InsertOriginated(ctx context.Context, row Row) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := s.c.insertReturning(row)
	return err
}

// Insert is InsertOriginated.
func (s *auditStore) Insert(ctx context.Context, row Row) error {
	return s.InsertOriginated(ctx, row)
}

// InsertReplicated stores a row sealed on another node, as it was sealed.
func (s *auditStore) InsertReplicated(ctx context.Context, row Row) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.c.insertReplicated(row)
}

// IngestReplicated verifies a replicated batch and stores its verified
// prefix in one transaction (spec §4). A break is reported in the result,
// not as an error.
func (s *auditStore) IngestReplicated(ctx context.Context, rows []Row) (IngestResult, error) {
	return s.IngestReplicatedFor(ctx, "", rows)
}

// IngestReplicatedFor is IngestReplicated run on node localNode: a row from
// localNode stops the batch and is reported as the break. An empty
// localNode skips the check.
func (s *auditStore) IngestReplicatedFor(ctx context.Context, localNode string, rows []Row) (IngestResult, error) {
	if err := ctx.Err(); err != nil {
		return IngestResult{}, err
	}
	return s.c.ingestReplicated(rows, localNode)
}

// Query returns rows newest first. Limit 0 is 100, below 0 an error;
// AfterSeq pages by seq, Offset by position. An empty TenantID is no tenant filter.
func (s *auditStore) Query(ctx context.Context, f Filter) ([]Row, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.c.read(f)
}

// CountFiltered counts the rows Query would match, ignoring Limit, Offset
// and AfterSeq.
func (s *auditStore) CountFiltered(ctx context.Context, f Filter) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	n, err := s.c.readCount(f)
	return int(n), err
}

// Count counts every row.
func (s *auditStore) Count(ctx context.Context) (int, error) {
	return s.CountFiltered(ctx, Filter{})
}

// Search returns rows whose detail holds q, ignoring case, within [since,
// until], newest first, up to limit (below 1 is an error). "%", "_" and
// "\" in q match literally.
func (s *auditStore) Search(ctx context.Context, q, since, until, tenantID string, limit int) ([]Row, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.c.search(q, since, until, tenantID, limit)
}

// Sources returns the row count and first and last seen time per
// (source_node_id, service_id, tenant_id) within [since, until] (zero for
// no bound), busiest first.
func (s *auditStore) Sources(ctx context.Context, since, until time.Time) ([]map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.c.sources(since, until)
}

// ListUnshipped returns up to limit (100 for limit <= 0) unshipped rows as
// sealed, oldest first.
func (s *auditStore) ListUnshipped(ctx context.Context, limit int) ([]Row, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.c.listUnshipped(limit, "", "")
}

// ListUnshippedOriginated returns the unshipped rows serviceID on
// sourceNodeID originated, so rows it ingested are not shipped again, up to
// limit as ListUnshipped.
func (s *auditStore) ListUnshippedOriginated(ctx context.Context, serviceID, sourceNodeID string, limit int) ([]Row, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// fasten-core reads an empty identity as every unshipped row; the
	// engine writes no row with an empty service or node.
	if serviceID == "" || sourceNodeID == "" {
		return nil, nil
	}
	return s.c.listUnshipped(limit, serviceID, sourceNodeID)
}

// MarkShipped sets shipped_at on the given rows.
func (s *auditStore) MarkShipped(ctx context.Context, ids []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.c.markShipped(ids)
}

// Purge deletes rows older than before, per node only below the oldest row
// kept, so what is left still verifies (spec §2.3). With respectUnshipped,
// unshipped rows and the rows above them are kept.
func (s *auditStore) Purge(ctx context.Context, before time.Time, respectUnshipped bool) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	n, err := s.c.purge(before, respectUnshipped)
	return int(n), err
}

// ListRedactionCandidates returns the rows of codes older than before whose
// detail RedactRows may destroy, and how many sealed form-"1" rows were
// left out because their detail is hashed.
func (s *auditStore) ListRedactionCandidates(ctx context.Context, before time.Time, codes []Code) ([]RedactionCandidate, int, error) {
	if len(codes) == 0 {
		return nil, 0, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	return s.c.redactionCandidates(before, codes)
}

// RedactRows destroys detail on the given rows whose detail no hash covers,
// keeping the rows, and returns ids as given.
func (s *auditStore) RedactRows(ctx context.Context, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return []string{}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.c.redactRows(ids)
}

// ChainTail returns the node's newest limit rows by seq (none for limit <=
// 0), oldest first: a sample of its chain, ordered by seq so a clock step
// back is not a break.
func (s *auditStore) ChainTail(ctx context.Context, sourceNodeID string, limit int) ([]Row, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.c.chainTail(sourceNodeID, limit)
}

// ChainTips returns each node's sealed row with the highest seq, by node
// id: what a checkpoint records (node, seq and hash are set).
func (s *auditStore) ChainTips(ctx context.Context) ([]Row, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.c.chainTips()
}

// MaxMonotonicSeq returns the highest seq on sourceNodeID, or over the whole
// table when it is empty. A node has one chain whatever service wrote it,
// so serviceID does not narrow it. The engine does not use it: the store
// allocates seq on insert.
func (s *auditStore) MaxMonotonicSeq(ctx context.Context, serviceID, sourceNodeID string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if sourceNodeID == "" {
		return s.c.maxSeq()
	}
	tail, err := s.c.chainTail(sourceNodeID, 1)
	if err != nil || len(tail) == 0 {
		return 0, err
	}
	return tail[0].MonotonicSeq, nil
}
