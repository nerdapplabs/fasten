package fasten

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync/atomic"
)

// StreamRepository is the store behind one ring-buffered stream (api or sys).
// *StreamStore (SQLite) and *PostgresStreamStore implement it. Query and
// CountMatching match each eq key against the row's field of that name;
// the reader scopes a tenant with the "tenant_id" key, so a repository
// must not ignore it. Under a tenant scope /correlate trusts only fasten's
// own stores' counts: for another repository its api and sys totals are
// null.
type StreamRepository interface {
	Insert(row map[string]any) error
	Query(limit int, eq map[string]string, since, until string) ([]map[string]any, error)
	CountMatching(eq map[string]string, since, until string) (int, error)
	Count() (int, error)
	Purge(before string) (int64, error)
	Search(q, since, until string, limit int) ([]map[string]any, error)
	NoteWriteFailure()
	Degraded() bool
}

// streamStore is a StreamRepository over a fasten-core stream store, one
// table per stream (spec persistent-streams.md §2). Each row is stored
// whole as JSON, with the filterable fields copied into indexed columns;
// reads return the stored rows newest first, so numbers come back as
// float64 where a ring read has the original int. StreamStore and
// PostgresStreamStore are it. Safe for concurrent use.
type streamStore struct {
	c *coreStream
	// writeFailures counts Insert errors the transport swallowed. Non-zero
	// marks the stream "store-degraded" for the life of the store, since the
	// missing rows don't come back.
	writeFailures atomic.Int64
}

// StreamStore is fasten-core's SQLite stream store.
type StreamStore struct{ streamStore }

// PostgresStreamStore is fasten-core's PostgreSQL stream store, for streams
// too busy for SQLite's single writer. It holds up to 4 connections (see
// WithPoolSize).
type PostgresStreamStore struct{ streamStore }

// Stream is the log stream a stream store holds, which decides its table's
// columns: a sys table has no method, path or status.
type Stream string

const (
	StreamAPI Stream = "api"
	StreamSys Stream = "sys"
)

// indexedFields are the fields stream copies into indexed columns for
// filtering.
func (s Stream) indexedFields() []string {
	if s == StreamSys {
		return []string{"request_id", "timestamp", "level", "service_id", "event", "tenant_id"}
	}
	return []string{"request_id", "timestamp", "level", "service_id", "event", "method", "path", "status", "tenant_id"}
}

// NewStreamStore opens the stream table tableName in the SQLite file at
// path, creating both if absent, with the columns of stream. A new file is
// created owner-only (0600). WAL is on unless WithoutWAL is passed. As for
// NewSQLiteStore, do not open the file through another SQLite library in
// the same process.
func NewStreamStore(path, tableName string, stream Stream, opts ...StoreOption) (*StreamStore, error) {
	if tableName == "" {
		return nil, errors.New("fasten StreamStore: tableName is required")
	}
	createOwnerOnly(path)
	c, err := openCoreStream("sqlite", path, tableName, stream, opts)
	if err != nil {
		return nil, err
	}
	s := &StreamStore{}
	s.c = c
	return s, nil
}

// OpenStreamStore opens a SQLite stream store from a store DSN:
//   - a bare path: "./streams.db"
//   - a sqlite URL: "sqlite:///./rel.db" (three slashes = relative),
//     "sqlite:////abs/path.db" (four = absolute)
//   - "?table=X" to override tableName, "?wal=false" to turn WAL off
func OpenStreamStore(dsn, tableName string, stream Stream) (*StreamStore, error) {
	d, err := parseStreamDSN(dsn, tableName)
	if err != nil {
		return nil, err
	}
	return openSQLiteStreamStore(d, stream)
}

// openSQLiteStreamStore opens the SQLite stream store for a parsed DSN.
func openSQLiteStreamStore(d storeDSN, stream Stream) (*StreamStore, error) {
	var opts []StoreOption
	if !d.wal {
		opts = append(opts, WithoutWAL())
	}
	return NewStreamStore(d.conn, d.table, stream, opts...)
}

// NewPostgresStreamStore opens the stream table tableName ("schema.table"
// allowed) at the PostgreSQL DSN dsn, creating it if absent with the
// columns of stream.
func NewPostgresStreamStore(dsn, tableName string, stream Stream, opts ...StoreOption) (*PostgresStreamStore, error) {
	if tableName == "" {
		return nil, errors.New("fasten PostgresStreamStore: tableName is required")
	}
	c, err := openCoreStream("postgres", dsn, tableName, stream, opts)
	if err != nil {
		return nil, err
	}
	s := &PostgresStreamStore{}
	s.c = c
	return s, nil
}

// createOwnerOnly creates a missing database file with mode 0600, so SQLite
// does not create it with the umask. An existing file keeps its mode. If the
// file cannot be created, the open reports the error.
func createOwnerOnly(path string) {
	path = sqliteFile(path)
	if path == "" || path == ":memory:" {
		return
	}
	// No O_EXCL: like SQLite, follow a symlink to a missing file. The mode
	// applies only when the file is created.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		f.Close()
	}
}

// sqliteFile returns the file a SQLite path names: the path without a query.
func sqliteFile(dsn string) string {
	path, _, _ := strings.Cut(dsn, "?")
	return path
}

// parseStreamDSN parses a SQLite stream store DSN (see parseStoreDSN).
func parseStreamDSN(dsn, defaultTable string) (storeDSN, error) {
	d, err := parseStoreDSN(dsn, defaultTable)
	if err != nil {
		return storeDSN{}, errors.New("fasten StreamStore: " + err.Error())
	}
	if d.scheme != "sqlite" {
		return storeDSN{}, errors.New(
			"fasten StreamStore: DSN scheme not supported for SQLite backend. " +
				"Use sqlite:///./path.db or a bare filesystem path.")
	}
	return d, nil
}

// Close closes the store, after any call still running. Closing again does
// nothing, and a call after Close returns an error.
func (s *streamStore) Close() error {
	s.c.close()
	return nil
}

// Insert stores one stream row.
func (s *streamStore) Insert(row map[string]any) error {
	payload, err := marshalStreamPayload(row)
	if err != nil {
		return err
	}
	return s.c.insert(payload)
}

// NoteWriteFailure records a swallowed Insert error. The transport calls it,
// so callers that handle Insert errors themselves don't mark the store
// degraded.
func (s *streamStore) NoteWriteFailure() { s.writeFailures.Add(1) }

// WriteFailures returns how many persist attempts were swallowed.
func (s *streamStore) WriteFailures() int64 { return s.writeFailures.Load() }

// Degraded reports whether any Insert error was swallowed, which makes the
// stream "store-degraded".
func (s *streamStore) Degraded() bool { return s.writeFailures.Load() > 0 }

// Query returns up to limit rows (none for limit <= 0) newest-first: each
// key of eq must equal its value ("" is no filter), within [since, until].
// A key that is not an indexed field of the store's stream, or is
// timestamp, is an error.
func (s *streamStore) Query(limit int, eq map[string]string, since, until string) ([]map[string]any, error) {
	return s.c.query(limit, eq, since, until)
}

// CountMatching counts rows matching the same filters as Query, without a
// limit.
func (s *streamStore) CountMatching(eq map[string]string, since, until string) (int, error) {
	n, err := s.c.count(eq, since, until)
	return int(n), err
}

// Count counts every row.
func (s *streamStore) Count() (int, error) { return s.CountMatching(nil, "", "") }

// Purge deletes rows with a timestamp before before and returns how many.
// Rows without a timestamp are kept.
func (s *streamStore) Purge(before string) (int64, error) { return s.c.purge(before) }

// TenantUpgrade is what UpgradeTenantColumn did.
type TenantUpgrade struct {
	// Filled is how many rows it gave a tenant_id from their payload.
	Filled int64 `json:"filled"`
	// Skipped is how many rows it left without one, as an insert would: a
	// payload that is not JSON or has no string tenant_id (on PostgreSQL,
	// also one holding a NUL). Rows that never named a tenant are among
	// them.
	Skipped int64 `json:"skipped"`
	// IndexBuilt is whether it built the tenant_id index.
	IndexBuilt bool `json:"index_built"`
}

// UpgradeTenantColumn upgrades a table of stream created before tenant_id:
// it adds the column if the table lacks it, fills it from each row's
// payload in batches that each commit, until a pass fills nothing, then
// builds its index. dsn takes the forms of FASTEN_API_DSN; table names the
// table, or when "" the DSN's ?table= does, else api_log or syslog. It runs
// on a connection of its own, never a store's; a missing table or SQLite
// file is an error and nothing is created. Until it has built the index, a
// store refuses a tenant-scoped query or count of the table, since rows not
// yet filled would be missed. Upgrade every writer of the table first. It
// blocks until done; running it again is safe.
//
// On PostgreSQL the index is built with CREATE INDEX CONCURRENTLY, and
// upgrades of one table wait for each other up to 60 s on a session lock,
// so use a direct connection rather than a pooler in transaction mode. The
// first run, which adds the column and builds the index, needs the table's
// owner; a run with both present needs SELECT and UPDATE. On SQLite the
// index build holds off writers in every process while it runs.
func UpgradeTenantColumn(dsn, table string, stream Stream) (TenantUpgrade, error) {
	def := "syslog"
	if stream == StreamAPI {
		def = "api_log"
	}
	d, err := parseStoreDSN(dsn, def)
	if err != nil {
		return TenantUpgrade{}, errors.New("fasten UpgradeTenantColumn: " + err.Error())
	}
	if table == "" {
		table = d.table
	}
	return coreUpgrade(d.scheme, d.conn, table, stream)
}

// Search returns rows whose stored JSON holds q, ignoring case, within
// [since, until], newest first, up to limit (none for limit <= 0). "%", "_"
// and "\" in q match literally.
func (s *streamStore) Search(q, since, until string, limit int) ([]map[string]any, error) {
	return s.c.search(q, since, until, limit)
}

// marshalStreamPayload encodes a stream row without HTML escaping, so text
// is stored as written.
func marshalStreamPayload(row map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(row); err != nil {
		return nil, err
	}
	// Drop the newline Encode adds.
	b := buf.Bytes()
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
	}
	return b, nil
}
