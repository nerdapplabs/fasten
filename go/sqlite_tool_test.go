package fasten

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// SQL on a store's SQLite file from outside the store. fasten-core carries
// its own SQLite. A second SQLite library in this process, such as
// modernc.org/sqlite, does not see that one's locks, and closing its
// connection drops them (POSIX locks belong to the process), so the store
// then fails. The SQL runs in this test binary started again instead.

const sqliteHelperEnv = "FASTEN_TEST_SQLITE_HELPER"

type sqliteJob struct {
	Path string `json:"path"`
	SQL  string `json:"sql"`
	Args []any  `json:"args"`
}

// sqliteExec runs one statement, or several without args, on the SQLite
// file at path in another process, and returns the rows it selects.
func sqliteExec(t testing.TB, path, query string, args ...any) [][]any {
	t.Helper()
	job, err := json.Marshal(sqliteJob{Path: path, SQL: query, Args: args})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSQLiteHelperProcess$")
	cmd.Env = append(os.Environ(), sqliteHelperEnv+"="+string(job))
	out, err := cmd.Output()
	if err != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("sqlite helper: %v: %s", err, stderr)
	}
	var rows [][]any
	if err := json.Unmarshal(out, &rows); err != nil {
		t.Fatalf("sqlite helper output %q: %v", out, err)
	}
	return rows
}

// TestSQLiteHelperProcess is sqliteExec's other process, not a test.
func TestSQLiteHelperProcess(t *testing.T) {
	raw := os.Getenv(sqliteHelperEnv)
	if raw == "" {
		return
	}
	os.Exit(runSQLiteJob(raw))
}

func runSQLiteJob(raw string) int {
	var job sqliteJob
	if err := json.Unmarshal([]byte(raw), &job); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	db, err := sql.Open("sqlite", job.Path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer db.Close()
	if !returnsRows(job.SQL) {
		if _, err := db.Exec(job.SQL, job.Args...); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		os.Stdout.Write([]byte("[]"))
		return 0
	}
	rows, err := db.Query(job.SQL, job.Args...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	out := [][]any{}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		for i, v := range vals {
			if b, ok := v.([]byte); ok {
				vals[i] = string(b)
			}
		}
		out = append(out, vals)
	}
	if err := rows.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	b, _ := json.Marshal(out)
	os.Stdout.Write(b)
	return 0
}

func returnsRows(query string) bool {
	q := strings.ToUpper(strings.TrimSpace(query))
	for _, p := range []string{"SELECT", "PRAGMA", "WITH"} {
		if strings.HasPrefix(q, p) {
			return true
		}
	}
	return false
}

// memSQLiteStore opens a private in-memory audit store closed at cleanup.
func memSQLiteStore(t testing.TB, table string) *SQLiteStore {
	t.Helper()
	return fileSQLiteStore(t, ":memory:", table)
}

// fileSQLiteStore opens the audit store at path, closed at cleanup.
func fileSQLiteStore(t testing.TB, path, table string, opts ...StoreOption) *SQLiteStore {
	t.Helper()
	s, err := NewSQLiteStore(path, table, opts...)
	if err != nil {
		t.Fatalf("NewSQLiteStore(%s): %v", table, err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// fileStreamStore opens the stream store at path, closed at cleanup.
// The stream is api for a table named for it, else sys.
func fileStreamStore(t testing.TB, path, table string, opts ...StoreOption) *StreamStore {
	t.Helper()
	stream := StreamSys
	if strings.Contains(table, "api") {
		stream = StreamAPI
	}
	s, err := NewStreamStore(path, table, stream, opts...)
	if err != nil {
		t.Fatalf("NewStreamStore(%s): %v", table, err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
