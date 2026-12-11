//go:build integration

package fasten

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Rows written through stores opened from Postgres DSNs are stored, and the
// audit chain verifies.
func TestEnvDSN_PostgresRoundTrip(t *testing.T) {
	dsn := pgDSN(t)
	db := pgDB(t)
	audit, api := uniqueTable("env_audit"), uniqueTable("env_api")
	t.Cleanup(func() {
		dropTable(t, db, audit)
		dropTable(t, db, api)
	})
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	e := envEngine(t)
	t.Setenv("FASTEN_AUDIT_DSN", dsn+sep+"table="+audit)
	// The scheme is read in any case.
	upper := "POSTGRES" + dsn[strings.Index(dsn, ":"):]
	t.Setenv("FASTEN_API_DSN", upper+sep+"table="+api)
	if err := initRaise(e, Config{}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if _, ok := e.auditStore.(*PostgresStore); !ok {
		t.Fatalf("audit store is %T, want *PostgresStore", e.auditStore)
	}
	ps, ok := e.apiStore.(*PostgresStreamStore)
	if !ok {
		t.Fatalf("api store is %T, want *PostgresStreamStore", e.apiStore)
	}
	emitAndVerify(t, e, 3, 3)
	e.GetTransport().PushAPI(APIRow{"method": "GET", "path": "/x", "request_id": "r1"})
	if n, err := ps.Count(); err != nil || n != 1 {
		t.Fatalf("api rows %d, %v; want 1", n, err)
	}

	// A re-init with the same DSNs keeps the stores and the chain.
	first := e.auditStore
	if err := initRaise(e, Config{}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if e.auditStore != first {
		t.Fatal("re-init with the same DSN must keep the store")
	}
	emitAndVerify(t, e, 4, 7)

	auditClose := spyOnClose(e.envStores["FASTEN_AUDIT_DSN"])
	if !e.Close(5 * time.Second) {
		t.Fatal("Close returned false")
	}
	if !auditClose.closed() {
		t.Fatal("the Postgres store is still open after Close")
	}
}

// FASTEN_SYSLOG_DSN takes a Postgres DSN, with the default table syslog.
func TestEnvSyslogDSN_PostgresDefaultTable(t *testing.T) {
	dsn := pgDSN(t)
	db := pgDB(t)
	dropTable(t, db, "syslog")
	t.Cleanup(func() { dropTable(t, db, "syslog") })
	e := envEngine(t)
	t.Setenv("FASTEN_SYSLOG_DSN", dsn)
	if err := initRaise(e, Config{}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if _, ok := e.syslogStore.(*PostgresStreamStore); !ok {
		t.Fatalf("sys store is %T, want *PostgresStreamStore", e.syslogStore)
	}
	sysClose := spyOnClose(e.envStores["FASTEN_SYSLOG_DSN"])
	e.LogSys(context.Background(), "info", "pg_sys", nil)
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM syslog`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("syslog rows %d, %v; want 1", n, err)
	}
	if !e.Close(5 * time.Second) {
		t.Fatal("Close returned false")
	}
	if !sysClose.closed() {
		t.Fatal("the Postgres sys store is still open after Close")
	}
}

// UpgradeTenantColumn upgrades the Postgres table the DSN's ?table= names.
func TestEnvDSN_PostgresUpgradeTenantColumn(t *testing.T) {
	dsn := pgDSN(t)
	db := pgDB(t)
	table := uniqueTable("upgrade_api")
	t.Cleanup(func() { dropTable(t, db, table) })
	if _, err := db.Exec(`CREATE TABLE ` + table + ` (seq BIGSERIAL PRIMARY KEY, request_id TEXT, timestamp TEXT,
		level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO ` + table + ` (payload) VALUES ('{"tenant_id": "t1"}')`); err != nil {
		t.Fatal(err)
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	got, err := UpgradeTenantColumn(dsn+sep+"table="+table, "", StreamAPI)
	if want := (TenantUpgrade{Filled: 1, IndexBuilt: true}); err != nil || got != want {
		t.Fatalf("UpgradeTenantColumn() = %+v, %v; want %+v", got, err, want)
	}
	again, err := UpgradeTenantColumn(dsn+sep+"table="+table, "", StreamAPI)
	if err != nil || again != (TenantUpgrade{}) {
		t.Fatalf("again: %+v, %v", again, err)
	}
}
