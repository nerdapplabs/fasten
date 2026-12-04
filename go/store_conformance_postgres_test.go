//go:build integration

package fasten

import "testing"

func TestPostgresStoreConforms(t *testing.T) {
	db := pgDB(t)
	runConformance(t, "postgres", func(t *testing.T, table string) conformStore {
		t.Cleanup(func() { _, _ = db.Exec("DROP TABLE IF EXISTS " + table) })
		return pgStore(t, table)
	})
}
