//go:build integration

package fasten

import "testing"

func TestPurgePostgres(t *testing.T) {
	runPurgeCases(t, func(t *testing.T) purgeStore {
		db := pgDB(t)
		table := uniqueTable("purge")
		t.Cleanup(func() { dropTable(t, db, table) })
		return pgStore(t, table)
	})
}
