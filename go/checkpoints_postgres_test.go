//go:build integration

package fasten

import "testing"

func TestCheckpointsPostgres(t *testing.T) {
	runCheckpointStoreCases(t, func(t *testing.T) (cpStore, rawExec, string) {
		db := pgDB(t)
		table := uniqueTable("checkpoints")
		t.Cleanup(func() { dropTable(t, db, table) })
		s := pgStore(t, table)
		exec := func(t *testing.T, q string) {
			t.Helper()
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		return s, exec, table
	})
}
