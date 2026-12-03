//go:build integration

package fasten

import "testing"

func TestPostgresStoreConforms(t *testing.T) {
	db := pgDB(t)
	runConformance(t, "postgres", func(t *testing.T, table string) conformStore {
		s, err := NewPostgresStore(db, table)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Exec("DROP TABLE IF EXISTS " + table) })
		return s
	})
}
