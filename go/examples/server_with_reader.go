//go:build ignore

// A server with the reader mounted at /api/v1/logs behind RequireBearer.
//
// Run:
//
//	cd go/examples
//	CGO_ENABLED=1 LD_LIBRARY_PATH=$PWD/../../fasten-core/target/release \
//	  FASTEN_SERVICE_ID=demo FASTEN_NODE_ID=host-01 FASTEN_READER_TOKEN=s3cret \
//	  go run server_with_reader.go
//
//	curl -i http://localhost:8080/api/v1/logs/audit                          # 401
//	curl -H 'Authorization: Bearer s3cret' http://localhost:8080/api/v1/logs/audit
package main

import (
	"log"
	"net/http"

	fasten "github.com/nerdapplabs/fasten/go"
)

func main() {
	store, err := fasten.NewSQLiteStore("./demo-audit.db", "fasten_audit")
	if err != nil {
		log.Fatal(err)
	}
	if err := fasten.Init(fasten.Config{AuditStore: store}); err != nil {
		log.Fatal(err)
	}

	reader := fasten.NewReader(fasten.WithAuth(fasten.RequireBearer("FASTEN_READER_TOKEN")))
	mux := http.NewServeMux()
	mux.Handle("/api/v1/logs/", http.StripPrefix("/api/v1/logs", reader))
	log.Fatal(http.ListenAndServe("localhost:8080", mux))
}
