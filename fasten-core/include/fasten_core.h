/**
 * fasten_core.h: C ABI for the shared fasten audit store and drainer.
 *
 * Supported platforms
 * -------------------
 * Linux   x86_64, aarch64  (.so)
 * macOS   x86_64, arm64    (.dylib)
 * Windows x86_64           (.dll)
 *
 * Backends
 * --------
 * "sqlite"     SQLite 3 (bundled; no system dependency)
 * "postgres"   PostgreSQL 15+ via a pure-Rust wire protocol client (no libpq)
 *
 * Ownership rules
 * ---------------
 * 1. A handle fasten_store_connect() sets is owned by the caller.
 *    Release it with fasten_store_close().
 * 2. Error strings written into *out_err, and JSON output strings written into
 *    *out_rows_json, are heap-allocated by the library.  The caller must free
 *    them with fasten_store_free_str().
 * 3. The library never retains pointers passed by the caller after the
 *    function returns, except the callback and userdata given to
 *    fasten_store_from_callback().
 *
 * Thread safety
 * -------------
 * A single FastenStore handle may be shared across threads. Store operations
 * are serialised per handle; drainer calls (enqueue, flush, stats) may run
 * at the same time. fasten_store_close() waits for calls already running on
 * other threads before it frees the handle. The caller must call it once and
 * start no call on the handle once it has begun: a call that starts at the
 * same moment can still reach the freed handle, and a second close can
 * return while the first is still waiting. A call that starts later usually
 * gets FASTEN_ERR_NULL_ARG, but that is not guaranteed.
 * Don't call fasten_store_close() or fasten_drainer_close() from an insert,
 * sys_log or on_stored callback on the same handle: they wait for that
 * callback.
 *
 * String arguments must be UTF-8; a string that isn't, including an
 * optional one such as a query filter, returns FASTEN_ERR_NULL_ARG.
 */

#ifndef FASTEN_CORE_H
#define FASTEN_CORE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle */

/**
 * Opaque audit-store handle. Do not inspect or allocate directly.
 * Get one from fasten_store_connect(); release it with fasten_store_close().
 */
typedef struct FastenStore FastenStore;

/* Error codes */

/**
 * Typed return codes from all fasten_store_* functions (except open/close/
 * free_str/version, which use pointer or void returns).
 *
 * Check `rc == FASTEN_OK` for success; any other value indicates an error
 * and *out_err (if non-NULL) contains a heap-allocated detail string.
 *
 * Discriminant values are stable across library versions; new variants will
 * only ever be added with new values, never by renumbering existing ones.
 */
typedef enum {
    FASTEN_OK            = 0,   /**< Operation succeeded.                      */
    FASTEN_ERR_BACKEND   = 1,   /**< SQLite or PostgreSQL backend error.        */
    FASTEN_ERR_BAD_TABLE = 2,   /**< Invalid table or schema name.              */
    FASTEN_ERR_BAD_JSON  = 3,   /**< JSON parse or schema validation error.     */
    FASTEN_ERR_NULL_ARG  = 4,   /**< Invalid argument: NULL, not UTF-8, bad purge cutoff, or a closed handle. */
    FASTEN_ERR_BAD_BACKEND = 5, /**< Unknown backend string.                   */
    FASTEN_ERR_UNKNOWN   = 99   /**< Internal panic or unexpected error.        */
} FastenErrorCode;

/* Lifecycle */

/**
 * Open an audit store.
 *
 * @param backend  "sqlite" or "postgres" (NUL-terminated UTF-8).
 * @param connstr  SQLite path (or ":memory:") / PostgreSQL DSN.
 *                 PostgreSQL DSN examples:
 *                   "host=db.prod user=audit dbname=audit sslmode=require"
 *                   "postgresql://audit:pass@db.prod/audit?sslmode=require"
 *                 Pass application_name=fasten_core for visibility in
 *                 pg_stat_activity.
 * @param table    Plain name ("audit_log") or schema-qualified
 *                 ("audit.audit_log"). Both parts must match
 *                 [A-Za-z_][A-Za-z0-9_]*.
 *                 The schema and table are auto-created if absent.
 * @param options_json  NULL, or a JSON object: {"wal": false} turns off
 *                 SQLite's WAL (on by default); {"pool_size": n} lets a
 *                 PostgreSQL store hold up to n connections (default 4,
 *                 n from 1 to 64), opened as calls overlap. Each backend ignores
 *                 the other's option; any other key or a pool_size outside that is
 *                 FASTEN_ERR_BAD_JSON.
 * @param out_store  Non-null; set on success to the handle. Close it with
 *                 fasten_store_close().
 * @param out_err  On failure: set to a heap-allocated error string (free with
 *                 fasten_store_free_str). May be NULL if not needed.
 *
 * @return  FASTEN_OK, or FASTEN_ERR_BAD_TABLE for a table name the store
 *          refuses, FASTEN_ERR_BAD_BACKEND for an unknown backend,
 *          FASTEN_ERR_BACKEND when the database cannot be opened or the
 *          table cannot be created; *out_store is left NULL on failure.
 *
 * An existing PostgreSQL table whose timestamp or shipped_at is
 * TIMESTAMPTZ, as in the Go SDK's own tables, is read and written as it
 * is: a row's times are stored as the instants they name and sealed and
 * read back in the wire form YYYY-MM-DDTHH:MM:SS.ffffffZ; a time that is
 * not RFC 3339 is FASTEN_ERR_ROW_REJECTED. The column types are read when
 * the store opens.
 */
FastenErrorCode fasten_store_connect(
    const char*   backend,
    const char*   connstr,
    const char*   table,
    const char*   options_json,
    FastenStore** out_store,
    char**        out_err
);

/**
 * Open an existing audit table read-only, as a verifier or an auditor with
 * read-only credentials needs.
 *
 * The database is not modified: no schema, table, column or index is
 * created or altered, and every write through the handle fails. A missing
 * file or table is an error, not an empty table, and so is a table that
 * lacks the audit columns, such as a mistyped name that matches another
 * table. The table's columns are read at open: open again after a writer
 * adds some.
 *
 * SQLite: opened with SQLite's usual locking, so a read waits out a
 * writer's commit. A hot journal left by a crashed rollback-journal writer
 * cannot be rolled back read-only: the open fails until a read-write open
 * recovers it. On a WAL database SQLite may create the -wal and -shm files
 * that takes; where it cannot, the open fails. For read-only media or a
 * snapshot no writer will touch, pass "file:<path>?immutable=1", which
 * reads without locks. Never use it on a database a writer may open,
 * through any mount: the handle would keep returning old pages.
 * PostgreSQL: the session is set to default_transaction_read_only, and the
 * store refuses writes itself as well, since a transaction-mode pooler may
 * not keep a session setting. The table is found along the search_path. A
 * table this role may not read fails with PostgreSQL's own permission
 * error. A table with an audit column the role may not read is refused,
 * since that column would otherwise read as missing.
 *
 * A table another SDK created reads as it is: a column a current store
 * would add (wire_version, pii_in_detail, the chain columns) is read as its
 * default, and a TIMESTAMPTZ timestamp or shipped_at, as in the Go SDK's
 * own PostgreSQL tables, is read in the canonical form
 * YYYY-MM-DDTHH:MM:SS.ffffffZ, the form Go hashed.
 *
 * Arguments, ownership and result as for fasten_store_connect(), without
 * options: a missing table, or one the role may not read, is
 * FASTEN_ERR_BACKEND.
 */
FastenErrorCode fasten_store_connect_readonly(
    const char*   backend,
    const char*   connstr,
    const char*   table,
    FastenStore** out_store,
    char**        out_err
);

/**
 * Close the store and release all associated resources.
 *
 * Stops any drainer, refuses new calls on the handle, and waits for calls
 * still running on other threads before freeing it. Safe to call with
 * NULL. After this call the handle is invalid; do not pass it to any other
 * function. A drain thread fasten_drainer_close_within() left in a store
 * call is not waited for; it holds the store until that call returns.
 */
void fasten_store_close(FastenStore* store);

/* Write path */

/**
 * Insert a single audit row.
 *
 * A row whose `id` already exists is ignored, so inserts are idempotent:
 * nothing is written and FASTEN_OK is returned, whatever the new row holds.
 * A repeated id with monotonic_seq 0 keeps the first row's seq and chain
 * fields. The caller gets only a status; fasten_store_insert_returning()
 * returns the row as stored, with the seq and hash the store gave it. A row
 * with monotonic_seq 0 must have origin_id equal to id; any other is
 * FASTEN_ERR_ROW_REJECTED.
 *
 * monotonic_seq 0 means "allocate": the store assigns the next seq for the
 * row's source_node_id and seals the row into the node's hash chain, inside
 * the insert transaction (spec §2.1). Any chain fields the row carries are
 * replaced: prev_hash is the hash of the node's last sealed row ("genesis"
 * when there is none), canonical_form_id is "2", and detail_salt,
 * detail_commitment and hash are computed. A non-zero monotonic_seq is
 * written as given, chain fields included, so a row without a hash stays
 * unsealed; do not mix such rows with allocated ones on one source_node_id
 * (spec §8.2). On a table created by this library a (source_node_id,
 * monotonic_seq) clash is an error.
 *
 * detail is sealed and stored as it is written in row_json, so each number
 * token and string in it is kept: an integer past 64 bits, 75.0 and an
 * unpaired surrogate included. A detail holding NaN, Infinity or a number
 * out of the double range, or nested deeper than 127 levels (past which
 * its row does not seal), a missing detail, and a key given
 * twice are FASTEN_ERR_BAD_JSON. timestamp, and shipped_at when set, are stored in
 * the wire form (UTC, six fractional digits); one that is not RFC 3339 is
 * FASTEN_ERR_ROW_REJECTED. A callback store (fasten_store_from_callback)
 * passes its callback the row with detail as written in row_json, and
 * does not check the timestamps.
 *
 * @param store    Non-null handle returned by fasten_store_connect().
 * @param row_json UTF-8 JSON object matching the fasten wire schema.
 *                 Required fields: id, wire_version, origin_id,
 *                 monotonic_seq, timestamp, code, action, severity,
 *                 service_id, source_node_id, actor, actor_kind, target,
 *                 category, domain, method, request_id, detail.
 *                 Optional: tenant_id, pii_in_detail, shipped_at, and the
 *                 chain fields prev_hash, hash, canonical_form_id,
 *                 detail_salt, detail_commitment, stored as given when
 *                 monotonic_seq is non-zero.
 * @param out_err  Set on error; may be NULL.
 *
 * @return  FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_store_insert(
    FastenStore* store,
    const char*  row_json,
    char**       out_err
);

/**
 * fasten_store_insert(), returning the row as stored: the seq and chain
 * fields the store gave it. For an id already stored it is that stored row,
 * its detail null once redacted, so the row returned verifies as the
 * stored one does. A redacted row has no detail to compare, so it matches
 * a retry with any detail. A different event already stored under the id, or for
 * a row with its own seq a stored row at another seq or with another hash,
 * is FASTEN_ERR_ROW_REJECTED rather than ignored. A callback store cannot
 * return rows: it fails with FASTEN_ERR_BACKEND and the row is not passed
 * to the callback.
 *
 * @param out_row_json  Non-NULL. On success, set to the row as a
 *                      heap-allocated JSON object; free with
 *                      fasten_store_free_str().
 *
 * Other parameters and the return value are as fasten_store_insert().
 */
FastenErrorCode fasten_store_insert_returning(
    FastenStore* store,
    const char*  row_json,
    char**       out_row_json,
    char**       out_err
);

/* Health */

/**
 * Verify the backend is reachable.
 *
 * Executes a lightweight query (SELECT 1). On PostgreSQL, a lost connection
 * is automatically re-established before the check.
 *
 * @param store    Non-null handle.
 * @param out_err  Set on error; may be NULL.
 *
 * @return  FASTEN_OK if reachable, error code otherwise (out_err set).
 */
FastenErrorCode fasten_store_ping(FastenStore* store, char** out_err);

/* Read path */

/**
 * Query rows matching an optional JSON filter object.
 *
 * @param store         Non-null handle.
 * @param filter_json   Optional JSON object (may be NULL = match all rows).
 *                      Recognised keys (all optional):
 *                        "request_id"      exact match
 *                        "code"            exact match
 *                        "domain"          exact match
 *                        "source_node_id"  exact match
 *                        "since"           timestamp >= value (ISO-8601)
 *                        "until"           timestamp <= value (ISO-8601)
 *                        "limit"           max rows (0 = no limit)
 *                        "offset"          skip this many matching rows
 *                        "seq_above"       monotonic_seq > value
 *                        "seq_through"     monotonic_seq <= value
 *                      Any other key is FASTEN_ERR_BAD_JSON, so a misspelt
 *                      key cannot widen the filter to every row.
 * @param out_rows_json On success: set to a heap-allocated UTF-8 JSON array
 *                      of row objects, ordered by monotonic_seq ASC.
 *                      Free with fasten_store_free_str(). May be NULL.
 * @param out_err       Set on error; may be NULL.
 *
 * @return  FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_store_query(
    FastenStore* store,
    const char*  filter_json,
    char**       out_rows_json,
    char**       out_err
);

/**
 * Count rows matching an optional JSON filter object.
 *
 * @param store       Non-null handle.
 * @param filter_json Optional filter (see fasten_store_query); may be NULL.
 * @param out_count   Set to the row count on success; must be non-null.
 * @param out_err     Set on error; may be NULL.
 *
 * @return  FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_store_count(
    FastenStore* store,
    const char*  filter_json,
    uint64_t*    out_count,
    char**       out_err
);

/**
 * Return unshipped rows (rows where shipped_at IS NULL), ordered by
 * monotonic_seq ASC.
 *
 * @param store         Non-null handle.
 * @param limit         Maximum rows to return; 0 = all unshipped rows.
 * @param out_rows_json On success: heap-allocated UTF-8 JSON array.
 *                      Free with fasten_store_free_str(). May be NULL.
 * @param out_err       Set on error; may be NULL.
 *
 * @return  FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_store_list_unshipped(
    FastenStore* store,
    uint32_t     limit,
    char**       out_rows_json,
    char**       out_err
);

/**
 * Mark rows as shipped by setting shipped_at to the current UTC time.
 *
 * @param store    Non-null handle.
 * @param ids_json UTF-8 JSON array of ID strings: ["id1","id2",...].
 *                 IDs that do not exist are silently ignored.
 * @param out_err  Set on error; may be NULL.
 *
 * @return  FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_store_mark_shipped(
    FastenStore* store,
    const char*  ids_json,
    char**       out_err
);

/**
 * Delete rows whose timestamp is before `before_iso8601`, per node only a
 * seq prefix (spec §2.3): an old row above a kept row stays until that row
 * is old too, so the rows left still verify. Rows at seq 0 go by age alone.
 *
 * @param store             Non-null handle.
 * @param before_iso8601    RFC 3339 timestamp (any offset) or a date (midnight
 *                          UTC); anything else is FASTEN_ERR_NULL_ARG. Rows strictly older are
 *                          deleted, per node only below the lowest kept seq.
 * @param respect_unshipped Non-zero: rows with shipped_at IS NULL are kept,
 *                          and so are the rows above them on their node.
 *                          Zero: shipping status is ignored.
 * @param out_deleted       Set to the count of deleted rows; may be NULL.
 * @param out_err           Set on error; may be NULL.
 *
 * @return  FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_store_purge(
    FastenStore* store,
    const char*  before_iso8601,
    int          respect_unshipped,
    uint64_t*    out_deleted,
    char**       out_err
);

/**
 * Return the maximum monotonic_seq across all stored rows, or 0 if empty.
 * Table-wide, not per node; do not use it to allocate a seq.
 *
 * @param store   Non-null handle.
 * @param out_seq Set to the maximum sequence number on success; must be
 *                non-null.
 * @param out_err Set on error; may be NULL.
 *
 * @return  FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_store_max_monotonic_seq(
    FastenStore* store,
    uint64_t*    out_seq,
    char**       out_err
);

/* PII retention (spec §7.1) */

/**
 * List rows a PII retention horizon would redact: timestamp < before, code
 * in codes, detail not already redacted, and detail outside any hash: an
 * unsealed row, or a form "2" row, whose hash covers the detail's
 * commitment. A sealed form "1" row is never listed.
 *
 * @param store          Non-null handle.
 * @param before_iso8601 ISO-8601 UTC cutoff; rows strictly older qualify.
 * @param codes_json     UTF-8 JSON array of codes: ["USER_LOGIN",...].
 * @param out_json       On success: heap-allocated JSON array of
 *                       {"id": "...", "monotonic_seq": n}, ordered by
 *                       monotonic_seq. Free with fasten_store_free_str().
 * @param out_skipped    On success: number of matching sealed form "1" rows
 *                       left out of out_json. May be NULL.
 * @param out_err        Set on error; may be NULL.
 *
 * @return  FASTEN_OK on success, error code otherwise (out_err set).
 *          A callback store (fasten_store_from_callback) returns
 *          FASTEN_ERR_BACKEND.
 */
FastenErrorCode fasten_store_list_redaction_candidates(
    FastenStore* store,
    const char*  before_iso8601,
    const char*  codes_json,
    char**       out_json,
    uint64_t*    out_skipped,
    char**       out_err
);

/**
 * Redact rows by id: set detail to the JSON literal null. The row itself is
 * kept. Idempotent; sealed rows are left alone.
 *
 * @param store        Non-null handle.
 * @param ids_json     UTF-8 JSON array of ids: ["id1","id2",...].
 * @param out_ids_json On success: the ids passed in, as a heap-allocated JSON
 *                     array. Free with fasten_store_free_str(). May be NULL.
 * @param out_err      Set on error; may be NULL.
 *
 * @return  FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_store_redact_rows(
    FastenStore* store,
    const char*  ids_json,
    char**       out_ids_json,
    char**       out_err
);

/* Chain (spec/chain-replication.md) */

/*
 * Rows in and out of these functions are wire-format JSON objects, read and
 * written so that each `detail` number token and string is kept exactly as
 * it was hashed: `75.0` stays `75.0`, an integer past 64 bits keeps every
 * digit, and an escaped unpaired surrogate stays escaped. Output rows have
 * keys sorted, no whitespace and non-ASCII escaped; a missing detail_salt or
 * detail_commitment is left out. Fields the chain does not hash, such as
 * pii_in_detail, are ignored on input except where a function says so.
 *
 * Every output pointer below must be non-NULL (FASTEN_ERR_NULL_ARG
 * otherwise), and is set only on FASTEN_OK. A row or batch that is not the
 * JSON a function takes is FASTEN_ERR_BAD_JSON. A row a store refuses, such
 * as an unsealed row or a timestamp that is not RFC 3339, is
 * FASTEN_ERR_ROW_REJECTED: sending it again cannot succeed. See that code
 * for the permanent failures that still return FASTEN_ERR_BACKEND.
 *
 * Encodings fasten_chain_verify accepts
 * -------------------------------------
 * A row verifies when its hash matches any of the following. Sealing only
 * ever produces the first, canonical form "2".
 *
 *  - Its canonical_form_id: "2" hashes detail_commitment in place of detail
 *    and the timestamp in the canonical wire form (UTC, six fractional
 *    digits, "Z"); "1" (or none) hashes detail with the timestamp in
 *    `+00:00` isoformat. Any other form is a break.
 *  - Form "1" over the canonical "Z" timestamp, as Python first sealed it.
 *  - Any of the above hashed over the stored shipped_at instead of null,
 *    for rows sealed with shipped_at already set.
 *  - Each of the above in Go's older canonical JSON, with number tokens as
 *    stored rather than as CPython renders them; and, for a row holding DEL
 *    (0x7f), each of those with DEL written raw rather than escaped.
 *
 * The detail commitment of a form "2" row with detail present is checked
 * under the same JSON encodings (CPython or stored numbers, DEL escaped or
 * raw); a missing salt is a break.
 *
 * Not accepted: rows a Swift release sealed before it sealed through
 * fasten-core, form "1" with a hash over a subset of the fields. They
 * report "hash mismatch".
 */

/**
 * Seal one row after prev_hash.
 *
 * Sets canonical_form_id to "2", prev_hash, detail_commitment and hash, and
 * keeps a non-empty detail_salt so a row seals again to the same hash;
 * without one a new salt is drawn. A kept salt must be 64 lowercase hex
 * digits: the 32 random bytes of spec §1.4, written as every SDK draws
 * them. Any other is FASTEN_ERR_BAD_JSON. monotonic_seq is hashed as the row carries it: set
 * it first, to one more than the node's highest seq.
 *
 * @param prev_hash     Hash of the node's last sealed row, or "genesis".
 *                      Empty is FASTEN_ERR_BAD_JSON: a row read back
 *                      with an empty prev_hash links to "genesis".
 * @param row_json      The row to seal.
 * @param out_row_json  On success: the sealed row. Free with
 *                      fasten_store_free_str().
 * @param out_err       Set on error; may be NULL.
 *
 * @return  FASTEN_OK on success; FASTEN_ERR_BACKEND when no salt could be
 *          drawn.
 */
FastenErrorCode fasten_chain_seal(
    const char* prev_hash,
    const char* row_json,
    char**      out_row_json,
    char**      out_err
);

/**
 * Verify rows as one chain per source_node_id, and against checkpoints.
 *
 * A break is reported in the result, not as an error. The result is a JSON
 * object: {"ok", "total_rows", "sealed_rows", "first_break_at",
 * "first_break_node", "reason"}. A row's detail may be nested up to 128
 * levels, one more than fasten_chain_seal() takes, as a row sealed by an
 * older writer or another node holds it. A node with rows but no sealed
 * row is a break at its lowest seq, with the reason "node '<id>': no
 * sealed row, ...", unless partial is set: ok with sealed_rows 0 then means
 * nothing was checked. "first_break_at" is the lowest seq of any break,
 * null when ok.
 *
 * @param rows_json         JSON array of rows, in any order.
 * @param checkpoints_json  JSON array of checkpoint objects,
 *                          {"source_node_id", "monotonic_seq", "hash",
 *                          "anchored_at"}, or NULL for none.
 * @param partial           Non-zero when the rows are a page, one node or a
 *                          sample: a checkpoint outside them, and a node
 *                          with no sealed row, are skipped. Zero takes the
 *                          rows as the whole chain, so a cut-off tail is a
 *                          break.
 * @param out_result_json   On success: the result. Free with
 *                          fasten_store_free_str().
 * @param out_err           Set on error; may be NULL.
 */
FastenErrorCode fasten_chain_verify(
    const char* rows_json,
    const char* checkpoints_json,
    int         partial,
    char**      out_result_json,
    char**      out_err
);

/**
 * Store a row sealed elsewhere exactly as it was sealed.
 *
 * The row must have a hash and a non-zero monotonic_seq. Its hash is not
 * checked here: verify the batch first, or use
 * fasten_store_ingest_replicated(). A row whose id is stored with the same
 * hash is a no-op, even if its unhashed fields differ; another hash under a
 * stored id is FASTEN_ERR_ROW_REJECTED, and so is a (source_node_id,
 * monotonic_seq) clash, which cannot clear on retry. The row was sealed
 * elsewhere, so its detail may be nested up to 128 levels, as
 * fasten_chain_verify() and fasten_store_chain_rows() take it back;
 * deeper is FASTEN_ERR_BAD_JSON.
 *
 * @param pii_in_detail  The row's flag, which the hash does not cover; a
 *                       pii_in_detail key in row_json is ignored.
 */
FastenErrorCode fasten_store_insert_sealed(
    FastenStore* store,
    const char*  row_json,
    int          pii_in_detail,
    char**       out_err
);

/**
 * fasten_store_insert_sealed() for a row shipped from another node, with
 * its flag in the row: pii_in_detail true, false, 1 or 0; missing is false.
 */
FastenErrorCode fasten_store_insert_replicated(
    FastenStore* store,
    const char*  row_json,
    char**       out_err
);

/**
 * Verify a batch of rows sealed on other nodes and store its verified prefix
 * in one transaction (spec §4).
 *
 * A break is reported in the result, not as an error. The result is a JSON
 * object: {"inserted", "rejected_from_seq", "reason"}; the last two are null
 * when the whole batch was stored. A row that cannot be read (a field of the
 * wrong type, say, or a detail nested deeper than 128 levels) is a break at
 * its seq, like a row that does not verify;
 * one whose monotonic_seq cannot be read refuses the batch. An error
 * normally means nothing was stored, but one after a lost connection can
 * leave the batch stored; sending it again is safe.
 *
 * @param rows_json        JSON array of rows, each with its pii_in_detail.
 * @param local_node_id    This node's source_node_id, whose rows a batch
 *                         may not carry; NULL to skip that check.
 * @param out_result_json  On success: the result. Free with
 *                         fasten_store_free_str().
 */
FastenErrorCode fasten_store_ingest_replicated(
    FastenStore* store,
    const char*  rows_json,
    const char*  local_node_id,
    char**       out_result_json,
    char**       out_err
);

/**
 * Rows matching a filter as they were hashed, for fasten_chain_verify(),
 * ordered by source_node_id, then monotonic_seq, then id.
 *
 * Every matching row is read into memory at once and inserts wait
 * meanwhile. To verify a large chain without holding it, use
 * fasten_store_verify_node(), which reads it in pages.
 *
 * @param filter_json    As for fasten_store_query(); NULL for all rows.
 * @param out_rows_json  On success: a JSON array of rows. Free with
 *                       fasten_store_free_str().
 */
FastenErrorCode fasten_store_chain_rows(
    FastenStore* store,
    const char*  filter_json,
    char**       out_rows_json,
    char**       out_err
);

/**
 * Every source_node_id with a row in the table, in order.
 *
 * @param out_nodes_json  On success: a JSON array of strings. Free with
 *                        fasten_store_free_str().
 */
FastenErrorCode fasten_store_chain_nodes(
    FastenStore* store,
    char**       out_nodes_json,
    char**       out_err
);

/**
 * Verify one node's chain, reading it from the store a page at a time, so
 * memory holds one page whatever the chain's length. The result is the one
 * fasten_chain_verify() gives for all the node's rows at once (a table
 * holds one row per id).
 *
 * The node's pages come from one snapshot: a read-only repeatable-read
 * transaction on PostgreSQL, a read transaction on SQLite. On SQLite in
 * rollback-journal mode, writers wait while the node is read, as they wait
 * for one query of every row. The handle's connection is held until the
 * node is read, so other calls on the same handle wait meanwhile.
 *
 * A page holds about page_rows rows in monotonic_seq order and never ends
 * inside a seq: when the limit falls among rows that share one (an older
 * table can repeat seq 0), the page takes them all. Each page is verified
 * with the previous page's last row in front, so the link between pages is
 * checked; unless partial is set, checkpoints outside the node's rows are
 * then checked as a whole-chain verify checks them.
 *
 * @param node              Non-null source_node_id.
 * @param checkpoints_json  JSON array of checkpoints, or NULL for none.
 * @param partial           Non-zero when the rows are not the whole chain.
 * @param page_rows         Rows per page; 0 for 1000.
 * @param out_result_json   On success: {"ok", "total_rows", "sealed_rows",
 *                          "first_break_at", "first_break_node", "reason",
 *                          "first_sealed", "unsealed_below"}, where
 *                          first_sealed is the node's first sealed row
 *                          ({"id", "monotonic_seq", "prev_hash",
 *                          "timestamp"}) or null, and unsealed_below counts
 *                          the seqs below it that hold only unsealed rows.
 *                          Free with fasten_store_free_str().
 */
FastenErrorCode fasten_store_verify_node(
    FastenStore* store,
    const char*  node,
    const char*  checkpoints_json,
    int          partial,
    uint32_t     page_rows,
    char**       out_result_json,
    char**       out_err
);

/** Opaque handle: one node's chain verified as the caller feeds its rows. */
typedef struct FastenChainVerifier FastenChainVerifier;

/**
 * A verifier for one node's rows held by the caller, fed a page at a time
 * with fasten_chain_verifier_feed(). Free it with
 * fasten_chain_verifier_free().
 *
 * @param node              Non-null source_node_id.
 * @param checkpoints_json  JSON array of checkpoints, or NULL for none;
 *                          JSON that is not checkpoints is
 *                          FASTEN_ERR_BAD_JSON.
 * @param partial           As for fasten_store_verify_node().
 * @param out_verifier      Non-null; set on success.
 */
FastenErrorCode fasten_chain_verifier_new(
    const char*           node,
    const char*           checkpoints_json,
    int                   partial,
    FastenChainVerifier** out_verifier,
    char**                out_err
);

/**
 * Verify the next page: a JSON array of the node's rows in monotonic_seq
 * order, every row of each seq in it, all above the previous page, one copy
 * per id: copies of an id on two pages are not compared as
 * fasten_chain_verify() compares them, so rows that may hold copies belong
 * in one fasten_chain_verify() call. A row of another node, or a page out
 * of order, is FASTEN_ERR_BAD_JSON. Once a page is refused the verifier
 * refuses every later call, finish included, since its result would not
 * cover that page.
 */
FastenErrorCode fasten_chain_verifier_feed(
    FastenChainVerifier* verifier,
    const char*          rows_json,
    char**               out_err
);

/**
 * The node's result, as fasten_store_verify_node() gives it. The verifier
 * takes no more pages afterwards; a second finish, or a finish after a
 * refused page, is FASTEN_ERR_BACKEND and says which.
 */
FastenErrorCode fasten_chain_verifier_finish(
    FastenChainVerifier* verifier,
    char**               out_result_json,
    char**               out_err
);

/** Free a verifier. NULL is a no-op. */
void fasten_chain_verifier_free(FastenChainVerifier* verifier);

/* Reader reads */

/*
 * The audit reads the HTTP readers serve: newest first (timestamp, then
 * monotonic_seq), with the reader's filters. Rows come out as in the Chain
 * functions above, with every detail token as stored, and each with its
 * pii_in_detail, which the hash leaves out. A callback store does
 * not read and returns FASTEN_ERR_BACKEND. Every output pointer must be
 * non-NULL.
 *
 * On a PostgreSQL table with a TIMESTAMPTZ timestamp, as in the Go SDK's
 * own tables, a time bound that is an RFC 3339 timestamp or a date is
 * compared as that UTC instant, whatever the session's zone.
 */

/**
 * Rows matching a query, newest first.
 *
 * @param query_json  NULL for every row, or a JSON object with any of
 *                    "request_id", "code", "domain", "source_node_id",
 *                    "actor", "target" (exact text; empty is no filter),
 *                    "tenant_id" (exact; "" matches only rows stored with
 *                    an empty tenant), "since" and "until" (canonical
 *                    timestamps, inclusive), "limit" (0 for all),
 *                    "offset", and "after_seq" (above 0, only rows with a
 *                    lower monotonic_seq: the cursor of the next page).
 *                    Any other key is FASTEN_ERR_BAD_JSON. On PostgreSQL
 *                    a value holding a NUL matches no row.
 * @param out_rows_json  Set to a JSON array of rows.
 */
FastenErrorCode fasten_store_read(
    FastenStore* store,
    const char*  query_json,
    char**       out_rows_json,
    char**       out_err
);

/** How many rows match `query_json`, ignoring limit, offset and after_seq. */
FastenErrorCode fasten_store_read_count(
    FastenStore* store,
    const char*  query_json,
    uint64_t*    out_count,
    char**       out_err
);

/**
 * A free-text search of detail (spec persistent-streams.md §9): rows whose
 * detail holds "q", ignoring case over all of Unicode, newest first. "%",
 * "_" and "\" in "q" match literally. A "q" holding a NUL ("\u0000")
 * matches no row: a stored detail is JSON text, which escapes one. On
 * PostgreSQL a "since", "until" or "tenant_id" holding one matches no row
 * too.
 *
 * @param search_json  Non-null JSON object: "q", "since" (rows at or after
 *                     it; "" for all), "until" (inclusive), "limit" (0 for
 *                     all), "tenant_id". Any other key is
 *                     FASTEN_ERR_BAD_JSON.
 */
FastenErrorCode fasten_store_search(
    FastenStore* store,
    const char*  search_json,
    char**       out_rows_json,
    char**       out_err
);

/**
 * Rows per (source_node_id, service_id, tenant_id) within [since, until],
 * busiest first: a JSON array of objects with source_node_id, service_id,
 * tenant_id, rows, first_seen and last_seen (canonical timestamps).
 *
 * @param since  NULL or "" for no lower bound.
 * @param until  NULL or "" for no upper bound.
 */
FastenErrorCode fasten_store_sources(
    FastenStore* store,
    const char*  since,
    const char*  until,
    char**       out_json,
    char**       out_err
);

/**
 * A node's newest `limit` rows by monotonic_seq, oldest first: a sample of
 * its chain to verify. Ordered by seq, not time, so a clock step back does
 * not read as a break.
 */
FastenErrorCode fasten_store_chain_tail(
    FastenStore* store,
    const char*  node,
    uint32_t     limit,
    char**       out_rows_json,
    char**       out_err
);

/**
 * Each node's sealed row with the highest monotonic_seq, ordered by node
 * id: what a checkpoint records. A node with no sealed row is left out.
 *
 * @param out_tips_json  On success: a JSON array of
 *                       {"source_node_id", "monotonic_seq", "hash"}. Free
 *                       with fasten_store_free_str().
 */
FastenErrorCode fasten_store_chain_tips(
    FastenStore* store,
    char**       out_tips_json,
    char**       out_err
);

/**
 * Unshipped rows exactly as they were sealed, for shipping to another node
 * (spec §5), ordered by monotonic_seq, each with its pii_in_detail.
 *
 * @param limit           Maximum rows; 0 for all.
 * @param service_id      With source_node_id: only the rows that identity
 *                        originated (origin_id == id), so rows it ingested
 *                        are not shipped again. Both NULL or empty for
 *                        every unshipped row; one without the other is
 *                        FASTEN_ERR_NULL_ARG.
 * @param out_rows_json   On success: a JSON array of rows. Free with
 *                        fasten_store_free_str().
 */
FastenErrorCode fasten_store_list_unshipped_sealed(
    FastenStore* store,
    uint32_t     limit,
    const char*  service_id,
    const char*  source_node_id,
    char**       out_rows_json,
    char**       out_err
);

/* Memory management */

/**
 * Free a string returned by this library (error strings and JSON output
 * strings are both allocated by the same mechanism and freed here).
 *
 * Safe to call with NULL.
 */
void fasten_store_free_str(char* s);

/* Metadata */

/**
 * Return a NUL-terminated version string (e.g. "0.1.0").
 *
 * The pointer is valid for the lifetime of the process; do not free it.
 */
const char* fasten_store_version(void);

/**
 * The byte cap for an SDK's in-memory sys and api rings, which also hold at
 * most 2000 rows each: FASTEN_RING_MAX_BYTES, read at each call as
 * FASTEN_MAX_DETAIL_BYTES is (surrounding whitespace trimmed, an optional
 * '+', then ASCII digits for a value in 1..=UINT64_MAX), and 64 MiB
 * (67108864) when it is unset or anything else. A ring drops its oldest
 * rows until the JSON of the rows it holds is within the cap.
 *
 * Thread-safe; reads only the environment.
 */
uint64_t fasten_ring_max_bytes(void);

/* Ids */

/**
 * Mint an id from the system's cryptographic random source.
 *
 * @param kind        "event": "evt-" and 20 lowercase hex digits, the
 *                    pattern spec/row-schema.json gives id and origin_id.
 *                    "boot", "sched", "bg", "lib" or "orphan": a sentinel
 *                    request id "<kind>-<service_id>-<12 hex>", as the
 *                    Python, Go, JS, Rust and C++ SDKs mint them. Any other
 *                    kind is FASTEN_ERR_NULL_ARG.
 * @param service_id  For a sentinel; NULL or "" means "svc". Ignored for
 *                    "event".
 * @param out_id      On success: heap-allocated id. Free with
 *                    fasten_store_free_str(). May be NULL.
 * @param out_err     Set on error; may be NULL.
 *
 * @return FASTEN_OK, FASTEN_ERR_NULL_ARG for a NULL or unknown kind, or
 *         FASTEN_ERR_BACKEND when the random source fails.
 */
FastenErrorCode fasten_mint_id(
    const char* kind,
    const char* service_id,
    char**      out_id,
    char**      out_err
);

/**
 * Build an unsealed audit row from an emit, as the SDKs build one.
 *
 * @param input_json  JSON object:
 *   {
 *     "code": "USER_CREATED",        required, non-empty
 *     "target": "u-1",               required string (may be empty)
 *     "actor": "system",             optional, default "system"
 *     "actor_kind": "service",       optional, default "service"
 *     "method": "sdk",               optional, default "sdk"
 *     "severity": "warn",            optional; the meta's when absent or null
 *     "request_id": "...",           optional; 12 hex digits are minted
 *                                    when absent, null or ""
 *     "service_id": "api",           required, non-empty
 *     "source_node_id": "n1",        required, non-empty
 *     "tenant_id": "t1",             optional
 *     "meta": {...},                 optional: the code's Meta as
 *                                    fasten_meta_of() returns it; when
 *                                    absent, the global registry's Meta
 *                                    for code
 *     "redact": {...},               optional: fasten_redact_opts() options
 *     "detail": {...}                optional object; absent or null is {}
 *   }
 *   detail is read as written, so its number tokens and strings reach the
 *   row unchanged unless redacted.
 * @param out_row_json  On success: heap-allocated row JSON in the wire
 *   shape: a new event id as id and origin_id, timestamp now as
 *   YYYY-MM-DDTHH:MM:SS.ffffffZ, wire_version "1", monotonic_seq 0, action,
 *   category and domain from the meta, pii_in_detail from the meta, tenant_id
 *   and shipped_at null when unset, prev_hash and hash "", and detail last.
 *   Free with fasten_store_free_str(). May be NULL.
 * @param out_err  Set on error; may be NULL.
 *
 * detail: for a pii_in_detail code only the meta's detail_passthrough_keys
 * are kept and redacted, then "_redacted": "***" and "_pii_in_detail": true
 * are set over them (whatever the replacement); any other detail is
 * redacted whole. Redaction is fasten_redact_opts() with "redact": an
 * oversize detail is the truncation marker (with the two PII markers added
 * for a PII code), sized as the compact JSON of the detail (the kept keys
 * for a PII code). A detail nested deeper than 127 levels, past which its
 * row does not seal, is no error in itself: over max_bytes it is
 * the truncation marker, else with "unredactable_marker" the unredactable
 * marker, else FASTEN_ERR_BAD_JSON; for a PII code only the kept keys
 * count.
 *
 * @return FASTEN_OK; FASTEN_ERR_BAD_JSON for input that is not that object
 *   (a field of the wrong type, a string with an unpaired surrogate outside
 *   detail, an unknown or repeated key, a detail that is not an object, an
 *   empty code, service_id or source_node_id, a severity outside debug, info,
 *   warn, error, critical, no meta and a code not registered: "row: code
 *   \"X\" is not registered; register it or pass \"meta\"") or a redaction
 *   option fasten_redact_opts() refuses; FASTEN_ERR_ID_MISMATCH when meta.id names another code;
 *   FASTEN_ERR_NULL_ARG for a NULL input; FASTEN_ERR_BACKEND when the random
 *   source fails.
 */
FastenErrorCode fasten_row_build(
    const char* input_json,
    char**      out_row_json,
    char**      out_err
);

/* Redaction */

/**
 * Redact a JSON value using the global default key-pattern + value-shape rules.
 *
 * Default key patterns (case-insensitive): api_key, password, passphrase,
 * token, secret, authorization, bearer, m2m_key, private_key, access_key,
 * session_id, cookie, credential, a key ending in _pwd or -pwd, a key
 * ending in dsn, and variants (spec/row-schema.json).
 *
 * Default value shapes: JWT, PEM private key, AWS key, GitHub token,
 * Stripe live key, OpenAI key, Slack token, URL credentials, Authorization
 * value, credit-card (Luhn-validated).
 *
 * The output has its object keys sorted by code point and no whitespace.
 * Every number token and string not redacted is written as it is in
 * in_json: an integer past 64 bits, 75.0, -0, 1E+2 and an unpaired
 * surrogate escape such as "\udcff" are kept. Strings are written with
 * non-ASCII text as it is; only '"', '\', control characters and an
 * unpaired surrogate are escaped. NaN, Infinity, a number past the double
 * range and nesting deeper than 128 are FASTEN_ERR_BAD_JSON; a key given
 * twice keeps its last value. The same holds for every redaction function
 * below.
 *
 * @param in_json   NUL-terminated UTF-8 JSON (object, array, or scalar).
 * @param out_json  On success: set to heap-allocated redacted JSON.
 *                  Free with fasten_store_free_str(). May be NULL.
 * @param out_err   Set on error; may be NULL.
 *
 * @return FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_redact(
    const char* in_json,
    char**      out_json,
    char**      out_err
);

/**
 * Redact a JSON value with fully-custom key patterns, replacement token, and
 * extra value-shape patterns.  Use this when fasten.init() is called with
 * extra_redact_keys or extra_value_redact_patterns.
 *
 * @param in_json                   NUL-terminated UTF-8 JSON.
 * @param extra_keys_json           Optional: JSON array of plain key strings,
 *                                  e.g. ["my_field","other_field"]. NULL = none.
 * @param replacement               Optional: replacement token. NULL = "***".
 * @param extra_value_patterns_json Optional: JSON array of objects:
 *                                  [{"pattern":"<regex>","replacement":"***X***"},...]
 *                                  Appended after built-in value patterns. NULL = none.
 * @param out_json                  On success: heap-allocated redacted JSON.
 *                                  Free with fasten_store_free_str(). May be NULL.
 * @param out_err                   Set on error; may be NULL.
 *
 * @return FASTEN_OK on success, error code otherwise (out_err set).
 *         A pattern that does not compile returns FASTEN_ERR_BAD_JSON, with
 *         out_err naming the pattern and the reason.
 */
FastenErrorCode fasten_redact_full(
    const char* in_json,
    const char* extra_keys_json,
    const char* replacement,
    const char* extra_value_patterns_json,
    char**      out_json,
    char**      out_err
);

/**
 * Redact a JSON value with options given as one JSON object. Every field is
 * optional, and the defaults are those of fasten_redact():
 *
 *   {
 *     "extra_keys":           ["my_field"],
 *     "replacement":          "[gone]",
 *     "extra_value_patterns": [{"pattern":"<regex>","replacement":"***X***"}],
 *     "check_numbers":        true,
 *     "max_bytes":            65536,
 *     "unredactable_marker":  true,
 *     "detail":               true,
 *     "envelope":             "sys"
 *   }
 *
 * check_numbers (default false) checks numbers with no fractional part
 * (integers and whole-number floats) against the card rule: one whose
 * integer digits match becomes the string "***CC***".
 *
 * max_bytes (default: no cap; an integer of 1 or more) caps the size of
 * in_json, counted in UTF-8 bytes as given, before it is redacted. Input
 * longer than that is not read: out_json is the truncation marker, with
 * FASTEN_OK. For input whose first non-whitespace character is '{' it is
 *
 *   {"_truncated":true,"_truncated_bytes":N,"_max_detail_bytes":CAP,
 *    "_summary":"<truncated N bytes; cap CAP>"}
 *
 * (on one line, fields in that order), where N is the input's size and CAP
 * is max_bytes; for any other input it is the string
 * "<truncated N bytes; cap CAP>". Input of exactly max_bytes is redacted.
 * max_bytes "env" reads FASTEN_MAX_DETAIL_BYTES at each call: after
 * trimming whitespace, an optional '+' then ASCII digits for 1 to
 * 18446744073709551615; anything else (unset, empty, zero, negative, out
 * of range, "64k", "1_000", not UTF-8) is 65536, so a bad value never
 * fails a redaction.
 *
 * unredactable_marker (default false): input that cannot be redacted (not
 * JSON, nested deeper than 128, or holding NaN, Infinity or a number past
 * the double range) gives the unredactable marker with FASTEN_OK instead of
 * FASTEN_ERR_BAD_JSON:
 *
 *   {"_redact_failed":true,"_summary":"<unredactable>"}
 *
 * for input starting with '{', the string "<unredactable>" otherwise. Bad
 * options (an unknown field, a pattern that does not compile) are still
 * errors. Neither marker holds anything of the input but its size.
 *
 * detail (default false) takes in_json as an audit row's detail, which sits
 * one level down inside its row: input nested deeper than 127 levels, past
 * which its row does not seal, cannot be redacted, so out_json is
 * always a detail fasten_store_insert and fasten_drainer_enqueue store, and
 * fasten_row_build redacts a detail the same way. Without it the limit is
 * 128, for JSON that is not a row's detail, such as a whole stream row.
 *
 * envelope (default none) is for a sys or api row redacted whole
 * (spec/persistent-streams.md section 1.3): an array of field names, or
 * "sys" (timestamp, level, event, service_id, node_id, request_id, logger)
 * or "api" (timestamp, method, path, status, duration_ms, request_id).
 * When in_json is an object over max_bytes, or an object that gives the
 * unredactable marker (a NaN, a value nested past the depth limit), each
 * listed field the row has is redacted on its own, as {"field": value}
 * with these same options, and put back before the marker: text cut to
 * 256 code points (an unpaired surrogate counts as one), a number, boolean
 * or null as it is, anything else, or a field that is itself over
 * max_bytes or cannot be redacted, left out. An "event" left out is
 * "<truncated>". Fields come in the order listed, then the marker's own
 * fields, which win over a listed field of the same name. A field nested
 * past the depth limit does not cost the row its envelope. The option
 * changes nothing for input that redacts within max_bytes, input that is
 * not an object, or text whose members cannot be read (unredactable
 * marker alone).
 *
 * An unknown field is an error.
 *
 * The patterns built for a set of options are kept, for up to 16 sets, so a
 * caller that redacts every event with the same options compiles them once.
 * fasten_redact_full shares that store.
 *
 * Thread-safe; the environment is read only for max_bytes "env".
 *
 * @param in_json      NUL-terminated UTF-8 JSON.
 * @param options_json Optional: the options object. NULL = defaults.
 * @param out_json     On success: heap-allocated redacted JSON.
 *                     Free with fasten_store_free_str(). May be NULL.
 * @param out_err      Set on error; may be NULL.
 *
 * @return FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_redact_opts(
    const char* in_json,
    const char* options_json,
    char**      out_json,
    char**      out_err
);

/* Redaction: settings, markers and the marked result */

/** fasten_redact_opts_marked: out_json is the redacted input. */
#define FASTEN_REDACT_MARKER_NONE         0
/** fasten_redact_opts_marked: out_json is the truncation marker (with an
 *  envelope when one was asked for). */
#define FASTEN_REDACT_MARKER_TRUNCATED    1
/** fasten_redact_opts_marked: out_json is the unredactable marker (with
 *  an envelope when one was asked for). */
#define FASTEN_REDACT_MARKER_UNREDACTABLE 2

/**
 * fasten_redact_opts(), also telling the caller which marker, if any,
 * out_json is, so a caller never inspects the output for marker keys: an
 * input that holds "_truncated" or "_redact_failed" itself is reported as
 * FASTEN_REDACT_MARKER_NONE.
 *
 * Thread-safe, as fasten_redact_opts().
 *
 * @param in_json      NUL-terminated UTF-8 JSON.
 * @param options_json Optional: the options object. NULL = defaults.
 * @param out_json     On success: heap-allocated redacted JSON.
 *                     Free with fasten_store_free_str(). May be NULL.
 * @param out_marker   On success: one of FASTEN_REDACT_MARKER_*. May be
 *                     NULL. Left unchanged on error.
 * @param out_err      Set on error; may be NULL. Free with
 *                     fasten_store_free_str().
 *
 * @return as fasten_redact_opts(): FASTEN_OK; FASTEN_ERR_NULL_ARG for a
 *   NULL or non-UTF-8 in_json or options_json; FASTEN_ERR_BAD_JSON for
 *   input that cannot be redacted (without unredactable_marker) or bad
 *   options; FASTEN_ERR_UNKNOWN for an internal panic.
 */
FastenErrorCode fasten_redact_opts_marked(
    const char* in_json,
    const char* options_json,
    char**      out_json,
    int32_t*    out_marker,
    char**      out_err
);

/**
 * The fasten_redact_opts() options for a host's redaction settings, so no
 * SDK reads the redaction environment itself. overrides_json is an object
 * of explicit settings, every field optional:
 *
 *   {
 *     "extra_keys":           ["acct"],
 *     "replacement":          "[gone]",
 *     "check_numbers":        true,
 *     "max_bytes":            65536,
 *     "extra_value_patterns": [{"pattern":"<regex>","replacement":"***X***"}],
 *     "unredactable_marker":  true,
 *     "detail":               true,
 *     "envelope":             "sys"
 *   }
 *
 * An explicit setting wins over the environment:
 *   extra_keys: a non-empty array wins; absent, null or [] reads
 *     FASTEN_REDACT_KEYS, split on ','. Either way each key is trimmed of
 *     whitespace and empty keys are dropped.
 *   replacement: a string wins, "" meaning "***"; absent or null reads
 *     FASTEN_REDACT_REPLACEMENT, unset or empty meaning "***".
 *   check_numbers: a boolean wins; absent or null reads
 *     FASTEN_REDACT_NUMBERS, on for 1, true, yes or on (trimmed, any case).
 *   max_bytes: an integer of 1 or more, or "env", wins; absent or null is
 *     "env", so FASTEN_MAX_DETAIL_BYTES is read at each redaction (see
 *     fasten_redact_opts()).
 *   extra_value_patterns: explicit only. Each pattern is compiled here,
 *     and the redactor for the settings is built and kept, so the first
 *     redaction does not compile it.
 *   unredactable_marker: default true, as every SDK redacts. detail and
 *     envelope are passed through, checked, so a host can resolve one
 *     options string per kind of call (detail, sys line, api line).
 *
 * out_options_json holds every resolved field: extra_keys, replacement,
 * extra_value_patterns, check_numbers, max_bytes, unredactable_marker, and
 * detail (when true) and envelope (when given, as the field list). Pass it
 * to fasten_redact_opts() or fasten_redact_opts_marked() as it is.
 *
 * Thread-safe. Reads the process environment, so a host that changes it
 * concurrently from another thread races as with getenv().
 *
 * @param overrides_json   Optional: the object above. NULL or empty = {}.
 * @param out_options_json Required: on success, heap-allocated options
 *                         JSON. Free with fasten_store_free_str().
 * @param out_err          Set on error; may be NULL. Free with
 *                         fasten_store_free_str().
 *
 * @return FASTEN_OK; FASTEN_ERR_BAD_JSON when overrides_json is not that
 *   object (an unknown field, a field of the wrong type, a string with an
 *   unpaired surrogate escape, a pattern that does not compile, an
 *   envelope other than an array of names, "sys" or "api") or when
 *   FASTEN_REDACT_REPLACEMENT or FASTEN_REDACT_KEYS is not valid UTF-8;
 *   the message names the field or variable. FASTEN_ERR_NULL_ARG for a
 *   NULL out_options_json or non-UTF-8 overrides_json; FASTEN_ERR_UNKNOWN
 *   for an internal panic.
 */
FastenErrorCode fasten_redact_config(
    const char* overrides_json,
    char**      out_options_json,
    char**      out_err
);

/**
 * The JSON of a marker a host writes itself, for a value redaction never
 * saw:
 *   "unredactable"  {"_redact_failed":true,"_summary":"<unredactable>"},
 *                   the marker for a value the host cannot encode as JSON
 *                   (its "_summary" is the form for a value that is not an
 *                   object), byte for byte the one fasten_redact_opts()
 *                   gives;
 *   "truncated"     "<truncated>", what an envelope event over the cap
 *                   becomes.
 * The truncation marker proper carries the input's size, so only
 * fasten_redact_opts() writes it.
 *
 * Thread-safe; no state.
 *
 * @param kind     Required: "unredactable" or "truncated".
 * @param out_json Required: on success, heap-allocated JSON. Free with
 *                 fasten_store_free_str().
 * @param out_err  Set on error; may be NULL. Free with
 *                 fasten_store_free_str().
 *
 * @return FASTEN_OK; FASTEN_ERR_NULL_ARG for a NULL or non-UTF-8 kind, a
 *   NULL out_json, or another kind; FASTEN_ERR_UNKNOWN for an internal
 *   panic.
 */
FastenErrorCode fasten_redact_marker(
    const char* kind,
    char**      out_json,
    char**      out_err
);

/* Code catalog */

/**
 * Register a batch of audit codes for a domain.
 *
 * @param domain     NUL-terminated domain string (e.g. "user", "billing").
 * @param codes_json NUL-terminated UTF-8 JSON object:
 *   {
 *     "USER_CREATED": {
 *       "domain":"user","category":"auth","action":"create",
 *       "severity":"info","description":"...","emitter":"auth-svc"
 *     }
 *   }
 *   Optional fields: retention_class ("short"|"medium"|"long", default "medium"),
 *   high_volume (bool), pii_in_detail (bool, forces retention_class="short"),
 *   declared_unused (bool), detail_passthrough_keys ([str]).
 * @param out_err    Set on error; may be NULL.
 *
 * Error codes:
 *   FASTEN_ERR_INVALID_KEY      code key is not UPPER_SNAKE_CASE
 *   FASTEN_ERR_ID_MISMATCH      Meta.id disagrees with the dict key
 *   FASTEN_ERR_DOMAIN_MISMATCH  Meta.domain disagrees with domain argument
 *   FASTEN_ERR_DUPLICATE_CODE   code was already registered, or its key is
 *                               given twice in codes_json
 *   FASTEN_ERR_BAD_JSON         codes_json is not an object of Meta objects,
 *                               a Meta lacks a required field or has one of
 *                               the wrong type ("register: code \"X\":
 *                               severity must be a string", "... must be a
 *                               bool", "... must be a list of strings",
 *                               "... is required"), or a severity outside
 *                               debug, info, warn, error, critical, or a
 *                               retention_class outside short, medium,
 *                               long (spec/row-schema.json)
 *
 * A batch with any code refused registers none. Codes are checked in sorted
 * key order, so a batch with several faults always reports the same one.
 *
 * @return FASTEN_OK on success, error code otherwise (out_err set).
 */
FastenErrorCode fasten_register_codes(
    const char* domain,
    const char* codes_json,
    char**      out_err
);

/**
 * Check a batch of codes as fasten_register_codes() would, against the
 * global registry as it stands, without registering them. The registry is
 * not changed.
 *
 * @param domain     As for fasten_register_codes().
 * @param codes_json As for fasten_register_codes().
 * @param out_normalized_json  On success: heap-allocated JSON object mapping
 *                   each code key, sorted, to its Meta as fasten_meta_of()
 *                   would return it once registered: id filled from the
 *                   key, defaults filled in, and retention_class "short"
 *                   when pii_in_detail is true. Free with
 *                   fasten_store_free_str(). May be NULL.
 * @param out_err    Set on error; may be NULL.
 *
 * @return FASTEN_OK, or the code and message fasten_register_codes() would
 *         return for the same batch.
 */
FastenErrorCode fasten_catalog_validate(
    const char* domain,
    const char* codes_json,
    char**      out_normalized_json,
    char**      out_err
);

/**
 * fasten_register_codes() with its result in the same call: the codes are
 * checked and registered under one lock, so no other call sees them part
 * way.
 *
 * @param domain     As for fasten_register_codes().
 * @param codes_json As for fasten_register_codes().
 * @param source     Optional: the tag the codes carry for duplicate
 *                   messages, "register" when NULL, or a catalog file path
 *                   for codes an SDK registers from one. Codes registered
 *                   with any source stay until fasten_registry_clear();
 *                   fasten_catalog_reload() never drops them. "" is
 *                   FASTEN_ERR_NULL_ARG.
 * @param out_result_json  On success: heap-allocated JSON
 *                   {"codes": {...}, "warnings": [...], "removed": []}.
 *                   "codes" maps each code key, sorted, to its Meta as
 *                   fasten_meta_of() returns it. "warnings" holds
 *                   {"code": "X", "message": "..."} for each code whose
 *                   pii_in_detail forced a retention_class other than
 *                   "short" to "short", message "fasten: code X has
 *                   pii_in_detail=True; retention_class forced to SHORT
 *                   (was LONG)." Free with fasten_store_free_str(). May be
 *                   NULL.
 * @param out_err    Set on error; may be NULL. Free with
 *                   fasten_store_free_str().
 *
 * Error codes are those of fasten_register_codes(). A code already held
 * under another source, or loaded from a catalog document, is
 * FASTEN_ERR_DUPLICATE_CODE with "register: duplicate code \"X\" (already
 * loaded from <source>)". A batch with any code refused registers none.
 * Thread-safe.
 */
FastenErrorCode fasten_register_codes_ex(
    const char* domain,
    const char* codes_json,
    const char* source,
    char**      out_result_json,
    char**      out_err
);

/*
 * Catalog documents. An SDK parses a codes yaml file to JSON and hands the
 * document to core, which applies the file format:
 *
 *   {"domain": "fleet",              required, a non-empty string
 *    "emitter": "fleet-service",     optional string, default ""
 *    "codes": {                      optional object, default {}
 *      "FLEET_NODE_REGISTERED": {"category": "node", "action": "registered"}}}
 *
 * A null document, "codes" or entry is {}, and a null field is taken as
 * absent. An entry is an object; an absent field takes
 * domain and emitter from the file, category, action and description "",
 * severity "info", retention_class "medium", the bools false and
 * detail_passthrough_keys []. id is always the key. Unknown fields are
 * ignored. Entries are then checked as fasten_register_codes() checks them
 * for the file's domain.
 *
 * A document may carry YAML merge keys at any level: a "<<" member holding
 * a mapping or a list of mappings, as a YAML parser gives `<<: *defaults`
 * once it resolves the alias. Core expands them first, as YAML 1.1 does:
 * the mapping's own members win over merged ones, an earlier mapping in a
 * list wins over a later one, and merged mappings expand their own merge
 * keys. A member both merged and given is one member, not a duplicate. So
 * a codes yaml file loads the same whether or not the SDK's parser applies
 * merge keys itself.
 *
 * A mapping in the document's JSON text that names a key twice is refused,
 * not read as its last value: a code declared twice in "codes", or a field
 * given twice in an entry.
 *
 * Every code has one source: a register call or one document. A code is
 * never moved between sources: a document declaring a code a register call
 * or another document holds is refused (FASTEN_ERR_DUPLICATE_CODE), on load
 * and on reload alike, and a register call for a document's code is refused
 * too. To move a code, take it out of one source and reload, then add it to
 * the other.
 *
 * Messages, <src> the document's source:
 *   <src>: top-level must be a mapping                     BAD_JSON
 *   <src>: top-level 'domain' is required (string)          BAD_JSON
 *   <src>: top-level 'emitter' must be a string             BAD_JSON
 *   <src>: 'codes' must be a mapping                        BAD_JSON
 *   <src>: <where>: merge key '<<' must be a mapping or a list of mappings,
 *     got <type>                 BAD_JSON; <where> is top-level or a dotted
 *                                path such as codes.<CODE>
 *   <src>: codes: code '<CODE>' appears twice              BAD_JSON
 *   <src>: <where>: key '<key>' appears twice              BAD_JSON
 *   <src>:<CODE>: entry must be a mapping, got <type>       BAD_JSON
 *   <src>:<CODE>: <field> must be a string|bool|list of strings  BAD_JSON
 *   <src>: <fasten_register_codes() message>                its code
 *   <src>:<CODE>: duplicate code (already loaded from <other>)       DUPLICATE_CODE
 *   <src>:<CODE>: duplicate code (already declared in <other>)       DUPLICATE_CODE
 *   <src>:<CODE>: duplicate code (already registered programmatically)
 *                                                           DUPLICATE_CODE
 */

/**
 * Load one catalog document into the global registry.
 *
 * @param source_path  NUL-terminated source, the file's path; names the
 *                     document in messages. "" is FASTEN_ERR_NULL_ARG.
 * @param doc_json     NUL-terminated JSON document (see above). JSON that
 *                     does not parse is FASTEN_ERR_BAD_JSON.
 * @param out_result_json  On success: heap-allocated JSON
 *                     {"codes": {...}, "warnings": [...], "removed": [...]}
 *                     as for fasten_register_codes_ex(): the document's
 *                     codes, and in "removed" the codes an earlier load of
 *                     the same source gave that this one does not. Free
 *                     with fasten_store_free_str(). May be NULL.
 * @param out_err      Set on error; may be NULL. Free with
 *                     fasten_store_free_str().
 *
 * Loading a source again replaces the codes it gave before. On error the
 * registry is unchanged. Thread-safe.
 */
FastenErrorCode fasten_catalog_load_doc(
    const char* source_path,
    const char* doc_json,
    char**      out_result_json,
    char**      out_err
);

/**
 * Replace every code loaded from documents with the codes of docs_json, in
 * one step under the registry lock: no reader sees a code missing part way.
 *
 * @param docs_json  NUL-terminated JSON array of
 *                   {"source": "<path>", "doc": {...}}, in load order. An
 *                   empty source, or one given twice, is FASTEN_ERR_BAD_JSON.
 *                   [] drops every document code.
 * @param out_result_json  On success: heap-allocated JSON
 *                   {"codes": {...}, "warnings": [...], "removed": [...]}:
 *                   every document code now held, the warnings for all of
 *                   them, and the document codes dropped. Free with
 *                   fasten_store_free_str(). May be NULL.
 * @param out_err    Set on error; may be NULL. Free with
 *                   fasten_store_free_str().
 *
 * Codes from register calls are kept. A code in two documents, held by a
 * register call, or loaded before from another document, fails the reload.
 * On any error the registry keeps the catalog it had. Thread-safe.
 */
FastenErrorCode fasten_catalog_reload(
    const char* docs_json,
    char**      out_result_json,
    char**      out_err
);

/**
 * The codes whose rows may carry personal data in detail: those with
 * pii_in_detail true or retention_class "short", from any source.
 *
 * @param out_json  On success: heap-allocated sorted JSON array of code
 *                  keys. Free with fasten_store_free_str(). May be NULL.
 * @param out_err   Set on error; may be NULL.
 *
 * Thread-safe.
 */
FastenErrorCode fasten_registry_pii_codes(
    char** out_json,
    char** out_err
);

/**
 * Look up a single code in the global registry.
 *
 * @param code      NUL-terminated code key (e.g. "USER_CREATED").
 * @param out_json  On success: heap-allocated UTF-8 JSON Meta object, or
 *                  "{}" if the code is not registered.
 *                  Free with fasten_store_free_str(). May be NULL.
 * @param out_err   Set on error; may be NULL.
 *
 * @return FASTEN_OK on success, error code otherwise.
 */
FastenErrorCode fasten_meta_of(
    const char* code,
    char**      out_json,
    char**      out_err
);

/**
 * Dump the entire registry as sorted `id,domain,severity` CSV, one code
 * per line. Same output as Python's `fasten.codes.dump()`.
 *
 * @param out_csv  On success: heap-allocated UTF-8 CSV string.
 *                 Free with fasten_store_free_str(). May be NULL.
 * @param out_err  Set on error; may be NULL.
 *
 * @return FASTEN_OK on success, error code otherwise.
 */
FastenErrorCode fasten_registry_dump(
    char** out_csv,
    char** out_err
);

/**
 * Clear the global registry.  Intended for test teardown and re-init.
 * Thread-safe.
 */
void fasten_registry_clear(void);

/* Buffer-based variants (no heap allocation)
 *
 * An output too long for out_buf returns -FASTEN_ERR_UNKNOWN and leaves in
 * out_buf the longest prefix that ends on a whole UTF-8 character,
 * NUL-terminated. An error message too long for out_err_buf is cut the
 * same way. Neither buffer ever ends in part of a character.
 */

/**
 * Buffer-based variant of fasten_redact.  No heap allocation; the caller
 * supplies pre-allocated output and error buffers.
 *
 * @param in_json     NUL-terminated UTF-8 JSON.
 * @param out_buf     Caller-supplied buffer for the redacted JSON (NUL-terminated).
 * @param buf_len     Size of out_buf in bytes.
 * @param out_err_buf Caller-supplied buffer for the error message (NUL-terminated).
 * @param err_buf_len Size of out_err_buf in bytes.
 *
 * @return Bytes written (exclusive of NUL) on success.
 *         -(FastenErrorCode) on error (error message in out_err_buf).
 */
int32_t fasten_redact_buf(
    const char* in_json,
    uint8_t*    out_buf,
    uint32_t    buf_len,
    uint8_t*    out_err_buf,
    uint32_t    err_buf_len
);

/**
 * Buffer-based variant of fasten_redact_full.
 *
 * extra_keys_json and extra_value_patterns_json must be valid JSON arrays
 * (use "[]" for empty rather than NULL).
 * replacement may be empty string to use the default "***".
 *
 * @return Bytes written (exclusive of NUL) on success.
 *         -(FastenErrorCode) on error.
 */
int32_t fasten_redact_full_buf(
    const char* in_json,
    const char* extra_keys_json,
    const char* replacement,
    const char* extra_value_patterns_json,
    uint8_t*    out_buf,
    uint32_t    buf_len,
    uint8_t*    out_err_buf,
    uint32_t    err_buf_len
);

/**
 * Buffer-based variant of fasten_redact_opts.
 *
 * @return Bytes written (exclusive of NUL) on success.
 *         -(FastenErrorCode) on error.
 */
int32_t fasten_redact_opts_buf(
    const char* in_json,
    const char* options_json,
    uint8_t*    out_buf,
    uint32_t    buf_len,
    uint8_t*    out_err_buf,
    uint32_t    err_buf_len
);

/**
 * Buffer-based variant of fasten_register_codes.
 *
 * @return FASTEN_OK (0) on success, positive FastenErrorCode on error
 *         (error message in out_err_buf).
 */
int32_t fasten_register_codes_buf(
    const char* domain,
    const char* codes_json,
    uint8_t*    out_err_buf,
    uint32_t    err_buf_len
);

/**
 * Buffer-based variant of fasten_meta_of.
 *
 * @return Bytes written (exclusive of NUL) on success (0 = code not found).
 *         -(FastenErrorCode) on error.
 */
int32_t fasten_meta_of_buf(
    const char* code,
    uint8_t*    out_buf,
    uint32_t    buf_len,
    uint8_t*    out_err_buf,
    uint32_t    err_buf_len
);

/* SDK-store callback bridge */

/**
 * Callback invoked by the drainer for each row insert, on the drain thread.
 * `row_json` is valid only for the duration of the call. Its detail is as
 * written in the row given to fasten_drainer_enqueue or
 * fasten_store_insert, so storing `row_json` keeps each number token.
 * Return 0 = success; FASTEN_INSERT_REJECTED (or any negative value) = the
 * store rejected this row, so it is dead-lettered without retry; any
 * positive value = error, retried up to max_attempts.
 * It must not call fasten_drainer_enqueue, flush, close or install on the
 * same handle: they wait on the row this call is still writing.
 */
typedef int32_t (*FastenInsertCallbackFn)(const char* row_json, void* userdata);

/** Insert callback result: the row itself was rejected; do not retry it. */
#define FASTEN_INSERT_REJECTED (-1)

/**
 * Create a store handle backed by a C insert callback.
 *
 * Use this to bridge an SDK-owned store into the fasten drainer without
 * migrating the store to fasten_store_connect().  Returns NULL, with *out_err
 * set, when `fn` is NULL.
 *
 * @param fn       Insert callback; must be non-null.
 * @param userdata Passed to every `fn` invocation unchanged.
 * @param out_err  Set on error; may be NULL.
 */
FastenStore* fasten_store_from_callback(
    FastenInsertCallbackFn fn,
    void*                  userdata,
    char**                 out_err
);

/* Drainer */

/**
 * Receives one drainer sys event as a NUL-terminated JSON object with
 * `shape`, `level`, `event`, `timestamp` and the event's fields. The string
 * is valid only during the call.
 */
typedef void (*FastenSysLogFn)(const char* event_json, void* userdata);

/**
 * Receives one row the drainer stored, as a NUL-terminated JSON object: the
 * row as the store holds it, with the seq and chain fields it was given and
 * its detail as stored, or for an id already stored, that row. The string
 * is valid only during the call.
 */
typedef void (*FastenStoredRowFn)(const char* row_json, void* userdata);

/**
 * Attach a background-drain queue to an existing store handle.
 *
 * Must be called before fasten_drainer_enqueue. The drainer shares the
 * store already held by `store`. Re-calling replaces any existing drainer:
 * the new one takes rows at once, and the old one is flushed (up to 5 s)
 * and then stopped. Rows it could not write are reported in an
 * `audit_drain_install_incomplete` sys event.
 *
 * @param store        Non-null handle from fasten_store_connect() or
 *                     fasten_store_from_callback().
 * @param config_json  NULL for the defaults, or a JSON object with any of
 *                     "capacity" (max queued + in-flight rows, default
 *                     100), "retry_initial_ms" (first backoff, default
 *                     100), "retry_max_ms" (backoff ceiling, default
 *                     60000), "retry_jitter" (true: +/-20% uniform jitter,
 *                     the default), "max_attempts" (dead-letter
 *                     threshold, default 50) and "on_full" (below).
 *                     Numbers must be above 0; a bad value or any other
 *                     key is FASTEN_ERR_BAD_JSON.
 *
 * on_full is what fasten_drainer_enqueue does once "capacity" rows are
 * queued or in flight. "block" (the default) waits for a slot.
 * "warn_only" never waits: the row is taken and the queue grows past
 * capacity, which then only sets the thresholds for the audit_queue_high_water
 * (depth at 50% of capacity) and audit_queue_near_full (80%) events, each
 * sent once per crossing and re-armed when depth falls below 50%, as the JS
 * drainer does. fasten_drainer_stats_json() reports it as
 * "capacity_semantics": "block" or "warn_only".
 * @param sys_log      Receives the drainer's sys events (audit_drain_*,
 *                     audit_queue_*); NULL sends them to stderr. Called
 *                     with no drainer lock held, from the drain thread or
 *                     from a thread calling enqueue, install or close on
 *                     this handle; it must not call fasten_drainer_enqueue,
 *                     flush, close or install on the same handle.
 * @param sys_log_userdata  Passed to `sys_log`.
 * @param on_stored    Receives each row the drainer stored, from the drain
 *                     thread, once per row; NULL for none. When set, rows
 *                     are written as fasten_store_insert_returning() writes
 *                     them. A callback store holds no rows to return, so
 *                     setting it there is FASTEN_ERR_BACKEND. The drain
 *                     thread waits for it, holding the row's queue slot: it
 *                     must not call fasten_drainer_enqueue, flush, close or
 *                     install on the same handle.
 * @param on_stored_userdata  Passed to `on_stored`.
 * @param out_err      Set on error; may be NULL.
 *
 * Both callbacks and their userdata must stay valid until
 * fasten_drainer_close (or an install that replaces this drainer) returns;
 * close waits for enqueue calls still running, so none calls them after
 * that.
 *
 * @return FASTEN_OK on success, error code otherwise.
 */
FastenErrorCode fasten_drainer_start(
    FastenStore*      store,
    const char*       config_json,
    FastenSysLogFn    sys_log,
    void*             sys_log_userdata,
    FastenStoredRowFn on_stored,
    void*             on_stored_userdata,
    char**            out_err
);

/**
 * Enqueue a row JSON for asynchronous insertion.
 *
 * Blocks under back-pressure (queue full + store slow), unless the drainer
 * was started with "on_full": "warn_only". Returns
 * FASTEN_ERR_NULL_ARG when no drainer is installed, and
 * FASTEN_ERR_DRAINER_STOPPED when the drainer is stopping and the row was
 * not queued; in both cases the caller should store the row itself.
 * row_json is checked, and its detail later stored, as fasten_store_insert()
 * does; a row it refuses is FASTEN_ERR_BAD_JSON here and is not queued.
 *
 * @param store    Non-null handle.
 * @param row_json UTF-8 JSON object matching the fasten wire schema.
 * @param out_err  Set on error; may be NULL.
 *
 * @return FASTEN_OK on success, error code otherwise.
 */
FastenErrorCode fasten_drainer_enqueue(
    FastenStore* store,
    const char*  row_json,
    char**       out_err
);

/**
 * Block until all currently-queued rows have drained, or `timeout_ms` elapses.
 *
 * @param store            Non-null handle.
 * @param timeout_ms       Maximum wait time; 0 = wait indefinitely.
 * @param out_fully_drained Set to 1 if fully drained, 0 if timed out. May be NULL.
 * @param out_err          Set on error; may be NULL.
 *
 * @return FASTEN_OK on success, error code otherwise.
 */
FastenErrorCode fasten_drainer_flush(
    FastenStore* store,
    uint64_t     timeout_ms,
    int*         out_fully_drained,
    char**       out_err
);

/**
 * Return queue stats as a JSON object string.
 *
 * Returns "null" when no drainer is installed. Free the result with
 * fasten_store_free_str().
 *
 * @param store    Non-null handle.
 * @param out_json On success: heap-allocated UTF-8 JSON stats object.
 * @param out_err  Set on error; may be NULL.
 *
 * @return FASTEN_OK on success, error code otherwise.
 */
FastenErrorCode fasten_drainer_stats_json(
    FastenStore* store,
    char**       out_json,
    char**       out_err
);

/**
 * Shut down the drainer. Each queued row gets one more attempt; then close
 * waits for the drain thread, including a store callback in progress, and
 * for a drainer an install on another thread is still retiring.
 * Safe to call with NULL or when no drainer is installed. Returns at once
 * if fasten_store_close() has started on another thread; that close stops
 * the drainer and waits for it.
 */
void fasten_drainer_close(FastenStore* store);

/**
 * fasten_drainer_close(), returning within timeout_ms even if the store is
 * stuck in an insert.
 *
 * Each queued row gets one more attempt, as with fasten_drainer_close().
 * If the drain thread has not finished by the deadline, the rows still
 * queued and the row in the store call left behind are reported lost (an
 * audit_drain_lost_at_stop event each, error_type "stop_timeout") and the
 * thread is left to finish that call on its own. The row in that call may
 * still be stored: a lost report can be a false alarm, but a row not
 * reported lost was stored (spec/drainer-conformance.md section 10).
 *
 * The thread left behind calls no sys_log or on_stored again once this
 * returns, and begins no further insert: it checks before each store call,
 * under the lock this call marks it left behind under, so the one store
 * call it had begun by then, which may reach a callback store's insert
 * callback just after this returns, is its last. A callback store's insert
 * callback and userdata must stay valid until that call returns. A sys_log or on_stored call already running at the deadline is
 * waited for, so the bound holds for a stuck store call, not a stuck
 * sys_log or on_stored callback.
 *
 * While that thread is still in its store call, fasten_drainer_start() on
 * this store fails with FASTEN_ERR_DRAINER_STOPPED, from another thread
 * while this call is still waiting too; once the call returns it succeeds. fasten_store_close() does not wait for the thread: it
 * releases the handle, and the store itself (a SQLite or PostgreSQL
 * connection) is released when the stuck call returns.
 *
 * @param store            Non-null handle.
 * @param timeout_ms       How long to wait for the drain thread; 0 does not
 *                         wait. A drainer another thread's install is still
 *                         retiring is waited for within the same deadline.
 * @param out_report_json  On success: heap-allocated
 *                         {"stopped":bool,"lost_row_ids":["...",...]}.
 *                         stopped is false when a drain thread was still
 *                         running at the deadline; lost_row_ids are the rows
 *                         this close reported lost, those whose final
 *                         attempt failed included. Free with
 *                         fasten_store_free_str(). May be NULL.
 * @param out_err          Set on error; may be NULL.
 *
 * @return FASTEN_OK, or FASTEN_ERR_NULL_ARG for a NULL or closed handle.
 */
FastenErrorCode fasten_drainer_close_within(
    FastenStore* store,
    uint64_t     timeout_ms,
    char**       out_report_json,
    char**       out_err
);

/* Queues by id (spec/drainer-conformance.md section 11) */

/*
 * A queue is a drainer addressed by a uint64_t id instead of a store
 * handle, over a fasten-core store or, in pull mode, over a store in the
 * host language. A queue never calls into the host: its sys events, stored
 * rows and, in pull mode, the inserts to perform wait in the queue's outbox
 * until the host's pump thread takes them with fasten_queue_next(). An id
 * is never reused. Once the pump has been handed {"kind":"closed"} the id
 * names no queue, and every fasten_queue_* call on it is
 * FASTEN_ERR_DRAINER_STOPPED, as is a call on an id never issued. Every
 * call is safe from any thread, and a close on one thread never frees what
 * a call on another is using.
 *
 * A queue belongs to the process that opened it. A child of fork()
 * inherits the parent's queues without their drain threads, so in the
 * child every fasten_queue_* call on an inherited id is
 * FASTEN_ERR_DRAINER_STOPPED and leaves the queue untouched, and an
 * inherited replaces_id is ignored. The parent's queues are unaffected. A
 * child that audits opens a queue of its own; fasten_queue_open() is safe
 * in a child forked while other threads were inside queue calls.
 *
 * The outbox holds at most 10000 sys and stored items. Stored rows, and
 * sys lines that are errors, name rows or are
 * audit_drain_install_incomplete, are kept over other lines: past the
 * bound the oldest other line is dropped, else a new other line, else the
 * oldest item. The pump's next item is then an audit_queue_events_dropped
 * sys event with "dropped" (how many) and, when kept items were dropped,
 * the rows they named: "stored_row_ids" for items that say the row is
 * stored (a stored row, audit_drain_stored_inline,
 * audit_drain_recovered_at_stop), "row_ids" for the others. Each list
 * carries at most 100 ids; "row_ids_omitted" and "stored_row_ids_omitted"
 * count the ids left out. fasten_queue_stats_json() counts dropped items
 * in "events_dropped". Strings returned through out_* parameters are freed
 * with fasten_store_free_str().
 */

/**
 * Open a queue over a fasten-core store.
 *
 * @param store        Non-null handle from fasten_store_connect() or
 *                     fasten_store_from_callback(). The queue shares its
 *                     store; close the queue before the handle.
 * @param config_json  NULL for the defaults, or the object
 *                     fasten_drainer_start() takes plus "notify_stored":
 *                     true to hand each stored row to the pump as
 *                     {"kind":"stored","row":{...}}, the row as
 *                     fasten_store_insert_returning() returns it. A
 *                     callback store holds no rows to return, so
 *                     notify_stored there is FASTEN_ERR_BACKEND. A bad
 *                     value or unknown key is FASTEN_ERR_BAD_JSON.
 * @param replaces_id  0, or the id of a queue this one replaces. That
 *                     queue, if still open, is flushed for up to 5 s and
 *                     then closed within 2 s on a thread of its own, and
 *                     this queue's pump gets audit_drain_install_incomplete
 *                     if it could not drain. Until then fasten_queue_flush()
 *                     and fasten_queue_close() on this queue cover it too.
 *                     An id that names no queue in this process is
 *                     ignored. The old queue's pump keeps pumping it until
 *                     it gets "closed".
 * @param out_id       Non-null; set to the new queue's id.
 * @param out_err      Set on error; may be NULL.
 */
FastenErrorCode fasten_queue_open(
    FastenStore* store,
    const char*  config_json,
    uint64_t     replaces_id,
    uint64_t*    out_id,
    char**       out_err
);

/**
 * Open a pull-mode queue: rows go to a store in the host language.
 *
 * Each insert reaches the pump as {"kind":"insert","token":N,"row":{...}};
 * the host writes the row and reports the outcome with
 * fasten_queue_settle(). The drainer waits for that settle before its next
 * insert, and keeps retry, backoff, dead-letter and the drain events, as
 * for a core store. config_json is as for fasten_queue_open() without
 * "notify_stored", which is FASTEN_ERR_BAD_JSON here; replaces_id, out_id
 * and out_err are as there.
 */
FastenErrorCode fasten_queue_open_pull(
    const char* config_json,
    uint64_t    replaces_id,
    uint64_t*   out_id,
    char**      out_err
);

/**
 * Submit a row. row_json is checked as fasten_drainer_enqueue() checks it.
 *
 * out_result_json is set to one of:
 *   {"queued":true}
 *   {"queued":false,"stored":true,"row":{...}}
 *   {"queued":false,"stored":false,"error_type":"<type>"}
 *   {"queued":false,"insert_token":N}
 *
 * A row is refused when the queue is closing, or, in pull mode, when it is
 * full in "block" mode and this is the pump thread, which the drainer is
 * waiting on, or no thread has called fasten_queue_next yet, as this may be
 * the pump before its first call. A refused row gets audit_drain_abandoned (reason
 * "drainer_stopped" or "queue_full_on_pump_thread"). Over a core store it
 * is then stored inline: audit_drain_stored_inline and "stored":true, or
 * audit_sync_fallback_failed and "stored":false. In pull mode it comes back
 * as "insert_token": the caller stores the row itself and settles the
 * token, which sends the matching event. Submit blocks while a "block"
 * queue is full, on any other thread once a pump has called
 * fasten_queue_next. Once the close has finished a submit
 * is FASTEN_ERR_DRAINER_STOPPED and emits nothing; the caller stores the
 * row itself.
 *
 * @param out_result_json  Non-null, as a refusal's token is only there;
 *                         NULL is FASTEN_ERR_NULL_ARG and does nothing.
 */
FastenErrorCode fasten_queue_submit(
    uint64_t    id,
    const char* row_json,
    char**      out_result_json,
    char**      out_err
);

/**
 * Take the pump's next item, waiting up to timeout_ms (0 returns at once).
 *
 * out_item_json is set to one of:
 *   {"kind":"insert","token":N,"row":{...}}   pull mode: store, then settle
 *   {"kind":"sys","line":{...}}               a sys event to log
 *   {"kind":"stored","row":{...}}             notify_stored: a stored row
 *   {"kind":"timeout"}
 *   {"kind":"closed"}
 *
 * An insert goes out ahead of other items. "closed" comes once the queue's
 * close has finished, every item is taken, every token is settled, no
 * refused submit is still storing its row inline, a queue this one replaced
 * has finished retiring and the drain thread has exited; the id is gone
 * from then on. One pump per
 * queue: a call while another thread is in fasten_queue_next() on the same
 * queue is FASTEN_ERR_NULL_ARG.
 *
 * "timeout" comes before timeout_ms on a wake: a row is stored,
 * dead-lettered or lost (after its events, if any), fasten_queue_flush()
 * returns drained, fasten_queue_close() finishes, a queue this one
 * replaced finishes retiring, or fasten_queue_wake() is called. A wake
 * while no call is waiting makes the next call that finds no item return
 * "timeout" at once, so a pump that checks its own state before each call
 * can wait long without missing a change.
 *
 * @param out_item_json  Non-null.
 */
FastenErrorCode fasten_queue_next(
    uint64_t id,
    uint64_t timeout_ms,
    char**   out_item_json,
    char**   out_err
);

/**
 * Wake the queue's pump: the fasten_queue_next() call waiting, or the next
 * one, returns {"kind":"timeout"} once it has no item to hand out. A host
 * calls it after changing state its pump checks between calls, such as a
 * flush waiting for the pump to find the outbox empty.
 */
FastenErrorCode fasten_queue_wake(
    uint64_t id,
    char**   out_err
);

/**
 * Report the outcome of an insert token, from fasten_queue_next() or a
 * refused fasten_queue_submit().
 *
 * @param result_json  {"ok":true} or {"ok":false, ...} with any of
 *                     "error_type" (the store error's type, recorded in
 *                     sys events), "sqlstate", "sqlite_code", "rejected"
 *                     (true: the store refused the row itself) and
 *                     "message" (accepted and never recorded: a driver
 *                     message can quote row values). The row is rejected
 *                     and dead-lettered without retry when "rejected" is
 *                     true, the SQLSTATE class is 22, 23 or 54, or
 *                     sqlite_code & 0xff is 19 (SQLITE_CONSTRAINT) or 20
 *                     (SQLITE_MISMATCH). Other keys are ignored.
 *
 * A result_json that is NULL or cannot be read is FASTEN_ERR_NULL_ARG or
 * FASTEN_ERR_BAD_JSON, and still settles the token as a store error
 * ("SettleUnreadable"), so the drainer retries the row, or as a rejection
 * when it is a JSON object whose "rejected" is true.
 *
 * A token settled already, or never issued, is FASTEN_ERR_NULL_ARG. A
 * token whose insert a bounded close reported lost may still be settled:
 * success sends audit_drain_recovered_at_stop, failure changes nothing.
 */
FastenErrorCode fasten_queue_settle(
    uint64_t    id,
    uint64_t    token,
    const char* result_json,
    char**      out_err
);

/**
 * Wait until the rows queued now, and those of a queue this one replaced
 * and is still retiring, are stored or dead-lettered.
 *
 * @param timeout_ms        0 waits without limit.
 * @param out_fully_drained Set to 1 if drained, 0 on timeout; may be NULL.
 */
FastenErrorCode fasten_queue_flush(
    uint64_t id,
    uint64_t timeout_ms,
    int*     out_fully_drained,
    char**   out_err
);

/**
 * Queue stats: the fasten_drainer_stats_json() object, plus "lost_total"
 * (rows reported with audit_drain_lost_at_stop), "unstored_total"
 * (dead-lettered plus lost, counted before the row's event goes out),
 * "finished_total" (rows stored, dead-lettered or lost whose events have
 * gone out) and "events_dropped".
 *
 * @param out_json  Non-null.
 */
FastenErrorCode fasten_queue_stats_json(
    uint64_t id,
    char**   out_json,
    char**   out_err
);

/**
 * Close a queue within timeout_ms (0 does not wait), as
 * fasten_drainer_close_within() closes a drainer: each queued row gets one
 * more attempt, and rows not stored by the deadline are reported lost. In
 * pull mode an insert the pump never took is withdrawn, and one it holds
 * may still be settled (see fasten_queue_settle()). A queue this one is
 * retiring is closed within the same deadline, and the rows it loses are in
 * the report. A second close brings the first's deadline forward to its
 * own if that is earlier, and returns the first's report.
 *
 * The id stays valid for the pump until it is handed "closed"; keep
 * pumping after close to take the remaining events.
 *
 * @param out_report_json  {"stopped":bool,"lost_row_ids":[...]} as
 *                         fasten_drainer_close_within() reports; may be
 *                         NULL.
 */
FastenErrorCode fasten_queue_close(
    uint64_t id,
    uint64_t timeout_ms,
    char**   out_report_json,
    char**   out_err
);

/* Stream stores */

/**
 * Opaque handle: one api or sys stream table (spec persistent-streams.md
 * §2), the table every SDK's stream store uses. Thread-safe; the database
 * work of calls on one handle runs one call at a time.
 *
 * A row is stored with its JSON text as given, as its payload, and reads
 * return that text unchanged, so a number reads back as it was written.
 */
typedef struct FastenStreamStore FastenStreamStore;

/**
 * Open a stream table, creating it and its indexes if absent. A table that
 * exists gains a column it lacks, and an index it lacks but the tenant_id
 * one, which fasten_stream_upgrade() builds. A PostgreSQL table that needs
 * none of that is opened without DDL; one that does, opened by a role that
 * may not run it, fails with FASTEN_ERR_BACKEND and an error naming what
 * the table lacks. On PostgreSQL adding a column waits at most 2 s for the
 * table's lock (a long query or transaction holds it), then the open fails
 * with FASTEN_ERR_BACKEND.
 *
 * @param backend       "sqlite" or "postgres".
 * @param connstr       A file path (or ":memory:") for SQLite, a DSN for
 *                      PostgreSQL; sslmode as for fasten_store_connect().
 * @param table         A name, or for PostgreSQL also "schema.name"; the
 *                      schema is created if absent.
 * @param stream        "api" or "sys": the stream the table holds, which
 *                      decides its columns. A sys table has no method, path
 *                      or status; one created with them keeps them NULL.
 *                      A table created without tenant_id gains the
 *                      column here, empty: fasten_stream_upgrade() fills
 *                      it. Anything else is FASTEN_ERR_NULL_ARG.
 * @param options_json  NULL, or a JSON object, as for fasten_store_connect():
 *                      {"wal": false} for SQLite, {"pool_size": n} for
 *                      PostgreSQL.
 * @param out_store     Non-null; set on success to the handle. Close it
 *                      with fasten_stream_close().
 * @param out_err       Set on failure; may be NULL.
 *
 * @return FASTEN_OK, or FASTEN_ERR_BAD_TABLE for a table name the store
 *         refuses, FASTEN_ERR_BAD_BACKEND for an unknown backend,
 *         FASTEN_ERR_NULL_ARG for a NULL or non-UTF-8 argument or an
 *         unknown stream, FASTEN_ERR_BAD_JSON for options it does not
 *         take, FASTEN_ERR_BACKEND when the database cannot be opened.
 *
 * A PostgreSQL store holds up to its pool size of connections, each opened
 * again when found closed. A read or count that loses its connection runs
 * once more on a new one.
 * An insert or purge is never run again, since it may have committed, so
 * it fails instead.
 */
FastenErrorCode fasten_stream_open(
    const char*         backend,
    const char*         connstr,
    const char*         table,
    const char*         stream,
    const char*         options_json,
    FastenStreamStore** out_store,
    char**              out_err
);

/**
 * Open an existing stream table read-only, as a health check probing a log
 * table with read-only credentials needs.
 *
 * Nothing is created or altered: no file, schema, table or index. Reads,
 * counts and searches work; fasten_stream_insert() and
 * fasten_stream_purge() fail with FASTEN_ERR_BACKEND. A missing file or
 * table is an error ("table <name> does not exist"), and so is a table
 * without the stream's columns, such as a mistyped name that matches another
 * table, or, on PostgreSQL, one the role may not read.
 *
 * SQLite: locking, hot journals and "file:<path>?immutable=1" are as for
 * fasten_store_connect_readonly(). PostgreSQL: the session is set to
 * default_transaction_read_only, and the store refuses writes itself as
 * well. The table is found along the search_path.
 *
 * A tenant_id filter on a table whose tenant upgrade has not finished
 * (fasten_stream_upgrade()) is refused.
 *
 * Arguments, ownership and result as for fasten_stream_open(), without
 * options: a missing table, or one the role may not read, is
 * FASTEN_ERR_BACKEND.
 */
FastenErrorCode fasten_stream_open_readonly(
    const char*         backend,
    const char*         connstr,
    const char*         table,
    const char*         stream,
    FastenStreamStore** out_store,
    char**              out_err
);

/**
 * Refuse new calls, wait for calls running on other threads, then free the
 * handle. Safe to call with NULL. The handle is invalid afterwards.
 */
void fasten_stream_close(FastenStreamStore* store);

/**
 * Store one row. request_id, timestamp, level, service_id, event and
 * tenant_id, and on an api table method and path, fill their columns when
 * they are strings;
 * on an api table status fills its column when it is an
 * integer, or a string of digits (optionally signed, surrounding spaces
 * ignored), that fits 32 bits. PostgreSQL text cannot hold a NUL, so there
 * a field holding one leaves its column NULL; the payload keeps it.
 *
 * @param row_json  A JSON object; anything else is FASTEN_ERR_BAD_JSON.
 */
FastenErrorCode fasten_stream_insert(
    FastenStreamStore* store,
    const char*        row_json,
    char**             out_err
);

/**
 * Up to `limit` rows matching a filter, newest first.
 *
 * @param filter_json    NULL for every row, or a JSON object with any of
 *                       "level", "request_id", "service_id", "event",
 *                       "method", "path", "tenant_id" (exact text), "status" (an
 *                       integer), "since" and "until" (timestamp text,
 *                       inclusive; a row without a timestamp compares as
 *                       ""). An empty string is no filter; any other key,
 *                       or "method", "path" or "status" on a sys table,
 *                       is FASTEN_ERR_BAD_JSON;
 *                       "tenant_id" on a table whose tenant upgrade has
 *                       not finished is
 *                       FASTEN_ERR_TENANT_UPGRADE_PENDING, its message
 *                       naming the table. On PostgreSQL a value holding a
 *                       NUL matches no row.
 * @param limit          0 for no limit.
 * @param out_rows_json  Non-null; set to a JSON array of the rows as stored.
 *                       A stored payload that is not a JSON object comes
 *                       back as {"payload": <it>}; one that is not JSON
 *                       fails the call with FASTEN_ERR_BAD_JSON.
 */
FastenErrorCode fasten_stream_query(
    FastenStreamStore* store,
    const char*        filter_json,
    uint32_t           limit,
    char**             out_rows_json,
    char**             out_err
);

/** How many rows match `filter_json`, as for fasten_stream_query(). */
FastenErrorCode fasten_stream_count(
    FastenStreamStore* store,
    const char*        filter_json,
    uint64_t*          out_count,
    char**             out_err
);

/**
 * Rows whose stored JSON holds `q`, ignoring case over all of Unicode,
 * newest first. "%", "_" and "\" in `q` match literally. A linear scan.
 * `q` ends at its first NUL; pass a term that may hold one through
 * fasten_stream_search_json().
 *
 * @param since          Non-null; rows with a timestamp at or after it (""
 *                       for all).
 * @param until          NULL or "" for no upper bound, else inclusive.
 * @param limit          0 for no limit.
 * @param out_rows_json  As for fasten_stream_query().
 */
FastenErrorCode fasten_stream_search(
    FastenStreamStore* store,
    const char*        q,
    const char*        since,
    const char*        until,
    uint32_t           limit,
    char**             out_rows_json,
    char**             out_err
);

/**
 * fasten_stream_search() with its terms as a JSON object, which can carry
 * any term: a "q" holding a NUL ("\u0000") matches no row, since a stored
 * row is JSON text, which escapes one. On PostgreSQL a "since" or "until"
 * holding one matches no row too.
 *
 * @param search_json    Non-null JSON object: "q" (absent or "" matches
 *                       every row), "since" (rows at or after
 *                       it; absent or "" for all), "until" (inclusive;
 *                       absent or "" for no bound), "limit" (absent or 0
 *                       for all). Any other key is FASTEN_ERR_BAD_JSON.
 * @param out_rows_json  As for fasten_stream_query().
 */
FastenErrorCode fasten_stream_search_json(
    FastenStreamStore* store,
    const char*        search_json,
    char**             out_rows_json,
    char**             out_err
);

/**
 * Delete rows with a timestamp before `before`, an RFC 3339 timestamp or a
 * date (midnight UTC); anything else is FASTEN_ERR_NULL_ARG. Rows without a
 * timestamp are kept. Sets `out_deleted` to how many were deleted. A purge
 * that loses its connection fails rather than run again, since its count
 * would then be the second run's.
 */
FastenErrorCode fasten_stream_purge(
    FastenStreamStore* store,
    const char*        before,
    uint64_t*          out_deleted,
    char**             out_err
);

/**
 * Upgrade a table created before tenant_id, on a connection of its own
 * (no store handle): add the column if the table lacks it, fill it from
 * each row's payload where it is NULL (a string tenant_id, as an insert
 * lifts it, in batches of rows by seq that each commit, pass after pass
 * until one fills nothing), then build its index. Blocks until done; safe
 * to run again. A missing table or SQLite file is FASTEN_ERR_BACKEND, and
 * nothing is created.
 *
 * Until it has built the index, a store refuses a tenant_id filter on the
 * table with FASTEN_ERR_BAD_JSON ("run the tenant upgrade"), since rows
 * not yet filled would be missed; a store opened before the upgrade serves
 * such reads once it is done.
 *
 * PostgreSQL: the index is built with CREATE INDEX CONCURRENTLY, after
 * dropping one a failed build left invalid; then one more fill pass fills
 * the rows an older writer stored during the build, counted in "filled".
 * Adding the column waits at most
 * 2 s for the table's lock, tried 5 times. Upgrades of one table, under any
 * of its names, run one at a time: one waits up to 60 s for another on a
 * session advisory lock, then fails naming the server pid that holds it,
 * so run it on a direct connection, not through a pooler in transaction
 * mode. A run that adds the column or builds or rebuilds the index needs
 * the table's owner; once both exist, SELECT and UPDATE suffice.
 *
 * SQLite: the index is built inside one IMMEDIATE transaction with a last
 * fill pass, which holds off writers in every process while it runs.
 *
 * @param backend, connstr, table, stream  As for fasten_stream_open(), but
 *                          nothing is created: a missing table or file is
 *                          an error, and ":memory:" fails, holding no table.
 * @param out_summary_json  Non-null; set to {"filled": n, "skipped": n,
 *                          "index_built": bool}: rows filled, rows left
 *                          without a tenant_id (not JSON or no string
 *                          tenant_id, on PostgreSQL also one holding a NUL;
 *                          rows that never named a tenant included), and
 *                          whether this call built the index. Free with
 *                          fasten_store_free_str().
 *
 * @return FASTEN_OK, or FASTEN_ERR_NULL_ARG, FASTEN_ERR_BAD_TABLE,
 *         FASTEN_ERR_BAD_BACKEND as for fasten_stream_open(), or
 *         FASTEN_ERR_BACKEND for a database error, including rows without
 *         tenant_id that keep arriving from an older writer.
 */
FastenErrorCode fasten_stream_upgrade(
    const char* backend,
    const char* connstr,
    const char* table,
    const char* stream,
    char**      out_summary_json,
    char**      out_err
);

/* Additional error codes (catalog) */

/* These values extend the FastenErrorCode enum defined above. */
#define FASTEN_ERR_INVALID_KEY     6  /**< Code key not UPPER_SNAKE_CASE.           */
#define FASTEN_ERR_ID_MISMATCH     7  /**< Meta.id disagrees with dict key.         */
#define FASTEN_ERR_DOMAIN_MISMATCH 8  /**< Meta.domain disagrees with domain arg.   */
#define FASTEN_ERR_DUPLICATE_CODE  9  /**< Code already registered.                 */
#define FASTEN_ERR_DRAINER_STOPPED 10 /**< Drainer stopping; row was not queued.    */
#define FASTEN_ERR_ROW_REJECTED    11 /**< Store refused the row; do not retry it.  */
#define FASTEN_ERR_TENANT_UPGRADE_PENDING 12 /**< Tenant-scoped read before the tenant upgrade. */

/*
 * FASTEN_ERR_ROW_REJECTED is returned only when the row can never be
 * stored: a different row under its id, an unsealed row where a sealed one
 * is required, a seq out of range, a timestamp that is not RFC 3339, an
 * origin_id that is not the id, a callback store's FASTEN_INSERT_REJECTED,
 * a row with a seq of its own at a (source_node_id, monotonic_seq) another
 * row holds, text with a NUL byte on PostgreSQL (out_err names the field),
 * or a database error the row will always meet: on PostgreSQL SQLSTATE
 * class 22 (data), 23 (constraint) or 54 (a size limit), on SQLite a
 * constraint or type mismatch. Do not retry it. A PostgreSQL error's text
 * ends with its SQLSTATE, as "(SQLSTATE 54000)".
 */

#ifdef __cplusplus
}
#endif

#endif /* FASTEN_CORE_H */
