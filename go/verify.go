package fasten

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// currentCanonicalFormID is stamped on every row this SDK seals. It must
// match Python's CURRENT_CANONICAL_FORM_ID.
//
// Form "1": SHA-256 of the canonical JSON of pyCanonicalRowMap (without
// "hash", with canonical_form_id), matching Python's form "1" hash:
// AuditRow.to_dict() with timestamps in isoformat (+00:00) form, through
// json.dumps(sort_keys=True, separators=(',',':'), default=str).
//
// Form "2" (spec §1.4): detail_commitment replaces detail in the hashed set,
// so detail can be removed for retention without changing the hash. Old
// rows keep verifying under form "1" and are never re-sealed. VerifyChain
// picks the form per row and rejects an unknown id.
const currentCanonicalFormID = "2"

// legacyCanonicalFormID is the form of a row without canonical_form_id: it
// predates the field, so it is form "1".
const legacyCanonicalFormID = "1"

// hashFnByForm maps a canonical_form_id to its row hash function, which takes
// the canonical JSON encoder (canonicalJSON, or an older Go encoding when
// rowBreak retries). A new form is added here and stamped in Seal.
var hashFnByForm = map[string]func(Row, func(any) []byte) string{
	"1": rowHashForm1With,
	"2": rowHashForm2With,
}

// Seal returns a copy of row sealed into the chain: it stamps the current
// CanonicalFormID, sets PrevHash, sets the detail salt and commitment, and
// computes Hash. Emit seals through this.
func Seal(prevHash string, row Row) Row {
	row.CanonicalFormID = currentCanonicalFormID
	row.PrevHash = prevHash
	// A replicated row arrives with its own salt; keep it.
	if row.DetailSalt == "" {
		row.DetailSalt = newDetailSalt()
	}
	row.DetailCommitment = detailCommitment(row.DetailSalt, row.Detail)
	row.Hash = hashFnByForm[currentCanonicalFormID](row, canonicalJSON)
	return row
}

// newDetailSalt returns 32 random bytes, hex-encoded, like Python's
// secrets.token_hex(32).
func newDetailSalt() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is not recoverable: a predictable salt makes the
		// commitment guessable, which is the one thing it exists to prevent.
		panic("fasten: crypto/rand unavailable, cannot mint a detail salt: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// VerifyResult is the outcome of VerifyChain.
//
// OK is true when every hash-bearing row's recomputed hash matches its stored
// hash AND each row's PrevHash matches the preceding row's Hash. FirstBreakAt
// is the MonotonicSeq of the first row that fails either check (0 when OK).
type VerifyResult struct {
	OK           bool   `json:"ok"`
	TotalRows    int    `json:"total_rows"`
	FirstBreakAt int64  `json:"first_break_at"`
	Reason       string `json:"reason"`
}

// VerifyChain checks the hash chain over rows and reports whether it is
// intact. Row hashes match Python's, so chains sealed by either SDK verify
// here. The hashed form and rendering rules are specified in
// ../spec/chain-replication.md.
//
//   - Rows are sorted by MonotonicSeq and walked per SourceNodeID, one copy
//     per id. A sealed copy wins over an unsealed one; two sealed copies
//     must have the same hash, and each must check out.
//   - Rows with an empty Hash (written before hash-chain support, or in
//     stdout-only mode) are skipped below their node's first sealed seq; one
//     at or above it breaks the chain.
//   - For each hash-bearing row the canonical row hash is recomputed and
//     compared to the stored Hash.
//   - Each row's PrevHash is compared to the preceding row's Hash on its
//     node, or to "genesis" when that row is unsealed and directly precedes it.
//   - With several nodes, FirstBreakAt is the lowest seq at which any breaks.
//   - On the first mismatch the walk stops and returns OK=false with
//     FirstBreakAt set to that row's MonotonicSeq.
//
// Tail truncation and a re-seal from genesis are detected only against
// checkpoints; see VerifyChainWithCheckpoints.
func VerifyChain(rows []Row) VerifyResult {
	return VerifyChainWithCheckpoints(rows, nil, CheckpointOptions{})
}

// CheckpointOptions configures VerifyChainWithCheckpoints.
type CheckpointOptions struct {
	// Partial marks rows as a page, one node or a sample rather than the
	// whole chain: a checkpoint below a node's oldest row or above its newest,
	// or for a node with no rows, is then skipped. Only a whole-chain verify
	// detects a cut-off tail.
	Partial bool
}

// VerifyChainWithCheckpoints is VerifyChain, with rows also checked against
// checkpoints published earlier outside the store (spec §9). Each
// checkpoint within a node's rows must match the row at its seq. Unless
// opts.Partial is set, rows are taken as the whole chain: every
// checkpointed node must have rows, and no checkpoint may be below its
// node's oldest row or above its newest. Rows after a node's newest checkpoint are not covered
// by it. Under retention, pass only the checkpoints taken since the latest
// purge (CheckpointsSince): an older one below the purged rows fails.
// FirstBreakAt is the lowest seq of any break.
func VerifyChainWithCheckpoints(rows []Row, checkpoints []Checkpoint, opts CheckpointOptions) VerifyResult {
	total := len(rows)
	if total == 0 && (opts.Partial || len(checkpoints) == 0) {
		return VerifyResult{OK: true, TotalRows: 0}
	}

	// A re-delivered row is checked once (spec §4). A sealed copy replaces an
	// unsealed one, since a stdout capture has the phase-1 line first. A
	// second sealed copy must be the same row: the same hash, and a hash that
	// checks out. Python does the same.
	sorted := make([]Row, 0, total)
	kept := map[string]int{} // node + id -> index in sorted
	var dup *VerifyResult
	for _, row := range rows {
		key := row.SourceNodeID + "\x00" + row.ID
		i, seen := kept[key]
		switch {
		case !seen:
			kept[key] = len(sorted)
			sorted = append(sorted, row)
		case sorted[i].Hash == "" && row.Hash != "":
			sorted[i] = row
		case sorted[i].Hash != "" && row.Hash != "":
			reason := ""
			if row.Hash != sorted[i].Hash {
				reason = fmt.Sprintf("row %s: two sealed copies with different hashes", row.ID)
			} else {
				reason = rowBreak(row)
			}
			seq := min(row.MonotonicSeq, sorted[i].MonotonicSeq)
			if reason != "" && (dup == nil || seq < dup.FirstBreakAt) {
				dup = &VerifyResult{OK: false, TotalRows: total, FirstBreakAt: seq, Reason: reason}
			}
		}
	}
	res := walkChains(sorted, total)
	if dup != nil && (res.OK || dup.FirstBreakAt < res.FirstBreakAt) {
		res = *dup
	}
	if cp := checkpointBreak(sorted, checkpoints, opts.Partial); cp != nil && (res.OK || cp.FirstBreakAt < res.FirstBreakAt) {
		res = VerifyResult{OK: false, TotalRows: total, FirstBreakAt: cp.FirstBreakAt, Reason: cp.Reason}
	}
	return res
}

// walkChains checks each node's chain in rows, one copy per row id.
func walkChains(sorted []Row, total int) VerifyResult {
	broke := func(row Row, reason string) VerifyResult {
		return VerifyResult{OK: false, TotalRows: total, FirstBreakAt: row.MonotonicSeq, Reason: reason}
	}
	// By seq, then node: the first break found is the lowest seq on any node,
	// as in Python, so both report the same FirstBreakAt.
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].MonotonicSeq != sorted[j].MonotonicSeq {
			return sorted[i].MonotonicSeq < sorted[j].MonotonicSeq
		}
		return sorted[i].SourceNodeID < sorted[j].SourceNodeID
	})

	// Chains are per node (spec §2). An unsealed row is skipped only below its
	// node's first sealed seq: a conformant store never writes one at or above
	// it. Only the node's first sealed row may skip the prev_hash check: it
	// links to "genesis" when the unsealed row before it is at seq-1, and
	// starts the window when a purged head left a gap there.
	firstSealed := map[string]int64{}
	for _, row := range sorted {
		if _, seen := firstSealed[row.SourceNodeID]; row.Hash != "" && !seen {
			firstSealed[row.SourceNodeID] = row.MonotonicSeq
		}
	}
	last := map[string]Row{}
	seenSeq := map[string]string{} // node + seq of a sealed row -> its id
	for _, row := range sorted {
		prev, hasPrev := last[row.SourceNodeID]
		last[row.SourceNodeID] = row
		if row.Hash == "" {
			if first, ok := firstSealed[row.SourceNodeID]; ok && row.MonotonicSeq >= first {
				return broke(row, fmt.Sprintf("row %s: no hash after the node's chain started", row.ID))
			}
			continue // written before chaining, or stdout-only
		}
		// MonotonicSeq is unique within a node, so a duplicate means two
		// allocators raced — a non-conformant in-memory counter (spec §2.1).
		seqKey := row.SourceNodeID + "\x00" + strconv.FormatInt(row.MonotonicSeq, 10)
		if other, dup := seenSeq[seqKey]; dup && other != row.ID {
			return broke(row, fmt.Sprintf(
				"duplicate monotonic_seq %d on node '%s': rows %s and %s. Two engines allocated independently (spec §2.1).",
				row.MonotonicSeq, row.SourceNodeID, other, row.ID))
		}
		seenSeq[seqKey] = row.ID
		if reason := rowBreak(row); reason != "" {
			return broke(row, reason)
		}
		if hasPrev {
			if prev.Hash != "" && row.PrevHash != prev.Hash {
				return broke(row, fmt.Sprintf("row %s: prev_hash does not match preceding row %s", row.ID, prev.ID))
			}
			if prev.Hash == "" && prev.MonotonicSeq == row.MonotonicSeq-1 && row.PrevHash != "genesis" {
				return broke(row, fmt.Sprintf("row %s: first sealed row does not link to genesis", row.ID))
			}
		}
	}
	return VerifyResult{OK: true, TotalRows: total}
}

// rowBreak checks a sealed row on its own: its form, its detail commitment
// and its hash. It returns why the row fails, or "" if it checks out.
func rowBreak(row Row) string {
	formID := row.CanonicalFormID
	if formID == "" {
		// A row without the field predates it, so it is form "1".
		formID = legacyCanonicalFormID
	}
	if _, ok := hashFnByForm[formID]; !ok {
		return fmt.Sprintf("row %s: unknown canonical_form_id %q", row.ID, formID)
	}
	// Rows older Go releases sealed match only with their encoding: numbers
	// as encoding/json writes them, and before that DEL (0x7f) raw too. Each
	// check below is retried that way on a miss. Looking for DEL costs an
	// encode, so only a miss pays.
	delChecked, del := false, false
	matches := func(check func(canon func(any) []byte) bool) bool {
		if check(canonicalJSON) || check(canonicalJSONGoNumbers) {
			return true
		}
		if !delChecked {
			delChecked, del = true, hasDEL(row)
		}
		return del && check(canonicalJSONRawDEL)
	}
	// Form "2" hashes detail_commitment, NOT detail. The hash therefore
	// does not protect detail on its own: a rewritten detail with the
	// commitment left as it was still matches. Whenever detail is present the
	// commitment MUST be recomputable and must match — and a missing salt
	// is a break, not a skip, or clearing it would disable the check.
	// Redaction clears detail AND salt together (spec §7.1), so a
	// legitimately redacted row never reaches here.
	if formID == "2" && row.Detail != nil {
		if row.DetailSalt == "" {
			return fmt.Sprintf(
				"row %s: detail present but detail_salt is missing — commitment cannot be verified",
				row.ID)
		}
		if !matches(func(canon func(any) []byte) bool {
			return detailCommitmentWith(row.DetailSalt, row.Detail, canon) == row.DetailCommitment
		}) {
			return fmt.Sprintf("row %s: detail does not match its commitment", row.ID)
		}
	}
	if !matches(func(canon func(any) []byte) bool {
		return hashMatches(row, formID, canon)
	}) {
		return fmt.Sprintf("row %s: hash mismatch", row.ID)
	}
	return ""
}

// hashMatches reports whether row.Hash is the row's hash under canon, its
// form's own or one of the fallbacks below.
func hashMatches(row Row, formID string, canon func(any) []byte) bool {
	if hashFnByForm[formID](row, canon) == row.Hash {
		return true
	}
	// Pre-conformance Python hashed the wire timestamp verbatim
	// (always-"Z") while the spec and Go use "+00:00" — the
	// divergence in #91. Those rows exist in deployments and are not
	// tampered; without this they verify in Python (which has the
	// same fallback) and fail here, which reads as tampering.
	// Delete with form "1".
	if formID == "1" && rowHashForm1LegacyZ(row, canon) == row.Hash {
		return true
	}
	// Sealed with shipped_at already set, before §1.1 hashed it as
	// null. Such a row matches only over its exact stored value.
	return row.ShippedAt != nil && slices.Contains(rowHashesOverShippedAt(row, formID, canon), row.Hash)
}

// rowHashPyCompat reproduces the Python SDK's former _row_hash, now kept in
// python/tests/_chain_oracle.py, byte-for-byte:
// SHA-256 of the canonical JSON of the row dict with the "hash" field excluded.
//
// The canonical form matches Python's
//
//	json.dumps(d, sort_keys=True, separators=(',',':'), default=str)
//
// over AuditRow.to_dict(), which means:
//   - the exact Python field set (no pii_in_detail, which the Go Row
//     carries but the Python AuditRow does not),
//   - sorted keys (top level and nested), compact separators,
//   - None -> null for tenant_id; shipped_at always null (spec §1.1),
//   - timestamp as a Python datetime.isoformat() string,
//   - non-ASCII escaped as \uXXXX (Python json.dumps ensure_ascii=True),
//   - <, >, & left literal (Python does not HTML-escape).
func rowHashPyCompat(row Row) string {
	return rowHashForm1With(row, canonicalJSON)
}

func rowHashForm1With(row Row, canon func(any) []byte) string {
	sum := sha256.Sum256(canon(pyCanonicalRowMap(row)))
	return hex.EncodeToString(sum[:])
}

// detailCommitment is the salted commitment to detail (spec §1.4):
// sha256(salt || canonical_json(detail)). Must match
// python/tests/_chain_oracle.py::detail_commitment byte for byte.
//
// The salt is what makes the commitment hiding. An unsalted digest of a
// low-entropy value is a dictionary attack away from the original, so
// redaction drops the salt along with the payload.
func detailCommitment(salt string, detail map[string]any) string {
	return detailCommitmentWith(salt, detail, canonicalJSON)
}

func detailCommitmentWith(salt string, detail map[string]any, canon func(any) []byte) string {
	if detail == nil {
		detail = map[string]any{}
	}
	sum := sha256.Sum256(append([]byte(salt), canon(detail)...))
	return hex.EncodeToString(sum[:])
}

// rowHashForm1LegacyZ is form "1" as pre-conformance Python actually sealed
// it: the always-"Z" wire timestamp hashed verbatim, instead of the spec §1.2
// "+00:00" variable-width rendering. Mirrors Python's
// _row_hash_form_1_legacy_z. Verification fallback only — never used to seal.
func rowHashForm1LegacyZ(row Row, canon func(any) []byte) string {
	d := pyCanonicalRowMap(row)
	delete(d, "hash")
	d["timestamp"] = canonicalTS(row.Timestamp)
	sum := sha256.Sum256(canon(d))
	return hex.EncodeToString(sum[:])
}

// rowHashForm2 hashes form "2" (spec §1.4): form "1"'s fields with detail
// replaced by detail_commitment, and timestamps in the same canonical form
// as on the wire (form "1" used a separate "+00:00" rendering).
func rowHashForm2(row Row) string {
	return rowHashForm2With(row, canonicalJSON)
}

func rowHashForm2With(row Row, canon func(any) []byte) string {
	d := pyCanonicalRowMap(row)
	delete(d, "detail")
	d["detail_commitment"] = row.DetailCommitment
	d["timestamp"] = canonicalTS(row.Timestamp)
	sum := sha256.Sum256(canon(d))
	return hex.EncodeToString(sum[:])
}

// rowHashesOverShippedAt mirrors Python _row_hashes_over_shipped_at: the hashes
// of a row sealed with ShippedAt already set, as every form hashed it before
// §1.1 nulled it, the stored value rendered like the timestamp next to it.
// Emit never sealed such rows; a caller passing ShippedAt to Seal or
// AllocateAndInsertOriginated did. Verification fallback only.
func rowHashesOverShippedAt(row Row, formID string, canon func(any) []byte) []string {
	hash := func(d map[string]any) string {
		sum := sha256.Sum256(canon(d))
		return hex.EncodeToString(sum[:])
	}
	switch formID {
	case "1":
		d := pyCanonicalRowMap(row)
		d["shipped_at"] = pyISOFormat(*row.ShippedAt)
		form1 := hash(d)
		// The legacy-"Z" spelling (#91): both fields verbatim.
		d["timestamp"] = canonicalTS(row.Timestamp)
		d["shipped_at"] = canonicalTS(*row.ShippedAt)
		return []string{form1, hash(d)}
	case "2":
		d := pyCanonicalRowMap(row)
		delete(d, "detail")
		d["detail_commitment"] = row.DetailCommitment
		d["timestamp"] = canonicalTS(row.Timestamp)
		d["shipped_at"] = canonicalTS(*row.ShippedAt)
		return []string{hash(d)}
	}
	return nil
}

// pyCanonicalRowMap builds the map with the same keys and value encodings as
// Python's AuditRow.to_dict(), without "hash" (and without pii_in_detail,
// which Python's dict doesn't have), and with shipped_at set to nil (spec §1.1).
func pyCanonicalRowMap(row Row) map[string]any {
	var tenant any
	if row.TenantID != nil {
		tenant = *row.TenantID
	}
	wire := row.WireVersion
	if wire == "" {
		wire = "1"
	}
	detail := row.Detail
	if detail == nil {
		detail = map[string]any{}
	}
	formID := row.CanonicalFormID
	if formID == "" {
		formID = legacyCanonicalFormID // see VerifyChain
	}
	return map[string]any{
		"canonical_form_id": formID,
		"id":                row.ID,
		"origin_id":         row.OriginID,
		"monotonic_seq":     row.MonotonicSeq,
		"timestamp":         pyISOFormat(row.Timestamp),
		"code":              string(row.Code),
		"action":            row.Action,
		"severity":          string(row.Severity),
		"service_id":        row.ServiceID,
		"source_node_id":    row.SourceNodeID,
		"tenant_id":         tenant,
		"actor":             row.Actor,
		"actor_kind":        row.ActorKind,
		"target":            row.Target,
		"category":          row.Category,
		"domain":            string(row.Domain),
		"method":            row.Method,
		"request_id":        row.RequestID,
		"detail":            detail,
		"wire_version":      wire,
		// MarkShipped sets this after sealing, so it is hashed as null (spec §1.1).
		"shipped_at": nil,
		"prev_hash":  row.PrevHash,
	}
}

// pyISOFormat formats t as Python's datetime.isoformat() does for a UTC
// datetime:
//   - the offset is rendered as "+00:00" (not "Z"),
//   - the fractional part is omitted entirely when microseconds == 0,
//   - otherwise it is exactly six digits (microseconds, trailing zeros kept),
//   - nanosecond precision is truncated to microseconds (Python has none).
func pyISOFormat(t time.Time) string {
	u := t.UTC()
	base := u.Format("2006-01-02T15:04:05")
	micros := u.Nanosecond() / 1000
	if micros != 0 {
		base += "." + fmt.Sprintf("%06d", micros)
	}
	return base + "+00:00"
}

// canonicalJSON renders v the way Python's
// json.dumps(v, sort_keys=True, separators=(',',':'), default=str, ensure_ascii=True)
// would: sorted keys, compact separators, HTML left literal, non-ASCII escaped,
// numbers as CPython renders them (spec §1.3).
//
// encoding/json already sorts map keys and is compact, so this turns off HTML
// escaping, escapes DEL (0x7f) and non-ASCII runes as \uXXXX (encoding/json
// writes those bytes only inside strings, so that is safe), and rewrites
// number tokens with pyNumbers.
func canonicalJSON(v any) []byte {
	return pyNumbers(asciiEscape(encodeJSON(v), true))
}

// canonicalJSONGoNumbers is canonicalJSON with numbers as encoding/json
// writes them, as Go sealed before it matched CPython's number rendering
// (0.00005, 1e-7 and -0 rather than 5e-05, 1e-07 and 0). Verification
// fallback only, never used to seal.
func canonicalJSONGoNumbers(v any) []byte {
	return asciiEscape(encodeJSON(v), true)
}

// canonicalJSONRawDEL is canonicalJSONGoNumbers with DEL left raw, as Go
// wrote it before it escaped DEL (which was also before it matched CPython's
// numbers). Verification fallback only, never used to seal.
func canonicalJSONRawDEL(v any) []byte {
	return asciiEscape(encodeJSON(v), false)
}

func encodeJSON(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	// The maps built here always encode, so the error is ignored.
	_ = enc.Encode(v)
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// hasDEL reports whether any string the row hashes holds DEL.
func hasDEL(row Row) bool {
	return bytes.IndexByte(encodeJSON(pyCanonicalRowMap(row)), 0x7f) >= 0
}

// asciiEscape replaces every non-ASCII rune in the JSON bytes with its \uXXXX
// (or surrogate-pair) escape, and DEL too when escapeDEL is set, matching
// Python json.dumps ensure_ascii=True.
func asciiEscape(b []byte, escapeDEL bool) []byte {
	if plainASCII(b, escapeDEL) {
		return b
	}
	var sb strings.Builder
	for i := 0; i < len(b); {
		c := b[i]
		if c == 0x7f && escapeDEL {
			sb.WriteString(`\u007f`)
			i++
			continue
		}
		if c < utf8.RuneSelf {
			sb.WriteByte(c)
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			// Invalid UTF-8: copy the byte as is.
			sb.WriteByte(c)
			i++
			continue
		}
		if r > 0xFFFF {
			// UTF-16 surrogate pair, as Python writes it.
			r -= 0x10000
			hi := 0xD800 + (r >> 10)
			lo := 0xDC00 + (r & 0x3FF)
			sb.WriteString(`\u` + strconv.FormatInt(int64(hi), 16))
			sb.WriteString(`\u` + strconv.FormatInt(int64(lo), 16))
		} else {
			sb.WriteString(`\u` + padHex(r))
		}
		i += size
	}
	return []byte(sb.String())
}

// plainASCII reports whether b has no byte that asciiEscape rewrites.
func plainASCII(b []byte, escapeDEL bool) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf || (c == 0x7f && escapeDEL) {
			return false
		}
	}
	return true
}

// padHex returns the lowercase 4-digit hex of r, matching Python's \uXXXX form.
func padHex(r rune) string {
	h := strconv.FormatInt(int64(r), 16)
	for len(h) < 4 {
		h = "0" + h
	}
	return h
}
