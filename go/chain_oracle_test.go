package fasten

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The hashing older Go releases sealed with, kept to build rows in those
// encodings so the tests can check that fasten-core still verifies them.
// Nothing outside the tests seals this way.

// oldGoJSON is the canonical JSON older Go releases hashed: encoding/json's
// output with HTML literal, non-ASCII escaped as \uXXXX, numbers as
// encoding/json writes them, and DEL escaped when escapeDEL is set (before
// that, Go left it raw).
func oldGoJSON(escapeDEL bool) func(any) []byte {
	return func(v any) []byte {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		var sb strings.Builder
		for _, r := range strings.TrimRight(buf.String(), "\n") {
			switch {
			case r == 0x7f && escapeDEL:
				sb.WriteString(`\u007f`)
			case r < utf8.RuneSelf:
				sb.WriteRune(r)
			case r > 0xFFFF:
				r -= 0x10000
				fmt.Fprintf(&sb, `\u%04x\u%04x`, 0xD800+(r>>10), 0xDC00+(r&0x3FF))
			default:
				fmt.Fprintf(&sb, `\u%04x`, r)
			}
		}
		return []byte(sb.String())
	}
}

var (
	goNumbersJSON = oldGoJSON(true)
	rawDELJSON    = oldGoJSON(false)
)

func oracleRowMap(row Row) map[string]any {
	var tenant any
	if row.TenantID != nil {
		tenant = *row.TenantID
	}
	detail := row.Detail
	if detail == nil {
		detail = map[string]any{}
	}
	u := row.Timestamp.UTC()
	iso := u.Format("2006-01-02T15:04:05")
	if micros := u.Nanosecond() / 1000; micros != 0 {
		iso += "." + strconv.Itoa(1000000 + micros)[1:]
	}
	return map[string]any{
		"canonical_form_id": row.CanonicalFormID, "id": row.ID, "origin_id": row.OriginID,
		"monotonic_seq": row.MonotonicSeq, "timestamp": iso + "+00:00",
		"code": string(row.Code), "action": row.Action, "severity": string(row.Severity),
		"service_id": row.ServiceID, "source_node_id": row.SourceNodeID, "tenant_id": tenant,
		"actor": row.Actor, "actor_kind": row.ActorKind, "target": row.Target,
		"category": row.Category, "domain": string(row.Domain), "method": row.Method,
		"request_id": row.RequestID, "detail": detail, "wire_version": row.WireVersion,
		"shipped_at": nil, "prev_hash": row.PrevHash,
	}
}

func oracleSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// oracleRowHash is the row's form "1" or "2" hash under canon.
func oracleRowHash(row Row, canon func(any) []byte) string {
	d := oracleRowMap(row)
	if row.CanonicalFormID == "2" {
		delete(d, "detail")
		d["detail_commitment"] = row.DetailCommitment
		d["timestamp"] = canonicalTS(row.Timestamp)
	}
	return oracleSum(canon(d))
}

func oracleCommitment(salt string, detail map[string]any, canon func(any) []byte) string {
	if detail == nil {
		detail = map[string]any{}
	}
	return oracleSum(append([]byte(salt), canon(detail)...))
}
