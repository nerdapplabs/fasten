package fasten

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
)

// MaxDetailBytesDefault is the per-row detail size cap when
// FASTEN_MAX_DETAIL_BYTES is unset. At 64 KiB, 2000 ring slots stay under
// 128 MiB.
const MaxDetailBytesDefault = 64 * 1024

// maxDetailBytes reads FASTEN_MAX_DETAIL_BYTES. A missing, malformed or
// non-positive value gives the default, so there is always a cap.
func maxDetailBytes() int {
	if s := os.Getenv("FASTEN_MAX_DETAIL_BYTES"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return n
		}
	}
	return MaxDetailBytesDefault
}

// The fields a sys or api line keeps beside the truncation marker when the
// whole row is over the size cap (spec persistent-streams §1.3).
var (
	sysEnvelope = []string{"timestamp", "level", "event", "service_id", "node_id", "request_id", "logger"}
	apiEnvelope = []string{"timestamp", "method", "path", "status", "duration_ms", "request_id"}
)

// envelopeTextMax is how many characters of an envelope text value are kept.
const envelopeTextMax = 256

// redactKeepingEnvelope is redact(row), the whole row, since a secret can be
// in the event. A row over the size cap comes back as the truncation
// marker; its envelope fields are then put back beside it, each redacted on
// its own, so the line still says when, where and what. Only a scalar
// value is put back (text cut to envelopeTextMax characters), and an event
// over the cap on its own becomes "<truncated>".
func redactKeepingEnvelope(redact func(map[string]any) map[string]any, row map[string]any, envelope []string) map[string]any {
	out := redact(row)
	if t, _ := out["_truncated"].(bool); !t {
		return out
	}
	head := make(map[string]any, len(envelope)+len(out))
	for _, k := range envelope {
		v, ok := row[k]
		if !ok {
			continue
		}
		r := redact(map[string]any{k: v})
		if t, _ := r["_truncated"].(bool); !t {
			if rv, ok := r[k]; ok {
				switch x := rv.(type) {
				case string:
					if rs := []rune(x); len(rs) > envelopeTextMax {
						x = string(rs[:envelopeTextMax])
					}
					head[k] = x
					continue
				case nil, bool, json.Number, float64, float32, int, int8, int16, int32, int64,
					uint, uint8, uint16, uint32, uint64:
					head[k] = x
					continue
				}
			}
		}
		if k == "event" {
			head[k] = "<truncated>"
		}
	}
	for k, v := range out {
		head[k] = v
	}
	return head
}

// redactDetail returns a redacted copy of d using fasten-core and this
// Engine's extra keys and replacement.
//
// Input over the byte cap (FASTEN_MAX_DETAIL_BYTES) is replaced with a
// truncation marker before the core call, and a core failure (e.g.
// serde_json's 128-depth limit) gives an unredactable marker. Neither path
// returns the original map.
func (e *Engine) redactDetail(d map[string]any) map[string]any {
	return e.redact(d, false)
}

// redactAuditDetail is redactDetail for an audit row's detail. Numbers come
// back as json.Number, so the row is sealed and stored with the digits the
// caller passed: a float64 would round an integer above 2^53. A detail
// nested deeper than its row holds gives the unredactable marker.
func (e *Engine) redactAuditDetail(d map[string]any) map[string]any {
	return e.redact(d, true)
}

func (e *Engine) redact(d map[string]any, audit bool) map[string]any {
	if d == nil {
		return nil
	}
	b, err := json.Marshal(d)
	if err != nil {
		return unredactableMarker()
	}
	maxBytes := maxDetailBytes()
	if len(b) > maxBytes {
		return truncatedMarker(len(b), maxBytes)
	}
	e.redactMu.RLock()
	extra := e.redactExtraKeysJSON
	repl := e.redactReplacement
	numbers := e.redactNumbers
	e.redactMu.RUnlock()

	var out string
	if numbers || audit {
		out, err = coreRedactJSONOpts(string(b), extra, repl, numbers, audit)
	} else if extra != "" || repl != "" {
		out, err = coreRedactJSONFull(string(b), extra, repl)
	} else {
		out, err = coreRedactJSON(string(b))
	}
	if err != nil {
		return unredactableMarker()
	}
	var result map[string]any
	if audit {
		result, err = decodeDetail([]byte(out))
	} else {
		err = json.Unmarshal([]byte(out), &result)
	}
	if err != nil {
		return unredactableMarker()
	}
	return result
}

// truncatedMarker replaces an oversize payload. It never includes the
// original bytes.
func truncatedMarker(size, maxBytes int) map[string]any {
	return map[string]any{
		"_truncated":        true,
		"_truncated_bytes":  size,
		"_max_detail_bytes": maxBytes,
		"_summary":          fmt.Sprintf("<truncated %d bytes; cap %d>", size, maxBytes),
	}
}

// unredactableMarker replaces a payload that couldn't be redacted (deep
// nesting, invalid UTF-8, marshal failure). It never includes the original.
func unredactableMarker() map[string]any {
	return map[string]any{
		"_redact_failed": true,
		"_summary":       "<unredactable>",
	}
}

// RedactDetail redacts d with the Default engine's settings.
func RedactDetail(d map[string]any) map[string]any {
	return Default.redactDetail(d)
}
