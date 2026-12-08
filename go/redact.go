package fasten

import (
	"bytes"
	"encoding/json"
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

// redactDetail returns a redacted copy of d through fasten_redact_opts with
// this Engine's extra keys, replacement and number rule. An audit row's
// detail is redacted by fasten_row_build instead (Engine.buildRow).
//
// Input over the byte cap (FASTEN_MAX_DETAIL_BYTES) comes back as core's
// truncation marker, and input core cannot redact (e.g. nested past its
// limit) as its unredactable marker. Neither path returns the original map.
func (e *Engine) redactDetail(d map[string]any) map[string]any {
	if d == nil {
		return nil
	}
	b, err := encodeJSON(d)
	if err != nil {
		return unredactableMarker()
	}
	opts, err := json.Marshal(e.redactOptions(false))
	if err != nil {
		return unredactableMarker()
	}
	out, err := coreRedactOpts(string(b), string(opts))
	if err != nil {
		return unredactableMarker()
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		return unredactableMarker()
	}
	return result
}

// redactOptions is this Engine's fasten_redact_opts options object.
func (e *Engine) redactOptions(detail bool) map[string]any {
	e.redactMu.RLock()
	defer e.redactMu.RUnlock()
	opts := map[string]any{
		"replacement":         e.redactReplacement,
		"check_numbers":       e.redactNumbers,
		"max_bytes":           maxDetailBytes(),
		"unredactable_marker": true,
		"detail":              detail,
	}
	if e.redactExtraKeysJSON != "" {
		opts["extra_keys"] = json.RawMessage(e.redactExtraKeysJSON)
	}
	return opts
}

// encodeJSON is json.Marshal without HTML escaping, so the bytes the size
// cap counts are the ones every SDK counts: '<' is one byte, not "\u003c".
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// unredactableMarker is fasten-core's unredactable marker, for a value
// core never sees because Go cannot encode it (a NaN, a channel, a map
// with keys JSON has no form for).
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
