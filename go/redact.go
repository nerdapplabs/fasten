package fasten

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"sync"
	"unicode/utf8"
)

// MaxDetailBytesDefault is the per-row detail size cap fasten-core applies
// when its environment variable is unset or malformed.
const MaxDetailBytesDefault = 64 * 1024

// redactConfig holds the fasten_redact_opts options fasten-core resolved
// for one Engine's settings, one per kind of value redacted.
type redactConfig struct {
	plain  string // a detail map (RedactDetail)
	detail string // an audit row's detail (fasten_row_build)
	sys    string // a sys line, which keeps its envelope over the size cap
	api    string // an api line, likewise
}

// resolveRedaction has fasten-core resolve the redaction settings: the
// explicit ones given, else the redaction environment, with the size cap
// read at each redaction.
func resolveRedaction(extraKeys []string, replacement string, numbers *bool) (*redactConfig, error) {
	base := map[string]any{}
	if len(extraKeys) > 0 {
		base["extra_keys"] = extraKeys
	}
	if replacement != "" {
		// A Go string that is not UTF-8 has no JSON form; as in the other
		// SDKs it means the default replacement, which "" asks for.
		if !utf8.ValidString(replacement) {
			replacement = ""
		}
		base["replacement"] = replacement
	}
	if numbers != nil {
		base["check_numbers"] = *numbers
	}
	var c redactConfig
	for _, k := range []struct {
		dst   *string
		extra map[string]any
	}{
		{&c.plain, nil},
		{&c.detail, map[string]any{"detail": true}},
		{&c.sys, map[string]any{"envelope": "sys"}},
		{&c.api, map[string]any{"envelope": "api"}},
	} {
		o := maps.Clone(base)
		maps.Copy(o, k.extra)
		b, err := json.Marshal(o)
		if err != nil {
			return nil, fmt.Errorf("fasten: redaction settings: %w", err)
		}
		if *k.dst, err = coreRedactConfig(string(b)); err != nil {
			return nil, fmt.Errorf("fasten: redaction settings: %s", strings.TrimPrefix(err.Error(), "fasten: "))
		}
	}
	return &c, nil
}

// redaction is this Engine's resolved settings. Before Init they are the
// defaults over the environment, resolved at each call; an environment
// core refuses, which Init would refuse too, leaves core's own defaults.
func (e *Engine) redaction() *redactConfig {
	if c := e.redact.Load(); c != nil {
		return c
	}
	if c, err := resolveRedaction(nil, "", nil); err == nil {
		return c
	}
	const marker = `{"unredactable_marker":true}`
	return &redactConfig{plain: marker, detail: `{"unredactable_marker":true,"detail":true}`, sys: marker, api: marker}
}

// redactDetail returns a redacted copy of d through fasten_redact_opts with
// this Engine's settings. An audit row's detail is redacted by
// fasten_row_build instead (Engine.buildRow).
//
// Input over the size cap comes back as core's truncation marker, and
// input core cannot redact (e.g. nested past its limit) as its
// unredactable marker. Neither path returns the original map.
func (e *Engine) redactDetail(d map[string]any) map[string]any {
	if d == nil {
		return nil
	}
	return redactWith(d, e.redaction().plain)
}

// redactLine redacts a whole sys or api line, kind "sys" or "api", since a
// secret can be in any field. Over the size cap core keeps the line's
// envelope beside the truncation marker (spec persistent-streams §1.3).
func (e *Engine) redactLine(row map[string]any, kind string) map[string]any {
	c := e.redaction()
	if kind == "api" {
		return redactWith(row, c.api)
	}
	return redactWith(row, c.sys)
}

func redactWith(m map[string]any, opts string) map[string]any {
	b, err := encodeJSON(m)
	if err != nil {
		return unredactableMarker()
	}
	out, err := coreRedactOpts(string(b), opts)
	if err != nil {
		return unredactableMarker()
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		return unredactableMarker()
	}
	return result
}

// encodeJSON is json.Marshal without HTML escaping, so the bytes the size
// cap counts are the ones every SDK counts: '<' is one byte, not "<".
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

var unredactableJSON = sync.OnceValue(func() string {
	s, _ := coreRedactMarker("unredactable")
	return s
})

// unredactableMarker is fasten-core's unredactable marker, for a value
// core never sees because Go cannot encode it (a NaN, a channel, a map
// with keys JSON has no form for).
func unredactableMarker() map[string]any {
	var m map[string]any
	_ = json.Unmarshal([]byte(unredactableJSON()), &m)
	return m
}

// RedactDetail redacts d with the Default engine's settings.
func RedactDetail(d map[string]any) map[string]any {
	return Default.redactDetail(d)
}
