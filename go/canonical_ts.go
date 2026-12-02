package fasten

import (
	"errors"
	"fmt"
	"time"
)

// canonicalTSLayout is the one timestamp form fasten writes (spec §4.3):
// UTC, six fractional digits, Z suffix, e.g. 2026-08-21T10:00:00.500000Z.
// The fixed width keeps timestamps sortable as strings; RFC3339Nano drops
// trailing zeros and breaks that. Six digits is the resolution of Postgres
// and Python.
const canonicalTSLayout = "2006-01-02T15:04:05.000000Z"

// canonicalTS formats t in UTC.
func canonicalTS(t time.Time) string {
	return t.UTC().Format(canonicalTSLayout)
}

// canonicalNow is canonicalTS(time.Now()).
func canonicalNow() string {
	return canonicalTS(time.Now())
}

// errTimestampOutOfRange: a time whose year is outside 1 to 9999 has no
// canonical text form. Year 10000 formats with five digits, which no SDK
// can parse back, and year 0 is not one Python can read, so one bad clock
// would leave a text column that no read can get past.
var errTimestampOutOfRange = errors.New("timestamp year outside 1 to 9999")

// textTS is canonicalTS(t) for a text column, or an error wrapping
// errTimestampOutOfRange for a year that has no canonical form.
func textTS(t time.Time) (string, error) {
	if y := t.UTC().Year(); y < 1 || y > 9999 {
		return "", fmt.Errorf("fasten: %w: %s", errTimestampOutOfRange, t.UTC().Format(time.RFC3339Nano))
	}
	return canonicalTS(t), nil
}

// parseCanonicalTS parses a timestamp in the canonical form and rejects
// any other form.
func parseCanonicalTS(s string) (time.Time, error) {
	t, err := time.Parse(canonicalTSLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("not the canonical timestamp form: %q: %w", s, err)
	}
	return t, nil
}
