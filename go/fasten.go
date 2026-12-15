// Package fasten is an audit and correlation SDK for Go services.
//
// It has three streams (syslog, api log, audit) and carries one request_id
// through all of them via context.
//
// Usage:
//
//	fasten.Register("my-domain", map[fasten.Code]fasten.Meta{
//	    "MY_CODE": {Action: "created", Severity: fasten.SevInfo, ...},
//	})
//	fasten.Init(fasten.Config{ServiceID: "my-svc", NodeID: "node-1", AuditStore: store})
//	fasten.Emit(ctx, "MY_CODE", fasten.Target("resource/123"))
//
// See ../README.md for the full design.
package fasten

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nerdapplabs/fasten/go/fastenctx"
)

// ── FASTEN GENERATED ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
type Severity string

const (
	SevDebug    Severity = "debug"    // Low-level diagnostic, filtered in production
	SevInfo     Severity = "info"     // Normal operational event (default)
	SevWarn     Severity = "warn"     // Potentially problematic, not yet an error
	SevError    Severity = "error"    // Operation failed, requires attention
	SevCritical Severity = "critical" // Severe failure, may impact availability
)

type RetentionClass string

const (
	RetShort  RetentionClass = "short"  // Redacted past the PII retention, never deleted; forced for pii_in_detail
	RetMedium RetentionClass = "medium" // Kept until a caller purges them; no deletion age (default)
	RetLong   RetentionClass = "long"   // Kept until a caller purges them; no deletion age
)

type ActorKind string

const (
	ActorUser     ActorKind = "user"     // Human user (browser, mobile, CLI on behalf of a user)
	ActorService  ActorKind = "service"  // Internal service or daemon (default)
	ActorSchedule ActorKind = "schedule" // Cron job or task scheduler
	ActorAgent    ActorKind = "agent"    // AI agent
)

const (
	MethodHTTP      = "http"       // HTTP/HTTPS request (REST, GraphQL, gRPC-web, webhook)
	MethodMQTT      = "mqtt"       // MQTT message (IoT telemetry, device command)
	MethodCLI       = "cli"        // CLI command typed by a human
	MethodScheduler = "scheduler"  // Automated cron or task scheduler
	MethodUI        = "ui"         // Web or desktop UI action, human-initiated
	MethodAgentTool = "agent_tool" // AI agent tool call
	MethodSDK       = "sdk"        // Direct SDK call, no transport shim active. Default. (default)
)

const RedactReplacement = "***"

// RedactPatterns are the default PII field key patterns (case-insensitive regex on keys).
var RedactPatterns = []string{
	"api[_-]?key",
	"password",
	"passwd",
	"token",
	"secret",
	"authorization",
	"bearer",
	"m2m[_-]?key",
	"cert[_-]?private",
	"private[_-]?key",
	"access[_-]?key",
	"session[_-]?id",
	"cookie",
	"credential",
	"[_-]pwd$",
	"passphrase",
	"dsn$",
}

// ── END FASTEN GENERATED ──────────────────────────────────────────────────

type Anchor string

const (
	Who         Anchor = "who"
	What        Anchor = "what"
	When        Anchor = "when"
	Where       Anchor = "where"
	Whom        Anchor = "whom"
	How         Anchor = "how"
	Correlation Anchor = "correlation"
)

// Row is an audit row; its fields are generated from spec/row-schema.json.
//
// Rows written before the hash chain existed have PrevHash and Hash empty,
// and VerifyChain skips them below the node's first sealed row. VerifyChain
// rejects a CanonicalFormID it does not know. See verify.go.
type Row struct {
	// ── FASTEN GENERATED: Row ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
	// Schema version; readers MUST tolerate higher values on best-effort.
	WireVersion string `json:"wire_version"`
	// `evt-<20 hex chars>`
	ID string `json:"id"`
	// Dedup key for replication; equals id on first emission.
	OriginID string `json:"origin_id"`
	// Per-node counter, allocated by the audit store; orders rows whose timestamps
	// tie. 0 on a row no store has allocated.
	MonotonicSeq int64 `json:"monotonic_seq"`
	// UTC ISO-8601 with a Z suffix and microsecond precision, e.g.
	// 2026-06-15T10:30:45.123456Z.
	Timestamp time.Time `json:"timestamp"`
	// SCREAMING_SNAKE registered code.
	Code Code `json:"code"`
	// Denormalised from code.Meta.
	Action string `json:"action"`
	// Ascending severity level.
	Severity Severity `json:"severity"`
	// The service that emitted the row: the init argument, or FASTEN_SERVICE_ID in
	// the SDKs that read the environment. See
	// <https://fasten.sh/docs/identity-model/>.
	ServiceID string `json:"service_id"`
	// The node that emitted the row: the init argument, or FASTEN_NODE_ID in the
	// SDKs that read the environment; each node keeps a chain of its own. A node's
	// site is not on the row; fasten fleet keeps it in its node registry.
	SourceNodeID string `json:"source_node_id"`
	// The tenant (customer) the row belongs to; a reader scoped to a tenant
	// returns only its rows. Always present on the wire; null when unset.
	TenantID *string `json:"tenant_id"`
	// Who acted: a user, service or agent id.
	Actor string `json:"actor"`
	// WHO anchor — who initiated the action.
	ActorKind string `json:"actor_kind"`
	// WHOM anchor: what the action was done to.
	Target string `json:"target"`
	// Denormalised from code.Meta.
	Category string `json:"category"`
	// Adopter-defined domain, e.g. node, user, billing.
	Domain Domain `json:"domain"`
	// HOW anchor — how the event was triggered.
	Method string `json:"method"`
	// Correlation id, never empty. Most SDKs mint 12 hex characters. An HTTP shim
	// keeps a caller's X-Request-ID when it is 1 to 128 characters of letters,
	// digits, '.', '_' and '-'. Background work gets `<kind>-<service_id>-<12
	// hex>`, and a caller can set any id in code, so the schema sets no pattern.
	RequestID string `json:"request_id"`
	// Arbitrary key-value pairs; secret keys are redacted. null once retention has
	// redacted the row (spec §7.1).
	Detail map[string]any `json:"detail"`
	// True when the row's code is registered with pii_in_detail, so retention
	// redacts its detail.
	PiiInDetail bool `json:"pii_in_detail"`
	// Set once the row has been relayed upstream; null or absent until then.
	ShippedAt *time.Time `json:"shipped_at,omitempty"`
	// Which canonical form the hash was computed over (spec §1.4). Absent means
	// "1".
	CanonicalFormID string `json:"canonical_form_id,omitempty"`
	// On a sealed row, the hash of the node's last sealed row before it in the
	// source_node_id chain (spec §2.1), or the sentinel 'genesis' when there is
	// none.
	PrevHash string `json:"prev_hash,omitempty"`
	// Hex SHA-256 of canonical JSON of this row with the 'hash' key excluded.
	// Empty string on unsealed rows (written before hash-chain support, or
	// allocated without sealing, spec §8.2).
	Hash string `json:"hash,omitempty"`
	// Form "2": the salt of detail_commitment. Stored, not hashed; empty once the
	// row is redacted. null or absent on a row that is not sealed yet.
	DetailSalt string `json:"detail_salt,omitempty"`
	// Form "2": hex SHA-256 over detail_salt and the canonical JSON of detail. The
	// row hash covers this in place of detail, so detail can be redacted without
	// breaking the chain.
	DetailCommitment string `json:"detail_commitment,omitempty"`
	// ── END FASTEN GENERATED: Row ──────────────────────────────────────────────────
}

// UnmarshalJSON decodes a Row, keeping the exact number tokens in Detail.
//
// Python writes a whole-number float as "999.0", but a float64 re-encodes as
// "999", so a Python-sealed row would fail VerifyChain here. With UseNumber
// each value keeps its original token, which fasten-core hashes as written.
func (r *Row) UnmarshalJSON(data []byte) error {
	type rowAlias Row // alias drops the method set, preventing infinite recursion
	aux := struct {
		Detail json.RawMessage `json:"detail"`
		*rowAlias
	}{rowAlias: (*rowAlias)(r)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if len(aux.Detail) == 0 || string(aux.Detail) == "null" {
		return nil
	}
	detail, err := decodeDetail(aux.Detail)
	if err != nil {
		return err
	}
	r.Detail = detail
	return nil
}

// decodeDetail decodes a detail object with its numbers as json.Number, so
// each keeps the token it was written with. A float64 would turn "75.0"
// into 75 and round an integer above 2^53.
func decodeDetail(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var detail map[string]any
	if err := dec.Decode(&detail); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("detail: data after the JSON value")
	}
	return detail, nil
}

type Code string

// Domain is a plain string; callers define their own domains.
type Domain string

// Meta is the per-code metadata registered once at startup.
//
// ID is optional; Register fills it from the map key. If set, it must match
// the key.
//
// PiiInDetail=true has three effects:
//
//  1. Register sets RetentionClass to RetShort, whatever was declared.
//  2. Emit replaces Detail with {"_redacted":"***", "_pii_in_detail": true},
//     keeping only the keys listed in DetailPassthroughKeys.
//  3. Rows carry PiiInDetail, which Config.RetentionPII uses to expire the
//     stored Detail (Engine.RedactExpired, spec §7.1, §7.2).
type Meta struct {
	// ── FASTEN GENERATED: Meta ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
	// The code's key. register fills it from the catalog key and refuses a value
	// that differs from it.
	ID Code
	// Adopter-defined domain the code belongs to.
	Domain Domain
	// Groups codes within the domain.
	Category string
	// What the code records being done.
	Action string
	// Ascending severity level.
	Severity Severity
	// What the event means, for people reading the catalog.
	Description string
	// The component that emits the code.
	Emitter string
	// How long rows of this code are kept. register makes a pii_in_detail code
	// short.
	RetentionClass RetentionClass
	// The catalog's high_volume flag, held with the code.
	HighVolume bool
	// The detail holds personal data: emit keeps only detail_passthrough_keys,
	// register makes the code short retention, and the row carries pii_in_detail
	// so retention redacts its detail.
	PiiInDetail bool
	// With pii_in_detail, the detail keys emit keeps. Their values still pass
	// through the redactor.
	DetailPassthroughKeys []string
	// The catalog's declared_unused flag, held with the code.
	DeclaredUnused bool
	// ── END FASTEN GENERATED: Meta ──────────────────────────────────────────────────
}

// coreMeta is Meta in the JSON form fasten-core's catalog reads and
// returns; it converts to and from Meta.
type coreMeta struct {
	// ── FASTEN GENERATED: coreMeta ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
	ID                    Code           `json:"id,omitempty"`
	Domain                Domain         `json:"domain"`
	Category              string         `json:"category"`
	Action                string         `json:"action"`
	Severity              Severity       `json:"severity"`
	Description           string         `json:"description"`
	Emitter               string         `json:"emitter"`
	RetentionClass        RetentionClass `json:"retention_class,omitempty"`
	HighVolume            bool           `json:"high_volume"`
	PiiInDetail           bool           `json:"pii_in_detail"`
	DetailPassthroughKeys []string       `json:"detail_passthrough_keys,omitempty"`
	DeclaredUnused        bool           `json:"declared_unused"`
	// ── END FASTEN GENERATED: coreMeta ──────────────────────────────────────────────────
}

// clearBothRegistries clears fasten-core's catalog and the catalog files
// Reload re-reads. Tests only.
func clearBothRegistries() {
	yamlMu.Lock()
	yamlPaths = nil
	yamlMu.Unlock()
	coreRegistryClear()
}

// Register adds a batch of codes for a domain.
//
// fasten-core checks the batch (UPPER_SNAKE_CASE keys, Meta.ID, domain,
// duplicates, including codes loaded from a catalog file) and registers it
// for every SDK in the process; a PiiInDetail code gets RetShort, with a
// warning on stderr when it declared another class. An empty Severity registers as SevInfo and an
// empty RetentionClass as RetMedium.
//
// Meta.ID can be left out; the map key is used:
//
//	fasten.Register("user", map[fasten.Code]fasten.Meta{
//	    "USER_CREATED": {Domain: "user", Action: "create", Severity: fasten.SevInfo, ...},
//	})
func Register(domain Domain, codes map[Code]Meta) error {
	batch := make(map[Code]coreMeta, len(codes))
	for k, m := range codes {
		// Core requires a severity; a Go Meta cannot leave the field out.
		if m.Severity == "" {
			m.Severity = SevInfo
		}
		batch[k] = coreMeta(m)
	}
	codesJSON, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("fasten.Register: %w", err)
	}
	res, err := coreRegisterCodesEx(string(domain), string(codesJSON))
	if err != nil {
		return fmt.Errorf("fasten.Register: %s", strings.TrimPrefix(err.Error(), "fasten: "))
	}
	res.logWarnings()
	return nil
}

// MustRegister is like Register but panics on error.
func MustRegister(domain Domain, codes map[Code]Meta) {
	if err := Register(domain, codes); err != nil {
		panic(err)
	}
}

// metaOf is the code's Meta from fasten-core's catalog.
func metaOf(c Code) (Meta, bool) {
	m, _, ok := metaWithJSON(c)
	return m, ok
}

// metaWithJSON is metaOf, and the Meta's JSON as core gave it. Its Meta's
// slices are shared with later calls and must not be written.
func metaWithJSON(c Code) (Meta, string, bool) {
	text, _ := coreMetaOfJSON(string(c))
	if text == "" || text == "{}" {
		return Meta{}, "", false
	}
	// Decoding the Meta on every emit costs a dozen allocations; it changes
	// only when core's JSON for the code does.
	if v, ok := decodedMetas.Load(c); ok {
		if d := v.(*decodedMeta); d.text == text {
			return d.meta, text, true
		}
	}
	var m coreMeta
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		return Meta{}, "", false
	}
	decodedMetas.Store(c, &decodedMeta{text: text, meta: Meta(m)})
	return Meta(m), text, true
}

// decodedMetas maps a Code to its last decodedMeta.
var decodedMetas sync.Map

// decodedMeta is a Meta and the JSON it was decoded from.
type decodedMeta struct {
	text string
	meta Meta
}

// The request id helpers below call package fastenctx, which has no cgo.

// MintID returns a new 12-character hex request id.
func MintID() string { return fastenctx.MintID() }

// SentinelKinds is fastenctx.SentinelKinds.
var SentinelKinds = fastenctx.SentinelKinds

// MintSentinel returns a sentinel request_id such as
// "orphan-svc-ab12cd34ef56", minted by fasten-core. It panics on an unknown
// kind.
func MintSentinel(kind, serviceID string) string {
	// Core also mints "event" ids, which are no sentinel kind.
	if slices.Contains(SentinelKinds, kind) {
		if id, err := coreMintID(kind, serviceID); err == nil {
			return id
		}
	}
	// fastenctx panics on an unknown kind; for a known one it mints the same
	// form, so background work still gets its id if core cannot draw one.
	return fastenctx.MintSentinel(kind, serviceID)
}

// RequestIDKind returns the sentinel kind of requestID, or "request".
func RequestIDKind(requestID string) string { return fastenctx.RequestIDKind(requestID) }

// IsSentinel reports whether requestID is a sentinel rather than a real id.
func IsSentinel(requestID string) bool { return fastenctx.IsSentinel(requestID) }

// WithRequestID returns a copy of ctx carrying id as the request id.
func WithRequestID(ctx context.Context, id string) context.Context {
	return fastenctx.WithRequestID(ctx, id)
}

// RequestIDFromContext returns the request id in ctx, or "".
func RequestIDFromContext(ctx context.Context) string {
	return fastenctx.RequestIDFromContext(ctx)
}

// Background returns ctx with a bg- sentinel request_id if it has none, so
// work outside a request (goroutines, workers) still gets a request_id
// (persistent-streams §7). Use BackgroundKind for "sched" or "lib".
func Background(ctx context.Context) context.Context { return BackgroundKind(ctx, "bg") }

// BackgroundKind is Background with an explicit sentinel namespace.
func BackgroundKind(ctx context.Context, kind string) context.Context {
	if RequestIDFromContext(ctx) == "" {
		return WithRequestID(ctx, MintSentinel(kind, Default.config().serviceID))
	}
	return ctx
}

// Go runs fn in a new goroutine with Background(ctx).
func Go(ctx context.Context, fn func(context.Context)) {
	c := Background(ctx)
	go fn(c)
}

// AuditStoreError wraps an underlying store error for the "raise"
// strategy. Use errors.As to recover the cause:
//
//	var aerr *AuditStoreError
//	if errors.As(err, &aerr) { /* aerr.Err = sqlite3 / postgres err */ }
type AuditStoreError struct{ Err error }

func (e *AuditStoreError) Error() string {
	if e.Err == nil {
		return "fasten audit store: <nil>"
	}
	return "fasten audit store: " + e.Err.Error()
}
func (e *AuditStoreError) Unwrap() error { return e.Err }

// QueueStats is returned by GetQueueStats(). Depth counts queued and
// retrying rows; Emit blocks when it reaches Capacity.
type QueueStats struct {
	Depth             int     `json:"depth"`
	Capacity          int     `json:"capacity"`
	HighWater         int     `json:"high_water"`
	DrainedTotal      int     `json:"drained_total"`
	RetryCountActive  int     `json:"retry_count_active"`
	InBackoffSeconds  float64 `json:"in_backoff_seconds"`
	LastError         string  `json:"last_error"`
	DeadLetteredTotal int     `json:"dead_lettered_total"`
	DeadLetterDepth   int     `json:"dead_letter_depth"`
	CapacitySemantics string  `json:"capacity_semantics"`
	// LostTotal counts rows reported lost at stop, UnstoredTotal those and
	// the dead-lettered ones, and EventsDropped the queue events dropped
	// once too many were waiting.
	LostTotal     int `json:"lost_total"`
	UnstoredTotal int `json:"unstored_total"`
	EventsDropped int `json:"events_dropped"`
}

// Config for Init. A nil AuditStore, APIStore or SyslogStore is opened from
// FASTEN_AUDIT_DSN, FASTEN_API_DSN or FASTEN_SYSLOG_DSN when that is set
// (see the README); with neither, audit rows only go to stdout and the
// streams stay in memory.
//
// AuditStoreFailureStrategy (or FASTEN_AUDIT_STORE_FAILURE_STRATEGY) sets
// how Emit writes to the store:
//
//   - "queue" (default): Emit hands rows to the fasten-core drainer, whose
//     background thread stores them with exponential backoff and
//     dead-letters a row after QueueDrainMaxAttempts, or at once when the
//     store rejects the row itself. The returned row is not sealed yet
//     (spec §8): MonotonicSeq and Hash are zero. Emit blocks only while
//     QueueCapacity (queued plus in-flight retry) is full, and that wait
//     does not observe ctx.
//   - "raise": Emit calls Insert directly and returns any error as
//     *AuditStoreError.
type Config struct {
	ServiceID  string
	NodeID     string
	TenantID   string
	AuditStore AuditRepository

	// APIStore and SyslogStore persist the api and sys streams. Use
	// NewStreamStore (SQLite) or NewPostgresStreamStore, and call Close on
	// a store you opened.
	APIStore    StreamRepository
	SyslogStore StreamRepository

	// SearchEnabled (or FASTEN_SEARCH_ENABLED) turns on free-text search
	// (/logs/search and q=). It is off by default because it is a linear
	// scan. Without a SyslogStore, sys search still reports "search
	// requires sys persistence".
	SearchEnabled bool

	// ExtraRedactKeys are added to the built-in key patterns;
	// RedactReplacement replaces "***". If empty they are read from
	// FASTEN_REDACT_KEYS (comma-separated) and FASTEN_REDACT_REPLACEMENT.
	ExtraRedactKeys   []string
	RedactReplacement string

	// RedactNumbers, when true, checks numbers with no fractional part
	// (integers and whole-number floats) against the card rule: a match
	// becomes "***CC***". Nil reads FASTEN_REDACT_NUMBERS (1, true, yes or
	// on); off by default.
	RedactNumbers *bool

	// Output, when set, receives each NDJSON line instead of stdout: audit
	// rows and the sys lines written through fasten, one JSON object per
	// call without a newline. It runs on the goroutine that wrote the row,
	// so it must be safe for concurrent use, and fast: in queue mode a slow
	// one holds up the background writer. It may emit audit rows. A panic
	// costs only that line.
	// SDK self-reports still go to stderr.
	Output func(line string)

	AuditStoreFailureStrategy string        // "queue" (default) | "raise"
	QueueCapacity             int           // default 100
	QueueRetryInitial         time.Duration // default 100 * time.Millisecond
	QueueRetryMax             time.Duration // default 60 * time.Second
	DisableQueueJitter        bool          // zero (default) = jitter ON
	QueueDrainMaxAttempts     int           // default 50; then the row goes to the dead-letter queue

	// RetentionAPI and RetentionSyslog (spec §1) purge older rows from the
	// stream stores, on Init and then hourly. Zero disables. If zero they
	// are read from FASTEN_RETENTION_API and FASTEN_RETENTION_SYSLOG, as a
	// number and one unit, e.g. "7d" or "24h" (see parseRetentionDuration).
	RetentionAPI    time.Duration
	RetentionSyslog time.Duration

	// RetentionPII destroys Detail and DetailSalt on audit rows older than
	// this whose code has PiiInDetail (or RetShort). Zero disables; also read
	// from FASTEN_RETENTION_PII. Audit rows are redacted, never deleted:
	// deleting chain rows shows up as tampering (spec §7.1).
	RetentionPII time.Duration

	// PersistStreams (or FASTEN_PERSIST_STREAMS, comma-separated) lists the
	// streams expected to be persisted. If set, Init fails unless it matches
	// the streams that have stores attached, in both directions. If nil,
	// attached stores decide. "audit" isn't allowed; use AuditStore.
	PersistStreams []string
}

// Init configures fasten. Delegates to Default.Init.
func Init(cfg Config) error { return Default.Init(cfg) }

// GetTransport returns the active transport of the Default engine.
func GetTransport() *Transport { return Default.GetTransport() }

// Flush blocks until the Default engine's pending rows drain.
func Flush(timeout time.Duration) bool { return Default.Flush(timeout) }

// Close flushes and stops the Default engine's drainer, stops retention and
// closes the stores Init opened from FASTEN_*_DSN; call it on shutdown. It
// returns within about timeout, and false if a row was lost or a store call
// or purge was still running. See Engine.Close for what later rows do.
func Close(timeout time.Duration) bool { return Default.Close(timeout) }

// GetQueueStats returns the Default engine's drainer snapshot.
func GetQueueStats() *QueueStats { return Default.GetQueueStats() }

// EmitOption sets a field of an emit. Emit reads Target, Actor, ActorKind,
// Method, Severity, RequestID, ServiceID, SourceNodeID, TenantID and Detail
// from the Row it is given; fasten-core fills in every other field.
type EmitOption func(*Row)

func Target(t string) EmitOption             { return func(r *Row) { r.Target = t } }
func Actor(a, kind string) EmitOption        { return func(r *Row) { r.Actor = a; r.ActorKind = kind } }
func WithDetail(d map[string]any) EmitOption { return func(r *Row) { r.Detail = d } }
func WithMethod(m string) EmitOption         { return func(r *Row) { r.Method = m } }

// Emit produces an audit row via the Default engine.
func Emit(ctx context.Context, code Code, opts ...EmitOption) (Row, error) {
	return Default.Emit(ctx, code, opts...)
}

// LogInfo, LogWarn, LogError and LogDebug write {shape:"sys"} NDJSON lines
// with request_id from ctx and service_id from Init. kv is key, value
// pairs, as in slog. To use slog instead, see NewSlogHandler.
func LogInfo(ctx context.Context, event string, kv ...any)  { Default.LogSys(ctx, "info", event, kv) }
func LogWarn(ctx context.Context, event string, kv ...any)  { Default.LogSys(ctx, "warn", event, kv) }
func LogError(ctx context.Context, event string, kv ...any) { Default.LogSys(ctx, "error", event, kv) }
func LogDebug(ctx context.Context, event string, kv ...any) { Default.LogSys(ctx, "debug", event, kv) }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func rowToMap(r Row) map[string]any {
	d := map[string]any{
		"wire_version": r.WireVersion,
		"id":           r.ID, "origin_id": r.OriginID, "monotonic_seq": r.MonotonicSeq,
		"timestamp": canonicalTS(r.Timestamp),
		"code":      string(r.Code), "action": r.Action, "severity": string(r.Severity),
		"service_id": r.ServiceID, "source_node_id": r.SourceNodeID, "tenant_id": func() any {
			if r.TenantID != nil {
				return *r.TenantID
			}
			return nil
		}(),
		"actor": r.Actor, "actor_kind": r.ActorKind,
		"target": r.Target, "category": r.Category, "domain": string(r.Domain),
		"method": r.Method, "request_id": r.RequestID, "detail": r.Detail,
		"pii_in_detail": r.PiiInDetail,
		"canonical_form_id": func() string {
			if r.CanonicalFormID == "" {
				return "1"
			}
			return r.CanonicalFormID
		}(),
		"prev_hash": r.PrevHash,
	}
	if r.ShippedAt != nil {
		d["shipped_at"] = canonicalTS(*r.ShippedAt)
	}
	if r.Hash != "" {
		d["hash"] = r.Hash
	}
	if r.DetailSalt != "" {
		d["detail_salt"] = r.DetailSalt
	}
	if r.DetailCommitment != "" {
		d["detail_commitment"] = r.DetailCommitment
	}
	return d
}

// SeqSeeder is an optional AuditRepository extension returning the highest
// stored monotonic_seq for (serviceID, sourceNodeID). The SDK does not call
// it: the store allocates seq on insert (spec §2.1).
type SeqSeeder interface {
	MaxMonotonicSeq(ctx context.Context, serviceID, sourceNodeID string) (int64, error)
}

// Sealer seals the row the engine handed to AllocateAndInsertOriginated, in
// fasten-core: it returns that row at monotonicSeq, sealed after prevHash
// (the Hash of the node's last sealed row, or "genesis" when it has none),
// with CanonicalFormID, PrevHash, a detail salt and commitment, and Hash
// set. It seals only that row, so a store cannot mint a hash over content
// of its own.
type Sealer func(prevHash string, monotonicSeq int64) (Row, error)

// AuditRepository is the durable store contract.
//
// A store of your own seals rows by also implementing
//
//	AllocateAndInsertOriginated(ctx context.Context, row Row, seal Sealer) (Row, error)
//
// In one transaction per row it takes a lock per SourceNodeID that every
// writer on the node shares, returns the stored row when row.ID is already
// stored, reads the node's highest MonotonicSeq (counting unsealed rows) and
// the Hash of its last sealed row, calls seal(prevHash, highest+1), stores
// the row seal returns and returns it. A store without that method stores
// rows unsealed, and Init logs audit_chain_unavailable.
//
// Under a tenant scope the reader keeps only the caller's rows and trusts
// only fasten's own stores' counts: for a store of your own, the scoped
// /audit and /correlate audit totals and the /audit/doctor rows are null.
type AuditRepository interface {
	Insert(ctx context.Context, row Row) error
	Query(ctx context.Context, f Filter) ([]Row, error)
	ListUnshipped(ctx context.Context, limit int) ([]Row, error)
	MarkShipped(ctx context.Context, ids []string) error
	Purge(ctx context.Context, before time.Time, respectUnshipped bool) (int, error)
}

// Filter holds the parameters for AuditRepository.Query.
type Filter struct {
	RequestID    string
	Code         Code
	Domain       Domain
	SourceNodeID string
	TenantID     string
	Actor        string
	Target       string
	Since        time.Time
	Until        time.Time
	Limit        int
	// AfterSeq is the paging cursor: only rows with monotonic_seq < AfterSeq
	// are returned. Set it to next_after (the smallest MonotonicSeq of the
	// previous page). Unlike Offset it isn't shifted by new rows.
	AfterSeq int64
	// Offset is the alternative page-number cursor (SQL OFFSET), for UIs that
	// want total/limit/offset. Drifts as rows are inserted; prefer AfterSeq.
	Offset int
}
