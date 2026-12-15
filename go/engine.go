package fasten

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Engine holds all runtime state for one fasten deployment context.
//
// The package-level functions (Init, Emit, ...) use Default. To run several
// independent configurations in one process, create Engines directly:
//
//	a := &fasten.Engine{}
//	a.Init(fasten.Config{ServiceID: "tenant-a", AuditStore: storeA})
//	a.Emit(ctx, "ORDER_PLACED", fasten.Target("order/123"))
type Engine struct {
	conf        atomic.Pointer[engineConfig] // nil before Init
	auditStore  AuditRepository              // written under storeMu
	xport       atomic.Pointer[Transport]
	apiStore    StreamRepository // nil = in memory only; written under storeMu
	syslogStore StreamRepository // nil = in memory only; written under storeMu

	// persistedStreams holds the streams that have a store ("audit", "api",
	// "sys"); the reader reports completeness from it. Nil (before Init)
	// means none. Written under storeMu.
	persistedStreams map[string]bool

	// storeMu guards the store fields. It is held only to read or change
	// them, never across a store call.
	storeMu sync.RWMutex
	// auditInserts counts the inserts running on auditStore. An emit adds
	// to it under storeMu; a new store gets a new one, so the old store is
	// closed once the old count reaches zero.
	auditInserts *sync.WaitGroup

	// envStores holds the stores Init opened from FASTEN_*_DSN, by
	// variable, so a re-init with the same DSN keeps them.
	envStores map[string]*envStore

	// unchained is the audit_chain_unavailable notice of the last Init,
	// for the store it attached. Written under storeMu.
	unchained             *chainNotice
	auditChainUnavailable atomic.Bool

	drainerMu sync.Mutex
	drainer   *auditQueue
	retired   <-chan struct{} // closed once the last queue taken out has been retired
	closing   *closeCall      // the Close in progress, if any
	storeGen  atomic.Int64    // bumped when Init switches to another audit store
	closed    atomic.Bool     // Close has run and Init has not since

	// pendingClose, guarded by drainerMu, is closed once the stores a
	// timed-out Close left open are closed.
	pendingClose chan struct{}

	// auditWriteSwallowed is set when an audit insert error was swallowed.
	// It's kept here as well as on the store because AuditRepository
	// doesn't require NoteWriteFailure. It stays set until the next Init.
	auditWriteSwallowed atomic.Bool

	// redact is this Engine's redaction settings as fasten-core resolved
	// them at Init; nil before.
	redact atomic.Pointer[redactConfig]

	// retentionCancel stops this Engine's purger goroutines and retentionWg
	// waits for them, so their stores are closed only once they have exited.
	// startRetention sets new ones each time.
	retentionCancel context.CancelFunc
	retentionWg     *sync.WaitGroup

	// Tenant scope for reader endpoints, set via
	// NewReader(WithTenantScope(...)). Nil = single-tenant mode
	// (no scope enforced, ?tenant_id= honoured as-is).
	tenantScope            func(*http.Request) (string, bool)
	enforceTenantIsolation bool

	// Set only on the scratch Engine NewReader collects its options into.
	readerAuth   func(http.Handler) http.Handler
	readerNoAuth bool
}

// Default is the package-level Engine used by all free-function API calls.
var Default = &Engine{}

// engineConfig is the configuration Init sets. Init stores a new one, so an
// emit that loads it once sees one Init's values.
type engineConfig struct {
	serviceID       string
	nodeID          string
	tenantID        string
	failureStrategy string
	searchEnabled   bool // free-text search (/logs/search, q=)
}

// config returns the configuration of the last Init, or the zero one before
// Init.
func (e *Engine) config() *engineConfig {
	if c := e.conf.Load(); c != nil {
		return c
	}
	return &engineConfig{}
}

// Init configures this Engine. See Config.
//
// Everything that can fail is checked before Init changes anything, so a
// failed Init leaves the Engine as it was.
func (e *Engine) Init(cfg Config) error {
	if n := cfg.QueueDrainMaxAttempts; n > 0 && uint64(n) > math.MaxUint32 {
		return fmt.Errorf("fasten.Init: QueueDrainMaxAttempts must be at most %d (got %d)",
			uint32(math.MaxUint32), n)
	}
	serviceID := firstNonEmpty(cfg.ServiceID, envOr("FASTEN_SERVICE_ID", ""))
	nodeID := firstNonEmpty(cfg.NodeID, envOr("FASTEN_NODE_ID", ""))
	if serviceID == "" || nodeID == "" {
		return errors.New("fasten.Init: ServiceID and NodeID are required")
	}
	// A nil *SQLiteStore in the interface isn't == nil, so every later nil
	// check would pass and the first method call would panic. Normalise it
	// once here.
	if isTypedNil(cfg.AuditStore) {
		cfg.AuditStore = nil
	}
	strategy := strings.ToLower(firstNonEmpty(
		cfg.AuditStoreFailureStrategy,
		envOr("FASTEN_AUDIT_STORE_FAILURE_STRATEGY", ""),
		"queue",
	))
	switch strategy {
	case "queue", "raise":
	default:
		return fmt.Errorf(
			"fasten.Init: AuditStoreFailureStrategy must be %q or %q (got %q)",
			"queue", "raise", strategy,
		)
	}
	if err := checkAllocator(cfg.AuditStore); err != nil {
		return err
	}
	// Stores not passed in Config are opened from FASTEN_AUDIT_DSN,
	// FASTEN_API_DSN and FASTEN_SYSLOG_DSN.
	slots, err := planEnvStores(cfg, e.envStores)
	if err != nil {
		return err
	}
	hasAPI := cfg.APIStore != nil || hasSlot(slots, "FASTEN_API_DSN")
	hasSys := cfg.SyslogStore != nil || hasSlot(slots, "FASTEN_SYSLOG_DSN")
	if err := assertPersistStreams(cfg.PersistStreams, hasAPI, hasSys); err != nil {
		return err
	}
	ret, err := retentionFromEnv(cfg.RetentionAPI, cfg.RetentionSyslog, cfg.RetentionPII)
	if err != nil {
		return err
	}
	redact, err := resolveRedaction(cfg.ExtraRedactKeys, cfg.RedactReplacement, cfg.RedactNumbers)
	if err != nil {
		return fmt.Errorf("fasten.Init: %s", strings.TrimPrefix(err.Error(), "fasten: "))
	}
	// A store opened from a DSN can always redact.
	if ret.pii > 0 && cfg.AuditStore != nil {
		if _, ok := cfg.AuditStore.(RedactionRepository); !ok {
			return fmt.Errorf(
				"fasten.Init: RetentionPII is set but audit store %T does not "+
					"implement RedactionRepository (spec §7.1): personal data "+
					"would never be redacted", cfg.AuditStore)
		}
	}
	next, err := e.openEnvStores(slots)
	if err != nil {
		return err
	}
	// Nothing below fails.
	if es := next["FASTEN_AUDIT_DSN"]; es != nil {
		cfg.AuditStore = es.store.(AuditRepository)
	}
	if es := next["FASTEN_API_DSN"]; es != nil {
		cfg.APIStore = es.store.(StreamRepository)
	}
	if es := next["FASTEN_SYSLOG_DSN"]; es != nil {
		cfg.SyslogStore = es.store.(StreamRepository)
	}
	unused := e.unusedEnvStores(next)
	e.envStores = next

	e.conf.Store(&engineConfig{
		serviceID:       serviceID,
		nodeID:          nodeID,
		tenantID:        firstNonEmpty(cfg.TenantID, envOr("FASTEN_TENANT_ID", "")),
		failureStrategy: strategy,
		searchEnabled:   cfg.SearchEnabled || isTruthy(envOr("FASTEN_SEARCH_ENABLED", "")),
	})

	// Emits use the new store at once. Inserts still running on the
	// previous one are waited for below, before it is closed.
	var prevStore AuditRepository
	var prevInserts *sync.WaitGroup
	e.storeMu.Lock()
	if !sameStore(e.auditStore, cfg.AuditStore) {
		prevStore, prevInserts = e.auditStore, e.auditInserts
		e.auditStore = cfg.AuditStore
		e.auditInserts = &sync.WaitGroup{}
		// A new store starts with no swallowed writes; re-init on the same
		// store keeps them.
		e.storeGen.Add(1)
		e.auditWriteSwallowed.Store(false)
	}
	// audit_chain_unavailable is logged once per init (spec §8.2), on the
	// first row written to the store this init attached.
	_, sealing := cfg.AuditStore.(allocator)
	notice := &chainNotice{}
	e.unchained = notice
	e.auditChainUnavailable.Store(cfg.AuditStore != nil && !sealing)
	attached, attachedGen := e.auditStore, e.storeGen.Load()
	e.storeMu.Unlock()
	if testHookStoreSwitched != nil {
		testHookStoreSwitched()
	}

	x := NewTransport(2000)
	// Sys and api rows are redacted before they are stored; see
	// Transport.redactRow.
	x.redact = e.redactLine
	// Stream rows without a request_id get this boot id until the first
	// real request arrives.
	x.serviceID = serviceID
	x.bootRequestID = MintSentinel("boot", serviceID)
	x.APIStore = cfg.APIStore
	x.SyslogStore = cfg.SyslogStore
	x.output = cfg.Output
	prevX, pushed := e.swapTransport(x)
	e.warnUnreadDSNEnv()
	e.storeMu.Lock()
	e.apiStore = cfg.APIStore
	e.syslogStore = cfg.SyslogStore
	e.persistedStreams = persistedStreams(cfg.AuditStore, cfg.APIStore, cfg.SyslogStore)
	e.storeMu.Unlock()

	e.redact.Store(redact)

	// A new queue replaces the old one in fasten-core, which flushes and
	// closes it on a thread of its own while the new one takes rows; with
	// no new queue the old one is retired here.
	old := e.activeDrainer()
	var nextQueue *auditQueue
	if strategy == "queue" && attached != nil {
		nextQueue = e.newDrainer(attached, attachedGen, notice, queueConfig(cfg), old)
	}
	e.swapDrainer(nextQueue, nextQueue == nil)
	e.closed.Store(false)
	if testHookRetire != nil {
		testHookRetire()
	}
	if old != nil && nextQueue == nil {
		old.retire()
	}
	// The old queue and the streams no longer write to these; nor will
	// retention once it has stopped.
	e.stopRetention()
	if prevStore != nil && slices.ContainsFunc(unused, func(s *envStore) bool { return s.store == prevStore }) {
		<-insertsDone(prevInserts)
		if old != nil {
			<-old.done
		}
	}
	if prevX != nil && slices.ContainsFunc(unused, func(s *envStore) bool {
		return s.store == prevX.APIStore || s.store == prevX.SyslogStore
	}) {
		<-pushed
	}
	e.closeStores(e.out(), unused)
	e.startRetention(ret)
	return nil
}

// persistedStreams returns the streams that have a store.
func persistedStreams(audit AuditRepository, api, syslog StreamRepository) map[string]bool {
	m := map[string]bool{}
	if audit != nil {
		m["audit"] = true
	}
	if api != nil {
		m["api"] = true
	}
	if syslog != nil {
		m["sys"] = true
	}
	return m
}

// assertPersistStreams checks that the streams named in PersistStreams (or
// FASTEN_PERSIST_STREAMS) are exactly the ones with stores attached. With
// neither set there is nothing to check.
func assertPersistStreams(fromConfig []string, hasAPI, hasSys bool) error {
	named := fromConfig
	if named == nil {
		if s := envOr("FASTEN_PERSIST_STREAMS", ""); s != "" {
			for _, part := range strings.Split(s, ",") {
				if p := strings.TrimSpace(part); p != "" {
					named = append(named, p)
				}
			}
		} else {
			return nil
		}
	}
	namedSet := map[string]bool{}
	for _, s := range named {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if s != "api" && s != "sys" {
			return fmt.Errorf(
				"fasten.Init: PersistStreams contains unknown stream %q "+
					"(only \"api\" and \"sys\" are valid; audit persistence "+
					"is driven by AuditStore, not PersistStreams)", s)
		}
		namedSet[s] = true
	}
	have := map[string]bool{}
	if hasAPI {
		have["api"] = true
	}
	if hasSys {
		have["sys"] = true
	}
	var missingStore, unlisted []string
	for s := range namedSet {
		if !have[s] {
			missingStore = append(missingStore, s)
		}
	}
	for s := range have {
		if !namedSet[s] {
			unlisted = append(unlisted, s)
		}
	}
	if len(missingStore) == 0 && len(unlisted) == 0 {
		return nil
	}
	sort.Strings(missingStore)
	sort.Strings(unlisted)
	var parts []string
	if len(missingStore) > 0 {
		parts = append(parts, fmt.Sprintf(
			"named in PersistStreams but no store attached: %v", missingStore))
	}
	if len(unlisted) > 0 {
		parts = append(parts, fmt.Sprintf(
			"store attached but not in PersistStreams: %v", unlisted))
	}
	return fmt.Errorf("fasten.Init: PersistStreams / stores mismatch: %s",
		strings.Join(parts, "; "))
}

// retentionWindows are the retention settings Init starts purgers with.
type retentionWindows struct {
	api, sys, pii time.Duration
}

// retentionFromEnv returns each retention from Config or, if that is zero,
// the env var. An invalid env value is an Init error.
func retentionFromEnv(apiRet, sysRet, piiRet time.Duration) (retentionWindows, error) {
	for _, r := range []struct {
		name string
		d    *time.Duration
	}{
		{"FASTEN_RETENTION_API", &apiRet},
		{"FASTEN_RETENTION_SYSLOG", &sysRet},
		{"FASTEN_RETENTION_PII", &piiRet},
	} {
		if *r.d != 0 {
			continue
		}
		if s := envOr(r.name, ""); s != "" {
			d, err := parseRetentionDuration(s)
			if err != nil {
				return retentionWindows{}, fmt.Errorf("fasten.Init: %s: %w", r.name, err)
			}
			*r.d = d
		}
	}
	return retentionWindows{api: apiRet, sys: sysRet, pii: piiRet}, nil
}

// startRetention stops any running purgers and starts one for each stream
// that has a store and a positive retention. Init has checked that the
// audit store can redact.
func (e *Engine) startRetention(ret retentionWindows) {
	e.stopRetention()

	if (ret.api == 0 || e.apiStore == nil) &&
		(ret.sys == 0 || e.syslogStore == nil) &&
		(ret.pii == 0 || e.auditStore == nil) {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	wg := &sync.WaitGroup{}
	e.retentionCancel = cancel
	e.retentionWg = wg
	// A purge can outlive Close and run into the next Init.
	serviceID := e.config().serviceID
	onErr := func(stream string, err error) {
		e.sysLogTo(sysOut{e.xport.Load(), serviceID}, "error", "retention_purge_failed", map[string]any{
			// Type-only, not err.Error() — driver error strings can carry
			// the offending row value; sys is redacted key-pattern only.
			"stream": stream, "error_type": fmt.Sprintf("%T", err),
		})
	}
	if ret.api > 0 && e.apiStore != nil {
		startPurger(ctx, wg, retentionParams{
			stream: "api", store: e.apiStore, retention: ret.api,
			checkInterval: time.Hour, onError: onErr,
		})
	}
	if ret.sys > 0 && e.syslogStore != nil {
		startPurger(ctx, wg, retentionParams{
			stream: "sys", store: e.syslogStore, retention: ret.sys,
			checkInterval: time.Hour, onError: onErr,
		})
	}
	// Audit rows are only redacted, never purged, so no store or retention.
	if ret.pii > 0 && e.auditStore != nil {
		startPurger(ctx, wg, retentionParams{
			stream: "audit", piiRetention: ret.pii,
			redactFn: func(ctx context.Context, before time.Time) error {
				_, err := e.RedactExpired(ctx, before, "retention")
				return err
			},
			checkInterval: time.Hour, onError: onErr,
		})
	}
}

// cancelRetention cancels any running purgers and returns a channel that is
// closed once they have exited.
func (e *Engine) cancelRetention() <-chan struct{} {
	if e.retentionCancel != nil {
		e.retentionCancel()
		e.retentionCancel = nil
	}
	wg := e.retentionWg
	e.retentionWg = nil
	done := make(chan struct{})
	if wg == nil {
		close(done)
		return done
	}
	go func() {
		wg.Wait()
		close(done)
	}()
	return done
}

// stopRetention cancels any running purgers and waits for them to exit.
func (e *Engine) stopRetention() {
	<-e.cancelRetention()
}

// Emit produces an audit row for a registered code.
func (e *Engine) Emit(ctx context.Context, code Code, opts ...EmitOption) (Row, error) {
	return e.emitRow(ctx, code, false, opts...)
}

// emitRow is Emit with an explicit durability requirement.
//
// With durable=true a store error is always returned, even in queue mode,
// and the row is never handed to the drainer. Only the spec §7.2 redaction
// record uses it, since the caller destroys data once the row is stored.
func (e *Engine) emitRow(ctx context.Context, code Code, durable bool, opts ...EmitOption) (Row, error) {
	c := e.config()
	if c.serviceID == "" {
		return Row{}, errors.New("fasten.Init() must be called before Emit()")
	}
	m, metaJSON, ok := metaWithJSON(code)
	if !ok {
		return Row{}, fmt.Errorf("fasten: unknown audit code %q: call Register() first", code)
	}

	var tid *string
	if c.tenantID != "" {
		t := c.tenantID
		tid = &t
	}
	// The fields an EmitOption may set; fasten-core fills in the rest.
	in := Row{
		Code:         code,
		ServiceID:    c.serviceID,
		SourceNodeID: c.nodeID,
		TenantID:     tid,
		Actor:        "system",
		ActorKind:    "service",
		Method:       MethodSDK,
		RequestID:    RequestIDFromContext(ctx),
	}
	for _, opt := range opts {
		opt(&in)
	}
	// Core checks the code against the Meta, so an option must not change it.
	in.Code = code
	row, line, err := e.buildRow(in, m, metaJSON)
	if err != nil {
		return Row{}, err
	}

	// monotonic_seq, prev_hash and hash are not set here. The store
	// allocates them and seals the row inside the insert transaction (spec
	// §2.1), so several engines on one node still produce one chain.
	//
	// With no audit store there is nothing to allocate against, so the row goes
	// out unsealed (hash "") per spec §8.1, and VerifyChain reports such a
	// node as having no sealed row. Fabricating an
	// in-memory sequence here would be the exact non-conformance §2.1 forbids:
	// it cannot survive a restart or a second process, so it is a chain in
	// appearance only.

	if x := e.xport.Load(); x != nil {
		x.WriteAudit(line)
	}
	return e.storeAudit(ctx, c.failureStrategy, row, durable)
}

// buildRow builds the unsealed row for an emit with fasten_row_build: ids,
// timestamp, the PII passthrough and its markers, and the detail redacted
// with the size cap. m is the code's Meta and metaJSON its JSON as core
// gave it. It returns the row and its stdout line.
func (e *Engine) buildRow(in Row, m Meta, metaJSON string) (Row, map[string]any, error) {
	detail, ok := detailForCore(in.Detail, m)
	meta := json.RawMessage(metaJSON)
	if !ok && m.PiiInDetail {
		// Core keeps only the passthrough keys of a PII detail; these let the
		// unredactable marker through beside the PII markers.
		m.DetailPassthroughKeys = slices.Concat(m.DetailPassthroughKeys, slices.Collect(maps.Keys(unredactableMarker())))
		b, err := json.Marshal(coreMeta(m))
		if err != nil {
			return Row{}, nil, fmt.Errorf("fasten: emit: %w", err)
		}
		meta = b
	}
	// A struct rather than a map: encoding a map sorts its keys, which costs
	// allocations on every emit. Core's defaults apply only to an absent
	// field, and the spec has no empty method.
	fields := rowBuildInput{
		Code:         string(in.Code),
		Target:       in.Target,
		Actor:        in.Actor,
		ActorKind:    in.ActorKind,
		ServiceID:    in.ServiceID,
		SourceNodeID: in.SourceNodeID,
		Meta:         meta,
		Redact:       json.RawMessage(e.redaction().detail),
		Method:       in.Method,
		Severity:     string(in.Severity),
		RequestID:    in.RequestID,
		TenantID:     in.TenantID,
	}
	b, err := encodeJSON(fields)
	if err != nil {
		return Row{}, nil, fmt.Errorf("fasten: emit: %w", err)
	}
	// Spliced in as text, so core reads the detail's number tokens as written.
	input := string(b[:len(b)-1]) + `,"detail":` + detail + "}"
	out, err := coreRowBuild(input)
	if err != nil {
		var ce *coreError
		if errors.As(err, &ce) {
			// Core shares the catalog's message for a bad severity.
			return Row{}, nil, &coreError{code: ce.code, msg: "emit: " + strings.TrimPrefix(ce.msg, "register: ")}
		}
		return Row{}, nil, err
	}
	line, err := decodeDetail([]byte(out))
	if err != nil {
		return Row{}, nil, fmt.Errorf("fasten: emit: %w", err)
	}
	row, err := rowFromCoreMap(line)
	if err != nil {
		return Row{}, nil, fmt.Errorf("fasten: emit: %w", err)
	}
	return row, line, nil
}

// rowFromCoreMap is the Row in m, fasten_row_build's output decoded with
// decodeDetail, so one decode serves both the Row and its stdout line.
func rowFromCoreMap(m map[string]any) (Row, error) {
	str := func(k string) string { s, _ := m[k].(string); return s }
	r := Row{
		WireVersion:      str("wire_version"),
		ID:               str("id"),
		OriginID:         str("origin_id"),
		Code:             Code(str("code")),
		Action:           str("action"),
		Severity:         Severity(str("severity")),
		ServiceID:        str("service_id"),
		SourceNodeID:     str("source_node_id"),
		Actor:            str("actor"),
		ActorKind:        str("actor_kind"),
		Target:           str("target"),
		Category:         str("category"),
		Domain:           Domain(str("domain")),
		Method:           str("method"),
		RequestID:        str("request_id"),
		CanonicalFormID:  str("canonical_form_id"),
		PrevHash:         str("prev_hash"),
		Hash:             str("hash"),
		DetailSalt:       str("detail_salt"),
		DetailCommitment: str("detail_commitment"),
	}
	r.PiiInDetail, _ = m["pii_in_detail"].(bool)
	r.Detail, _ = m["detail"].(map[string]any)
	if t, ok := m["tenant_id"].(string); ok {
		r.TenantID = &t
	}
	if n, ok := m["monotonic_seq"].(json.Number); ok {
		seq, err := n.Int64()
		if err != nil {
			return Row{}, fmt.Errorf("monotonic_seq: %w", err)
		}
		r.MonotonicSeq = seq
	}
	ts, err := time.Parse(time.RFC3339Nano, str("timestamp"))
	if err != nil {
		return Row{}, err
	}
	r.Timestamp = ts
	if s, ok := m["shipped_at"].(string); ok {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return Row{}, err
		}
		r.ShippedAt = &t
	}
	return r, nil
}

// rowBuildInput is fasten_row_build's input, less the detail.
type rowBuildInput struct {
	Code         string          `json:"code"`
	Target       string          `json:"target"`
	Actor        string          `json:"actor"`
	ActorKind    string          `json:"actor_kind"`
	ServiceID    string          `json:"service_id"`
	SourceNodeID string          `json:"source_node_id"`
	Meta         json.RawMessage `json:"meta"`
	Redact       json.RawMessage `json:"redact"`
	Method       string          `json:"method,omitempty"`
	Severity     string          `json:"severity,omitempty"`
	RequestID    string          `json:"request_id,omitempty"`
	TenantID     *string         `json:"tenant_id,omitempty"`
}

// detailForCore is d as JSON text for fasten_row_build. For a PII code
// only the kept keys are encoded, so a value Go cannot encode outside them
// does not cost them. A detail Go cannot encode is the unredactable
// marker, with ok false.
func detailForCore(d map[string]any, m Meta) (text string, ok bool) {
	if m.PiiInDetail {
		kept := make(map[string]any, len(m.DetailPassthroughKeys))
		for _, k := range m.DetailPassthroughKeys {
			if v, ok := d[k]; ok {
				kept[k] = v
			}
		}
		d = kept
	}
	if b, err := encodeJSON(d); err == nil {
		return string(b), true
	}
	return unredactableJSON(), false
}

// storeAudit stores an emitted row in the audit store, if there is one.
func (e *Engine) storeAudit(ctx context.Context, strategy string, row Row, durable bool) (Row, error) {
	store, gen, notice, done := e.useAuditStore()
	if store == nil {
		return row, nil
	}
	defer done()
	if strategy != "queue" {
		// "raise": the error is returned.
		sealed, err := e.allocateAndStore(ctx, store, notice, e.out(), row)
		if err != nil {
			return row, &AuditStoreError{Err: err}
		}
		return sealed, nil
	}
	// The queue retries the insert; the store seals the row when it lands
	// (spec §2.1, §8). A durable emit must not return before the row is
	// persisted, so it takes the synchronous path.
	q := e.activeDrainer()
	switch {
	case durable:
	case q != nil && q.gen != gen:
		// Init is switching stores: store it inline in the new one.
	case q == nil && e.closed.Load():
		// After Close, rows are stored inline.
	case q == nil:
		// No queue to take the row, or to report it (spec §7 V-12).
		return e.storeRefused(ctx, store, gen, notice, row, "no_drainer")
	default:
		if testHookEnqueue != nil {
			testHookEnqueue()
		}
		res, err := q.submit(row)
		switch {
		case err != nil:
			// The queue is gone, so it reported nothing.
			return e.storeRefused(ctx, store, gen, notice, row, "enqueue_refused")
		case res.Queued:
			return row, nil
		case res.InsertToken != nil:
			// The queue refused the row and its event follows the settle.
			sealed, write, ferr := e.storeSettling(ctx, store, notice, e.out(), row)
			q.settle(*res.InsertToken, ferr)
			write()
			if ferr != nil {
				e.markWriteLost(store, gen)
				return row, nil
			}
			return sealed, nil
		case res.Stored:
			var sealed Row
			if json.Unmarshal(res.Row, &sealed) != nil {
				return row, nil
			}
			e.writeSealed(e.out(), sealed)
			return sealed, nil
		default:
			// Core's inline store failed, and it said so.
			e.markWriteLost(store, gen)
			return row, nil
		}
	}
	sealed, ferr := e.allocateAndStore(ctx, store, notice, e.out(), row)
	if ferr == nil {
		return sealed, nil
	}
	if durable {
		return row, &AuditStoreError{Err: ferr}
	}
	e.storeFailed(store, gen, row, ferr)
	return row, nil
}

// storeRefused stores a row no queue took inline. There is no fasten-core
// queue to report it through, so the engine sends the events a queue's
// refusal sends (spec drainer-conformance §4, §7 V-9 and V-12).
func (e *Engine) storeRefused(ctx context.Context, store AuditRepository, gen int64, notice *chainNotice, row Row, reason string) (Row, error) {
	e.drainerSysLog("error", "audit_drain_abandoned", map[string]any{"reason": reason, "row_id": row.ID})
	sealed, err := e.allocateAndStore(ctx, store, notice, e.out(), row)
	if err != nil {
		e.storeFailed(store, gen, row, err)
		return row, nil
	}
	e.drainerSysLog("info", "audit_drain_stored_inline", map[string]any{"row_id": row.ID})
	return sealed, nil
}

// storeFailed reports a row an inline store outside any queue lost: the
// error is swallowed, so the audit stream is marked degraded.
func (e *Engine) storeFailed(store AuditRepository, gen int64, row Row, err error) {
	e.markWriteLost(store, gen)
	e.drainerSysLog("error", "audit_sync_fallback_failed", map[string]any{
		// Type-only: see retention_purge_failed.
		"error_type": fmt.Sprintf("%T", err),
		"row_id":     row.ID,
	})
}

// useAuditStore returns the audit store and its generation, and counts an
// insert on the store until done is called; the store is not closed before
// then. The store is nil when there is none.
func (e *Engine) useAuditStore() (store AuditRepository, gen int64, notice *chainNotice, done func()) {
	e.storeMu.RLock()
	defer e.storeMu.RUnlock()
	if e.auditStore == nil {
		return nil, 0, nil, nil
	}
	e.auditInserts.Add(1)
	return e.auditStore, e.storeGen.Load(), e.unchained, e.auditInserts.Done
}

// currentAuditStore returns the audit store, or nil.
func (e *Engine) currentAuditStore() AuditRepository {
	e.storeMu.RLock()
	defer e.storeMu.RUnlock()
	return e.auditStore
}

// insertsDone returns a channel closed once the inserts counted in wg have
// returned. A nil wg counts none.
func insertsDone(wg *sync.WaitGroup) <-chan struct{} {
	done := make(chan struct{})
	if wg == nil {
		close(done)
		return done
	}
	go func() {
		wg.Wait()
		close(done)
	}()
	return done
}

// swapTransport makes x the transport and retires the previous one, which
// it returns with a channel closed once the pushes running on it, and on
// the transports it replaced, have returned.
func (e *Engine) swapTransport(x *Transport) (*Transport, <-chan struct{}) {
	prev := e.xport.Swap(x)
	if prev == nil {
		return nil, insertsDone(nil)
	}
	done := prev.retire(x)
	if prev.replaced != nil {
		done = allDone(done, prev.replaced)
	}
	if x != nil {
		x.replaced = done
	}
	return prev, done
}

// allDone returns a channel closed once every channel in chs is closed.
func allDone(chs ...<-chan struct{}) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		for _, ch := range chs {
			<-ch
		}
		close(done)
	}()
	return done
}

// GetTransport returns the active Transport (ring buffers + stdout). Nil before Init.
func (e *Engine) GetTransport() *Transport { return e.xport.Load() }

// GetQueueStats returns a snapshot of the queue state, or nil in raise mode.
func (e *Engine) GetQueueStats() *QueueStats {
	if q := e.activeDrainer(); q != nil {
		return q.stats()
	}
	return nil
}

// Flush blocks until pending audit rows drain, or timeout elapses.
func (e *Engine) Flush(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	e.drainerMu.Lock()
	retired := e.retired
	e.drainerMu.Unlock()
	if retired != nil && !waitUntil(retired, deadline) {
		return false
	}
	q := e.activeDrainer()
	if q == nil {
		return true
	}
	return q.flush(time.Until(deadline))
}

// Close flushes pending audit rows for up to half of timeout, then closes
// the queue, which gives each row it holds one more attempt. A row not
// stored once timeout has passed is reported lost on the sys stream. Call
// it on shutdown: Flush alone leaves a row that is still being retried
// unreported at exit.
//
// Close then stops retention and closes the stores Init opened from
// FASTEN_AUDIT_DSN, FASTEN_API_DSN and FASTEN_SYSLOG_DSN. Stores passed in
// Config are not closed. Until the next Init, which opens the DSN stores
// again, a sys or api row goes to the in-memory ring, and to its store only
// when that store was passed in Config. An audit row goes to stdout, and is
// stored only when its store was passed in Config: then it is inserted
// inline as it is emitted. A row for a store opened from FASTEN_AUDIT_DSN
// goes to stdout only, unsealed.
//
// Returns false if a row was lost, a store did not close, or a store call
// or purge was still running at timeout. Such a call is left to finish in
// the background: a row it was storing is reported lost then, and the DSN
// stores are closed once it returns. A second Close while one is running
// waits for it, up to its own timeout, and returns the same result. A later
// Close also waits, up to its own timeout, for stores an earlier Close left
// open, and returns false if they still are.
func (e *Engine) Close(timeout time.Duration) bool {
	e.drainerMu.Lock()
	if c := e.closing; c != nil {
		e.drainerMu.Unlock()
		select {
		case <-c.done:
			return c.ok
		case <-time.After(timeout):
			return false
		}
	}
	c := &closeCall{done: make(chan struct{})}
	e.closing = c
	e.drainerMu.Unlock()

	c.ok = e.close(timeout)
	e.drainerMu.Lock()
	e.closing = nil
	e.drainerMu.Unlock()
	close(c.done)
	return c.ok
}

// closeCall is a Close in progress; ok is set before done is closed.
type closeCall struct {
	done chan struct{}
	ok   bool
}

func (e *Engine) close(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	e.drainerMu.Lock()
	earlier := e.pendingClose
	e.drainerMu.Unlock()
	q := e.activeDrainer()
	// A row dead-lettered from here on is not stored either, also by a
	// queue q is retiring. Counted over the queues read now, so an Init
	// meanwhile adds none.
	var counted []*auditQueue
	if q != nil {
		counted = append(q.retiring(), q)
	}
	unstored := unstoredTotal(counted)
	e.closed.Store(true)
	e.Flush(timeout / 2)
	// From here an emit does not wait on a store opened from the
	// environment, however long a call already running on it takes.
	purged := e.cancelRetention()
	stores, inserts := e.releaseEnvStores()
	old := e.activeDrainer()
	retired := e.swapDrainer(nil, true)
	lost := false
	var retiring <-chan struct{}
	if old != nil {
		// Core closes the queues old is retiring within the same deadline.
		pumps := append(old.retiring(), old)
		// The last quarter is the pumps': the close's events, the lost
		// rows' among them, are on the sys stream when Close returns.
		closeBy := deadline.Add(-time.Until(deadline) / 4)
		rep := old.close(time.Until(closeBy))
		lost = len(rep.LostRowIDs) > 0
		var running []<-chan struct{}
		for _, p := range pumps {
			// A pump of a stopped queue that is not done by the deadline
			// writes its last lines later; only a store call still running
			// keeps the stores open.
			if !waitUntil(p.done, deadline) && (!rep.Stopped || p.storing.Load() > 0) {
				running = append(running, p.done)
			}
		}
		if len(running) > 0 {
			retiring = allClosed(running)
		}
		if !isClosed(retired) {
			// Flush on a queue a later Init opens must not wait on these.
			e.drainerMu.Lock()
			if e.retired == retired {
				e.retired = nil
			}
			e.drainerMu.Unlock()
		}
	}
	if !waitUntil(purged, deadline) || retiring != nil || !waitUntil(inserts, deadline) {
		// The old queue, a purger or an insert still uses the stores.
		out := e.out()
		pending := make(chan struct{})
		e.drainerMu.Lock()
		e.pendingClose = pending
		e.drainerMu.Unlock()
		go func() {
			<-purged
			if retiring != nil {
				<-retiring
			}
			<-inserts
			e.closeStores(out, stores)
			if earlier != nil {
				<-earlier
			}
			e.drainerMu.Lock()
			if e.pendingClose == pending {
				e.pendingClose = nil
			}
			e.drainerMu.Unlock()
			close(pending)
		}()
		return false
	}
	closed := e.closeStores(e.out(), stores)
	if earlier != nil && !waitUntil(earlier, deadline) {
		return false
	}
	return !lost && unstoredTotal(counted) == unstored && closed
}

// unstoredTotal is the rows dead-lettered or lost by the queues qs.
func unstoredTotal(qs []*auditQueue) int64 {
	var n int64
	for _, q := range qs {
		n += q.unstoredTotal()
	}
	return n
}

// waitUntil waits for done to be closed until deadline, and reports whether
// it was.
func waitUntil(done <-chan struct{}, deadline time.Time) bool {
	select {
	case <-done:
		return true
	default:
	}
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

func isClosed(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// allClosed is a channel closed once every channel in chans is.
func allClosed(chans []<-chan struct{}) <-chan struct{} {
	all := make(chan struct{})
	go func() {
		for _, c := range chans {
			<-c
		}
		close(all)
	}()
	return all
}

// marshalWithShape encodes row plus a "shape" key without modifying row. The
// ring holds rows by reference, so writing to row would race readers.
func marshalWithShape(row map[string]any, shape string) ([]byte, error) {
	out := make(map[string]any, len(row)+1)
	for k, v := range row {
		out[k] = v
	}
	out["shape"] = shape
	return json.Marshal(out)
}

// LogSys writes a structured {shape:"sys"} line via this Engine.
func (e *Engine) LogSys(ctx context.Context, level, event string, kv []any) {
	row := SyslogRow{
		"level":      level,
		"event":      event,
		"timestamp":  canonicalTS(time.Now()),
		"request_id": RequestIDFromContext(ctx),
		"service_id": e.config().serviceID,
	}
	for i := 0; i+1 < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			continue
		}
		row[k] = kv[i+1]
	}
	// Uniform PII scrub — key-pattern redactor over both structured kv and
	// stdout NDJSON, so caller-supplied secrets (fasten.LogError(ctx,
	// "auth_failed", "password", pw)) never hit stdout, the ring, or the
	// persistent store. PushSyslog would redact anyway; scrub the local
	// copy up front so the stdout NDJSON also sees the redacted form.
	row = SyslogRow(e.redactLine(row, "sys"))
	x := e.xport.Load()
	if x != nil {
		x.PushSyslog(row)
	}
	if b, err := marshalWithShape(row, "sys"); err == nil {
		x.writeLine(string(b))
	}
}

// ResetForTests resets all runtime state to pre-Init defaults. Tests only.
func (e *Engine) ResetForTests() {
	e.uninstallDrainer()
	e.stopRetention()
	stores, inserts := e.releaseEnvStores()
	<-inserts
	e.closeStores(e.out(), stores)
	e.conf.Store(nil)
	e.storeMu.Lock()
	e.auditStore = nil
	e.auditInserts = nil
	e.apiStore = nil
	e.syslogStore = nil
	e.persistedStreams = nil
	e.unchained = nil
	e.auditChainUnavailable.Store(false)
	e.storeMu.Unlock()
	e.swapTransport(nil)
	e.closed.Store(false)
	e.auditWriteSwallowed.Store(false)
	e.redact.Store(nil)
}

// SearchEnabled reports whether free-text search is enabled.
func (e *Engine) SearchEnabled() bool { return e.config().searchEnabled }

// isTruthy parses a boolean-ish env value ("1", "true", "yes", "on").
func isTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// newDrainer opens a queue for store, replacing old if set, with the
// engine's current transport and service id, and the store generation and
// audit_chain_unavailable notice Init attached store with. Nil if it could
// not open.
func (e *Engine) newDrainer(store AuditRepository, gen int64, notice *chainNotice, config map[string]any, old *auditQueue) *auditQueue {
	q, err := openQueue(e, store, gen, notice, config, old)
	if err != nil {
		e.drainerSysLog("error", "audit_drainer_install_failed",
			map[string]any{"error_type": fmt.Sprintf("%T", err)})
		return nil
	}
	return q
}

// queueConfig is the fasten-core queue config for cfg. A setting left at
// zero is left out, so core's default applies.
func queueConfig(cfg Config) map[string]any {
	c := map[string]any{"retry_jitter": !cfg.DisableQueueJitter}
	for k, v := range map[string]int64{
		"capacity":         int64(cfg.QueueCapacity),
		"retry_initial_ms": cfg.QueueRetryInitial.Milliseconds(),
		"retry_max_ms":     cfg.QueueRetryMax.Milliseconds(),
		"max_attempts":     int64(cfg.QueueDrainMaxAttempts),
	} {
		if v > 0 {
			c[k] = v
		}
	}
	return c
}

// swapDrainer installs next (nil removes the queue). With retire set,
// Flush waits for the queue it replaced, and the queues that one was
// retiring, until their pumps are done; the caller retires it. Otherwise
// next replaced it in fasten-core, and next's flush covers it. It returns
// what Flush now waits on.
func (e *Engine) swapDrainer(next *auditQueue, retire bool) <-chan struct{} {
	e.drainerMu.Lock()
	defer e.drainerMu.Unlock()
	old := e.drainer
	e.drainer = next
	if old != nil && retire {
		e.retired = old.done
		if chain := old.retiring(); len(chain) > 0 {
			dones := []<-chan struct{}{old.done}
			for _, r := range chain {
				dones = append(dones, r.done)
			}
			e.retired = allClosed(dones)
		}
	}
	return e.retired
}

// testHookStoreSwitched, when set, runs in Init once emits use the new
// audit store, before the new queue is installed.
var testHookStoreSwitched func()

// testHookRetire, when set, runs in Init once the new queue is installed,
// before the old one is retired.
var testHookRetire func()

// testHookEnqueue, when set, runs in an emit before it submits its row.
var testHookEnqueue func()

// uninstallDrainer removes the queue and closes it, waiting for its pump.
func (e *Engine) uninstallDrainer() {
	old := e.activeDrainer()
	e.swapDrainer(nil, true)
	if old != nil {
		old.close(time.Hour)
		<-old.done
	}
}

func (e *Engine) activeDrainer() *auditQueue {
	e.drainerMu.Lock()
	defer e.drainerMu.Unlock()
	return e.drainer
}

// allocateAndStore inserts the row through the store's
// AllocateAndInsertOriginated (spec §2.1) and writes the sealed row to
// stdout (spec §8).
func (e *Engine) allocateAndStore(ctx context.Context, store AuditRepository, notice *chainNotice, out sysOut, row Row) (Row, error) {
	sealed, write, err := e.storeUnwritten(ctx, store, notice, out, row)
	write()
	return sealed, err
}

// chainNotice is whether audit_chain_unavailable was logged for the store
// one Init attached. Rows carry the notice of the Init their store was read
// with.
type chainNotice struct {
	logged atomic.Bool
}

// allocator is an audit store that seals the rows it stores (spec §2.1).
type allocator interface {
	AllocateAndInsertOriginated(context.Context, Row, Sealer) (Row, error)
}

// storeUnwritten stores row as allocateAndStore does, and returns the
// writes of its lines instead of making them. A queue settles the row's
// insert before writing: an Output that emits must not wait on the slot
// its own row still holds.
//
// Falls back to the plain Insert for adopter stores without the interface,
// and says so once per init: their rows are unsealed, so none of them is
// covered by the chain. notice is that of the Init that attached store.
func (e *Engine) storeUnwritten(ctx context.Context, store AuditRepository, notice *chainNotice, out sysOut, row Row) (Row, func(), error) {
	a, ok := store.(allocator)
	if !ok {
		write := func() {}
		if notice != nil && notice.logged.CompareAndSwap(false, true) {
			write = func() {
				e.sysLogTo(out, "error", "audit_chain_unavailable", map[string]any{
					"store":  fmt.Sprintf("%T", store),
					"reason": "store has no AllocateAndInsertOriginated (spec 2.1); rows written unsealed",
				})
			}
		}
		return row, write, store.Insert(ctx, row)
	}
	// A copy taken before the store sees the row, so a store that changes
	// it, its Detail included, cannot have the change sealed.
	own := cloneRow(row)
	seal := func(prevHash string, monotonicSeq int64) (Row, error) {
		r := cloneRow(own)
		r.MonotonicSeq = monotonicSeq
		return sealRow(prevHash, r)
	}
	sealed, err := a.AllocateAndInsertOriginated(ctx, row, seal)
	if err != nil {
		return row, func() {}, err
	}
	return sealed, func() { e.writeSealed(out, sealed) }, nil
}

// checkAllocator refuses a store whose AllocateAndInsertOriginated does not
// take a Sealer, such as one written for the (ctx, Row) form: it would
// still compile as an AuditRepository and store every row unsealed.
func checkAllocator(store AuditRepository) error {
	if store == nil {
		return nil
	}
	m := reflect.ValueOf(store).MethodByName("AllocateAndInsertOriginated")
	if !m.IsValid() {
		return nil
	}
	if _, ok := store.(allocator); ok {
		return nil
	}
	return fmt.Errorf("fasten.Init: audit store %T has AllocateAndInsertOriginated as %s, "+
		"want func(context.Context, fasten.Row, fasten.Sealer) (fasten.Row, error): "+
		"store the row seal returns, or every row is stored unsealed", store, m.Type())
}

// cloneRow is row sharing nothing with it: Detail copied all the way down,
// and its pointers pointing to copies.
func cloneRow(row Row) Row {
	r := row
	if row.Detail != nil {
		r.Detail = cloneValue(reflect.ValueOf(row.Detail)).Interface().(map[string]any)
	}
	if row.TenantID != nil {
		t := *row.TenantID
		r.TenantID = &t
	}
	if row.ShippedAt != nil {
		t := *row.ShippedAt
		r.ShippedAt = &t
	}
	return r
}

// cloneValue copies v's maps, slices and pointers, at every depth.
func cloneValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		c := reflect.New(v.Type()).Elem()
		c.Set(cloneValue(v.Elem()))
		return c
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		c := reflect.MakeMapWithSize(v.Type(), v.Len())
		for it := v.MapRange(); it.Next(); {
			c.SetMapIndex(it.Key(), cloneValue(it.Value()))
		}
		return c
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		c := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := range v.Len() {
			c.Index(i).Set(cloneValue(v.Index(i)))
		}
		return c
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		c := reflect.New(v.Type().Elem())
		c.Elem().Set(cloneValue(v.Elem()))
		return c
	default:
		return v
	}
}

// storeSettling is storeUnwritten for a row whose insert token is settled
// with the outcome: a panicking store is a failed insert, so the token is
// settled and the queue can still close.
func (e *Engine) storeSettling(ctx context.Context, store AuditRepository, notice *chainNotice, out sysOut, row Row) (sealed Row, write func(), err error) {
	sealed, write = row, func() {}
	defer func() {
		if r := recover(); r != nil {
			sealed, write, err = row, func() {}, fmt.Errorf("store panicked: %v", r)
		}
	}()
	return e.storeUnwritten(ctx, store, notice, out, row)
}

// writeSealed writes a row the store sealed to stdout (spec §8).
func (e *Engine) writeSealed(out sysOut, sealed Row) {
	if out.xport != nil && sealed.Hash != "" {
		out.xport.WriteAudit(rowToMap(sealed))
	}
}

// markWriteLost records that a row did not reach store, of store generation
// gen: durable history has a hole. The engine flag only covers its current
// store; re-init onto another store clears it, onto the same store keeps it.
func (e *Engine) markWriteLost(store AuditRepository, gen int64) {
	if gen == e.storeGen.Load() {
		e.auditWriteSwallowed.Store(true)
	}
	if nwf, ok := store.(interface{ NoteWriteFailure() }); ok {
		nwf.NoteWriteFailure()
	}
}

// sameStore reports whether a and b are the same store. Unlike a == b it
// does not panic on a store type that isn't comparable; such a store counts
// as a different one.
func sameStore(a, b AuditRepository) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	t := reflect.TypeOf(a)
	return t == reflect.TypeOf(b) && t.Comparable() && a == b
}

// isTypedNil reports whether v is nil or holds a nil pointer, map, slice,
// func, channel or interface.
func isTypedNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		return rv.IsNil()
	}
	return false
}

// sysOut is where a sealed row's stdout line and sys events go: the engine's
// current transport, or the one a drainer captured at install.
type sysOut struct {
	xport     *Transport
	serviceID string
}

func (e *Engine) out() sysOut { return sysOut{e.xport.Load(), e.config().serviceID} }

// drainerSysLog writes an internal event to the sys stream and to stderr.
func (e *Engine) drainerSysLog(level, event string, fields map[string]any) {
	e.sysLogTo(e.out(), level, event, fields)
}

func (e *Engine) sysLogTo(out sysOut, level, event string, fields map[string]any) {
	row := SyslogRow{
		"level":      level,
		"event":      event,
		"timestamp":  canonicalTS(time.Now()),
		"request_id": "",
		"service_id": out.serviceID,
	}
	for k, v := range fields {
		row[k] = v
	}
	// Fields commonly include an "error" carrying a driver error string
	// that can quote the offending row value (Postgres NotNullViolation
	// cites the column). Redact the local copy before both the transport
	// push AND the direct stderr write — PushSyslog would redact its
	// own copy, but the stderr line uses this local `row`.
	row = SyslogRow(e.redactLine(row, "sys"))
	if out.xport != nil {
		out.xport.PushSyslog(row)
	}
	if b, err := marshalWithShape(row, "sys"); err == nil {
		fmt.Fprintln(os.Stderr, string(b))
	}
}
