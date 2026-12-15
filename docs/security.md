# fasten threat model

**Version:** 1.0.0-beta  
**Last reviewed:** 2026-11-15  
**Scope:** Python (reference SDK), Go, JS/TS, Rust, C++, Swift

This document covers the security model of the fasten SDK: what it protects, what it explicitly does not protect, and the attack surfaces to consider when embedding fasten in a production service.

---

## 1. System overview

fasten is a library, not a standalone service. It runs inside the adopter's process and writes to:

- **stdout**: NDJSON audit, sys and api rows (the "ring transport")
- **an optional audit store**: a SQLite file or Postgres database, configured with `FASTEN_AUDIT_DSN` (Python, JS and Go) or a store passed to `init()` (every SDK; JS has `SqliteStore` and `PostgresStore`). Without one, audit rows go to stdout only.

The runtime layout:

```
[ External caller / end-user ]
          │  HTTP request
          ▼
[ Adopter service process ]
   ├── fasten.emit() / log.*       ← SDK runs HERE, inside the adopter process
   ├── ring transport → stdout     ← captured by log aggregator (out of scope)
   └── audit store (SQLite/PG)     ← local file or network DB
          │
          ▼
[ fasten reader / query endpoints ]
   └── mounted at /api/v1/logs/*   ← served by the adopter's HTTP framework
```

**Trust boundary 1, process and store:** The audit store is trusted infrastructure. A compromised store (for example a shared Postgres server another tenant can write to) is outside fasten's threat model. fasten assumes the adopter controls the store.

**Trust boundary 2, caller and reader endpoints:** The reader routes (`/audit`, `/audit/doctor`, `/correlate`, `/search`, `/sys`, `/api`, `/topology` in Python, Go, JS, Rust and C++, all under the mount prefix) return raw audit data. Each reader needs an authentication choice when it is built, and the adopter supplies the authentication (section 2.3). An unauthenticated mount on a network interface is a misconfiguration.

**Trust boundary 3, emit and row content:** `fasten.emit()` accepts a `detail` dict from the adopter. The SDK redacts it before the row is written, but the adopter controls which keys and values go in. fasten does not check application-level correctness; it only removes recognisable secret shapes.

**Trust boundary 4, replication senders:** Replication ingest stores each row under the `source_node_id` the row carries. It verifies the row's chain, but it does not authenticate who delivered it. Only trusted senders may deliver rows to an aggregator: authenticate the transport, and accept a node's rows only from that node.

**What the hash chain covers:** Python, Go, Rust, JS, C++ and Swift seal audit rows into a per-node hash chain when they write to a bundled audit store (SQLite or Postgres; Swift has SQLite only). A service with its own audit store gets sealed rows only if that store stores the rows fasten-core seals: each SDK hands the store's insert a seal bound to the row, and no fasten SDK API seals a row its caller hands it. fasten-core's C ABI exports `fasten_chain_seal`, so a caller can mint a hash over content of its choosing, and checkpoints are what detect a chain rebuilt that way. The SDK logs `audit_chain_unavailable` at init when the store does not seal. On sealed rows, verification detects an edited, removed or reordered row inside the chain, and a node with rows but no sealed row does not verify, since the chain covers none of them. Verification runs only when it is called (`verify_chain` in Python, `VerifyChain` in Go, `fasten::verify_chain` in Rust and C++, `verifyChain` in JS): reading rows through `/audit` does not check them, and `/audit/doctor` checks only the latest 50 rows. A row whose `detail` and `detail_salt` were both cleared still verifies, because that is what redaction writes, so an erased `detail` can't be told apart from a redaction. Redaction works because rows are sealed in canonical form `"2"`, which hashes a salted commitment to `detail` rather than `detail` itself (`spec/chain-replication.md` §1.4). It is how personal data is removed under retention: a row whose code is marked `pii_in_detail`, or has retention class `short`, can have its `detail` cleared after a shorter period than the rest of the audit trail, and each redaction writes an `AUDIT_ROW_REDACTED` row (`spec/chain-replication.md` §7). Deleting such a row from the middle of the chain instead breaks it and reads as tampering. Detecting rows removed from the start or end of a chain, or a chain whose hashes were removed or rebuilt by someone who can write to the store, needs checkpoints published outside the store (`spec/chain-replication.md` §9), which Python, Go, Rust and JS publish and verify against (`verify_chain(rows, checkpoints=...)`, `VerifyChainWithCheckpoints`, `fasten::verify_chain_with_checkpoints`, `verifyChain(rows, { checkpoints })`).

---

## 2. Attack surfaces

### 2.1 PII and secrets in emit() detail

**Description:** An adopter calls `fasten.emit(code=..., detail={"user_email": "alice@example.com", "token": "sk_live_..."})`. Without redaction, secrets land in the audit store.

**Mitigations in place:**

- *Key-pattern redaction (all SDKs):* Values whose keys match a case-insensitive regex covering `password`, `passphrase`, `token`, `secret`, `authorization`, `api_key`, `access_key` / `accessKey`, `session_id` / `sessionId`, a key ending in `_pwd` or `-pwd`, a key ending in `dsn` and related patterns are replaced with `"***"` before the row is written to stdout or the store. The patterns are listed in `spec/row-schema.json`. The list that redacts is kept by hand in `fasten-core/src/redact.rs`, which every SDK redacts with. `spec/codegen.py --check`, which CI and the release workflow run, checks that it matches `spec/row-schema.json`, and `spec/redact-conformance.json`, which the Python, Go, C++, JS and Swift test suites run, checks that they redact the same way.

- *Value-shape redaction (Python, Go, JS, Rust, C++, Swift; added in v1.0.0-beta):* String values not already redacted by the key-pattern pass are checked against known secret shapes: JWT (three-segment base64url), PEM private key block, AWS access key (`AKIA`/`ASIA`), GitHub tokens (`ghp_`/`ghs_`/etc. and `github_pat_`), Stripe live secret (`sk_live_`), OpenAI key (`sk-`/`sk-proj-`), Slack token (`xoxa-`, `xoxb-`, `xoxp-`, `xoxo-`, `xoxs-`, `xoxr-`), a URL with `user:password@` or `:password@`, an Authorization value (`Bearer` and a credential containing a digit or `+`, `/`, `=`; `Basic` and base64 that decodes to UTF-8 `user:password` with no control characters; an empty user needs a password of 16 or more characters), and credit-card numbers that start like a card (3, 4, 5, 6; 2200–2205, 2221–2720, 8100–8299, 8600, 9704, 9792, 9860, 1946; or 1 with 15 digits) and pass the Luhn checksum anywhere in the string, written unbroken or in a card layout (4-4-4-4 with an optional 1–3 digit tail, 4-6-5, 4-6-4) split by any whitespace or dashes. A layout is tried only at the start or end of a run of digit groups. Digits joined to a letter or `_` are treated as part of an id, and the unbroken digits after a decimal point (`7.6119…`) as a fraction. A bare `key`, `auth` or `pwd` key is not matched; add such keys with `extra_redact_keys`. Matches are replaced with type-hinting tokens (`***JWT***`, `***CC***`, etc.).
- *Card numbers sent as numbers (opt-in, off by default):* with the option on (`FASTEN_REDACT_NUMBERS=1`, or `redact_numbers` / `RedactNumbers` / `redactNumbers` in each SDK's init settings; an explicit setting wins over the variable), a number with no fractional part (an integer, or a whole-number float such as `4111111111111111.0`) whose integer digits pass the card check above becomes the string `***CC***`. No other value shape applies to numbers, and floats with a fractional part, booleans and null are kept. The check also matches numbers that are not cards: about 1 in 20 random 13 to 19 digit numbers pass it (about 1 in 10 of those starting with 4), so order numbers and other long ids can be replaced too. A matched value is replaced before the row is sealed, so it cannot be recovered. With the option off, numbers are kept as sent.

- *Size cap (Python, Go, JS, Rust, C++, Swift):* a `detail` or log line over `FASTEN_MAX_DETAIL_BYTES` (default 64 KiB) is replaced by a truncation marker (`_truncated`, `_truncated_bytes`, `_max_detail_bytes`, `_summary`) and its content is not written.

- *Structlog processor:* `fasten.redactor().as_structlog_processor()` applies the same two-pass redaction to structlog's event dict, so log lines that reach `fasten.log.*` get the same scrubbing.

**Not mitigated:**

- High-entropy strings that match no named shape (random UUIDs, custom token formats). Adopters with custom secret shapes should call `fasten.init(extra_redact_keys=[...], extra_value_redact_patterns=[...])`.
- Secrets inside longer natural-language strings (e.g. `"error: invalid token eyJ..."`). The value-shape scanner uses `search()`, not a full-string match, so embedded JWTs are caught, but unusual wrapping can defeat shape detection for formats without a named rule.
- Base64-encoded secrets (double-encoded PII is not detected).

---

### 2.2 SQL injection in filter parameters

**Description:** Reader endpoints (`GET /audit?actor=...&code=...`) pass caller-supplied strings into SQL queries. With string interpolation, a malicious value could alter the query.

**Mitigations in place:**

- Every SDK's stores are fasten-core's (`fasten-core/src/store/`), and every filter parameter in them is passed as a numbered bind parameter (`?1` for SQLite, `$1` for Postgres). The `WHERE` clause is built from a list of static predicate strings; only values come from caller input, never column names or operators.
- `LIMIT` and `OFFSET` are bound parameters, not interpolated.

**Not mitigated:**

- The table name (with an optional `schema.` prefix on Postgres) is set at `init()` time from trusted configuration, such as the DSN's `?table=` parameter or the store constructor, never from request parameters. fasten-core interpolates it into the `CREATE TABLE` / `SELECT` statements, because SQLite and Postgres do not support bind parameters for table names. Every store open checks it first with `validate_table_name`, which takes only a plain SQL identifier with an optional `schema.` prefix (Swift takes plain names only), but table and schema names must still be treated as trusted configuration and never built from attacker-controlled data.

---

### 2.3 Reader endpoint authentication

**Description:** The reader returns raw audit rows, including actor, target and detail fields. An unauthenticated reader on a public interface exposes the audit trail.

**Mitigations in place:**

- Python: `fasten.reader.router()` requires a `dependencies=` argument, such as `[Depends(require_admin)]` or the bundled `fasten.reader.require_bearer()`. FastAPI applies it to every route, including `/audit/doctor`. Calling `router()` without it raises at startup; mounting without auth takes an explicit `dependencies=[]`. A router mounted with `dependencies=[]` writes a `reader_no_auth_exposed` warning the first time it serves a request on a non-loopback local address.
- Go: `NewReader` requires `WithAuth(middleware)`, for example `fasten.NewReader(fasten.WithAuth(fasten.RequireBearer("FASTEN_READER_TOKEN")))`, or `WithoutAuth()`, and panics with neither. `RequireBearer` panics at startup when the variable is unset. A reader built `WithoutAuth()` writes a `reader_no_auth_exposed` warning the first time it serves a request on a non-loopback local address.
- JS: `reader({ auth })` from `fasten-sdk/reader` requires `auth`: `{ bearer: token }` (or `requireBearer()`, which throws when `FASTEN_READER_TOKEN` is unset), `{ verify: fn }`, or the explicit opt-out `"none"`. It throws when the reader is built without one. A reader built with `"none"` writes a `reader_no_auth_exposed` warning the first time it serves a request on a non-loopback local address. With `bearer` the `Authorization` header must start with exactly `Bearer ` and the rest must equal the token, compared in constant time. A `verify` function must return exactly `true`; anything else is a 401 and a throw is a 500 without its message. The check runs before the tenant scope and the query parameters, so an unauthenticated caller gets a 401, never a 422.
- JS: the reader matches the request path as sent (`req.url` up to `?`), which is what Node and Express route on, so a guard in front of it that checks the raw path sees the path the reader serves. A path with an empty, `.` or `..` segment, a backslash, or `%2e`, `%2f` or `%5c` is not served.
- Rust: `fasten::reader::Reader::builder()` needs `.auth(...)`: `Auth::bearer(token)` (or `require_bearer("FASTEN_READER_TOKEN")`, which fails when the variable is unset or empty), `Auth::verify(fn)`, or the explicit opt-out `Auth::None`; `build()` fails without one and with an empty token. A reader built with `Auth::None` writes a `reader_no_auth_exposed` warning the first time it serves a request on a non-loopback local address (`local_addr`). The bearer check is as in JS, with the token compared in constant time; a `verify` function that panics is a 401. Authentication runs before the tenant scope and the query parameters, and the reader matches the path as sent, refusing the same paths as JS.
- C++: `fasten::reader::simplehttp::start(port, prefix, auth)` and `mount()` require an auth function and throw on an empty one; `no_auth()` is the explicit opt-out. Routes mounted with `no_auth()` write a `reader_no_auth_exposed` warning the first time they serve a request on a non-loopback local address. `start()` binds every address, so `start()` with `no_auth()` writes it once the server listens, naming `*:port` with the port it got; a server that fails to start writes none. With another server, check the caller before calling the `fasten::reader::handle_*` functions.
- A reader mounted on the app's own server judges the no-auth warning by the request's local address, the address its connection came in on, not the address the server binds: a reader bound to `0.0.0.0` does not warn for a loopback connection and warns on the first request that arrives on another interface. C++ `simplehttp::start()` starts a server of its own that binds every address, so it warns once it listens. The warning is written once per reader.
- Python: the router docstring leads with the authenticated example and states that the router has no auth of its own. The unauthenticated, trusted-network mount is the secondary example.

**Not mitigated:**

- fasten checks a credential only with its bundled shared-token helpers (`require_bearer()` in Python, `RequireBearer` in Go, `{ bearer }` / `requireBearer()` in JS, `Auth::bearer` / `require_bearer()` in Rust), which compare one static token. Anything else, such as user identity, roles or token expiry, is the adopter's dependency, middleware or `verify` function. A Python router mounted with `dependencies=[]`, a Go reader built with `WithoutAuth()`, a JS reader built with `auth: "none"`, a Rust reader built with `Auth::None`, and a C++ reader started with `no_auth()` all serve every route to any caller. This is a deployment concern rather than a library concern, but treat the reader routes like any internal admin endpoint.
- The `/audit/doctor` endpoint returns queue depth, store row count and init parameters. This is less sensitive than audit rows but should still be gated. With a tenant scope it counts only the caller's rows and leaves out the host `tenant_id` and the row a chain break is on; in JS and Rust a scoped doctor reports only the caller's data, so the queue, ring depths, process id, host service and node ids and store type are `null` as well. Store errors go to the service log, not the response.

---

### 2.4 Cross-tenant row access

**Description:** In a multi-tenant deployment where several tenants share one audit store, a query without a `tenant_id` filter returns rows for all tenants.

**Mitigations in place:**

- The `tenant_id` column is part of the row schema and is stored in the audit table, and in the api and sys tables, which a tenant-scoped read filters on. Every SDK puts its configured `tenant_id` on the sys and api rows it writes, as on audit rows, and it wins over a `tenant_id` the row carries; one process serving several tenants uses one engine per tenant (`spec/persistent-streams.md` §2.1). The `query()` / `count()` methods accept `tenant_id` as a filter.
- The reader accepts a `tenant_scope` hook (`router(tenant_scope=...)` in Python, `NewReader(WithAuth(mw), WithTenantScope(...))` in Go, `reader({ auth, tenantScope })` in JS, `Reader::builder().tenant_scope(...)` in Rust, the tenant function of `fasten::reader::simplehttp::mount()` or the `handle_*` overloads that take a tenant in C++) that resolves the caller's tenant from the authenticated request. When it is set, every reader endpoint ignores any caller-supplied `?tenant_id=` and scopes results to the resolved tenant. `enforce_tenant_isolation=True` (Go: `EnforceTenantIsolation()`, JS: `enforceTenantIsolation: true`, Rust: `.enforce_tenant_isolation()`) refuses to build the reader without the hook; in C++ `fasten::reader::enforce_tenant_isolation()` makes every `handle_*` call without a tenant answer 401.
- A reader built without the hook serves the tenant a request names. It writes a `reader_tenant_unscoped` warning to the sys stream and stderr, once per reader, the first time it answers an `/audit` request whose `?tenant_id=` is not empty with rows from an audit store. The line carries the request's full path, mount prefix included. A request that gets a 401 or a 422, or a reader with no audit store, does not write it, and a reader built with the hook never does. In Go the warning comes from `NewReader`; the handlers used outside it do not write it. In C++ it comes from routes mounted without a tenant function, and not while `enforce_tenant_isolation()` is on; the `handle_*` functions called directly do not write it.
- In Python, Go, JS and Rust the reader applies the tenant scope to every row it returns: audit rows from `/audit`, `/correlate` and `/search` are checked against the tenant after the store's `tenant_id` filter, as sys and api rows and `/topology` rows are, so a custom store that ignores `tenant_id` does not widen a read. Under a scope these readers take counts only from the ring and fasten's own stores: with a store of your own, the scoped `/audit` `total`, the `/correlate` `totals` and `truncated` and the `/audit/doctor` store `rows` are `null`, so they never disclose another tenant's count.
- Adopters can also enforce per-tenant filtering in their own auth dependency by extracting the tenant from the authenticated identity and passing it explicitly to `fasten.audit_store().query(tenant_id=...)` (JS: `store.query({ tenantId })`).
- Tenant isolation is covered by tests (`python/tests/test_multitenant.py`, `python/tests/test_tenant_scope.py`, `go/tenant_scope_test.go`, `js/test/reader.test.mjs`, `js/test/reader_stores.test.mjs`, `rust/src/reader_tests.rs`, `cpp/tests/reader_scope_smoke.cpp`, `cpp/tests/reader_routes_smoke.cpp`). The Python, Go and C++ tests run on in-memory SQLite. The JS tests run on in-memory stores, SQLite and Postgres, and the Rust tests on SQLite and Postgres. The Postgres halves run in CI, where `FASTEN_REQUIRE_POSTGRES=1` makes a missing database a failure.

**Not mitigated:**

- fasten does not enforce tenant isolation on its own. There is no row-level security in the SQLite or Postgres schema. Without a `tenant_scope` hook, the reader honours `?tenant_id=` from the query string as-is, so a tenant could query another tenant's rows by substituting a different `tenant_id`.

---

### 2.5 Credentials in stack traces and log messages

**Description:** Exception stack traces, debug log lines, or framework-generated request logs may contain secret values that reach the sys ring or the audit `detail` field.

**Mitigations in place:**

- The spdlog, glog and Boost.Log C++ shims apply the same two-pass redaction to log message strings before pushing to the sys ring.
- `fasten.shim.stdlib.LoggingHandler` redacts the whole row it builds from a stdlib `LogRecord`: the `extra` fields get key-pattern and value-shape redaction, and the formatted message is checked against the value-shape rules.
- `fasten.shim.structlog.configure()` installs the redactor processor into structlog's chain, which applies the key-pattern and value-shape passes to the event dict's payload fields and the value-shape pass to `event` itself. Its `extra_redact_keys` apply to the stdlib bridge it installs too.
- JS and Swift log helpers, and the JS queue's events on stderr, redact the whole line, message included, as Go and Python do.
- `fasten doctor` does not print the store DSN; `--json` reports `detail.backend`.
- Errors about a store DSN (unsupported scheme, no path, a Postgres connection string that can't be parsed) name no part of the DSN. The fasten-core stores (Python, Go, JS, Rust and C++) parse the string before connecting, and a SQLite file that cannot be opened is reported without its path. In JS, Python and Go an audit DSN with an unknown scheme is an error, as a stream DSN is, and so is libpq's keyword form: the error names a scheme only when the DSN has one, and no file is created. Go's error for a store from a DSN that cannot be opened names the variable, scheme and error type, not the store's message.
- JS `apiLogger` stores the request path as sent, without the query string. Path segments can carry ids or tokens; apiLogger can rewrite the stored path (`path: (req) => string`). A client-supplied `X-Request-ID` is stored as sent and is not authenticated, in Python, Go and JS; in JS a request id that looks like a sentinel is not taken from the client.
- The C++ fallback that calls the audit sink directly logs the first line of a store error.

**Postgres connections and TLS:** set `sslmode` in the DSN. Where the default is `prefer` (the Rust SDK and fasten-core, so the Python, Go, JS and C++ stores), it uses TLS when the server offers it, without checking the server certificate, and otherwise connects in plaintext; it does not protect against an active attacker on the network.

- Use `sslmode=verify-full` in every SDK: it encrypts and checks the server certificate and host name in the Rust SDK and the fasten-core store (`fasten_store_connect`), which the Python, Go, JS and C++ Postgres stores are.
- `sslmode=require` checks the certificate and host name in the Rust SDK and fasten-core (so Python, Go, JS and C++). `verify-ca` checks the certificate but not the host name.
- A DSN with only `hostaddr` uses TLS as libpq does: the Rust SDK and fasten-core check the certificate against that address.
- CI runs fasten-core against a Postgres that accepts only TLS (`fasten-core/tests/store_tls.rs`): `sslmode=require` connects once the certificate is trusted and refuses an untrusted certificate or an address the certificate does not name, and a plaintext connection is refused with the server's reason.

**Not mitigated:**

- Exception messages the adopter puts in `detail` (e.g. `detail={"error": str(exc)}`) may contain secrets if the exception string does. fasten catches recognised shapes but cannot catch every pattern.
- Stack traces passed as strings to `fasten.log.error()` or `emit(detail={"traceback": ...})` are value-shape scanned but not parsed, so a secret inside a traceback frame string is caught only if it matches a known shape.

---

### 2.6 Deserialization of detail payloads

**Description:** The `detail` field is a free-form dict. If fasten serialised and deserialised it with an unsafe mechanism (pickle, or YAML with `Loader=yaml.Loader`), a crafted payload could execute code.

**Mitigations in place:**

- `detail` is serialised to JSON (stdlib `json.dumps`) for storage and stdout. JSON has no execution semantics.
- The catalog YAML loader (`fasten.codes.load()`) uses `yaml.safe_load()`, which does not construct arbitrary Python objects.
- The reader turns stored JSON back into Python dicts with `json.loads()`. No pickle, no `yaml.load` with an unsafe loader, no `eval`.

**Not mitigated:**

- A value in `detail` that is not JSON-serialisable (such as a class instance) makes `emit()` raise `TypeError`. It does not silently succeed or execute code. This is a fail-safe rather than a mitigation, but the failure mode is a visible error.

---

### 2.7 Path traversal in reader endpoints

**Description:** Reader endpoints take path or query parameters. If a parameter were used to build a file path or include name, a traversal attack could read arbitrary files.

**Mitigations in place:**

- Reader route parameters (`request_id`, `code`, `domain`, `actor`, `target`, `since`, `until`, `limit`, `offset`) are all SQL bind parameters. None is used to build a file system path.
- The SQLite DSN (`sqlite:///./fasten-audit.db`) is set at `init()` time from trusted configuration, not from request parameters.

**Not mitigated:**

- None identified. The reader serves no files, and no parameter reaches an `open()` call.

---

### 2.8 Ring buffer resource exhaustion

**Description:** The in-memory sys and api rings are bounded in rows and bytes. Under high throughput the oldest rows are overwritten first. This is a data-loss concern rather than a security concern, but worth noting:

- Each ring holds at most 2000 rows and at most `FASTEN_RING_MAX_BYTES` of row JSON (default 64 MiB), dropping its oldest rows first (Python, Go, JS, Rust, C++; Swift keeps no ring). An adversary who can generate high log volume can push older rows out of the ring before they are read.
- In JS and Rust at most 10,000 writes wait on one api or sys store; past that a row is not written to the store (stdout and the ring still get it) and the stream reads as degraded.
- The audit queue (`queue_capacity`, default 100) blocks `emit()` callers when full, applying back-pressure rather than dropping rows silently, except in JS, where `queueCapacity` is a warning threshold and the queue does not block. An adversary who can saturate the audit store can make `emit()` block on the request path, but that requires controlling the store, which is outside the threat model.

---

## 3. What is explicitly not mitigated

The following are outside fasten's security boundary by design:

| Scenario | Rationale |
|----------|-----------|
| Compromised host OS | If the host is compromised, the process memory, the SQLite file, stdout and the Postgres credentials are all readable. fasten adds no protection above the OS. |
| Compromised audit store | An attacker who can write to the audit store directly, without going through fasten, can insert or modify rows. On rows any SDK's bundled store sealed, the hash chain detects an edited, removed or reordered row when verification is run, not when rows are read. It does not prevent the change, it can't tell an erased `detail` from a redaction, and it needs external checkpoints to detect rows removed from the start or end of a chain, or removed or rebuilt hashes (section 1). |
| Denial of service against the adopter service | fasten is a library. Traffic against the adopter's HTTP service can saturate fasten's rings, but that is an application-level concern, not a fasten security boundary. |
| Unauthenticated reader mount | Deploying the reader without authentication on a public interface is a misconfiguration. fasten documents this and provides the hook; enforcement is the deployer's responsibility. |
| Secrets in adopter-controlled `detail` values that match no known shape | fasten catches what it knows. Custom token formats, encoded secrets or new PII patterns need `extra_redact_keys` / `extra_value_redact_patterns` registered by the adopter. |
| Multi-tenant row isolation without a `tenant_scope` hook or adopter-enforced `tenant_id` filtering | fasten stores `tenant_id` but does not filter on it by itself. The query API and the reader's `tenant_scope` hook support filtering; enforcement is the adopter's responsibility. |

---

## 4. Reporting

See [SECURITY.md](../SECURITY.md) for the vulnerability disclosure policy and response SLA.

To report a secret the redaction layer missed, include the `detail` dict that was not redacted, the SDK version, and the language. A reproducible test case helps but is not required for triage.
