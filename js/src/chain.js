/**
 * Rows in the shape the chain uses, and the JSON text they cross to
 * fasten-core as (spec/chain-replication.md). Sealing and verification are
 * fasten-core's, through the native addon, so every SDK hashes the same
 * bytes; nothing here loads the addon until a row is sealed or verified.
 *
 * Numbers. Text parsed with `parseJson` keeps each number as its token
 * (`JsonNumber`), so `75.0` stays a float and a long integer keeps every
 * digit, as Python reads them. A JS number is written as CPython renders
 * the value `json.loads` gives for the token JS writes for it (spec 1.3):
 * 75 as `75`, 75.5 as `75.5`, 1e-7 as `1e-07`. A BigInt is an exact
 * integer. The stores write the detail column as that text, so what is
 * stored is what was hashed.
 */
import { CoreError, native } from "./native.js";

/** Form fasten-core stamps on a sealed row. Form "1" rows still verify. */
export const CURRENT_CANONICAL_FORM_ID = "2";

/** `prev_hash` of a node's first sealed row. */
export const GENESIS = "genesis";

// Nesting allowed in parsed JSON, as in the Rust parser.
const MAX_DEPTH = 128;

/**
 * What the chain functions throw for input they cannot read: text that is
 * not JSON (or nested deeper than 128), a row that is not an object, a row
 * field that is not a string or holds an unpaired surrogate, a missing or
 * bad `monotonic_seq`, a circular value, a value JSON cannot hold, a row
 * fasten-core cannot seal, and a stored row a store cannot read back.
 */
export class ChainError extends Error {
	constructor(message) {
		super(message);
		this.name = "ChainError";
	}
}

/**
 * A row could not be sealed. The bundled stores do not throw it; a store of
 * your own can, with the cause, and the drainer retries it.
 */
export class AuditSealError extends Error {
	constructor(cause) {
		super(`seal failed: ${cause?.message ?? cause}`);
		this.name = "AuditSealError";
		this.cause = cause;
	}
}

/**
 * A JSON number as its source token, for example `75.0` or `1e-7`. Python's
 * `NaN`, `Infinity` and `-Infinity` are number tokens too.
 */
export class JsonNumber {
	constructor(token) {
		if (typeof token !== "string" || !_isNumberToken(token)) {
			throw new ChainError(`not a JSON number: ${JSON.stringify(token)}`);
		}
		this.token = token;
		Object.freeze(this);
	}

	valueOf() {
		return Number(this.token);
	}

	toString() {
		return this.token;
	}

	// JSON.stringify writes the token as it is; NaN and the infinities as null.
	toJSON() {
		return Number.isFinite(Number(this.token))
			? JSON.rawJSON(this.token)
			: null;
	}
}

const _NUMBER_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/;

function _isNumberToken(t) {
	return t === "NaN" || t === "Infinity" || t === "-Infinity"
		? true
		: _NUMBER_RE.test(t);
}

// --- Parsing -------------------------------------------------------------

/**
 * Parse JSON text as Python's `json.loads` does: numbers become
 * `JsonNumber`, objects have no prototype, a repeated key keeps its last
 * value, an unpaired `\u` surrogate escape is kept, and `NaN`, `Infinity`
 * and `-Infinity` are numbers. Throws ChainError.
 */
export function parseJson(text) {
	if (typeof text !== "string")
		throw new ChainError("JSON text must be a string");
	const p = new _Parser(text);
	const v = p.value(0);
	p.ws();
	if (p.pos !== text.length) p.fail("trailing characters");
	return v;
}

class _Parser {
	constructor(src) {
		this.src = src;
		this.pos = 0;
	}

	fail(what) {
		throw new ChainError(`json at offset ${this.pos}: ${what}`);
	}

	ws() {
		const s = this.src;
		while (this.pos < s.length) {
			const c = s.charCodeAt(this.pos);
			if (c !== 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) break;
			this.pos++;
		}
	}

	value(depth) {
		if (depth > MAX_DEPTH) this.fail("nested too deeply");
		this.ws();
		const s = this.src;
		const c = s[this.pos];
		switch (c) {
			case "{":
				return this.object(depth);
			case "[":
				return this.array(depth);
			case '"':
				return this.string();
			case "N":
				return this.literal("NaN", new JsonNumber("NaN"));
			case "I":
				return this.literal("Infinity", new JsonNumber("Infinity"));
			case "t":
				return this.literal("true", true);
			case "f":
				return this.literal("false", false);
			case "n":
				return this.literal("null", null);
			case undefined:
				return this.fail("unexpected end");
		}
		if (c === "-" && s[this.pos + 1] === "I") {
			return this.literal("-Infinity", new JsonNumber("-Infinity"));
		}
		if (c === "-" || (c >= "0" && c <= "9")) return this.number();
		return this.fail("unexpected character");
	}

	literal(word, v) {
		if (!this.src.startsWith(word, this.pos)) this.fail("unexpected character");
		this.pos += word.length;
		return v;
	}

	object(depth) {
		this.pos++;
		const out = Object.create(null);
		this.ws();
		if (this.src[this.pos] === "}") {
			this.pos++;
			return out;
		}
		for (;;) {
			this.ws();
			if (this.src[this.pos] !== '"') this.fail("expected an object key");
			const key = this.string();
			this.ws();
			if (this.src[this.pos] !== ":") this.fail("expected ':'");
			this.pos++;
			out[key] = this.value(depth + 1);
			this.ws();
			const c = this.src[this.pos];
			if (c === ",") {
				this.pos++;
			} else if (c === "}") {
				this.pos++;
				return out;
			} else {
				this.fail("expected ',' or '}'");
			}
		}
	}

	array(depth) {
		this.pos++;
		const out = [];
		this.ws();
		if (this.src[this.pos] === "]") {
			this.pos++;
			return out;
		}
		for (;;) {
			out.push(this.value(depth + 1));
			this.ws();
			const c = this.src[this.pos];
			if (c === ",") {
				this.pos++;
			} else if (c === "]") {
				this.pos++;
				return out;
			} else {
				this.fail("expected ',' or ']'");
			}
		}
	}

	// Escapes give UTF-16 units, so a \u pair is one character and an
	// unpaired surrogate stays unpaired, as in Python.
	string() {
		const s = this.src;
		this.pos++;
		let out = "";
		let run = this.pos;
		for (;;) {
			if (this.pos >= s.length) this.fail("unterminated string");
			const c = s.charCodeAt(this.pos);
			if (c === 0x22) {
				out += s.slice(run, this.pos);
				this.pos++;
				return out;
			}
			if (c === 0x5c) {
				out += s.slice(run, this.pos);
				this.pos++;
				out += this.escape();
				run = this.pos;
			} else if (c < 0x20) {
				this.fail("control character in string");
			} else {
				this.pos++;
			}
		}
	}

	escape() {
		const c = this.src[this.pos];
		this.pos++;
		switch (c) {
			case '"':
			case "\\":
			case "/":
				return c;
			case "b":
				return "\b";
			case "f":
				return "\f";
			case "n":
				return "\n";
			case "r":
				return "\r";
			case "t":
				return "\t";
			case "u": {
				const hex = this.src.slice(this.pos, this.pos + 4);
				if (!/^[0-9a-fA-F]{4}$/.test(hex)) this.fail("invalid \\u escape");
				this.pos += 4;
				return String.fromCharCode(Number.parseInt(hex, 16));
			}
		}
		this.pos--;
		return this.fail(
			c === undefined ? "unterminated string" : "invalid escape",
		);
	}

	number() {
		const s = this.src;
		const start = this.pos;
		const digits = () => {
			const from = this.pos;
			while (this.pos < s.length && s[this.pos] >= "0" && s[this.pos] <= "9") {
				this.pos++;
			}
			return this.pos - from;
		};
		if (s[this.pos] === "-") this.pos++;
		const intStart = this.pos;
		const intLen = digits();
		if (intLen === 0 || (intLen > 1 && s[intStart] === "0")) {
			this.fail("invalid number");
		}
		if (s[this.pos] === ".") {
			this.pos++;
			if (digits() === 0) this.fail("invalid number");
		}
		if (s[this.pos] === "e" || s[this.pos] === "E") {
			this.pos++;
			if (s[this.pos] === "+" || s[this.pos] === "-") this.pos++;
			if (digits() === 0) this.fail("invalid number");
		}
		return new JsonNumber(s.slice(start, this.pos));
	}
}

// --- JSON text -----------------------------------------------------------

/**
 * The text a store writes to the `detail` column for `detail`, and the text
 * rows cross to fasten-core as: keys sorted by code point, no whitespace,
 * non-ASCII and DEL escaped, a `JsonNumber` as its token and a JS number as
 * the module comment says. Undefined, functions and symbols are dropped
 * from objects and written as null in arrays, and `toJSON` is called, as
 * JSON.stringify does. A circular value throws ChainError.
 */
export function detailText(detail) {
	return _render(detail);
}

function _render(value) {
	const out = [];
	_write(value, out, new Set(), "");
	return out.join("");
}

function _skipped(v) {
	return v === undefined || typeof v === "function" || typeof v === "symbol";
}

function _write(v, out, stack, key) {
	if (v !== null && typeof v === "object" && typeof v.toJSON === "function") {
		if (!(v instanceof JsonNumber)) v = v.toJSON(key);
	}
	if (v === null) {
		out.push("null");
		return;
	}
	switch (typeof v) {
		case "boolean":
			out.push(v ? "true" : "false");
			return;
		case "string":
			out.push(_str(v));
			return;
		case "number":
			out.push(_jsNumber(v));
			return;
		case "bigint":
			out.push(v.toString());
			return;
		case "object":
			break;
		default:
			if (_skipped(v)) {
				out.push("null");
				return;
			}
			throw new ChainError(`cannot write a ${typeof v} as JSON`);
	}
	if (v instanceof JsonNumber) {
		out.push(v.token);
		return;
	}
	if (stack.has(v)) throw new ChainError("circular reference");
	stack.add(v);
	if (Array.isArray(v)) {
		out.push("[");
		for (let i = 0; i < v.length; i++) {
			if (i > 0) out.push(",");
			_write(_skipped(v[i]) ? null : v[i], out, stack, String(i));
		}
		out.push("]");
	} else {
		const keys = Object.keys(v)
			.filter((k) => !_skipped(v[k]))
			.sort(compareCodePoints);
		out.push("{");
		keys.forEach((k, i) => {
			if (i > 0) out.push(",");
			out.push(_str(k), ":");
			_write(v[k], out, stack, k);
		});
		out.push("}");
	}
	stack.delete(v);
}

// Characters CPython writes as they are with ensure_ascii.
const _PLAIN = /^[\x20\x21\x23-\x5b\x5d-\x7e]*$/;
const _SHORT = {
	34: '\\"',
	92: "\\\\",
	10: "\\n",
	13: "\\r",
	9: "\\t",
	8: "\\b",
	12: "\\f",
};

// A string as CPython writes it with ensure_ascii: its short escapes, and
// \uXXXX (lowercase, UTF-16 units) for everything outside ' '..'~'. An
// unpaired surrogate is written as its own \uXXXX.
function _str(s) {
	if (_PLAIN.test(s)) return `"${s}"`;
	let out = '"';
	for (let i = 0; i < s.length; i++) {
		const c = s.charCodeAt(i);
		const short = _SHORT[c];
		if (short) out += short;
		else if (c >= 0x20 && c <= 0x7e) out += s[i];
		else out += `\\u${c.toString(16).padStart(4, "0")}`;
	}
	return `${out}"`;
}

/** Compare two strings by code point, the order Python sorts them in. */
export function compareCodePoints(a, b) {
	if (a === b) return 0;
	const ia = a[Symbol.iterator]();
	const ib = b[Symbol.iterator]();
	for (;;) {
		const x = ia.next();
		const y = ib.next();
		if (x.done || y.done) return x.done ? (y.done ? 0 : -1) : 1;
		const cx = x.value.codePointAt(0);
		const cy = y.value.codePointAt(0);
		if (cx !== cy) return cx < cy ? -1 : 1;
	}
}

// A JS number: the token JS writes for it, rendered as CPython renders the
// value json.loads reads from that token.
function _jsNumber(n) {
	if (Number.isNaN(n)) return "NaN";
	if (!Number.isFinite(n)) return n > 0 ? "Infinity" : "-Infinity";
	return pyNumberToken(String(n));
}

/**
 * A number token as CPython's json.dumps writes the value json.loads reads
 * from it. NaN, Infinity and -Infinity are written as they are. A token with
 * no '.', 'e' or 'E' is an int and is kept as written, except "-0", which
 * reads as 0. Any other token is a float, written as repr() writes it.
 */
export function pyNumberToken(tok) {
	if (tok === "NaN" || tok === "Infinity" || tok === "-Infinity") return tok;
	if (!/[.eE]/.test(tok)) return tok === "-0" ? "0" : tok;
	const f = Number(tok);
	if (Number.isNaN(f)) return tok;
	if (!Number.isFinite(f)) return f > 0 ? "Infinity" : "-Infinity";
	return pyFloatRepr(f);
}

/**
 * CPython's repr() of a finite float: the shortest digits that round-trip,
 * in fixed notation when the decimal exponent is from -4 to 15 (with ".0" on
 * a whole number), otherwise scientific with a signed exponent of at least
 * two digits (5e-05, 1e+16).
 */
export function pyFloatRepr(f) {
	// toExponential() with no argument gives the shortest round-trip digits.
	const [mantissa, e] = Math.abs(f).toExponential().split("e");
	const exp = Number(e);
	const digits = mantissa.replace(".", "");
	const sign = f < 0 || Object.is(f, -0) ? "-" : "";
	if (exp >= -4 && exp < 16) {
		const point = exp + 1;
		if (point >= digits.length) {
			return `${sign}${digits}${"0".repeat(point - digits.length)}.0`;
		}
		if (point > 0) {
			return `${sign}${digits.slice(0, point)}.${digits.slice(point)}`;
		}
		return `${sign}0.${"0".repeat(-point)}${digits}`;
	}
	const frac = digits.length > 1 ? `.${digits.slice(1)}` : "";
	const abs = String(Math.abs(exp)).padStart(2, "0");
	return `${sign}${digits[0]}${frac}e${exp < 0 ? "-" : "+"}${abs}`;
}

// --- Timestamps ----------------------------------------------------------

const _TS =
	/^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?([Zz]|[+-]\d{2}:\d{2})$/;

/**
 * An RFC 3339 timestamp in the wire form (spec 4.3): UTC, six fractional
 * digits, "Z". Digits past the sixth are dropped. Text that is not RFC 3339
 * is returned as it is, as is a date Python's datetime cannot hold: year 0,
 * an offset of 24 hours or more, or a UTC time outside years 1 to 9999.
 */
export function canonicalTimestamp(ts) {
	return wireTimestamp(ts) ?? ts;
}

/**
 * canonicalTimestamp, but null for anything it would return as it is.
 * @param {unknown} ts
 * @returns {string | null}
 */
export function wireTimestamp(ts) {
	const m = typeof ts === "string" ? _TS.exec(ts) : null;
	if (!m) return null;
	const [, y, mo, d, h, mi, s, frac = "", off] = m;
	const [Y, M, D, H, MI, S] = [y, mo, d, h, mi, s].map(Number);
	const t = new Date(Date.UTC(Y, M - 1, D, H, MI, S));
	t.setUTCFullYear(Y);
	const offH = off.length === 6 ? Number(off.slice(1, 3)) : 0;
	const offM = off.length === 6 ? Number(off.slice(4, 6)) : 0;
	if (
		Y === 0 ||
		t.getUTCMonth() !== M - 1 ||
		t.getUTCDate() !== D ||
		H > 23 ||
		MI > 59 ||
		S > 59 ||
		offH > 23 ||
		offM > 59
	) {
		return null;
	}
	let ms = t.getTime();
	if (off.length === 6) {
		ms -= (off[0] === "-" ? -1 : 1) * (offH * 60 + offM) * 60_000;
	}
	const utc = new Date(ms);
	// The offset can move the time into year 0 or 10000, which the Python
	// and Go stores cannot read.
	const utcYear = utc.getUTCFullYear();
	if (utcYear < 1 || utcYear > 9999) return null;
	const at = utc.toISOString();
	return `${at.slice(0, 19)}.${frac.slice(0, 6).padEnd(6, "0")}Z`;
}

// --- Sealing -------------------------------------------------------------

/**
 * A copy of `row` at its `monotonic_seq`, sealed by fasten-core after
 * `prevHash` (the hash of the node's last sealed row, or "genesis"). Not
 * exported from the package: the engine hands a store's `insert()` a seal
 * bound to the row it stores, so no caller can seal content of its choosing.
 *
 * The copy carries every hashed field as it was hashed, defaults filled in
 * as `toChainRow` fills them and the timestamp in the wire form, and the
 * chain fields fasten-core set: `canonical_form_id`, `prev_hash`, a detail
 * salt (a non-empty one the row has is kept) and commitment, and `hash`.
 * Throws ChainError for a row fasten-core cannot seal.
 */
export function sealRow(prevHash, row) {
	if (typeof prevHash !== "string") {
		throw new ChainError(`prev_hash must be a string (got ${typeof prevHash})`);
	}
	const r = toChainRow({
		...row,
		timestamp: canonicalTimestamp(row.timestamp),
	});
	const [code, text] = native().chainSeal(prevHash, _render(r));
	if (code !== 0) {
		throw code === ERR_BAD_JSON
			? new ChainError(text)
			: new CoreError(code, text);
	}
	const sealed = toChainRow(parseJson(text));
	const { pii_in_detail: _pii, shipped_at: _shipped, ...hashed } = r;
	return {
		...row,
		...hashed,
		monotonic_seq: sealed.monotonic_seq,
		canonical_form_id: sealed.canonical_form_id,
		prev_hash: sealed.prev_hash,
		detail_salt: sealed.detail_salt,
		detail_commitment: sealed.detail_commitment,
		hash: sealed.hash,
	};
}

// --- Rows ----------------------------------------------------------------

const _LONE_SURROGATE =
	/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/**
 * A row in the shape the chain functions use, from a wire-format row object
 * or one line of JSON text (a stdout line, a vector row). Text is parsed
 * with `parseJson`, so its detail numbers stay exact. Only `monotonic_seq`
 * is required, a non-negative safe integer. For the rest:
 *
 * - a missing or null string field is "", so a missing `hash` is unsealed;
 * - a missing `detail` is {}, and a null one is a redacted detail;
 * - a missing, null or empty `wire_version` is "1", and `prev_hash`
 *   "genesis";
 * - an empty `detail_salt` or `detail_commitment` is null.
 *
 * A row field holding an unpaired surrogate is an error; inside `detail`
 * it is kept. Throws ChainError.
 */
export function toChainRow(input) {
	const v = typeof input === "string" ? parseJson(input) : input;
	if (v === null || typeof v !== "object" || Array.isArray(v)) {
		throw new ChainError("row: not an object");
	}
	const opt = (k) => {
		const x = v[k];
		if (x === null || x === undefined) return null;
		if (typeof x !== "string")
			throw new ChainError(`row field "${k}": not a string`);
		if (_LONE_SURROGATE.test(x)) {
			throw new ChainError(`row field "${k}": has an unpaired surrogate`);
		}
		return x;
	};
	const text = (k) => opt(k) ?? "";
	const or = (k, dflt) => opt(k) || dflt;
	return {
		wire_version: or("wire_version", "1"),
		id: text("id"),
		origin_id: text("origin_id"),
		monotonic_seq: _seq(v.monotonic_seq),
		timestamp: text("timestamp"),
		code: text("code"),
		action: text("action"),
		severity: text("severity"),
		service_id: text("service_id"),
		source_node_id: text("source_node_id"),
		tenant_id: opt("tenant_id"),
		actor: text("actor"),
		actor_kind: text("actor_kind"),
		target: text("target"),
		category: text("category"),
		domain: text("domain"),
		method: text("method"),
		request_id: text("request_id"),
		detail: v.detail === undefined ? {} : v.detail,
		pii_in_detail: v.pii_in_detail === true || Number(v.pii_in_detail) === 1,
		shipped_at: opt("shipped_at"),
		canonical_form_id: text("canonical_form_id"),
		prev_hash: or("prev_hash", GENESIS),
		hash: text("hash"),
		detail_salt: opt("detail_salt") || null,
		detail_commitment: opt("detail_commitment") || null,
	};
}

// `monotonic_seq` as an unsigned safe integer, read as fasten-core reads
// it: a JSON token of digits only (so not `3.0`), a bigint or a number.
function _seq(x) {
	if (x === undefined)
		throw new ChainError('row field "monotonic_seq": missing');
	let n = x;
	if (x instanceof JsonNumber) {
		if (!/^\d+$/.test(x.token)) {
			throw new ChainError(
				'row field "monotonic_seq": not an unsigned integer',
			);
		}
		n = Number(x.token);
	} else if (typeof x === "bigint") {
		n = Number(x);
	} else if (typeof x !== "number") {
		throw new ChainError('row field "monotonic_seq": not a number');
	}
	if (!Number.isSafeInteger(n) || n < 0 || Object.is(n, -0)) {
		throw new ChainError(
			'row field "monotonic_seq": not an unsigned safe integer',
		);
	}
	return n;
}

/**
 * Whether `a` and `b` are the same event: every hashed field but the chain
 * fields, `monotonic_seq` and `shipped_at` is equal, with timestamps compared
 * as instants and detail by its canonical JSON. A redacted (null) detail on
 * either side matches any detail. The stores use it to tell a retried insert
 * from a different row under a stored id.
 */
export function sameEvent(a, b) {
	const ra = toChainRow(a);
	const rb = toChainRow(b);
	const anyRedacted = ra.detail === null || rb.detail === null;
	const content = (r) =>
		_render({
			action: r.action,
			actor: r.actor,
			actor_kind: r.actor_kind,
			category: r.category,
			code: r.code,
			detail: anyRedacted ? null : r.detail,
			domain: r.domain,
			id: r.id,
			method: r.method,
			origin_id: r.origin_id,
			request_id: r.request_id,
			service_id: r.service_id,
			severity: r.severity,
			source_node_id: r.source_node_id,
			target: r.target,
			tenant_id: r.tenant_id,
			timestamp: canonicalTimestamp(r.timestamp),
			wire_version: r.wire_version,
		});
	return content(ra) === content(rb);
}

// --- Verification --------------------------------------------------------

// FastenErrorCode for input fasten-core cannot read.
const ERR_BAD_JSON = 3;

// How many checkpoints had a row at their seq, among the rows fasten-core
// keeps: one copy per node and id, a sealed copy over an unsealed one.
function _checkpointsChecked(list, checkpoints) {
	if (checkpoints.length === 0) return 0;
	const byNode = new Map();
	for (const r of list) {
		let ids = byNode.get(r.source_node_id);
		if (!ids) {
			ids = new Map();
			byNode.set(r.source_node_id, ids);
		}
		const old = ids.get(r.id);
		if (old === undefined || (!old.hash && r.hash)) ids.set(r.id, r);
	}
	const seqs = new Map();
	for (const [node, ids] of byNode) {
		seqs.set(node, new Set([...ids.values()].map((r) => r.monotonic_seq)));
	}
	return checkpoints.filter((cp) =>
		seqs.get(cp.source_node_id)?.has(cp.monotonic_seq),
	).length;
}

/**
 * Walk the hash chain of each node in `rows` and report the first break.
 *
 * `rows` are wire-format row objects or JSON lines (see `toChainRow`); read
 * stored rows with a store's `chainRows` or `allChainRows`, which keep the
 * detail numbers exact.
 *
 * - Chains are per `source_node_id`; each is walked in `monotonic_seq` order.
 * - A row given more than once is checked once: a sealed copy wins over an
 *   unsealed one, and two sealed copies must have the same, valid hash.
 * - An unsealed row (empty `hash`) is skipped below its node's first sealed
 *   seq and breaks the chain at or above it. A sealed row right after an
 *   unsealed one must link to "genesis".
 * - A node with rows but no sealed row breaks at its lowest seq, unless
 *   `partial` is set: a page may sit below its first sealed row.
 * - A row with an unknown `canonical_form_id` breaks the chain.
 * - `firstBreakAt` is the lowest seq at which any node breaks, and
 *   `firstBreakNode` the node it is on.
 * - `ok` says no break was found in what was checked: `sealedRows` rows,
 *   and `checkpointsChecked` checkpoints that had a row at their seq. It
 *   is also true for no rows.
 *
 * With `checkpoints` (spec 9.3), each checkpoint within a node's rows must
 * match the row at its seq. Unless `partial` is set, `rows` are taken as the
 * whole chain: every checkpointed node must have rows, and no checkpoint may
 * be below its node's oldest row or above its newest. Under retention, pass
 * only the checkpoints taken since the latest purge (`checkpointsSince`).
 * Rows after a node's newest checkpoint are not covered by it.
 *
 * Without checkpoints it cannot tell that rows were deleted from the end of
 * a node's chain, that the start of a chain was deleted (it looks like a
 * purge), or that a whole chain was sealed again from genesis.
 *
 * Throws ChainError for a row `toChainRow` cannot read, naming its index,
 * or a checkpoint fasten-core cannot read, and an Error when the native
 * addon is missing.
 */
export function verifyChain(rows, { checkpoints = [], partial = false } = {}) {
	const list = [...rows].map((r, i) => {
		try {
			return toChainRow(r);
		} catch (err) {
			throw new ChainError(`rows[${i}]: ${err.message}`);
		}
	});
	const cps = [...checkpoints];
	const rowsText = `[${list.map((r) => _render(r)).join(",")}]`;
	// fasten-core takes exactly the four fields; anchored_at is not checked
	// in a verify.
	const cpsText = cps.length
		? JSON.stringify(
				cps.map((cp) => ({
					source_node_id: cp.source_node_id,
					monotonic_seq: cp.monotonic_seq,
					hash: cp.hash,
					anchored_at: cp.anchored_at ?? "",
				})),
				bigintReplacer,
			)
		: null;
	const [code, text] = native().chainVerify(rowsText, cpsText, !!partial);
	if (code !== 0) {
		throw code === ERR_BAD_JSON
			? new ChainError(text)
			: new CoreError(code, text);
	}
	const r = JSON.parse(text);
	return {
		ok: r.ok,
		totalRows: r.total_rows,
		sealedRows: r.sealed_rows,
		checkpointsChecked: _checkpointsChecked(list, cps),
		firstBreakAt: r.first_break_at,
		firstBreakNode: r.first_break_node,
		reason: r.reason,
	};
}

// --- JSON text with BigInt -----------------------------------------------

/** JSON.stringify replacer that writes a BigInt as its integer token. */
export function bigintReplacer(_key, value) {
	return typeof value === "bigint" ? JSON.rawJSON(value.toString()) : value;
}

/**
 * JSON.parse reviver that keeps an integer a number cannot hold exactly as
 * a BigInt, so text written with `bigintReplacer` reads back the same.
 */
export function bigintReviver(_key, value, context) {
	if (typeof value !== "number" || Number.isSafeInteger(value)) return value;
	const src = context?.source;
	return typeof src === "string" && /^-?\d+$/.test(src) && String(value) !== src
		? BigInt(src)
		: value;
}
