// Redaction, row building, the code catalog and ids, done by fasten-core
// through the native addon. Each call is synchronous: none touches a store
// or does I/O, and its cost grows with the JSON it is given (the size cap
// bounds what is kept, not the reading of it).
import { bigintReplacer } from "./chain.js";
import { CoreError, native } from "./native.js";

function call(fn, ...args) {
	const [code, value] = fn(...args);
	if (code === 0) return value;
	throw new CoreError(code, value);
}

// Not JSON, so fasten-core gives its unredactable marker for it: the input
// for a value JSON.stringify cannot write (a cycle, a throwing toJSON).
const UNENCODABLE = "{";

/**
 * `value` as JSON text, a BigInt as its digits, or null when JSON cannot
 * hold it (a cycle, a throwing toJSON, or no JSON form at all).
 * @param {unknown} value
 * @returns {string | null}
 */
export function jsonText(value) {
	try {
		return JSON.stringify(value, bigintReplacer) ?? null;
	} catch {
		return null;
	}
}

/**
 * Redact JSON text with fasten_redact_opts options (snake_case, as the C
 * ABI takes them, or their JSON text) and return the redacted text. A null
 * `json` is a value JSON could not write, which `unredactable_marker` turns
 * into the marker.
 * @param {string | null} json
 * @param {Record<string, unknown> | string | null} [options]
 * @returns {string}
 */
export function redactText(json, options = null) {
	const opts =
		options === null || typeof options === "string"
			? options
			: JSON.stringify(options, bigintReplacer);
	return call(native().redactOpts, json ?? UNENCODABLE, opts);
}

/**
 * Build an unsealed row with fasten_row_build from its input object as JSON
 * text, and return the row as JSON text in the wire shape.
 * @param {string} inputJson
 * @returns {string}
 */
export function rowBuild(inputJson) {
	return call(native().rowBuild, inputJson);
}

/**
 * The fasten_redact_opts options for these explicit settings, this
 * isolate's process.env filling the rest, as JSON text: for a detail, a sys
 * line and an api line. A sys or api line is redacted one level down, as a
 * stream store parses its row, so a line too deep to store is the marker.
 * @param {Record<string, unknown>} overrides
 * @returns {{ detail: string, sys: string, api: string }}
 */
export function redactSettings(overrides) {
	const resolve = (o) =>
		call(native().redactConfig, JSON.stringify(o), process.env);
	return {
		detail: resolve(overrides),
		sys: resolve({ ...overrides, envelope: "sys", detail: true }),
		api: resolve({ ...overrides, envelope: "api", detail: true }),
	};
}

/**
 * The byte cap for the sys and api rings, FASTEN_RING_MAX_BYTES in this
 * isolate's process.env.
 * @returns {number}
 */
export function ringMaxBytes() {
	return native().ringMaxBytes(process.env);
}

let _unredactable = null;

/**
 * fasten-core's marker for a value JSON cannot write, as JSON text.
 * @returns {string}
 */
export function unredactableMarker() {
	_unredactable ??= call(native().redactMarker, "unredactable");
	return _unredactable;
}

/**
 * The JSON text of an object whose top-level values JSON may fail to write
 * (a cycle, a throwing toJSON): each such value is the unredactable
 * marker, so the rest of the object is kept. Null when even that fails.
 * @param {Record<string, unknown>} obj
 * @returns {string | null}
 */
export function jsonTextByField(obj) {
	const whole = jsonText(obj);
	if (whole !== null) return whole;
	const marker = JSON.parse(unredactableMarker());
	const out = {};
	for (const [k, v] of Object.entries(obj)) {
		let ok = true;
		try {
			JSON.stringify(v, bigintReplacer);
		} catch {
			ok = false;
		}
		out[k] = ok ? v : marker;
	}
	return jsonText(out);
}

// The code catalog. Each isolate keeps its own: the addon holds one per
// env, since fasten-core's own registry is shared by every worker thread.

/**
 * Register a batch of codes (fasten_register_codes's JSON) and return
 * `{codes, warnings, removed}`.
 * @param {string} domain
 * @param {Record<string, unknown>} codes
 */
export function catalogRegister(domain, codes) {
	return JSON.parse(
		call(native().catalogRegister, domain, JSON.stringify(codes)),
	);
}

/**
 * Load one catalog document, a codes yaml file parsed, under its path.
 * @param {string} source
 * @param {unknown} doc
 */
export function catalogLoadDoc(source, doc) {
	return JSON.parse(
		call(native().catalogLoadDoc, source, JSON.stringify(doc ?? null)),
	);
}

/**
 * Replace every document's codes in one step.
 * @param {{ source: string, doc: unknown }[]} docs
 */
export function catalogReload(docs) {
	return JSON.parse(call(native().catalogReload, JSON.stringify(docs)));
}

/**
 * The code's meta as fasten-core holds it, JSON text, or null.
 * @param {string} code
 * @returns {string | null}
 */
export function catalogMetaText(code) {
	return call(native().catalogMeta, String(code));
}

/** @returns {string[]} */
export function catalogPiiCodes() {
	return JSON.parse(call(native().catalogPiiCodes));
}

/** @returns {string} */
export function catalogDump() {
	return call(native().catalogDump);
}

export function catalogClear() {
	call(native().catalogClear);
}

/**
 * A sentinel request id from fasten_mint_id.
 * @param {string} kind
 * @param {string} [serviceId]
 * @returns {string}
 */
export function mintSentinelId(kind, serviceId) {
	return call(native().mintId, kind, serviceId ? String(serviceId) : null);
}
