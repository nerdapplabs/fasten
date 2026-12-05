// Redaction, row building, catalog checks and ids, done by fasten-core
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
 * ABI takes them) and return the redacted text. A null `json` is a value
 * JSON could not write, which `unredactable_marker` turns into the marker.
 * @param {string | null} json
 * @param {Record<string, unknown> | null} [options]
 * @returns {string}
 */
export function redactText(json, options = null) {
	return call(
		native().redactOpts,
		json ?? UNENCODABLE,
		options ? JSON.stringify(options, bigintReplacer) : null,
	);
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
 * Check a batch of codes with fasten_catalog_validate and return each as it
 * would register, by key. Nothing is registered in fasten-core: the addon,
 * and so its registry, is shared by every worker thread of the process,
 * while each isolate keeps its own catalog.
 * @param {string} domain
 * @param {Record<string, unknown>} codes
 * @returns {Record<string, Record<string, unknown>>}
 */
export function catalogValidate(domain, codes) {
	return JSON.parse(
		call(native().catalogValidate, domain, JSON.stringify(codes)),
	);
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
