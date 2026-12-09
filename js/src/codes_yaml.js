/**
 * Load audit codes from yaml files.
 *
 *   await fasten.codes.load("fleet.codes.yaml");
 *   await fasten.codes.reload();
 *
 * js-yaml is imported only when load() is called, so it's optional.
 * Each file's codes are checked by fasten-core, as register() checks them.
 * reload() re-reads every loaded file and swaps the catalog in one step.
 * If anything fails, the old catalog stays. Codes removed from the yaml
 * are dropped; codes added with register() are kept.
 */
import fs from "node:fs/promises";

import {
	_checkCodes,
	_resetRegistryForReload,
	_yamlCodes,
	registry,
} from "./index.js";

// Exported so tests can reset it.
export const _loadedPaths = [];

async function _loadYaml() {
	try {
		const yaml = await import("js-yaml");
		return yaml.default ?? yaml;
	} catch (e) {
		throw new Error(
			"fasten codes yaml loader requires js-yaml; install with: npm install js-yaml",
			{ cause: e },
		);
	}
}

async function _buildFromPaths(paths) {
	const yaml = await _loadYaml();
	const fresh = new Map();

	for (const path of paths) {
		let text;
		try {
			text = await fs.readFile(path, "utf8");
		} catch (e) {
			throw new Error(`fasten: reading ${path}: ${e.message}`);
		}

		let doc;
		try {
			doc = yaml.load(text) ?? {};
		} catch (e) {
			throw new Error(`fasten: parsing ${path}: ${e.message}`);
		}
		if (typeof doc !== "object" || Array.isArray(doc)) {
			throw new Error(`fasten: ${path}: top-level must be a mapping`);
		}

		const fileDomain = doc.domain;
		if (!fileDomain || typeof fileDomain !== "string") {
			throw new Error(
				`fasten: ${path}: top-level 'domain' is required (string)`,
			);
		}
		const fileEmitter = doc.emitter ?? "";

		const codesBlock = doc.codes ?? {};
		if (typeof codesBlock !== "object" || Array.isArray(codesBlock)) {
			throw new Error(`fasten: ${path}: 'codes' must be a mapping`);
		}

		const batch = {};
		for (const [code, raw] of Object.entries(codesBlock)) {
			if (fresh.has(code)) {
				throw new Error(`fasten: ${path}:${code}: duplicate code in yaml`);
			}
			// Absent means no keys; null or an empty value is an error, as in
			// the other SDKs.
			const passthrough =
				raw != null && Object.hasOwn(raw, "detail_passthrough_keys")
					? raw.detail_passthrough_keys
					: [];
			batch[code] = {
				id: code,
				domain: raw?.domain ?? fileDomain,
				category: raw?.category ?? "",
				action: raw?.action ?? "",
				severity: raw?.severity ?? "info",
				description: raw?.description ?? "",
				emitter: raw?.emitter ?? fileEmitter,
				retention_class: raw?.retention_class ?? "medium",
				high_volume: !!raw?.high_volume,
				pii_in_detail: !!raw?.pii_in_detail,
				declared_unused: !!raw?.declared_unused,
				detail_passthrough_keys: passthrough,
			};
		}
		// The same shape register() stores, so emit(), piiCodes() and
		// metaOf() read yaml codes the same way.
		for (const [code, meta] of _checkCodes(
			`fasten: ${path}`,
			fileDomain,
			batch,
		)) {
			fresh.set(code, meta);
		}
	}
	return fresh;
}

/**
 * Load a yaml catalog file. Errors raise loudly (startup, restart-safe).
 * Subsequent reload() calls re-read this path along with any other
 * paths previously passed to load().
 */
export async function load(path) {
	const fresh = await _buildFromPaths([path]);
	const reg = registry();

	// A yaml code can't replace one added with register().
	for (const code of fresh.keys()) {
		if (reg.has(code) && !_yamlCodes.has(code)) {
			throw new Error(
				`fasten.load: ${path}:${code}: duplicate code (already registered programmatically)`,
			);
		}
	}

	for (const [code, meta] of fresh) {
		reg.set(code, meta);
		_yamlCodes.add(code);
	}

	if (!_loadedPaths.includes(path)) {
		_loadedPaths.push(path);
	}
}

/**
 * Re-read every loaded file and swap the catalog. On error the old catalog
 * stays and the error is thrown.
 */
export async function reload() {
	if (_loadedPaths.length === 0) return;

	// Throws before the live registry is touched.
	const fresh = await _buildFromPaths([..._loadedPaths]);

	const reg = registry();
	const newRegistry = new Map();
	for (const [code, meta] of reg) {
		if (!_yamlCodes.has(code)) {
			newRegistry.set(code, meta); // added with register()
		}
	}
	for (const [code, meta] of fresh) {
		newRegistry.set(code, meta);
	}

	_resetRegistryForReload(newRegistry, new Set(fresh.keys()));
}
