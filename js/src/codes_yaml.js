/**
 * Load audit codes from yaml files.
 *
 *   await fasten.codes.load("fleet.codes.yaml");
 *   await fasten.codes.reload();
 *
 * js-yaml is imported only when load() is called, so it's optional. Each
 * file is parsed here and handed to fasten-core, which applies the file
 * format, its defaults and the register() checks. reload() re-reads every
 * loaded file and swaps the catalog in one step. If anything fails, the old
 * catalog stays. Codes removed from the yaml are dropped; codes added with
 * register() are kept.
 */
import fs from "node:fs/promises";

import { catalogLoadDoc, catalogReload } from "./core.js";
import { _catalogError, _warnCatalog } from "./index.js";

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

// Each file's document, parsed.
async function _read(paths) {
	const yaml = await _loadYaml();
	const docs = [];
	for (const path of paths) {
		let text;
		try {
			text = await fs.readFile(path, "utf8");
		} catch (e) {
			throw new Error(`fasten: reading ${path}: ${e.message}`);
		}
		try {
			docs.push({ source: path, doc: yaml.load(text) ?? null });
		} catch (e) {
			throw new Error(`fasten: parsing ${path}: ${e.message}`);
		}
	}
	return docs;
}

/**
 * Load a yaml catalog file. Errors raise loudly (startup, restart-safe).
 * Subsequent reload() calls re-read this path along with any other
 * paths previously passed to load().
 */
export async function load(path) {
	const [{ doc }] = await _read([path]);
	let outcome;
	try {
		outcome = catalogLoadDoc(path, doc);
	} catch (err) {
		throw _catalogError(err, "fasten: ");
	}
	_warnCatalog(outcome);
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
	const docs = await _read([..._loadedPaths]);
	let outcome;
	try {
		outcome = catalogReload(docs);
	} catch (err) {
		throw _catalogError(err, "fasten: ");
	}
	_warnCatalog(outcome);
}
