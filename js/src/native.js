// @ts-check
// fasten-core's native addon, built from js/native, loaded on first use so
// code that never calls into core runs without it.
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** An error fasten-core returned, with its FastenErrorCode as `code`. */
export class CoreError extends Error {
	/** @param {number} code @param {string} message */
	constructor(code, message) {
		super(`fasten: ${message}`);
		this.name = "CoreError";
		this.code = code;
	}
}

/** @type {any} */
let _native = null;

/**
 * This platform's prebuilds/ directory name: linux-x64-gnu,
 * linux-arm64-musl, darwin-arm64 and so on.
 * @returns {string}
 */
export function nativeTarget() {
	let target = `${process.platform}-${process.arch}`;
	if (process.platform === "linux") {
		// A glibc runtime reports its version; musl does not. The report
		// otherwise resolves each open socket's host name, which can be slow.
		const report = /** @type {any} */ (process.report);
		let header;
		if (report) {
			const excludeNetwork = report.excludeNetwork;
			report.excludeNetwork = true;
			try {
				header = report.getReport().header;
			} finally {
				report.excludeNetwork = excludeNetwork;
			}
		}
		target += header?.glibcVersionRuntime ? "-gnu" : "-musl";
	}
	return target;
}

// The prebuilt addon for this platform. FASTEN_NATIVE_ADDON names another
// file, which must end in .node; a relative path is from the working
// directory.
export function native() {
	if (_native) return _native;
	let path = process.env.FASTEN_NATIVE_ADDON;
	if (path) {
		path = resolve(path);
	} else {
		const target = nativeTarget();
		path = fileURLToPath(
			new URL(`../prebuilds/${target}/fasten.node`, import.meta.url),
		);
		if (!existsSync(path)) {
			throw new Error(
				`fasten: no native addon for ${target} (looked for ${path}); set FASTEN_NATIVE_ADDON to its path`,
			);
		}
	}
	_native = createRequire(import.meta.url)(path);
	return _native;
}
