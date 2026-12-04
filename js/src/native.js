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

// The linux-*-gnu prebuilds are built against this glibc.
const GLIBC_FLOOR = [2, 34];

// The glibc version on Linux, as "2.36"; undefined on musl or elsewhere.
function glibcVersion() {
	if (process.platform !== "linux") return undefined;
	// The report otherwise resolves each open socket's host name, which can
	// be slow.
	const report = /** @type {any} */ (process.report);
	if (!report) return undefined;
	const excludeNetwork = report.excludeNetwork;
	report.excludeNetwork = true;
	try {
		return report.getReport().header?.glibcVersionRuntime || undefined;
	} finally {
		report.excludeNetwork = excludeNetwork;
	}
}

/**
 * This platform's prebuilds/ directory name: linux-x64-gnu,
 * linux-arm64-musl, darwin-arm64 and so on.
 * @returns {string}
 */
export function nativeTarget() {
	const target = `${process.platform}-${process.arch}`;
	if (process.platform !== "linux") return target;
	return target + (glibcVersion() ? "-gnu" : "-musl");
}

function belowGlibcFloor(version) {
	const [major = 0, minor = 0] = version.split(".").map(Number);
	return (
		major < GLIBC_FLOOR[0] ||
		(major === GLIBC_FLOOR[0] && minor < GLIBC_FLOOR[1])
	);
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
		const glibc = glibcVersion();
		if (glibc && belowGlibcFloor(glibc)) {
			throw new Error(
				`fasten: the native addon for ${target} needs glibc ${GLIBC_FLOOR.join(".")} or later; this system has ${glibc}. Build js/native on it and set FASTEN_NATIVE_ADDON to the result`,
			);
		}
	}
	_native = createRequire(import.meta.url)(path);
	return _native;
}
