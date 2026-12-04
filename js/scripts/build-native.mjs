// Build the native addon (js/native) and install it as
// prebuilds/<platform>/fasten.node, where the stores load it from.
// CARGO_TARGET_DIR is honoured.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { nativeTarget } from "../src/store/core.js";

const js = join(dirname(fileURLToPath(import.meta.url)), "..");
const crate = join(js, "native");
execFileSync("cargo", ["build", "--release", "--locked"], { cwd: crate, stdio: "inherit" });
const targetDir = process.env.CARGO_TARGET_DIR ?? join(crate, "target");
const lib = process.platform === "darwin" ? "libfasten_js_native.dylib" : "libfasten_js_native.so";
const out = join(js, "prebuilds", nativeTarget());
mkdirSync(out, { recursive: true });
copyFileSync(join(targetDir, "release", lib), join(out, "fasten.node"));
console.log(`installed ${join(out, "fasten.node")}`);
