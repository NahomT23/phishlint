// Builds the files that are published but not kept in git: wasm/ and the
// licences. Needs Rust with the wasm32-unknown-unknown target, and wasm-bindgen:
//   cargo install wasm-bindgen-cli --locked --version <version in Cargo.lock>

import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const out = join(here, "wasm");
const run = (command, args) => execFileSync(command, args, { cwd: root, stdio: ["ignore", "ignore", "inherit"] });

const manifest = JSON.parse(readFileSync(join(here, "package.json"), "utf8"));
const rustVersion = readFileSync(join(root, "Cargo.toml"), "utf8").match(/^version = "(.+)"/m)[1];
if (manifest.version !== rustVersion) {
  throw new Error(`package.json says ${manifest.version}, but Cargo.toml says ${rustVersion}`);
}

run("cargo", ["build", "--locked", "--profile", "wasm", "-p", "phishlint-wasm", "--target", "wasm32-unknown-unknown"]);

rmSync(out, { recursive: true, force: true });
mkdirSync(out);
const targetDir = process.env.CARGO_TARGET_DIR ?? join(root, "target");
run(process.env.WASM_BINDGEN ?? "wasm-bindgen", [
  "--target", "web", "--no-typescript", "--out-dir", out, "--out-name", "phishlint",
  join(targetDir, "wasm32-unknown-unknown", "wasm", "phishlint_wasm.wasm"),
]);

const file = join(out, "phishlint_bg.wasm");
const wasmOpt = join(dirname(createRequire(import.meta.url).resolve("binaryen/package.json")), "bin", "wasm-opt");
// -O1 compresses better than the stronger levels, which mostly inline more code.
run(process.execPath, [
  wasmOpt, "-O1", "--strip-debug", "--strip-producers",
  "--enable-bulk-memory", "--enable-nontrapping-float-to-int", "--enable-sign-ext",
  "--enable-mutable-globals", "--enable-reference-types", "--enable-multivalue",
  file, "-o", `${file}.small`,
]);
renameSync(`${file}.small`, file);

// Node reads the same bytes from JavaScript, so it still works when a server
// bundler such as the one in Next.js moves files around.
const wasm = readFileSync(file);
writeFileSync(join(out, "bytes.js"), `export default "${wasm.toString("base64")}";\n`);

for (const name of ["LICENSE-MIT", "LICENSE-APACHE"]) {
  copyFileSync(join(root, name), join(here, name));
}

const kb = (bytes) => `${Math.round(bytes / 1000)} KB`;
console.error(`phishlint_bg.wasm: ${kb(wasm.length)}, ${kb(gzipSync(wasm, { level: 9 }).length)} with gzip`);
