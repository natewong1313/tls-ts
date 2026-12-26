/**
 * Checks a packed tarball the way a user meets it: installed from the registry's dependencies into an
 * empty project, then type checked and run through both entry points.
 *
 * A private workspace package or an undeclared dependency left in the build fails that install, type
 * check or run, so nothing here inspects imports or the manifest.
 *
 * Usage: `node dev-tooling/package-check/check.mjs <tarball>`.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const repoRoot = resolve(import.meta.dirname, "../..");
const tsc = join(repoRoot, "node_modules/typescript/bin/tsc");
const publint = join(repoRoot, "node_modules/.bin/publint");

/** Everything the tarball carries, where `src-*` is the chunk both entry points share. */
const EXPECTED_FILES = [
  "package/LICENSE",
  "package/README.md",
  "package/dist/effect.d.ts",
  "package/dist/effect.js",
  "package/dist/index.d.ts",
  "package/dist/index.js",
  "package/dist/index.js.map",
  "package/dist/src-*.js",
  "package/dist/src-*.js.map",
  "package/package.json",
];

const run = (command, args, cwd = repoRoot) =>
  execFileSync(command, args, { cwd, stdio: "inherit" });

const read = (command, args, cwd = repoRoot) =>
  execFileSync(command, args, { cwd, encoding: "utf8" });

const checkFiles = (tarball) => {
  const files = read("tar", ["-tzf", tarball])
    .trim()
    .split("\n")
    .map((file) => file.replace(/\/src-[^./]+\./u, "/src-*."));
  assert.deepEqual(files.toSorted(), EXPECTED_FILES, "The tarball carries the wrong files.");
};

/** Source maps name every bundled file, so a test fixture shows up here even when it is minified. */
const checkNoTestCode = (dist) => {
  for (const file of readdirSync(dist)) {
    assert.doesNotMatch(
      readFileSync(join(dist, file), "utf8"),
      /vite-plus|vitest|src\/testing/u,
      `${file} carries test code.`,
    );
  }
};

const checkNativeTypes = (consumer) => {
  const files = read("node", [tsc, "-p", "tsconfig.native.json", "--listFilesOnly"], consumer);
  assert.doesNotMatch(files, /node_modules\/effect\//u, "The native types depend on Effect.");
};

const checkConsumer = (tarball, consumer) => {
  cpSync(join(import.meta.dirname, "consumer"), consumer, { recursive: true });
  run("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", tarball], consumer);
  checkNoTestCode(join(consumer, "node_modules/@natewong1313/tls-ts/dist"));
  run("node", [tsc, "-p", "tsconfig.json"], consumer);
  checkNativeTypes(consumer);
  run("node", ["src/native.ts"], consumer);
  run("node", ["src/effect.ts"], consumer);
};

const [path, ...rest] = process.argv.slice(2);
assert(path !== undefined && rest.length === 0, "Usage: check.mjs <tarball>");
const tarball = resolve(path);
const consumer = mkdtempSync(join(tmpdir(), "tls-ts-consumer-"));

try {
  checkFiles(tarball);
  run(publint, [tarball]);
  checkConsumer(tarball, consumer);
} finally {
  rmSync(consumer, { recursive: true, force: true });
}
