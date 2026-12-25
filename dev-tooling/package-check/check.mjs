/**
 * Checks the package the way npm would publish it: build, pack with pnpm, inspect the tarball and run
 * publint against it.
 *
 * `vp run verify` never sees any of this: the suites run against `src/`, so a package that ships the
 * wrong files or a dev-only import stays green without this check.
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const bin = (name) => join(root, "node_modules", ".bin", name);

const expected = [
  "package/LICENSE",
  "package/README.md",
  "package/dist/index.d.ts",
  "package/dist/index.js",
  "package/dist/index.js.map",
  "package/package.json",
];

const forbidden = ["vite-plus", "vitest", "@effect/vitest", "src/testing"];

const fail = (message) => {
  console.error(`package check: ${message}`);
  process.exit(1);
};

const run = (command, args, options = {}) =>
  execFileSync(command, args, { cwd: root, encoding: "utf8", stdio: "pipe", ...options });

const text = (value) => (value === undefined || value === null ? "" : String(value));

const checkContents = (tarball) => {
  const entries = run("tar", ["-tzf", tarball])
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.endsWith("/"))
    .sort();
  const unexpected = entries.filter((entry) => !expected.includes(entry));
  const missing = expected.filter((entry) => !entries.includes(entry));
  if (unexpected.length > 0) {
    fail(`the tarball carries files it should not: ${unexpected.join(", ")}`);
  }
  if (missing.length > 0) {
    fail(`the tarball is missing: ${missing.join(", ")}`);
  }
};

const checkNoDevImports = () => {
  for (const name of readdirSync(join(root, "dist"))) {
    const contents = readFileSync(join(root, "dist", name), "utf8");
    for (const forbiddenName of forbidden) {
      if (contents.includes(forbiddenName)) {
        fail(`dist/${name} mentions ${forbiddenName}`);
      }
    }
  }
};

/**
 * publint reads the manifest and the tarball: a `types` condition in the wrong place, or a file the
 * manifest promises and the tarball does not carry, fails here.
 */
const lintTarball = (tarball) => {
  try {
    run(bin("publint"), [tarball]);
  } catch (error) {
    fail(`publint rejected the tarball:\n${text(error.stdout)}${text(error.stderr)}`);
  }
};

const tarballs = mkdtempSync(join(tmpdir(), "tls-ts-package-"));

try {
  run(bin("vp"), ["pack"]);
  run("pnpm", ["pack", "--pack-destination", tarballs]);

  const packed = readdirSync(tarballs).filter((name) => name.endsWith(".tgz"));
  if (packed.length !== 1) {
    fail(`expected one tarball, found ${packed.length}`);
  }
  const tarball = join(tarballs, packed[0]);

  checkContents(tarball);
  checkNoDevImports();
  lintTarball(tarball);
  console.log("package check: the tarball holds the published files and publint accepts it");
} finally {
  rmSync(tarballs, { recursive: true, force: true });
}
