/**
 * Checks the package the way npm would publish it: build, pack with pnpm, inspect the tarball, run
 * publint and attw against it, then install it into a scratch project and complete one handshake
 * through the published entry point.
 *
 * `vp run verify` never sees any of this: the suites run against `src/`, so a package that ships the
 * wrong files, a dev-only import or a stale `dist/` stays green without this check.
 */

import { execFileSync } from "node:child_process";
import {
  copyFileSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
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
 * `--profile esm-only` ignores the node10 and node16-CJS rows: the package has no CommonJS entry on
 * purpose, so those are not failures.
 */
const lintTarball = (tarball) => {
  const linters = [
    { tool: "publint", args: [tarball] },
    { tool: "attw", args: ["--profile", "esm-only", tarball] },
  ];
  for (const { tool, args } of linters) {
    try {
      run(bin(tool), args);
    } catch (error) {
      fail(`${tool} rejected the tarball:\n${text(error.stdout)}${text(error.stderr)}`);
    }
  }
};

const installAndHandshake = (tarball, scratch) => {
  writeFileSync(
    join(scratch, "package.json"),
    `${JSON.stringify({ name: "tls-ts-package-check", private: true, type: "module" }, null, 2)}\n`,
  );
  run("npm", ["install", "--no-audit", "--no-fund", tarball, "effect@^4.2.1"], { cwd: scratch });
  for (const file of ["fixtures.mjs", "handshake.mjs"]) {
    copyFileSync(join(here, file), join(scratch, file));
  }
  process.stdout.write(run("node", ["handshake.mjs"], { cwd: scratch }));
};

const scratch = mkdtempSync(join(tmpdir(), "tls-ts-package-"));
const tarballs = join(scratch, "tarballs");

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
  installAndHandshake(tarball, scratch);
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
