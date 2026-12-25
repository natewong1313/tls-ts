import { strict } from "@effect/tsgo/oxlint-presets";
import { defineConfig } from "vite-plus";
import { configDefaults } from "vite-plus/test/config";

/**
 * `strict` declares the `effecttsgo` plugin, which exists only in the Oxlint build that
 * `@effect/tsgo` ships: a bare `vp check` cannot parse this config ("Unknown plugin: 'effecttsgo'").
 * Run the checks through the wrapper instead — `vp run check` and `vp run lint` — which preloads it.
 *
 * The rules below the preset are the whole exception list; `dev-tooling/agent-docs/code-style.md` says why.
 */

/**
 * Paths this repo does not write: agent tooling's config and skills, and the upstream repositories
 * cloned for reference. The root dot-directories are, or contain, symlinks into
 * `dev-tooling/agent-config`, so both views of them are skipped.
 */
const ignoredPaths = [
  ".agents/**",
  ".claude/**",
  ".codex/**",
  ".pi/**",
  "dev-tooling/agent-config/.claude/**",
  "dev-tooling/agent-config/.codex/**",
  "dev-tooling/agent-config/.pi/**",
  "dev-tooling/reference-repos/**",
];

/**
 * Scripts that run against the packed tarball, not against the repository. They import `tls-ts`,
 * which self-resolves to `dist/` here, and `dist/` does not exist until the package is built, so the
 * type-aware rules see `any` instead of the published types. Formatting still applies.
 */
const unlintedPaths = ["dev-tooling/package-check/**"];

export default defineConfig({
  fmt: {
    ignorePatterns: [...ignoredPaths],
  },
  lint: {
    extends: [strict],
    jsPlugins: [
      { name: "vite-plus", specifier: "vite-plus/oxlint-plugin" },
      { name: "tls", specifier: "./dev-tooling/oxlint/plugin.ts" },
    ],
    rules: {
      "typescript/consistent-type-assertions": ["error", { assertionStyle: "never" }],
      "typescript/no-explicit-any": "error",
      "typescript/no-non-null-assertion": "error",
      "typescript/no-unnecessary-type-assertion": "error",
      "typescript/no-unsafe-type-assertion": "error",
      "vite-plus/prefer-vite-plus-imports": "error",
      "effecttsgo/any-unknown-in-error-context": "error",
      "effecttsgo/schema-class-missing-brand": "off",
      // `@effect/vitest`, `effect/Arbitrary`, and `effect/crypto` are unstable by design; the pinned
      // `effect` version is the review surface.
      "effecttsgo/unstable-api-usage": "off",
      // The repo rules in `dev-tooling/oxlint/plugin.ts`.
      "tls/get-or-throw-needs-comment": "error",
      "tls/jsdoc-shape": "error",
      "tls/no-comments-in-blocks": "error",
      "tls/schema-type-alongside-value": "error",
      "tls/testing-is-test-only": "error",
    },
    options: { typeAware: true, typeCheck: true },
    ignorePatterns: [...ignoredPaths, ...unlintedPaths],
  },
  /**
   * The published package is `dist/`, built by `vp pack` (tsdown) into `npm run build`.
   *
   * `src/` imports without file extensions, which Node cannot resolve, so the build is what makes the
   * package importable at all. `deps.neverBundle` keeps `effect` and both `@peculiar` packages
   * external: a bundled `effect` would give the consumer a second `Layer` and `Service` identity.
   * `platform: "neutral"` because the handshake uses Web APIs only, so the same build serves Node
   * and Workers.
   */
  pack: {
    entry: ["src/index.ts"],
    format: "esm",
    dts: true,
    sourcemap: true,
    clean: true,
    fixedExtension: false,
    platform: "neutral",
    target: "es2023",
    deps: { neverBundle: true },
  },
  test: {
    // The property suites run for seconds, and longer on a busy machine or a small CI runner. The
    // default of 5 seconds failed them there with nothing wrong.
    testTimeout: 60_000,
    // The reference repositories are upstream checkouts, so their tests are not this suite's.
    exclude: [...configDefaults.exclude, "dev-tooling/reference-repos/**"],
  },
});
