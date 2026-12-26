import { RuleTester } from "vite-plus/lint/plugins-dev";
import { describe, it } from "vite-plus/test";

import plugin from "./plugin.ts";

// RuleTester reports through the test framework's own `describe` and `it`.
RuleTester.describe = (text, fn) => {
  describe(text, fn);
};
RuleTester.it = (text, fn) => {
  it(text, fn);
};

// The rules are written for TypeScript files, so every fixture parses as TypeScript.
const tester = new RuleTester({ languageOptions: { parserOptions: { lang: "ts" } } });

const HELLO = "src/hello.ts";

/** A module in each layer, named the way the tree names it. */
const WIRE = "packages/core/src/wire/reader.ts";
const IDENTITY = "packages/core/src/identity/credentials.ts";
const HANDSHAKE = "packages/core/src/handshake/schedule.ts";
const CONNECTION = "packages/core/src/connection.ts";

/** Runs a rule from the plugin, so a rename breaks the test at compile time. */
const run = (name: keyof typeof plugin.rules, tests: Parameters<RuleTester["run"]>[2]) => {
  const rule = plugin.rules[name];
  if (rule === undefined) throw new Error(`The plugin declares no rule named ${name}.`);
  tester.run(name, rule, tests);
};

describe("testing-is-test-only", () => {
  run("testing-is-test-only", {
    valid: [
      {
        code: 'import { checkProperty } from "../testing/arbitraries";',
        filename: "src/hello.test.ts",
      },
      {
        code: 'import { h3 } from "../testing/client-hello";',
        filename: "src/hello.spec.ts",
      },
      {
        name: "allows a fixture to import another fixture",
        code: 'import { h3 } from "./client-hello";',
        filename: "src/testing/credentials.ts",
      },
      {
        name: "allows a package with `testing` in its name",
        code: 'import { test } from "some/testing/helpers";',
        filename: HELLO,
      },
      { code: 'import { Effect } from "effect";', filename: HELLO },
    ],
    invalid: [
      {
        code: 'import { h3 } from "../testing/client-hello";',
        filename: HELLO,
        errors: [{ messageId: "testOnly" }],
      },
      {
        code: 'export * from "./testing/arbitraries";',
        filename: HELLO,
        errors: [{ messageId: "testOnly" }],
      },
      {
        code: 'export const load = () => import("./testing/credentials");',
        filename: HELLO,
        errors: [{ messageId: "testOnly" }],
      },
      {
        code: 'import "./testing";',
        filename: HELLO,
        errors: [{ messageId: "testOnly" }],
      },
    ],
  });
});

describe("import-direction", () => {
  run("import-direction", {
    valid: [
      {
        name: "allows wire to import the shared errors",
        code: 'import { malformed } from "../errors";',
        filename: WIRE,
      },
      { code: 'import type { Width } from "./codes";', filename: WIRE },
      {
        name: "allows identity to import wire",
        code: 'import { join } from "../wire/writer";',
        filename: IDENTITY,
      },
      { code: 'import type { ServerKeyAlgorithm } from "./signature-scheme";', filename: IDENTITY },
      {
        name: "allows handshake to import identity and wire",
        code: 'import type { SigningIdentity } from "../identity/server-identity";',
        filename: HANDSHAKE,
      },
      { code: 'import { HandshakeType } from "../wire/codes";', filename: HANDSHAKE },
      { code: 'import { Alert } from "../errors";', filename: HANDSHAKE },
      {
        name: "allows a top-level module to drive every layer",
        code: 'import { buildFlight } from "./handshake/server-flight";',
        filename: CONNECTION,
      },
      {
        name: "exempts a test beside its module",
        code: 'import { createServerConnection } from "../connection";',
        filename: "packages/core/src/handshake/schedule.test.ts",
      },
      {
        name: "allows a package",
        code: 'import { Result } from "effect";',
        filename: WIRE,
      },
      {
        name: "ignores a file outside core",
        code: 'import { hash } from "../../core/src/handshake/schedule";',
        filename: "packages/sdk/src/index.ts",
      },
    ],
    invalid: [
      {
        name: "rejects wire importing handshake",
        code: 'import { parseOpening } from "../handshake/negotiation";',
        filename: WIRE,
        errors: [{ messageId: "direction" }],
      },
      {
        code: 'import { validateCredentials } from "../identity/credentials";',
        filename: WIRE,
        errors: [{ messageId: "direction" }],
      },
      {
        name: "rejects a type-only import the same way",
        code: 'import type { ServerPreferences } from "../handshake/negotiation";',
        filename: IDENTITY,
        errors: [{ messageId: "direction" }],
      },
      {
        name: "rejects a layer importing the module that drives it",
        code: 'import { createServerConnection } from "../connection";',
        filename: HANDSHAKE,
        errors: [{ messageId: "direction" }],
      },
      {
        code: 'export * from "../index";',
        filename: HANDSHAKE,
        errors: [{ messageId: "direction" }],
      },
      {
        code: 'export const load = () => import("../handshake/schedule");',
        filename: IDENTITY,
        errors: [{ messageId: "direction" }],
      },
    ],
  });
});

describe("get-or-throw-needs-comment", () => {
  run("get-or-throw-needs-comment", {
    valid: [
      {
        code: [
          'import { Option } from "effect";',
          "// Every transition into `finished` sets the secret, so `None` is unreachable here.",
          "export const secret = (context: { readonly secret: Option.Option<number> }) =>",
          "  Option.getOrThrow(context.secret);",
        ].join("\n"),
      },
      {
        code: [
          'import { Option as O } from "effect";',
          "export const secret = (option: O.Option<number>) =>",
          "  // `accept` sets the secret before it yields to the caller.",
          "  O.getOrThrow(option);",
        ].join("\n"),
      },
      {
        code: [
          'import { Option } from "effect";',
          "export const secret = (option: Option.Option<number>) => Option.getOrNull(option);",
        ].join("\n"),
      },
    ],
    invalid: [
      {
        code: 'import * as E from "effect"; E.Option.getOrThrow(value);',
        errors: [{ messageId: "comment" }],
      },
      {
        code: 'import { Option } from "effect"; // unrelated\nOption.getOrThrow(value);',
        errors: [{ messageId: "comment" }],
      },
      {
        code: [
          'import { Option } from "effect";',
          "export const secret = (option: Option.Option<number>) => Option.getOrThrow(option);",
        ].join("\n"),
        errors: [{ messageId: "comment" }],
      },
      {
        code: [
          'import { Option as O } from "effect";',
          "export const secret = (option: O.Option<number>) => O.getOrThrow(option);",
        ].join("\n"),
        errors: [{ messageId: "comment" }],
      },
    ],
  });
});

describe("schema-type-alongside-value", () => {
  run("schema-type-alongside-value", {
    valid: [
      {
        code: [
          'import { Schema } from "effect";',
          "export const TlsAlert = Schema.TaggedUnion({});",
          "export type TlsAlert = typeof TlsAlert.Type;",
        ].join("\n"),
      },
      {
        code: 'import { Schema } from "effect"; export const Decode = Schema.decodeSync(Schema.String);',
      },
      {
        name: "allows a decoder without an alias",
        code: [
          'import { Schema } from "effect";',
          "export const decodeHex = Schema.decodeSync(Schema.Uint8ArrayFromHex);",
        ].join("\n"),
      },
      {
        name: "allows a private schema without an alias",
        code: ['import { Schema } from "effect";', "const ClientHello = Schema.Struct({});"].join(
          "\n",
        ),
      },
    ],
    invalid: [
      {
        code: [
          'import { Schema } from "effect";',
          "export const TlsAlert = Schema.TaggedUnion({});",
        ].join("\n"),
        errors: [{ messageId: "missing" }],
      },
      {
        code: [
          'import { Schema } from "effect";',
          "export const VarInt = Schema.BigInt.check();",
        ].join("\n"),
        errors: [{ messageId: "missing" }],
      },
    ],
  });
});

describe("no-comments-in-blocks", () => {
  run("no-comments-in-blocks", {
    valid: [
      "// Why this exists.\nexport const read = () => 1;",
      "export interface Options {\n  /** The longest wait, in milliseconds. */\n  readonly wait: number;\n}",
      "export class Reader {\n  /** Reads one byte. */\n  read() { return 1; }\n}",
      "export const options = {\n  // The RFC minimum.\n  size: 1200,\n};",
      "const f = () => {\n  // SAFETY: `make` set this.\n  // Verified by: a test.\n  return 1;\n};",
      "const f = () => {\n  // The parser reports unknown.\n  // oxlint-disable-next-line some-rule\n  return 1;\n};",
      'const f = () => { return "// not a comment"; };',
    ],
    invalid: [
      { code: "const f = () => {\n  // Why.\n  return 1;\n};", errors: [{ messageId: "inBlock" }] },
      { code: "function f() { return 1; /* why */ }", errors: [{ messageId: "inBlock" }] },
      {
        code: "const f = function* () {\n  yield 1; // first\n};",
        errors: [{ messageId: "inBlock" }],
      },
      {
        code: "const f = () => {\n  return {\n    // Why.\n    a: 1,\n  };\n};",
        errors: [{ messageId: "inBlock" }],
      },
      {
        code: "class A {\n  static {\n    // Why.\n  }\n}",
        errors: [{ messageId: "inBlock" }],
      },
      {
        code: "const f = () => {\n  // One comment\n  // on two lines.\n  return 1;\n};",
        errors: [{ messageId: "inBlock" }],
      },
      {
        code: "const f = () => {\n  // Why.\n\n  // SAFETY: `make` set this.\n  return 1;\n};",
        errors: [{ messageId: "inBlock" }],
      },
    ],
  });
});

describe("jsdoc-shape", () => {
  run("jsdoc-shape", {
    valid: [
      "/** Why the handshake ended. */\nexport const a = 1;",
      "/** The idle timeout, in ms, e.g. `30.5` (RFC 9000 §10.1). */\nexport const a = 1;",
      "/**\n * Sends one flight.\n *\n * A lost one is not resent.\n */\nexport const a = 1;",
      "/* First. Second. */\nexport const a = 1;",
      "// First. Second.\nexport const a = 1;",
    ],
    invalid: [
      {
        code: "/** Sends one flight. A lost one is not resent. */\nexport const a = 1;",
        errors: [{ messageId: "multiline" }],
      },
      {
        code: "/** Never leaves this module. `accept` logs it. */\nexport const a = 1;",
        errors: [{ messageId: "multiline" }],
      },
      {
        code: "/**\n * Sends.\n *\n * **Details**\n *\n * More.\n */\nexport const a = 1;",
        errors: [{ messageId: "section" }],
      },
      {
        code: "/**\n * Sends.\n *\n * **Gotchas**\n *\n * More.\n */\nexport const a = 1;",
        errors: [{ messageId: "section" }],
      },
    ],
  });
});
