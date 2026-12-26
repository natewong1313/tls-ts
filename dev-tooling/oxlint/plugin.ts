import { definePlugin, defineRule } from "vite-plus/lint/plugins";
import type { Comment, ESTree } from "vite-plus/lint/plugins";

/** A path into a `testing/` folder, which holds fixtures for tests. */
const TESTING_FIXTURE = /\/testing(?:\/|$)/u;

/** A file inside a `testing/` folder, which may build on other fixtures. */
const FIXTURE_FILE = /\/testing\/[^/]+$/u;

/** A file the test runner collects. */
const TEST_FILE = /\.(?:test|spec)\.[cm]?[jt]sx?$/u;

/**
 * The statement or object property that owns a node, whose leading comment explains it.
 */
const owningClause = (node: ESTree.Node): ESTree.Node => {
  let current = node;
  for (let parent = current.parent; parent !== null; parent = current.parent) {
    if (parent.type === "Property") return parent;
    if (
      parent.type === "BlockStatement" ||
      parent.type === "Program" ||
      parent.type === "StaticBlock"
    )
      return current;
    current = parent;
  }
  return current;
};

/** The dotted path of a static member expression, such as `Option.getOrThrow`. */
const memberPath = (node: ESTree.Node | null | undefined): string | undefined => {
  if (node === null || node === undefined) return undefined;
  if (node.type === "Identifier") return node.name;
  if (node.type !== "MemberExpression" || node.computed) return undefined;
  const object = memberPath(node.object);
  const property = node.property.type === "Identifier" ? node.property.name : undefined;
  return object === undefined || property === undefined ? undefined : `${object}.${property}`;
};

type ModuleReference =
  | ESTree.ImportDeclaration
  | ESTree.ExportNamedDeclaration
  | ESTree.ExportAllDeclaration
  | ESTree.ImportExpression;

/** Visits every import, re-export, and dynamic import that names its module with a string literal. */
const onModuleSource = (visit: (node: ModuleReference, source: string) => void) => {
  const visitor = (node: ModuleReference) => {
    if (node.source?.type !== "Literal" || typeof node.source.value !== "string") return;
    visit(node, node.source.value);
  };
  return {
    ImportDeclaration: visitor,
    ExportNamedDeclaration: visitor,
    ExportAllDeclaration: visitor,
    ImportExpression: visitor,
  };
};

/**
 * Keeps `testing/` out of shipped code.
 *
 * It checks relative paths only, since a package from elsewhere may have `testing` in its name.
 */
const testingIsTestOnly = defineRule({
  meta: {
    type: "problem",
    docs: {
      description: "Only a test imports `testing/`, which holds fixtures for `*.test.ts` files.",
    },
    messages: {
      testOnly:
        "`{{source}}` is a test fixture. `testing/` holds RFC samples, encoders, and property helpers for `*.test.ts` files, and it imports the test runner. Build the value where it is needed, or pass it in.",
    },
  },
  create: (context) => {
    const filename = context.filename.replaceAll("\\", "/");
    if (TEST_FILE.test(filename) || FIXTURE_FILE.test(filename)) return {};
    return onModuleSource((node, source) => {
      if (!source.startsWith(".")) return;
      if (!TESTING_FIXTURE.test(source)) return;
      context.report({ node, messageId: "testOnly", data: { source } });
    });
  },
});

/**
 * The folders under `packages/core/src` whose modules may import only from below them.
 *
 * Every layer may also import `errors.ts`, which each of them raises from, and its own modules.
 */
const LAYER_IMPORTS: ReadonlyMap<string, readonly string[]> = new Map([
  ["wire", []],
  ["identity", ["wire"]],
  ["handshake", ["identity", "wire"]],
]);

/** A file inside `packages/core/src`, whose folders `LAYER_IMPORTS` orders. */
const CORE_SOURCE = /(?:^|\/)packages\/core\/src\//u;

/** The path of a file from `packages/core/src`, when the file is inside it. */
const corePath = (filename: string) => {
  const path = filename.replaceAll("\\", "/");
  const match = CORE_SOURCE.exec(path);
  return match === null ? undefined : path.slice(match.index + match[0].length);
};

/** The path from `packages/core/src` that a relative import names. */
const importedPath = (directory: readonly string[], source: string) => {
  const path = [...directory];
  for (const segment of source.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment !== "..") {
      path.push(segment);
      continue;
    }
    if (path.length === 0) return undefined;
    path.pop();
  }
  return path;
};

const importDirection = defineRule({
  meta: {
    type: "problem",
    docs: {
      description: "`wire/`, `identity/` and `handshake/` import only from below them.",
    },
    messages: {
      direction:
        "`{{layer}}/` may import only {{reachable}}, but this reaches `{{target}}`. The layers point one way: `wire/` holds bytes, `identity/` holds keys, `handshake/` speaks the protocol, and `connection.ts` drives all three.",
    },
  },
  create: (context) => {
    if (TEST_FILE.test(context.filename)) return {};
    const path = corePath(context.filename);
    if (path === undefined) return {};
    const directory = path.split("/").slice(0, -1);
    const layer = directory.at(0);
    if (layer === undefined) return {};
    const below = LAYER_IMPORTS.get(layer);
    if (below === undefined) return {};
    const reachable = [
      ...below.map((name) => `\`${name}/\``),
      "`errors.ts`",
      "its own modules",
    ].join(", ");
    return onModuleSource((node, source) => {
      if (!source.startsWith(".")) return;
      const target = importedPath(directory, source);
      if (target === undefined || target.length === 0) return;
      const [targetLayer] = target;
      if (targetLayer === layer || below.includes(targetLayer)) return;
      if (target.length === 1 && targetLayer === "errors") return;
      context.report({
        node,
        messageId: "direction",
        data: { layer, reachable, target: targetLayer },
      });
    });
  },
});

/**
 * Requires a reason beside each `Option.getOrThrow`.
 *
 * Tests are exempt: a test builds the value it unwraps, and a `None` there should fail the test.
 */
const getOrThrowNeedsComment = defineRule({
  meta: {
    type: "problem",
    docs: {
      description: "`Option.getOrThrow` names the transitions that guarantee `Some`.",
    },
    messages: {
      comment:
        "`getOrThrow` fails the fiber when the value is `None`. A leading comment on the call or its enclosing clause must name the transitions that guarantee `Some`.",
    },
  },
  create: (context) => {
    if (TEST_FILE.test(context.filename)) return {};
    const calls = new Set<string>();
    const code = context.sourceCode;
    const explained = (node: ESTree.Node) =>
      code
        .getCommentsBefore(node)
        .some(
          (comment) =>
            comment.loc.end.line >= node.loc.start.line - 1 &&
            code.getTokenBefore(comment)?.loc.end.line !== comment.loc.start.line,
        );

    return {
      ImportDeclaration(node) {
        if (node.source.value !== "effect") return;
        for (const specifier of node.specifiers) {
          if (specifier.type === "ImportNamespaceSpecifier")
            calls.add(`${specifier.local.name}.Option.getOrThrow`);
          if (
            specifier.type === "ImportSpecifier" &&
            specifier.imported.type === "Identifier" &&
            specifier.imported.name === "Option"
          )
            calls.add(`${specifier.local.name}.getOrThrow`);
        }
      },
      CallExpression(node) {
        const path = memberPath(node.callee);
        if (path && calls.has(path) && !explained(node) && !explained(owningClause(node)))
          context.report({ node, messageId: "comment" });
      },
    };
  },
});

/**
 * The schema-producing calls used here.
 *
 * Decoders and encoders are left out because they return functions.
 */
const schemaConstructors = new Set([
  "Schema.Struct",
  "Schema.TaggedUnion",
  "Schema.Union",
  "Schema.Array",
  "Schema.NonEmptyArray",
  "Schema.Literals",
  "Schema.Record",
  "Schema.BigInt.check",
  "Schema.BigIntFromString.pipe",
]);

const schemaTypeAlongsideValue = defineRule({
  meta: {
    type: "problem",
    docs: {
      description: "Export a schema together with a same-named type alias.",
    },
    messages: {
      missing:
        "`{{name}}` is exported without its type. Add `export type {{name}} = typeof {{name}}.Type` beside it, so a caller names the decoded value instead of writing `typeof {{name}}.Type`.",
    },
  },
  create: (context) => ({
    Program: (node) => {
      const schemas = new Map<string, ESTree.Node>();
      const aliases = new Set<string>();

      for (const statement of node.body) {
        if (statement.type !== "ExportNamedDeclaration") continue;
        const declaration = statement.declaration;
        if (declaration === null || declaration === undefined) continue;
        if (declaration.type === "VariableDeclaration") {
          for (const declarator of declaration.declarations) {
            const { id, init } = declarator;
            if (id.type !== "Identifier" || init?.type !== "CallExpression") continue;
            const path = memberPath(init.callee);
            if (path && schemaConstructors.has(path)) schemas.set(id.name, id);
          }
        } else if (declaration.type === "TSTypeAliasDeclaration") {
          aliases.add(declaration.id.name);
        }
      }

      for (const [name, id] of schemas)
        if (!aliases.has(name)) context.report({ node: id, messageId: "missing", data: { name } });
    },
  }),
});

/** A comment that must sit beside the line it describes. */
const TIED_TO_NEXT_LINE = /^\s*(?:SAFETY:|(?:oxlint|eslint)-(?:disable|enable)|@ts-expect-error)/u;

/** Groups comments with only whitespace between them, so a wrapped comment is reported once. */
const groupAdjacent = (
  comments: ReadonlyArray<Comment>,
  text: string,
): ReadonlyArray<ReadonlyArray<Comment>> => {
  const groups: Array<Array<Comment>> = [];
  for (const comment of comments) {
    const group = groups.at(-1);
    const previous = group?.at(-1);
    const gap =
      previous === undefined ? undefined : text.slice(previous.range[1], comment.range[0]);
    if (group !== undefined && gap !== undefined && /^[^\S\n]*\n?[^\S\n]*$/u.test(gap))
      group.push(comment);
    else groups.push([comment]);
  }
  return groups;
};

const noCommentsInBlocks = defineRule({
  meta: {
    type: "suggestion",
    docs: {
      description: "Keep comments out of blocks; a named function explains the code instead.",
    },
    messages: {
      inBlock:
        "A comment inside a block usually means the code is not obvious. Move the code into a function whose name says what it does, and put any reason the reader still needs above that function. See `dev-tooling/agent-docs/comments.md`.",
    },
  },
  create: (context) => {
    const blocks: Array<ESTree.Node> = [];
    const collect = (node: ESTree.Node) => {
      blocks.push(node);
    };
    const isInBlock = (comment: Comment) =>
      blocks.some(
        (block) => block.range[0] < comment.range[0] && comment.range[1] < block.range[1],
      );

    return {
      BlockStatement: collect,
      StaticBlock: collect,
      "Program:exit": () => {
        const comments = context.sourceCode.getAllComments().filter(isInBlock);
        for (const group of groupAdjacent(comments, context.sourceCode.text)) {
          const [first] = group;
          if (first === undefined || group.some(({ value }) => TIED_TO_NEXT_LINE.test(value)))
            continue;
          context.report({ loc: first.loc, messageId: "inBlock" });
        }
      },
    };
  },
});

/** Abbreviations whose final period does not end a sentence. */
const ABBREVIATION = /\b(?:e\.g|i\.e|etc|vs|cf)\./giu;

/** The end of one sentence followed by the start of another. */
const SENTENCE_BREAK = /[.!?][)"'`]*\s+[A-Z0-9`"'(]/u;

/** A bold heading that splits a comment into sections. */
const SECTION_HEADING = /^[\s*]*\*\*(?:Details|Gotchas):?\*\*/imu;

const jsdocShape = defineRule({
  meta: {
    type: "suggestion",
    docs: {
      description: "Single-line JSDoc holds one sentence, and no JSDoc has section headings.",
    },
    messages: {
      multiline:
        "Single-line JSDoc holds one sentence. Put this comment on multiple lines. See `dev-tooling/agent-docs/comments.md`.",
      section:
        "JSDoc has no `**Details**` or `**Gotchas**` headings. Write plain paragraphs, with the most important one first. See `dev-tooling/agent-docs/comments.md`.",
    },
  },
  create: (context) => ({
    Program: () => {
      for (const comment of context.sourceCode.getAllComments()) {
        if (comment.type !== "Block" || !comment.value.startsWith("*")) continue;
        const text = comment.value.slice(1);
        if (!text.includes("\n") && SENTENCE_BREAK.test(text.replaceAll(ABBREVIATION, "")))
          context.report({ loc: comment.loc, messageId: "multiline" });
        if (SECTION_HEADING.test(text)) context.report({ loc: comment.loc, messageId: "section" });
      }
    },
  }),
});

export default definePlugin({
  meta: { name: "tls" },
  rules: {
    "get-or-throw-needs-comment": getOrThrowNeedsComment,
    "import-direction": importDirection,
    "jsdoc-shape": jsdocShape,
    "no-comments-in-blocks": noCommentsInBlocks,
    "schema-type-alongside-value": schemaTypeAlongsideValue,
    "testing-is-test-only": testingIsTestOnly,
  },
});
