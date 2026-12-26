# Code style

Rules for every TypeScript change in this repo. The general rules come from the rex-sdk coding
standards, narrowed to what this code does: one TLS 1.3 server handshake, written in Effect, for
callers that own the QUIC transport.

## Types preserve evidence

Parse untrusted bytes once, at the TLS boundary (`readMessage`, `readClientHello`), and pass the parsed
`ClientHello`, `ClientShare` and `ServerFlight` values inward. A module that receives one of those types
works with it directly.

Keep the strongest type a value already has. A signature states what the function accepts and
produces: `Uint8Array` in, `Result<ClientShare, TlsAlert>` out, not a generic record or `unknown`.

A parsed value holds a `Field`, never a `TlsReader`: a reader moves as it is read, so whoever
interprets a field starts a new one.

Derive a constrained value with a total function or a lookup table instead of a cast:

```ts
const NAMED_GROUP_IDS: readonly number[] = NAMED_GROUPS.map((group) => group.id);

const isNamedGroup = (id: number) => NAMED_GROUP_IDS.includes(id);
```

`satisfies` checks a value against its type and keeps literal inference, so it replaces most
`as const` on a returned object.

Assertions and non-null assertions are lint errors here (`consistent-type-assertions: never`,
`no-unsafe-type-assertion`, `no-non-null-assertion`). Where TypeScript cannot express an invariant
the runtime already holds, put the assertion directly above the value with a `// SAFETY:` comment
naming where the value comes from and which invariant guarantees its type, a `Verified by:` line
naming the test that fails if the invariant breaks, and the narrowest `// oxlint-disable-next-line`
for the rules that fire. Never chain through `unknown` or `any`.

## Optional values are `Option`

Every optional field, parameter, and return value is `Option.Option<A>`. `Option.getOrThrow` unwraps
it in a small function, and a comment above that function names the state that guarantees `Some`.

`undefined` and `null` belong to an external contract that requires them, and are decoded into
`Option` at that boundary.

## Errors

Every failure is a `Schema.TaggedError` carrying typed context and a `message` the detecting code
writes. Context fields hold the offsets, lengths, and codes a trace needs to reconstruct the read; no
error carries key material or handshake bytes, so every error is safe to log.

A failure that crosses the package boundary joins a union the caller matches on: `HandshakeError` in
`errors.ts` is `QuicProtocolViolation | TlsAlert`, and `index.ts` re-exports both. Messages name the
operation, the bytes, and the rule:

```ts
message: `Invalid vector length ${length} at offset ${start}.`;
```

An alert description is the one the RFC names (RFC 8446 §6), because QUIC sends it as
`0x100 + description` (RFC 9001 §4.8). A failure of the server's own cryptography is `internal_error`,
and `cryptographyFailed` logs the cause because the alert must not describe it.

A caller bug is a defect, not a typed failure: `vector` throws `RangeError` when the server's own
configuration cannot fit a length prefix.

Distinguish expected failures by tag — `Option.match`, `Effect.catchTag`/`catchTags`,
`Result.isFailure` — rather than `instanceof` or a broad `mapError`.

## Effect

Use `Effect.gen(function* () { ... })` for a workflow with dependent steps, branches, loops, or early
returns, and `.pipe(...)` for one transform or for cross-cutting policy such as retry, timeout,
tracing, and error translation. The parse path uses the same shape with `Result.gen`, and
`Result.map`/`Result.flatMap` for a single step.

Name an operation that shows up in a trace with `Effect.fn("Capability.operation")`. Reading a
message is `Effect.fn("Tls.read")`; a helper that never
reaches a trace is `Effect.fnUntraced`.

Import stable Effect modules from the package root and combine them in one declaration:
`import { Data, Effect, Redacted, Result, Schema } from "effect"`. Unstable modules come from their
entrypoint, such as `effect/crypto`.

Secret key material is `Redacted.Redacted`. Redaction prevents accidental logging and does not erase
memory, so a comment or a doc string must not promise more.

## Services and Layers

One file per capability, named for the capability. `tls-layer.ts` is the whole composition: the
cryptography a handshake needs, on the runtime's WebCrypto. A caller provides `tlsLayer` once at its
composition root, and the package never provides a layer itself.

`packages/core/src` groups its modules into `wire/` for the bytes, `identity/` for the keys, and
`handshake/` for the protocol. A folder imports only from the folders below it and `errors.ts`, and
`tls/import-direction` fails the import that reaches upward.

A capability the platform supplies comes from `effect/crypto`: `Digest`, `KeyAgreement`, `Mac`,
`SecureRandom` and `Signature` stay in the requirement channel until the caller provides them. A
function states the requirement it uses, as `PendingFinished.verify` states `Mac.Mac`.

Per-handshake state is a value, not a capability: `PendingFinished` and `ServerFlight` belong to one
connection, and a Layer would tie them to a provide-scope they cannot outlive.

## Schemas

Export a schema together with a same-named type alias:

```ts
export const TlsAlert = Schema.TaggedUnion({ ... });
export type TlsAlert = typeof TlsAlert.Type;
```

Declare a tagged union that is decoded, validated, or serialized with `Schema.TaggedUnion`, and
construct its values through `X.cases.Tag.make(...)`, which applies the variant's validation at the
construction site. Declare a field set once and reuse the object in every variant and struct that
carries it.

A union that is only constructed and matched in-process is a `Data.TaggedEnum` built with
`Data.taggedEnum`, so the tag is declared once and every value comes from the variant's constructor,
as `ConnectionEvent` and `Opening` do. Construct those values through the bundle
(`ConnectionEvent.Complete({ ... })`), never as an object literal, and take a variant's payload from
its own interface (`ReadyFields`), never from `Omit<ReadyOpening, "_tag">`. A schema there would add
a decoder nothing calls.

## Tests

Test the behaviour the schema does not own: an encoded/decoded round trip, a boundary outcome, a
normalization, a regressed edge case. A test that restates a declared constraint adds nothing the
declaration does not already say.

Every parse rule gets a property suite against an encoder written separately from the parser
(`packages/core/src/testing/client-hello.ts`), and `checkProperty` fails when a `mustReach` case never occurs.
Enumerate a finite domain completely rather than sampling it.

Derive fixture types from the implementation under test, so a contract change breaks the fixture at
compile time.

## Enforcement

Three layers hold this document, in the order they catch a mistake.

**The Effect rules** come from `@effect/tsgo`, which ships the Effect language service for the
TypeScript compiler and an Oxlint plugin. `vite.config.ts` extends its `strict` preset and makes
`any-unknown-in-error-context` an error. The project uses unstable APIs from `@effect/vitest`,
`effect/Arbitrary`, and `effect/crypto`, so `unstable-api-usage` is disabled.
`schema-class-missing-brand` is disabled too: every schema class here is a tagged error, and a
tagged error is already nominal — `_tag` discriminates it and `YieldableError` demands members no
look-alike object has.

Those rules need the patched Oxlint, so lint and check run as `vp run lint` and `vp run check`;
plain `vp check` reports `Unknown plugin: 'effecttsgo'`. `tsconfig.json` still declares the language
service, for the editor's refactors and layer graph, with `diagnostics: false` so each finding is
reported once, by Oxlint.

**The repo rules** in `dev-tooling/oxlint/plugin.ts` check leading comments on `Option.getOrThrow`,
matching exported type aliases for known schema constructors, that only a `*.test.ts` file imports
`testing/`, that `wire/`, `identity/` and `handshake/` import only from below them, and where
comments go and how JSDoc is laid out. Reviewers still check indirect dependencies and the invariant
each comment explains. Add a failing fixture in `dev-tooling/oxlint/plugin.test.ts` with each new
rule.

**A disable comment is a claim, not a silence.** `// oxlint-disable-next-line <rule>` carries a
comment naming why the rule does not apply.

## Comments

Follow [comments](comments.md) for where a comment may go, how to format JSDoc, and how to word it.

## Verify before finishing

`vp run check` covers format, lint, and types; `vp test` covers the suites.
