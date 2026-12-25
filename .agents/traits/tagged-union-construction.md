---
name: tagged-union-construction
subject: A literal `_tag` discriminator on a project-owned union, on its variant
  types, or at a construction site.
requirement: 'Declare the union with a tagged-union constructor —
  `Data.TaggedEnum` plus `Data.taggedEnum`, or `Schema.TaggedUnion` — and
  construct variants through its constructors, so the tag is written once by the
  declaration and never as a `readonly _tag: "X"` field or an object-literal
  `_tag:` property.'
applicability: Applies to any union the project declares itself, including
  unions whose values are parser output rather than schema-decoded data. Use
  `Schema.TaggedUnion` for data that is validated or crosses a boundary, and
  `Data.TaggedEnum` for plain values such as parse results. Use
  `Schema.TaggedStruct` with `Schema.Union` when a variant must be exported or
  used on its own, when the union mixes tagged structs with existing error
  classes, or when a variant needs per-variant annotations. Use
  `Schema.toTaggedUnion(tag)` to add the helpers to a union that already exists,
  including one with a discriminant other than `_tag`. Construct through the
  union itself (`X.make({ _tag, ... })`) when the tag is only known at runtime.
  An earlier stage that must name the variant before its full shape exists
  declares its own tagged union with the same tags. A type that arrives from a
  foreign declaration keeps its own tag.
purpose: "The tag and the set of variants then have one source of truth: a new
  variant cannot forget its tag, a typo cannot invent one, and exhaustive
  matching stays in sync. The case constructors apply the variant's brands,
  refinements, and defaults at the construction site, and the union supplies
  `cases`, `guards`, `isAnyOf`, `match`, `$is`, and `$match` so consumers handle
  every variant instead of switching on `_tag`."
---

Two declarations generate the tag; pick by what the value is for.

```ts
// data that crosses a boundary: validated, and consumed with match/guards
export const CloseReason = Schema.TaggedUnion({
  Local: closeFields,
  Peer: closeFields,
  IdleTimeout: {},
});
export type CloseReason = typeof CloseReason.Type;

// parser output or other plain values: no schema, no validation
type Packet = Data.TaggedEnum<{
  Initial: ProtectedLongPacket & { readonly token: Uint8Array };
  Handshake: ProtectedLongPacket;
  ZeroRtt: ProtectedLongPacket;
  Retry: BasePacket &
    RetryHeader & { readonly token: Uint8Array; readonly integrityTag: Uint8Array };
  VersionNegotiation: BasePacket &
    VersionNegotiationHeader & { readonly supportedVersions: readonly number[] };
  Short: BasePacket & ProtectedFields & { readonly spinBit: boolean };
}>;
const Packet = Data.taggedEnum<Packet>();

// construct: no _tag in the argument
const packet: Packet = Packet.Short({
  spinBit,
  destinationConnectionId,
  protectedFirstByte,
  packetNumberOffset,
  protectedBody,
  raw,
});

// name a variant without restating its shape
type ShortPacket = Data.TaggedEnum.Value<Packet, "Short">;
```

`Data.taggedEnum<A>()` applied to interfaces that already spell `_tag` only buys `$is`/`$match`; it verifies nothing. `Data.TaggedEnum<{ ... }>` as the declaration generates the tag, and rejects a member that hand-writes one:

```text
error TS2344: Type '{ Short: Tagged; }' does not satisfy the constraint
'Record<string, Record<string, any>> & "It looks like you're trying to create a tagged enum, but one or more of its members already has a `_tag` property."'
```

An earlier parse stage meets that constraint by naming its payloads as plain interfaces that both unions share. `PacketHeader` declares `Retry: RetryHeader` and `Packet` declares `Retry: BasePacket & RetryHeader & { ... }`, so neither payload spells `_tag`. The later stage moves from one union to the other with `PacketHeader.$match`.

Object literals type-check against `Type` but skip the schema, so a later brand or refinement on a field compiles and yields an undecoded value.

`Schema.TaggedUnion` cannot express a two-level tag where several variants share the outer discriminant: `toTaggedUnion` throws `Duplicate discriminant` on those.

`make` runs the schema's validations and throws `Error("Schema validation failed")` with the `SchemaIssue.Issue` in `cause`. The case constructor's field types are precise to that variant, so its tag cannot be mistyped.

### Where the constructor is not the tool

- **External input.** `make` takes `~type.make.in`, not `Encoded`, and the two coincide only for non-transforming schemas. Decode untrusted bytes, bodies and stored values with `Schema.decodeUnknown*`, then build with `make`.
- **A throw is unacceptable.** `makeOption` returns `None` for schema issues while defects and interruptions still throw; `makeEffect` keeps issues in the error channel. A throw inside a transition or action handler kills the actor and can mask the failure that caused it.
- **A branded field inside a composite.** The composite's `make` requires the already-branded value and does not re-validate it, so the check lives wherever the brand is minted. A refined but unbranded field such as `Schema.BigInt.check(...)` is still re-validated.
