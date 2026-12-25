---
name: flat-tag-over-variant-guards
subject: How code tells apart the variants of a tagged union it owns
requirement: A union has one flat _tag with a distinct value per variant. Code
  that handles every variant uses the union's generated matcher ($match or
  match), never a switch or if/else chain on _tag. Code that singles out one
  variant compares _tag directly or uses the union's generated guards, never a
  hand-written is* type guard. A variant's fields are declared as a named type
  that the union refers to, never recovered from the union by omitting _tag.
applicability: Applies to unions declared in this project. A single-variant
  check or filter such as `packet._tag === "Initial"` is allowed, and so is
  reading _tag as a value, for example in an error message. Predicates over raw
  values, such as a bit test on a byte, are not variant guards.
purpose: The generated matcher is exhaustive by construction and keeps the tag
  out of the code that handles variants. Hand-written guards duplicate what the
  tag already states and usually hide a nested discriminant that callers cannot
  narrow on. Stripping the tag back off a union hides a plain type that could
  have been named.
---

Handle every variant with the matcher:

```ts
PacketHeader.$match(header, {
  Retry: (header) => readRetryPacket(reader, start, header),
  Short: (header) => readShortPacket(reader, start, header),
  // ...one handler per variant
});
```

Avoid `switch (header._tag) { case "Retry": ... }`.

For one variant, prefer `packets.filter((packet) => packet._tag === "Initial")`. Where a function is needed, use `Packet.$is("Initial")` from `Data.taggedEnum`, or `.guards` / `.isAnyOf` from `Schema.TaggedUnion`.

Avoid `const isInitial = (p: Packet): p is InitialPacket => "packetType" in p && p.packetType === "initial"`.

Name a variant's fields before the union uses them:

```ts
interface RetryHeader extends LongHeaderFields {
  readonly version: QuicVersion;
}
type PacketHeader = Data.TaggedEnum<{ Retry: RetryHeader; Short: ShortHeader }>;
```

Avoid `Omit<Data.TaggedEnum.Value<PacketHeader, "Retry">, "_tag">`.
