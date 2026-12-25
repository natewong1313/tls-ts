---
name: repeated-field-sets-declared-once
subject: A set of schema fields that appears in more than one variant, event,
  action parameter, or error variant.
requirement: Declare the field set once as a const and reuse it in every
  position that carries it.
purpose: The copies cannot fall out of lockstep, so adding or retyping a field
  cannot leave one path behind.
---

```ts
const closeFields = {
  code: TransportErrorCode,
  message: Schema.String,
};

Schema.TaggedUnion({ Local: closeFields, Peer: closeFields, IdleTimeout: {} });
Schema.Struct(closeFields);
```

`Schema.Struct` and `Schema.TaggedStruct` spread the fields they are given, so one shared object is safe to reuse and is never mutated.
