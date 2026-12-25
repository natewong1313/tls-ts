---
name: schema-type-alongside-value
subject: An exported Effect `Schema` value.
requirement: Export it together with a same-named type alias, `export type X =
  typeof X.Type;`.
purpose: Consumers name the decoded type directly, so no parallel hand-written
  interface and no repeated `typeof X.Type` can drift from the schema.
---

```ts
export const TransportErrorCode = Schema.BigInt.check(...);
export type TransportErrorCode = typeof TransportErrorCode.Type;
```

A value and a type alias may share one name, so the schema and its type are imported from the same place.
