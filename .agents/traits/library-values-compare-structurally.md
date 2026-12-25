---
name: library-values-compare-structurally
subject: An equality check on a value a library produced, such as a snapshot, a
  state value, or a decoded result.
requirement: Compare it with Effect's `Equal.equals`, or by a derived primitive
  such as a tag, never with `===` or `!==`.
applicability: Values with a deliberate stable identity — an Effect, a `Ref`, a
  service instance, a fiber — are compared by reference on purpose.
purpose: A library may rebuild an equal value on every call or reuse one object
  by internal caching, and neither is part of its contract. An identity check
  therefore reports a change that did not happen, or misses one, and the
  deduplication that depends on it quietly stops working.
---
```ts
// instead of: Stream.changesWith((a, b) => a.value === b.value)
Stream.changesWith((a, b) => Equal.equals(a.value, b.value))
```