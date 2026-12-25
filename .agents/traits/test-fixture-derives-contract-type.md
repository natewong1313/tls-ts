---
name: test-fixture-derives-contract-type
subject: How a test fixture obtains the type of a contract it exercises.
requirement: Derive it from the implementation under test, such as
  `EventFromLogic<typeof machine>` or `typeof Schema.Type`, rather than
  re-declaring the union or payload shape by hand.
purpose: A contract change then breaks the fixture at compile time instead of
  leaving a stale hand-written type that keeps passing against the old shape.
---

```ts
// instead of a hand-written union of as-const event literals
type ConnectionEvent = EventFromLogic<typeof connectionMachine>;
```

Verify the derivation constrains something before relying on it: a wrong payload field or an unknown variant name must be a type error.
