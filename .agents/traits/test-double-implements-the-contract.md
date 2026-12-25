---
name: test-double-implements-the-contract
subject: A scripted test double standing in for a capability interface.
requirement: Implement the whole interface, including every outcome the real
  implementation produces, so a test drives the production path instead of
  reaching past the double to inject a state only the real implementation could
  create. When the double cannot express an outcome a test needs, extend the
  double rather than forging the event or value downstream.
purpose: A test that forges an internal event proves the machine handles that
  event, not that anything ever sends it, and a double that can only hang hides
  whole branches of the contract. Extending the double keeps the test honest
  about what production can actually do.
---
```ts
// the reader could only hang, so tests forged the events it was supposed to cause
receive: reader("open").pipe(Effect.andThen(Effect.never), ...)

// now it ends the way the packet layer does, and the machine raises its own events
read: Deferred.Deferred<Option.Option<ConnectionClose>, TransportError>;
receive: reader("open").pipe(Effect.andThen(Deferred.await(script.read)), ...)
```