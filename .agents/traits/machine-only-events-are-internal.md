---
name: machine-only-events-are-internal
subject: An event declared in a state machine's setup schemas.
requirement: Declare it under `schemas.internalEvents` when only the machine
  raises it, and keep `schemas.events` for what a caller may send.
purpose: An internal event can be raised but not sent, so no caller can force a
  state the machine alone decides, such as an idle timeout or a peer close, and
  the public event union keeps saying what a caller is actually allowed to do.
---
```ts
schemas: {
  events: { CLIENT_HELLO_RECEIVED: ClientHello, CLOSE: Close },
  internalEvents: { PEER_CLOSED: Close, IDLE_TIMEOUT: Schema.Struct({}) },
}
```

The two are still ordinary `on` handlers and are still raised with `enq.raise`; only the actor's send protocol narrows.