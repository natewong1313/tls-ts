---
name: state-deadline-in-milliseconds
subject: A deadline or delay declared on a state machine state.
requirement: Declare it with the state's `timeout` and `onTimeout` (or `after`)
  as a number of milliseconds, or as a named delay. Do not implement it as an
  invoked sleep actor, and never pass an Effect `Duration`.
applicability: A delay whose length comes from a service rather than from
  context — which a delay function cannot read — may stay an invoked actor.
purpose: A state timer is cancelled when the state exits, appears in
  `snapshot.timers` and inspection, and runs on Effect's `Clock` so `TestClock`
  drives it without waiting. A `Duration` where milliseconds are expected
  compiles and schedules nothing, so the deadline silently never fires.
---
```ts
// instead of invoke: { src: "handshakeDeadline", onDone: { target: "#closed" } }
// with effect: Effect.sleep(HANDSHAKE_TIMEOUT)
connecting: {
  timeout: HANDSHAKE_TIMEOUT_MILLIS, // 60_000, not Duration.seconds(60)
  onTimeout: { target: "#closed", context: { closeReason: ... } },
}
```