---
name: encapsulate-protocol-sequencing
subject: Public APIs for message-driven protocol sessions
requirement: Keep the sequencing of protocol steps and retries inside a
  per-session object. Let callers feed incoming messages and collect outputs
  through the same operations throughout the session, without having to identify
  and resume individual protocol steps.
applicability: When designing or extending a multi-step protocol API whose
  caller owns transport I/O.
purpose: Callers can drive the protocol without learning its internal state
  transitions as new handshake features are added.
---
