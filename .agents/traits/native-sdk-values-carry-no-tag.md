---
name: native-sdk-values-carry-no-tag
subject: Events and errors in the native TypeScript SDK's public API
requirement: Public event types and error classes of the native TypeScript SDK
  do not declare a _tag field. Callers tell events apart by the fields each one
  has, and errors apart with instanceof.
applicability: Applies only to the native TypeScript SDK's own public types. The
  shared core and the Effect SDK keep their tagged unions and tagged errors.
purpose: Keep an Effect convention out of the plain TypeScript API, where
  callers do not need it.
---
Prefer `if ("handshake" in event)` and `error instanceof TlsAlert` over `event._tag === "ServerFlight"` and `error._tag === "TlsAlert"`.