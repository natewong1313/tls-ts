# TLS decisions

Choices the user made where the RFC does not decide and rustls alone is not enough to settle it.
Follow them, and reopen one only when its reason no longer holds. The `compare-tls` skill adds
entries, newest first, in this form:

```md
## <The question> (YYYY-MM-DD)

**Decision:** what tls-ts does.
**Why:** the user's reason.
**Rejected:** each other option, and who does it that way.
```

## How a caller drives a handshake that may need HelloRetryRequest (2026-12-25)

**Decision:** `createServerConnection(identity, transportParameters)` returns a connection directly. The
caller passes each complete handshake message to `connection.read(message)` and drains
`connection.output` for tagged events. The connection tracks the retry itself and exposes no
continuation, as rustls's QUIC connection does.
**Why:** the caller feeds messages without having to understand the retry sequence.
**Rejected:** an explicit `retry.resume` continuation returned to the caller, which asks the caller to
hold and resume handshake state. Also rejected a separate retry entrypoint such as `acceptRetry`, which
asks the caller to choose the path before it knows whether a retry is needed. Neither shape appears in
rustls, whose QUIC connection keeps the retry in its own state (`rustls/src/quic.rs:26`, `:292`).
