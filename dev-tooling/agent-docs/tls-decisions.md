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

## How many ways there are to run a handshake (2026-12-25)

**Decision:** One. `createServerConnection` is the only handshake API, and `accept` is removed.
**Why:** `accept` could not answer a ClientHello that needs a HelloRetryRequest, and keeping it meant a
second check that a client sends one Finished. rustls also has one QUIC driver, `read_hs`
(`rustls/src/quic.rs:292`).
**Rejected:** keeping `accept` for a caller that holds one ClientHello and drives the handshake itself.

## How callers choose an SDK (2026-12-25)

**Decision:** Publish one package. Import the native TypeScript API from `@natewong1313/tls-ts`
and the Effect API from `@natewong1313/tls-ts/effect`.
**Why:** Both APIs share the safety checks in the Effect core. Native callers work with plain values
and promises, and the package installs Effect for them.
**Rejected:** Removing Effect from the core or asking native callers to supply it as a peer dependency.

## How a caller drives a handshake that may need HelloRetryRequest (2026-12-25)

**Decision:** `createServerConnection(identity, transportParameters)` returns a connection directly. The
caller passes each complete handshake message to `connection.read(message)` and drains
`connection.output` for events. Effect SDK events are tagged. Native events and errors carry no
`_tag`, so native callers narrow events by field and errors with `instanceof`. The connection tracks
the retry itself and exposes no continuation, as rustls's QUIC connection does.
**Why:** the caller feeds messages without having to understand the retry sequence.
**Rejected:** an explicit `retry.resume` continuation returned to the caller, which asks the caller to
hold and resume handshake state. Also rejected a separate retry entrypoint such as `acceptRetry`, which
asks the caller to choose the path before it knows whether a retry is needed. Neither shape appears in
rustls, whose QUIC connection keeps the retry in its own state (`rustls/src/quic.rs:26`, `:292`).
