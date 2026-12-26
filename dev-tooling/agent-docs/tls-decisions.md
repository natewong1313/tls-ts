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

## How many tickets a handshake sends (2026-12-26)

**Decision:** Two by default, and a caller may ask for 1 to 8. `makeSessionTickets` refuses anything else
with `InvalidSessionTickets`.
**Why:** Two matches rustls's `Tls13Tickets::default()` (`rustls/src/server/config.rs:370`), which notes
that TLS 1.3 tickets are single-use, so two allow two resumptions. Eight is the largest count rustls's
own tests configure (`rustls-test/tests/api/resume.rs:1290`), and it keeps a typo from flooding the
flight. Supervisor, delegated by the user.
**Rejected:** sending one ticket, which forces a fresh handshake per parallel connection; and an
unbounded count, which lets a wrong number fill the 1-RTT flight with tickets.

## What a ticket's ticket_nonce holds (2026-12-26)

**Decision:** One byte holding the ticket's position in the flight, so the tickets of one connection
carry 0, 1, 2 and so on.
**Why:** RFC 8446 §4.6.1 asks for a per-ticket value "unique across all tickets issued on this
connection", and a position cannot collide. Supervisor, delegated by the user.
**Rejected:** 32 random bytes, which rustls uses (`rustls/src/server/tls13.rs:1547`). Random values are
unique only with overwhelming probability, cost 31 more bytes per ticket, and add a draw the server does
not need.

## How a caller configures tickets on a connection (2026-12-26)

**Decision:** `createServerConnection(identity, transportParameters, options?)`, where
`options.tickets` holds the checked `SessionTickets` value. Without it, nothing is issued.
**Why:** it follows the existing optional setting, `cipherSuites` on the identity options, and leaves
room for later connection settings without a second entrypoint. Supervisor, delegated by the user.
**Rejected:** a third positional argument, which does not say what it is; and a builder method on the
connection, which would let a caller change policy mid-handshake.

## How ticket keys rotate (2026-12-26)

**Decision:** `makeSessionTickets` takes an ordered list of 32-byte AES-256-GCM keys. The first seals
every ticket and all of them open one, so rotation builds a new value with the new key first.
**Why:** a server must keep opening tickets sealed before a rotation, and the order says which key seals
without a separate "current" setting. Supervisor, delegated by the user.
**Rejected:** one key per value, which would make rotation a cutover that strands every ticket in
flight; and a key identifier in the ticket, which the caller can already express by ordering the list.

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
