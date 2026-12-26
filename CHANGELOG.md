# Changelog

The version flow is: edit this file, run `pnpm version <x.y.z>`, push the tag. The release workflow
checks that the tag matches `package.json` and publishes with provenance. See
[release.md](docs/release.md) for the npm settings that publish depends on and for what a failed
publish means.

## Unreleased

- The `clientAuthentication` connection option asks the client for a certificate, in both SDKs. The
  package checks the message structure, every certificate as one DER X.509 v3 value, the leaf's usage
  and key, and the client's CertificateVerify, then hands copies of the chain to the caller's `verify`.
  There is no built-in trust store or path building. `required` defaults to `true`, and only exactly
  `"trusted"` accepts the client. A client-authenticated connection runs a full handshake: `tickets`
  and `clientAuthentication` cannot both be given.
- `Complete` gains `clientCertificateChain`, an `Option` in the Effect API and `undefined` in the
  native API, carrying the authenticated DER chain after the client Finished verifies.
- `TlsAlert.description` can now be one of the client certificate alerts.
- `namedGroups` opts a server into X25519MLKEM768 (RFC 10024), beside `cipherSuites` and in server
  preference order. It is off by default, and `makeServerIdentity` fails with `InvalidServerIdentity` on
  a runtime without ML-KEM-768 instead of downgrading. Both SDKs export the group codes as `NamedGroup`.
- **Breaking, Effect API:** `accept`, `AcceptError`, `ClientOpening` and `ServerFlight` are removed. Use
  `createServerConnection`: pass each message to `read` and take the events from `output`.
- A connection issues resumption tickets after the client Finished when the caller passes
  `makeSessionTickets`, and `Complete` carries the NewSessionTicket messages to send. The server keeps
  no ticket state: each ticket is sealed with AES-256-GCM under the caller's keys.
- The same option resumes a session from a ticket it issued, with a fresh key exchange and no 0-RTT.
  `ServerFlight` reports `resumed`. Repeated resumption ends seven days after the full handshake.
- **Breaking, Effect API:** `makeServerIdentity` reports invalid ALPN names as a typed
  `InvalidServerIdentity` failure, not a defect.
- **Breaking, Effect API:** the contents of a `ServerIdentity` are private.
- The Effect API exports `HandshakeError`, `TlsCrypto` and the `ConnectionEvent` constructors and
  matcher, and types `TlsAlert.description` as the alerts this server raises.
- A message that arrives after the handshake completes ends the connection, so the next one fails with
  "The handshake has already failed."

## 0.1.0

The first release. A TLS 1.3 server handshake for QUIC that consumes complete handshake messages,
including their four-byte headers, and returns the server's flight and traffic secrets.

- TLS_AES_128_GCM_SHA256, with X25519 and P-256 key exchange from the first ClientHello.
- ECDSA P-256/SHA-256, RSA-PSS-RSAE/SHA-256 and Ed25519 CertificateVerify.
- One leaf-first DER certificate chain, checked at startup for key usage, extended key usage and a
  signature the private key can produce.
- ALPN selected in server preference order, and the peer's transport parameters returned for the
  transport to validate.
- One client Finished, with the verifier consumed on the first attempt whether it succeeds or not.
- No HelloRetryRequest, PSK resumption, 0-RTT acceptance, client certificates, tickets, TLS records or
  TCP.
