# tls-ts

A TLS 1.3 server handshake for QUIC, in TypeScript on Effect. It takes complete TLS handshake messages,
four-byte headers included, and returns the server's flight and the traffic secrets.

> **Experimental, and not independently audited.** It completes a certificate-based handshake against
> the clients it has been tested with. Read [what works](https://github.com/natewong1313/tls-ts/blob/main/docs/progress.md)
> before you rely on it.

## Install

```sh
npm install tls-ts effect
```

ESM only, on Node `^20.19.0 || >=22.12.0` or a Workers runtime. There is no CommonJS build.

## Usage

Supply `tlsLayer` at the Effect composition root, and make one identity before serving:

```ts
import { Effect, Redacted } from "effect";
import { accept, makeServerIdentity, type ClientOpening, type ServerIdentity } from "tls-ts";

const start = Effect.fn("Server.start")(function* (
  identity: ServerIdentity,
  opening: ClientOpening,
) {
  const flight = yield* accept(identity, opening);
  const handshake = Redacted.value(flight.handshakeSecrets);
  return { flight, handshake };
});
```

1. Call `makeServerIdentity` once, before serving, with the certificates, private key and the ALPN byte
   strings allowed for this QUIC version in server preference order. Handle the typed
   `InvalidServerIdentity` failure before opening the endpoint. Invalid ALPN configuration remains a
   caller defect. All connections can share the resulting identity.
2. Pass one Initial ClientHello to `accept`, with the encoded server transport parameters for that
   connection, without an extension header. Validate `flight.peerTransportParameters` in QUIC before
   sending anything. The selected ALPN is `flight.protocol`.
3. Queue `flight.initial` at Initial and `flight.handshake` at Handshake. Derive packet keys from the
   client and server handshake secrets. The redacted `serverApplicationSecret` is available to protect
   outgoing 1-RTT packets. Treat all returned bytes as immutable.
4. Pass one complete Handshake-level client Finished to `yield* flight.finish(bytes)`. Only success
   completes the handshake and returns the redacted client application secret. The first attempt
   consumes the verifier even on failure or interruption. Discard the flight and obsolete secrets when
   done. Redaction prevents accidental logging and does not erase memory.
5. Close on any failure. Map `TlsAlert` to QUIC error code `0x100 + description` and
   `QuicProtocolViolation` to `0x0a`. Reject post-handshake TLS messages in the transport. A failure of
   the server's own cryptography is alert 80, and its cause is logged as an error.

### Certificates and keys

Import a matching private key with `KeyFormat.decodePrivate(KeyFormat.pkcs8, Signature.ecdsaP256,
pkcs8Bytes)` from `effect/crypto`. Supply DER certificates in leaf-first order. This package uses one
configured identity and does not select certificates by SNI.

`makeServerIdentity` parses each certificate as X.509 v3 and checks for duplicate extensions and
inconsistent signature fields. If the leaf restricts key usage, it must allow digital signatures. If it
restricts extended key usage, it must allow TLS server authentication or any extended key usage. The
server signs a local challenge and verifies it with the leaf public key. This works with non-exportable
keys. RSA-PSS requires at least 2048 bits, SHA-256 and a 32-byte salt.

The caller still checks the intended host name, validity dates, issuer signatures and trust path. The
startup checks establish that the key can sign for the leaf. They do not establish that a client will
trust the chain.

## What the caller owns

The package owns one handshake. Everything a QUIC connection needs around it stays with the transport:
CRYPTO stream reassembly, input limits, packet protection and key updates, retransmission, transport
parameter validation and connection lifetime. There is no TLS record layer and no TCP.

## Scope

Supports TLS_AES_128_GCM_SHA256, X25519 and P-256 shares, and ECDSA P-256/SHA-256, RSA-PSS-RSAE/SHA-256
or Ed25519 signatures. The client must send a usable share in the first flight.

No HelloRetryRequest, PSK resumption, 0-RTT acceptance, client certificates, tickets, TLS records or TCP
support. Of a PSK offer, only its position and the presence of `psk_key_exchange_modes` are checked. The
contents of unused extensions are ignored.

## Requirements

Node `^20.19.0 || >=22.12.0`. The package is ESM only.

`effect` `^4.2.1`. Install an `effect` that satisfies the same range, so your package manager resolves
one copy rather than nesting a second. A second copy still works — Effect 4 keys its type identifiers
and service tags by string, so `Layer.isLayer`, `Schema.is`, `catchTag` and running one copy's layers
on the other's runtime behave the same — but it doubles the install and lets the two sides drift to
different minor versions.

## Status

The handshake follows [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html) and
[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html), with rustls's `rustls/src/server/tls13.rs` as a
reference for flight order and Finished verification.

- [What works and what does not](https://github.com/natewong1313/tls-ts/blob/main/docs/progress.md)
- [How it compares with rustls](https://github.com/natewong1313/tls-ts/blob/main/docs/comparison.md)

## Development

```sh
vp run verify   # format, lint, type check, then the suites
vp test run     # the suites alone
```

The suites include independent ClientHello encoding,
[RFC 8448 section 3](https://www.rfc-editor.org/rfc/rfc8448.html#section-3) known answers, certificate
signature verification, client-side key agreement, concurrent Finished delivery and ClientHellos
captured from quic-go clients. Table tests enumerate short message frames and the lengths of a
Finished.
