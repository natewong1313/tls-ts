# Driving a server handshake with tls-ts

An experimental TLS 1.3 server handshake for QUIC, in TypeScript on Effect. It consumes complete TLS
handshake messages, including their four-byte headers, and returns tagged handshake events. The caller
owns CRYPTO stream reassembly, input limits, packet protection, retransmission, transport parameter
validation and connection lifetime.

## One server handshake

Supply `tlsLayer` at the Effect composition root. Import a matching private key with
`KeyFormat.decodePrivate(KeyFormat.pkcs8, Signature.ecdsaP256, pkcs8Bytes)` from `effect/crypto`.
Supply DER certificates in leaf-first order. This package uses one configured identity and does not
select certificates by SNI.

`makeServerIdentity` parses each certificate as X.509 v3 and checks for duplicate extensions and
inconsistent signature fields. If the leaf restricts key usage, it must allow digital signatures. If it
restricts extended key usage, it must allow TLS server authentication or any extended key usage. The
server signs a local challenge and verifies it with the leaf public key. This works with non-exportable
keys. RSA-PSS requires at least 2048 bits, SHA-256 and a 32-byte salt.

The caller still checks the intended host name, validity dates, issuer signatures and trust path. The
startup checks establish that the key can sign for the leaf. They do not establish that a client will
trust the chain.

```ts
import { Effect } from "effect";
import { createServerConnection, type ServerIdentity } from "tls-ts";

const openConnection = (identity: ServerIdentity, transportParameters: Uint8Array) => {
  const connection = createServerConnection(identity, transportParameters);
  return Effect.fn("Server.receive")(function* (message: Uint8Array) {
    yield* connection.read(message);
    return yield* connection.output;
  });
};
```

`openConnection` returns the function that takes one complete handshake message. Call it once per
arriving message and dispatch the events it returns. The same connection answers the client's second
ClientHello after a HelloRetryRequest.

1. Call `makeServerIdentity` once, before serving, with the certificates, private key and the ALPN
   byte strings allowed for this QUIC version in server preference order. Handle the typed
   `InvalidServerIdentity` failure before opening the endpoint. Invalid ALPN configuration remains a
   caller defect. All connections can share the resulting identity.
2. Create one connection per QUIC connection with the encoded server transport parameters for that
   connection, without an extension header. Feed each complete handshake message to `connection.read`
   and drain `connection.output` after every message. Each drain returns the new events once and then
   leaves the output empty. Validate `peerTransportParameters` in QUIC as soon as an event carries
   them, before sending that event's bytes. A read that starts and does not succeed ends the
   connection, even when it is interrupted, so close the connection instead of reading the same
   message again.
3. An `Initial` event carries the HelloRetryRequest bytes in `initial` and the client's transport
   parameters in `peerTransportParameters`. Validate them, then send the bytes at Initial and read the
   client's second ClientHello. The connection tracks the retry, so the caller sees no continuation
   and does not choose whether to retry.
4. A `ServerFlight` event carries the same fields as `ServerFlight` from `accept`, except `finish`.
   The selected ALPN is `protocol`. Queue `initial` at Initial and `handshake` at Handshake. Derive
   packet keys from the handshake secrets. The redacted `serverApplicationSecret` is available to
   protect outgoing 1-RTT packets. Treat all event bytes as immutable.
5. A `Complete` event after one complete Handshake-level client Finished carries the redacted client
   application secret. Only this event completes the handshake. The first client Finished attempt is
   the only one, even if it fails. Discard the connection and obsolete secrets when done. Redaction
   prevents accidental logging and does not erase memory.
6. Close on any failure or interruption. Map `TlsAlert` to QUIC error code `0x100 + description` and
   `QuicProtocolViolation` to `0x0a`. Reject post-handshake TLS messages in the transport. A failure of
   the server's own cryptography is alert 80, and its cause is logged as an error.

`accept` keeps its signature and its `ServerFlight`, `finish` included, so a caller that already holds
one ClientHello and drives the handshake itself compiles and behaves as before. It cannot retry: a
ClientHello without a usable share fails with `handshake_failure`. Both entry points share the same
internals, and a caller that may meet a client without a usable share should use
`createServerConnection`.

## Scope and verification

Supports TLS_AES_128_GCM_SHA256, X25519 and P-256 shares, and ECDSA P-256/SHA-256, RSA-PSS-RSAE/SHA-256
or Ed25519 signatures. When the first ClientHello lists a supported group but sends no usable share,
the server sends a HelloRetryRequest and reads the second ClientHello. No PSK resumption, 0-RTT
acceptance, client certificates, tickets, TLS records or TCP support. In the first ClientHello, a PSK
offer is checked only for its position and the presence of `psk_key_exchange_modes`, and the contents
of unused extensions are ignored. On retry the server checks that any remaining PSK identities
were offered in the same order. It allows the requested share, removal of early data, updated ticket
ages and binders, and padding changes. It rejects changes to other extensions, including transport
parameters (RFC 8446 §4.1.2). This
implementation has not been independently audited.

The handshake follows [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html) and
[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html), with rustls's
`rustls/src/server/tls13.rs` as a reference for flight order and Finished verification. See
[progress](progress.md) for what works and what does not, and [comparison](comparison.md) for
how it compares with rustls.

Run `vp test` for the suites. Committed evidence includes independent ClientHello encoding,
[RFC 8448 section 3](https://www.rfc-editor.org/rfc/rfc8448.html#section-3) known answers, the
[section 5](https://www.rfc-editor.org/rfc/rfc8448.html#section-5) transcript hash after a
HelloRetryRequest, a complete handshake through the connection with and without a retry, certificate
signature verification, client-side key agreement, concurrent Finished delivery and ClientHellos
captured from quic-go clients. Table tests enumerate short message frames and the lengths of a
Finished.
