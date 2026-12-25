# Changelog

The version flow is: edit this file, run `pnpm version <x.y.z>`, push the tag. The release workflow
checks that the tag matches `package.json` and publishes with provenance.

## Unreleased

- [`createServerConnection`](docs/connection.md) handles one TLS 1.3 handshake, including a
  HelloRetryRequest when the client needs to send a compatible key share. Existing callers can
  continue to use `accept` for handshakes that need no retry.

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
