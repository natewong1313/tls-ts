# TLS 1.3 server progress

**Experimental.** [The package](../README.md) can complete a certificate-based handshake when given
complete QUIC CRYPTO messages. The QUIC connection in quic-ts still answers with
`handshake: () => Effect.never`. Wiring the two together is the next milestone.

## Handshake support

| Area                                             | Supported today                                                                                                                                      | Remaining work                                                                                              |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| [ClientHello](src/hello.ts)                      | Checks framing, TLS 1.3 offers, required extensions, duplicates and QUIC’s empty legacy session ID.                                                  | Expand malformed extension coverage and test more client implementations.                                   |
| Key exchange                                     | X25519 and P-256 when the first ClientHello contains a usable share.                                                                                 | HelloRetryRequest and a second ClientHello when a supported group lacks a share.                            |
| [Cipher suite and key schedule](src/schedule.ts) | TLS_AES_128_GCM_SHA256 with SHA-256 transcript hashing and directional handshake and application secrets.                                            | Additional suites such as AES-256-GCM and ChaCha20-Poly1305 would also need QUIC packet protection support. |
| [Server authentication](src/server-identity.ts)  | One leaf-first DER chain. CertificateVerify supports ECDSA P-256/SHA-256, RSA-PSS-RSAE/SHA-256 and Ed25519.                                          | SNI-based identity selection and client certificate authentication are optional extensions.                 |
| ALPN and transport parameters                    | Selects ALPN in server preference order. Requires and returns the peer’s parameter bytes and sends the server’s bytes in EncryptedExtensions.        | QUIC must supply version-compatible ALPN choices and validate parameter contents and connection IDs.        |
| [Finished](src/gate.ts)                          | Sends server Finished. The first client Finished attempt consumes the verifier. Only successful verification releases the client application secret. | Deliver exactly one reassembled Handshake-level Finished and close on failure.                              |
| Resumption and early data                        | Checks that a PSK offer comes last and names its exchange modes, ignores its contents, and proceeds with a full handshake when possible.             | No ticket issuance, PSK selection, binder verification or 0-RTT acceptance.                                 |

## QUIC integration

| Area       | Supported today                                                                                                                                 | Remaining work in the transport                                                                                    |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Receive    | The transport bounds Initial CRYPTO reassembly. [Tests](src/quic-go.test.ts) feed ClientHellos reassembled from quic-go captures into `accept`. | Invoke `accept` once per connection, enforce encryption levels and bound Handshake reassembly.                     |
| Send       | `accept` returns separate Initial and Handshake bytes and redacted secrets.                                                                     | Install packet keys, queue CRYPTO frames, enforce anti-amplification limits and retransmit the same bytes on loss. |
| Completion | `flight.finish` verifies the client’s transcript MAC.                                                                                           | Establish the connection only after success, send HANDSHAKE_DONE and discard obsolete keys.                        |
| Failure    | The package distinguishes `TlsAlert` and `QuicProtocolViolation`.                                                                               | Map alerts to `0x100 + description` and protocol violations to `0x0a`. Reject unexpected post-handshake messages.  |

TLS records and TCP are outside this package’s QUIC scope. QUIC owns packet protection and key updates.

## Security review

A read-only subagent review identified these priorities before production use. It covered
the package source and its integration boundary. It was not an external security audit.

| Priority              | Current behavior                                                                                                                                                                                                                        | What to verify before deployment                                                                                                               |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Credential validation | [Startup checks](src/credentials.ts) parse the chain, enforce leaf signing and server usage, and verify a signature with the leaf public key. [Tests](src/credentials.test.ts) cover all three key types, mismatches and malformed DER. | The caller verifies host names, validity dates, issuer signatures and chain trust.                                                             |
| Resource limits       | [The server](src/accept.ts) copies the ClientHello and signs the flight before the caller sees peer parameters.                                                                                                                         | Bound inputs and handshake work before calling TLS. Validate peer parameters and enforce the send budget before transmitting any flight bytes. |
| Secret lifetime       | [The verifier](src/schedule.ts) and flight retain key material. Redaction protects logs but does not erase bytes.                                                                                                                       | Release obsolete secrets and verifier references on success, failure, interruption and close. Test cleanup at each transition.                 |

## Verification

| Evidence                                                                                                           | Coverage                                                                                                                                                                     | Remaining work                                                                                 |
| ------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| [Handshake tests](src/accept.test.ts), [parser tests](src/hello.test.ts) and [known answers](src/schedule.test.ts) | Generated ClientHellos, malformed input, all three signing schemes, concurrent Finished delivery and RFC 8448 traffic secrets.                                               | Add end-to-end tests through the production connection, including loss and duplicate delivery. |
| Interoperability                                                                                                   | Three captured quic-go clients in the suite. A local aioquic run verified the chain and hostname across both groups and all three signing schemes using non-exportable keys. | Make live interoperability repeatable in CI and exercise the Worker runtime.                   |
| [Framing](src/wire.test.ts) and [Finished](src/gate.test.ts) tables                                                | Every combination of selected short frames, and of Finished types and lengths, followed by a second Finished.                                                                | Model the transport's key installation and discard order once integrated.                      |

Run `vp test` for the suites or `vp run verify` for the checks and the suites.
