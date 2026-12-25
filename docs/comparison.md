# Server TLS support compared with rustls

[tls-ts](connection.md) can complete a certificate-based TLS 1.3 handshake for QUIC, including a
HelloRetryRequest when the client’s first ClientHello lists a supported group without a usable share.
The QUIC connection in quic-ts still needs to drive that handshake. See [progress.md](progress.md) for
integration and testing work.

This comparison uses rustls revision `e3b09ee`. The rustls column includes optional features
and algorithms available with the AWS-LC provider. A check mark means the feature is supported
within the stated scope. A dash marks features outside the QUIC-only scope of tls-ts.

| Feature                                      | tls-ts                              | rustls                                         |
| -------------------------------------------- | ----------------------------------- | ---------------------------------------------- |
| **Protocol**                                 |                                     |                                                |
| TLS 1.3 server                               | ✅                                  | ✅                                             |
| TLS 1.2 server                               | —                                   | ✅                                             |
| QUIC handshake support                       | ✅                                  | ✅                                             |
| TLS record layer for TCP                     | —                                   | ✅                                             |
| **Cryptography**                             |                                     |                                                |
| AES-128-GCM-SHA256                           | ✅                                  | ✅                                             |
| AES-256-GCM-SHA384                           | ❌                                  | ✅                                             |
| ChaCha20-Poly1305-SHA256                     | ❌                                  | ✅                                             |
| X25519                                       | ✅                                  | ✅                                             |
| P-256                                        | ✅                                  | ✅                                             |
| P-384                                        | ❌                                  | ✅                                             |
| Hybrid post-quantum key exchange             | ❌                                  | ✅                                             |
| HKDF key schedule                            | ✅ SHA-256                          | ✅ SHA-256 and SHA-384                         |
| **Server authentication**                    |                                     |                                                |
| X.509 certificate parsing                    | ✅                                  | ✅                                             |
| Certificate and private key matching         | ✅                                  | ✅                                             |
| Leaf signing permissions at startup          | ✅ Key Usage and Extended Key Usage | Not checked by `Credentials::new`              |
| ECDSA P-256                                  | ✅                                  | ✅                                             |
| Ed25519                                      | ✅                                  | ✅                                             |
| RSA-PSS with SHA-256                         | ✅ RSAE keys                        | ✅                                             |
| Multiple server identities per configuration | ❌                                  | ✅                                             |
| Certificate selection by SNI                 | ❌                                  | ✅                                             |
| Mutual TLS                                   | ❌                                  | ✅                                             |
| **Handshake**                                |                                     |                                                |
| ClientHello parsing                          | ✅                                  | ✅                                             |
| ServerHello generation                       | ✅                                  | ✅                                             |
| EncryptedExtensions                          | ✅                                  | ✅                                             |
| CertificateVerify                            | ✅                                  | ✅                                             |
| Finished generation and verification         | ✅                                  | ✅                                             |
| ALPN negotiation                             | ✅                                  | ✅                                             |
| HelloRetryRequest                            | ✅                                  | ✅                                             |
| Session tickets                              | ❌                                  | ✅                                             |
| Session resumption                           | ❌                                  | ✅                                             |
| 0-RTT acceptance                             | ❌                                  | ✅                                             |
| **QUIC integration**                         |                                     |                                                |
| Transport parameter exchange                 | ✅                                  | ✅                                             |
| Handshake traffic secrets                    | ✅                                  | ✅                                             |
| Application traffic secrets                  | ✅                                  | ✅                                             |
| Incremental handshake input                  | Requires complete messages          | ✅ Tracks partial messages by encryption level |
| Derivation of updated QUIC packet keys       | ❌                                  | ✅                                             |

[Credential validation](../src/credentials.ts) checks that the configured key can sign for the
leaf certificate. The caller remains responsible for chain trust, issuer signatures, host names
and validity dates. The [connection API](../src/connection.ts) tracks the handshake, including a
HelloRetryRequest, and exchanges transport parameter bytes. QUIC validates their contents and installs
packet keys.
