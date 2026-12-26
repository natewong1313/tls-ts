# TLS references

Where to look up a protocol question. `vp run fetch-references` fetches everything here into
`dev-tooling/reference-repos/`, at the fixed commits this table was written for. That directory is
gitignored, so search it with `rg --no-ignore` or `grep -r`; a plain `rg` finds nothing and says
nothing.

## The RFCs decide

They are in `rfcs/`, as text: `rfc8446.txt` (TLS 1.3), `rfc8448.txt` (the test vectors this repo
checks against), `rfc9001.txt` (QUIC's use of TLS: transport parameters, alerts, key updates),
`rfc7301.txt` (ALPN), `rfc5280.txt` (X.509 certificates and key usage), `rfc8017.txt` (RSA-PSS),
`rfc8032.txt` (Ed25519) and `rfc10024.txt` (the hybrid groups, of which X25519MLKEM768 is one).

Jump to a section by its heading: `grep -n "^4.2.8\." rfcs/rfc8446.txt` finds where §4.2.8 starts.

Read the notes under a table as well as its rows, and the sections it points to. RFC 8446 §4.4.1, for
example, says what a server does with a PSK offer it will not use; the extension's own section
(§4.2.11) does not.

## rustls shows how

Paths are relative to `rustls/`. This is rustls at the commit `fetch-references.mjs` pins, with the
AWS-LC provider, so a symbol that is missing may be behind a feature rather than absent.

| Topic                                       | rustls                                                                                                  |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| Handshake framing, reading messages         | `rustls/src/msgs/codec.rs`, `msgs/handshake.rs` (`HandshakeMessagePayload`), `msgs/fragmenter.rs`       |
| ClientHello parsing, extensions, ALPN offer | `rustls/src/msgs/client_hello.rs` (`ClientHelloPayload`), `msgs/handshake.rs` (`ClientExtensions`)      |
| ServerHello, EncryptedExtensions            | `rustls/src/msgs/server_hello.rs`, `server/tls13.rs` (`emit_server_hello`, `emit_encrypted_extensions`) |
| Certificate, CertificateVerify, Finished    | `rustls/src/server/tls13.rs` (`emit_certificate_verify_tls13`, `emit_finished_tls13`)                   |
| Transcript hash                             | `rustls/src/hash_hs.rs`                                                                                 |
| Key schedule, traffic secrets, HKDF labels  | `rustls/src/tls13/key_schedule.rs`, `crypto/tls13.rs`                                                   |
| Key shares and named groups                 | `rustls/src/msgs/handshake.rs` (`KeyShareEntry`), `crypto/kx/mod.rs`, `crypto/kx/ffdhe.rs`              |
| Signature schemes and signing               | `rustls/src/crypto/signer.rs`, `crypto/enums.rs` (`SignatureScheme`), `crypto/aws_lc_rs/`               |
| Credentials, certificate selection          | `rustls/src/server/config.rs`, `server/handy.rs`, `crypto/signer.rs`                                    |
| Client Finished verification                | `rustls/src/server/tls13.rs` (`ExpectFinished`)                                                         |
| Server state machine                        | `rustls/src/server/hs.rs` (`ExpectClientHello`), `server/connection.rs`, `server/tls13.rs`              |
| Alerts and error mapping                    | `rustls/src/enums.rs` (`AlertDescription`), `rustls/src/error/`, `quic.rs` (`Quic::alert`)              |
| QUIC integration                            | `rustls/src/quic.rs` (`ServerHandshake`, `read_hs`, `Secrets`, `KeyChange`)                             |
| X.509 parsing and path building             | `rustls/src/x509.rs`, `rustls/src/webpki/`                                                              |

rustls keeps its tests beside each file (`#[cfg(test)]` modules) and in `rustls/src/server/test.rs`.
`rustls/tests/` runs API-level handshakes, and `rustls/bogo/` is its BoringSSL test-runner shim.

An implementation is evidence, not a rule: it may skip a SHOULD, support a feature this package does
not, or be stricter than the RFC asks. Read to the end of the function before saying what it accepts,
since the check is often in a later match or in the caller. When rustls and the RFC disagree, the RFC
text settles it.

## One implementation is not a comparison

rustls is the only TLS implementation pinned here, because it is the one this package follows. A
question that rustls alone cannot settle — because rustls makes a choice the RFC leaves open — needs
another voice. Add the repository to `REFERENCE_REPOSITORIES` in
`dev-tooling/fetch-references.mjs` with a fixed commit, add its paths to the table above, and
run `vp run fetch-references`. Say in the answer which implementations you read.
