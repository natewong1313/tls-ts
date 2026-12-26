# Working on tls-ts

A TLS 1.3 server handshake in TypeScript on Effect, for callers that own a QUIC transport. It consumes
complete TLS handshake messages, including their four-byte headers, and returns the server's flight and
the traffic secrets. It is not a TLS record layer and does not implement TCP.

## Start here

- Leave the top-level `docs/` directory untouched unless the user explicitly requests work in it.

- Apply [code style](dev-tooling/agent-docs/code-style.md) to every TypeScript change. It carries the
  type, Effect, error, and test rules; read it before adding a module, an error, or a capability.
- Read [comments](dev-tooling/agent-docs/comments.md) before writing or changing a comment. Comments do
  not go inside blocks; split the code into named functions instead.
- Before you decide how a piece of TLS works here — a new protocol feature, a public name or signature,
  a default, limit or timeout, or what to do with a malformed or unexpected message — apply the
  `compare-tls` skill. It checks the choice against the RFC text and rustls, and brings the ones that
  come down to taste to the user. Do this while planning, before writing the code.
  [TLS decisions](dev-tooling/agent-docs/tls-decisions.md) holds what is already settled.
- After a change that uses Effect, apply the `review-effect` skill; after a change to what the protocol
  code accepts, rejects or sends, or to a test or comment that cites an RFC, apply `review-tls`.
- Do these reviews, and run `vp run verify`, before calling the work done.
- `dev-tooling/reference-repos/` is gitignored, so a plain `rg` finds nothing there and reports no
  error. Use `rg --no-ignore` or `grep -r`.
- Protocol questions resolve against the RFC the comment cites (8446 for TLS 1.3, 8448 for the test
  vectors, 9001 for QUIC's use of TLS), not against the nearest existing code or test.
  [TLS references](dev-tooling/agent-docs/tls-references.md) lists, by topic, where the RFC text and
  rustls are. Where the RFC leaves a choice, use `compare-tls`.

## Where things live

| Change                                       | Files                                              |
| -------------------------------------------- | -------------------------------------------------- |
| One server handshake, its states and events  | `packages/core/src/connection.ts`                  |
| Protocol codes, `Width`                      | `packages/core/src/wire/codes.ts`                  |
| Handshake framing, `TlsReader`               | `packages/core/src/wire/reader.ts`                 |
| Byte writers, `snapshot`                     | `packages/core/src/wire/writer.ts`                 |
| ClientHello parsing                          | `packages/core/src/handshake/client-hello.ts`      |
| Version, suite, ALPN and key share choice    | `packages/core/src/handshake/negotiation.ts`       |
| The ClientHello after a HelloRetryRequest    | `packages/core/src/handshake/hello-retry.ts`       |
| Key schedule, transcript hash, Finished MAC  | `packages/core/src/handshake/schedule.ts`          |
| NewSessionTicket, sealed ticket state        | `packages/core/src/handshake/session-ticket.ts`    |
| PSK offer, identity choice, binder check     | `packages/core/src/handshake/pre-shared-key.ts`    |
| 0-RTT acceptance, freshness, replay key      | `packages/core/src/handshake/early-data.ts`        |
| ServerHello, HelloRetryRequest, the flight   | `packages/core/src/handshake/server-flight.ts`     |
| Certificate chain, CertificateVerify signing | `packages/core/src/identity/server-identity.ts`    |
| Client Certificate and CertificateVerify     | `packages/core/src/identity/client-certificate.ts` |
| Client authentication, CertificateRequest    | `packages/core/src/handshake/client-auth.ts`       |
| DER element framing                          | `packages/core/src/identity/der.ts`                |
| Startup credential checks                    | `packages/core/src/identity/credentials.ts`        |
| Alerts, QUIC protocol violations             | `packages/core/src/errors.ts`                      |
| Signature schemes                            | `packages/core/src/identity/signature-scheme.ts`   |
| Named groups and key shares                  | `packages/core/src/handshake/named-group.ts`       |
| ML-KEM-768 encapsulation, its sizes          | `packages/core/src/identity/kem.ts`                |
| Cryptography layer                           | `packages/core/src/tls-layer.ts`                   |
| Shared handshake API                         | `packages/core/src/index.ts`                       |
| Effect API                                   | `packages/effect-sdk/src/index.ts`                 |
| Test fixtures, independent encoders          | `packages/core/src/testing/`                       |
| Property generators, `checkProperty`         | `packages/core/src/testing/arbitraries.ts`         |
| Native TypeScript API                        | `packages/sdk/src/index.ts`                        |
| The private handshake package                | `packages/core/package.json`                       |
| What works, and what does not                | `docs/progress.md`                                 |
| Comparison with rustls                       | `docs/comparison.md`                               |
| Cutting a release, npm trusted publishing    | `docs/release.md`                                  |
| Upstream repositories and RFCs to read       | `dev-tooling/reference-repos/` (fetched)           |
| Reference map for TLS questions              | `dev-tooling/agent-docs/tls-references.md`         |
| Settled design choices                       | `dev-tooling/agent-docs/tls-decisions.md`          |
| Repo lint rules                              | `dev-tooling/oxlint/plugin.ts`                     |
| pi config, MCP servers                       | `.pi/`                                             |
| Skills                                       | `.agents/skills/`                                  |
| What the published tarball must do           | `dev-tooling/package-check/`                       |
| What CI runs                                 | `.github/workflows/verify.yml`                     |

## Local rules

- The caller owns CRYPTO reassembly, input limits, packet protection, retransmission, transport
  parameter validation, and connection lifetime. This package owns one handshake.
- The package has no I/O and no ambient state: bytes in, `Result` or `Effect` out.
- Secret key material is `Redacted.Redacted`, and no error carries it. An alert description must be one
  the RFC names, because QUIC sends it to the peer.
- `testing/` holds fixtures for tests only, and only a `*.test.ts` file imports it.
- `packages/core/src` points one way: `wire/` imports `errors.ts`, `identity/` imports `wire/`, and
  `handshake/` imports `identity/` and `wire/`. Only `connection.ts` imports every layer, and
  `tls/import-direction` fails a module that reaches upward.
- A parser change lands with its property suite against an encoder written separately from the parser.
- Effect rules come from `@effect/tsgo` and repo rules from `dev-tooling/oxlint/plugin.ts`; a repo rule
  lands with a failing fixture in `dev-tooling/oxlint/plugin.test.ts`, and a `// oxlint-disable-next-line`
  names why the rule does not apply.

## Commands

| Command                   | Use                                                 |
| ------------------------- | --------------------------------------------------- |
| `vp run check`            | Format, lint, and type check, with the Effect rules |
| `vp run lint`             | Lint alone, when a fix does not need types          |
| `vp test`                 | All suites                                          |
| `vp test run <file>`      | One suite                                           |
| `vp run verify`           | Everything CI runs: check, then all suites          |
| `vp run fetch-references` | Fetch the pinned references                         |

`vp run check` and `vp run lint` go through `effect-tsgo`, which loads the patched Oxlint that
provides the `effecttsgo/*` rules. Plain `vp check` fails with `Unknown plugin: 'effecttsgo'`, so use
the scripts.
