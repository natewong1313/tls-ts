# tls-ts

A TLS 1.3 library for TypeScript, with support for Effect.

> [!WARNING]
> This library is currently in alpha and not ready for production use. It is also currently focused on the server side.

## Install

```sh
npm install @natewong1313/tls-ts
```

## Key exchange

X25519 and secp256r1 are negotiated by default. `namedGroups` adds X25519MLKEM768 (RFC 10024), in the
order the server prefers:

```ts
import { createServerConnection, makeServerIdentity, NamedGroup } from "@natewong1313/tls-ts";

const identity = await makeServerIdentity({
  protocols: [new TextEncoder().encode("h3")],
  certificateChain,
  privateKey,
  namedGroups: [NamedGroup.X25519MlKem768, NamedGroup.X25519],
});
```

The hybrid group is off by default because it needs ML-KEM-768 in WebCrypto. It is tested on Node
24.24.0 and 26.5.1, and on Cloudflare Workers with the `webcrypto_modern_algorithms` compatibility
flag. On any other runtime
`makeServerIdentity` fails with `InvalidServerIdentity` naming the group rather than downgrading, so a
server that does not configure it starts everywhere.

The hybrid share is 1216 bytes, which makes the ClientHello and ServerHello larger than a QUIC Initial
datagram. The caller reassembles CRYPTO across packets; see [progress.md](docs/progress.md).

## Client authentication

`clientAuthentication` asks the client for a certificate and checks the chain it sends:

```ts
import { createServerConnection, makeServerIdentity } from "@natewong1313/tls-ts";

const identity = await makeServerIdentity({ protocols, certificateChain, privateKey });

const connection = createServerConnection(identity, transportParameters, {
  clientAuthentication: {
    // The DER chain, leaf first, arrives only after the client proves it holds the leaf key.
    verify: async (chain) => ((await yourValidator.check(chain)) ? "trusted" : "unknown_ca"),
  },
});
```

The package checks the message structure, that every certificate is one DER X.509 v3 value, the leaf's
key usage, extended key usage and key type, and that the client holds the leaf key. It does not build a
path, check names, dates or revocation, or consult a trust store: `verify` owns all of that. Comparing
the leaf with one exact certificate you already trust is enough for a known client.

`verify` returns exactly `"trusted"` or one of `"bad_certificate"`, `"certificate_revoked"`,
`"certificate_expired"`, `"certificate_unknown"`, `"unknown_ca"` and `"access_denied"`. Any other
answer fails the handshake with `internal_error`, and the native SDK treats a verifier that throws or
rejects the same way. The Effect API takes the same option with `verify` returning an `Effect` of the
verdict. `required` defaults to `true`; with `required: false` only an empty certificate list counts
as anonymous.

A client-authenticated connection runs a full handshake: it accepts no PSK and issues no ticket, so
`tickets` and `clientAuthentication` cannot both be given. The server application secret is released
with the flight, before the client is authenticated, so send nothing meant only for an authenticated
client until `Complete` reports `clientCertificateChain`.
