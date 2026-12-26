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
