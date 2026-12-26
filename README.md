# tls-ts

A TLS 1.3 library for TypeScript, with support for Effect.

> [!WARNING]
> This library is currently in alpha and not ready for production use. It is also currently focused on the server side.

## Install

```sh
npm install @natewong1313/tls-ts
```

## Key exchange

X25519 and secp256r1 are negotiated by default. `namedGroups` adds secp384r1 and X25519MLKEM768
(RFC 10024), in the order the server prefers:

```ts
import { createServerConnection, makeServerIdentity, NamedGroup } from "@natewong1313/tls-ts";

const identity = await makeServerIdentity({
  protocols: [new TextEncoder().encode("h3")],
  certificateChain,
  privateKey,
  namedGroups: [NamedGroup.X25519MlKem768, NamedGroup.SecP384r1, NamedGroup.X25519],
});
```

secp384r1 is off by default because it costs more server work per handshake than X25519 or secp256r1,
and it helps only a client that offers neither. It needs nothing beyond `ECDH` in WebCrypto.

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

## 0-RTT

`earlyData` on `makeSessionTickets` lets the server accept 0-RTT. It is off by default. The ticket
configuration owns the keys, so it owns the replay policy too:

```ts
import { makeSessionTickets } from "@natewong1313/tls-ts";

const tickets = await makeSessionTickets({
  keys: ticketKeys,
  lifetimeSeconds: 3600,
  earlyData: {
    // The transport parameters and application settings a 0-RTT client will assume.
    context: currentSettings,
    // The ticket's settings must still hold, and the application must allow 0-RTT.
    approve: ({ context }) => stillCompatible(context, currentSettings),
    // One atomic insert that answers true only for a new key, shared by every server with these keys.
    claim: ({ replayKey, expiresAtMillis }) =>
      replayStore.insertIfAbsent(replayKey, expiresAtMillis),
  },
});
```

`context` is 0 to 1024 bytes, copied and sealed into every ticket this configuration issues.
`approve` decides one offer and receives the context sealed in the ticket, the negotiated ALPN, the
matched hostname and the ticket's age by the server clock. `claim` receives the verified binder of the
selected identity as `replayKey`, and the first server millisecond at which the freshness check alone
rejects the ClientHello as `expiresAtMillis`. Only exactly `true` accepts; the Effect API returns
`Effect<boolean>`, the native API a `boolean` or a `Promise<boolean>`, and a native callback that throws
or rejects declines 0-RTT and logs the cause.

When the server accepts, `ServerFlight` carries `clientEarlySecret`, the client early traffic secret,
and EncryptedExtensions carries `early_data`. When it declines, the handshake continues as an ordinary
resumption or a full handshake and `clientEarlySecret` is absent: do not process any 0-RTT packets you
received (RFC 9001 §4.6.2).

The caller owns the replay defence, and it has to be honest about it:

- `claim` must atomically record the key and answer whether it is new, in a store every server that
  holds the ticket keys shares. A `Set` in one process only limits a replay to once per process
  (RFC 8446 §8).
- Keep each record until `expiresAtMillis` plus the largest clock difference between those servers,
  because each one checks freshness by its own clock.
- After a restart that lost the store, refuse early data for the freshness window, because the
  ClientHello may have been recorded before it (RFC 8446 §8.2).
- Compare the ticket's `context` in `approve`. Refuse 0-RTT if a transport limit is now lower than the
  ticket's (RFC 9000 §7.4.1).
- Allow only requests that are safe to replay: a client that retries can still duplicate them
  (RFC 8446 §8).
- Treat 0-RTT data as not forward secret, and derive no early exporter secret from it: this package
  derives none.
