import { it } from "@effect/vitest";
import { Effect, Redacted } from "effect";
import { KeyAgreement } from "effect/crypto";
import { expect } from "vite-plus/test";
import { encode, fields, h3 } from "../../core/src/testing/client-hello";
import { ed25519Credentials } from "../../core/src/testing/credentials";
import {
  CipherSuite,
  createServerConnection,
  InvalidSessionTickets,
  makeServerIdentity,
  makeSessionTickets,
  tlsLayer,
} from "./index";

const X25519 = 29;

/** The client's encoded transport parameters, carried in its ClientHello. */
const CLIENT_PARAMETERS = Uint8Array.of(7);

/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);

const serve = Effect.fnUntraced(function* (
  cipherSuites: readonly CipherSuite[] = [CipherSuite.Aes128GcmSha256],
) {
  const { certificateChain, privateKey } = yield* ed25519Credentials;
  const identity = yield* makeServerIdentity({
    certificateChain,
    privateKey,
    protocols: [h3],
    cipherSuites,
  });
  const agreement = yield* KeyAgreement.KeyAgreement;
  const pair = yield* agreement.generateKeyPair(KeyAgreement.x25519);
  const key = yield* KeyAgreement.toBytes(pair.publicKey);
  const connection = createServerConnection(identity, SERVER_PARAMETERS);
  yield* connection.read(
    encode(fields(X25519, key, CLIENT_PARAMETERS, h3), new Uint8Array(), cipherSuites),
  );
  return yield* connection.output;
});

it.effect("answers a ClientHello through the Effect SDK's public barrel", () =>
  Effect.gen(function* () {
    expect(yield* serve()).toMatchObject([
      { _tag: "ServerFlight", protocol: h3, peerTransportParameters: CLIENT_PARAMETERS },
    ]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("negotiates ChaCha20-Poly1305 and reports its SHA-256 secrets", () =>
  Effect.gen(function* () {
    const [flight] = yield* serve([CipherSuite.ChaCha20Poly1305Sha256]);
    expect(flight).toMatchObject({ _tag: "ServerFlight", cipherSuite: 0x1303, protocol: h3 });
    if (flight._tag !== "ServerFlight") {
      throw new Error("Expected a server flight.");
    }
    expect(Redacted.value(flight.handshakeSecrets).server).toHaveLength(32);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("reports an invalid ticket configuration as a tagged error", () =>
  Effect.gen(function* () {
    const failure = yield* Effect.flip(
      makeSessionTickets({
        keys: [Redacted.make(new Uint8Array(16))],
        lifetimeSeconds: 3600,
      }),
    );
    expect(failure).toBeInstanceOf(InvalidSessionTickets);
    expect(failure).toMatchObject({ _tag: "InvalidSessionTickets" });
    expect(failure.message).toBe("Cannot issue session tickets: every key must be 32 bytes.");
  }),
);
