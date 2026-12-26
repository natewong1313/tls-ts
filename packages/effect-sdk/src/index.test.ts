import { it } from "@effect/vitest";
import { Effect } from "effect";
import { KeyAgreement } from "effect/crypto";
import { expect } from "vite-plus/test";
import { encode, fields, h3 } from "../../core/src/testing/client-hello";
import { ed25519Credentials } from "../../core/src/testing/credentials";
import { createServerConnection, makeServerIdentity, tlsLayer } from "./index";

const X25519 = 29;

/** The client's encoded transport parameters, carried in its ClientHello. */
const CLIENT_PARAMETERS = Uint8Array.of(7);

/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);

const serve = Effect.fnUntraced(function* () {
  const { certificateChain, privateKey } = yield* ed25519Credentials;
  const identity = yield* makeServerIdentity({ certificateChain, privateKey, protocols: [h3] });
  const agreement = yield* KeyAgreement.KeyAgreement;
  const pair = yield* agreement.generateKeyPair(KeyAgreement.x25519);
  const key = yield* KeyAgreement.toBytes(pair.publicKey);
  const connection = createServerConnection(identity, SERVER_PARAMETERS);
  yield* connection.read(encode(fields(X25519, key, CLIENT_PARAMETERS, h3)));
  return yield* connection.output;
});

it.effect("answers a ClientHello through the Effect SDK's public barrel", () =>
  Effect.gen(function* () {
    expect(yield* serve()).toMatchObject([
      { _tag: "ServerFlight", protocol: h3, peerTransportParameters: CLIENT_PARAMETERS },
    ]);
  }).pipe(Effect.provide(tlsLayer)),
);
