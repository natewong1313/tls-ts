import { Effect } from "effect";
import { KeyFormat, Signature } from "effect/crypto";
import { createServerConnection, makeServerIdentity, tlsLayer } from "@natewong1313/tls-ts/effect";
import { certificateChain, clientHello, privateKeyPkcs8, protocols } from "./fixtures.ts";

const handshake = Effect.gen(function* () {
  const privateKey = yield* KeyFormat.decodePrivate(
    KeyFormat.pkcs8,
    Signature.ed25519,
    privateKeyPkcs8,
  );
  const identity = yield* makeServerIdentity({ certificateChain, privateKey, protocols });
  const connection = createServerConnection(identity, Uint8Array.of(1));
  yield* connection.read(clientHello);
  return yield* connection.output;
});

const [flight] = await Effect.runPromise(handshake.pipe(Effect.provide(tlsLayer)));
if (flight?._tag !== "ServerFlight") throw new Error("Expected a server flight.");
console.log(`effect: a server flight of ${flight.handshake.length} bytes`);
