/**
 * Runs inside a project that installed the packed tarball. One real handshake through the published
 * entry point, then a Finished that must be refused. Nothing here reads the repository.
 */

import { Effect, Redacted } from "effect";
import { KeyFormat, Signature } from "effect/crypto";
import { accept, makeServerIdentity, tlsLayer } from "tls-ts";
import {
  CLIENT_HELLO_HEX,
  LEAF_DER_BASE64,
  LEAF_PK8_BASE64,
  ROOT_DER_BASE64,
} from "./fixtures.mjs";

const hex = (text) => Uint8Array.from(text.match(/../g).map((byte) => Number.parseInt(byte, 16)));
const binary = (text) => new Uint8Array(Buffer.from(text, "base64"));

const protocol = new TextEncoder().encode("quic-echo-example");
const finished = (length) => Uint8Array.from([20, 0, 0, length, ...new Uint8Array(length)]);

const expectEqual = (label, actual, expected) => {
  const left = [...actual].join(",");
  const right = [...expected].join(",");
  if (left !== right) {
    throw new Error(`${label}: expected [${right}], got [${left}]`);
  }
};

const expectLength = (label, bytes, length) => {
  if (bytes.length !== length) {
    throw new Error(`${label}: expected ${length} bytes, got ${bytes.length}`);
  }
};

const program = Effect.gen(function* () {
  const privateKey = yield* KeyFormat.decodePrivate(
    KeyFormat.pkcs8,
    Signature.ed25519,
    binary(LEAF_PK8_BASE64),
  );
  const identity = yield* makeServerIdentity({
    certificateChain: [binary(LEAF_DER_BASE64), binary(ROOT_DER_BASE64)],
    privateKey,
    protocols: [protocol],
  });
  const flight = yield* accept(identity, {
    clientHello: hex(CLIENT_HELLO_HEX),
    transportParameters: new Uint8Array(),
  });

  expectEqual("selected ALPN", flight.protocol, protocol);
  if (flight.peerTransportParameters.length === 0) {
    throw new Error("the client sent no transport parameters");
  }
  if (flight.initial[0] !== 2) {
    throw new Error(
      `the flight does not start with a ServerHello, but with type ${flight.initial[0]}`,
    );
  }
  if (flight.handshake[0] !== 8) {
    throw new Error(
      `the handshake bytes do not start with EncryptedExtensions, but with type ${flight.handshake[0]}`,
    );
  }

  const handshake = Redacted.value(flight.handshakeSecrets);
  expectLength("client handshake secret", handshake.client, 32);
  expectLength("server handshake secret", handshake.server, 32);
  expectLength("server application secret", Redacted.value(flight.serverApplicationSecret), 32);

  const refused = yield* Effect.flip(flight.finish(finished(32)));
  if (refused.description !== 51) {
    throw new Error(`a wrong Finished should be alert 51, not ${refused.description}`);
  }
  const spent = yield* Effect.flip(flight.finish(finished(32)));
  if (spent.description !== 10) {
    throw new Error(`a second Finished should be alert 10, not ${spent.description}`);
  }
});

const exit = (message) => {
  console.error(`package check: ${message}`);
  process.exit(1);
};

await Effect.runPromise(program.pipe(Effect.provide(tlsLayer))).catch((failure) =>
  exit(
    `the handshake failed: ${failure._tag ?? "defect"} ${failure.description ?? failure.message ?? ""}`,
  ),
);
console.log("package check: one handshake completed through the packed tarball");
