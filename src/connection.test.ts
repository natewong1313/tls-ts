import { it } from "@effect/vitest";
import { Deferred, Effect, Fiber, Layer, Redacted, Result } from "effect";
import { KeyAgreement, Signature } from "effect/crypto";
import { expect } from "vite-plus/test";
import {
  type ConnectionEvent,
  createServerConnection,
  makeServerIdentity,
  type ServerFlightEvent,
  tlsLayer,
} from "./index";
import { handshakeKeys, hash, serverFinished } from "./schedule";
import { ed25519Credentials } from "./testing/credentials";
import {
  type ClientHelloFields,
  clientHello,
  frame,
  h2,
  h3,
  type KeyShare,
  list,
  word,
} from "./testing/client-hello";

type GroupAlgorithm = KeyAgreement.X25519 | KeyAgreement.Ecdh<"P-256">;
type GroupPair = KeyAgreement.KeyPair<GroupAlgorithm>;
type Agreement = KeyAgreement.KeyAgreement["Service"];

const X25519 = 29;
const P256 = 23;
const FINISHED_LENGTH = 36;
/** The client's encoded transport parameters, carried in its ClientHello. */
const CLIENT_PARAMETERS = Uint8Array.of(7);

/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);
const ED25519_SIGNATURE_SCHEME = Uint8Array.of(8, 7);
const SERVER_VERIFY_CONTEXT = new TextEncoder().encode("TLS 1.3, server CertificateVerify");

/**
 * Where the server's key share starts in a ServerHello.
 *
 * The fields before it are fixed: header, legacy_version, random, an empty session id, cipher
 * suite, compression, the extension block length, supported_versions, and the key_share header
 * (RFC 8446 §4.1.3).
 */
const SERVER_SHARE_OFFSET = 58;

const hex = (bytes: string) =>
  Uint8Array.from(bytes.match(/../gu) ?? [], (pair) => Number.parseInt(pair, 16));

/** SHA-256 of "HelloRetryRequest", the random that marks a ServerHello as a retry (RFC 8446 §4.1.3). */
const HELLO_RETRY_REQUEST_RANDOM = hex(
  "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c",
);

const algorithmFor = (group: number): GroupAlgorithm =>
  group === X25519 ? KeyAgreement.x25519 : KeyAgreement.ecdhP256;

const code24 = (bytes: Uint8Array) => bytes[0] * 65536 + bytes[1] * 256 + bytes[2];

/** The fields every ClientHello here shares; a flow varies only its groups and shares. */
const CLIENT_HELLO = {
  legacyVersion: [3, 3],
  random: new Uint8Array(32),
  session: new Uint8Array(0),
  suites: [0x1301],
  compression: [0],
  protocols: [h2, h3],
  params: CLIENT_PARAMETERS,
  omit: [],
  extra: [],
} satisfies Omit<ClientHelloFields, "groups" | "shares">;

/**
 * A ClientHello that offers h2, then h3, sends `shares`, and lists `groups` in the client's
 * preference order.
 */
const hello = (groups: readonly number[], shares: readonly KeyShare[]) =>
  clientHello({ ...CLIENT_HELLO, groups, shares });

/**
 * The HelloRetryRequest that asks for `group`.
 *
 * It shares the ServerHello layout (RFC 8446 §4.1.3) and carries only the two extensions a retry
 * needs: supported_versions and key_share (RFC 8446 §4.1.4).
 */
const helloRetryRequest = (group: number) =>
  frame(2, [
    3,
    3,
    ...HELLO_RETRY_REQUEST_RANDOM,
    0,
    0x13,
    0x01,
    0,
    ...list([0, 43, 0, 2, 3, 4, 0, 51, 0, 2, ...word(group)]),
  ]);

/** The EncryptedExtensions of a flight, which carry ALPN and the server's transport parameters. */
const encryptedExtensions = frame(
  8,
  list([0, 16, 0, 5, 0, 3, 2, ...h3, 0, 57, ...list([...SERVER_PARAMETERS])]),
);

/** The synthetic message that replaces ClientHello1 after a retry (RFC 8446 §4.4.1). */
const messageHash = (digest: Uint8Array) => Uint8Array.of(254, 0, 0, digest.length, ...digest);

/**
 * What the server signs: 64 spaces, the context string, a zero, and the transcript hash
 * (RFC 8446 §4.4.3).
 */
const signedContent = (transcriptHash: Uint8Array) =>
  Uint8Array.of(...new Uint8Array(64).fill(32), ...SERVER_VERIFY_CONTEXT, 0, ...transcriptHash);

/**
 * Splits a flight into the messages hashed before CertificateVerify, the proof, and Finished.
 *
 * It walks the handshake headers, so it shares no code with `wire.ts`.
 */
const splitFlight = (handshake: Uint8Array) => {
  const next = (offset: number) => offset + 4 + code24(handshake.subarray(offset + 1));
  const start = next(next(0));
  const end = next(start);
  const finished = handshake.slice(-FINISHED_LENGTH);
  if (
    handshake[start] !== 15 ||
    end !== handshake.length - FINISHED_LENGTH ||
    finished[0] !== 20 ||
    code24(finished.subarray(1)) !== 32
  ) {
    throw new TypeError(
      "The flight is not EncryptedExtensions, Certificate, CertificateVerify, Finished.",
    );
  }
  return { prefix: handshake.slice(0, start), proof: handshake.slice(start, end), finished };
};

const fixture = Effect.fnUntraced(function* () {
  const agreement = yield* KeyAgreement.KeyAgreement;
  const signing = yield* ed25519Credentials;
  const identity = yield* makeServerIdentity({
    privateKey: signing.privateKey,
    certificateChain: signing.certificateChain,
    protocols: [h3, h2],
  });
  const pairs = new Map<number, GroupPair>();
  for (const group of [X25519, P256]) {
    pairs.set(group, yield* agreement.generateKeyPair(algorithmFor(group)));
  }
  return { agreement, identity, pairs, signing };
});

const pairFor = (pairs: ReadonlyMap<number, GroupPair>, group: number) => {
  const pair = pairs.get(group);
  if (pair === undefined) throw new RangeError(`No client key pair for group ${group}.`);
  return pair;
};

const only = <A>(items: readonly A[]) => {
  if (items.length !== 1) throw new RangeError(`Expected one event, got ${items.length}.`);
  return items[0];
};

const initialEvent = (events: readonly ConnectionEvent[]) => {
  const event = only(events);
  if (event._tag !== "Initial") {
    throw new TypeError(`Expected an Initial event, got ${event._tag}.`);
  }
  return event;
};

const flightEvent = (events: readonly ConnectionEvent[]) => {
  const event = only(events);
  if (event._tag !== "ServerFlight") {
    throw new TypeError(`Expected a ServerFlight event, got ${event._tag}.`);
  }
  return event;
};

const completeEvent = (events: readonly ConnectionEvent[]) => {
  const event = only(events);
  if (event._tag !== "Complete") {
    throw new TypeError(`Expected a Complete event, got ${event._tag}.`);
  }
  return event;
};

const sharedSecret = Effect.fnUntraced(function* (
  agreement: Agreement,
  pair: GroupPair,
  serverHello: Uint8Array,
) {
  const peer = yield* KeyAgreement.publicKey(
    pair.publicKey.algorithm,
    serverHello.slice(SERVER_SHARE_OFFSET),
  );
  return yield* agreement.deriveSharedSecret(pair.privateKey, peer);
});

interface Flow {
  readonly name: string;
  readonly group: number;
  readonly groups: readonly number[];
  readonly retry: boolean;
}

const FLOWS: readonly Flow[] = [
  { name: "an X25519 share", group: X25519, groups: [X25519], retry: false },
  { name: "a P-256 share", group: P256, groups: [P256], retry: false },
  {
    name: "an X25519 share after a HelloRetryRequest",
    group: X25519,
    groups: [P256, X25519],
    retry: true,
  },
  {
    name: "a P-256 share after a HelloRetryRequest",
    group: P256,
    groups: [P256],
    retry: true,
  },
];

/**
 * Runs one handshake to completion and checks every step against its own encoding.
 *
 * It overwrites each buffer it passes in, so the checks also prove the connection copied them.
 */
const completeHandshake = Effect.fnUntraced(function* (flow: Flow) {
  const { agreement, identity, pairs, signing } = yield* fixture();
  const pair = pairFor(pairs, flow.group);
  const key = yield* KeyAgreement.toBytes(pair.publicKey);
  const serverParameters = SERVER_PARAMETERS.slice();
  const connection = createServerConnection(identity, serverParameters);
  serverParameters.fill(0);
  const first = hello(flow.groups, flow.retry ? [] : [[flow.group, key]]);
  const firstBytes = first.slice();
  yield* connection.read(first);
  first.fill(0);
  const opened = yield* connection.output;
  let flight: ServerFlightEvent;
  let before: readonly Uint8Array[];
  if (flow.retry) {
    const retry = initialEvent(opened);
    expect(retry.initial).toEqual(helloRetryRequest(flow.group));
    expect(retry.peerTransportParameters).toEqual(CLIENT_PARAMETERS);
    const second = hello(flow.groups, [[flow.group, key]]);
    const secondBytes = second.slice();
    yield* connection.read(second);
    second.fill(0);
    flight = flightEvent(yield* connection.output);
    before = [messageHash(yield* hash(firstBytes)), retry.initial, secondBytes];
  } else {
    flight = flightEvent(opened);
    before = [firstBytes];
  }
  expect(flight.protocol).toEqual(h3);
  expect(flight.peerTransportParameters).toEqual(CLIENT_PARAMETERS);
  expect(flight.handshake.slice(0, encryptedExtensions.length)).toEqual(encryptedExtensions);
  const keys = yield* handshakeKeys(
    yield* sharedSecret(agreement, pair, flight.initial),
    yield* hash(...before, flight.initial),
  );
  expect(keys.handshake).toEqual(Redacted.value(flight.handshakeSecrets));
  const { prefix, proof, finished } = splitFlight(flight.handshake);
  expect(proof.slice(0, 8)).toEqual(
    Uint8Array.of(15, 0, 0, 68, ...ED25519_SIGNATURE_SCHEME, 0, 64),
  );
  const signed = signedContent(yield* hash(...before, flight.initial, prefix));
  expect(
    yield* Signature.Signature.use((signatures) =>
      signatures.verify(signing.publicKey, proof.slice(8), signed),
    ),
  ).toBe(true);
  const serverTag = yield* serverFinished(
    keys.handshake.server,
    yield* hash(...before, flight.initial, prefix, proof),
  );
  expect(finished).toEqual(frame(20, [...serverTag]));
  const throughHandshake = yield* hash(...before, flight.initial, flight.handshake);
  const application = yield* keys.application(throughHandshake);
  expect(Redacted.value(flight.serverApplicationSecret)).toEqual(application.server);
  const clientFinished = frame(20, [
    ...(yield* serverFinished(keys.handshake.client, throughHandshake)),
  ]);
  yield* connection.read(clientFinished);
  const complete = completeEvent(yield* connection.output);
  expect(Redacted.value(complete.clientApplicationSecret)).toEqual(application.client);
  expect(yield* connection.output).toEqual([]);
  expect(yield* Effect.flip(connection.read(clientFinished))).toMatchObject({ description: 10 });
});

for (const flow of FLOWS) {
  it.effect(`completes a handshake with ${flow.name}`, () =>
    completeHandshake(flow).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("serializes two reads of the same retried ClientHello and keeps both events", () =>
  Effect.gen(function* () {
    const { identity, pairs } = yield* fixture();
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    yield* connection.read(hello([P256, X25519], []));
    const key = yield* KeyAgreement.toBytes(pairFor(pairs, X25519).publicKey);
    const second = hello([P256, X25519], [[X25519, key]]);
    const attempts = yield* Effect.all(
      [Effect.result(connection.read(second)), Effect.result(connection.read(second))],
      { concurrency: 2 },
    );
    expect(attempts.filter(Result.isSuccess)).toHaveLength(1);
    expect(attempts.filter(Result.isFailure)).toMatchObject([{ failure: { description: 10 } }]);
    const events = yield* connection.output;
    expect(events.map((event) => event._tag)).toEqual(["Initial", "ServerFlight"]);
    expect(yield* connection.output).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("keeps a failed connection failed", () =>
  Effect.gen(function* () {
    const { identity, pairs } = yield* fixture();
    const key = yield* KeyAgreement.toBytes(pairFor(pairs, X25519).publicKey);
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const failure = yield* Effect.flip(connection.read(Uint8Array.of(24, 0, 0, 0)));
    expect(failure).toMatchObject({ _tag: "TlsAlert", description: 10 });
    const message = hello([X25519], [[X25519, key]]);
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({ description: 10 });
    expect(yield* connection.output).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a second ClientHello that still has no share", () =>
  Effect.gen(function* () {
    const { identity } = yield* fixture();
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    yield* connection.read(hello([P256, X25519], []));
    initialEvent(yield* connection.output);
    const second = hello([P256, X25519], []);
    const failure = yield* Effect.flip(connection.read(second));
    expect(failure).toMatchObject({ _tag: "TlsAlert", description: 47 });
    expect(yield* connection.output).toEqual([]);
    expect(yield* Effect.flip(connection.read(second))).toMatchObject({ description: 10 });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("ends the connection when a read is interrupted while it signs", () =>
  Effect.gen(function* () {
    const { identity, pairs } = yield* fixture();
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const key = yield* KeyAgreement.toBytes(pairFor(pairs, X25519).publicKey);
    const message = hello([X25519], [[X25519, key]]);
    const started = yield* Deferred.make<void>();
    const gate = yield* Deferred.make<void>();
    const paused = Layer.effect(
      Signature.Signature,
      Signature.Signature.use((signatures) =>
        Effect.succeed({
          ...signatures,
          sign: (privateKey, data) =>
            Effect.andThen(Deferred.succeed(started, undefined), Deferred.await(gate)).pipe(
              Effect.andThen(signatures.sign(privateKey, data)),
            ),
        }),
      ),
    );
    const fiber = yield* Effect.forkChild(connection.read(message).pipe(Effect.provide(paused)));
    yield* Deferred.await(started);
    yield* Fiber.interrupt(fiber);
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({ description: 10 });
    expect(yield* connection.output).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);
