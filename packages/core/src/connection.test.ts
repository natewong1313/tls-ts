import { it } from "@effect/vitest";
import { Deferred, Effect, Fiber, Layer, Redacted, Result } from "effect";
import { type CryptoError, KeyAgreement, Signature } from "effect/crypto";
import { expect } from "vite-plus/test";
import {
  CipherSuite,
  type ConnectionEvent,
  createServerConnection,
  type HandshakeError,
  makeServerIdentity,
  type ServerConnection,
  type ServerFlightEvent,
  type ServerIdentity,
  type TlsCrypto,
  tlsLayer,
} from "./index";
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
import { suiteFor } from "./handshake/schedule";

type GroupAlgorithm = KeyAgreement.X25519 | KeyAgreement.Ecdh<"P-256">;
type GroupPair = KeyAgreement.KeyPair<GroupAlgorithm>;
type Agreement = KeyAgreement.KeyAgreement["Service"];

const X25519 = 29;
const P256 = 23;
/** A group the server does not support. */
const P384 = 24;
/** A handshake type no state accepts. */
const KEY_UPDATE = 24;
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

/** The suites a ClientHello offers when a case does not say. */
const AES128 = [CipherSuite.Aes128GcmSha256];

/** Both suites this server can run, so its configuration decides between them. */
const BOTH_SUITES = [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384];

/**
 * A ClientHello that offers h2, then h3, sends `shares`, lists `groups` in the client's
 * preference order, and offers `suites`.
 */
const hello = (
  groups: readonly number[],
  shares: readonly KeyShare[],
  suites: readonly CipherSuite[] = AES128,
) => clientHello({ ...CLIENT_HELLO, suites, groups, shares });

/**
 * The HelloRetryRequest that asks for `group` under `suite`.
 *
 * It shares the ServerHello layout (RFC 8446 §4.1.3) and carries only the two extensions a retry
 * needs: supported_versions and key_share (RFC 8446 §4.1.4).
 */
const helloRetryRequest = (group: number, suite: CipherSuite) =>
  frame(2, [
    3,
    3,
    ...HELLO_RETRY_REQUEST_RANDOM,
    0,
    suite >> 8,
    suite & 0xff,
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
const splitFlight = (handshake: Uint8Array, finishedLength: number) => {
  const next = (offset: number) => offset + 4 + code24(handshake.subarray(offset + 1));
  const start = next(next(0));
  const end = next(start);
  const finished = handshake.slice(-finishedLength);
  if (
    handshake[start] !== 15 ||
    end !== handshake.length - finishedLength ||
    finished[0] !== 20 ||
    code24(finished.subarray(1)) !== finishedLength - 4
  ) {
    throw new TypeError(
      "The flight is not EncryptedExtensions, Certificate, CertificateVerify, Finished.",
    );
  }
  return { prefix: handshake.slice(0, start), proof: handshake.slice(start, end), finished };
};

const fixture = Effect.fnUntraced(function* (cipherSuites: readonly CipherSuite[]) {
  const agreement = yield* KeyAgreement.KeyAgreement;
  const signing = yield* ed25519Credentials;
  const identity = yield* makeServerIdentity({
    privateKey: signing.privateKey,
    certificateChain: signing.certificateChain,
    protocols: [h3, h2],
    cipherSuites,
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

/** The client side of one handshake: the server's identity, and the key share it answers with. */
interface Client {
  readonly identity: ServerIdentity;
  readonly agreement: Agreement;
  readonly pair: GroupPair;
  readonly key: Uint8Array;
}

/** What driving a connection to the state a case tests can fail with. */
type SetupError = HandshakeError | CryptoError.CryptoError;

/** A client with an X25519 key share, and a server that runs AES-128 alone. */
const client = Effect.fnUntraced(function* () {
  const { agreement, identity, pairs } = yield* fixture(AES128);
  const pair = pairFor(pairs, X25519);
  return { agreement, identity, pair, key: yield* KeyAgreement.toBytes(pair.publicKey) };
});

/** The client's view of the keys the server's flight implies, and the Finished it answers with. */
const handshakeProof = Effect.fnUntraced(function* (
  { agreement, pair }: Client,
  flight: ServerFlightEvent,
  before: readonly Uint8Array[],
) {
  const { schedule } = suiteFor(flight.cipherSuite);
  const keys = yield* schedule.handshakeKeys(
    yield* sharedSecret(agreement, pair, flight.initial),
    yield* schedule.hash(...before, flight.initial),
  );
  const throughHandshake = yield* schedule.hash(...before, flight.initial, flight.handshake);
  return {
    keys,
    application: yield* keys.application(throughHandshake),
    finished: frame(20, [
      ...(yield* schedule.serverFinished(keys.handshake.client, throughHandshake)),
    ]),
  };
});

interface Flow {
  readonly name: string;
  readonly group: number;
  readonly groups: readonly number[];
  readonly retry: boolean;
  readonly suite: CipherSuite;
  readonly suites: readonly CipherSuite[];
}

const FLOWS: readonly Flow[] = [
  {
    name: "an X25519 share",
    group: X25519,
    groups: [X25519],
    retry: false,
    suite: CipherSuite.Aes128GcmSha256,
    suites: AES128,
  },
  {
    name: "a P-256 share",
    group: P256,
    groups: [P256],
    retry: false,
    suite: CipherSuite.Aes128GcmSha256,
    suites: AES128,
  },
  {
    name: "an X25519 share after a HelloRetryRequest",
    group: X25519,
    groups: [P256, X25519],
    retry: true,
    suite: CipherSuite.Aes128GcmSha256,
    suites: AES128,
  },
  {
    name: "a P-256 share after a HelloRetryRequest",
    group: P256,
    groups: [P256],
    retry: true,
    suite: CipherSuite.Aes128GcmSha256,
    suites: AES128,
  },
  {
    name: "an X25519 share under AES-256",
    group: X25519,
    groups: [X25519],
    retry: false,
    suite: CipherSuite.Aes256GcmSha384,
    suites: BOTH_SUITES,
  },
  {
    name: "a P-256 share under AES-256 after a HelloRetryRequest",
    group: P256,
    groups: [P256],
    retry: true,
    suite: CipherSuite.Aes256GcmSha384,
    suites: BOTH_SUITES,
  },
];

/**
 * Runs one handshake to completion and checks every step against its own encoding.
 *
 * It overwrites each buffer it passes in, so the checks also prove the connection copied them.
 */
const completeHandshake = Effect.fnUntraced(function* (flow: Flow) {
  const { agreement, identity, pairs, signing } = yield* fixture([flow.suite]);
  const { schedule } = suiteFor(flow.suite);
  const pair = pairFor(pairs, flow.group);
  const key = yield* KeyAgreement.toBytes(pair.publicKey);
  const serverParameters = SERVER_PARAMETERS.slice();
  const connection = createServerConnection(identity, serverParameters);
  serverParameters.fill(0);
  const first = hello(flow.groups, flow.retry ? [] : [[flow.group, key]], flow.suites);
  const firstBytes = first.slice();
  yield* connection.read(first);
  first.fill(0);
  const opened = yield* connection.output;
  let flight: ServerFlightEvent;
  let before: readonly Uint8Array[];
  if (flow.retry) {
    const retry = initialEvent(opened);
    expect(retry.initial).toEqual(helloRetryRequest(flow.group, flow.suite));
    expect(retry.cipherSuite).toBe(flow.suite);
    expect(retry.peerTransportParameters).toEqual(CLIENT_PARAMETERS);
    const second = hello(flow.groups, [[flow.group, key]], flow.suites);
    const secondBytes = second.slice();
    yield* connection.read(second);
    second.fill(0);
    flight = flightEvent(yield* connection.output);
    before = [messageHash(yield* schedule.hash(firstBytes)), retry.initial, secondBytes];
  } else {
    flight = flightEvent(opened);
    before = [firstBytes];
  }
  expect(flight.cipherSuite).toBe(flow.suite);
  expect(flight.protocol).toEqual(h3);
  expect(flight.peerTransportParameters).toEqual(CLIENT_PARAMETERS);
  expect(flight.handshake.slice(0, encryptedExtensions.length)).toEqual(encryptedExtensions);
  const derived = yield* handshakeProof({ agreement, identity, pair, key }, flight, before);
  expect(derived.keys.handshake).toEqual(Redacted.value(flight.handshakeSecrets));
  const { prefix, proof, finished } = splitFlight(flight.handshake, 4 + schedule.digestLength);
  expect(proof.slice(0, 8)).toEqual(
    Uint8Array.of(15, 0, 0, 68, ...ED25519_SIGNATURE_SCHEME, 0, 64),
  );
  const signed = signedContent(yield* schedule.hash(...before, flight.initial, prefix));
  expect(
    yield* Signature.Signature.use((signatures) =>
      signatures.verify(signing.publicKey, proof.slice(8), signed),
    ),
  ).toBe(true);
  const serverTag = yield* schedule.serverFinished(
    derived.keys.handshake.server,
    yield* schedule.hash(...before, flight.initial, prefix, proof),
  );
  expect(finished).toEqual(frame(20, [...serverTag]));
  expect(Redacted.value(flight.serverApplicationSecret)).toEqual(derived.application.server);
  yield* connection.read(derived.finished);
  const complete = completeEvent(yield* connection.output);
  expect(Redacted.value(complete.clientApplicationSecret)).toEqual(derived.application.client);
  expect(yield* connection.output).toEqual([]);
  expect(yield* Effect.flip(connection.read(derived.finished))).toMatchObject({ description: 10 });
});

for (const flow of FLOWS) {
  it.effect(`completes a handshake with ${flow.name}`, () =>
    completeHandshake(flow).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("serializes two reads of the same retried ClientHello and keeps both events", () =>
  Effect.gen(function* () {
    const { identity, pairs } = yield* fixture(AES128);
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
    const { identity, pairs } = yield* fixture(AES128);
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
    const { identity } = yield* fixture(AES128);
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
    const { identity, pairs } = yield* fixture(AES128);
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

/** A connection that has read nothing yet. */
const fresh = (client: Client) =>
  Effect.succeed(createServerConnection(client.identity, SERVER_PARAMETERS.slice()));

/** Reads one message and drains the events it produced. */
const exchange = (connection: ServerConnection, message: Uint8Array) =>
  connection.read(message).pipe(Effect.andThen(connection.output));

/** A handshake message whose type no state accepts. */
const unexpected = () => Uint8Array.of(KEY_UPDATE, 0, 0, 0);

/** A ClientHello with a usable X25519 share. */
const shared = (client: Client) => hello([X25519], [[X25519, client.key]]);

/** A ClientHello that lists a group it does not share, so the server asks for a retry. */
const unshared = () => hello([P256, X25519], []);

/** A ClientHello that lists no group the server supports. */
const unsupported = () => hello([P384], []);

/** A ClientHello that offers only the suite a default configuration does not run. */
const onlyAes256 = (client: Client) =>
  hello([X25519], [[X25519, client.key]], [CipherSuite.Aes256GcmSha384]);

/** The ClientHello that answers a HelloRetryRequest for X25519. */
const answeredHello = (client: Client) => hello([P256, X25519], [[X25519, client.key]]);

/** A Finished whose verify_data cannot match the transcript. */
const wrongFinished = () => frame(20, [...new Uint8Array(32)]);

/** Reaches the state after a HelloRetryRequest. */
const retried = (client: Client) =>
  fresh(client).pipe(Effect.tap((connection) => exchange(connection, unshared())));

/** Reaches the state after the server has sent its flight. */
const answered = (client: Client) =>
  fresh(client).pipe(Effect.tap((connection) => exchange(connection, shared(client))));

/** Reaches the completed handshake. */
const completed = Effect.fnUntraced(function* (client: Client) {
  const connection = yield* fresh(client);
  const first = shared(client);
  const flight = flightEvent(yield* exchange(connection, first));
  yield* exchange(connection, (yield* handshakeProof(client, flight, [first])).finished);
  return connection;
});

/** Reaches the state a failed read leaves behind. */
const failed = (client: Client) =>
  fresh(client).pipe(
    Effect.tap((connection) =>
      Effect.flatMap(Effect.result(connection.read(unexpected())), (read) =>
        Result.isFailure(read)
          ? Effect.void
          : Effect.die(new Error("A message that is not a ClientHello must fail.")),
      ),
    ),
  );

/** One message, and what the connection does with it in the state the case reaches first. */
interface Case {
  /** The state, named by the caller's history. */
  readonly reached: string;
  /** The message the case reads. */
  readonly name: string;
  /** Drives a fresh connection to the state the case tests. */
  readonly reach: (client: Client) => Effect.Effect<ServerConnection, SetupError, TlsCrypto>;
  /** The complete handshake message the case reads. */
  readonly message: (client: Client) => Uint8Array;
  /** The event tags the read produces, or the alert it fails with. */
  readonly outcome: { readonly events: readonly string[] } | { readonly alert: number };
}

/** Every state a connection can reach, against every message a caller can send it. */
const CASES: readonly Case[] = [
  {
    reached: "before any message",
    name: "a ClientHello with a usable share",
    reach: fresh,
    message: shared,
    outcome: { events: ["ServerFlight"] },
  },
  {
    reached: "before any message",
    name: "a ClientHello with no usable share",
    reach: fresh,
    message: unshared,
    outcome: { events: ["Initial"] },
  },
  {
    reached: "before any message",
    name: "a ClientHello with no shared group",
    reach: fresh,
    message: unsupported,
    outcome: { alert: 40 },
  },
  {
    reached: "before any message",
    name: "a ClientHello that shares no cipher suite",
    reach: fresh,
    message: onlyAes256,
    outcome: { alert: 40 },
  },
  {
    reached: "before any message",
    name: "a message that is not a ClientHello",
    reach: fresh,
    message: unexpected,
    outcome: { alert: 10 },
  },
  {
    reached: "after a HelloRetryRequest",
    name: "the ClientHello that answers it",
    reach: retried,
    message: answeredHello,
    outcome: { events: ["ServerFlight"] },
  },
  {
    reached: "after a HelloRetryRequest",
    name: "a ClientHello that still shares nothing",
    reach: retried,
    message: unshared,
    outcome: { alert: 47 },
  },
  {
    reached: "after a HelloRetryRequest",
    name: "a Finished",
    reach: retried,
    message: wrongFinished,
    outcome: { alert: 10 },
  },
  {
    reached: "after the server flight",
    name: "a Finished that does not verify",
    reach: answered,
    message: wrongFinished,
    outcome: { alert: 51 },
  },
  {
    reached: "after the server flight",
    name: "a second ClientHello",
    reach: answered,
    message: shared,
    outcome: { alert: 10 },
  },
  {
    reached: "after the handshake completed",
    name: "any message",
    reach: completed,
    message: wrongFinished,
    outcome: { alert: 10 },
  },
  {
    reached: "after a failure",
    name: "any message",
    reach: failed,
    message: shared,
    outcome: { alert: 10 },
  },
];

for (const testCase of CASES) {
  it.effect(`${testCase.reached}, ${testCase.name}`, () =>
    Effect.gen(function* () {
      const side = yield* client();
      const connection = yield* testCase.reach(side);
      const read = yield* Effect.result(connection.read(testCase.message(side)));
      const { outcome } = testCase;
      if ("alert" in outcome) {
        expect(read).toMatchObject({
          _tag: "Failure",
          failure: { _tag: "TlsAlert", description: outcome.alert },
        });
        expect(yield* connection.output).toEqual([]);
        return;
      }
      expect(read).toMatchObject({ _tag: "Success" });
      expect((yield* connection.output).map((event) => event._tag)).toEqual(outcome.events);
      expect(yield* connection.output).toEqual([]);
    }).pipe(Effect.provide(tlsLayer)),
  );
}

for (const type of [20, KEY_UPDATE]) {
  for (const declared of [31, 32, 33]) {
    for (const actual of [31, 32, 33]) {
      it.effect(`checks a type ${type} message of ${actual} bytes that declares ${declared}`, () =>
        Effect.gen(function* () {
          const connection = yield* answered(yield* client());
          const message = Uint8Array.of(type, 0, 0, declared, ...new Uint8Array(actual).fill(7));
          const whole = declared === 32 && actual === 32;
          const description = type === KEY_UPDATE ? 10 : whole ? 51 : 50;
          const failure = yield* Effect.flip(connection.read(message));
          expect(failure).toMatchObject({ _tag: "TlsAlert", description });
          expect(yield* Effect.flip(connection.read(message))).toMatchObject({ description: 10 });
        }).pipe(Effect.provide(tlsLayer)),
      );
    }
  }
}

it.effect("ends a completed connection when another message arrives", () =>
  Effect.gen(function* () {
    const connection = yield* completed(yield* client());
    const first = yield* Effect.flip(connection.read(unexpected()));
    const second = yield* Effect.flip(connection.read(unexpected()));
    expect([first.message, second.message]).toEqual([
      "The handshake is already complete.",
      "The handshake has already failed.",
    ]);
  }).pipe(Effect.provide(tlsLayer)),
);
