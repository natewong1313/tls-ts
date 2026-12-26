import { it } from "@effect/vitest";
import { Deferred, Effect, Fiber, Layer, Option, Redacted, Result } from "effect";
import { CryptoError, KeyAgreement, KeyFormat, Signature } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import { expect } from "vite-plus/test";
import {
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
import { CipherSuite, NamedGroup } from "./wire/codes";
import { suiteFor } from "./handshake/schedule";
import {
  type Client,
  CLIENT_PARAMETERS,
  clientProof,
  type Group,
  hello,
  makeClient,
  messageHash,
  offer,
  P256,
  P384,
  X25519,
} from "./testing/client";
import { frame, h2, h3, list, word } from "./testing/client-hello";
import { ed25519Credentials } from "./testing/credentials";

/** A group the server does not support. */
const SECP521R1 = 25;
/** A handshake type no state accepts. */
const KEY_UPDATE = 24;

/** Bytes of a client's share for secp384r1 (RFC 8446 §4.2.8.2). */
const P384_SHARE_LENGTH = 97;

/** The `legacy_form` byte an uncompressed point starts with (RFC 8446 §4.2.8.2). */
const UNCOMPRESSED_POINT = 4;

/**
 * A secp384r1 private key, the point it generates, and the secret it agrees with itself.
 *
 * `node:crypto` found the key so that the secret starts with a zero byte; nothing here searches at
 * run time (RFC 8446 §7.4.2).
 */
const LEADING_ZERO_P384 = {
  scalar:
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000293",
  x: "72aeb3186230212297eb91cc522528451f80516b04dad79be62555f4a9dac997371a96fb8c0550ee009f5425b9be7209",
  y: "ab0a722c50e942f2d80207fbce35670beb6aca8066aa449e03b4adb1c14a3f4342fbdcf85d0e57395007cf7585ea0582",
  secret:
    "004d54e5578c0ddb118b43fd6272c4d907e98ddce912880818c1894268835c084a73a66d3aaad4a2959c7157db3519cc",
} as const;

/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);
const ED25519_SIGNATURE_SCHEME = Uint8Array.of(8, 7);
const SERVER_VERIFY_CONTEXT = new TextEncoder().encode("TLS 1.3, server CertificateVerify");

const hex = (bytes: string) =>
  Uint8Array.from(bytes.match(/../gu) ?? [], (pair) => Number.parseInt(pair, 16));

/** SHA-256 of "HelloRetryRequest", the random that marks a ServerHello as a retry (RFC 8446 §4.1.3). */
const HELLO_RETRY_REQUEST_RANDOM = hex(
  "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c",
);

const code24 = (bytes: Uint8Array) => bytes[0] * 65536 + bytes[1] * 256 + bytes[2];

/**
 * The HelloRetryRequest that asks for `group`.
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
    ...word(suite),
    0,
    ...list([0, 43, 0, 2, 3, 4, 0, 51, 0, 2, ...word(group)]),
  ]);

/** The EncryptedExtensions of a flight, which carry ALPN and the server's transport parameters. */
const encryptedExtensions = frame(
  8,
  list([0, 16, 0, 5, 0, 3, 2, ...h3, 0, 57, ...list([...SERVER_PARAMETERS])]),
);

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
const splitFlight = (handshake: Uint8Array, length: number) => {
  const next = (offset: number) => offset + 4 + code24(handshake.subarray(offset + 1));
  const start = next(next(0));
  const end = next(start);
  const finished = handshake.slice(-(4 + length));
  if (
    handshake[start] !== 15 ||
    end !== handshake.length - (4 + length) ||
    finished[0] !== 20 ||
    code24(finished.subarray(1)) !== length
  ) {
    throw new TypeError(
      "The flight is not EncryptedExtensions, Certificate, CertificateVerify, Finished.",
    );
  }
  return { prefix: handshake.slice(0, start), proof: handshake.slice(start, end), finished };
};

const fixture = Effect.fnUntraced(function* (
  suite: CipherSuite = CipherSuite.Aes128GcmSha256,
  namedGroups?: readonly NamedGroup[],
) {
  const signing = yield* ed25519Credentials;
  const identity = yield* makeServerIdentity({
    cipherSuites: [suite],
    privateKey: signing.privateKey,
    certificateChain: signing.certificateChain,
    protocols: [h3, h2],
    ...(namedGroups === undefined ? {} : { namedGroups }),
  });
  return { identity, signing };
});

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

/** The client side of one handshake: the server's identity, and the key share it answers with. */
interface Side extends Client {
  readonly identity: ServerIdentity;
}

/** What driving a connection to the state a case tests can fail with. */
type SetupError = HandshakeError | CryptoError.CryptoError;

/** The client side of one handshake, with an X25519 key share. */
const makeSide = Effect.fnUntraced(function* () {
  const { identity } = yield* fixture();
  return { identity, ...(yield* makeClient(X25519)) };
});

interface Flow {
  readonly name: string;
  readonly group: Group;
  readonly groups: readonly number[];
  readonly retry: boolean;
  /** The groups the server names, which default to X25519 then secp256r1. */
  readonly namedGroups?: readonly NamedGroup[];
}

const FLOWS: readonly Flow[] = [
  { name: "an X25519 share", group: X25519, groups: [X25519], retry: false },
  { name: "a P-256 share", group: P256, groups: [P256], retry: false },
  {
    name: "a P-384 share",
    group: P384,
    groups: [P384],
    retry: false,
    namedGroups: [NamedGroup.SecP384r1],
  },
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
  {
    name: "a P-384 share after a HelloRetryRequest",
    group: P384,
    groups: [P384],
    retry: true,
    namedGroups: [NamedGroup.SecP384r1],
  },
];

/**
 * Runs one handshake to completion and checks every step against its own encoding.
 *
 * It overwrites each buffer it passes in, so the checks also prove the connection copied them.
 */
const completeHandshake = Effect.fnUntraced(function* (flow: Flow, suite: CipherSuite) {
  const { schedule } = suiteFor(suite);
  const { identity, signing } = yield* fixture(suite, flow.namedGroups);
  const side = yield* makeClient(flow.group);
  const serverParameters = SERVER_PARAMETERS.slice();
  const connection = createServerConnection(identity, serverParameters);
  serverParameters.fill(0);
  const shared = () => hello(flow.groups, [[side.group, side.key]], new Uint8Array(), [suite]);
  const first = flow.retry ? hello(flow.groups, [], new Uint8Array(), [suite]) : shared();
  const firstBytes = first.slice();
  yield* connection.read(first);
  first.fill(0);
  const opened = yield* connection.output;
  let flight: ServerFlightEvent;
  let before: readonly Uint8Array[];
  if (flow.retry) {
    const retry = initialEvent(opened);
    expect(retry.cipherSuite).toBe(suite);
    expect(retry.initial).toEqual(helloRetryRequest(flow.group, suite));
    expect(retry.peerTransportParameters).toEqual(CLIENT_PARAMETERS);
    const second = shared();
    const secondBytes = second.slice();
    yield* connection.read(second);
    second.fill(0);
    flight = flightEvent(yield* connection.output);
    before = [messageHash(yield* schedule.hash(firstBytes)), retry.initial, secondBytes];
  } else {
    flight = flightEvent(opened);
    before = [firstBytes];
  }
  expect(flight.protocol).toEqual(h3);
  expect(flight.peerTransportParameters).toEqual(CLIENT_PARAMETERS);
  expect(flight.handshake.slice(0, encryptedExtensions.length)).toEqual(encryptedExtensions);
  expect(flight.cipherSuite).toBe(suite);
  expect(flight.initial.slice(39, 41)).toEqual(Uint8Array.from(word(suite)));
  const derived = yield* clientProof(side, flight, before);
  expect(derived.keys.handshake).toEqual(Redacted.value(flight.handshakeSecrets));
  const { prefix, proof, finished } = splitFlight(flight.handshake, schedule.digestLength);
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

for (const suite of Object.values(CipherSuite)) {
  for (const flow of FLOWS) {
    it.effect(`completes a handshake with ${flow.name} and suite ${suite}`, () =>
      completeHandshake(flow, suite).pipe(Effect.provide(tlsLayer)),
    );
  }
}
it.effect("serializes two reads of the same retried ClientHello and keeps both events", () =>
  Effect.gen(function* () {
    const { identity } = yield* fixture();
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    yield* connection.read(hello([P256, X25519], []));
    const second = offer(yield* makeClient(X25519), [P256, X25519]);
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
    const { identity } = yield* fixture();
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const failure = yield* Effect.flip(connection.read(Uint8Array.of(24, 0, 0, 0)));
    expect(failure).toMatchObject({ _tag: "TlsAlert", description: 10 });
    const message = offer(yield* makeClient(X25519), [X25519]);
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
    const { identity } = yield* fixture();
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const message = offer(yield* makeClient(X25519), [X25519]);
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
const fresh = (side: Side) =>
  Effect.succeed(createServerConnection(side.identity, SERVER_PARAMETERS.slice()));

/** Reads one message and drains the events it produced. */
const exchange = (connection: ServerConnection, message: Uint8Array) =>
  connection.read(message).pipe(Effect.andThen(connection.output));

/** A handshake message whose type no state accepts. */
const unexpected = () => Uint8Array.of(KEY_UPDATE, 0, 0, 0);

/** A ClientHello with a usable X25519 share. */
const shared = (side: Side) => offer(side, [X25519]);

/** A ClientHello that lists a group it does not share, so the server asks for a retry. */
const unshared = () => hello([P256, X25519], []);

/** A ClientHello that lists no group the server supports. */
const unsupported = () => hello([SECP521R1], []);

/** The ClientHello that answers a HelloRetryRequest for X25519. */
const answeredHello = (side: Side) => offer(side, [P256, X25519]);

/** A Finished whose verify_data cannot match the transcript. */
const wrongFinished = () => frame(20, [...new Uint8Array(32)]);

/** Reaches the state after a HelloRetryRequest. */
const retried = (side: Side) =>
  fresh(side).pipe(Effect.tap((connection) => exchange(connection, unshared())));

/** Reaches the state after the server has sent its flight. */
const answered = (side: Side) =>
  fresh(side).pipe(Effect.tap((connection) => exchange(connection, shared(side))));

/** Reaches the completed handshake. */
const completed = Effect.fnUntraced(function* (side: Side) {
  const connection = yield* fresh(side);
  const first = shared(side);
  const flight = flightEvent(yield* exchange(connection, first));
  yield* exchange(connection, (yield* clientProof(side, flight, [first])).finished);
  return connection;
});

/** Reaches the state a failed read leaves behind. */
const failed = (side: Side) =>
  fresh(side).pipe(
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
  readonly reach: (side: Side) => Effect.Effect<ServerConnection, SetupError, TlsCrypto>;
  /** The complete handshake message the case reads. */
  readonly message: (side: Side) => Uint8Array;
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
      const side = yield* makeSide();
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
          const connection = yield* answered(yield* makeSide());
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
    const connection = yield* completed(yield* makeSide());
    const first = yield* Effect.flip(connection.read(unexpected()));
    const second = yield* Effect.flip(connection.read(unexpected()));
    expect([first.message, second.message]).toEqual([
      "The handshake is already complete.",
      "The handshake has already failed.",
    ]);
  }).pipe(Effect.provide(tlsLayer)),
);

/** A server that names `namedGroups`. */
const p384Server = Effect.fnUntraced(function* (namedGroups: readonly NamedGroup[]) {
  const { identity } = yield* fixture(undefined, namedGroups);
  return identity;
});

/** The group a HelloRetryRequest names, which its key_share extension ends with (RFC 8446 §4.1.4). */
const requestedGroup = (retry: Uint8Array) => retry.slice(-2);

const groupCode = (group: NamedGroup) => Uint8Array.of(group >> 8, group & 255);

it.effect("picks the first usable share between secp384r1 and secp256r1", () =>
  Effect.gen(function* () {
    const p384 = yield* makeClient(P384);
    const p256 = yield* makeClient(P256);
    const cases: readonly {
      readonly name: string;
      readonly namedGroups: readonly NamedGroup[];
      readonly groups: readonly number[];
      readonly shares: readonly (readonly [number, Uint8Array])[];
      readonly selected: Client;
    }[] = [
      {
        name: "the server prefers secp384r1",
        namedGroups: [NamedGroup.SecP384r1, NamedGroup.SecP256r1],
        groups: [P256, P384],
        shares: [
          [P256, p256.key],
          [P384, p384.key],
        ],
        selected: p384,
      },
      {
        name: "the server prefers secp256r1",
        namedGroups: [NamedGroup.SecP256r1, NamedGroup.SecP384r1],
        groups: [P384, P256],
        shares: [
          [P384, p384.key],
          [P256, p256.key],
        ],
        selected: p256,
      },
      {
        name: "only the secp256r1 share",
        namedGroups: [NamedGroup.SecP384r1, NamedGroup.SecP256r1],
        groups: [P384, P256],
        shares: [[P256, p256.key]],
        selected: p256,
      },
    ];
    for (const { name, namedGroups, groups, shares, selected } of cases) {
      const identity = yield* p384Server(namedGroups);
      const first = hello(groups, shares);
      const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
      const flight = flightEvent(yield* exchange(connection, first));
      const proof = yield* clientProof(selected, flight, [first]);
      expect(Redacted.value(flight.handshakeSecrets), name).toEqual(proof.keys.handshake);
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("asks for secp384r1 when the client lists it without a share", () =>
  Effect.gen(function* () {
    const identity = yield* p384Server([NamedGroup.SecP384r1, NamedGroup.SecP256r1]);
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const retry = initialEvent(yield* exchange(connection, hello([P384, P256], [])));
    expect(requestedGroup(retry.initial)).toEqual(groupCode(NamedGroup.SecP384r1));
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("never selects or requests secp384r1 without the option", () =>
  Effect.gen(function* () {
    const { identity } = yield* fixture();
    const client = yield* makeClient(P384);
    const rejected = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const onlyP384 = hello([P384], [[P384, client.key]]);
    expect(yield* Effect.flip(rejected.read(onlyP384))).toMatchObject({ description: 40 });
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const retry = initialEvent(yield* exchange(connection, hello([P384, X25519], [])));
    expect(requestedGroup(retry.initial)).toEqual(groupCode(NamedGroup.X25519));
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a secp384r1 share that is not the group's uncompressed point", () =>
  Effect.gen(function* () {
    const identity = yield* p384Server([NamedGroup.SecP384r1]);
    const client = yield* makeClient(P384);
    const p256 = yield* makeClient(P256);
    const cases: readonly (readonly [string, Uint8Array])[] = [
      ["one byte short", client.key.slice(0, P384_SHARE_LENGTH - 1)],
      ["one byte long", Uint8Array.from([...client.key, 0])],
      ["the point at infinity", Uint8Array.of(0)],
      ["a compressed point", Uint8Array.of(2, ...client.key.slice(1, 49))],
      ["a hybrid point", Uint8Array.of(6, ...client.key.slice(1))],
      ["the all-zero point", Uint8Array.of(UNCOMPRESSED_POINT, ...new Uint8Array(96))],
      ["a coordinate above p", Uint8Array.of(UNCOMPRESSED_POINT, ...new Uint8Array(96).fill(0xff))],
      ["a secp256r1 point labelled secp384r1", p256.key],
    ];
    for (const [name, key] of cases) {
      const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
      const failure = yield* Effect.flip(connection.read(hello([P384], [[P384, key]])));
      expect(failure, name).toMatchObject({ _tag: "TlsAlert", description: 47 });
      const usable = hello([P384], [[P384, client.key]]);
      expect(yield* Effect.flip(connection.read(usable))).toMatchObject({ description: 10 });
    }
    const p256Identity = yield* p384Server([NamedGroup.SecP256r1]);
    const reversed = createServerConnection(p256Identity, SERVER_PARAMETERS.slice());
    const mislabelled = hello([P256], [[P256, client.key]]);
    expect(yield* Effect.flip(reversed.read(mislabelled))).toMatchObject({
      _tag: "TlsAlert",
      description: 47,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

/** The layers a handshake needs, with secp384r1 agreement answered by `agree`. */
const withP384Agreement = (agree: () => Effect.Effect<Uint8Array, CryptoError.CryptoError>) =>
  Layer.merge(
    tlsLayer,
    Layer.effect(
      KeyAgreement.KeyAgreement,
      Effect.map(KeyAgreement.KeyAgreement, (agreement) => ({
        ...agreement,
        deriveSharedSecret: (privateKey, publicKey) =>
          privateKey.algorithm.name === "ecdhP384"
            ? agree()
            : agreement.deriveSharedSecret(privateKey, publicKey),
      })),
    ).pipe(Layer.provide(tlsLayer)),
  );

/** The secret this package's agreement derives from the fixed secp384r1 key and its own point. */
const fixedP384Secret = Effect.gen(function* () {
  const privateKey = yield* KeyFormat.decodePrivate(KeyFormat.jwk, KeyAgreement.ecdhP384, {
    kty: "EC",
    crv: "P-384",
    d: Base64Url.encode(hex(LEADING_ZERO_P384.scalar)),
    x: Base64Url.encode(hex(LEADING_ZERO_P384.x)),
    y: Base64Url.encode(hex(LEADING_ZERO_P384.y)),
  });
  const peer = yield* KeyAgreement.publicKey(
    KeyAgreement.ecdhP384,
    Uint8Array.of(UNCOMPRESSED_POINT, ...hex(LEADING_ZERO_P384.x), ...hex(LEADING_ZERO_P384.y)),
  );
  const agreement = yield* KeyAgreement.KeyAgreement;
  return yield* agreement.deriveSharedSecret(privateKey, peer);
}).pipe(Effect.provide(tlsLayer));

it.effect("keeps the leading zero byte of a secp384r1 shared secret (RFC 8446 §7.4.2)", () =>
  Effect.gen(function* () {
    const secret = yield* fixedP384Secret;
    expect(secret).toEqual(hex(LEADING_ZERO_P384.secret));
    yield* Effect.gen(function* () {
      const client = yield* makeClient(P384);
      const first = hello([P384], [[P384, client.key]]);
      const identity = yield* p384Server([NamedGroup.SecP384r1]);
      const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
      const flight = flightEvent(yield* exchange(connection, first));
      const { schedule } = suiteFor(flight.cipherSuite);
      const keys = yield* schedule.handshakeKeys(
        secret,
        yield* schedule.hash(first, flight.initial),
        Option.none(),
      );
      expect(Redacted.value(flight.handshakeSecrets)).toEqual(keys.handshake);
      const truncated = yield* schedule.handshakeKeys(
        secret.slice(1),
        yield* schedule.hash(first, flight.initial),
        Option.none(),
      );
      expect(Redacted.value(flight.handshakeSecrets)).not.toEqual(truncated.handshake);
    }).pipe(Effect.provide(withP384Agreement(() => Effect.succeed(secret))));
  }),
);

it.effect("reports a failing secp384r1 runtime as internal_error, not the client's key", () =>
  Effect.gen(function* () {
    const error = new CryptoError.CryptoError({
      module: "KeyAgreement",
      method: "deriveSharedSecret",
      reason: new CryptoError.Unsupported({
        description: "This runtime cannot run secp384r1",
      }),
    });
    const failure = yield* Effect.gen(function* () {
      const client = yield* makeClient(P384);
      const identity = yield* p384Server([NamedGroup.SecP384r1]);
      const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
      return yield* Effect.flip(connection.read(hello([P384], [[P384, client.key]])));
    }).pipe(Effect.provide(withP384Agreement(() => Effect.fail(error))));
    expect(failure).toMatchObject({ _tag: "TlsAlert", description: 80 });
  }),
);
