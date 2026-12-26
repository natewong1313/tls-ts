import { Effect, Option, Redacted } from "effect";
import { KeyAgreement, KeyFormat } from "effect/crypto";
import { expect, it } from "vite-plus/test";
import { sha256Schedule } from "../../core/src/handshake/schedule";
import {
  type ClientHelloFields,
  clientHello,
  frame,
  h2,
  h3,
  type KeyShare,
} from "../../core/src/testing/client-hello";
import { ed25519Credentials } from "../../core/src/testing/credentials";
import {
  type ConnectionEvent as EffectEvent,
  createServerConnection as createEffectConnection,
  InvalidServerIdentity as EffectInvalidServerIdentity,
  makeServerIdentity as makeEffectIdentity,
  QuicProtocolViolation as EffectQuicProtocolViolation,
  TlsAlert as EffectTlsAlert,
  tlsLayer,
} from "../../effect-sdk/src/index";
import {
  type ConnectionEvent as NativeEvent,
  createServerConnection as createNativeConnection,
  InvalidServerIdentity,
  makeServerIdentity as makeNativeIdentity,
  QuicProtocolViolation,
  Secret,
  TlsAlert,
} from "./index";

const X25519 = 29;
const P256 = 23;
/** The client's encoded transport parameters, carried in its ClientHello. */
const CLIENT_PARAMETERS = Uint8Array.of(7);
/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);
/** The ALPN names both SDKs configure, and the client offers. */
const protocols = (): Uint8Array[] => [h3, h2];

/**
 * Where the server's key share starts in a ServerHello.
 *
 * The fields before it are fixed: header, legacy_version, random, an empty session id, cipher
 * suite, compression, the extension block length, supported_versions, and the key_share header
 * (RFC 8446 §4.1.3).
 */
const SERVER_SHARE_OFFSET = 58;

/** The synthetic message that replaces ClientHello1 after a retry (RFC 8446 §4.4.1). */
const messageHash = (digest: Uint8Array) => Uint8Array.of(254, 0, 0, digest.length, ...digest);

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
const hello = (
  groups: readonly number[],
  shares: readonly KeyShare[],
  session: Uint8Array = new Uint8Array(0),
) => clientHello({ ...CLIENT_HELLO, groups, shares, session });

type Event = NativeEvent | EffectEvent;
type ServerFlightView = Extract<Event, { handshake: unknown }>;
type CompleteView = Extract<Event, { clientApplicationSecret: unknown }>;
type InitialView = Exclude<Event, ServerFlightView | CompleteView>;

/** Names an event by its fields, because native events carry no tag. */
const kindOf = (event: Event) => {
  if ("handshake" in event) return "ServerFlight";
  return "clientApplicationSecret" in event ? "Complete" : "Initial";
};

/** One SDK's handshake, driven the same way by the shared scenario. */
interface Session {
  readonly read: (message: Uint8Array) => Promise<void>;
  readonly output: () => Promise<readonly Event[]>;
}

interface Sdk {
  readonly redaction: string;
  readonly connect: (transportParameters: Uint8Array) => Promise<Session>;
}

/** A fresh Ed25519 leaf, the same key as a CryptoKey, and one client key share. */
interface Fixture {
  readonly cryptoKey: CryptoKey;
  readonly credentials: Effect.Success<typeof ed25519Credentials>;
  readonly clientKey: Uint8Array;
  readonly clientPair: KeyAgreement.KeyPair<KeyAgreement.X25519>;
}

const fixture = (): Promise<Fixture> =>
  Effect.runPromise(
    Effect.gen(function* () {
      const credentials = yield* ed25519Credentials;
      const agreement = yield* KeyAgreement.KeyAgreement;
      const clientPair = yield* agreement.generateKeyPair(KeyAgreement.x25519);
      const clientKey = yield* KeyAgreement.toBytes(clientPair.publicKey);
      const pkcs8 = yield* KeyFormat.encode(KeyFormat.pkcs8, credentials.privateKey);
      const cryptoKey = yield* Effect.promise(() =>
        crypto.subtle.importKey("pkcs8", Uint8Array.from(pkcs8), { name: "Ed25519" }, true, [
          "sign",
        ]),
      );
      return { cryptoKey, credentials, clientKey, clientPair };
    }).pipe(Effect.provide(tlsLayer)),
  );

const nativeSdk = (fixture: Fixture): Sdk => ({
  redaction: "[redacted]",
  connect: async (transportParameters) => {
    const identity = await makeNativeIdentity({
      certificateChain: fixture.credentials.certificateChain,
      privateKey: fixture.cryptoKey,
      protocols: protocols(),
    });
    const connection = createNativeConnection(identity, transportParameters);
    return {
      read: (message) => connection.read(message),
      output: async () => connection.output(),
    };
  },
});

const effectSdk = (fixture: Fixture): Sdk => ({
  redaction: "<redacted>",
  connect: async (transportParameters) => {
    const identity = await Effect.runPromise(
      makeEffectIdentity({
        certificateChain: fixture.credentials.certificateChain,
        privateKey: fixture.credentials.privateKey,
        protocols: protocols(),
      }).pipe(Effect.provide(tlsLayer)),
    );
    const connection = createEffectConnection(identity, transportParameters);
    return {
      read: (message) => Effect.runPromise(connection.read(message).pipe(Effect.provide(tlsLayer))),
      output: () => Effect.runPromise(connection.output),
    };
  },
});

/** The client's view of the keys a server flight implies, and the Finished it answers with. */
const clientProof = (
  pair: KeyAgreement.KeyPair<KeyAgreement.X25519>,
  before: readonly Uint8Array[],
  flight: ServerFlightView,
) =>
  Effect.gen(function* () {
    const agreement = yield* KeyAgreement.KeyAgreement;
    const peer = yield* KeyAgreement.publicKey(
      KeyAgreement.x25519,
      flight.initial.slice(SERVER_SHARE_OFFSET),
    );
    const shared = yield* agreement.deriveSharedSecret(pair.privateKey, peer);
    const keys = yield* sha256Schedule.handshakeKeys(
      shared,
      yield* sha256Schedule.hash(...before, flight.initial),
    );
    const throughHandshake = yield* sha256Schedule.hash(
      ...before,
      flight.initial,
      flight.handshake,
    );
    return {
      keys,
      application: yield* keys.application(throughHandshake),
      finished: frame(20, [
        ...(yield* sha256Schedule.serverFinished(keys.handshake.client, throughHandshake)),
      ]),
    };
  }).pipe(Effect.provide(tlsLayer));

interface Flow {
  readonly name: string;
  readonly groups: readonly number[];
  readonly retry: boolean;
}

const FLOWS: readonly Flow[] = [
  { name: "an X25519 share", groups: [X25519], retry: false },
  { name: "an X25519 share after a HelloRetryRequest", groups: [P256, X25519], retry: true },
];

const firstInitial = (events: readonly Event[]): InitialView => {
  const event = events[0];
  if (event === undefined || "handshake" in event || "clientApplicationSecret" in event) {
    throw new TypeError("Expected an Initial event first.");
  }
  return event;
};

const lastFlight = (events: readonly Event[]): ServerFlightView => {
  const event = events.at(-1);
  if (event === undefined || !("handshake" in event)) {
    throw new TypeError("Expected a ServerFlight event last.");
  }
  return event;
};

const onlyComplete = (events: readonly Event[]): CompleteView => {
  const event = events[0];
  if (events.length !== 1 || !("clientApplicationSecret" in event)) {
    throw new TypeError(`Expected one Complete event, got ${events.length}.`);
  }
  return event;
};

const transcriptBefore = (
  retry: Option.Option<InitialView>,
  first: Uint8Array,
  second: Uint8Array,
) =>
  Option.match(retry, {
    onNone: () => Effect.succeed<readonly Uint8Array[]>([first]),
    onSome: (view) =>
      sha256Schedule
        .hash(first)
        .pipe(
          Effect.map((digest): readonly Uint8Array[] => [
            messageHash(digest),
            view.initial,
            second,
          ]),
        ),
  }).pipe(Effect.provide(tlsLayer));

/** The fields a handshake failure exposes to a caller, whichever SDK raised it. */
interface Failure {
  readonly name: string;
  readonly description: Option.Option<number>;
  readonly message: string;
}

const failureOf = (error: unknown): Failure => {
  if (!(error instanceof Error)) throw new TypeError("A handshake failure is an Error.");
  const description =
    "description" in error && typeof error.description === "number"
      ? Option.some(error.description)
      : Option.none();
  return { name: error.name, description, message: error.message };
};

const raised = async (read: () => Promise<void>): Promise<unknown> => {
  try {
    await read();
  } catch (error) {
    return error;
  }
  throw new Error("Expected the read to fail.");
};

const failure = async (read: () => Promise<void>): Promise<Failure> =>
  failureOf(await raised(read));

const instance = <T>(error: unknown, type: new (...args: never[]) => T, name: string): T => {
  if (!(error instanceof type)) throw new TypeError(`Expected ${name}.`);
  return error;
};

const display = (secret: { toString(): string }) => String(secret);

const reveal = <T>(sdk: Sdk, secret: Secret<T> | Redacted.Redacted<T>): T => {
  expect(display(secret)).toBe(sdk.redaction);
  expect(JSON.stringify(secret)).toBe(JSON.stringify(sdk.redaction));
  return secret instanceof Secret ? secret.value() : Redacted.value(secret);
};

/**
 * Drives one SDK through a handshake and checks every step against its own encoding.
 *
 * The client builds its Finished from its private key and the transcript, never from the server's
 * event. Reading both ClientHellos before draining also fixes the order of the two events.
 */
const run = async (sdk: Sdk, fixture: Fixture, flow: Flow) => {
  const session = await sdk.connect(SERVER_PARAMETERS.slice());
  const first = hello(flow.groups, flow.retry ? [] : [[X25519, fixture.clientKey]]);
  const second = flow.retry ? hello(flow.groups, [[X25519, fixture.clientKey]]) : first;
  await session.read(first);
  if (flow.retry) await session.read(second);
  const events = await session.output();
  const kinds = events.map(kindOf);
  expect(kinds).toEqual(flow.retry ? ["Initial", "ServerFlight"] : ["ServerFlight"]);
  const retry = flow.retry ? Option.some(firstInitial(events)) : Option.none<InitialView>();
  const flight = lastFlight(events);
  expect(flight.protocol).toEqual(h3);
  expect(flight.peerTransportParameters).toEqual(CLIENT_PARAMETERS);
  if (Option.isSome(retry)) {
    expect(retry.value.peerTransportParameters).toEqual(CLIENT_PARAMETERS);
  }
  const before = await Effect.runPromise(transcriptBefore(retry, first, second));
  const proof = await Effect.runPromise(clientProof(fixture.clientPair, before, flight));
  expect(reveal(sdk, flight.handshakeSecrets)).toEqual(proof.keys.handshake);
  expect(reveal(sdk, flight.serverApplicationSecret)).toEqual(proof.application.server);
  await session.read(proof.finished);
  const complete = onlyComplete(await session.output());
  expect(reveal(sdk, complete.clientApplicationSecret)).toEqual(proof.application.client);
  expect(await session.output()).toEqual([]);
  const replay = await failure(() => session.read(proof.finished));
  expect(replay).toEqual({
    name: "TlsAlert",
    description: Option.some(10),
    message: "The handshake is already complete.",
  });
  expect(await session.output()).toEqual([]);
  return {
    kinds,
    retryMessage: Option.map(retry, (event) => event.initial),
    protocol: flight.protocol,
    peer: flight.peerTransportParameters,
    initialLength: flight.initial.length,
    handshakeLength: flight.handshake.length,
  };
};

for (const flow of FLOWS) {
  it(`completes a handshake with ${flow.name} in both SDKs`, async () => {
    const setup = await fixture();
    const native = await run(nativeSdk(setup), setup, flow);
    expect(native).toEqual(await run(effectSdk(setup), setup, flow));
  });
}

it("reports the same TlsAlert, and stays failed, in both SDKs", async () => {
  const setup = await fixture();
  const unexpected = Uint8Array.of(24, 0, 0, 0);
  const drive = async (sdk: Sdk) => {
    const session = await sdk.connect(SERVER_PARAMETERS.slice());
    const first = await raised(() => session.read(unexpected));
    const again = await raised(() => session.read(hello([X25519], [[X25519, setup.clientKey]])));
    return { first, again, pending: (await session.output()).length };
  };
  const native = await drive(nativeSdk(setup));
  const effect = await drive(effectSdk(setup));
  const alert = instance(native.first, TlsAlert, "TlsAlert");
  expect(alert.description).toBe(10);
  expect(alert.message).toBe("Expected handshake message 1.");
  expect(native.first).not.toBeInstanceOf(EffectTlsAlert);
  expect(failureOf(native.first)).toEqual(failureOf(effect.first));
  expect(failureOf(native.again)).toEqual({
    name: "TlsAlert",
    description: Option.some(10),
    message: "The handshake has already failed.",
  });
  expect(failureOf(native.again)).toEqual(failureOf(effect.again));
  expect(native.pending).toBe(0);
  expect(effect.pending).toBe(0);
});

it("reports the same IllegalParameter for a retried ClientHello with no share", async () => {
  const setup = await fixture();
  const second = hello([P256, X25519], []);
  const drive = async (sdk: Sdk) => {
    const session = await sdk.connect(SERVER_PARAMETERS.slice());
    await session.read(hello([P256, X25519], []));
    expect((await session.output()).map(kindOf)).toEqual(["Initial"]);
    const first = await raised(() => session.read(second));
    const again = await raised(() => session.read(second));
    return { first, again, pending: (await session.output()).length };
  };
  const native = await drive(nativeSdk(setup));
  const effect = await drive(effectSdk(setup));
  expect(instance(native.first, TlsAlert, "TlsAlert").description).toBe(47);
  expect(failureOf(native.first)).toEqual({
    name: "TlsAlert",
    description: Option.some(47),
    message: "A retried ClientHello must offer exactly one key share.",
  });
  expect(failureOf(native.first)).toEqual(failureOf(effect.first));
  expect(failureOf(native.again).description).toEqual(Option.some(10));
  expect(failureOf(native.again)).toEqual(failureOf(effect.again));
  expect(native.pending).toBe(0);
  expect(effect.pending).toBe(0);
});

it("reports the same QUIC protocol violation in both SDKs", async () => {
  const setup = await fixture();
  const message = hello([X25519], [[X25519, setup.clientKey]], Uint8Array.of(1));
  const drive = async (sdk: Sdk) => {
    const session = await sdk.connect(SERVER_PARAMETERS.slice());
    const error = await raised(() => session.read(message));
    return { error, pending: (await session.output()).length };
  };
  const native = await drive(nativeSdk(setup));
  const effect = await drive(effectSdk(setup));
  const violation = instance(native.error, QuicProtocolViolation, "QuicProtocolViolation");
  expect(violation.message).toBe("QUIC requires an empty legacy_session_id.");
  expect(native.error).not.toBeInstanceOf(EffectQuicProtocolViolation);
  expect(failureOf(native.error)).toEqual({
    name: "QuicProtocolViolation",
    description: Option.none(),
    message: "QUIC requires an empty legacy_session_id.",
  });
  expect(failureOf(native.error)).toEqual(failureOf(effect.error));
  expect(native.pending).toBe(0);
  expect(effect.pending).toBe(0);
});

it("rejects invalid credentials with a plain error", async () => {
  const setup = await fixture();
  const certificateChain: [Uint8Array] = [Uint8Array.of(0)];
  const native = await raised(() =>
    makeNativeIdentity({
      privateKey: setup.cryptoKey,
      certificateChain,
      protocols: protocols(),
    }).then(() => undefined),
  );
  const identity = instance(native, InvalidServerIdentity, "InvalidServerIdentity");
  expect(identity.message).toBe("Cannot parse certificate at chain index 0.");
  expect(native).not.toBeInstanceOf(EffectInvalidServerIdentity);
  const effect = await raised(() =>
    Effect.runPromise(
      makeEffectIdentity({
        privateKey: setup.credentials.privateKey,
        certificateChain,
        protocols: protocols(),
      }).pipe(Effect.provide(tlsLayer)),
    ).then(() => undefined),
  );
  expect(failureOf(effect)).toEqual(failureOf(native));
});
