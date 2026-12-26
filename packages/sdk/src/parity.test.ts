import { Effect, Option, Redacted } from "effect";
import { KeyFormat } from "effect/crypto";
import { expect, it } from "vite-plus/test";
import { sha256Schedule } from "../../core/src/handshake/schedule";
import {
  type Client,
  CLIENT_PARAMETERS,
  clientProof,
  type Group,
  hello,
  makeClient,
  makeHybridClient,
  messageHash,
  P256,
  P384,
  X25519,
  X25519MLKEM768,
} from "../../core/src/testing/client";
import { h2, h3, frame } from "../../core/src/testing/client-hello";
import {
  clientAuthFlight,
  clientCredentials,
  clientFlightProof,
  type ClientCredentials,
  hashOf,
  readCertificateRequest,
} from "../../core/src/testing/client-auth";
import { ed25519Credentials } from "../../core/src/testing/credentials";
import { decodeTicket } from "../../core/src/testing/session-ticket";
import {
  clientEarlyTrafficSecret,
  EARLY_DATA,
  messages,
  obfuscatedAge,
  pskHello,
  pskProof,
  readServerHello,
  resumptionMasterSecret,
  resumptionPsk,
} from "../../core/src/testing/psk-client";
import {
  type ConnectionEvent as EffectEvent,
  createServerConnection as createEffectConnection,
  type EarlyData as EffectEarlyData,
  type EarlyDataClaim as EffectEarlyDataClaim,
  type EarlyDataOffer as EffectEarlyDataOffer,
  InvalidServerIdentity as EffectInvalidServerIdentity,
  makeServerIdentity as makeEffectIdentity,
  makeSessionTickets as makeEffectTickets,
  NamedGroup as EffectNamedGroup,
  QuicProtocolViolation as EffectQuicProtocolViolation,
  TlsAlert as EffectTlsAlert,
  tlsLayer,
} from "../../effect-sdk/src/index";
import {
  type ClientCertificateVerdict,
  type ConnectionEvent as NativeEvent,
  createServerConnection as createNativeConnection,
  CipherSuite,
  type EarlyData as NativeEarlyData,
  type EarlyDataClaim as NativeEarlyDataClaim,
  type EarlyDataOffer as NativeEarlyDataOffer,
  InvalidServerIdentity,
  makeServerIdentity as makeNativeIdentity,
  makeSessionTickets as makeNativeTickets,
  NamedGroup,
  QuicProtocolViolation,
  Secret,
  TlsAlert,
} from "./index";

/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);
/** The AES-256-GCM key both SDKs configure, and the lifetime they ask for. */
const TICKET_KEY = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const TICKET_LIFETIME = 3600;
/** `psk_dhe_ke`, which a client that will resume with (EC)DHE sends (RFC 8446 §4.2.9). */
const PSK_DHE_KE: readonly [number, number[]] = [45, [1, 1]];
/** The ALPN names both SDKs configure, and the client offers. */
const protocols = (): Uint8Array[] => [h3, h2];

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
  /** Starts one handshake, issuing tickets from `ticketKey` when the case gives one. */
  readonly connect: (
    transportParameters: Uint8Array,
    ticketKey: Option.Option<Uint8Array>,
  ) => Promise<Session>;
}

/** A fresh Ed25519 leaf, the same key as a CryptoKey, and one client key share. */
interface Fixture {
  readonly cryptoKey: CryptoKey;
  readonly credentials: Effect.Success<typeof ed25519Credentials>;
  readonly client: Client;
}

/** A fixture whose client shares `group`. */
const fixture = (group: Group | typeof X25519MLKEM768 = X25519): Promise<Fixture> =>
  Effect.runPromise(
    Effect.gen(function* () {
      const credentials = yield* ed25519Credentials;
      const client =
        group === X25519MLKEM768 ? yield* makeHybridClient() : yield* makeClient(group);
      const pkcs8 = yield* KeyFormat.encode(KeyFormat.pkcs8, credentials.privateKey);
      const cryptoKey = yield* Effect.promise(() =>
        crypto.subtle.importKey("pkcs8", Uint8Array.from(pkcs8), { name: "Ed25519" }, true, [
          "sign",
        ]),
      );
      return { cryptoKey, credentials, client };
    }).pipe(Effect.provide(tlsLayer)),
  );

const nativeTickets = (key: Uint8Array) =>
  makeNativeTickets({ keys: [key], lifetimeSeconds: TICKET_LIFETIME });

const DEFAULT_GROUPS: readonly NamedGroup[] = [NamedGroup.X25519MlKem768, NamedGroup.X25519];

const nativeSdk = (fixture: Fixture, namedGroups: readonly NamedGroup[] = DEFAULT_GROUPS): Sdk => ({
  redaction: "[redacted]",
  connect: async (transportParameters, ticketKey) => {
    const identity = await makeNativeIdentity({
      certificateChain: fixture.credentials.certificateChain,
      privateKey: fixture.cryptoKey,
      protocols: protocols(),
      namedGroups,
    });
    const tickets = await Option.match(ticketKey, {
      onNone: () => Promise.resolve(undefined),
      onSome: nativeTickets,
    });
    const connection = createNativeConnection(
      identity,
      transportParameters,
      tickets === undefined ? {} : { tickets },
    );
    return {
      read: (message) => connection.read(message),
      output: async () => connection.output(),
    };
  },
});

const effectSdk = (
  fixture: Fixture,
  namedGroups: readonly EffectNamedGroup[] = DEFAULT_GROUPS,
): Sdk => ({
  redaction: "<redacted>",
  connect: async (transportParameters, ticketKey) => {
    const identity = await Effect.runPromise(
      makeEffectIdentity({
        certificateChain: fixture.credentials.certificateChain,
        privateKey: fixture.credentials.privateKey,
        protocols: protocols(),
        namedGroups,
      }).pipe(Effect.provide(tlsLayer)),
    );
    const tickets = await Option.match(ticketKey, {
      onNone: () => Promise.resolve(undefined),
      onSome: (key) =>
        Effect.runPromise(
          makeEffectTickets({
            keys: [Redacted.make(key)],
            lifetimeSeconds: TICKET_LIFETIME,
          }).pipe(Effect.provide(tlsLayer)),
        ),
    });
    const connection = createEffectConnection(
      identity,
      transportParameters,
      tickets === undefined ? {} : { tickets },
    );
    return {
      read: (message) => Effect.runPromise(connection.read(message).pipe(Effect.provide(tlsLayer))),
      output: () => Effect.runPromise(connection.output),
    };
  },
});

interface Flow {
  readonly name: string;
  /** The group the client shares. */
  readonly group: Group | typeof X25519MLKEM768;
  readonly groups: readonly number[];
  readonly retry: boolean;
  /** The groups both SDKs configure, which default to X25519MLKEM768 then X25519. */
  readonly namedGroups?: readonly NamedGroup[];
}

const FLOWS: readonly Flow[] = [
  { name: "an X25519 share", group: X25519, groups: [X25519], retry: false },
  {
    name: "an X25519 share after a HelloRetryRequest",
    group: X25519,
    groups: [P256, X25519],
    retry: true,
  },
  {
    name: "an X25519MLKEM768 share",
    group: X25519MLKEM768,
    groups: [X25519MLKEM768],
    retry: false,
  },
  {
    name: "an X25519MLKEM768 share after a HelloRetryRequest",
    group: X25519MLKEM768,
    groups: [X25519MLKEM768],
    retry: true,
  },
  {
    name: "a P-384 share",
    group: P384,
    groups: [P384],
    retry: false,
    namedGroups: [NamedGroup.SecP384r1],
  },
  {
    name: "a P-384 share after a HelloRetryRequest",
    group: P384,
    groups: [P384],
    retry: true,
    namedGroups: [NamedGroup.SecP384r1],
  },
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
const run = async (
  sdk: Sdk,
  fixture: Fixture,
  flow: Flow,
  ticketKey: Option.Option<Uint8Array> = Option.none(),
) => {
  const extras = Option.isSome(ticketKey) ? [PSK_DHE_KE] : [];
  const session = await sdk.connect(SERVER_PARAMETERS.slice(), ticketKey);
  const first = flow.retry
    ? hello(flow.groups, [], undefined, undefined, extras)
    : hello(
        flow.groups,
        [[fixture.client.group, fixture.client.key]],
        undefined,
        undefined,
        extras,
      );
  const second = flow.retry
    ? hello(flow.groups, [[fixture.client.group, fixture.client.key]], undefined, undefined, extras)
    : first;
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
  const proof = await Effect.runPromise(
    clientProof(fixture.client, flight, before).pipe(Effect.provide(tlsLayer)),
  );
  expect(reveal(sdk, flight.handshakeSecrets)).toEqual(proof.keys.handshake);
  expect(reveal(sdk, flight.serverApplicationSecret)).toEqual(proof.application.server);
  await session.read(proof.finished);
  const complete = onlyComplete(await session.output());
  expect(reveal(sdk, complete.clientApplicationSecret)).toEqual(proof.application.client);
  const tickets = complete.sessionTickets.map(decodeTicket);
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
    tickets: tickets.map(({ lifetime, nonce, ticket }) => ({
      lifetime,
      nonce: [...nonce],
      length: ticket.length,
    })),
  };
};

for (const flow of FLOWS) {
  it(`completes a handshake with ${flow.name} in both SDKs`, async () => {
    const setup = await fixture(flow.group);
    const native = await run(nativeSdk(setup, flow.namedGroups), setup, flow);
    expect(native).toEqual(await run(effectSdk(setup, flow.namedGroups), setup, flow));
  });

  it(`issues the same tickets with ${flow.name} in both SDKs`, async () => {
    const setup = await fixture(flow.group);
    const native = await run(
      nativeSdk(setup, flow.namedGroups),
      setup,
      flow,
      Option.some(TICKET_KEY.slice()),
    );
    expect(native.tickets).toHaveLength(2);
    expect(native.tickets.map(({ lifetime }) => lifetime)).toEqual([
      TICKET_LIFETIME,
      TICKET_LIFETIME,
    ]);
    expect(native.tickets.map(({ nonce }) => nonce)).toEqual([[0], [1]]);
    expect(native).toEqual(
      await run(effectSdk(setup, flow.namedGroups), setup, flow, Option.some(TICKET_KEY.slice())),
    );
  });
}

it("reports the same TlsAlert, and stays failed, in both SDKs", async () => {
  const setup = await fixture();
  const unexpected = Uint8Array.of(24, 0, 0, 0);
  const drive = async (sdk: Sdk) => {
    const session = await sdk.connect(SERVER_PARAMETERS.slice(), Option.none());
    const first = await raised(() => session.read(unexpected));
    const again = await raised(() => session.read(hello([X25519], [[X25519, setup.client.key]])));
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
    const session = await sdk.connect(SERVER_PARAMETERS.slice(), Option.none());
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

it("reports an empty group list the same way in both SDKs", async () => {
  const setup = await fixture();
  const config = {
    certificateChain: setup.credentials.certificateChain,
    protocols: protocols(),
    namedGroups: [],
  };
  const native = await raised(() =>
    makeNativeIdentity({ ...config, privateKey: setup.cryptoKey }).then(() => undefined),
  );
  const effect = await raised(() =>
    Effect.runPromise(
      makeEffectIdentity({ ...config, privateKey: setup.credentials.privateKey }).pipe(
        Effect.provide(tlsLayer),
      ),
    ).then(() => undefined),
  );
  expect(instance(native, InvalidServerIdentity, "InvalidServerIdentity").message).toBe(
    "Cannot serve this identity: it needs at least one group.",
  );
  expect(native).not.toBeInstanceOf(EffectInvalidServerIdentity);
  expect(failureOf(effect)).toEqual(failureOf(native));
});

it("reports the same QUIC protocol violation in both SDKs", async () => {
  const setup = await fixture();
  const message = hello([X25519], [[X25519, setup.client.key]], Uint8Array.of(1));
  const drive = async (sdk: Sdk) => {
    const session = await sdk.connect(SERVER_PARAMETERS.slice(), Option.none());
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

/** The hash every resumption here uses, which TLS_AES_128_GCM_SHA256 determines. */
const HASH = "SHA-256";

/** One SDK's resumed handshake, reduced to the parts both SDKs must report the same. */
const resumedIn = async (sdk: Sdk, setup: Fixture) => {
  const first = await sdk.connect(SERVER_PARAMETERS.slice(), Option.some(TICKET_KEY.slice()));
  const firstHello = hello([X25519], [[X25519, setup.client.key]], undefined, undefined, [
    PSK_DHE_KE,
  ]);
  await first.read(firstHello);
  const firstFlight = lastFlight(await first.output());
  const firstProof = await Effect.runPromise(
    pskProof({
      hash: HASH,
      psk: Option.none(),
      client: setup.client,
      serverShare: readServerHello(firstFlight.initial).keyShare,
      before: [firstHello],
      initial: firstFlight.initial,
      handshake: firstFlight.handshake,
    }).pipe(Effect.provide(tlsLayer)),
  );
  await first.read(firstProof.finished);
  const issued = decodeTicket(onlyComplete(await first.output()).sessionTickets[0]);
  const secret = await Effect.runPromise(
    resumptionMasterSecret(
      HASH,
      firstProof.masterSecret,
      firstHello,
      firstFlight.initial,
      firstFlight.handshake,
      firstProof.finished,
    ).pipe(Effect.provide(tlsLayer)),
  );
  const psk = await Effect.runPromise(
    resumptionPsk(HASH, secret, issued.nonce).pipe(Effect.provide(tlsLayer)),
  );

  const second = await sdk.connect(SERVER_PARAMETERS.slice(), Option.some(TICKET_KEY.slice()));
  const side = await Effect.runPromise(makeClient(X25519).pipe(Effect.provide(tlsLayer)));
  const offered = await Effect.runPromise(
    pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ identity: issued.ticket, psk, age: 0 }],
      hash: HASH,
    }).pipe(Effect.provide(tlsLayer)),
  );
  await second.read(offered.message);
  const flight = lastFlight(await second.output());
  const serverHello = readServerHello(flight.initial);
  const proof = await Effect.runPromise(
    pskProof({
      hash: HASH,
      psk: Option.some(psk),
      client: side,
      serverShare: serverHello.keyShare,
      before: [offered.message],
      initial: flight.initial,
      handshake: flight.handshake,
    }).pipe(Effect.provide(tlsLayer)),
  );
  expect(reveal(sdk, flight.handshakeSecrets)).toEqual(proof.handshake);
  expect(reveal(sdk, flight.serverApplicationSecret)).toEqual(proof.application.server);
  await second.read(proof.finished);
  const complete = onlyComplete(await second.output());
  expect(reveal(sdk, complete.clientApplicationSecret)).toEqual(proof.application.client);
  return {
    resumed: flight.resumed,
    selected: serverHello.selectedIdentity,
    types: messages(flight.handshake).map(({ type }) => type),
    initialLength: flight.initial.length,
    handshakeLength: flight.handshake.length,
    tickets: complete.sessionTickets.map((message) => decodeTicket(message).lifetime),
  };
};

it("resumes a session with no certificate flight in both SDKs", async () => {
  const setup = await fixture();
  const native = await resumedIn(nativeSdk(setup), setup);
  const effect = await resumedIn(effectSdk(setup), setup);
  expect(native.resumed).toBe(true);
  expect(native.selected).toEqual(Option.some(0));
  expect(native.types).toEqual([8, 20]);
  expect(native.tickets).toEqual([TICKET_LIFETIME, TICKET_LIFETIME]);
  expect(native).toEqual(effect);
});

/** The value of either SDK's secret type, so both can be compared. */
const secretValue = (secret: Secret<Uint8Array> | Redacted.Redacted<Uint8Array>) =>
  secret instanceof Secret ? secret.value() : Redacted.value(secret);

/** Either SDK's certificate chain, whichever way it says a value is absent. */
const chainValue = (value: unknown): unknown =>
  Option.isOption(value) ? Option.getOrUndefined(value) : value;

/** One SDK's client-authenticated handshake, reduced to the parts both SDKs must report the same. */
const authenticatedIn = async (
  session: Session,
  setup: Fixture,
  credentials: ClientCredentials,
) => {
  const suite = CipherSuite.Aes128GcmSha256;
  const hash = hashOf(suite);
  const first = hello([X25519], [[X25519, setup.client.key]], undefined, [suite]);
  await session.read(first);
  const flight = lastFlight(await session.output());
  const before = [first];
  const proof = await Effect.runPromise(
    clientFlightProof({
      hash,
      client: setup.client,
      before,
      initial: flight.initial,
      handshake: flight.handshake,
    }).pipe(Effect.provide(tlsLayer)),
  );
  const last = await Effect.runPromise(
    clientAuthFlight({
      hash,
      client: setup.client,
      before,
      initial: flight.initial,
      handshake: flight.handshake,
      credentials,
    }).pipe(Effect.provide(tlsLayer)),
  );
  await session.read(last.certificate);
  const afterCertificate = (await session.output()).length;
  await session.read(last.certificateVerify);
  const afterVerify = (await session.output()).length;
  await session.read(last.finished);
  const complete = onlyComplete(await session.output());
  expect(secretValue(complete.clientApplicationSecret)).toEqual(proof.application.client);
  const body = messages(flight.handshake);
  return {
    types: body.map(({ type }) => type),
    request: readCertificateRequest(frame(13, [...body[1].body])),
    afterCertificate,
    afterVerify,
    chain: chainValue(complete.clientCertificateChain),
    resumed: flight.resumed,
    tickets: complete.sessionTickets.length,
  };
};

/** A native session that asks for a client certificate. */
const nativeAuthSession = async (
  setup: Fixture,
  verify: (
    chain: readonly Uint8Array[],
  ) => ClientCertificateVerdict | Promise<ClientCertificateVerdict>,
  required: boolean,
): Promise<Session> => {
  const identity = await makeNativeIdentity({
    certificateChain: setup.credentials.certificateChain,
    privateKey: setup.cryptoKey,
    protocols: protocols(),
  });
  const connection = createNativeConnection(identity, SERVER_PARAMETERS.slice(), {
    clientAuthentication: { verify, required },
  });
  return { read: (message) => connection.read(message), output: async () => connection.output() };
};

/** An Effect session that asks for a client certificate. */
const effectAuthSession = async (
  setup: Fixture,
  verify: (
    chain: readonly Uint8Array[],
  ) => ClientCertificateVerdict | Promise<ClientCertificateVerdict>,
  required: boolean,
): Promise<Session> => {
  const identity = await Effect.runPromise(
    makeEffectIdentity({
      certificateChain: setup.credentials.certificateChain,
      privateKey: setup.credentials.privateKey,
      protocols: protocols(),
    }).pipe(Effect.provide(tlsLayer)),
  );
  const connection = createEffectConnection(identity, SERVER_PARAMETERS.slice(), {
    clientAuthentication: {
      verify: (chain) => Effect.promise(async () => verify(chain)),
      required,
    },
  });
  return {
    read: (message) => Effect.runPromise(connection.read(message).pipe(Effect.provide(tlsLayer))),
    output: () => Effect.runPromise(connection.output),
  };
};

const clientCertificate = () =>
  Effect.runPromise(clientCredentials("P-256").pipe(Effect.provide(tlsLayer)));

it("authenticates a client certificate in both SDKs", async () => {
  const setup = await fixture();
  const credentials = await clientCertificate();
  const verify = async () => "trusted" as const;
  const native = await authenticatedIn(
    await nativeAuthSession(setup, verify, true),
    setup,
    credentials,
  );
  const effect = await authenticatedIn(
    await effectAuthSession(setup, verify, true),
    setup,
    credentials,
  );
  expect(native.types).toEqual([8, 13, 11, 15, 20]);
  expect(native.request.schemes).toEqual([0x0403, 0x0807, 0x0804]);
  expect(native.afterCertificate).toBe(0);
  expect(native.afterVerify).toBe(0);
  expect(native.chain).toEqual(credentials.chain);
  expect(native.resumed).toBe(false);
  expect(native.tickets).toBe(0);
  expect(native).toEqual(effect);
});

it("reports the same rejection alert for a client certificate in both SDKs", async () => {
  const setup = await fixture();
  const credentials = await clientCertificate();
  const verify = async () => "unknown_ca" as const;
  const drive = async (session: Session) => {
    const suite = CipherSuite.Aes128GcmSha256;
    const hash = hashOf(suite);
    const first = hello([X25519], [[X25519, setup.client.key]], undefined, [suite]);
    await session.read(first);
    const flight = lastFlight(await session.output());
    const last = await Effect.runPromise(
      clientAuthFlight({
        hash,
        client: setup.client,
        before: [first],
        initial: flight.initial,
        handshake: flight.handshake,
        credentials,
      }).pipe(Effect.provide(tlsLayer)),
    );
    await session.read(last.certificate);
    const error = await raised(() => session.read(last.certificateVerify));
    return { failure: failureOf(error), pending: (await session.output()).length };
  };
  const native = await drive(await nativeAuthSession(setup, verify, true));
  const effect = await drive(await effectAuthSession(setup, verify, true));
  expect(native.failure).toEqual({
    name: "TlsAlert",
    description: Option.some(48),
    message: "The client certificate was rejected: unknown_ca.",
  });
  expect(native).toEqual(effect);
});

it("fails a native verifier that throws, rejects or returns no verdict with internal_error", async () => {
  const setup = await fixture();
  const credentials = await clientCertificate();
  // oxlint-disable-next-line typescript/consistent-type-assertions, typescript/no-unsafe-type-assertion -- An untyped JavaScript verifier can return anything.
  const anything = (() => undefined) as unknown as (
    chain: readonly Uint8Array[],
  ) => ClientCertificateVerdict;
  const verifiers = [
    () => {
      throw new Error("the verifier threw");
    },
    async () => {
      throw new Error("the verifier rejected");
    },
    anything,
  ];
  for (const verify of verifiers) {
    const session = await nativeAuthSession(setup, verify, true);
    const suite = CipherSuite.Aes128GcmSha256;
    const first = hello([X25519], [[X25519, setup.client.key]], undefined, [suite]);
    await session.read(first);
    const flight = lastFlight(await session.output());
    const last = await Effect.runPromise(
      clientAuthFlight({
        hash: hashOf(suite),
        client: setup.client,
        before: [first],
        initial: flight.initial,
        handshake: flight.handshake,
        credentials,
      }).pipe(Effect.provide(tlsLayer)),
    );
    await session.read(last.certificate);
    const error = await raised(() => session.read(last.certificateVerify));
    const failure = failureOf(error);
    expect(failure.name).toBe("TlsAlert");
    expect(failure.description).toEqual(Option.some(80));
    expect(failure.message).not.toContain("the verifier");
    expect(failureOf(await raised(() => session.read(last.finished))).message).toBe(
      "The handshake has already failed.",
    );
    expect((await session.output()).length).toBe(0);
  }
});

/** The caller's context every 0-RTT ticket here seals. */
const EARLY_CONTEXT = Uint8Array.of(1, 2, 3);

/** The parts of a 0-RTT offer both SDKs report. */
interface OfferView {
  readonly protocol: Uint8Array;
  readonly serverName: string | undefined;
  readonly context: Uint8Array;
  readonly ageMillis: number;
}

/** The parts of a replay record both SDKs report. */
interface ClaimView {
  readonly replayKey: Uint8Array;
  readonly expiresAtMillis: number;
}

/** Starts one connection from a ticket configuration both connections share. */
type SessionFactory = () => Promise<Session>;

/** A native ticket configuration that accepts 0-RTT with the given callbacks. */
const nativeEarlySessions = async (
  setup: Fixture,
  policy: {
    readonly approve: (offer: OfferView) => boolean | Promise<boolean>;
    readonly claim: (record: ClaimView) => boolean | Promise<boolean>;
  },
): Promise<SessionFactory> => {
  const identity = await makeNativeIdentity({
    certificateChain: setup.credentials.certificateChain,
    privateKey: setup.cryptoKey,
    protocols: protocols(),
  });
  const earlyData: NativeEarlyData = {
    context: EARLY_CONTEXT.slice(),
    approve: (offer: NativeEarlyDataOffer) => policy.approve({ ...offer }),
    claim: (record: NativeEarlyDataClaim) => policy.claim(record),
  };
  const tickets = await makeNativeTickets({
    keys: [TICKET_KEY.slice()],
    lifetimeSeconds: TICKET_LIFETIME,
    earlyData,
  });
  return async () => {
    const connection = createNativeConnection(identity, SERVER_PARAMETERS.slice(), { tickets });
    return {
      read: (message) => connection.read(message),
      output: async () => connection.output(),
    };
  };
};

/** An Effect ticket configuration that accepts 0-RTT with the given callbacks. */
const effectEarlySessions = async (
  setup: Fixture,
  policy: {
    readonly approve: (offer: EffectEarlyDataOffer) => Effect.Effect<boolean>;
    readonly claim: (record: EffectEarlyDataClaim) => Effect.Effect<boolean>;
  },
): Promise<SessionFactory> => {
  const identity = await Effect.runPromise(
    makeEffectIdentity({
      certificateChain: setup.credentials.certificateChain,
      privateKey: setup.credentials.privateKey,
      protocols: protocols(),
    }).pipe(Effect.provide(tlsLayer)),
  );
  const earlyData: EffectEarlyData = {
    context: EARLY_CONTEXT.slice(),
    approve: policy.approve,
    claim: policy.claim,
  };
  const tickets = await Effect.runPromise(
    makeEffectTickets({
      keys: [Redacted.make(TICKET_KEY.slice())],
      lifetimeSeconds: TICKET_LIFETIME,
      earlyData,
    }).pipe(Effect.provide(tlsLayer)),
  );
  return async () => {
    const connection = createEffectConnection(identity, SERVER_PARAMETERS.slice(), { tickets });
    return {
      read: (message) => Effect.runPromise(connection.read(message).pipe(Effect.provide(tlsLayer))),
      output: () => Effect.runPromise(connection.output),
    };
  };
};

/** The client early secret a flight reports, whichever way its SDK says it. */
const earlySecretOf = (
  value: Secret<Uint8Array> | Option.Option<Redacted.Redacted<Uint8Array>> | undefined,
): Uint8Array | undefined => {
  if (value === undefined) return undefined;
  if (!Option.isOption(value)) return value.value();
  return Option.getOrUndefined(Option.map(value, Redacted.value));
};

/** A ClientHello that offers `PSK_DHE_KE`, which a ticket-issuing handshake needs. */
const ticketHello = (setup: Fixture) =>
  hello([X25519], [[X25519, setup.client.key]], undefined, undefined, [PSK_DHE_KE]);

/** Runs a full handshake, and returns the ticket a client may resume with. */
const issuedTicket = async (session: Session, setup: Fixture) => {
  const firstHello = ticketHello(setup);
  await session.read(firstHello);
  const firstFlight = lastFlight(await session.output());
  const firstProof = await Effect.runPromise(
    pskProof({
      hash: HASH,
      psk: Option.none(),
      client: setup.client,
      serverShare: readServerHello(firstFlight.initial).keyShare,
      before: [firstHello],
      initial: firstFlight.initial,
      handshake: firstFlight.handshake,
    }).pipe(Effect.provide(tlsLayer)),
  );
  await session.read(firstProof.finished);
  const issued = decodeTicket(onlyComplete(await session.output()).sessionTickets[0]);
  const secret = await Effect.runPromise(
    resumptionMasterSecret(
      HASH,
      firstProof.masterSecret,
      firstHello,
      firstFlight.initial,
      firstFlight.handshake,
      firstProof.finished,
    ).pipe(Effect.provide(tlsLayer)),
  );
  return {
    ticket: issued.ticket,
    psk: await Effect.runPromise(
      resumptionPsk(HASH, secret, issued.nonce).pipe(Effect.provide(tlsLayer)),
    ),
    ageAdd: issued.ageAdd,
  };
};

/** One session's two handshakes, up to the flight that answers the 0-RTT offer. */
const earlyFlight = async (connect: SessionFactory, setup: Fixture) => {
  const { ticket, psk, ageAdd } = await issuedTicket(await connect(), setup);
  const side = await Effect.runPromise(makeClient(X25519).pipe(Effect.provide(tlsLayer)));
  const offered = await Effect.runPromise(
    pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ identity: ticket, psk, age: obfuscatedAge(0, ageAdd) }],
      hash: HASH,
      extra: [EARLY_DATA],
    }).pipe(Effect.provide(tlsLayer)),
  );
  const session = await connect();
  await session.read(offered.message);
  const flight = lastFlight(await session.output());
  const proof = await Effect.runPromise(
    pskProof({
      hash: HASH,
      psk: Option.some(psk),
      client: side,
      serverShare: readServerHello(flight.initial).keyShare,
      before: [offered.message],
      initial: flight.initial,
      handshake: flight.handshake,
    }).pipe(Effect.provide(tlsLayer)),
  );
  const early = await Effect.runPromise(
    clientEarlyTrafficSecret(HASH, psk, offered.message).pipe(Effect.provide(tlsLayer)),
  );
  return { session, offered, flight, proof, early };
};

/** One session's 0-RTT outcome, reduced to the parts both SDKs must report the same. */
const earlyDataIn = async (connect: SessionFactory, setup: Fixture) => {
  const { session, flight, proof, early } = await earlyFlight(connect, setup);
  const reported = earlySecretOf(flight.clientEarlySecret);
  if (reported !== undefined) expect(reported).toEqual(early);
  await session.read(proof.finished);
  onlyComplete(await session.output());
  return {
    accepted: reported !== undefined,
    types: messages(flight.handshake).map(({ type }) => type),
    resumed: flight.resumed,
  };
};

it("accepts 0-RTT and reports the same client early secret in both SDKs", async () => {
  const setup = await fixture();
  const offers: OfferView[] = [];
  const claims: ClaimView[] = [];
  const approve = (offer: OfferView) => {
    offers.push(offer);
    return true;
  };
  const claim = (record: ClaimView) => {
    claims.push(record);
    return true;
  };
  const native = await earlyDataIn(await nativeEarlySessions(setup, { approve, claim }), setup);
  const effect = await earlyDataIn(
    await effectEarlySessions(setup, {
      approve: (offer) =>
        Effect.sync(() =>
          approve({ ...offer, serverName: Option.getOrUndefined(offer.serverName) }),
        ),
      claim: (record) => Effect.sync(() => claim(record)),
    }),
    setup,
  );
  expect(native.accepted).toBe(true);
  expect(native.types).toEqual([8, 20]);
  expect(native).toEqual(effect);
  expect(offers).toHaveLength(2);
  expect(offers[0]).toMatchObject({ protocol: h3, serverName: undefined, context: EARLY_CONTEXT });
  expect(claims).toHaveLength(2);
  expect(claims[0].replayKey).toHaveLength(32);
});

it("declines 0-RTT the same way in both SDKs when the policy refuses", async () => {
  const setup = await fixture();
  const native = await earlyDataIn(
    await nativeEarlySessions(setup, { approve: () => false, claim: () => true }),
    setup,
  );
  const effect = await earlyDataIn(
    await effectEarlySessions(setup, {
      approve: () => Effect.succeed(false),
      claim: () => Effect.succeed(true),
    }),
    setup,
  );
  expect(native.accepted).toBe(false);
  expect(native.resumed).toBe(true);
  expect(native).toEqual(effect);
});

it("declines a native 0-RTT callback that throws, rejects or returns no boolean", async () => {
  const setup = await fixture();
  // oxlint-disable-next-line typescript/consistent-type-assertions, typescript/no-unsafe-type-assertion -- An untyped JavaScript callback can return anything.
  const anything = (() => undefined) as unknown as () => boolean;
  const callbacks: readonly (() => boolean | Promise<boolean>)[] = [
    () => {
      throw new Error("the callback threw");
    },
    async () => {
      throw new Error("the callback rejected");
    },
    anything,
  ];
  for (const callback of callbacks) {
    const asApprover = await earlyDataIn(
      await nativeEarlySessions(setup, { approve: callback, claim: () => true }),
      setup,
    );
    expect(asApprover.accepted).toBe(false);
    expect(asApprover.resumed).toBe(true);
    const asClaim = await earlyDataIn(
      await nativeEarlySessions(setup, { approve: () => true, claim: callback }),
      setup,
    );
    expect(asClaim.accepted).toBe(false);
    expect(asClaim.resumed).toBe(true);
  }
});

it("keeps a native client early secret out of strings and JSON", async () => {
  const setup = await fixture();
  const { flight } = await earlyFlight(
    await nativeEarlySessions(setup, { approve: () => true, claim: () => true }),
    setup,
  );
  const secret = flight.clientEarlySecret;
  if (!(secret instanceof Secret)) throw new TypeError("Expected a native accepted flight.");
  expect(String(secret)).toBe("[redacted]");
  expect(JSON.stringify(secret)).toBe('"[redacted]"');
  expect(JSON.stringify(flight)).not.toContain([...secret.value()].join(","));
});

it("leaves an Effect 0-RTT callback that dies a defect", async () => {
  const setup = await fixture();
  const connect = await effectEarlySessions(setup, {
    approve: () => Effect.die(new Error("the approver died")),
    claim: () => Effect.succeed(true),
  });
  const { ticket, psk, ageAdd } = await issuedTicket(await connect(), setup);
  const side = await Effect.runPromise(makeClient(X25519).pipe(Effect.provide(tlsLayer)));
  const offered = await Effect.runPromise(
    pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ identity: ticket, psk, age: obfuscatedAge(0, ageAdd) }],
      hash: HASH,
      extra: [EARLY_DATA],
    }).pipe(Effect.provide(tlsLayer)),
  );
  const session = await connect();
  const error = await raised(() => session.read(offered.message));
  expect(error).toBeInstanceOf(Error);
  expect(error).toMatchObject({ message: "the approver died" });
});
