import { it } from "@effect/vitest";
import { Cause, Clock, Effect, Exit, Option, Redacted } from "effect";
import { expect } from "vite-plus/test";
import {
  type CompleteEvent,
  type ConnectionEvent,
  createServerConnection,
  type EarlyData,
  type EarlyDataClaim,
  type EarlyDataOffer,
  type InitialEvent,
  makeServerIdentity,
  makeSessionTickets,
  type ServerConnection,
  type ServerFlightEvent,
  type ServerIdentity,
  type ServerNamedCredentialOptions,
  type SessionTickets,
  tlsLayer,
} from "./index";
import { type Group, hello, makeClient, P384, X25519 } from "./testing/client";
import { type Extension, h2, h3, serverName } from "./testing/client-hello";
import { ed25519Credentials } from "./testing/credentials";
import {
  clientEarlyTrafficSecret,
  EARLY_DATA,
  type HashName,
  messages,
  obfuscatedAge,
  type PskClientHello,
  pskHello,
  type PskProof,
  pskProof,
  readServerHello,
  resumptionMasterSecret,
  resumptionPsk,
  retryBefore,
} from "./testing/psk-client";
import { decodeTicket } from "./testing/session-ticket";
import { clientAgeMillis } from "./handshake/early-data";
import { CipherSuite, NamedGroup } from "./wire/codes";

/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);

/** The time every handshake here starts at, unless a case moves the clock. */
const NOW = 1_700_000_000_000;

/** The AES-256-GCM key that seals every ticket here. */
const KEY = Uint8Array.from({ length: 32 }, (_, index) => index + 1);

/** The caller's context, which every ticket here seals. */
const CONTEXT = Uint8Array.of(1, 2, 3);

/** `psk_dhe_ke`, which a client that will resume with (EC)DHE sends (RFC 8446 §4.2.9). */
const PSK_DHE_KE: Extension = [45, [1, 1]];

/** `EndOfEarlyData`, which QUIC does not use (RFC 9001 §8.3). */
const END_OF_EARLY_DATA = Uint8Array.of(5, 0, 0, 0);

/** A clock whose time the test chooses, so a ticket's age is a value the test sets. */
const clockAt = (now: number): Clock.Clock => ({
  currentTimeMillisUnsafe: () => now,
  currentTimeMillis: Effect.succeed(now),
  currentTimeNanosUnsafe: () => 0n,
  currentTimeNanos: Effect.succeed(0n),
  monotonicTimeNanosUnsafe: () => 0n,
  monotonicTimeNanos: Effect.succeed(0n),
  sleep: () => Effect.void,
});

const hashOf = (suite: CipherSuite): HashName =>
  suite === CipherSuite.Aes256GcmSha384 ? "SHA-384" : "SHA-256";

/** A server with one Ed25519 credential, and the tickets it issues and accepts. */
interface Server {
  readonly identity: ServerIdentity;
  readonly tickets: SessionTickets;
}

/** What a case varies about the server it builds. */
interface ServerOptions {
  readonly suites?: readonly CipherSuite[];
  readonly protocols?: readonly Uint8Array[];
  readonly names?: readonly string[];
  readonly groups?: readonly NamedGroup[];
  readonly earlyData?: Option.Option<EarlyData>;
  readonly lifetimeSeconds?: number;
  readonly count?: number;
}

const server = Effect.fnUntraced(function* ({
  suites = [CipherSuite.Aes128GcmSha256],
  protocols = [h3],
  names = [],
  groups,
  earlyData = Option.none<EarlyData>(),
  lifetimeSeconds = 3600,
  count = 1,
}: ServerOptions = {}) {
  const signing = yield* ed25519Credentials;
  const credential = {
    privateKey: signing.privateKey,
    certificateChain: signing.certificateChain,
  };
  const [head, ...rest] = names;
  const credentials: readonly [ServerNamedCredentialOptions, ...ServerNamedCredentialOptions[]] = [
    { ...credential, serverName: head },
    ...rest.map((name) => ({ ...credential, serverName: name })),
  ];
  const configured = {
    protocols,
    cipherSuites: suites,
    ...(groups === undefined ? {} : { namedGroups: groups }),
  };
  const identity = yield* makeServerIdentity(
    names.length === 0 ? { ...configured, ...credential } : { ...configured, credentials },
  );
  const tickets = yield* makeSessionTickets({
    keys: [Redacted.make(KEY.slice())],
    lifetimeSeconds,
    count,
    ...Option.match(earlyData, {
      onNone: () => ({}),
      onSome: (value) => ({ earlyData: value }),
    }),
  });
  return { identity, tickets } satisfies Server;
});

/** A ticket configuration with the same keys, but another policy. */
const otherTickets = (earlyData: Option.Option<EarlyData>) =>
  makeSessionTickets({
    keys: [Redacted.make(KEY.slice())],
    lifetimeSeconds: 3600,
    ...Option.match(earlyData, {
      onNone: () => ({}),
      onSome: (value) => ({ earlyData: value }),
    }),
  });

/** The calls one policy saw, so a case can check the order and the count. */
interface Recorder {
  readonly earlyData: EarlyData;
  readonly offers: EarlyDataOffer[];
  readonly claims: EarlyDataClaim[];
}

const recorder = ({
  context = CONTEXT,
  approve = () => true,
  claim = () => true,
}: {
  readonly context?: Uint8Array;
  readonly approve?: (offer: EarlyDataOffer) => boolean;
  readonly claim?: (record: EarlyDataClaim) => boolean;
} = {}): Recorder => {
  const offers: EarlyDataOffer[] = [];
  const claims: EarlyDataClaim[] = [];
  return {
    offers,
    claims,
    earlyData: {
      context,
      approve: (offer) =>
        Effect.sync(() => {
          offers.push(offer);
          return approve(offer);
        }),
      claim: (record) =>
        Effect.sync(() => {
          claims.push(record);
          return claim(record);
        }),
    },
  };
};

/** Reads one message at `now`, and returns the events it produced. */
const read = (connection: ServerConnection, message: Uint8Array, now = NOW) =>
  connection
    .read(message)
    .pipe(Effect.andThen(connection.output), Effect.provideService(Clock.Clock, clockAt(now)));

const connect = (target: Server) =>
  createServerConnection(target.identity, SERVER_PARAMETERS.slice(), { tickets: target.tickets });

const unwrap = <A>(option: Option.Option<A>): A => Option.getOrThrow(option);

const only = <A>(items: readonly A[]): A => {
  if (items.length !== 1) throw new RangeError(`Expected one event, got ${items.length}.`);
  return items[0];
};

const flightOf = (events: readonly ConnectionEvent[]): ServerFlightEvent => {
  const event = only(events);
  if (event._tag !== "ServerFlight") throw new TypeError(`Expected a flight, got ${event._tag}.`);
  return event;
};

const initialOf = (events: readonly ConnectionEvent[]): InitialEvent => {
  const event = only(events);
  if (event._tag !== "Initial") throw new TypeError(`Expected a retry, got ${event._tag}.`);
  return event;
};

const completeOf = (events: readonly ConnectionEvent[]): CompleteEvent => {
  const event = only(events);
  if (event._tag !== "Complete") throw new TypeError(`Expected Complete, got ${event._tag}.`);
  return event;
};

/** The extension types one EncryptedExtensions message carries, in order. */
const extensionTypes = (body: Uint8Array) => {
  const types: number[] = [];
  let at = 2;
  while (at < body.length) {
    types.push(body[at] * 256 + body[at + 1]);
    at += 4 + body[at + 2] * 256 + body[at + 3];
  }
  return types;
};

/** The extensions the flight's EncryptedExtensions carries. */
const acknowledged = (flight: ServerFlightEvent) =>
  extensionTypes(messages(flight.handshake)[0].body);

/** Everything one full handshake leaves a resuming client with. */
interface Full {
  readonly hello: Uint8Array;
  readonly flight: ServerFlightEvent;
  readonly proof: PskProof;
  readonly complete: CompleteEvent;
}

/** What a case varies about the full handshake that issues a ticket. */
interface FullOptions {
  readonly suite?: CipherSuite;
  readonly now?: number;
  readonly name?: Option.Option<string>;
  readonly group?: Group;
}

/** Runs a full handshake that issues tickets, and derives the client's side of it. */
const fullHandshake = Effect.fnUntraced(function* (
  target: Server,
  {
    suite = CipherSuite.Aes128GcmSha256,
    now = NOW,
    name = Option.none(),
    group = X25519,
  }: FullOptions = {},
) {
  const connection = connect(target);
  const side = yield* makeClient(group);
  const first = hello(
    [group],
    [[group, side.key]],
    undefined,
    [suite],
    [
      PSK_DHE_KE,
      ...Option.match(name, { onNone: () => [], onSome: (host: string) => [serverName(host)] }),
    ],
  );
  const flight = flightOf(yield* read(connection, first, now));
  const proof = yield* pskProof({
    hash: hashOf(suite),
    psk: Option.none(),
    client: side,
    serverShare: readServerHello(flight.initial).keyShare,
    before: [first],
    initial: flight.initial,
    handshake: flight.handshake,
  });
  const complete = completeOf(yield* read(connection, proof.finished, now));
  return { hello: first, flight, proof, complete } satisfies Full;
});

/** The identity a client holds, and the PSK its ticket's nonce gives it. */
interface Held {
  readonly identity: Uint8Array;
  readonly psk: Uint8Array;
  readonly ageAdd: number;
}

/** The PSK a ticket's nonce gives a client, from a connection's resumption master secret. */
const pskOf = Effect.fnUntraced(function* (
  message: Uint8Array,
  { proof, hello: first, flight }: Full,
  hash: HashName,
) {
  const { ticket, nonce, ageAdd } = decodeTicket(message);
  const secret = yield* resumptionMasterSecret(
    hash,
    proof.masterSecret,
    first,
    flight.initial,
    flight.handshake,
    proof.finished,
  );
  return {
    identity: ticket,
    psk: yield* resumptionPsk(hash, secret, nonce),
    ageAdd,
  } satisfies Held;
});

/** What a case varies about the resumption that offers 0-RTT. */
interface ResumeOptions {
  readonly suite?: CipherSuite;
  readonly age?: number;
  readonly now?: number;
  readonly extra?: readonly Extension[];
  readonly protocols?: readonly Uint8Array[];
  readonly group?: Group;
}

/** A resumed handshake, and the early secret the client derives on its own. */
interface Resumed {
  readonly connection: ServerConnection;
  readonly hello: PskClientHello;
  readonly flight: ServerFlightEvent;
  readonly proof: PskProof;
  readonly earlySecret: Uint8Array;
}

/** Resumes a ticket, offering 0-RTT unless a case says otherwise. */
const resume = Effect.fnUntraced(function* (
  target: Server,
  held: Held,
  {
    suite = CipherSuite.Aes128GcmSha256,
    age = 0,
    now = NOW,
    extra = [EARLY_DATA],
    protocols,
    group = X25519,
  }: ResumeOptions = {},
) {
  const hash = hashOf(suite);
  const connection = connect(target);
  const side = yield* makeClient(group);
  const second = yield* pskHello({
    groups: [group],
    shares: [[group, side.key]],
    identities: [{ identity: held.identity, psk: held.psk, age: obfuscatedAge(age, held.ageAdd) }],
    hash,
    suites: [suite],
    extra,
    ...(protocols === undefined ? {} : { protocols }),
  });
  const flight = flightOf(yield* read(connection, second.message, now));
  const proof = yield* pskProof({
    hash,
    psk: Option.some(held.psk),
    client: side,
    serverShare: readServerHello(flight.initial).keyShare,
    before: [second.message],
    initial: flight.initial,
    handshake: flight.handshake,
  });
  const earlySecret = yield* clientEarlyTrafficSecret(hash, held.psk, second.message);
  return { connection, hello: second, flight, proof, earlySecret } satisfies Resumed;
});

/** Checks a flight that acknowledged 0-RTT, and completes the handshake. */
const accepted = Effect.fnUntraced(function* (
  { connection, flight, proof, earlySecret }: Resumed,
  now = NOW,
) {
  expect(flight.resumed).toBe(true);
  expect(acknowledged(flight)).toContain(42);
  expect(Redacted.value(unwrap(flight.clientEarlySecret))).toEqual(earlySecret);
  expect(JSON.stringify(unwrap(flight.clientEarlySecret))).toBe('"<redacted>"');
  const complete = completeOf(yield* read(connection, proof.finished, now));
  expect(Redacted.value(complete.clientApplicationSecret)).toEqual(proof.application.client);
});

/** Checks a flight that refused 0-RTT but still resumed, and completes the handshake. */
const declined = Effect.fnUntraced(function* ({ connection, flight, proof }: Resumed, now = NOW) {
  expect(flight.resumed).toBe(true);
  expect(flight.clientEarlySecret).toEqual(Option.none());
  expect(acknowledged(flight)).not.toContain(42);
  const complete = completeOf(yield* read(connection, proof.finished, now));
  expect(Redacted.value(complete.clientApplicationSecret)).toEqual(proof.application.client);
});

for (const suite of [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384]) {
  it.effect(`accepts 0-RTT with suite ${suite} and reports client_early_traffic_secret`, () =>
    Effect.gen(function* () {
      const policy = recorder();
      const target = yield* server({ suites: [suite], earlyData: Option.some(policy.earlyData) });
      const hash = hashOf(suite);
      const first = yield* fullHandshake(target, { suite });
      const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);

      const second = yield* resume(target, held, { suite });
      yield* accepted(second);

      expect(policy.offers).toHaveLength(1);
      expect(policy.offers[0]).toEqual({
        protocol: h3,
        serverName: Option.none(),
        context: CONTEXT,
        ageMillis: 0,
      });
      expect(policy.claims).toHaveLength(1);
      expect(policy.claims[0].replayKey).toEqual(second.hello.binders[0]);
      expect(policy.claims[0].expiresAtMillis).toBe(NOW + 10_000 + 1);
    }).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("accepts 0-RTT over secp384r1", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({
      groups: [NamedGroup.SecP384r1],
      earlyData: Option.some(policy.earlyData),
    });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target, { group: P384 });
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);

    yield* accepted(yield* resume(target, held, { group: P384 }));
    expect(policy.claims).toHaveLength(1);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("reports the hostname the ticket served and the context it sealed", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({
      names: ["a.example"],
      earlyData: Option.some(policy.earlyData),
    });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target, { name: Option.some("a.example") });
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const second = yield* resume(target, held, {
      extra: [serverName("a.example"), EARLY_DATA],
    });
    yield* accepted(second);
    expect(policy.offers[0].serverName).toEqual(Option.some("a.example"));
    expect(policy.offers[0].context).toEqual(CONTEXT);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("offers the context the ticket sealed, not the current configuration's", () =>
  Effect.gen(function* () {
    const sealed = Uint8Array.of(1, 2, 3);
    const current = Uint8Array.of(4, 5, 6);
    const issuer = recorder({ context: sealed });
    const target = yield* server({ earlyData: Option.some(issuer.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const accepter = recorder({ context: current });
    const other = {
      ...target,
      tickets: yield* otherTickets(Option.some(accepter.earlyData)),
    };
    yield* accepted(yield* resume(other, held));
    expect(accepter.offers[0].context).toEqual(sealed);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("refuses 0-RTT when the configuration has no early data", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const plain = { ...target, tickets: yield* otherTickets(Option.none()) };
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    yield* declined(yield* resume(plain, held));
    expect(policy.offers).toEqual([]);
    expect(policy.claims).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("refuses 0-RTT when the ClientHello does not offer early_data", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    yield* declined(yield* resume(target, held, { extra: [] }));
    expect(policy.offers).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("refuses 0-RTT after a HelloRetryRequest (RFC 9001 §4.6.2)", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);

    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const firstHello = yield* pskHello({
      groups: [X25519],
      shares: [],
      identities: [{ ...held, age: obfuscatedAge(0, held.ageAdd) }],
      hash,
      extra: [EARLY_DATA],
    });
    const retry = initialOf(yield* read(connection, firstHello.message));
    const before = yield* retryBefore(hash, firstHello.message, retry.initial);
    const secondHello = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ ...held, age: obfuscatedAge(0, held.ageAdd) }],
      hash,
      before,
    });
    const flight = flightOf(yield* read(connection, secondHello.message));
    const proof = yield* pskProof({
      hash,
      psk: Option.some(held.psk),
      client: side,
      serverShare: readServerHello(flight.initial).keyShare,
      before: [before, secondHello.message],
      initial: flight.initial,
      handshake: flight.handshake,
    });
    yield* declined({
      connection,
      hello: secondHello,
      flight,
      proof,
      earlySecret: new Uint8Array(),
    });
    expect(policy.offers).toEqual([]);
    expect(policy.claims).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("refuses 0-RTT when the selected identity is not the first (RFC 8446 §4.2.10)", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const second = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [
        { identity: new Uint8Array(100).fill(7), psk: new Uint8Array(32).fill(3), age: 0 },
        { ...held, age: obfuscatedAge(0, held.ageAdd) },
      ],
      hash,
      extra: [EARLY_DATA],
    });
    const flight = flightOf(yield* read(connection, second.message));
    expect(readServerHello(flight.initial).selectedIdentity).toEqual(Option.some(1));
    const proof = yield* pskProof({
      hash,
      psk: Option.some(held.psk),
      client: side,
      serverShare: readServerHello(flight.initial).keyShare,
      before: [second.message],
      initial: flight.initial,
      handshake: flight.handshake,
    });
    yield* declined({ connection, hello: second, flight, proof, earlySecret: new Uint8Array() });
    expect(policy.offers).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("refuses 0-RTT for a ticket issued without early data", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const plain = { ...target, tickets: yield* otherTickets(Option.none()) };
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(plain);
    expect(decodeTicket(first.complete.sessionTickets[0]).extensions).toHaveLength(0);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    yield* declined(yield* resume(target, held));
    expect(policy.offers).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("refuses 0-RTT for an expired ticket, which runs a full handshake", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({
      earlyData: Option.some(policy.earlyData),
      lifetimeSeconds: 1,
    });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const second = yield* resume(target, held, { now: NOW + 1001 });
    expect(second.flight.resumed).toBe(false);
    expect(second.flight.clientEarlySecret).toEqual(Option.none());
    expect(acknowledged(second.flight)).not.toContain(42);
    expect(policy.offers).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("refuses 0-RTT when the negotiated ALPN differs from the ticket's", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({
      protocols: [h3, h2],
      earlyData: Option.some(policy.earlyData),
    });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const second = yield* resume(target, held, { protocols: [h2] });
    expect(second.flight.protocol).toEqual(h2);
    yield* declined(second);
    expect(policy.offers).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it("reads the client's ticket age modulo 2^32 (RFC 8446 §4.2.11.1)", () => {
  expect(clientAgeMillis(0, 0)).toBe(0);
  expect(clientAgeMillis(5, 0xffff_ffff)).toBe(6);
  expect(clientAgeMillis(0xffff_ffff, 1)).toBe(0xffff_fffe);
  expect(clientAgeMillis(0xffff_ffff, 0xffff_ffff)).toBe(0);
});

/** The ages and clock offsets that put the freshness check exactly on its edges. */
const FRESHNESS: readonly (readonly [string, number, number, boolean])[] = [
  ["the same instant", 0, NOW, true],
  ["ten seconds behind", 10_000, NOW, true],
  ["ten seconds ahead", 0, NOW + 10_000, true],
  ["one millisecond short ahead", 10_000, NOW + 1, true],
  ["one millisecond past ahead", 0, NOW + 10_001, false],
  ["one millisecond past behind", 10_001, NOW, false],
];

for (const [name, age, now, fresh] of FRESHNESS) {
  it.effect(`treats a ClientHello ${name} as ${fresh ? "fresh" : "stale"} (RFC 8446 §8.3)`, () =>
    Effect.gen(function* () {
      const policy = recorder();
      const target = yield* server({ earlyData: Option.some(policy.earlyData) });
      const hash = hashOf(CipherSuite.Aes128GcmSha256);
      const first = yield* fullHandshake(target);
      const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
      const second = yield* resume(target, held, { age, now });
      if (fresh) yield* accepted(second, now);
      else yield* declined(second, now);
    }).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("refuses 0-RTT when approve declines, and never claims the key", () =>
  Effect.gen(function* () {
    const policy = recorder({ approve: () => false });
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    yield* declined(yield* resume(target, held));
    expect(policy.offers).toHaveLength(1);
    expect(policy.claims).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("accepts only exactly true from a callback", () =>
  Effect.gen(function* () {
    const policy = recorder();
    // oxlint-disable-next-line typescript/consistent-type-assertions, typescript/no-unsafe-type-assertion -- An untyped JavaScript policy can return anything.
    const truthy = (() => Effect.succeed(1)) as unknown as () => Effect.Effect<boolean>;
    const target = yield* server({
      earlyData: Option.some({ ...policy.earlyData, approve: truthy }),
    });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    yield* declined(yield* resume(target, held));
    expect(policy.claims).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("refuses 0-RTT when claim declines, after one approval", () =>
  Effect.gen(function* () {
    const policy = recorder({ claim: () => false });
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    yield* declined(yield* resume(target, held));
    expect(policy.offers).toHaveLength(1);
    expect(policy.claims).toHaveLength(1);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("calls neither callback for a binder that does not verify", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const second = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ ...held, age: obfuscatedAge(0, held.ageAdd) }],
      hash,
      extra: [EARLY_DATA],
    });
    const changed = second.message.slice();
    changed[changed.length - 1] ^= 1;
    expect(yield* Effect.flip(connection.read(changed))).toMatchObject({
      _tag: "TlsAlert",
      description: 51,
    });
    expect(policy.offers).toEqual([]);
    expect(policy.claims).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("treats EndOfEarlyData as an unexpected message (RFC 9001 §8.3)", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const second = yield* resume(target, held);
    expect(second.flight.clientEarlySecret).not.toEqual(Option.none());
    expect(yield* Effect.flip(second.connection.read(END_OF_EARLY_DATA))).toMatchObject({
      _tag: "TlsAlert",
      description: 10,
    });
    expect(yield* second.connection.output).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a non-empty early_data extension with decode_error (RFC 8446 §4.2.10)", () =>
  Effect.gen(function* () {
    const target = yield* server({ earlyData: Option.some(recorder().earlyData) });
    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const first = hello([X25519], [[X25519, side.key]], undefined, undefined, [
      PSK_DHE_KE,
      [42, [0]],
    ]);
    expect(yield* Effect.flip(connection.read(first))).toMatchObject({
      _tag: "TlsAlert",
      description: 50,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("ignores early_data without a pre_shared_key offer (RFC 8446 §4.2.10)", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const first = hello([X25519], [[X25519, side.key]], undefined, undefined, [
      PSK_DHE_KE,
      EARLY_DATA,
    ]);
    const flight = flightOf(yield* read(connection, first));
    expect(flight.resumed).toBe(false);
    expect(flight.clientEarlySecret).toEqual(Option.none());
    expect(acknowledged(flight)).not.toContain(42);
    expect(policy.offers).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("declines a replayed ClientHello on another connection", () =>
  Effect.gen(function* () {
    const seen = new Set<string>();
    const policy = recorder({
      claim: ({ replayKey }) => {
        const key = [...replayKey].join();
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      },
    });
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const second = yield* resume(target, held);
    yield* accepted(second);

    const replay = connect(target);
    const flight = flightOf(yield* read(replay, second.hello.message));
    expect(flight.resumed).toBe(true);
    expect(flight.clientEarlySecret).toEqual(Option.none());
    expect(policy.claims).toHaveLength(2);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("declines a replay whose other identity carries a changed binder (RFC 8446 §8.2)", () =>
  Effect.gen(function* () {
    const seen = new Set<string>();
    const policy = recorder({
      claim: ({ replayKey }) => {
        const key = [...replayKey].join();
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      },
    });
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const other = new Uint8Array(100).fill(7);

    const side = yield* makeClient(X25519);
    const offer = (psk: Uint8Array) =>
      pskHello({
        groups: [X25519],
        shares: [[X25519, side.key]],
        identities: [
          { ...held, age: obfuscatedAge(0, held.ageAdd) },
          { identity: other, psk, age: 0 },
        ],
        hash,
        extra: [EARLY_DATA],
      });

    const firstOffer = yield* offer(new Uint8Array(32).fill(1));
    const secondOffer = yield* offer(new Uint8Array(32).fill(2));
    expect(firstOffer.binders[0]).toEqual(secondOffer.binders[0]);
    expect(firstOffer.binders[1]).not.toEqual(secondOffer.binders[1]);

    const acceptedFlight = flightOf(yield* read(connect(target), firstOffer.message));
    expect(acceptedFlight.clientEarlySecret).not.toEqual(Option.none());
    const replayFlight = flightOf(yield* read(connect(target), secondOffer.message));
    expect(replayFlight.resumed).toBe(true);
    expect(replayFlight.clientEarlySecret).toEqual(Option.none());
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("accepts only one of two concurrent replays", () =>
  Effect.gen(function* () {
    const seen = new Set<string>();
    const policy = recorder({
      claim: ({ replayKey }) => {
        const key = [...replayKey].join();
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      },
    });
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const side = yield* makeClient(X25519);
    const second = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ ...held, age: obfuscatedAge(0, held.ageAdd) }],
      hash,
      extra: [EARLY_DATA],
    });

    const flights = yield* Effect.forEach(
      [connect(target), connect(target)],
      (connection) =>
        connection
          .read(second.message)
          .pipe(
            Effect.andThen(connection.output),
            Effect.provideService(Clock.Clock, clockAt(NOW)),
          ),
      { concurrency: 2 },
    );
    const early = flights.map((events) => Option.isSome(flightOf(events).clientEarlySecret));
    expect(early.filter((value) => value)).toHaveLength(1);
    expect(policy.claims).toHaveLength(2);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("keeps one connection's early secret out of another's", () =>
  Effect.gen(function* () {
    const target = yield* server({ earlyData: Option.some(recorder().earlyData), count: 2 });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const one = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const two = yield* pskOf(first.complete.sessionTickets[1], first, hash);
    expect(one.psk).not.toEqual(two.psk);
    const a = yield* resume(target, one);
    const b = yield* resume(target, two);
    expect(a.earlySecret).not.toEqual(b.earlySecret);
    expect(Redacted.value(unwrap(a.flight.clientEarlySecret))).toEqual(a.earlySecret);
    expect(Redacted.value(unwrap(b.flight.clientEarlySecret))).toEqual(b.earlySecret);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("copies the context and accepts its ends", () =>
  Effect.gen(function* () {
    const context = new Uint8Array(1024).fill(9);
    const policy = recorder({ context });
    const target = yield* server({ earlyData: Option.some(policy.earlyData) });
    context.fill(0);
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const second = yield* resume(target, held);
    yield* accepted(second);
    expect(policy.offers[0].context).toEqual(new Uint8Array(1024).fill(9));

    const empty = recorder({ context: new Uint8Array() });
    const other = yield* server({ earlyData: Option.some(empty.earlyData) });
    const emptyFirst = yield* fullHandshake(other);
    const emptyHeld = yield* pskOf(emptyFirst.complete.sessionTickets[0], emptyFirst, hash);
    yield* accepted(yield* resume(other, emptyHeld));
    expect(empty.offers[0].context).toEqual(new Uint8Array());

    const tooLong = makeSessionTickets({
      keys: [Redacted.make(KEY.slice())],
      lifetimeSeconds: 3600,
      earlyData: {
        context: new Uint8Array(1025),
        approve: () => Effect.succeed(true),
        claim: () => Effect.succeed(true),
      },
    });
    expect(yield* Effect.flip(tooLong)).toMatchObject({ _tag: "InvalidSessionTickets" });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("leaves an approve that dies a defect, and fails the connection", () =>
  Effect.gen(function* () {
    const policy = recorder();
    const dying: EarlyData = {
      context: CONTEXT,
      approve: () => Effect.die(new Error("the approver died")),
      claim: policy.earlyData.claim,
    };
    const target = yield* server({ earlyData: Option.some(dying) });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target);
    const held = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const second = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ ...held, age: obfuscatedAge(0, held.ageAdd) }],
      hash,
      extra: [EARLY_DATA],
    });
    const exit = yield* Effect.exit(connection.read(second.message));
    expect(Exit.isFailure(exit) && Cause.hasDies(exit.cause)).toBe(true);
    expect(yield* Effect.flip(connection.read(second.message))).toMatchObject({ description: 10 });
  }).pipe(Effect.provide(tlsLayer)),
);
