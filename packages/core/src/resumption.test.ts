import { it } from "@effect/vitest";
import { Clock, Effect, Option, Redacted } from "effect";
import { expect } from "vite-plus/test";
import {
  type CompleteEvent,
  type ConnectionEvent,
  createServerConnection,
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
import { type Client, type Group, hello, makeClient, P384, X25519 } from "./testing/client";
import { type Extension, h3, serverName } from "./testing/client-hello";
import { ed25519Credentials } from "./testing/credentials";
import {
  EARLY_DATA,
  hashLength,
  type HashName,
  messages,
  type PskClientHello,
  type PskProof,
  pskHello,
  pskProof,
  readServerHello,
  resumptionMasterSecret,
  resumptionPsk,
  retryBefore,
} from "./testing/psk-client";
import { decodeTicket } from "./testing/session-ticket";
import { CipherSuite, NamedGroup } from "./wire/codes";

/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);

/** The time every handshake here starts at, unless a case moves the clock. */
const NOW = 1_700_000_000_000;

/** A day in milliseconds, for the seven-day cap on chained resumption. */
const DAY = 24 * 60 * 60 * 1000;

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

/** The AES-256-GCM key that seals every ticket here. */
const KEY = Uint8Array.from({ length: 32 }, (_, index) => index + 1);

/** `psk_dhe_ke`, which a client that will resume with (EC)DHE sends (RFC 8446 §4.2.9). */
const PSK_DHE_KE: Extension = [45, [1, 1]];

const hashOf = (suite: CipherSuite): HashName =>
  suite === CipherSuite.Aes256GcmSha384 ? "SHA-384" : "SHA-256";

/** A server with one Ed25519 credential, and the tickets it issues. */
interface Server {
  readonly identity: ServerIdentity;
  readonly tickets: SessionTickets;
}

const server = Effect.fnUntraced(function* ({
  suites = [CipherSuite.Aes128GcmSha256],
  names = [],
  groups,
  lifetimeSeconds = 3600,
  count = 1,
}: {
  readonly suites?: readonly CipherSuite[];
  readonly names?: readonly string[];
  readonly groups?: readonly NamedGroup[];
  readonly lifetimeSeconds?: number;
  readonly count?: number;
} = {}) {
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
    cipherSuites: suites,
    protocols: [h3],
    ...(groups === undefined ? {} : { namedGroups: groups }),
  };
  const identity = yield* makeServerIdentity(
    names.length === 0 ? { ...configured, ...credential } : { ...configured, credentials },
  );
  const tickets = yield* makeSessionTickets({
    keys: [Redacted.make(KEY.slice())],
    lifetimeSeconds,
    count,
  });
  return { identity, tickets } satisfies Server;
});

const connect = (target: Server, { tickets = true } = {}) =>
  createServerConnection(
    target.identity,
    SERVER_PARAMETERS.slice(),
    tickets ? { tickets: target.tickets } : undefined,
  );

/** Reads one message at `now`, and returns the events it produced. */
const read = (connection: ServerConnection, message: Uint8Array, now = NOW) =>
  connection
    .read(message)
    .pipe(Effect.andThen(connection.output), Effect.provideService(Clock.Clock, clockAt(now)));

/** The value of an `Option` a case has just checked is `Some`. */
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

/** The extensions a ClientHello needs beyond the standard ones. */
const extrasFor = (name: Option.Option<string>, extra: readonly Extension[] = []) => [
  ...Option.match(name, { onNone: () => [], onSome: (host: string) => [serverName(host)] }),
  ...extra,
];

/** The identity a client offers, and the PSK its ticket's nonce gives it. */
interface Held {
  readonly identity: Uint8Array;
  readonly psk: Uint8Array;
}

/** Everything one full handshake leaves a resuming client with. */
interface Full {
  readonly hello: Uint8Array;
  readonly flight: ServerFlightEvent;
  readonly proof: PskProof;
  readonly complete: CompleteEvent;
}

/** Runs a full handshake that issues tickets, and derives the client's side of it. */
const fullHandshake = Effect.fnUntraced(function* (
  target: Server,
  {
    suite = CipherSuite.Aes128GcmSha256,
    now = NOW,
    name = Option.none<string>(),
    tickets = true,
    pskDheKe = true,
    group = X25519,
  }: {
    readonly suite?: CipherSuite;
    readonly now?: number;
    readonly name?: Option.Option<string>;
    readonly tickets?: boolean;
    readonly pskDheKe?: boolean;
    readonly group?: Group;
  } = {},
) {
  const connection = connect(target, { tickets });
  const side = yield* makeClient(group);
  const first = hello(
    [group],
    [[group, side.key]],
    undefined,
    [suite],
    [...(pskDheKe ? [PSK_DHE_KE] : []), ...extrasFor(name)],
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

/** The PSK a ticket's nonce gives a client, from a connection's resumption master secret. */
const pskOf = Effect.fnUntraced(function* (
  message: Uint8Array,
  { proof, hello: first, flight }: Full,
  hash: HashName,
) {
  const { ticket, nonce } = decodeTicket(message);
  const secret = yield* resumptionMasterSecret(
    hash,
    proof.masterSecret,
    first,
    flight.initial,
    flight.handshake,
    proof.finished,
  );
  return { identity: ticket, psk: yield* resumptionPsk(hash, secret, nonce) } satisfies Held;
});

/** What a resumed handshake must prove, checked against the client's own derivation. */
const checkResumed = Effect.fnUntraced(function* (
  flight: ServerFlightEvent,
  {
    hello: second,
    side,
    psk,
    hash,
    before = [],
    selected = 0,
  }: {
    readonly hello: PskClientHello;
    readonly side: Client;
    readonly psk: Uint8Array;
    readonly hash: HashName;
    readonly before?: readonly Uint8Array[];
    readonly selected?: number;
  },
) {
  expect(flight.resumed).toBe(true);
  const serverHello = readServerHello(flight.initial);
  expect(serverHello.selectedIdentity).toEqual(Option.some(selected));
  expect(serverHello.keyShare).toHaveLength(side.key.length);
  const body = messages(flight.handshake);
  expect(body.map(({ type }) => type)).toEqual([8, 20]);
  expect(extensionTypes(body[0].body)).toEqual([16, 57]);
  const proof = yield* pskProof({
    hash,
    psk: Option.some(psk),
    client: side,
    serverShare: serverHello.keyShare,
    before: [...before, second.message],
    initial: flight.initial,
    handshake: flight.handshake,
  });
  expect(Redacted.value(flight.handshakeSecrets)).toEqual(proof.handshake);
  expect(Redacted.value(flight.serverApplicationSecret)).toEqual(proof.application.server);
  expect(flight.handshake.slice(-(4 + hashLength(hash)))).toEqual(proof.serverFinished);
  return proof;
});

/** A resumed handshake that must fall back to a full one, which carries a certificate. */
const checkFull = (flight: ServerFlightEvent) => {
  expect(flight.resumed).toBe(false);
  expect(messages(flight.handshake).map(({ type }) => type)).toEqual([8, 11, 15, 20]);
};

for (const suite of [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384]) {
  it.effect(`resumes a second connection with suite ${suite}, and no certificate flight`, () =>
    Effect.gen(function* () {
      const target = yield* server({ suites: [suite] });
      const first = yield* fullHandshake(target, { suite });
      const hash = hashOf(suite);
      const heldTicket = yield* pskOf(first.complete.sessionTickets[0], first, hash);
      expect(first.flight.resumed).toBe(false);

      const connection = connect(target);
      const side = yield* makeClient(X25519);
      const second = yield* pskHello({
        groups: [X25519],
        shares: [[X25519, side.key]],
        identities: [{ ...heldTicket, age: 0 }],
        hash,
        suites: [suite],
      });
      const flight = flightOf(yield* read(connection, second.message));
      const proof = yield* checkResumed(flight, {
        hello: second,
        side,
        psk: heldTicket.psk,
        hash,
      });
      expect(proof.application.client).not.toEqual(first.proof.application.client);
      expect(proof.handshake.client).not.toEqual(first.proof.handshake.client);
      expect(flight.cipherSuite).toBe(suite);
      expect(flight.protocol).toEqual(h3);

      const complete = completeOf(yield* read(connection, proof.finished));
      expect(Redacted.value(complete.clientApplicationSecret)).toEqual(proof.application.client);
      expect(complete.sessionTickets).toHaveLength(1);
    }).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("resumes a session over secp384r1", () =>
  Effect.gen(function* () {
    const target = yield* server({ groups: [NamedGroup.SecP384r1] });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target, { group: P384 });
    const heldTicket = yield* pskOf(first.complete.sessionTickets[0], first, hash);

    const connection = connect(target);
    const side = yield* makeClient(P384);
    const second = yield* pskHello({
      groups: [P384],
      shares: [[P384, side.key]],
      identities: [{ ...heldTicket, age: 0 }],
      hash,
    });
    const flight = flightOf(yield* read(connection, second.message));
    const proof = yield* checkResumed(flight, {
      hello: second,
      side,
      psk: heldTicket.psk,
      hash,
    });
    const complete = completeOf(yield* read(connection, proof.finished));
    expect(Redacted.value(complete.clientApplicationSecret)).toEqual(proof.application.client);
  }).pipe(Effect.provide(tlsLayer)),
);

for (const suite of [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384]) {
  it.effect(`resumes after a HelloRetryRequest with suite ${suite}`, () =>
    Effect.gen(function* () {
      const target = yield* server({ suites: [suite] });
      const first = yield* fullHandshake(target, { suite });
      const hash = hashOf(suite);
      const heldTicket = yield* pskOf(first.complete.sessionTickets[0], first, hash);

      const connection = connect(target);
      const side = yield* makeClient(X25519);
      const unshared = yield* pskHello({
        groups: [X25519],
        shares: [],
        identities: [{ ...heldTicket, age: 0 }],
        hash,
        suites: [suite],
      });
      const retry = initialOf(yield* read(connection, unshared.message));
      const before = yield* retryBefore(hash, unshared.message, retry.initial);
      const second = yield* pskHello({
        groups: [X25519],
        shares: [[X25519, side.key]],
        identities: [{ ...heldTicket, age: 0 }],
        hash,
        suites: [suite],
        before,
      });
      const flight = flightOf(yield* read(connection, second.message));
      const proof = yield* checkResumed(flight, {
        hello: second,
        side,
        psk: heldTicket.psk,
        hash,
        before: [before],
      });
      const complete = completeOf(yield* read(connection, proof.finished));
      expect(Redacted.value(complete.clientApplicationSecret)).toEqual(proof.application.client);
    }).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("resumes after a retry when the client drops the identities it kept", () =>
  Effect.gen(function* () {
    const target = yield* server({ count: 2 });
    const first = yield* fullHandshake(target);
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const heldTickets = yield* Effect.forEach(first.complete.sessionTickets, (message) =>
      pskOf(message, first, hash),
    );
    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const unshared = yield* pskHello({
      groups: [X25519],
      shares: [],
      identities: heldTickets.map((held) => ({ ...held, age: 0 })),
      hash,
    });
    const retry = initialOf(yield* read(connection, unshared.message));
    const before = yield* retryBefore(hash, unshared.message, retry.initial);
    const kept = heldTickets[1];
    const second = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ ...kept, age: 0 }],
      hash,
      before,
    });
    const flight = flightOf(yield* read(connection, second.message));
    yield* checkResumed(flight, { hello: second, side, psk: kept.psk, hash, before: [before] });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("selects the second identity the client offered", () =>
  Effect.gen(function* () {
    const target = yield* server();
    const first = yield* fullHandshake(target);
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const heldTicket = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const unknown = new Uint8Array(100).fill(7);
    const second = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [
        { identity: unknown, psk: new Uint8Array(32).fill(9), age: 0 },
        { ...heldTicket, age: 0 },
      ],
      hash,
    });
    const flight = flightOf(yield* read(connection, second.message));
    yield* checkResumed(flight, {
      hello: second,
      side,
      psk: heldTicket.psk,
      hash,
      selected: 1,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

/** Ways a client can present a binder the server must reject (RFC 8446 §6.2). */
const BROKEN_BINDERS = ["changed", "short", "tampered hello"] as const;

for (const kind of BROKEN_BINDERS) {
  it.effect(`ends the handshake with decrypt_error for a ${kind} binder`, () =>
    Effect.gen(function* () {
      const target = yield* server();
      const first = yield* fullHandshake(target);
      const hash = hashOf(CipherSuite.Aes128GcmSha256);
      const heldTicket = yield* pskOf(first.complete.sessionTickets[0], first, hash);
      const connection = connect(target);
      const side = yield* makeClient(X25519);
      const second = yield* pskHello({
        groups: [X25519],
        shares: [[X25519, side.key]],
        identities: [{ ...heldTicket, age: 0 }],
        hash,
        ...(kind === "short" ? { binderLengths: [48] } : {}),
      });
      const message = second.message.slice();
      if (kind === "changed") message[message.length - 1] ^= 1;
      if (kind === "tampered hello") message[10] ^= 1;
      const failure = yield* Effect.flip(connection.read(message));
      expect(failure).toMatchObject({ _tag: "TlsAlert", description: 51 });
      expect(yield* connection.output).toEqual([]);
      expect(yield* Effect.flip(connection.read(message))).toMatchObject({ description: 10 });
    }).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("offers no early_data acknowledgement when the client sends early_data", () =>
  Effect.gen(function* () {
    const target = yield* server();
    const first = yield* fullHandshake(target);
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const heldTicket = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const second = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ ...heldTicket, age: 0 }],
      hash,
      extra: [EARLY_DATA],
    });
    const flight = flightOf(yield* read(connection, second.message));
    yield* checkResumed(flight, { hello: second, side, psk: heldTicket.psk, hash });
    expect(readServerHello(flight.initial).extensions.has(42)).toBe(false);
  }).pipe(Effect.provide(tlsLayer)),
);

/** What a client varies when it must fall back to a full handshake. */
const FALLBACKS = [
  "no tickets configured",
  "psk_ke only",
  "an unknown ticket",
  "a changed ticket",
  "an expired ticket",
  "another suite",
  "another hostname",
] as const;

for (const kind of FALLBACKS) {
  it.effect(`falls back to a full handshake for ${kind}`, () =>
    Effect.gen(function* () {
      const named = kind === "another hostname";
      const suites =
        kind === "another suite"
          ? [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384]
          : [CipherSuite.Aes128GcmSha256];
      const target = yield* server({
        suites,
        names: named ? ["a.example", "b.example"] : [],
      });
      const issuedAt = NOW;
      const first = yield* fullHandshake(target, {
        name: named ? Option.some("a.example") : Option.none(),
        now: issuedAt,
      });
      const hash = hashOf(CipherSuite.Aes128GcmSha256);
      const heldTicket = yield* pskOf(first.complete.sessionTickets[0], first, hash);
      const connection = connect(target, { tickets: kind !== "no tickets configured" });
      const side = yield* makeClient(X25519);
      const ticket = heldTicket.identity.slice();
      if (kind === "a changed ticket") ticket[ticket.length - 1] ^= 1;
      const second = yield* pskHello({
        groups: [X25519],
        shares: [[X25519, side.key]],
        identities: [
          {
            identity: kind === "an unknown ticket" ? new Uint8Array(100).fill(7) : ticket,
            psk: heldTicket.psk,
            age: 0,
          },
        ],
        hash,
        suites: kind === "another suite" ? [CipherSuite.Aes256GcmSha384] : suites,
        modes: kind === "psk_ke only" ? [0] : [1],
        extra: extrasFor(named ? Option.some("b.example") : Option.none()),
      });
      const now = kind === "an expired ticket" ? issuedAt + 3600 * 1000 + 1 : issuedAt;
      const flight = flightOf(yield* read(connection, second.message, now));
      checkFull(flight);
      const proof = yield* pskProof({
        hash: kind === "another suite" ? "SHA-384" : hash,
        psk: Option.none(),
        client: side,
        serverShare: readServerHello(flight.initial).keyShare,
        before: [second.message],
        initial: flight.initial,
        handshake: flight.handshake,
      });
      expect(Redacted.value(flight.handshakeSecrets)).toEqual(proof.handshake);
      const complete = completeOf(yield* read(connection, proof.finished, now));
      expect(Redacted.value(complete.clientApplicationSecret)).toEqual(proof.application.client);
    }).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("lets a PSK ClientHello leave out signature_algorithms (RFC 8446 §9.2)", () =>
  Effect.gen(function* () {
    const target = yield* server();
    const first = yield* fullHandshake(target);
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const heldTicket = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const second = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ ...heldTicket, age: 0 }],
      hash,
      omit: [13],
    });
    const flight = flightOf(yield* read(connection, second.message));
    yield* checkResumed(flight, { hello: second, side, psk: heldTicket.psk, hash });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("needs signature_algorithms again when it accepts no PSK (RFC 8446 §9.2)", () =>
  Effect.gen(function* () {
    const target = yield* server();
    const first = yield* fullHandshake(target);
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const heldTicket = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const connection = connect(target);
    const side = yield* makeClient(X25519);
    const second = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, side.key]],
      identities: [{ identity: new Uint8Array(100).fill(7), psk: heldTicket.psk, age: 0 }],
      hash,
      omit: [13],
    });
    expect(yield* Effect.flip(connection.read(second.message))).toMatchObject({
      _tag: "TlsAlert",
      description: 109,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("stops issuing tickets once the seven days from the full handshake are spent", () =>
  Effect.gen(function* () {
    const lifetime = 7 * 24 * 60 * 60;
    const target = yield* server({ lifetimeSeconds: lifetime });
    const hash = hashOf(CipherSuite.Aes128GcmSha256);
    const first = yield* fullHandshake(target, { now: NOW });
    expect(decodeTicket(first.complete.sessionTickets[0]).lifetime).toBe(lifetime);

    const chain = Effect.fnUntraced(function* (heldTicket: Held, now: number) {
      const connection = connect(target);
      const side = yield* makeClient(X25519);
      const second = yield* pskHello({
        groups: [X25519],
        shares: [[X25519, side.key]],
        identities: [{ ...heldTicket, age: 0 }],
        hash,
      });
      const flight = flightOf(yield* read(connection, second.message, now));
      const proof = yield* checkResumed(flight, { hello: second, side, psk: heldTicket.psk, hash });
      const complete = completeOf(yield* read(connection, proof.finished, now));
      const next =
        complete.sessionTickets.length === 0
          ? Option.none<Held>()
          : Option.some(
              yield* pskOf(
                complete.sessionTickets[0],
                { hello: second.message, flight, proof, complete },
                hash,
              ),
            );
      return { complete, next };
    });

    const firstTicket = yield* pskOf(first.complete.sessionTickets[0], first, hash);
    const sixDays = yield* chain(firstTicket, NOW + 6 * DAY);
    expect(decodeTicket(sixDays.complete.sessionTickets[0]).lifetime).toBe(24 * 60 * 60);
    const almost = yield* chain(unwrap(sixDays.next), NOW + 6 * DAY + 23 * 60 * 60 * 1000);
    expect(decodeTicket(almost.complete.sessionTickets[0]).lifetime).toBe(60 * 60);
    const spent = yield* chain(unwrap(almost.next), NOW + 7 * DAY);
    expect(spent.complete.sessionTickets).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);
