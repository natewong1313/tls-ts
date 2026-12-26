import { it } from "@effect/vitest";
import { Arbitrary, Bytes, Clock, Data, Effect, Layer, Option, Redacted } from "effect";
import { Aead, CryptoError } from "effect/crypto";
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
  type SessionTickets,
  type SessionTicketsOptions,
  tlsLayer,
} from "../index";
import { clientProof, hello, makeClient, messageHash, X25519 } from "../testing/client";
import { type Extension, h3 } from "../testing/client-hello";
import { ed25519Credentials } from "../testing/credentials";
import { cursor, decodeTicket } from "../testing/session-ticket";
import { CipherSuite } from "../wire/codes";
import { checkProperty, byteString, integer, pick } from "../testing/arbitraries";
import { suiteFor, type SuiteSchedule } from "./schedule";
import { type Resumption, openTicket, ticketIssuer, type TicketContext } from "./session-ticket";

/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);

/** A clock whose time the test knows, so a ticket's issue time is a fixed value. */
const NOW = 1_700_000_000_000;

const FIXED_CLOCK: Clock.Clock = {
  currentTimeMillisUnsafe: () => NOW,
  currentTimeMillis: Effect.succeed(NOW),
  currentTimeNanosUnsafe: () => 0n,
  currentTimeNanos: Effect.succeed(0n),
  monotonicTimeNanosUnsafe: () => 0n,
  monotonicTimeNanos: Effect.succeed(0n),
  sleep: () => Effect.void,
};

/** The key that seals, and the key a rotation demoted. */
const KEY = Uint8Array.from({ length: 32 }, (_, index) => index);
const NEXT_KEY = new Uint8Array(32).fill(0xa5);

/** `psk_dhe_ke`, which a client that will resume with (EC)DHE sends (RFC 8446 §4.2.9). */
const pskDheKe = (): Extension => [45, [1, 1]];

/** A client Finished whose verify_data cannot match any transcript. */
const wrongFinished = () => Uint8Array.of(20, 0, 0, 32, ...new Uint8Array(32));

const contains = (haystack: Uint8Array, bytes: Uint8Array) => {
  for (let at = 0; at + bytes.length <= haystack.length; at++) {
    if (bytes.every((byte, index) => haystack[at + index] === byte)) return true;
  }
  return false;
};

/** The state one ticket seals, as `session-ticket.ts` lays it out. */
interface SealedState {
  readonly version: number;
  readonly suite: number;
  readonly psk: Uint8Array;
  readonly ageAdd: number;
  readonly issuedAtMillis: number;
  readonly establishedAtMillis: number;
  readonly lifetimeSeconds: number;
  readonly serverName: Uint8Array;
  readonly earlyData: Option.Option<{ readonly alpn: Uint8Array; readonly context: Uint8Array }>;
}

const readState = (plaintext: Uint8Array): SealedState => {
  const at = cursor(plaintext);
  const version = at.uint(1);
  const suite = at.uint(2);
  const psk = at.take(at.uint(1));
  const ageAdd = at.uint(4);
  const issuedAtMillis = at.uint(4) * 2 ** 32 + at.uint(4);
  const establishedAtMillis = at.uint(4) * 2 ** 32 + at.uint(4);
  const lifetimeSeconds = at.uint(4);
  const serverName = at.take(at.uint(1));
  const flag = at.uint(1);
  if (flag > 1) throw new TypeError(`Unknown early data flag ${flag}.`);
  const earlyData =
    flag === 0
      ? Option.none<{ alpn: Uint8Array; context: Uint8Array }>()
      : Option.some({ alpn: at.take(at.uint(1)), context: at.take(at.uint(2)) });
  if (!at.done) throw new TypeError("The sealed state has trailing bytes.");
  return {
    version,
    suite,
    psk,
    ageAdd,
    issuedAtMillis,
    establishedAtMillis,
    lifetimeSeconds,
    serverName,
    earlyData,
  };
};

const u16 = (value: number) => [value >> 8, value & 255];

const u32 = (value: number) => [
  value >>> 24,
  (value >>> 16) & 255,
  (value >>> 8) & 255,
  value & 255,
];

const u64 = (value: number) => [...u32(Math.floor(value / 2 ** 32)), ...u32(value % 2 ** 32)];

/** Bytes after a length prefix of `width` bytes. */
const prefixed = (width: number, bytes: readonly number[]) => [
  ...u32(bytes.length).slice(4 - width),
  ...bytes,
];

/** Writes a sealed state, which shares no code with `session-ticket.ts`. */
const writeState = (state: SealedState) =>
  Uint8Array.from([
    state.version,
    ...u16(state.suite),
    ...prefixed(1, [...state.psk]),
    ...u32(state.ageAdd),
    ...u64(state.issuedAtMillis),
    ...u64(state.establishedAtMillis),
    ...u32(state.lifetimeSeconds),
    ...prefixed(1, [...state.serverName]),
    ...Option.match(state.earlyData, {
      onNone: () => [0],
      onSome: ({ alpn, context }) => [1, ...prefixed(1, [...alpn]), ...prefixed(2, [...context])],
    }),
  ]);

/** The ticket did not open, which a wrong key or a changed byte must cause. */
class TicketNotOpened extends Data.TaggedError("TicketNotOpened")<{}> {}

/** Opens a sealed ticket with WebCrypto, which shares no code with `effect/crypto`. */
const open = (key: Uint8Array, ticket: Uint8Array) =>
  Effect.tryPromise({
    try: async () => {
      const imported = await crypto.subtle.importKey(
        "raw",
        Uint8Array.from(key),
        "AES-GCM",
        false,
        ["decrypt"],
      );
      const plaintext = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: Uint8Array.from(ticket.subarray(0, 12)),
          additionalData: Uint8Array.of(1),
          tagLength: 128,
        },
        imported,
        Uint8Array.from(ticket.subarray(12)),
      );
      return new Uint8Array(plaintext);
    },
    catch: () => new TicketNotOpened(),
  });

/** Seals a plaintext with WebCrypto, as the server's seal does: a fresh nonce, then the ciphertext. */
const seal = (key: Uint8Array, plaintext: Uint8Array) =>
  Effect.promise(async () => {
    const imported = await crypto.subtle.importKey("raw", Uint8Array.from(key), "AES-GCM", false, [
      "encrypt",
    ]);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: Uint8Array.of(1), tagLength: 128 },
      imported,
      Uint8Array.from(plaintext),
    );
    return Bytes.concat([nonce, new Uint8Array(ciphertext)]);
  });

/** A digest from WebCrypto, so the key schedule is checked against another implementation. */
const digest = (name: "SHA-256" | "SHA-384", ...parts: readonly Uint8Array[]) =>
  Effect.promise(async () => new Uint8Array(await crypto.subtle.digest(name, Bytes.concat(parts))));

const mac = (name: "SHA-256" | "SHA-384", key: Uint8Array, data: Uint8Array) =>
  Effect.promise(async () => {
    const imported = await crypto.subtle.importKey(
      "raw",
      Uint8Array.from(key),
      { name: "HMAC", hash: name },
      false,
      ["sign"],
    );
    return new Uint8Array(await crypto.subtle.sign("HMAC", imported, Uint8Array.from(data)));
  });

/** HKDF-Expand-Label for one hash output, which every label here asks for (RFC 8446 §7.1). */
const expandLabel = Effect.fnUntraced(function* (
  name: "SHA-256" | "SHA-384",
  secret: Uint8Array,
  label: string,
  context: Uint8Array,
) {
  const text = new TextEncoder().encode(`tls13 ${label}`);
  const length = name === "SHA-256" ? 32 : 48;
  const info = Bytes.concat([
    Uint8Array.of(0, length, text.length),
    text,
    Uint8Array.of(context.length),
    context,
  ]);
  return yield* mac(name, secret, Bytes.concat([info, Uint8Array.of(1)]));
});

/**
 * The PSK a ticket's nonce derives from a shared secret and the transcript through the client
 * Finished, as RFC 8446 §§4.6.1 and 7.1 derive it.
 */
const resumptionPsk = Effect.fnUntraced(function* (
  name: "SHA-256" | "SHA-384",
  shared: Uint8Array,
  transcript: Uint8Array,
  nonce: Uint8Array,
) {
  const zero = new Uint8Array(name === "SHA-256" ? 32 : 48);
  const empty = yield* digest(name);
  const early = yield* mac(name, zero, zero);
  const handshake = yield* mac(name, yield* expandLabel(name, early, "derived", empty), shared);
  const master = yield* mac(name, yield* expandLabel(name, handshake, "derived", empty), zero);
  const masterSecret = yield* expandLabel(
    name,
    master,
    "res master",
    yield* digest(name, transcript),
  );
  return yield* expandLabel(name, masterSecret, "resumption", nonce);
});

const digestName = (suite: CipherSuite) =>
  suite === CipherSuite.Aes256GcmSha384 ? "SHA-384" : "SHA-256";

const redacted = (bytes: Uint8Array) => Redacted.make(bytes);

const tickets = (options: Partial<SessionTicketsOptions> = {}) =>
  makeSessionTickets({ keys: [redacted(KEY.slice())], lifetimeSeconds: 3600, ...options });

/** A context whose master secret is a fixed value, so issuance needs no handshake. */
const context = (
  suite: SuiteSchedule = suiteFor(CipherSuite.Aes128GcmSha256),
  hostname: Option.Option<string> = Option.none(),
): TicketContext => ({
  suite,
  serverName: hostname,
  protocol: h3,
  masterSecret: () => Effect.succeed(new Uint8Array(32).fill(0x11)),
  transcript: new Uint8Array(),
});

/** Issues the tickets one connection would send, from a configuration and a context. */
const issue = (
  config: SessionTickets,
  ticketContext: TicketContext,
  resumption: Option.Option<Resumption> = Option.none(),
) => {
  const issuer = ticketIssuer(config, ticketContext, resumption);
  return issuer(wrongFinished()).pipe(Effect.provideService(Clock.Clock, FIXED_CLOCK));
};

/** The state one ticket's sealed bytes hold. */
const openState = (key: Uint8Array, ticket: Uint8Array) => Effect.map(open(key, ticket), readState);

/** The state one NewSessionTicket message seals. */
const sealedState = (key: Uint8Array, message: Uint8Array) =>
  openState(key, decodeTicket(message).ticket);

/** Every configuration `makeSessionTickets` refuses. */
const INVALID: readonly (readonly [string, SessionTicketsOptions])[] = [
  ["no keys", { keys: [], lifetimeSeconds: 3600 }],
  ["a 16-byte key", { keys: [redacted(new Uint8Array(16))], lifetimeSeconds: 3600 }],
  ["a 33-byte key", { keys: [redacted(new Uint8Array(33))], lifetimeSeconds: 3600 }],
  ["a zero lifetime", { keys: [redacted(KEY)], lifetimeSeconds: 0 }],
  ["a lifetime over a week", { keys: [redacted(KEY)], lifetimeSeconds: 604801 }],
  ["a fractional lifetime", { keys: [redacted(KEY)], lifetimeSeconds: 1.5 }],
  ["no tickets", { keys: [redacted(KEY)], lifetimeSeconds: 3600, count: 0 }],
  ["nine tickets", { keys: [redacted(KEY)], lifetimeSeconds: 3600, count: 9 }],
  ["a fractional count", { keys: [redacted(KEY)], lifetimeSeconds: 3600, count: 1.5 }],
  [
    "a context over 1024 bytes",
    {
      keys: [redacted(KEY)],
      lifetimeSeconds: 3600,
      earlyData: {
        context: new Uint8Array(1025),
        approve: () => Effect.succeed(true),
        claim: () => Effect.succeed(true),
      },
    },
  ],
];

it.effect("refuses a key set or a policy it cannot serve", () =>
  Effect.gen(function* () {
    for (const [name, options] of INVALID) {
      const failure = yield* Effect.flip(makeSessionTickets(options));
      expect(failure._tag, name).toBe("InvalidSessionTickets");
      expect(failure.message, name).toMatch(/^Cannot issue session tickets: /u);
    }
  }),
);

it.effect("accepts the ends of both ranges", () =>
  Effect.gen(function* () {
    for (const [lifetimeSeconds, count] of [
      [1, 1],
      [604800, 8],
    ] as const) {
      const config = yield* tickets({ lifetimeSeconds, count });
      const issued = yield* issue(config, context());
      expect(issued).toHaveLength(count);
      expect(decodeTicket(issued[0]).lifetime).toBe(lifetimeSeconds);
      expect(yield* sealedState(KEY, issued[0])).toMatchObject({ lifetimeSeconds });
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("issues one ticket per count, each with its own nonce, age add, PSK and ciphertext", () =>
  Effect.gen(function* () {
    const issued = yield* issue(yield* tickets({ count: 3 }), context());
    const decoded = issued.map(decodeTicket);
    expect(decoded.map(({ lifetime }) => lifetime)).toEqual([3600, 3600, 3600]);
    expect(decoded.map(({ nonce }) => nonce)).toEqual([
      Uint8Array.of(0),
      Uint8Array.of(1),
      Uint8Array.of(2),
    ]);
    expect(new Set(decoded.map(({ ageAdd }) => ageAdd)).size).toBe(3);
    expect(new Set(decoded.map(({ ticket }) => [...ticket].join())).size).toBe(3);
    const states = yield* Effect.forEach(decoded, ({ ticket }) =>
      Effect.map(open(KEY, ticket), readState),
    );
    expect(new Set(states.map(({ psk }) => [...psk].join())).size).toBe(3);
    for (const [index, state] of states.entries()) {
      expect(state.version).toBe(1);
      expect(state.suite).toBe(CipherSuite.Aes128GcmSha256);
      expect(state.ageAdd).toBe(decoded[index].ageAdd);
      expect(state.issuedAtMillis).toBe(NOW);
      expect(state.establishedAtMillis).toBe(NOW);
      expect(state.lifetimeSeconds).toBe(3600);
      expect(state.serverName).toHaveLength(0);
      expect(state.psk).toHaveLength(32);
      expect(decoded[index].extensions).toHaveLength(0);
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("records the suite and the hostname the configuration named", () =>
  Effect.gen(function* () {
    const suite = suiteFor(CipherSuite.Aes256GcmSha384);
    const issued = yield* issue(
      yield* tickets({ count: 1 }),
      context(suite, Option.some("a.example")),
    );
    const state = yield* sealedState(KEY, issued[0]);
    expect(state.suite).toBe(CipherSuite.Aes256GcmSha384);
    expect(state.psk).toHaveLength(48);
    expect(state.establishedAtMillis).toBe(NOW);
    expect(new TextDecoder().decode(state.serverName)).toBe("a.example");
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("seals the ALPN and context only in tickets that allow early data", () =>
  Effect.gen(function* () {
    const contextBytes = Uint8Array.of(1, 2, 3);
    const early = yield* tickets({
      count: 1,
      earlyData: {
        context: contextBytes,
        approve: () => Effect.succeed(true),
        claim: () => Effect.succeed(true),
      },
    });
    const issued = yield* issue(early, context());
    expect(decodeTicket(issued[0]).extensions).toEqual(
      Uint8Array.of(0, 42, 0, 4, 0xff, 0xff, 0xff, 0xff),
    );
    expect((yield* sealedState(KEY, issued[0])).earlyData).toEqual(
      Option.some({ alpn: h3, context: contextBytes }),
    );

    const plain = yield* issue(yield* tickets({ count: 1 }), context());
    expect(decodeTicket(plain[0]).extensions).toHaveLength(0);
    expect((yield* sealedState(KEY, plain[0])).earlyData).toEqual(Option.none());
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("reads back every state the seal can carry", () =>
  Effect.gen(function* () {
    const config = yield* tickets();
    yield* checkProperty(
      Arbitrary.all({
        suite: pick([CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384]),
        psk: byteString(32, 48),
        ageAdd: integer(0, 0xffffffff),
        issuedAtMillis: integer(0, 2 ** 41),
        establishedAtMillis: integer(0, 2 ** 41),
        lifetimeSeconds: integer(0, 604800),
        serverName: pick(["", "a.example", "a".repeat(253)]),
        earlyData: pick([true, false]),
        alpn: pick([h3, new Uint8Array(255).fill(7)]),
        context: byteString(0, 1024),
      }),
      ["with early data", "without early data"],
      (
        {
          suite,
          psk,
          ageAdd,
          issuedAtMillis,
          establishedAtMillis,
          lifetimeSeconds,
          serverName,
          earlyData,
          alpn,
          context,
        },
        reached,
      ) =>
        Effect.gen(function* () {
          reached(earlyData ? "with early data" : "without early data");
          const name = serverName === "" ? Option.none<string>() : Option.some(serverName);
          const ticketEarlyData = earlyData ? Option.some({ alpn, context }) : Option.none();
          const sealed: SealedState = {
            version: 1,
            suite,
            psk,
            ageAdd,
            issuedAtMillis,
            establishedAtMillis,
            lifetimeSeconds,
            serverName: new TextEncoder().encode(serverName),
            earlyData: ticketEarlyData,
          };
          const opened = yield* openTicket(config, yield* seal(KEY, writeState(sealed)));
          expect(opened).toEqual(
            Option.some({
              suite,
              psk,
              ageAdd,
              issuedAtMillis,
              establishedAtMillis,
              lifetimeSeconds,
              serverName: name,
              earlyData: ticketEarlyData,
            }),
          );
        }),
    );
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("reveals none of the sealed state in the ticket", () =>
  Effect.gen(function* () {
    const hostname = Option.some("a.example");
    const issued = yield* issue(yield* tickets({ count: 1 }), context(undefined, hostname));
    const { ticket } = decodeTicket(issued[0]);
    const state = yield* sealedState(KEY, issued[0]);
    expect(contains(ticket, new TextEncoder().encode("a.example"))).toBe(false);
    expect(contains(ticket, state.psk)).toBe(false);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("seals with the first key, and a rotated key set seals with the new one", () =>
  Effect.gen(function* () {
    const config = yield* tickets({ keys: [redacted(KEY.slice()), redacted(NEXT_KEY.slice())] });
    const ticket = decodeTicket((yield* issue(config, context()))[0]).ticket;
    expect(yield* openState(KEY, ticket)).toMatchObject({ version: 1 });
    expect(yield* Effect.flip(open(NEXT_KEY, ticket))).toMatchObject({
      _tag: "TicketNotOpened",
    });
    const rotated = yield* tickets({ keys: [redacted(NEXT_KEY.slice()), redacted(KEY.slice())] });
    const next = decodeTicket((yield* issue(rotated, context()))[0]).ticket;
    expect(yield* open(NEXT_KEY, next)).toHaveLength(next.length - 28);
    expect(yield* Effect.flip(open(KEY, next))).toMatchObject({ _tag: "TicketNotOpened" });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("copies the key bytes before the caller can change them", () =>
  Effect.gen(function* () {
    const key = KEY.slice();
    const config = yield* tickets({ keys: [redacted(key)] });
    key.fill(0);
    const issued = yield* issue(config, context());
    expect(yield* sealedState(KEY, issued[0])).toMatchObject({ version: 1 });
    expect(yield* Effect.flip(sealedState(key, issued[0]))).toMatchObject({
      _tag: "TicketNotOpened",
    });
  }).pipe(Effect.provide(tlsLayer)),
);

/** A server identity for one suite, and the client that answers it. */
const fixture = Effect.fnUntraced(function* (suite: CipherSuite) {
  const signing = yield* ed25519Credentials;
  const identity = yield* makeServerIdentity({
    cipherSuites: [suite],
    privateKey: signing.privateKey,
    certificateChain: signing.certificateChain,
    protocols: [h3],
  });
  return { identity, side: yield* makeClient(X25519) };
});

const flightEvent = (events: readonly ConnectionEvent[]): ServerFlightEvent => {
  const event = events[0];
  if (events.length !== 1 || event === undefined || event._tag !== "ServerFlight") {
    throw new TypeError("Expected one ServerFlight event.");
  }
  return event;
};

const initialEvent = (events: readonly ConnectionEvent[]): InitialEvent => {
  const event = events[0];
  if (events.length !== 1 || event === undefined || event._tag !== "Initial") {
    throw new TypeError("Expected one Initial event.");
  }
  return event;
};

const completeEvent = (events: readonly ConnectionEvent[]): CompleteEvent => {
  const event = events[0];
  if (events.length !== 1 || event === undefined || event._tag !== "Complete") {
    throw new TypeError("Expected one Complete event.");
  }
  return event;
};

const exchange = (connection: ServerConnection, message: Uint8Array) =>
  connection.read(message).pipe(Effect.andThen(connection.output));

/** What a case configures about the handshake it drives. */
interface Run {
  readonly suite?: CipherSuite;
  readonly retry?: boolean;
  readonly pskDheKe?: boolean;
  readonly tickets?: SessionTickets;
}

/** Runs one handshake to completion, with the tickets and PSK modes a case asks for. */
const drive = Effect.fnUntraced(function* ({
  suite = CipherSuite.Aes128GcmSha256,
  retry = false,
  pskDheKe: offered = true,
  tickets: config,
}: Run) {
  const { identity, side } = yield* fixture(suite);
  const connection = createServerConnection(
    identity,
    SERVER_PARAMETERS.slice(),
    config === undefined ? undefined : { tickets: config },
  );
  const extras = offered ? [pskDheKe()] : [];
  const shared = hello([X25519], [[X25519, side.key]], undefined, [suite], extras);
  const unshared = hello([X25519], [], undefined, [suite], extras);
  const first = retry ? unshared : shared;
  const opened = yield* exchange(connection, first);
  const retryEvent = retry ? initialEvent(opened) : undefined;
  const flight = flightEvent(retry ? yield* exchange(connection, shared) : opened);
  const before =
    retryEvent === undefined
      ? [first]
      : [messageHash(yield* digest(digestName(suite), first)), retryEvent.initial, shared];
  const proof = yield* clientProof(side, flight, before);
  yield* connection.read(proof.finished).pipe(Effect.provideService(Clock.Clock, FIXED_CLOCK));
  return {
    connection,
    complete: completeEvent(yield* connection.output),
    shared: proof.shared,
    transcript: Bytes.concat([...before, flight.initial, flight.handshake, proof.finished]),
  };
});

it.effect("issues nothing when the caller configures no tickets", () =>
  Effect.gen(function* () {
    const { complete } = yield* drive({});
    expect(complete.sessionTickets).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("issues nothing to a client that did not offer psk_dhe_ke (RFC 8446 §4.2.9)", () =>
  Effect.gen(function* () {
    const config = yield* tickets();
    for (const retry of [false, true]) {
      const { complete } = yield* drive({ pskDheKe: false, retry, tickets: config });
      expect(complete.sessionTickets, `retry: ${retry}`).toEqual([]);
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("issues nothing after a Finished that does not verify", () =>
  Effect.gen(function* () {
    const config = yield* tickets();
    const { identity, side } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice(), {
      tickets: config,
    });
    yield* exchange(
      connection,
      hello([X25519], [[X25519, side.key]], undefined, undefined, [pskDheKe()]),
    );
    const failure = yield* Effect.flip(connection.read(wrongFinished()));
    expect(failure).toMatchObject({ _tag: "TlsAlert", description: 51 });
    expect(yield* connection.output).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("drains the Complete event once", () =>
  Effect.gen(function* () {
    const config = yield* tickets();
    const { connection } = yield* drive({ tickets: config });
    expect(yield* connection.output).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

for (const suite of [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384]) {
  for (const retry of [false, true]) {
    const flow = retry ? "after a HelloRetryRequest" : "without a retry";
    it.effect(
      `issues tickets whose PSKs an independent derivation matches, ${flow}, suite ${suite}`,
      () =>
        Effect.gen(function* () {
          const config = yield* tickets({ count: 2 });
          const driven = yield* drive({ suite, retry, tickets: config });
          expect(driven.complete.sessionTickets).toHaveLength(2);
          const nonces = driven.complete.sessionTickets.map(
            (message) => decodeTicket(message).nonce,
          );
          expect(nonces).toEqual([Uint8Array.of(0), Uint8Array.of(1)]);
          const psks = yield* Effect.forEach(driven.complete.sessionTickets, (message) =>
            Effect.map(sealedState(KEY, message), (state) => {
              expect(state.suite).toBe(suite);
              expect(state.issuedAtMillis).toBe(NOW);
              expect(state.establishedAtMillis).toBe(NOW);
              expect(state.lifetimeSeconds).toBe(3600);
              expect(state.serverName).toHaveLength(0);
              return state.psk;
            }),
          );
          const expected = yield* Effect.forEach(nonces, (nonce) =>
            resumptionPsk(digestName(suite), driven.shared, driven.transcript, nonce),
          );
          expect(psks).toEqual(expected);
          expect(new Set(psks.map((psk) => [...psk].join())).size).toBe(2);
        }).pipe(Effect.provide(tlsLayer)),
    );
  }
}

/** An `Aead` whose seal always fails, so a read that issues tickets cannot finish. */
const failingSeal = Layer.effect(
  Aead.Aead,
  Aead.Aead.use((aead) =>
    Effect.succeed({
      ...aead,
      encrypt: () =>
        Effect.fail(
          new CryptoError.CryptoError({
            module: "Aead",
            method: "encrypt",
            reason: new CryptoError.Unsupported({ description: "no AES-256-GCM here" }),
          }),
        ),
    }),
  ),
);

it.effect("fails the read as internal_error when the seal fails, and reports no Complete", () =>
  Effect.gen(function* () {
    const config = yield* tickets();
    const { identity, side } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice(), {
      tickets: config,
    });
    const first = hello([X25519], [[X25519, side.key]], undefined, undefined, [pskDheKe()]);
    const flight = flightEvent(yield* exchange(connection, first));
    const finished = (yield* clientProof(side, flight, [first])).finished;
    const failure = yield* Effect.flip(connection.read(finished).pipe(Effect.provide(failingSeal)));
    expect(failure).toMatchObject({ _tag: "TlsAlert", description: 80 });
    expect(yield* connection.output).toEqual([]);
    expect(yield* Effect.flip(connection.read(finished))).toMatchObject({ description: 10 });
  }).pipe(Effect.provide(tlsLayer)),
);
