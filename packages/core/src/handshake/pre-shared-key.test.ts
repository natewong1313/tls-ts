import { it } from "@effect/vitest";
import { Arbitrary, Clock, Effect, Option, Redacted, Result } from "effect";
import { expect } from "vite-plus/test";
import {
  type InvalidSessionTickets,
  makeSessionTickets,
  type SessionTickets,
  tlsLayer,
} from "../index";
import { byteString, checkProperty, integer, pick } from "../testing/arbitraries";
import {
  binder,
  binderFor,
  earlySecret,
  encodeOfferedPsks,
  type HashName,
  resumptionPsk,
} from "../testing/psk-client";
import { decodeTicket } from "../testing/session-ticket";
import { CipherSuite } from "../wire/codes";
import type { Field } from "../wire/reader";
import { acceptPsk, type OfferedPsks, type PskRequest, readOfferedPsks } from "./pre-shared-key";
import { suiteFor, type SuiteSchedule } from "./schedule";
import {
  isTicketLength,
  type Resumption,
  ticketIssuer,
  type TicketContext,
} from "./session-ticket";

const hex = (bytes: string) =>
  Uint8Array.from(bytes.replaceAll(/\s/gu, "").match(/../gu) ?? [], (x) => Number.parseInt(x, 16));

/** The time every minted ticket here is issued at. */
const NOW = 1_700_000_000_000;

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

const AES128 = suiteFor(CipherSuite.Aes128GcmSha256);
const AES256 = suiteFor(CipherSuite.Aes256GcmSha384);

const hashOf = (suite: SuiteSchedule): HashName =>
  suite.code === CipherSuite.Aes256GcmSha384 ? "SHA-384" : "SHA-256";

/** The key that seals, and the key a rotation demoted. */
const KEY = Uint8Array.from({ length: 32 }, (_, index) => index);
const NEXT_KEY = new Uint8Array(32).fill(0xa5);

/** The resumption master secret every minted ticket here derives its PSK from. */
const MASTER_SECRET = new Uint8Array(32).fill(0x11);

/** The ClientHello prefix a binder covers, which these tests never build a message for. */
const TRUNCATED = Uint8Array.from({ length: 40 }, (_, index) => index);

/** A client Finished whose verify_data cannot match any transcript. */
const wrongFinished = () => Uint8Array.of(20, 0, 0, 32, ...new Uint8Array(32));

/** The ticket configuration a test uses, with one key unless it says otherwise. */
const config = (keys: readonly Uint8Array[] = [KEY]) =>
  makeSessionTickets({
    keys: keys.map((key) => Redacted.make(key.slice())),
    lifetimeSeconds: 3600,
    count: 1,
  });

/** A ticket context whose master secret is fixed, so minting needs no handshake. */
const context = (
  suite: SuiteSchedule = AES128,
  serverName: Option.Option<string> = Option.none(),
  protocol: Uint8Array = Uint8Array.of(1),
): TicketContext => ({
  suite,
  serverName,
  protocol,
  masterSecret: () => Effect.succeed(MASTER_SECRET),
  transcript: new Uint8Array(),
});

/** A ticket this server sealed, and the PSK its nonce gives a client that holds it. */
interface Minted {
  readonly ticket: Uint8Array;
  readonly psk: Uint8Array;
  readonly config: SessionTickets;
}

/** Issues one ticket, and derives the PSK its nonce gives a client that holds it. */
const mint = Effect.fnUntraced(function* ({
  suite = AES128,
  serverName = Option.none<string>(),
  now = NOW,
  protocol = Uint8Array.of(1),
  tickets = config(),
}: {
  readonly suite?: SuiteSchedule;
  readonly serverName?: Option.Option<string>;
  readonly now?: number;
  readonly protocol?: Uint8Array;
  readonly tickets?: Effect.Effect<SessionTickets, InvalidSessionTickets>;
} = {}) {
  const issued = yield* tickets;
  const messages = yield* ticketIssuer(
    issued,
    context(suite, serverName, protocol),
    Option.none(),
  )(wrongFinished()).pipe(Effect.provideService(Clock.Clock, clockAt(now)));
  const { ticket, nonce } = decodeTicket(messages[0]);
  return {
    ticket,
    psk: yield* resumptionPsk(hashOf(suite), MASTER_SECRET, nonce),
    config: issued,
  } satisfies Minted;
});

/** An offer of identities, each with the binder the client computes over `TRUNCATED`. */
const offer = Effect.fnUntraced(function* (
  identities: readonly { readonly identity: Uint8Array; readonly psk: Uint8Array }[],
  {
    hash = "SHA-256",
    before = new Uint8Array(),
  }: { readonly hash?: HashName; readonly before?: Uint8Array } = {},
) {
  const binders = yield* Effect.forEach(identities, ({ psk }) =>
    binderFor(hash, psk, before, TRUNCATED),
  );
  const psks: OfferedPsks = {
    identities: identities.map(({ identity }) => ({ identity, obfuscatedAge: 0 })),
    binders,
    bindersOffset: 0,
  };
  return { psks, truncated: TRUNCATED };
});

/** What accepting a PSK reads of the ClientHello, with the parts a case does not vary. */
const request = (
  psks: OfferedPsks,
  truncated: Uint8Array,
  overrides: Partial<PskRequest> = {},
): PskRequest => ({
  psk: Option.some({ psks, truncated }),
  suite: AES128,
  serverName: Option.none(),
  pskDheKe: true,
  ...overrides,
});

/** An identity of a length this server's seal could produce, which no key opens. */
const unknownIdentity = (seed: number) => new Uint8Array(100).fill(seed);

it.effect("matches the RFC 8448 section 4 early secret and binder for a resumption PSK", () =>
  Effect.gen(function* () {
    const psk = hex("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3");
    expect(yield* earlySecret("SHA-256", Option.none())).toEqual(
      hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"),
    );
    expect(yield* earlySecret("SHA-256", Option.some(psk))).toEqual(
      hex("9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c"),
    );
    const binderHash = hex("63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14");
    const expected = hex("3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d");
    expect(yield* binder("SHA-256", psk, binderHash)).toEqual(expected);
    const verify = yield* AES128.schedule.binderVerifier(psk, binderHash);
    expect(yield* verify(expected)).toBe(true);
    expect(yield* verify(expected.slice(0, 31))).toBe(false);
  }).pipe(Effect.provide(tlsLayer)),
);

/** A pre_shared_key extension content, read as the extension field it is. */
const field = (content: Uint8Array, offset = 0): Field => ({ bytes: content, offset });

it.effect("reads a generated offer, and names the offset its binders start at", () =>
  checkProperty(
    Arbitrary.all({
      identities: Arbitrary.array(
        Arbitrary.all({ identity: byteString(1, 64), age: integer(0, 0xffffffff) }),
        { minLength: 1, maxLength: 3 },
      ),
      binders: Arbitrary.array(byteString(32, 64), { minLength: 1, maxLength: 3 }),
      offset: pick([0, 4, 40]),
    }),
    ["one identity", "several identities", "one binder", "several binders"],
    ({ identities, binders, offset }, reached) =>
      Effect.sync(() => {
        const sized = identities.map((_, index) => binders[index] ?? new Uint8Array(32));
        reached(identities.length === 1 ? "one identity" : "several identities");
        reached(sized.length === 1 ? "one binder" : "several binders");
        const content = encodeOfferedPsks(
          identities.map(({ identity, age }) => [identity, age]),
          sized,
        );
        const identitiesLength = identities.reduce(
          (total, { identity }) => total + 2 + identity.length + 4,
          0,
        );
        expect(readOfferedPsks(field(content, offset))).toEqual(
          Result.succeed({
            identities: identities.map(({ identity, age }) => ({
              identity,
              obfuscatedAge: age,
            })),
            binders: sized,
            bindersOffset: offset + 2 + identitiesLength,
          }),
        );
      }),
  ),
);

/** The content of a valid offer of one 8-byte identity and one 32-byte binder. */
const validOffer = () =>
  encodeOfferedPsks([[new Uint8Array(8).fill(1), 0]], [new Uint8Array(32).fill(2)]);

/** Ways a pre_shared_key offer breaks its struct, and the alert each calls for (RFC 8446 §6.2). */
const MALFORMED = [
  "short identities",
  "short binders",
  "empty identity",
  "short binder",
  "long binder",
  "trailing bytes",
  "count mismatch",
] as const;

type Malformed = (typeof MALFORMED)[number];

/** The content of an offer that breaks `kind`, and the alert it must get. */
const brokenOffer = (kind: Malformed): readonly [Uint8Array, number] => {
  const valid = validOffer();
  const changed = (at: number, ...bytes: readonly number[]) => {
    const copy = valid.slice();
    copy.set(bytes, at);
    return copy;
  };
  const cases = {
    "short identities": [Uint8Array.of(0, 6, ...new Uint8Array(6)), 50],
    "short binders": [changed(16, 0, 32), 50],
    "empty identity": [changed(2, 0, 0), 50],
    "short binder": [changed(18, 31), 50],
    "long binder": [changed(18, 255), 50],
    "trailing bytes": [Uint8Array.of(...valid, 0), 50],
    "count mismatch": [
      encodeOfferedPsks(
        [
          [new Uint8Array(8).fill(1), 0],
          [new Uint8Array(8).fill(2), 0],
        ],
        [new Uint8Array(32).fill(2)],
      ),
      47,
    ],
  } satisfies Record<Malformed, readonly [Uint8Array, number]>;
  return cases[kind];
};

it.effect("rejects every way an offer breaks its struct with the alert RFC 8446 §6.2 names", () =>
  checkProperty(pick(MALFORMED), MALFORMED, (kind, reached) =>
    Effect.sync(() => {
      reached(kind);
      const [content, description] = brokenOffer(kind);
      expect(readOfferedPsks(field(content))).toMatchObject({
        _tag: "Failure",
        failure: { _tag: "TlsAlert", description },
      });
    }),
  ),
);

it("rejects every truncated prefix of a valid offer", () => {
  const content = encodeOfferedPsks(
    [
      [new Uint8Array(8).fill(1), 0],
      [new Uint8Array(4).fill(2), 7],
    ],
    [new Uint8Array(32).fill(3), new Uint8Array(48).fill(4)],
  );
  for (let length = 0; length < content.length; length++) {
    expect(readOfferedPsks(field(content.subarray(0, length))), `length ${length}`).toMatchObject({
      _tag: "Failure",
      failure: { _tag: "TlsAlert", description: 50 },
    });
  }
  expect(Result.isSuccess(readOfferedPsks(field(content)))).toBe(true);
});

it("accepts an identity of one byte and a binder at each end of its range", () => {
  for (const length of [32, 255]) {
    const content = encodeOfferedPsks(
      [[Uint8Array.of(9), 0xffffffff]],
      [new Uint8Array(length).fill(7)],
    );
    expect(readOfferedPsks(field(content))).toMatchObject({
      _tag: "Success",
      success: { identities: [{ identity: Uint8Array.of(9), obfuscatedAge: 0xffffffff }] },
    });
  }
});

it.effect("resumes a ticket this server sealed", () =>
  Effect.gen(function* () {
    const { ticket, psk, config: tickets } = yield* mint();
    const { psks, truncated } = yield* offer([{ identity: ticket, psk }]);
    const resumed = yield* acceptPsk(
      Option.some(tickets),
      request(psks, truncated),
      new Uint8Array(),
    );
    expect(resumed).toMatchObject(
      Option.some({ psk, selectedIdentity: 0, establishedAtMillis: NOW }),
    );
    const value = Option.getOrThrow(resumed);
    expect(value.issuedAtMillis).toBe(NOW);
    expect(value.obfuscatedAge).toBe(0);
    expect(value.binder).toEqual(psks.binders[0]);
    expect(value.earlyData).toEqual(Option.none());
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("resumes nothing without a ticket configuration, an offer, or psk_dhe_ke", () =>
  Effect.gen(function* () {
    const { ticket, psk, config: tickets } = yield* mint();
    const { psks, truncated } = yield* offer([{ identity: ticket, psk }]);
    const cases: readonly (readonly [string, Option.Option<SessionTickets>, PskRequest])[] = [
      ["no tickets", Option.none(), request(psks, truncated)],
      ["psk_ke only", Option.some(tickets), request(psks, truncated, { pskDheKe: false })],
      ["no offer", Option.some(tickets), request(psks, truncated, { psk: Option.none() })],
    ];
    for (const [name, configured, ask] of cases) {
      expect(yield* acceptPsk(configured, ask, new Uint8Array()), name).toEqual(Option.none());
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("selects the second identity when the first is not this server's", () =>
  Effect.gen(function* () {
    const { ticket, psk, config: tickets } = yield* mint();
    const { psks, truncated } = yield* offer([
      { identity: unknownIdentity(1), psk: new Uint8Array(32).fill(1) },
      { identity: ticket, psk },
    ]);
    expect(
      yield* acceptPsk(Option.some(tickets), request(psks, truncated), new Uint8Array()),
    ).toMatchObject(Option.some({ psk, selectedIdentity: 1, establishedAtMillis: NOW }));
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("tries at most eight identities, so a long list cannot spend unbounded work", () =>
  Effect.gen(function* () {
    const { ticket, psk, config: tickets } = yield* mint();
    const unknown = Array.from({ length: 8 }, (_, index) => ({
      identity: unknownIdentity(index + 1),
      psk: new Uint8Array(32).fill(index + 1),
    }));
    const late = yield* offer([...unknown, { identity: ticket, psk }]);
    expect(
      yield* acceptPsk(Option.some(tickets), request(late.psks, late.truncated), new Uint8Array()),
    ).toEqual(Option.none());
    const early = yield* offer([...unknown.slice(0, 7), { identity: ticket, psk }]);
    expect(
      yield* acceptPsk(
        Option.some(tickets),
        request(early.psks, early.truncated),
        new Uint8Array(),
      ),
    ).toMatchObject(Option.some({ psk, selectedIdentity: 7, establishedAtMillis: NOW }));
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("ignores a ticket this handshake cannot use, and falls back rather than failing", () =>
  Effect.gen(function* () {
    const sha384 = yield* mint({ suite: AES256 });
    const named = yield* mint({ serverName: Option.some("a.example") });
    const unnamed = yield* mint();
    const tampered = yield* mint();
    const corrupted = tampered.ticket.slice();
    corrupted[corrupted.length - 1] ^= 1;

    const accepted = Effect.fnUntraced(function* (
      minted: Minted,
      overrides: Partial<PskRequest>,
      identity = minted.ticket,
    ) {
      const { psks, truncated } = yield* offer([{ identity, psk: minted.psk }]);
      return yield* acceptPsk(
        Option.some(minted.config),
        request(psks, truncated, overrides),
        new Uint8Array(),
      );
    });

    const unknown = yield* offer([{ identity: unknownIdentity(1), psk: new Uint8Array(32) }]);
    const cases: readonly (readonly [string, Option.Option<Resumption>])[] = [
      [
        "an unknown ticket",
        yield* acceptPsk(
          Option.some(yield* config()),
          request(unknown.psks, unknown.truncated),
          new Uint8Array(),
        ),
      ],
      ["a ticket for another suite", yield* accepted(sha384, {})],
      [
        "a ticket for another hostname",
        yield* accepted(named, { serverName: Option.some("b.example") }),
      ],
      ["a named ticket for an unnamed configuration", yield* accepted(named, {})],
      [
        "an unnamed ticket for a named configuration",
        yield* accepted(unnamed, { serverName: Option.some("a.example") }),
      ],
      ["a changed ticket", yield* accepted(tampered, {}, corrupted)],
    ];
    for (const [name, result] of cases) expect(result, name).toEqual(Option.none());
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("accepts a matching hostname at the longest state the seal writes", () =>
  Effect.gen(function* () {
    const longestName = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`;
    const named = yield* mint({ suite: AES256, serverName: Option.some(longestName) });
    const namedOffer = yield* offer([{ identity: named.ticket, psk: named.psk }], {
      hash: "SHA-384",
    });
    expect(
      yield* acceptPsk(
        Option.some(named.config),
        request(namedOffer.psks, namedOffer.truncated, {
          suite: AES256,
          serverName: Option.some(longestName),
        }),
        new Uint8Array(),
      ),
    ).toMatchObject({ _tag: "Some" });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("accepts a ticket a rotation demoted, and not one under a retired key", () =>
  Effect.gen(function* () {
    const minted = yield* mint();
    const mintedOffer = yield* offer([{ identity: minted.ticket, psk: minted.psk }]);
    expect(
      yield* acceptPsk(
        Option.some(yield* config([NEXT_KEY, KEY])),
        request(mintedOffer.psks, mintedOffer.truncated),
        new Uint8Array(),
      ),
    ).toMatchObject({ _tag: "Some" });
    expect(
      yield* acceptPsk(
        Option.some(yield* config([NEXT_KEY])),
        request(mintedOffer.psks, mintedOffer.truncated),
        new Uint8Array(),
      ),
    ).toEqual(Option.none());
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("expires a ticket once the clock passes its lifetime, and not before", () =>
  Effect.gen(function* () {
    const lifetimeMillis = 3600 * 1000;
    for (const [name, now, resumes] of [
      ["a second before", NOW + lifetimeMillis - 1, true],
      ["exactly at the lifetime", NOW + lifetimeMillis, true],
      ["a millisecond after", NOW + lifetimeMillis + 1, false],
      ["an issue time in the future", NOW - 1000, true],
    ] as const) {
      const { ticket, psk, config: tickets } = yield* mint();
      const { psks, truncated } = yield* offer([{ identity: ticket, psk }]);
      const accepted = yield* acceptPsk(
        Option.some(tickets),
        request(psks, truncated),
        new Uint8Array(),
      ).pipe(Effect.provideService(Clock.Clock, clockAt(now)));
      expect(accepted, name).toMatchObject(
        resumes
          ? Option.some({ psk, selectedIdentity: 0, establishedAtMillis: NOW })
          : Option.none(),
      );
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("ends the handshake when the selected binder does not verify", () =>
  Effect.gen(function* () {
    const { ticket, psk, config: tickets } = yield* mint();
    const { psks, truncated } = yield* offer([{ identity: ticket, psk }]);
    const changed = psks.binders[0].slice();
    changed[0] ^= 1;
    const cases: readonly (readonly [string, OfferedPsks, Uint8Array])[] = [
      ["a changed binder", { ...psks, binders: [changed] }, new Uint8Array()],
      [
        "a binder of the wrong length",
        { ...psks, binders: [changed.slice(0, 31)] },
        new Uint8Array(),
      ],
      ["a transcript the binder does not cover", psks, Uint8Array.of(1, 2, 3)],
    ];
    for (const [name, broken, before] of cases) {
      expect(
        yield* Effect.flip(acceptPsk(Option.some(tickets), request(broken, truncated), before)),
        name,
      ).toMatchObject({ _tag: "TlsAlert", description: 51 });
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("accepts a binder computed over the retry transcript it covers", () =>
  Effect.gen(function* () {
    const { ticket, psk, config: tickets } = yield* mint();
    const before = Uint8Array.from({ length: 36 }, (_, index) => index);
    const { psks, truncated } = yield* offer([{ identity: ticket, psk }], { before });
    expect(yield* acceptPsk(Option.some(tickets), request(psks, truncated), before)).toMatchObject({
      _tag: "Some",
    });
    expect(
      yield* Effect.flip(
        acceptPsk(Option.some(tickets), request(psks, truncated), new Uint8Array()),
      ),
    ).toMatchObject({ _tag: "TlsAlert", description: 51 });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("writes tickets at exactly the lengths the seal accepts, and nothing outside them", () =>
  Effect.gen(function* () {
    const longestName = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`;
    const smallest = yield* mint();
    const largest = yield* mint({
      suite: AES256,
      serverName: Option.some(longestName),
      protocol: new Uint8Array(255).fill(7),
      tickets: makeSessionTickets({
        keys: [Redacted.make(KEY.slice())],
        lifetimeSeconds: 3600,
        count: 1,
        earlyData: {
          context: new Uint8Array(1024),
          approve: () => Effect.succeed(true),
          claim: () => Effect.succeed(true),
        },
      }),
    });
    expect(isTicketLength(smallest.ticket.length)).toBe(true);
    expect(isTicketLength(smallest.ticket.length - 1)).toBe(false);
    expect(isTicketLength(largest.ticket.length)).toBe(true);
    expect(isTicketLength(largest.ticket.length + 1)).toBe(false);
  }).pipe(Effect.provide(tlsLayer)),
);
