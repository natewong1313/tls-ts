import { it } from "@effect/vitest";
import { Arbitrary, Effect, Option, Result } from "effect";
import { expect } from "vite-plus/test";
import { byteString, checkProperty, integer, pick } from "../testing/arbitraries";
import { CipherSuite, NamedGroup } from "../wire/codes";
import { parseSecondHello } from "./hello-retry";
import { NAMED_GROUPS, type SupportedGroup } from "./named-group";
import { parseOpening, type RetryFields, type ServerPreferences } from "./negotiation";
import {
  clientHello,
  type ClientHelloFields,
  encode,
  type Extension,
  h3,
  type KeyShare,
  list,
  serverName,
  standard,
} from "../testing/client-hello";
import type { PskOffer } from "./pre-shared-key";
import { suiteFor } from "./schedule";

const X25519 = 29;
const P256 = 23;
/** A group the identity below does not name. */
const P384 = 24;

const group = (id: number): SupportedGroup =>
  Option.getOrThrow(Option.fromUndefinedOr(NAMED_GROUPS.find((candidate) => candidate.id === id)));

const x25519 = group(X25519);

const identity = {
  protocols: [h3],
  cipherSuites: [CipherSuite.Aes128GcmSha256],
  namedGroups: [NamedGroup.X25519, NamedGroup.SecP256r1],
  credentials: [{ signatureScheme: 0x807 }],
  hosts: Option.none(),
};

/** Only the second credential matches the client's signature schemes. */
const mixedIdentity = {
  protocols: [h3],
  cipherSuites: [CipherSuite.Aes128GcmSha256],
  namedGroups: [NamedGroup.X25519, NamedGroup.SecP256r1],
  credentials: [{ signatureScheme: 0x805 }, { signatureScheme: 0x403 }],
  hosts: Option.none(),
} satisfies ServerPreferences;

/** A key share of the shape its group's encoding requires (RFC 8446 §4.2.8.2). */
const shareKey = (id: number) =>
  id === X25519
    ? new Uint8Array(32).fill(7)
    : id === P256
      ? Uint8Array.of(4, ...new Uint8Array(64))
      : Uint8Array.of(4, ...new Uint8Array(96));

/** Key shares for the groups named, in that order. */
const sharesOf = (...ids: readonly number[]): KeyShare[] => ids.map((id) => [id, shareKey(id)]);

/** A 32-bit big-endian integer, as an obfuscated ticket age is written (RFC 8446 §4.2.11.1). */
const u32 = (value: number) => [
  value >>> 24,
  (value >>> 16) & 255,
  (value >>> 8) & 255,
  value & 255,
];

/** An extension as the encoder writes it: its type and its content. */
const extension = (id: number, data: readonly number[] = []): Extension => [id, [...data]];

/** A pre_shared_key offer: each identity with its ticket age, then the binders (RFC 8446 §4.2.11). */
const psk = (
  tickets: readonly (readonly [number, number])[],
  binders: readonly number[],
): Extension => [
  41,
  [
    ...list(tickets.flatMap(([id, age]) => [...list([id, id]), ...u32(age)])),
    ...list(binders.flatMap((seed) => [32, ...new Uint8Array(32).fill(seed)])),
  ],
];

const PSK_MODES: Extension = [45, [1, 1]];

const EARLY_DATA: Extension = [42, []];

const padding = (bytes: readonly number[]): Extension => [21, [...bytes]];

/** Every field of a ClientHello that a HelloRetryRequest leaves alone. */
const base = {
  legacyVersion: [3, 3],
  random: new Uint8Array(32),
  session: new Uint8Array(0),
  suites: [0x1301],
  compression: [0],
  groups: [X25519, P256],
  shares: [],
  protocols: [h3],
  params: Uint8Array.of(7),
  omit: [],
  extra: [],
} satisfies ClientHelloFields;

/** Writes a ClientHello from `base`, with the fields the caller changes. */
const hello = (fields: Partial<ClientHelloFields>) => clientHello({ ...base, ...fields });

/** The opening of a first ClientHello that shares no key the server can use. */
const retryOpeningFor = (first: Uint8Array, preferences: ServerPreferences): RetryFields => {
  const opening = Result.getOrThrow(parseOpening(first, preferences));
  if (opening._tag !== "Retry") throw new Error("The first ClientHello must need a retry.");
  return opening;
};

const retryOpening = (first: Uint8Array) => retryOpeningFor(first, identity);

/** The fields a retried ClientHello that shares `key` for X25519 must produce. */
const readyFields = (key: Uint8Array, pskDheKe: boolean, psk = Option.none<PskOffer>()) =>
  Result.succeed({
    share: { group: x25519, key },
    suite: suiteFor(CipherSuite.Aes128GcmSha256),
    protocol: h3,
    transportParameters: Uint8Array.of(7),
    credential: Result.succeed(0),
    serverName: Option.none(),
    pskDheKe,
    psk,
    earlyData: false,
  });

/** The offer a retried ClientHello that keeps the identity `psk` wrote must produce. */
const keptOffer = (message: Uint8Array, age: number): PskOffer => {
  const bindersOffset = message.length - (2 + 33);
  return {
    psks: {
      identities: [{ identity: Uint8Array.of(9, 9), obfuscatedAge: age }],
      binders: [new Uint8Array(32).fill(3)],
      bindersOffset,
    },
    truncated: message.subarray(0, bindersOffset),
  };
};

/** Group lists a client may offer, from one with no group the server supports to both of them. */
const GROUP_LISTS: readonly (readonly number[])[] = [
  [P384],
  [P384, P256],
  [X25519],
  [P256],
  [X25519, P256],
  [P256, X25519],
  [P384, X25519],
  [X25519, P384, P256],
];

it.effect("retries for a group both endpoints support, and fails when they share none", () =>
  checkProperty(
    Arbitrary.all({ groups: pick(GROUP_LISTS), mask: integer(0, 7) }),
    ["ready", "retry", "no-group"],
    ({ groups, mask }, reached) =>
      Effect.sync(() => {
        const shared = groups.filter((_, index) => (mask & (1 << index)) !== 0);
        const usable = shared.filter((id) => id === X25519 || id === P256);
        const mutual = groups.filter((id) => id === X25519 || id === P256);
        const result = parseOpening(hello({ groups, shares: sharesOf(...shared) }), identity);
        if (usable.length > 0) {
          reached("ready");
          const selected = usable.includes(X25519) ? X25519 : P256;
          expect(result).toEqual(
            Result.succeed({
              _tag: "Ready",
              share: { group: group(selected), key: shareKey(selected) },
              protocol: h3,
              transportParameters: Uint8Array.of(7),
              suite: suiteFor(CipherSuite.Aes128GcmSha256),
              credential: Result.succeed(0),
              serverName: Option.none(),
              pskDheKe: false,
              psk: Option.none(),
              earlyData: false,
            }),
          );
        } else if (mutual.length > 0) {
          reached("retry");
          const requested = mutual.includes(X25519) ? X25519 : P256;
          expect(result).toMatchObject({
            _tag: "Success",
            success: {
              _tag: "Retry",
              group: group(requested),
              transportParameters: Uint8Array.of(7),
              hello: {
                legacyVersion: 0x0303,
                sessionId: new Uint8Array(0),
                compression: Uint8Array.of(0),
              },
            },
          });
        } else {
          reached("no-group");
          expect(result).toMatchObject({
            _tag: "Failure",
            failure: { _tag: "TlsAlert", description: 40 },
          });
        }
      }),
  ),
);

/** The PSK extensions of a first ClientHello, which a retried one may narrow. */
const offeredPsk: readonly Extension[] = [
  PSK_MODES,
  psk(
    [
      [7, 0],
      [9, 0],
    ],
    [1, 2],
  ),
];

/** The PSK extensions of a retried ClientHello: the second identity kept, with a fresh age and binder. */
const keptPsk = (age: number): readonly Extension[] => [PSK_MODES, psk([[9, age]], [3])];

const PADDINGS: readonly (readonly number[])[] = [[], [0], [0, 0], [0, 0, 0, 0, 0]];

/** How a retried ClientHello may treat the PSK offer it made first (RFC 8446 §4.1.2). */
const PSK_CHANGES = ["none", "narrowed", "dropped"] as const;

type PskChange = (typeof PSK_CHANGES)[number];

/** The PSK extensions one ClientHello adds: the first offer, the narrowed one, or none. */
const pskExtras = (change: PskChange, age: number, retried: boolean): readonly Extension[] => {
  if (change === "none") return [];
  if (change === "narrowed") return retried ? keptPsk(age) : offeredPsk;
  return retried ? [PSK_MODES] : offeredPsk;
};

it.effect("accepts a retried ClientHello that changes only what RFC 8446 §4.1.2 allows", () =>
  checkProperty(
    Arbitrary.all({
      key: byteString(32, 32),
      padding: pick(PADDINGS),
      paddingSecond: pick(PADDINGS),
      early: pick([true, false]),
      psk: pick(PSK_CHANGES),
      age: integer(0, 65535),
    }),
    PSK_CHANGES,
    ({ key, padding: firstPadding, paddingSecond, early, psk: change, age }, reached) =>
      Effect.sync(() => {
        reached(change);
        const first = hello({
          extra: [
            ...(early ? [EARLY_DATA] : []),
            padding(firstPadding),
            ...pskExtras(change, age, false),
          ],
        });
        const second = hello({
          shares: [[X25519, key]],
          extra: [padding(paddingSecond), ...pskExtras(change, age, true)],
        });
        const expectedPsk =
          change === "narrowed" ? Option.some(keptOffer(second, age)) : Option.none<PskOffer>();
        expect(parseSecondHello(retryOpening(first), second, identity)).toEqual(
          readyFields(key, change !== "none", expectedPsk),
        );
      }),
  ),
);

it("keeps the credential chosen from the first ClientHello", () => {
  const opening = retryOpeningFor(hello({}), mixedIdentity);
  const second = hello({ shares: sharesOf(X25519) });
  expect(parseSecondHello(opening, second, mixedIdentity)).toEqual(
    Result.succeed({
      share: { group: x25519, key: shareKey(X25519) },
      protocol: h3,
      transportParameters: Uint8Array.of(7),
      suite: suiteFor(CipherSuite.Aes128GcmSha256),
      credential: Result.succeed(1),
      serverName: Option.none(),
      pskDheKe: false,
      psk: Option.none(),
      earlyData: false,
    }),
  );
});

it("allows a retried ClientHello to add or remove padding (RFC 8446 §4.1.2)", () => {
  const padded = hello({ extra: [padding([0, 0])] });
  const plain = hello({});
  const shared = hello({ shares: sharesOf(X25519) });
  const retried = hello({ shares: sharesOf(X25519), extra: [padding([0])] });
  expect(parseSecondHello(retryOpening(padded), shared, identity)).toEqual(
    readyFields(shareKey(X25519), false),
  );
  expect(parseSecondHello(retryOpening(plain), retried, identity)).toEqual(
    readyFields(shareKey(X25519), false),
  );
});

/** How a retried ClientHello fails, and what the caller sees. */
type Failure =
  | { readonly _tag: "TlsAlert"; readonly description: number }
  | { readonly _tag: "QuicProtocolViolation" };

const alert = (description: number): Failure => ({ _tag: "TlsAlert", description });

const quicViolation: Failure = { _tag: "QuicProtocolViolation" };

interface Mutation {
  readonly second: Uint8Array;
  readonly failure: Failure;
}

/** A ClientHello that leaves the server no share to use, so it asks for X25519. */
const firstHello = hello({});

/** A first ClientHello that also offers two PSKs, which a retried one may narrow. */
const pskFirstHello = hello({ extra: offeredPsk });

const MUTATIONS = {
  "legacy version": {
    second: hello({ shares: sharesOf(X25519), legacyVersion: [3, 1] }),
    failure: alert(70),
  },
  random: {
    second: hello({ shares: sharesOf(X25519), random: new Uint8Array(32).fill(1) }),
    failure: alert(47),
  },
  "session id": {
    second: hello({ shares: sharesOf(X25519), session: Uint8Array.of(1) }),
    failure: quicViolation,
  },
  "cipher suites": {
    second: hello({ shares: sharesOf(X25519), suites: [0x1301, 0x1302] }),
    failure: alert(47),
  },
  compression: {
    second: hello({ shares: sharesOf(X25519), compression: [1] }),
    failure: alert(47),
  },
  "transport parameters": {
    second: hello({ shares: sharesOf(X25519), params: Uint8Array.of(8) }),
    failure: alert(47),
  },
  "alpn removed": { second: hello({ shares: sharesOf(X25519), omit: [16] }), failure: alert(120) },
  "transport parameters removed": {
    second: hello({ shares: sharesOf(X25519), omit: [57] }),
    failure: alert(109),
  },
  "signature algorithms removed": {
    second: hello({ shares: sharesOf(X25519), omit: [13] }),
    failure: alert(109),
  },
  "supported groups removed": {
    second: hello({ shares: sharesOf(X25519), omit: [10] }),
    failure: alert(109),
  },
  "supported versions removed": {
    second: hello({ shares: sharesOf(X25519), omit: [43] }),
    failure: alert(70),
  },
  "extension added": {
    second: hello({ shares: sharesOf(X25519), extra: [extension(0x0a0a)] }),
    failure: alert(47),
  },
  "cookie added": {
    second: hello({ shares: sharesOf(X25519), extra: [extension(44)] }),
    failure: alert(47),
  },
  "early data added": {
    second: hello({ shares: sharesOf(X25519), extra: [EARLY_DATA] }),
    failure: alert(47),
  },
  "psk added": {
    second: hello({ shares: sharesOf(X25519), extra: [PSK_MODES, psk([[7, 0]], [1])] }),
    failure: alert(47),
  },
  "two shares": { second: hello({ shares: sharesOf(X25519, P256) }), failure: alert(47) },
  "wrong group": { second: hello({ shares: sharesOf(P256) }), failure: alert(47) },
  "no share": { second: hello({}), failure: alert(47) },
  "malformed share": {
    second: hello({ shares: [[X25519, new Uint8Array(31)]] }),
    failure: alert(47),
  },
  "key share removed": {
    second: hello({ shares: sharesOf(X25519), omit: [51] }),
    failure: alert(109),
  },
} satisfies Record<string, Mutation>;

const PSK_MUTATIONS = {
  "psk identity changed": {
    second: hello({ shares: sharesOf(X25519), extra: [PSK_MODES, psk([[8, 0]], [1])] }),
    failure: alert(47),
  },
  "psk identity added": {
    second: hello({
      shares: sharesOf(X25519),
      extra: [
        PSK_MODES,
        psk(
          [
            [7, 0],
            [9, 0],
            [8, 0],
          ],
          [1, 2, 3],
        ),
      ],
    }),
    failure: alert(47),
  },
  "psk identities reordered": {
    second: hello({
      shares: sharesOf(X25519),
      extra: [
        PSK_MODES,
        psk(
          [
            [9, 0],
            [7, 0],
          ],
          [1, 2],
        ),
      ],
    }),
    failure: alert(47),
  },
  "psk exchange modes removed": {
    second: hello({ shares: sharesOf(X25519), extra: [] }),
    failure: alert(47),
  },
  "psk malformed": {
    second: hello({
      shares: sharesOf(X25519),
      extra: [PSK_MODES, extension(41, [0, 6, ...new Uint8Array(6)])],
    }),
    failure: alert(50),
  },
} satisfies Record<string, Mutation>;

/** Expects every mutation of `first` to fail the way it says. */
const rejectsEach = (first: Uint8Array, mutations: Record<string, Mutation>) => {
  const opening = retryOpening(first);
  for (const [name, { second, failure }] of Object.entries(mutations)) {
    expect(parseSecondHello(opening, second, identity), name).toMatchObject({
      _tag: "Failure",
      failure,
    });
  }
};

it("rejects a retried ClientHello that changes anything else (RFC 8446 §4.1.2)", () => {
  rejectsEach(firstHello, MUTATIONS);
  rejectsEach(pskFirstHello, PSK_MUTATIONS);
});

it("rejects the same extensions in another order (RFC 8446 §4.1.2)", () => {
  const first = encode(standard().set(51, list([])));
  const second = encode(new Map([...standard()].reverse()));
  expect(parseSecondHello(retryOpening(first), second, identity)).toMatchObject({
    _tag: "Failure",
    failure: alert(47),
  });
});

it("keeps the suite the first ClientHello selected (RFC 8446 §4.1.2)", () => {
  const suites = [
    CipherSuite.Aes128GcmSha256,
    CipherSuite.Aes256GcmSha384,
    CipherSuite.ChaCha20Poly1305Sha256,
  ];
  for (const selected of [CipherSuite.Aes256GcmSha384, CipherSuite.ChaCha20Poly1305Sha256]) {
    const preferences = { ...identity, cipherSuites: [selected] } satisfies ServerPreferences;
    const first = retryOpeningFor(hello({ suites }), preferences);
    expect(first.suite).toEqual(suiteFor(selected));
    const second = hello({ shares: sharesOf(X25519), suites });
    const ready = Result.getOrThrow(parseSecondHello(first, second, preferences));
    expect(ready.suite).toEqual(suiteFor(selected));
    expect(ready.share).toEqual({ group: x25519, key: shareKey(X25519) });
  }
});

it("rejects switching between configured names after a retry", () => {
  const preferences = {
    ...identity,
    hosts: Option.some(
      new Map([
        ["a.test", [0]],
        ["b.test", [0]],
      ]),
    ),
  };
  const first = retryOpeningFor(hello({ extra: [serverName("a.test")] }), preferences);
  const second = hello({ extra: [serverName("b.test")], shares: sharesOf(X25519) });
  expect(parseSecondHello(first, second, preferences)).toMatchObject({ failure: alert(47) });
});
