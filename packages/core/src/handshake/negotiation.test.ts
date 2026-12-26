import { it } from "@effect/vitest";
import { Arbitrary, Effect, Option, Result } from "effect";
import { expect } from "vite-plus/test";
import { byteString, checkProperty, integer, pick } from "../testing/arbitraries";
import { parseOpening } from "./negotiation";
import { NAMED_GROUPS } from "./named-group";
import { CipherSuite, NamedGroup } from "../wire/codes";
import { encode, fields, h2, h3, list, standard, word } from "../testing/client-hello";
import { sha256Schedule, suiteFor } from "./schedule";

const preferences = (
  signatureSchemes: readonly number[],
  cipherSuites: readonly CipherSuite[] = [CipherSuite.Aes128GcmSha256],
) => ({
  protocols: [h3],
  cipherSuites,
  namedGroups: [NamedGroup.X25519, NamedGroup.SecP256r1],
  credentials: signatureSchemes.map((signatureScheme) => ({ signatureScheme })),
  hosts: Option.none(),
});

const AES128 = suiteFor(CipherSuite.Aes128GcmSha256);
const AES256 = suiteFor(CipherSuite.Aes256GcmSha384);
const CHACHA = suiteFor(CipherSuite.ChaCha20Poly1305Sha256);

/** A ClientHello with the standard extensions that offers the cipher suites a case names. */
const offering = (suites: readonly CipherSuite[]) => encode(standard(), new Uint8Array(), suites);

/** The suite a configuration selects from a ClientHello's offer, or the alert it fails with. */
const selected = (cipherSuites: readonly CipherSuite[], offered: readonly CipherSuite[]) => {
  const parsed = parseOpening(offering(offered), preferences([0x807], cipherSuites));
  return Result.isSuccess(parsed) ? parsed.success.suite : parsed.failure;
};

const parse = (input: Uint8Array) => parseOpening(input, preferences([0x807]));
const rejects = (input: Uint8Array, description: number, name?: string) =>
  expect(parse(input), name).toMatchObject({
    _tag: "Failure",
    failure: { _tag: "TlsAlert", description },
  });

/** GREASE extension types, which a server must ignore (RFC 8446 §4.1.2). */
const UNRECOGNIZED_EXTENSIONS = [0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0xaaaa, 0xfafa] as const;

const standardResult = (pskDheKe = false, earlyData = false) =>
  Result.succeed({
    _tag: "Ready",
    share: {
      group: NAMED_GROUPS.find(({ id }) => id === 29),
      key: Uint8Array.of(9, ...new Uint8Array(31)),
    },
    suite: AES128,
    protocol: h3,
    transportParameters: Uint8Array.of(7),
    credential: Result.succeed(0),
    serverName: Option.none(),
    pskDheKe,
    psk: Option.none(),
    earlyData,
  });

const extension = (id: number, data: number[]): [number, number[]] => [id, data];

const shareKey = (group: 23 | 29) =>
  group === 29 ? new Uint8Array(32).fill(7) : Uint8Array.of(4, ...new Uint8Array(64));

const keyShareResult = (group: 23 | 29) =>
  Result.succeed({
    _tag: "Ready",
    share: { group: NAMED_GROUPS.find(({ id }) => id === group), key: shareKey(group) },
    suite: AES128,
    protocol: h3,
    transportParameters: Uint8Array.of(7),
    credential: Result.succeed(0),
    serverName: Option.none(),
    pskDheKe: false,
    psk: Option.none(),
    earlyData: false,
  });

const pskExtension = (identity: Uint8Array, age: Uint8Array, binder: Uint8Array) => [
  ...list([...list([...identity]), ...age]),
  ...list([binder.length, ...binder]),
];

const duplicate = (id: number, separated: boolean): [number, number[]][] => {
  const base = [...standard()].filter(([type]) => type !== id);
  const first = extension(id, []);
  return separated
    ? [first, base[0], extension(id, []), ...base.slice(1)]
    : [first, extension(id, []), ...base];
};

const offer = (groups: readonly number[], shares: readonly (23 | 29)[]) =>
  encode(
    standard()
      .set(10, list(groups.flatMap((group) => word(group))))
      .set(51, list(shares.flatMap((group) => [...word(group), ...list([...shareKey(group)])]))),
  );

it.effect("preserves arbitrary ALPN bytes and transport parameters across unknown extensions", () =>
  checkProperty(
    Arbitrary.all({
      protocol: byteString(1, 255),
      params: byteString(0, 512),
      group: pick([23, 29]),
      unknown: byteString(0, 100),
    }),
    ["P256", "X25519"],
    ({ protocol, params, group, unknown }, reached) =>
      Effect.sync(() => {
        reached(group === 23 ? "P256" : "X25519");
        const key = new Uint8Array(group === 23 ? 65 : 32).fill(4);
        const input = fields(group, key, params, protocol);
        input.set(0xaaaa, [...unknown]);
        const result = parseOpening(encode(input), {
          protocols: [protocol, h2],
          cipherSuites: [CipherSuite.Aes128GcmSha256],
          namedGroups: [NamedGroup.X25519, NamedGroup.SecP256r1],
          credentials: [{ signatureScheme: 0x403 }],
          hosts: Option.none(),
        });
        expect(result).toEqual(
          Result.succeed({
            _tag: "Ready",
            protocol,
            transportParameters: params,
            share: { group: NAMED_GROUPS.find(({ id }) => id === group), key },
            suite: AES128,
            credential: Result.succeed(0),
            serverName: Option.none(),
            pskDheKe: false,
            psk: Option.none(),
            earlyData: false,
          }),
        );
      }),
  ),
);

it.effect("rejects truncated, duplicated and inconsistent nested extensions", () =>
  checkProperty(
    Arbitrary.all({ id: pick([43, 10, 51, 13, 16]), mode: pick(["short", "duplicate", "long"]) }),
    ["short", "duplicate", "long"],
    ({ id, mode }, reached) =>
      Effect.sync(() => {
        const input = standard();
        const bytes = input.get(id) ?? [];
        reached(mode);
        if (mode === "duplicate") rejects(encode([...input, [id, bytes]]), 47);
        else {
          bytes[id === 43 ? 0 : 1] += mode === "long" ? 1 : -1;
          rejects(encode(input), 50);
        }
      }),
  ),
);

it("rejects every truncated prefix and trailing data", () => {
  const input = encode(standard());
  for (let n = 0; n < input.length; n++) rejects(input.slice(0, n), 50);
  rejects(Uint8Array.of(...input, 0), 50);
  for (let type = 0; type < 256; type++) {
    if (type === 1) continue;
    input[0] = type;
    rejects(input, 10);
  }
});

it("distinguishes missing extensions, incompatible offers and invalid parameters", () => {
  for (const id of standard().keys()) {
    const input = standard();
    input.delete(id);
    rejects(encode(input), id === 16 ? 120 : id === 43 ? 70 : 109);
  }
  const cases: readonly [number, number[], number][] = [
    [43, [2, 3, 3], 70],
    [43, [1, 3], 50],
    [13, [0, 2, 4, 1], 40],
    [10, [0, 2, 0, 23], 47],
    [51, [0, 5, 0, 29, 0, 1, 0], 47],
    [16, [0, 2, 1, 0], 120],
    [16, [0, 2, 0, 0], 50],
    [41, [], 109],
  ];
  for (const [id, data, code] of cases) rejects(encode(standard().set(id, data)), code);
});

it("negotiates the server's preferred cipher suite the client offered (RFC 8446 §4.1.2)", () => {
  const both = [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384];
  const cases: readonly [string, readonly CipherSuite[], readonly CipherSuite[], typeof AES128][] =
    [
      ["the default configuration", [CipherSuite.Aes128GcmSha256], both, AES128],
      [
        "a server that prefers AES-256",
        [CipherSuite.Aes256GcmSha384, CipherSuite.Aes128GcmSha256],
        both,
        AES256,
      ],
      [
        "a server that prefers AES-128",
        [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384],
        [CipherSuite.Aes256GcmSha384, CipherSuite.Aes128GcmSha256],
        AES128,
      ],
      ["only AES-256 configured", [CipherSuite.Aes256GcmSha384], both, AES256],
      [
        "a server that prefers ChaCha20-Poly1305",
        [CipherSuite.ChaCha20Poly1305Sha256, CipherSuite.Aes128GcmSha256],
        [CipherSuite.Aes128GcmSha256, CipherSuite.ChaCha20Poly1305Sha256],
        CHACHA,
      ],
      [
        "only ChaCha20-Poly1305 configured",
        [CipherSuite.ChaCha20Poly1305Sha256],
        [
          CipherSuite.Aes128GcmSha256,
          CipherSuite.Aes256GcmSha384,
          CipherSuite.ChaCha20Poly1305Sha256,
        ],
        CHACHA,
      ],
      [
        "a server that does not enable ChaCha20-Poly1305",
        [CipherSuite.Aes128GcmSha256],
        [CipherSuite.ChaCha20Poly1305Sha256, CipherSuite.Aes128GcmSha256],
        AES128,
      ],
    ];
  for (const [name, configured, offered, expected] of cases) {
    expect(selected(configured, offered), name).toEqual(expected);
  }
});

it("rejects a ClientHello that shares no cipher suite with the server (RFC 8446 §4.1.2)", () => {
  for (const [configured, offered] of [
    [[CipherSuite.Aes256GcmSha384], [CipherSuite.Aes128GcmSha256]],
    [[CipherSuite.Aes128GcmSha256], [CipherSuite.ChaCha20Poly1305Sha256]],
  ] as const) {
    expect(selected(configured, offered)).toMatchObject({ _tag: "TlsAlert", description: 40 });
  }
});

it("gives ChaCha20-Poly1305 the SHA-256 schedule (RFC 8446 Appendix B.4)", () => {
  expect(suiteFor(CipherSuite.ChaCha20Poly1305Sha256)).toEqual({
    code: 0x1303,
    schedule: sha256Schedule,
  });
});

it("rejects a client whose schemes no credential supports, before it asks for a retry", () => {
  const input = standard().set(13, list([4, 1, 5, 3, 8, 8, 8, 9]));
  for (const hello of [input, new Map(input).set(51, [0, 0])]) {
    expect(parseOpening(encode(hello), preferences([0x403, 0x807, 0x804]))).toMatchObject({
      _tag: "Failure",
      failure: { description: 40 },
    });
  }
});

it("defers what a full handshake needs to sign with until no PSK is accepted (RFC 8446 §9.2)", () => {
  const offered = pskExtension(Uint8Array.of(1), new Uint8Array(4), new Uint8Array(32));
  const withPsk = () => standard().set(45, [1, 1]).set(41, offered);
  const absent = withPsk();
  absent.delete(13);
  expect(parse(encode(absent))).toMatchObject({
    _tag: "Success",
    success: { _tag: "Ready", credential: { _tag: "Failure", failure: { description: 109 } } },
  });
  const unsupported = encode(withPsk().set(13, list([4, 1, 5, 3, 8, 8, 8, 9])));
  expect(parseOpening(unsupported, preferences([0x403, 0x807, 0x804]))).toMatchObject({
    _tag: "Success",
    success: { _tag: "Ready", credential: { _tag: "Failure", failure: { description: 40 } } },
  });
});

it("rejects QUIC middlebox compatibility mode at every session ID length", () => {
  for (let n = 1; n <= 32; n++)
    expect(parse(encode(standard(), new Uint8Array(n)))).toMatchObject({
      failure: { _tag: "QuicProtocolViolation" },
    });
  rejects(encode(standard(), new Uint8Array(33)), 50);
});

it("ignores the contents of extensions it does not use", () => {
  const ignored: readonly [number, number[]][] = [
    [21, [1]],
    [42, []],
    [44, [0]],
    [48, []],
    [49, [1]],
  ];
  for (const [id, data] of ignored) {
    expect(Result.isSuccess(parse(encode(standard().set(id, data))))).toBe(true);
  }
});

it("requires a PSK offer to come last and to name its exchange modes", () => {
  const offered = pskExtension(
    Uint8Array.of(1, 2, 3),
    Uint8Array.of(0, 0, 0, 0),
    new Uint8Array(32),
  );
  const offer = () => standard().set(45, [1, 1]).set(41, offered);
  expect(Result.isSuccess(parse(encode(offer())))).toBe(true);
  rejects(encode(offer().set(21, [])), 47);
  rejects(encode(standard().set(41, offered)), 109);
});

/** Mode lists a ClientHello may carry, and whether one of them is `psk_dhe_ke` (RFC 8446 §4.2.9). */
const PSK_MODE_LISTS: readonly (readonly [readonly number[], boolean])[] = [
  [[0], false],
  [[2], false],
  [[255], false],
  [[1], true],
  [[0, 1], true],
  [[1, 0], true],
  [[2, 1, 0], true],
];

it.effect("reads psk_dhe_ke from the mode list a ClientHello carries (RFC 8446 §4.2.9)", () =>
  checkProperty(
    Arbitrary.all({ modes: pick(PSK_MODE_LISTS), offered: pick([true, false]) }),
    ["absent", "psk_dhe_ke", "psk_ke only"],
    ({ modes: [modes, dheKe], offered }, reached) =>
      Effect.sync(() => {
        reached(offered ? (dheKe ? "psk_dhe_ke" : "psk_ke only") : "absent");
        const list: [number, number[]] = [45, [modes.length, ...modes]];
        const entries: [number, number[]][] = [...standard(), ...(offered ? [list] : [])];
        expect(parse(encode(entries))).toEqual(standardResult(offered && dheKe));
      }),
  ),
);

it("rejects a psk_key_exchange_modes that breaks its struct (RFC 8446 §4.2.9)", () => {
  const modes = (data: number[]): [number, number[]] => [45, data];
  rejects(encode([...standard(), modes([0])]), 50);
  rejects(encode([...standard(), modes([2, 1])]), 50);
  rejects(encode([...standard(), modes([1, 1, 0])]), 50);
});

it.effect(
  "accepts a generated unrecognized extension at every position (RFC 8446 §§4.1.2, 4.2)",
  () =>
    checkProperty(
      Arbitrary.all({
        id: pick(UNRECOGNIZED_EXTENSIONS),
        data: byteString(0, 32),
        position: integer(0, 6),
      }),
      ["front", "middle", "back"],
      ({ id, data, position }, reached) =>
        Effect.sync(() => {
          const entries = [...standard()];
          reached(position === 0 ? "front" : position === entries.length ? "back" : "middle");
          const input = entries.toSpliced(position, 0, extension(id, [...data]));
          expect(parse(encode(input))).toEqual(standardResult());
        }),
    ),
);

it.effect("reads an empty early_data and rejects any other body (RFC 8446 §§4.2.10, 6.2)", () =>
  checkProperty(byteString(0, 8), ["empty", "nonempty"], (body, reached) =>
    Effect.sync(() => {
      reached(body.length === 0 ? "empty" : "nonempty");
      const entries: [number, number[]][] = [...standard(), [42, [...body]]];
      if (body.length === 0) expect(parse(encode(entries))).toEqual(standardResult(false, true));
      else rejects(encode(entries), 50);
    }),
  ),
);

it("accepts required extensions in reverse order (RFC 8446 §4.2)", () => {
  expect(parse(encode([...standard()].reverse()))).toEqual(standardResult());
});

it("rejects an extension that appears twice, adjacent or separated (RFC 8446 §4.2)", () => {
  const cases: readonly [string, number, boolean][] = [
    ["adjacent unrecognized", 0x0a0a, false],
    ["separated unrecognized", 0x1a1a, true],
    ["adjacent required", 57, false],
    ["separated required", 57, true],
  ];
  for (const [name, id, separated] of cases) rejects(encode(duplicate(id, separated)), 47, name);
});

it.effect("parses an unused PSK offer with a realistic encoding (RFC 8446 §4.2.11)", () =>
  checkProperty(
    Arbitrary.all({
      identity: byteString(1, 32),
      age: byteString(4, 4),
      binder: byteString(32, 64),
      mode: pick([0, 1]),
    }),
    ["psk_ke", "psk_dhe_ke"],
    ({ identity, age, binder, mode }, reached) =>
      Effect.sync(() => {
        reached(mode === 0 ? "psk_ke" : "psk_dhe_ke");
        const entries: [number, number[]][] = [
          ...standard(),
          [45, [1, mode]],
          [41, pskExtension(identity, age, binder)],
        ];
        expect(parse(encode(entries))).toMatchObject({
          _tag: "Success",
          success: {
            _tag: "Ready",
            pskDheKe: mode === 1,
            earlyData: false,
            psk: {
              _tag: "Some",
              value: { psks: { identities: [{ identity }], binders: [binder] } },
            },
          },
        });
      }),
  ),
);

it("accepts ordered key shares and rejects reversed, repeated or unlisted shares (RFC 8446 §4.2.8)", () => {
  const accepted: readonly [string, readonly number[], readonly (23 | 29)[], 23 | 29][] = [
    ["omits the most preferred group", [29, 23], [23], 23],
    ["non-contiguous subset", [29, 24, 23], [29, 23], 29],
    ["both in supported_groups order", [29, 23], [29, 23], 29],
  ];
  for (const [name, groups, shares, selected] of accepted)
    expect(parse(offer(groups, shares)), name).toEqual(keyShareResult(selected));
  const rejected: readonly [string, readonly number[], readonly (23 | 29)[]][] = [
    ["reversed", [29, 23], [23, 29]],
    ["repeated", [29, 23], [29, 29]],
    ["unlisted", [29], [23]],
  ];
  for (const [name, groups, shares] of rejected) rejects(offer(groups, shares), 47, name);
});

it("reports the offset of a nested failure from the start of the message", () => {
  const input = encode([...standard()].map(([id, data]) => [id, id === 13 ? [0, 9, 8, 7] : data]));
  const start = input.findIndex((_, at) =>
    [0, 13, 0, 4, 0, 9].every((b, i) => input[at + i] === b),
  );
  expect(parse(input)).toMatchObject({
    failure: { message: `Expected 9 bytes at offset ${start + 6}, only 2 remain.` },
  });
});
