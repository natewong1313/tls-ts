import { it } from "@effect/vitest";
import { Arbitrary, Effect, Result } from "effect";
import { expect } from "vite-plus/test";
import { byteString, checkProperty, integer, pick } from "./testing/arbitraries";
import { parseHello, parseOpening } from "./hello";
import { NAMED_GROUPS } from "./named-group";
import { encode, fields, h2, h3, list, standard, word } from "./testing/client-hello";

const parse = (input: Uint8Array) =>
  parseOpening(input, { protocols: [h3], signatureScheme: 0x807 });
const rejects = (input: Uint8Array, description: number, name?: string) =>
  expect(parse(input), name).toMatchObject({
    _tag: "Failure",
    failure: { _tag: "TlsAlert", description },
  });

/** GREASE extension types, which a server must ignore (RFC 8446 §4.1.2). */
const UNRECOGNIZED_EXTENSIONS = [0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0xaaaa, 0xfafa] as const;

const standardResult = () =>
  Result.succeed({
    _tag: "Ready",
    share: {
      group: NAMED_GROUPS.find(({ id }) => id === 29),
      key: Uint8Array.of(9, ...new Uint8Array(31)),
    },
    protocol: h3,
    transportParameters: Uint8Array.of(7),
  });

const extension = (id: number, data: number[]): [number, number[]] => [id, data];

const shareKey = (group: 23 | 29) =>
  group === 29 ? new Uint8Array(32).fill(7) : Uint8Array.of(4, ...new Uint8Array(64));

const keyShareResult = (group: 23 | 29) =>
  Result.succeed({
    _tag: "Ready",
    share: { group: NAMED_GROUPS.find(({ id }) => id === group), key: shareKey(group) },
    protocol: h3,
    transportParameters: Uint8Array.of(7),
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
          signatureScheme: 0x403,
        });
        expect(result).toEqual(
          Result.succeed({
            _tag: "Ready",
            protocol,
            transportParameters: params,
            share: { group: NAMED_GROUPS.find(({ id }) => id === group), key },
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
  const offer = () => standard().set(45, [1, 1]);
  expect(Result.isSuccess(parse(encode(offer().set(41, []))))).toBe(true);
  rejects(encode(offer().set(41, []).set(21, [])), 47);
  rejects(encode(standard().set(41, [])), 109);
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

it.effect("ignores an unused PSK offer with a realistic encoding (RFC 8446 §4.2.11)", () =>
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
        expect(parse(encode(entries))).toEqual(standardResult());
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

const oneShot = (input: Uint8Array) =>
  parseHello(input, { protocols: [h3], signatureScheme: 0x807 });

it("fails a ClientHello that needs a retry when the caller cannot send one", () => {
  const input = encode(standard().set(51, list([])));
  expect(oneShot(input)).toMatchObject({
    _tag: "Failure",
    failure: { _tag: "TlsAlert", description: 40 },
  });
});

it("returns the offer parseHello reads from a ClientHello it can answer", () => {
  expect(oneShot(encode(standard()))).toEqual(
    Result.succeed({
      share: {
        group: NAMED_GROUPS.find(({ id }) => id === 29),
        key: Uint8Array.of(9, ...new Uint8Array(31)),
      },
      protocol: h3,
      transportParameters: Uint8Array.of(7),
    }),
  );
});
