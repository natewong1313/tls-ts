import { it } from "@effect/vitest";
import { Arbitrary, Effect, Result } from "effect";
import { expect } from "vite-plus/test";
import { byteString, checkProperty, pick } from "./testing/arbitraries";
import { parseHello } from "./hello";
import { NAMED_GROUPS } from "./named-group";
import { encode, fields, h2, h3, standard } from "./testing/client-hello";

const parse = (input: Uint8Array) => parseHello(input, { protocols: [h3], signatureScheme: 0x807 });
const rejects = (input: Uint8Array, description: number) =>
  expect(parse(input)).toMatchObject({ _tag: "Failure", failure: { description } });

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
        const result = parseHello(encode(input), {
          protocols: [protocol, h2],
          signatureScheme: 0x403,
        });
        expect(result).toEqual(
          Result.succeed({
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
    [13, [0, 2, 4, 1], 40],
    [10, [0, 2, 0, 23], 47],
    [51, [0, 0], 40],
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

it("reports the offset of a nested failure from the start of the message", () => {
  const input = encode([...standard()].map(([id, data]) => [id, id === 13 ? [0, 9, 8, 7] : data]));
  const start = input.findIndex((_, at) =>
    [0, 13, 0, 4, 0, 9].every((b, i) => input[at + i] === b),
  );
  expect(parse(input)).toMatchObject({
    failure: { message: `Expected 9 bytes at offset ${start + 6}, only 2 remain.` },
  });
});
