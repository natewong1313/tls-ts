import { Result } from "effect";
import { expect, it } from "vite-plus/test";
import { HandshakeType } from "./codes";
import { readMessage } from "./reader";
import { vector } from "./writer";

it("reads a message only when its type and length match the input", () => {
  for (const type of [1, 2]) {
    for (const high of [0, 1]) {
      for (const middle of [0, 1]) {
        for (const length of [0, 1, 2, 255]) {
          for (let size = 0; size <= 6; size++) {
            const input = Uint8Array.of(type, high, middle, length, 7, 8).subarray(0, size);
            const body = Result.flatMap(readMessage(input, HandshakeType.ClientHello), (reader) =>
              reader.readBytes(reader.remaining),
            );
            const whole = type === 1 && high === 0 && middle === 0 && length + 4 === size;
            if (whole) expect(body).toEqual(Result.succeed(input.subarray(4)));
            else expect(Result.isFailure(body)).toBe(true);
          }
        }
      }
    }
  }
});

it("writes the longest vector its prefix allows, and throws past it", () => {
  for (const width of [1, 2, 3] as const) {
    const longest = 256 ** width - 1;
    const encoded = vector(width, new Uint8Array(longest));
    expect(encoded.subarray(0, width)).toEqual(new Uint8Array(width).fill(255));
    expect(encoded.length).toBe(width + longest);
    expect(() => vector(width, new Uint8Array(longest + 1))).toThrow(RangeError);
  }
});
