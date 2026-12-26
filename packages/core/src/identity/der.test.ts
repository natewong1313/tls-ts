import { Option } from "effect";
import { expect, it } from "vite-plus/test";
import { derElement } from "./der";

/** An INTEGER header with these length bytes, then `size` bytes of content. */
const element = (length: readonly number[], size: number) =>
  Uint8Array.of(2, ...length, ...new Uint8Array(size));

it("reads each length in its one DER encoding, and leaves the bytes after the element", () => {
  const cases: readonly [readonly number[], number][] = [
    [[0], 0],
    [[0x7f], 0x7f],
    [[0x81, 0x80], 0x80],
    [[0x81, 0xff], 0xff],
    [[0x82, 1, 0], 0x100],
    [[0x83, 1, 0, 0], 0x10000],
  ];
  for (const [length, size] of cases) {
    const input = Uint8Array.of(...element(length, size), 9);
    expect(derElement(input), `${size} bytes`).toEqual(
      Option.some({ tag: 2, content: new Uint8Array(size), rest: Uint8Array.of(9) }),
    );
    expect(derElement(input.subarray(0, -2)), `${size} bytes, one short`).toEqual(Option.none());
  }
});

it("refuses an indefinite length, and a length longer than it needs to be (X.690 §10.1)", () => {
  const cases: readonly [readonly number[], number][] = [
    [[0x80], 0x80],
    [[0x81, 0x7f], 0x7f],
    [[0x82, 0, 0x80], 0x80],
    [[0x82, 0, 0xff], 0xff],
    [[0x83, 0, 1, 0], 0x100],
    [[0x84, 0, 1, 0, 0], 0x10000],
  ];
  for (const [length, size] of cases) {
    expect(derElement(element(length, size)), length.join(" ")).toEqual(Option.none());
  }
});
