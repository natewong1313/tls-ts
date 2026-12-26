import { Option } from "effect";

/** One DER element: its tag, the content the header covers, and the bytes after it. */
export interface DerElement {
  readonly tag: number;
  readonly content: Uint8Array;
  readonly rest: Uint8Array;
}

/** The most bytes a long-form length here may name, which covers the keys this package reads. */
const MAX_LENGTH_BYTES = 3;

/**
 * Reads one DER element, or none when the bytes do not hold one.
 *
 * DER gives each length one encoding (X.690 §10.1), so an indefinite length or one longer than it
 * needs to be returns none, as does an element that runs past the input.
 */
export const derElement = (bytes: Uint8Array): Option.Option<DerElement> => {
  if (bytes.length < 2) return Option.none();
  const tag = bytes[0];
  const first = bytes[1];
  const count = first < 0x80 ? 0 : first - 0x80;
  if (first === 0x80 || count > MAX_LENGTH_BYTES || bytes.length < 2 + count) return Option.none();
  const start = 2 + count;
  const length = bytes.subarray(2, start).reduce((value, byte) => value * 256 + byte, 0);
  if (count > 0 && length < Math.max(0x80, 256 ** (count - 1))) return Option.none();
  const end = start + (count === 0 ? first : length);
  return end > bytes.length
    ? Option.none()
    : Option.some({ tag, content: bytes.subarray(start, end), rest: bytes.subarray(end) });
};
