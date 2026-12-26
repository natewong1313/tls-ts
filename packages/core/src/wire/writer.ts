import { Bytes } from "effect";
import type { ExtensionType, HandshakeType, Width } from "./codes";

export const join = (...parts: readonly Uint8Array[]) => Bytes.concat(parts);

export const u16 = (value: number) => Uint8Array.of(value >> 8, value);

export const u32 = (value: number) => Uint8Array.of(value >>> 24, value >>> 16, value >>> 8, value);

/**
 * Writes the parts after a prefix that holds their total length.
 *
 * @param width - Bytes in the prefix.
 * @throws `RangeError` when the length does not fit the prefix. Only the server's own configuration
 * can be that long, so it is a bug in the caller.
 */
export const vector = (width: Width, ...parts: readonly Uint8Array[]) => {
  const content = join(...parts);
  const size = content.length;
  if (size >= 256 ** width) {
    throw new RangeError(`${size} bytes do not fit a TLS vector with a ${width}-byte length.`);
  }
  return join(Uint8Array.of(size >> 16, size >> 8, size).subarray(3 - width), content);
};

/** Writes a handshake message with its 4-byte header (RFC 8446 §4). */
export const message = (type: HandshakeType, ...parts: readonly Uint8Array[]) =>
  join(Uint8Array.of(type), vector(3, ...parts));

export const extension = (type: ExtensionType, ...parts: readonly Uint8Array[]) =>
  join(u16(type), vector(2, ...parts));

/**
 * Copies bytes out of a buffer the caller may write to.
 *
 * `Buffer#slice` returns a view rather than a copy, so this copies with the `Uint8Array`
 * constructor, which reads the values into a new buffer.
 */
export const snapshot = (bytes: Uint8Array) => new Uint8Array(bytes);
