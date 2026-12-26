/**
 * Copies bytes out of a buffer the caller may write to.
 *
 * `Buffer#slice` returns a view rather than a copy, so this copies with the `Uint8Array`
 * constructor, which reads the values into a new buffer.
 */
export const snapshot = (bytes: Uint8Array) => new Uint8Array(bytes);
