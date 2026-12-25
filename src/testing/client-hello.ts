/** The ALPN name `h3`. */
export const h3 = Uint8Array.of(104, 51);

/** The ALPN name `h2`. */
export const h2 = Uint8Array.of(104, 50);

export const word = (n: number) => [Math.floor(n / 256), n % 256];

/** Bytes after a 2-byte length prefix. */
export const list = (bytes: number[]) => [...word(bytes.length), ...bytes];

/** A handshake message with its 4-byte header. */
export const frame = (type: number, bytes: number[]) => Uint8Array.from([type, 0, ...list(bytes)]);

/**
 * The extensions of an acceptable ClientHello, by type.
 *
 * It offers h2, then `protocol`.
 */
export const fields = (group: number, key: Uint8Array, params: Uint8Array, protocol: Uint8Array) =>
  new Map([
    [43, [2, 3, 4]],
    [10, list(word(group))],
    [51, list([...word(group), ...list([...key])])],
    [13, list([8, 7, 4, 3, 8, 4])],
    [16, list([2, ...h2, protocol.length, ...protocol])],
    [57, [...params]],
  ]);

/**
 * Writes a ClientHello from its extensions.
 *
 * It shares no code with `wire.ts`, so the tests compare the parser against an independent encoder.
 */
export const encode = (extensions: Iterable<[number, number[]]>, session = new Uint8Array(0)) =>
  frame(1, [
    3,
    3,
    ...new Uint8Array(32),
    session.length,
    ...session,
    ...list([19, 1]),
    1,
    0,
    ...list(Array.from(extensions, ([id, data]) => [...word(id), ...list(data)]).flat()),
  ]);

/** The extensions of a ClientHello that offers X25519, Ed25519 and h3. */
export const standard = () =>
  fields(29, Uint8Array.of(9, ...new Uint8Array(31)), Uint8Array.of(7), h3);
