/** The ALPN name `h3`. */
export const h3 = Uint8Array.of(104, 51);

/** The ALPN name `h2`. */
export const h2 = Uint8Array.of(104, 50);

export const word = (n: number) => [Math.floor(n / 256), n % 256];

/** Bytes after a 2-byte length prefix. */
export const list = (bytes: number[]) => [...word(bytes.length), ...bytes];

/** A handshake message with its 4-byte header. */
export const frame = (type: number, bytes: number[]) => Uint8Array.from([type, 0, ...list(bytes)]);

/** A key share: the group it is for, and its encoded public key. */
export type KeyShare = readonly [number, Uint8Array];

/** An extension: its type and its content. */
export type Extension = readonly [number, number[]];

/** One server_name entry: its name type and the bytes of its name (RFC 6066 §3). */
export type ServerNameEntry = readonly [number, number[]];

/** Writes a ServerNameList extension from its entries (RFC 6066 §3). */
export const serverNameList = (...entries: ServerNameEntry[]): Extension => [
  0,
  list(entries.flatMap(([type, name]) => [type, ...list(name)])),
];

/** The server_name extension that names one DNS hostname. */
export const serverName = (hostname: string): Extension =>
  serverNameList([0, [...new TextEncoder().encode(hostname)]]);

/** The fields of a ClientHello that a test varies. */
export interface ClientHelloFields {
  /** legacy_version, as its two bytes. */
  readonly legacyVersion: readonly number[];
  readonly random: Uint8Array;
  readonly session: Uint8Array;
  /** Cipher suite codes, each a 2-byte value such as 0x1301. */
  readonly suites: readonly number[];
  readonly compression: readonly number[];
  readonly groups: readonly number[];
  readonly shares: readonly KeyShare[];
  /** ALPN names to offer, in order. */
  readonly protocols: readonly Uint8Array[];
  readonly params: Uint8Array;
  /** Extension types to leave out. */
  readonly omit: readonly number[];
  /** Extensions to write after the standard ones, in order. */
  readonly extra: readonly Extension[];
}

/** The extensions every ClientHello here carries, in the order the encoder writes them. */
const standardExtensions = ({
  groups,
  shares,
  protocols,
  params,
}: Pick<ClientHelloFields, "groups" | "shares" | "protocols" | "params">): [number, number[]][] => [
  [43, [2, 3, 4]],
  [10, list(groups.flatMap(word))],
  [51, list(shares.flatMap(([group, key]) => [...word(group), ...list([...key])]))],
  [13, list([8, 7, 4, 3, 8, 4])],
  [16, list(protocols.flatMap((name) => [name.length, ...name]))],
  [57, [...params]],
];

/**
 * Writes a ClientHello from its fields.
 *
 * It shares no code with `wire.ts`, so the tests compare the parser against an independent encoder.
 */
export const clientHello = ({
  legacyVersion,
  random,
  session,
  suites,
  compression,
  groups,
  shares,
  protocols,
  params,
  omit,
  extra,
}: ClientHelloFields) =>
  frame(1, [
    ...legacyVersion,
    ...random,
    session.length,
    ...session,
    ...list(suites.flatMap(word)),
    compression.length,
    ...compression,
    ...list(
      [...standardExtensions({ groups, shares, protocols, params }), ...extra]
        .filter(([id]) => !omit.includes(id))
        .flatMap(([id, data]) => [...word(id), ...list(data)]),
    ),
  ]);

/**
 * The extensions of an acceptable ClientHello, by type.
 *
 * It offers h2, then `protocol`.
 */
export const fields = (group: number, key: Uint8Array, params: Uint8Array, protocol: Uint8Array) =>
  new Map(
    standardExtensions({
      groups: [group],
      shares: [[group, key]],
      protocols: [h2, protocol],
      params,
    }),
  );

/**
 * Writes a ClientHello from its extensions.
 *
 * It shares no code with `wire.ts`, so the tests compare the parser against an independent encoder.
 */
export const encode = (
  extensions: Iterable<[number, number[]]>,
  session = new Uint8Array(0),
  suites: readonly number[] = [0x1301],
) =>
  frame(1, [
    3,
    3,
    ...new Uint8Array(32),
    session.length,
    ...session,
    ...list(suites.flatMap(word)),
    1,
    0,
    ...list(Array.from(extensions, ([id, data]) => [...word(id), ...list(data)]).flat()),
  ]);

/** The extensions of a ClientHello that offers X25519, Ed25519 and h3. */
export const standard = () =>
  fields(29, Uint8Array.of(9, ...new Uint8Array(31)), Uint8Array.of(7), h3);
