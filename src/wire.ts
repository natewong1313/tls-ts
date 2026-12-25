import { Result } from "effect";
import { Alert, alert, malformed, type TlsAlert } from "./errors";

/** The handshake messages of a server without client certificates or tickets (RFC 8446 §4). */
export const HandshakeType = {
  ClientHello: 1,
  ServerHello: 2,
  EncryptedExtensions: 8,
  Certificate: 11,
  CertificateVerify: 15,
  Finished: 20,
  MessageHash: 254,
} as const;

type HandshakeType = (typeof HandshakeType)[keyof typeof HandshakeType];

/** The extensions this server reads or writes (RFC 8446 §4.2, RFC 9001 §8.2). */
export const ExtensionType = {
  SupportedGroups: 10,
  SignatureAlgorithms: 13,
  Alpn: 16,
  PreSharedKey: 41,
  SupportedVersions: 43,
  PskKeyExchangeModes: 45,
  KeyShare: 51,
  QuicTransportParameters: 57,
} as const;

type ExtensionType = (typeof ExtensionType)[keyof typeof ExtensionType];

/** What TLS 1.3 puts in the version fields that middleboxes read (RFC 8446 §4.1.2). */
export const LEGACY_VERSION = 0x0303;
export const TLS_1_3 = 0x0304;
export const TLS_AES_128_GCM_SHA256 = 0x1301;
export const NULL_COMPRESSION = 0;

const HEADER_LENGTH = 4;

type Width = 1 | 2 | 3;

export const join = (...parts: readonly Uint8Array[]) => {
  const bytes = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    bytes.set(part, offset);
    offset += part.length;
  }
  return bytes;
};

export const u16 = (value: number) => Uint8Array.of(value >> 8, value);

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
 * A cursor over part of a handshake message.
 *
 * Returned byte views share the input buffer.
 */
export class TlsReader {
  private readonly bytes: Uint8Array;
  private readonly base: number;
  private offset = 0;

  /** @param base - Where `bytes` starts in the message, so errors give offsets in the message. */
  constructor(bytes: Uint8Array, base: number) {
    this.bytes = bytes;
    this.base = base;
  }

  get remaining(): number {
    return this.bytes.length - this.offset;
  }

  /** Every byte this reader covers, including the ones it has read. */
  get content(): Uint8Array {
    return this.bytes;
  }

  /** A reader over the same bytes from their start, so a field can be read again. */
  clone(): TlsReader {
    return new TlsReader(this.bytes, this.base);
  }

  readBytes(length: number): Result.Result<Uint8Array, TlsAlert> {
    if (length > this.remaining) {
      return malformed(
        `Expected ${length} bytes at offset ${this.position}, only ${this.remaining} remain.`,
      );
    }
    const start = this.offset;
    this.offset += length;
    return Result.succeed(this.bytes.subarray(start, this.offset));
  }

  readRemaining(): Uint8Array {
    const rest = this.bytes.subarray(this.offset);
    this.offset = this.bytes.length;
    return rest;
  }

  readUint(width: Width): Result.Result<number, TlsAlert> {
    return Result.map(this.readBytes(width), (bytes) =>
      bytes.reduce((value, byte) => value * 256 + byte, 0),
    );
  }

  /** Reads a length prefix of `width` bytes, and returns a reader over the bytes it covers. */
  readVector(width: Width, min = 0, max = 0xffffff): Result.Result<TlsReader, TlsAlert> {
    const start = this.position;
    return Result.flatMap(this.readUint(width), (length) => {
      if (length < min || length > max) {
        return malformed(`Invalid vector length ${length} at offset ${start}.`);
      }
      const base = this.position;
      return Result.map(this.readBytes(length), (bytes) => new TlsReader(bytes, base));
    });
  }

  /** Reads 2-byte values, such as cipher suites, until none are left. */
  readCodes(): Result.Result<readonly number[], TlsAlert> {
    const codes: number[] = [];
    while (this.remaining > 0) {
      const code = this.readUint(2);
      if (Result.isFailure(code)) return Result.fail(code.failure);
      codes.push(code.success);
    }
    return Result.succeed(codes);
  }

  end(): Result.Result<void, TlsAlert> {
    return this.remaining === 0
      ? Result.void
      : malformed(`Unexpected ${this.remaining} trailing bytes at offset ${this.position}.`);
  }

  private get position(): number {
    return this.base + this.offset;
  }
}

/** Reads the header of one complete handshake message, and returns a reader over its body. */
export const readMessage = (input: Uint8Array, type: HandshakeType) =>
  Result.gen(function* () {
    const cursor = new TlsReader(input, 0);
    if ((yield* cursor.readUint(1)) !== type) {
      return yield* Result.fail(
        alert(Alert.UnexpectedMessage, `Expected handshake message ${type}.`),
      );
    }
    const length = yield* cursor.readUint(3);
    const body = new TlsReader(yield* cursor.readBytes(length), HEADER_LENGTH);
    yield* cursor.end();
    return body;
  });
