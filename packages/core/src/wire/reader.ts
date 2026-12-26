import { Result } from "effect";
import { Alert, malformed, refuse, type TlsAlert } from "../errors";
import type { HandshakeType, Width } from "./codes";

const HEADER_LENGTH = 4;

/** The longest vector a 3-byte prefix can hold. */
const MAX_LENGTH = 0xffffff;

/** Part of a handshake message, whose bytes share the message. */
export interface Field {
  readonly bytes: Uint8Array;
  /** Where `bytes` starts in the message, so errors give offsets in the message. */
  readonly offset: number;
}

/**
 * A cursor over one field of a handshake message.
 *
 * Returned byte views share the input buffer. A cursor moves as it reads, so a parsed value holds a
 * `Field` and whoever interprets it starts a new reader.
 */
export class TlsReader {
  private readonly bytes: Uint8Array;
  private readonly base: number;
  private offset = 0;

  constructor({ bytes, offset }: Field) {
    this.bytes = bytes;
    this.base = offset;
  }

  get remaining(): number {
    return this.bytes.length - this.offset;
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

  readUint(width: Width): Result.Result<number, TlsAlert> {
    return Result.map(this.readBytes(width), (bytes) =>
      bytes.reduce((value, byte) => value * 256 + byte, 0),
    );
  }

  /** Reads a four-byte big-endian value, such as a ticket's obfuscated age (RFC 8446 §4.2.11.1). */
  readUint32(): Result.Result<number, TlsAlert> {
    return Result.map(this.readBytes(4), (bytes) =>
      bytes.reduce((value, byte) => value * 256 + byte, 0),
    );
  }

  /** Reads a length prefix of `width` bytes, and returns the bytes it covers. */
  readField(width: Width, min = 0, max = MAX_LENGTH): Result.Result<Field, TlsAlert> {
    const start = this.position;
    return Result.flatMap(this.readUint(width), (length) => {
      if (length < min || length > max) {
        return malformed(`Invalid vector length ${length} at offset ${start}.`);
      }
      const offset = this.position;
      return Result.map(this.readBytes(length), (bytes) => ({ bytes, offset }));
    });
  }

  /** Reads a length prefix of `width` bytes, and returns a reader over the bytes it covers. */
  readVector(width: Width, min = 0, max = MAX_LENGTH): Result.Result<TlsReader, TlsAlert> {
    return Result.map(this.readField(width, min, max), (field) => new TlsReader(field));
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
    const cursor = new TlsReader({ bytes: input, offset: 0 });
    if ((yield* cursor.readUint(1)) !== type) {
      return yield* refuse(Alert.UnexpectedMessage, `Expected handshake message ${type}.`);
    }
    const length = yield* cursor.readUint(3);
    const body = new TlsReader({
      bytes: yield* cursor.readBytes(length),
      offset: HEADER_LENGTH,
    });
    yield* cursor.end();
    return body;
  });
