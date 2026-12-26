import { Result } from "effect";
import { Alert, illegal, refuse } from "../errors";
import { ExtensionType, HandshakeType } from "../wire/codes";
import { type Field, readMessage, TlsReader } from "../wire/reader";

/** The extensions of a ClientHello by type, in the order the message holds them. */
export type Extensions = ReadonlyMap<number, Field>;

/**
 * A ClientHello as its message holds it, before any extension is interpreted.
 *
 * Its bytes share the message.
 */
export interface ClientHello {
  readonly legacyVersion: number;
  readonly random: Uint8Array;
  readonly sessionId: Uint8Array;
  /** The cipher suite vector, a list of 2-byte codes. */
  readonly suites: Field;
  readonly compression: Uint8Array;
  readonly extensions: Extensions;
}

/** Finds an extension, or fails with the alert its absence calls for. */
export const required = (extensions: Extensions, type: number, missing: Alert) => {
  const field = extensions.get(type);
  return field === undefined
    ? refuse(missing, `Missing ClientHello extension ${type}.`)
    : Result.succeed(field);
};

/**
 * Reads the extensions, leaving the contents of each to whoever uses it.
 *
 * This server never resumes a session, so of a first ClientHello's PSK offer it checks only what
 * RFC 8446 requires of every server: that it comes last (§4.2.11), and names its key exchange modes
 * (§4.2.9). A retried ClientHello's offer is compared with the first one separately.
 */
const readExtensions = (cursor: TlsReader) =>
  Result.gen(function* () {
    const extensions = new Map<number, Field>();
    while (cursor.remaining > 0) {
      if (extensions.has(ExtensionType.PreSharedKey)) {
        return yield* illegal("pre_shared_key must be the last extension.");
      }
      const type = yield* cursor.readUint(2);
      const field = yield* cursor.readField(2);
      if (extensions.has(type)) return yield* illegal(`Duplicate extension ${type}.`);
      extensions.set(type, field);
    }
    if (extensions.has(ExtensionType.PreSharedKey)) {
      yield* required(extensions, ExtensionType.PskKeyExchangeModes, Alert.MissingExtension);
    }
    return extensions;
  });

/** Reads a ClientHello message, and interprets none of it. */
export const readClientHello = (message: Uint8Array) =>
  Result.gen(function* () {
    const body = yield* readMessage(message, HandshakeType.ClientHello);
    const hello: ClientHello = {
      legacyVersion: yield* body.readUint(2),
      random: yield* body.readBytes(32),
      sessionId: (yield* body.readField(1, 0, 32)).bytes,
      suites: yield* body.readField(2, 2),
      compression: (yield* body.readField(1, 1)).bytes,
      extensions: yield* readExtensions(yield* body.readVector(2)),
    };
    yield* body.end();
    return hello;
  });
