import { Effect, Result, Schema } from "effect";
import type { CryptoError } from "effect/crypto";

/** The alert descriptions this server raises (RFC 8446 §6, RFC 7301 §3.2). */
export const Alert = {
  UnexpectedMessage: 10,
  HandshakeFailure: 40,
  IllegalParameter: 47,
  DecodeError: 50,
  DecryptError: 51,
  ProtocolVersion: 70,
  InternalError: 80,
  MissingExtension: 109,
  NoApplicationProtocol: 120,
} as const;

/** An alert description this server raises. */
export type Alert = (typeof Alert)[keyof typeof Alert];

/**
 * The handshake failed.
 *
 * QUIC closes with 0x100 plus `description` (RFC 9001 §4.8).
 */
export class TlsAlert extends Schema.TaggedError<TlsAlert>()("TlsAlert", {
  /** The alert description (RFC 8446 §6). */
  description: Schema.Int,
  message: Schema.String,
}) {}

/**
 * The ClientHello breaks a rule of QUIC, not TLS.
 *
 * QUIC closes with PROTOCOL_VIOLATION.
 */
export class QuicProtocolViolation extends Schema.TaggedError<QuicProtocolViolation>()(
  "QuicProtocolViolation",
  {
    message: Schema.String,
  },
) {}

/**
 * The server's own certificates, key or protocols cannot be served.
 *
 * Invalid credentials are startup failures. Invalid ALPN configuration is a caller defect.
 */
export class InvalidServerIdentity extends Schema.TaggedError<InvalidServerIdentity>()(
  "InvalidServerIdentity",
  {
    message: Schema.String,
  },
) {}

export const alert = (description: Alert, message: string) =>
  new TlsAlert({ description, message });

/** Fails because a message does not parse (RFC 8446 §6.2). */
export const malformed = (message: string) => Result.fail(alert(Alert.DecodeError, message));

/** Fails because a message parses but breaks a rule (RFC 8446 §6.2). */
export const illegal = (message: string) => Result.fail(alert(Alert.IllegalParameter, message));

/**
 * Turns a failure of the server's own cryptography into `internal_error`.
 *
 * It logs the cause, because the alert may be sent to the client and must not describe it.
 */
export const cryptographyFailed = (message: string) => (error: CryptoError.CryptoError) =>
  Effect.logError(message, error).pipe(
    Effect.andThen(Effect.fail(alert(Alert.InternalError, message))),
  );
