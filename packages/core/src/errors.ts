import { Effect, Result, Schema } from "effect";
import type { CryptoError } from "effect/crypto";

/** The alert descriptions this server raises (RFC 6066 §3, RFC 8446 §6, RFC 7301 §3.2). */
export const Alert = {
  UnexpectedMessage: 10,
  HandshakeFailure: 40,
  BadCertificate: 42,
  UnsupportedCertificate: 43,
  CertificateRevoked: 44,
  CertificateExpired: 45,
  CertificateUnknown: 46,
  IllegalParameter: 47,
  UnknownCa: 48,
  AccessDenied: 49,
  DecodeError: 50,
  DecryptError: 51,
  ProtocolVersion: 70,
  InternalError: 80,
  MissingExtension: 109,
  UnsupportedExtension: 110,
  UnrecognizedName: 112,
  CertificateRequired: 116,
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
  description: Schema.Literals(Object.values(Alert)),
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
 * `makeServerIdentity` reports it at startup, before any connection.
 */
export class InvalidServerIdentity extends Schema.TaggedError<InvalidServerIdentity>()(
  "InvalidServerIdentity",
  {
    message: Schema.String,
  },
) {}

/**
 * The server cannot issue resumption tickets with the keys or policy it was given.
 *
 * `makeSessionTickets` reports it at startup, before any connection.
 */
export class InvalidSessionTickets extends Schema.TaggedError<InvalidSessionTickets>()(
  "InvalidSessionTickets",
  {
    message: Schema.String,
  },
) {}

/** Every way reading a handshake message can fail. */
export type HandshakeError = QuicProtocolViolation | TlsAlert;

export const alert = (description: Alert, message: string) =>
  new TlsAlert({ description, message });

/** Fails with an alert, where `Result.gen` or `Result.flatMap` reads a message. */
export const refuse = (description: Alert, message: string) =>
  Result.fail(alert(description, message));

/** Fails because a message does not parse (RFC 8446 §6.2). */
export const malformed = (message: string) => refuse(Alert.DecodeError, message);

/** Fails because a message parses but breaks a rule (RFC 8446 §6.2). */
export const illegal = (message: string) => refuse(Alert.IllegalParameter, message);

/**
 * Turns a failure of the server's own cryptography into `internal_error`.
 *
 * It logs the cause, because the alert may be sent to the client and must not describe it.
 */
export const cryptographyFailed = (message: string) => (error: CryptoError.CryptoError) =>
  Effect.logError(message, error).pipe(
    Effect.andThen(Effect.fail(alert(Alert.InternalError, message))),
  );
