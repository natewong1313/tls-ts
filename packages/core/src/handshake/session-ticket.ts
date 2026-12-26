import { Array as Arr, Clock, Effect, Option, Redacted } from "effect";
import { Aead, type CryptoError, Digest, Mac, SecureRandom } from "effect/crypto";
import { InvalidSessionTickets } from "../errors";
import { type CipherSuite, HandshakeType } from "../wire/codes";
import { join, message, u16, u32, vector } from "../wire/writer";
import type { SuiteSchedule } from "./schedule";

/** The longest lifetime a ticket may carry (RFC 8446 §4.6.1). */
const MAX_LIFETIME_SECONDS = 604800;

/** The tickets one handshake sends when the caller names no count, as rustls defaults to. */
const DEFAULT_COUNT = 2;

/** The most tickets one handshake sends, so a wrong count cannot flood the flight. */
const MAX_COUNT = 8;

/** The format version the sealed state starts with, which the seal also authenticates. */
const VERSION = Uint8Array.of(1);

/** One ticket's state, sealed under the caller's keys. */
interface TicketState {
  /** The suite the handshake negotiated, whose hash a resumed handshake must share (RFC 8446 §4.6.1). */
  readonly suite: CipherSuite;
  /** The PSK that a client holding this ticket resumes with (RFC 8446 §4.6.1). */
  readonly psk: Uint8Array;
  /** The value that obscures the ticket's age (RFC 8446 §4.6.1). */
  readonly ageAdd: number;
  /** When the server issued the ticket, in milliseconds since the Unix epoch. */
  readonly issuedAtMillis: number;
  /** How long the ticket stays valid, in seconds (RFC 8446 §4.6.1). */
  readonly lifetimeSeconds: number;
  /** The negotiated ALPN protocol. */
  readonly protocol: Uint8Array;
  /** The hostname the credential serves, when the configuration is named. */
  readonly serverName: Option.Option<string>;
}

/**
 * What a caller chooses about the tickets a server issues.
 *
 * The server keeps no ticket state: each ticket carries its own state, sealed with the caller's
 * keys. A key set is safe to share only between servers with the same identity and the same policy.
 *
 * Every seal uses a fresh random 96-bit nonce, so retire a key after 2^32 tickets. A stolen ticket
 * and the key that seals it reveal the PSK inside; the (EC)DHE exchange that `psk_dhe_ke` names
 * still protects the resumed connection.
 */
export interface SessionTicketsOptions {
  /**
   * AES-256-GCM keys, newest first.
   *
   * The first key seals every ticket, and every key opens one, so rotating means building a new
   * value with the new key first.
   */
  readonly keys: readonly Redacted.Redacted<Uint8Array>[];
  /** How long a ticket stays valid: 1 to 604800 seconds (RFC 8446 §4.6.1). */
  readonly lifetimeSeconds: number;
  /**
   * How many tickets one handshake sends, from 1 to 8.
   *
   * Omit it for 2.
   */
  readonly count?: number;
}

/** What a connection reads of a checked ticket configuration. */
interface SessionTicketsConfig {
  readonly keys: Arr.NonEmptyArray<Aead.Key<Aead.AesGcm>>;
  readonly lifetimeSeconds: number;
  readonly count: number;
}

const SessionTicketsId: unique symbol = Symbol("tls-ts/SessionTickets");

/**
 * Checked ticket keys and policy, shared by every connection.
 *
 * Build it with `makeSessionTickets`.
 */
export interface SessionTickets {
  readonly [SessionTicketsId]: SessionTicketsConfig;
}

/** What one connection's tickets record, besides the fields each ticket holds. */
export interface TicketContext {
  /** The negotiated suite, whose hash sets the length of the ticket's PSK. */
  readonly suite: SuiteSchedule;
  /** The negotiated ALPN protocol. */
  readonly protocol: Uint8Array;
  /** The hostname the credential serves, when the configuration is named. */
  readonly serverName: Option.Option<string>;
  /** Derives resumption_master_secret from the transcript hash through the client Finished (RFC 8446 §7.1). */
  readonly masterSecret: (
    transcriptHash: Uint8Array,
  ) => Effect.Effect<Uint8Array, CryptoError.CryptoError, TicketCrypto>;
  /** The handshake messages the client Finished follows. */
  readonly transcript: Uint8Array;
}

/** What issuing a ticket needs of the runtime: the schedule's hashes and MAC, and the seal's cipher. */
type TicketCrypto = Digest.Digest | Mac.Mac | Aead.Aead | SecureRandom.SecureRandom;

/**
 * Issues one connection's tickets once its client Finished verifies (RFC 8446 §4.6.1).
 *
 * A failure is the server's own cryptography failing, so the caller reports `internal_error`.
 */
export type TicketIssuer = (
  clientFinished: Uint8Array,
) => Effect.Effect<readonly Uint8Array[], CryptoError.CryptoError, TicketCrypto>;

const invalid = (reason: string) =>
  new InvalidSessionTickets({ message: `Cannot issue session tickets: ${reason}` });

/** Milliseconds since the Unix epoch, as an eight-byte big-endian value. */
const u64 = (value: number) => join(u32(Math.floor(value / 2 ** 32)), u32(value % 2 ** 32));

/**
 * Writes an optional name as a length-prefixed vector, where a zero length records none.
 *
 * A hostname is never empty, so the two cases cannot be confused.
 */
const optionalName = (name: Option.Option<string>) =>
  Option.match(name, {
    onNone: () => vector(1),
    onSome: (value) => vector(1, new TextEncoder().encode(value)),
  });

/** Writes the state a ticket seals, which only the caller's key reveals. */
const encodeState = ({
  suite,
  psk,
  ageAdd,
  issuedAtMillis,
  lifetimeSeconds,
  protocol,
  serverName,
}: TicketState) =>
  join(
    VERSION,
    u16(suite),
    vector(1, psk),
    u32(ageAdd),
    u64(issuedAtMillis),
    u32(lifetimeSeconds),
    vector(1, protocol),
    optionalName(serverName),
  );

/** Encodes one NewSessionTicket, with no extensions, so it offers no early data (RFC 8446 §4.6.1). */
const newSessionTicket = (
  lifetimeSeconds: number,
  ageAdd: number,
  nonce: Uint8Array,
  ticket: Uint8Array,
) =>
  message(
    HandshakeType.NewSessionTicket,
    u32(lifetimeSeconds),
    u32(ageAdd),
    vector(1, nonce),
    vector(2, ticket),
    vector(2),
  );

/** A fresh random 32-bit value, as ticket_age_add must be (RFC 8446 §4.6.1). */
const randomUint32 = () =>
  SecureRandom.SecureRandom.use((source) => source.intBetween(0, 0xffffffff));

/** Encrypts one ticket's state after a fresh nonce, which whoever opens the ticket reads first. */
const seal = Effect.fnUntraced(function* (key: Aead.Key<Aead.AesGcm>, state: TicketState) {
  const aead = yield* Aead.Aead;
  const nonce = yield* SecureRandom.SecureRandom.use((source) =>
    source.randomBytes(Aead.aes256Gcm.nonceLength),
  );
  const ciphertext = yield* aead.encrypt(key, encodeState(state), { nonce, aad: VERSION });
  return join(nonce, ciphertext);
});

/**
 * Checks and copies a ticket configuration. Call it once per key set, before serving.
 *
 * A key that is not 32 bytes, a lifetime outside 1 to 604800 seconds, or a count outside 1 to 8
 * fails with `InvalidSessionTickets`, which never carries key bytes.
 */
export const makeSessionTickets = Effect.fn("Tls.makeSessionTickets")(function* (
  options: SessionTicketsOptions,
) {
  const keys = yield* Effect.forEach(options.keys, (key) =>
    Aead.key(Aead.aes256Gcm, Redacted.value(key)),
  ).pipe(Effect.catchTag("CryptoError", () => Effect.fail(invalid("every key must be 32 bytes."))));
  if (!Arr.isArrayNonEmpty(keys)) return yield* invalid("it needs at least one key.");
  const count = options.count ?? DEFAULT_COUNT;
  if (
    !Number.isInteger(options.lifetimeSeconds) ||
    options.lifetimeSeconds < 1 ||
    options.lifetimeSeconds > MAX_LIFETIME_SECONDS
  ) {
    return yield* invalid("the lifetime must be 1 to 604800 seconds.");
  }
  if (!Number.isInteger(count) || count < 1 || count > MAX_COUNT) {
    return yield* invalid(`the count must be 1 to ${MAX_COUNT}.`);
  }
  const config: SessionTicketsConfig = {
    keys,
    lifetimeSeconds: options.lifetimeSeconds,
    count,
  };
  const tickets: SessionTickets = Object.freeze({ [SessionTicketsId]: Object.freeze(config) });
  return tickets;
});

/** Issues one ticket, with `nonce` as the ticket_nonce RFC 8446 §4.6.1 asks to be distinct. */
const issueTicket = Effect.fnUntraced(function* (
  { keys, lifetimeSeconds }: SessionTicketsConfig,
  { suite, protocol, serverName }: TicketContext,
  issuedAtMillis: number,
  resumptionMasterSecret: Uint8Array,
  nonce: Uint8Array,
) {
  const ageAdd = yield* randomUint32();
  const state: TicketState = {
    suite: suite.code,
    psk: yield* suite.schedule.resumptionPsk(resumptionMasterSecret, nonce),
    ageAdd,
    issuedAtMillis,
    lifetimeSeconds,
    protocol,
    serverName,
  };
  return newSessionTicket(lifetimeSeconds, ageAdd, nonce, yield* seal(keys[0], state));
});

/**
 * Builds the issuer for one connection.
 *
 * The ticket_nonce is the ticket's position in the flight, which keeps it distinct across the
 * connection (RFC 8446 §4.6.1). The issue time is one reading of the clock, so every ticket of a
 * flight carries the same age.
 */
export const ticketIssuer = (tickets: SessionTickets, context: TicketContext): TicketIssuer => {
  const config = tickets[SessionTicketsId];
  return Effect.fnUntraced(function* (clientFinished: Uint8Array) {
    const issuedAtMillis = Math.floor(yield* Clock.currentTimeMillis);
    const secret = yield* context.masterSecret(
      yield* context.suite.schedule.hash(context.transcript, clientFinished),
    );
    return yield* Effect.forEach(Arr.range(0, config.count - 1), (index) =>
      issueTicket(config, context, issuedAtMillis, secret, Uint8Array.of(index)),
    );
  });
};
