import { Array as Arr, Clock, Effect, Option, Redacted, Result } from "effect";
import { Aead, type CryptoError, Digest, Mac, SecureRandom } from "effect/crypto";
import { InvalidSessionTickets, malformed } from "../errors";
import { HandshakeType } from "../wire/codes";
import { TlsReader } from "../wire/reader";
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

/** Bytes in the GCM tag, which `Aead` appends to every ciphertext. */
const TAG_LENGTH = 16;

/** The bytes a seal adds around the state: the AES-GCM nonce and its tag. */
const SEAL_OVERHEAD = Aead.aes256Gcm.nonceLength + TAG_LENGTH;

/** The shortest state the seal can carry: the version, the suite, a SHA-256 PSK, both times and no hostname. */
const MIN_STATE_LENGTH = 1 + 2 + (1 + 32) + 4 + 8 + 8 + 4 + 1;

/** The longest state the seal can carry: a SHA-384 PSK and a 253-byte hostname (RFC 6066 §3). */
const MAX_STATE_LENGTH = 1 + 2 + (1 + 48) + 4 + 8 + 8 + 4 + (1 + 253);

/** One ticket's state, sealed under the caller's keys. */
export interface TicketState {
  /** The suite the handshake negotiated, which a resumed handshake must share (RFC 8446 §4.6.1). */
  readonly suite: number;
  /** The PSK that a client holding this ticket resumes with (RFC 8446 §4.6.1). */
  readonly psk: Uint8Array;
  /** The value that obscures the ticket's age (RFC 8446 §4.6.1). */
  readonly ageAdd: number;
  /** When the server issued the ticket, in milliseconds since the Unix epoch. */
  readonly issuedAtMillis: number;
  /** When the full handshake behind this ticket completed, in milliseconds since the Unix epoch. */
  readonly establishedAtMillis: number;
  /** How long the ticket stays valid, in seconds (RFC 8446 §4.6.1). */
  readonly lifetimeSeconds: number;
  /** The hostname the credential served, which a resumed handshake must share (RFC 6066 §3). */
  readonly serverName: Option.Option<string>;
}

/**
 * The state of the ticket a resumed handshake continues from, once its binder verified.
 *
 * It lives no longer than the flight it is used to build, so the PSK it carries is not kept.
 */
export interface Resumption {
  /** The PSK that seeds the resumed handshake's early secret (RFC 8446 §7.1). */
  readonly psk: Uint8Array;
  /** The position in the client's identities list that ServerHello selects (RFC 8446 §4.2.11). */
  readonly selectedIdentity: number;
  /** When the full handshake this PSK descends from completed, which caps the tickets it issues. */
  readonly establishedAtMillis: number;
}

/**
 * What a caller chooses about the tickets a server issues and accepts.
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

/** The times one ticket records. */
interface TicketTimes {
  readonly issuedAtMillis: number;
  readonly establishedAtMillis: number;
  readonly lifetimeSeconds: number;
}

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
  establishedAtMillis,
  lifetimeSeconds,
  serverName,
}: TicketState) =>
  join(
    VERSION,
    u16(suite),
    vector(1, psk),
    u32(ageAdd),
    u64(issuedAtMillis),
    u64(establishedAtMillis),
    u32(lifetimeSeconds),
    optionalName(serverName),
  );

/** Milliseconds since the Unix epoch, from an eight-byte big-endian value. */
const readMillis = (cursor: TlsReader) =>
  Result.map(cursor.readBytes(8), (bytes) => bytes.reduce((value, byte) => value * 256 + byte, 0));

/** Reads the hostname the state records, where a zero length records none. */
const readOptionalName = (cursor: TlsReader) =>
  Result.map(cursor.readField(1), ({ bytes }) =>
    bytes.length === 0 ? Option.none<string>() : Option.some(new TextDecoder().decode(bytes)),
  );

/** Reads the state a ticket seals, which a version or a field this server did not write fails. */
const readState = (plaintext: Uint8Array) =>
  Result.gen(function* () {
    const cursor = new TlsReader({ bytes: plaintext, offset: 0 });
    const version = yield* cursor.readUint(1);
    if (version !== VERSION[0]) {
      return yield* malformed(`Unknown ticket format version ${version}.`);
    }
    const suite = yield* cursor.readUint(2);
    const psk = yield* cursor.readField(1, 1);
    const ageAdd = yield* cursor.readUint32();
    const issuedAtMillis = yield* readMillis(cursor);
    const establishedAtMillis = yield* readMillis(cursor);
    const lifetimeSeconds = yield* cursor.readUint32();
    const serverName = yield* readOptionalName(cursor);
    yield* cursor.end();
    return {
      suite,
      psk: psk.bytes,
      ageAdd,
      issuedAtMillis,
      establishedAtMillis,
      lifetimeSeconds,
      serverName,
    };
  });

/** The state a sealed plaintext holds, or none when it is not one this server wrote. */
const stateOf = (plaintext: Uint8Array): Option.Option<TicketState> =>
  Result.match(readState(plaintext), {
    onFailure: () => Option.none(),
    onSuccess: Option.some,
  });

/**
 * Whether an identity is a length this server's seal produces.
 *
 * It keeps a ticket from another server, or one from a retired format, away from the cipher.
 */
export const isTicketLength = (length: number) =>
  length >= SEAL_OVERHEAD + MIN_STATE_LENGTH && length <= SEAL_OVERHEAD + MAX_STATE_LENGTH;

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

/** The plaintext the first configured key opens the identity to, or none when no key opens it. */
const openWithAnyKey = Effect.fnUntraced(function* (
  keys: Arr.NonEmptyArray<Aead.Key<Aead.AesGcm>>,
  identity: Uint8Array,
) {
  const aead = yield* Aead.Aead;
  const nonce = identity.subarray(0, Aead.aes256Gcm.nonceLength);
  const ciphertext = identity.subarray(Aead.aes256Gcm.nonceLength);
  for (const key of keys) {
    const opened = yield* aead.decrypt(key, ciphertext, { nonce, aad: VERSION }).pipe(
      Effect.asSome,
      Effect.catchReason("CryptoError", "DecryptionFailed", () => Effect.succeedNone),
    );
    if (Option.isSome(opened)) return opened;
  }
  return Option.none<Uint8Array>();
});

/**
 * Opens one identity under the configured keys, and reads the state it seals (RFC 8446 §4.6.1).
 *
 * `None` means this server did not seal this identity, or sealed something it cannot read. Another
 * server's ticket, a retired key, a changed byte and a state from a format this server no longer
 * writes all land here, so a caller ignores the identity rather than reporting a defect.
 */
export const openTicket = Effect.fnUntraced(function* (
  tickets: SessionTickets,
  identity: Uint8Array,
) {
  if (!isTicketLength(identity.length)) return Option.none<TicketState>();
  const plaintext = yield* openWithAnyKey(tickets[SessionTicketsId].keys, identity);
  return Option.flatMap(plaintext, stateOf);
});

/**
 * The lifetime a new ticket may carry: the caller's, cut short so that no ticket outlives seven days
 * from the handshake that first derived its keying material (RFC 8446 §4.6.1).
 *
 * Zero means nothing is left of those seven days, so the connection issues none.
 */
const ticketLifetime = (configured: number, establishedAtMillis: number, issuedAtMillis: number) =>
  Math.max(
    0,
    Math.min(
      configured,
      Math.floor((establishedAtMillis + MAX_LIFETIME_SECONDS * 1000 - issuedAtMillis) / 1000),
    ),
  );

/** Issues one ticket, with `nonce` as the ticket_nonce RFC 8446 §4.6.1 asks to be distinct. */
const issueTicket = Effect.fnUntraced(function* (
  { keys }: SessionTicketsConfig,
  { suite, serverName }: TicketContext,
  times: TicketTimes,
  resumptionMasterSecret: Uint8Array,
  nonce: Uint8Array,
) {
  const ageAdd = yield* randomUint32();
  const state: TicketState = {
    suite: suite.code,
    psk: yield* suite.schedule.resumptionPsk(resumptionMasterSecret, nonce),
    ageAdd,
    ...times,
    serverName,
  };
  return newSessionTicket(times.lifetimeSeconds, ageAdd, nonce, yield* seal(keys[0], state));
});

/**
 * Builds the issuer for one connection.
 *
 * The ticket_nonce is the ticket's position in the flight, which keeps it distinct across the
 * connection (RFC 8446 §4.6.1). The issue time is one reading of the clock, so every ticket of a
 * flight carries the same age. A resumed connection dates its keying material from the full
 * handshake it descends from, which caps how long resumption may extend it.
 */
export const ticketIssuer = (
  tickets: SessionTickets,
  context: TicketContext,
  resumption: Option.Option<Resumption>,
): TicketIssuer => {
  const config = tickets[SessionTicketsId];
  return Effect.fnUntraced(function* (clientFinished: Uint8Array) {
    const issuedAtMillis = Math.floor(yield* Clock.currentTimeMillis);
    const establishedAtMillis = Option.match(resumption, {
      onNone: () => issuedAtMillis,
      onSome: (resumed) => resumed.establishedAtMillis,
    });
    const times: TicketTimes = {
      issuedAtMillis,
      establishedAtMillis,
      lifetimeSeconds: ticketLifetime(config.lifetimeSeconds, establishedAtMillis, issuedAtMillis),
    };
    if (times.lifetimeSeconds === 0) return [];
    const secret = yield* context.masterSecret(
      yield* context.suite.schedule.hash(context.transcript, clientFinished),
    );
    return yield* Effect.forEach(Arr.range(0, config.count - 1), (index) =>
      issueTicket(config, context, times, secret, Uint8Array.of(index)),
    );
  });
};
