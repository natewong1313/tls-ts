import { Array as Arr, Clock, Effect, Option, Redacted, Result } from "effect";
import { Aead, type CryptoError, Digest, Mac, SecureRandom } from "effect/crypto";
import { InvalidSessionTickets, malformed } from "../errors";
import { ExtensionType, HandshakeType } from "../wire/codes";
import { TlsReader } from "../wire/reader";
import { extension, join, message, snapshot, u16, u32, vector } from "../wire/writer";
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

/** The most bytes a caller may seal as the context that travels with a 0-RTT ticket. */
const MAX_CONTEXT_LENGTH = 1024;

/** The value a QUIC ticket's early_data extension carries, whatever the data size (RFC 9001 §4.6.1). */
const MAX_EARLY_DATA_SIZE = 0xffffffff;

/** The bytes a seal adds around the state: the AES-GCM nonce and its tag. */
const SEAL_OVERHEAD = Aead.aes256Gcm.nonceLength + TAG_LENGTH;

/** The shortest state the seal can carry: the version, the suite, a SHA-256 PSK, both times, no hostname and no early data. */
const MIN_STATE_LENGTH = 1 + 2 + (1 + 32) + 4 + 8 + 8 + 4 + 1 + 1;

/** The longest state the seal can carry: a SHA-384 PSK, a 253-byte hostname, a 255-byte ALPN name and a 1024-byte context. */
const MAX_STATE_LENGTH = 1 + 2 + (1 + 48) + 4 + 8 + 8 + 4 + (1 + 253) + 1 + (1 + 255) + (2 + 1024);

/** What a ticket allows about 0-RTT, sealed only in tickets that allow early data (RFC 9001 §4.6.1). */
export interface TicketEarlyData {
  /** The ALPN protocol the ticket's connection negotiated, which 0-RTT must share (RFC 8446 §4.2.10). */
  readonly alpn: Uint8Array;
  /** The caller's context, which the caller compares before accepting (RFC 9001 §4.6.3). */
  readonly context: Uint8Array;
}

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
  /** What the ticket allows about 0-RTT, when the configuration allows any (RFC 8446 §4.2.10). */
  readonly earlyData: Option.Option<TicketEarlyData>;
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
  /** When the server issued the ticket, which sets its age (RFC 8446 §8.3). */
  readonly issuedAtMillis: number;
  /** The value that obscures the ticket's age (RFC 8446 §4.6.1). */
  readonly ageAdd: number;
  /** The age the client reported, still obscured (RFC 8446 §4.2.11.1). */
  readonly obfuscatedAge: number;
  /** The verified binder of the selected identity, which no attacker can vary (RFC 8446 §8.2). */
  readonly binder: Uint8Array;
  /** What the ticket allows about 0-RTT, when it allows any. */
  readonly earlyData: Option.Option<TicketEarlyData>;
}

/** What a caller decides about one offer of 0-RTT data (RFC 8446 §4.2.10). */
export interface EarlyDataOffer {
  /** The ALPN protocol this handshake negotiated (RFC 7301 §3.2). */
  readonly protocol: Uint8Array;
  /** The hostname the ticket's connection served, when the configuration is named. */
  readonly serverName: Option.Option<string>;
  /** The caller's context sealed in the ticket, which may differ from the current one. */
  readonly context: Uint8Array;
  /** The ticket's age by the server clock, in milliseconds. */
  readonly ageMillis: number;
}

/** The record a caller must keep to accept one ClientHello at most once (RFC 8446 §8.2). */
export interface EarlyDataClaim {
  /** The verified binder of the selected identity, which no attacker can vary (RFC 8446 §8.2). */
  readonly replayKey: Uint8Array;
  /** The server time at which the freshness check alone rejects this ClientHello (RFC 8446 §8.3). */
  readonly expiresAtMillis: number;
}

/**
 * The caller's policy for 0-RTT data.
 *
 * `claim` must record the key and answer whether it is new in one step, and every server that holds
 * the keys must share that record. One process alone limits a replay to once per process.
 */
export interface EarlyData {
  /** Caller bytes sealed into every ticket this configuration issues, at most 1024. */
  readonly context: Uint8Array;
  /**
   * Whether this offer may use 0-RTT.
   *
   * Only exactly `true` accepts.
   */
  readonly approve: (offer: EarlyDataOffer) => Effect.Effect<boolean>;
  /**
   * Records the replay key and answers whether this is its first use.
   *
   * Only exactly `true` accepts.
   */
  readonly claim: (claim: EarlyDataClaim) => Effect.Effect<boolean>;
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
  /**
   * Accepts 0-RTT data, with the caller's approval and replay policy.
   *
   * Omit it to answer every `early_data` offer with a 1-RTT handshake.
   */
  readonly earlyData?: EarlyData;
}

/** What a connection reads of a checked ticket configuration. */
interface SessionTicketsConfig {
  readonly keys: Arr.NonEmptyArray<Aead.Key<Aead.AesGcm>>;
  readonly lifetimeSeconds: number;
  readonly count: number;
  readonly earlyData: Option.Option<EarlyData>;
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
  /** The ALPN protocol this connection negotiated, which a 0-RTT ticket seals (RFC 8446 §4.2.10). */
  readonly protocol: Uint8Array;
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

/** Writes what a ticket allows about 0-RTT, where a zero flag records none. */
const encodeEarlyData = (earlyData: Option.Option<TicketEarlyData>) =>
  Option.match(earlyData, {
    onNone: () => Uint8Array.of(0),
    onSome: ({ alpn, context }) => join(Uint8Array.of(1), vector(1, alpn), vector(2, context)),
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
  earlyData,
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
    encodeEarlyData(earlyData),
  );

/** Milliseconds since the Unix epoch, from an eight-byte big-endian value. */
const readMillis = (cursor: TlsReader) =>
  Result.map(cursor.readBytes(8), (bytes) => bytes.reduce((value, byte) => value * 256 + byte, 0));

/** Reads the hostname the state records, where a zero length records none. */
const readOptionalName = (cursor: TlsReader) =>
  Result.map(cursor.readField(1), ({ bytes }) =>
    bytes.length === 0 ? Option.none<string>() : Option.some(new TextDecoder().decode(bytes)),
  );

/** Reads what a ticket allows about 0-RTT, where a zero flag records none (RFC 9001 §4.6.1). */
const readEarlyData = (cursor: TlsReader) =>
  Result.gen(function* () {
    const flag = yield* cursor.readUint(1);
    if (flag === 0) return Option.none<TicketEarlyData>();
    if (flag !== 1) return yield* malformed(`Unknown ticket early data flag ${flag}.`);
    const alpn = yield* cursor.readField(1, 1, 255);
    const context = yield* cursor.readField(2, 0, MAX_CONTEXT_LENGTH);
    return Option.some<TicketEarlyData>({ alpn: alpn.bytes, context: context.bytes });
  });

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
    const earlyData = yield* readEarlyData(cursor);
    yield* cursor.end();
    return {
      suite,
      psk: psk.bytes,
      ageAdd,
      issuedAtMillis,
      establishedAtMillis,
      lifetimeSeconds,
      serverName,
      earlyData,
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

/**
 * Encodes one NewSessionTicket (RFC 8446 §4.6.1).
 *
 * A ticket that allows 0-RTT carries the early_data extension with the QUIC sentinel size; every
 * other ticket carries none (RFC 9001 §4.6.1).
 */
const newSessionTicket = (
  lifetimeSeconds: number,
  ageAdd: number,
  nonce: Uint8Array,
  ticket: Uint8Array,
  earlyData: boolean,
) =>
  message(
    HandshakeType.NewSessionTicket,
    u32(lifetimeSeconds),
    u32(ageAdd),
    vector(1, nonce),
    vector(2, ticket),
    earlyData ? vector(2, extension(ExtensionType.EarlyData, u32(MAX_EARLY_DATA_SIZE))) : vector(2),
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
 * A key that is not 32 bytes, a lifetime outside 1 to 604800 seconds, a count outside 1 to 8, or an
 * early data context longer than 1024 bytes fails with `InvalidSessionTickets`, which never carries
 * key bytes.
 */
export const makeSessionTickets = Effect.fn("Tls.makeSessionTickets")(function* (
  options: SessionTicketsOptions,
) {
  const earlyData = Option.map(Option.fromUndefinedOr(options.earlyData), (policy): EarlyData => ({
    context: snapshot(policy.context),
    approve: (offer) => policy.approve(offer),
    claim: (record) => policy.claim(record),
  }));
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
  if (Option.exists(earlyData, ({ context }) => context.length > MAX_CONTEXT_LENGTH)) {
    return yield* invalid(`the early data context must be 0 to ${MAX_CONTEXT_LENGTH} bytes.`);
  }
  const config: SessionTicketsConfig = {
    keys,
    lifetimeSeconds: options.lifetimeSeconds,
    count,
    earlyData,
  };
  const tickets: SessionTickets = Object.freeze({ [SessionTicketsId]: Object.freeze(config) });
  return tickets;
});

/** The 0-RTT policy a ticket configuration carries, or none when it accepts no early data. */
export const earlyDataPolicy = (tickets: SessionTickets) => tickets[SessionTicketsId].earlyData;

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
  { keys, earlyData }: SessionTicketsConfig,
  { suite, serverName, protocol }: TicketContext,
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
    earlyData: Option.map(earlyData, ({ context }) => ({ alpn: protocol, context })),
  };
  return newSessionTicket(
    times.lifetimeSeconds,
    ageAdd,
    nonce,
    yield* seal(keys[0], state),
    Option.isSome(earlyData),
  );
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
