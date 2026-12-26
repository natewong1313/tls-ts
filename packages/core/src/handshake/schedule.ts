import { Effect } from "effect";
import { Digest, Mac } from "effect/crypto";
import { HandshakeType } from "../wire/codes";
import { join, message, u16, vector } from "../wire/writer";

/** The secrets each side protects its packets with, at one encryption level. */
export interface TrafficSecrets {
  readonly client: Uint8Array;
  readonly server: Uint8Array;
}

const zero = new Uint8Array(32);
const empty = new Uint8Array();

/** The SHA-256 hash of the parts, joined. */
export const hash = (...parts: readonly Uint8Array[]) =>
  Digest.Digest.use((d) => d.digest(Digest.sha256, join(...parts)));

/**
 * Joins the transcript that follows a HelloRetryRequest.
 *
 * RFC 8446 §4.4.1 replaces ClientHello1 with a message_hash message carrying Hash(ClientHello1), so
 * the transcript continues with that message, the HelloRetryRequest, and the second ClientHello. Each
 * is a complete handshake message, which QUIC carries without a record layer (RFC 9001 §3); the
 * caller adds the messages that follow and hashes the transcript.
 */
export const retryTranscript = (first: Uint8Array, retry: Uint8Array, second: Uint8Array) =>
  Effect.map(hash(first), (digest) =>
    join(message(HandshakeType.MessageHash, digest), retry, second),
  );

const macKey = (key: Uint8Array) => Mac.key(Mac.hmacSha256, key);

/** HMAC-SHA256, which is also HKDF-Extract with the salt as its key (RFC 5869 §2.2). */
const hmac = Effect.fnUntraced(function* (secret: Uint8Array, data: Uint8Array) {
  const key = yield* macKey(secret);
  return yield* Mac.Mac.use((mac) => mac.sign(key, data));
});

/** HKDF-Expand-Label for one 32-byte block, so the expansion is a single HMAC (RFC 8446 §7.1). */
const expand = (secret: Uint8Array, label: string, context: Uint8Array) =>
  hmac(
    secret,
    join(
      u16(32),
      vector(1, new TextEncoder().encode(`tls13 ${label}`)),
      vector(1, context),
      Uint8Array.of(1),
    ),
  );

/** Moves the key schedule to its next secret (RFC 8446 §7.1). */
const derive = Effect.fnUntraced(function* (secret: Uint8Array, input: Uint8Array) {
  const salt = yield* expand(secret, "derived", yield* hash(empty));
  return yield* hmac(salt, input);
});

const traffic = (secret: Uint8Array, phase: "hs" | "ap", digest: Uint8Array) =>
  Effect.all(
    {
      client: expand(secret, `c ${phase} traffic`, digest),
      server: expand(secret, `s ${phase} traffic`, digest),
    },
    { concurrency: 2 },
  );

/**
 * Derives the handshake secrets, and returns a function that derives the application secrets.
 *
 * @param digest - The hash of ClientHello and ServerHello. `application` takes the hash of every
 * message through the server's Finished.
 */
export const handshakeKeys = Effect.fnUntraced(function* (shared: Uint8Array, digest: Uint8Array) {
  const early = yield* hmac(zero, zero);
  const secret = yield* derive(early, shared);
  const handshake = yield* traffic(secret, "hs", digest);
  const master = yield* derive(secret, zero);
  return { handshake, application: (transcript: Uint8Array) => traffic(master, "ap", transcript) };
});

/** The server's Finished verify_data for a transcript hash (RFC 8446 §4.4.4). */
export const serverFinished = Effect.fnUntraced(function* (secret: Uint8Array, digest: Uint8Array) {
  return yield* hmac(yield* expand(secret, "finished", empty), digest);
});

/** Returns a check of the client's Finished verify_data against a transcript hash. */
export const clientVerifier = Effect.fnUntraced(function* (secret: Uint8Array, digest: Uint8Array) {
  const key = yield* macKey(yield* expand(secret, "finished", empty));
  return (tag: Uint8Array) => Mac.Mac.use((mac) => mac.verify(key, tag, digest));
});
