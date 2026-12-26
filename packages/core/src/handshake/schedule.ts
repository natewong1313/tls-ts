import { Effect, Option } from "effect";
import { Digest, Mac } from "effect/crypto";
import { CipherSuite, HandshakeType } from "../wire/codes";
import { join, message, u16, vector } from "../wire/writer";

/** The secrets each side protects its packets with, at one encryption level. */
export interface TrafficSecrets {
  readonly client: Uint8Array;
  readonly server: Uint8Array;
}

const empty = new Uint8Array();

/**
 * The suite hash determines the zero input, transcript and Finished lengths (RFC 8446 §§4.4.4, 7.1).
 * Each expansion here requests one hash output, so a single HMAC block suffices.
 *
 * A retry replaces ClientHello1 with a framed message_hash containing its digest (§4.4.1).
 * The application secrets use the transcript through the server Finished, and the resumption master
 * secret the transcript through the client Finished.
 */
const makeSchedule = (mac: Mac.Algorithm) => {
  const digest = mac.hash;
  const zero = new Uint8Array(digest.outputLength);

  const hash = (...parts: readonly Uint8Array[]) =>
    Digest.Digest.use((d) => d.digest(digest, join(...parts)));

  const retryPrefix = (first: Uint8Array) =>
    Effect.map(hash(first), (value) => message(HandshakeType.MessageHash, value));

  const macKey = (key: Uint8Array) => Mac.key(mac, key);

  const hmac = Effect.fnUntraced(function* (secret: Uint8Array, data: Uint8Array) {
    const key = yield* macKey(secret);
    return yield* Mac.Mac.use((m) => m.sign(key, data));
  });

  const expand = (secret: Uint8Array, label: string, context: Uint8Array) =>
    hmac(
      secret,
      join(
        u16(digest.outputLength),
        vector(1, new TextEncoder().encode(`tls13 ${label}`)),
        vector(1, context),
        Uint8Array.of(1),
      ),
    );

  const derive = Effect.fnUntraced(function* (secret: Uint8Array, input: Uint8Array) {
    const salt = yield* expand(secret, "derived", yield* hash(empty));
    return yield* hmac(salt, input);
  });

  const traffic = (secret: Uint8Array, phase: "hs" | "ap", transcript: Uint8Array) =>
    Effect.all(
      {
        client: expand(secret, `c ${phase} traffic`, transcript),
        server: expand(secret, `s ${phase} traffic`, transcript),
      },
      { concurrency: 2 },
    );

  const earlySecret = (psk: Option.Option<Uint8Array>) =>
    hmac(
      zero,
      Option.getOrElse(psk, () => zero),
    );

  const handshakeKeys = Effect.fnUntraced(function* (
    shared: Uint8Array,
    transcript: Uint8Array,
    psk: Option.Option<Uint8Array>,
  ) {
    const secret = yield* derive(yield* earlySecret(psk), shared);
    const handshake = yield* traffic(secret, "hs", transcript);
    const master = yield* derive(secret, zero);
    return {
      handshake,
      application: (throughFinished: Uint8Array) => traffic(master, "ap", throughFinished),
      resumptionMasterSecret: (throughClientFinished: Uint8Array) =>
        expand(master, "res master", throughClientFinished),
    };
  });

  const serverFinished = Effect.fnUntraced(function* (secret: Uint8Array, transcript: Uint8Array) {
    return yield* hmac(yield* expand(secret, "finished", empty), transcript);
  });

  const clientVerifier = Effect.fnUntraced(function* (secret: Uint8Array, transcript: Uint8Array) {
    const key = yield* macKey(yield* expand(secret, "finished", empty));
    return (tag: Uint8Array) => Mac.Mac.use((m) => m.verify(key, tag, transcript));
  });

  const binderVerifier = Effect.fnUntraced(function* (psk: Uint8Array, transcript: Uint8Array) {
    const binderKey = yield* expand(
      yield* earlySecret(Option.some(psk)),
      "res binder",
      yield* hash(empty),
    );
    const key = yield* macKey(yield* expand(binderKey, "finished", empty));
    return (binder: Uint8Array) => Mac.Mac.use((m) => m.verify(key, binder, transcript));
  });

  const clientEarlyTraffic = (psk: Uint8Array, transcript: Uint8Array) =>
    Effect.flatMap(earlySecret(Option.some(psk)), (secret) =>
      expand(secret, "c e traffic", transcript),
    );

  return {
    digestLength: digest.outputLength,
    hash,
    retryPrefix,
    handshakeKeys,
    resumptionPsk: (resumptionMasterSecret: Uint8Array, nonce: Uint8Array) =>
      expand(resumptionMasterSecret, "resumption", nonce),
    serverFinished,
    clientVerifier,
    binderVerifier,
    clientEarlyTraffic,
  };
};

/**
 * The key schedule of one cipher suite.
 *
 * `retryPrefix` is the message_hash that replaces ClientHello1 after a retry (RFC 8446 §4.4.1).
 * `handshakeKeys` takes the PSK a resumed handshake uses, which seeds its early secret (§7.1), and
 * `binderVerifier` checks a client's binder with the key the "res binder" label derives (§4.2.11.2).
 * `clientEarlyTraffic` derives the client_early_traffic_secret over the whole ClientHello (§7.1).
 */
export type KeySchedule = ReturnType<typeof makeSchedule>;

export const sha256Schedule = makeSchedule(Mac.hmacSha256);

export const sha384Schedule = makeSchedule(Mac.hmacSha384);

/** A cipher suite this server can run, and the schedule its hash determines (RFC 8446 §7.1). */
export interface SuiteSchedule {
  readonly code: CipherSuite;
  readonly schedule: KeySchedule;
}

const schedules = {
  [CipherSuite.Aes128GcmSha256]: sha256Schedule,
  [CipherSuite.Aes256GcmSha384]: sha384Schedule,
  [CipherSuite.ChaCha20Poly1305Sha256]: sha256Schedule,
} satisfies Record<CipherSuite, KeySchedule>;

export const suiteFor = (code: CipherSuite): SuiteSchedule => ({ code, schedule: schedules[code] });
