import { Bytes, Effect, Option } from "effect";
import { type CryptoError, KeyAgreement } from "effect/crypto";
import type { CipherSuite } from "../wire/codes";
import { suiteFor } from "../handshake/schedule";
import {
  type ClientHelloFields,
  clientHello,
  type Extension,
  frame,
  h2,
  h3,
  type KeyShare,
} from "./client-hello";
import { makeMlKemClient } from "./mlkem";

/** The X25519 named group (RFC 8446 §4.2.7). */
export const X25519 = 29;

/** The secp256r1 named group (RFC 8446 §4.2.7). */
export const P256 = 23;

/** The secp384r1 named group (RFC 8446 §4.2.7). */
export const P384 = 24;

/** The X25519MLKEM768 named group (RFC 10024 §7.1). */
export const X25519MLKEM768 = 4588;

/** A named group the client can generate a classical key pair for. */
export type Group = typeof X25519 | typeof P256 | typeof P384;

/** Bytes of an ML-KEM-768 ciphertext, which starts the group's server share (RFC 10024 §4.2). */
const CIPHERTEXT_LENGTH = 1088;

type CurveAlgorithm = KeyAgreement.X25519 | KeyAgreement.Ecdh<"P-256">;

const algorithmFor = (group: typeof X25519 | typeof P256): CurveAlgorithm =>
  group === X25519 ? KeyAgreement.x25519 : KeyAgreement.ecdhP256;

/** The client's encoded transport parameters, carried in its ClientHello. */
export const CLIENT_PARAMETERS = Uint8Array.of(7);

/**
 * Where the server's key share starts in a ServerHello.
 *
 * The fields before it are fixed: header, legacy_version, random, an empty session id, cipher
 * suite, compression, the extension block length, supported_versions, and the key_share header
 * (RFC 8446 §4.1.3).
 */
const SERVER_SHARE_OFFSET = 58;

/** The synthetic message that replaces ClientHello1 after a retry (RFC 8446 §4.4.1). */
export const messageHash = (digest: Uint8Array) =>
  Uint8Array.of(254, 0, 0, digest.length, ...digest);

/** The fields every ClientHello here shares; a flow varies only its groups and shares. */
const CLIENT_HELLO = {
  legacyVersion: [3, 3],
  random: new Uint8Array(32),
  session: new Uint8Array(0),
  suites: [0x1301],
  compression: [0],
  protocols: [h2, h3],
  params: CLIENT_PARAMETERS,
  omit: [],
  extra: [],
} satisfies Omit<ClientHelloFields, "groups" | "shares">;

/**
 * A ClientHello that offers h2, then h3, sends `shares`, and lists `groups` in the client's
 * preference order.
 */
export const hello = (
  groups: readonly number[],
  shares: readonly KeyShare[],
  session: Uint8Array = new Uint8Array(0),
  suites: readonly number[] = CLIENT_HELLO.suites,
  extra: readonly Extension[] = [],
) => clientHello({ ...CLIENT_HELLO, groups, shares, session, suites, extra });

/** One client key share: its group, the bytes to send, and the secret they imply. */
export interface Client {
  readonly group: Group | typeof X25519MLKEM768;
  /** The encoded share the ClientHello carries. */
  readonly key: Uint8Array;
  /** The secret the server's share for this group implies (RFC 8446 §7.4.2, RFC 10024 §4.3). */
  readonly secret: (
    serverShare: Uint8Array,
  ) => Effect.Effect<Uint8Array, CryptoError.CryptoError, KeyAgreement.KeyAgreement>;
}

/** The classical half of a client share, which agrees on its own secret. */
const classicalClient = (
  group: typeof X25519 | typeof P256,
  pair: KeyAgreement.KeyPair<CurveAlgorithm>,
  key: Uint8Array,
): Client => ({
  group,
  key,
  secret: Effect.fnUntraced(function* (serverShare) {
    const agreement = yield* KeyAgreement.KeyAgreement;
    const peer = yield* KeyAgreement.publicKey(algorithmFor(group), serverShare);
    return yield* agreement.deriveSharedSecret(pair.privateKey, peer);
  }),
});

/**
 * A P-384 client share over a WebCrypto key pair the caller holds.
 *
 * Its secret comes from `crypto.subtle`, so a test compares the server against an ECDH
 * implementation the package does not provide.
 */
const p384Client = (privateKey: CryptoKey, key: Uint8Array): Client => ({
  group: P384,
  key,
  secret: (serverShare) =>
    Effect.promise(async () => {
      const peer = await crypto.subtle.importKey(
        "raw",
        Uint8Array.from(serverShare),
        { name: "ECDH", namedCurve: "P-384" },
        false,
        [],
      );
      const secret = await crypto.subtle.deriveBits(
        { name: "ECDH", public: peer },
        privateKey,
        384,
      );
      return new Uint8Array(secret);
    }),
});

/** A fresh P-384 client key pair, whose public point is the share (RFC 8446 §4.2.8.2). */
const makeP384Client = Effect.fnUntraced(function* () {
  const keyPair = yield* Effect.promise(() =>
    crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, false, ["deriveBits"]),
  );
  const key = yield* Effect.promise(() => crypto.subtle.exportKey("raw", keyPair.publicKey));
  return p384Client(keyPair.privateKey, new Uint8Array(key));
});

/** A fresh client key share for `group`. */
export const makeClient = Effect.fnUntraced(function* (group: Group) {
  if (group === P384) return yield* makeP384Client();
  const agreement = yield* KeyAgreement.KeyAgreement;
  const pair = yield* agreement.generateKeyPair(algorithmFor(group));
  return classicalClient(group, pair, yield* KeyAgreement.toBytes(pair.publicKey));
});

/** A client share for X25519MLKEM768, and the parts it is built from. */
export interface HybridClient extends Client {
  readonly group: typeof X25519MLKEM768;
  /** The ML-KEM-768 encapsulation key, which starts the share (RFC 10024 §4.1). */
  readonly encapsulationKey: Uint8Array;
  /** The X25519 public key, which ends the share. */
  readonly x25519: Uint8Array;
}

/**
 * A fresh client share for X25519MLKEM768.
 *
 * The share is the ML-KEM-768 encapsulation key, then the X25519 public key, and the secret it
 * implies is the ML-KEM secret, then the X25519 secret (RFC 10024 §§4.1, 4.3).
 */
export const makeHybridClient = Effect.fnUntraced(function* () {
  const kem = yield* makeMlKemClient();
  const agreement = yield* KeyAgreement.KeyAgreement;
  const pair = yield* agreement.generateKeyPair(KeyAgreement.x25519);
  const classical = yield* KeyAgreement.toBytes(pair.publicKey);
  return {
    group: X25519MLKEM768,
    encapsulationKey: kem.encapsulationKey,
    x25519: classical,
    key: Bytes.concat([kem.encapsulationKey, classical]),
    secret: Effect.fnUntraced(function* (serverShare) {
      const sharedKey = yield* kem.decapsulate(serverShare.subarray(0, CIPHERTEXT_LENGTH));
      const peer = yield* KeyAgreement.publicKey(
        KeyAgreement.x25519,
        serverShare.subarray(CIPHERTEXT_LENGTH),
      );
      return Bytes.concat([sharedKey, yield* agreement.deriveSharedSecret(pair.privateKey, peer)]);
    }),
  } satisfies HybridClient;
});

/** The ClientHello that offers the client's key share, and answers a HelloRetryRequest for it. */
export const offer = (client: Client, groups: readonly number[]) =>
  hello(groups, [[client.group, client.key]]);

/** The parts of a server flight that the client's proof reads. */
export interface Flight {
  readonly cipherSuite: CipherSuite;
  /** The ServerHello. */
  readonly initial: Uint8Array;
  /** EncryptedExtensions through Finished. */
  readonly handshake: Uint8Array;
}

/**
 * The client's view of the keys a server flight implies, and the Finished it answers with.
 *
 * @param before - The complete messages the transcript hashes before the flight: the ClientHello,
 * or after a retry, message_hash, the HelloRetryRequest and the second ClientHello.
 */
export const clientProof = Effect.fnUntraced(function* (
  client: Client,
  flight: Flight,
  before: readonly Uint8Array[],
) {
  const { schedule } = suiteFor(flight.cipherSuite);
  const shared = yield* client.secret(flight.initial.slice(SERVER_SHARE_OFFSET));
  const keys = yield* schedule.handshakeKeys(
    shared,
    yield* schedule.hash(...before, flight.initial),
    Option.none(),
  );
  const throughHandshake = yield* schedule.hash(...before, flight.initial, flight.handshake);
  return {
    keys,
    shared,
    application: yield* keys.application(throughHandshake),
    finished: frame(20, [
      ...(yield* schedule.serverFinished(keys.handshake.client, throughHandshake)),
    ]),
  };
});
