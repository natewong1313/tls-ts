import { Effect, Option } from "effect";
import { KeyAgreement } from "effect/crypto";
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

/** The X25519 named group (RFC 8446 §4.2.7). */
export const X25519 = 29;

/** The secp256r1 named group (RFC 8446 §4.2.7). */
export const P256 = 23;

/** A named group the client can generate a key pair for. */
export type Group = typeof X25519 | typeof P256;

type GroupAlgorithm = KeyAgreement.X25519 | KeyAgreement.Ecdh<"P-256">;

const algorithmFor = (group: Group): GroupAlgorithm =>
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

/** One client key share: its group, the key pair behind it, and its encoded public key. */
export interface Client {
  readonly group: Group;
  readonly pair: KeyAgreement.KeyPair<GroupAlgorithm>;
  readonly key: Uint8Array;
}

/** A fresh client key share for `group`. */
export const makeClient = Effect.fnUntraced(function* (group: Group) {
  const agreement = yield* KeyAgreement.KeyAgreement;
  const pair = yield* agreement.generateKeyPair(algorithmFor(group));
  return { group, pair, key: yield* KeyAgreement.toBytes(pair.publicKey) };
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
  { pair }: Client,
  flight: Flight,
  before: readonly Uint8Array[],
) {
  const agreement = yield* KeyAgreement.KeyAgreement;
  const { schedule } = suiteFor(flight.cipherSuite);
  const peer = yield* KeyAgreement.publicKey(
    pair.publicKey.algorithm,
    flight.initial.slice(SERVER_SHARE_OFFSET),
  );
  const shared = yield* agreement.deriveSharedSecret(pair.privateKey, peer);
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
