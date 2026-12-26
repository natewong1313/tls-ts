import { Bytes, Effect, Option } from "effect";
import type { Client } from "./client";
import {
  type ClientHelloFields,
  clientHello,
  type Extension,
  h2,
  h3,
  type KeyShare,
  list,
} from "./client-hello";

/** A hash a resuming client can derive its schedule with. */
export type HashName = "SHA-256" | "SHA-384";

/** The client's encoded transport parameters, carried in its ClientHello. */
const CLIENT_PARAMETERS = Uint8Array.of(7);

/** `psk_dhe_ke`, the only mode this server resumes with (RFC 8446 §4.2.9). */
const PSK_DHE_KE = 1;

/** `pre_shared_key` (RFC 8446 §4.2.11). */
const PRE_SHARED_KEY = 41;

/** `psk_key_exchange_modes` (RFC 8446 §4.2.9). */
const PSK_KEY_EXCHANGE_MODES = 45;

/** `early_data` (RFC 8446 §4.2.10). */
export const EARLY_DATA: Extension = [42, []];

/** The fields every ClientHello here shares; a flow varies only its keys and its PSKs. */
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

/** A hash or an HMAC from WebCrypto, which shares no code with the package's schedule. */
const subtle = (run: (api: SubtleCrypto) => Promise<ArrayBuffer>) =>
  Effect.promise(async () => new Uint8Array(await run(crypto.subtle)));

/** A digest from WebCrypto, which shares no code with the package's schedule. */
export const digest = (name: HashName, ...parts: readonly Uint8Array[]) =>
  subtle((c) => c.digest(name, Bytes.concat(parts)));

const hmac = (name: HashName, key: Uint8Array, data: Uint8Array) =>
  Effect.flatMap(
    Effect.promise(() =>
      crypto.subtle.importKey("raw", Uint8Array.from(key), { name: "HMAC", hash: name }, false, [
        "sign",
      ]),
    ),
    (imported) => subtle((c) => c.sign("HMAC", imported, Uint8Array.from(data))),
  );

/** The hash's output length in bytes (RFC 8446 §7.1). */
export const hashLength = (name: HashName) => (name === "SHA-256" ? 32 : 48);

const zero = (name: HashName) => new Uint8Array(hashLength(name));

/** HKDF-Expand-Label for one hash output, which every label here asks for (RFC 8446 §7.1). */
const expandLabel = (name: HashName, secret: Uint8Array, label: string, context: Uint8Array) => {
  const text = new TextEncoder().encode(`tls13 ${label}`);
  const length = hashLength(name);
  return hmac(
    name,
    secret,
    Bytes.concat([
      Uint8Array.of(length >> 8, length, text.length),
      text,
      Uint8Array.of(context.length),
      context,
      Uint8Array.of(1),
    ]),
  );
};

/** Derive-Secret, whose context is the transcript hash of the messages named (RFC 8446 §7.1). */
const derive = (name: HashName, secret: Uint8Array, label: string, ...parts: Uint8Array[]) =>
  Effect.flatMap(digest(name, ...parts), (transcript) =>
    expandLabel(name, secret, label, transcript),
  );

/** HMAC over a transcript hash under the "finished" key of a base key (RFC 8446 §4.4.4). */
const finishedOverHash = (name: HashName, baseKey: Uint8Array, transcriptHash: Uint8Array) =>
  Effect.flatMap(expandLabel(name, baseKey, "finished", new Uint8Array()), (key) =>
    hmac(name, key, transcriptHash),
  );

/** verify_data over the messages named, which is how Finished and a PSK binder are computed. */
export const finishedTag = (name: HashName, baseKey: Uint8Array, ...parts: Uint8Array[]) =>
  Effect.flatMap(digest(name, ...parts), (transcript) =>
    finishedOverHash(name, baseKey, transcript),
  );

/** HKDF-Extract of the PSK, or of zeros when the handshake uses none (RFC 8446 §7.1). */
export const earlySecret = (name: HashName, psk: Option.Option<Uint8Array>) =>
  hmac(
    name,
    zero(name),
    Option.getOrElse(psk, () => zero(name)),
  );

/** The key a binder is computed with, which a resumption PSK derives with "res binder" (§7.1). */
export const binderKey = (name: HashName, psk: Uint8Array) =>
  Effect.flatMap(earlySecret(name, Option.some(psk)), (early) => derive(name, early, "res binder"));

/** client_early_traffic_secret, over the whole ClientHello (RFC 8446 §7.1). */
export const clientEarlyTrafficSecret = (
  name: HashName,
  psk: Uint8Array,
  ...parts: readonly Uint8Array[]
) =>
  Effect.flatMap(earlySecret(name, Option.some(psk)), (early) =>
    derive(name, early, "c e traffic", ...parts),
  );

/** The age a client reports for a ticket, obscured by its age add (RFC 8446 §4.2.11.1). */
export const obfuscatedAge = (ageMillis: number, ageAdd: number) => (ageMillis + ageAdd) >>> 0;

/** The binder over a transcript hash, computed as Finished is (RFC 8446 §4.2.11.2). */
export const binder = (name: HashName, psk: Uint8Array, transcriptHash: Uint8Array) =>
  Effect.flatMap(binderKey(name, psk), (key) => finishedOverHash(name, key, transcriptHash));

/** The handshake bytes before a retried ClientHello in its binder transcript (RFC 8446 §4.2.11.2). */
export const retryBefore = (name: HashName, firstHello: Uint8Array, retry: Uint8Array) =>
  Effect.map(digest(name, firstHello), (value) =>
    Bytes.concat([Uint8Array.of(254, 0, 0, hashLength(name), ...value), retry]),
  );

/** The binder over the handshake bytes it covers, which a client truncates its ClientHello to. */
export const binderFor = (name: HashName, psk: Uint8Array, ...parts: Uint8Array[]) =>
  Effect.flatMap(digest(name, ...parts), (transcriptHash) => binder(name, psk, transcriptHash));

/** One PSK identity a client offers: the ticket, the PSK behind it, and the age it reports. */
export interface PskIdentityOffer {
  readonly identity: Uint8Array;
  readonly psk: Uint8Array;
  readonly age: number;
}

/** What a ClientHello that offers PSKs carries, and what its client keeps. */
export interface PskClientHello {
  /** The complete ClientHello message. */
  readonly message: Uint8Array;
  /** The ClientHello up to the binders list, which every binder covers (RFC 8446 §4.2.11.2). */
  readonly truncated: Uint8Array;
  /** Each identity's binder, in the client's order. */
  readonly binders: readonly Uint8Array[];
}

/** A 32-bit big-endian value, as an obfuscated ticket age is written (RFC 8446 §4.2.11.1). */
const u32 = (value: number) => [value >>> 24, value >>> 16, value >>> 8, value].map((b) => b & 255);

/** An identity as the extension writes it: its bytes and the age it reports. */
export type EncodedIdentity = readonly [Uint8Array, number];

/** The pre_shared_key extension content: the identities, then the binders (RFC 8446 §4.2.11). */
const offeredPsks = (identities: readonly EncodedIdentity[], binders: readonly Uint8Array[]) => [
  ...list(identities.flatMap(([identity, age]) => [...list([...identity]), ...u32(age)])),
  ...list(binders.flatMap((binder) => [binder.length, ...binder])),
];

/** Writes a pre_shared_key extension content, which the parser must read back (RFC 8446 §4.2.11). */
export const encodeOfferedPsks = (
  identities: readonly EncodedIdentity[],
  binders: readonly Uint8Array[],
) => Uint8Array.from(offeredPsks(identities, binders));

/** The binder at the length a client writes, which a wrong length pads or cuts. */
const atLength = (bytes: Uint8Array, length: number) =>
  length <= bytes.length
    ? bytes.subarray(0, length)
    : Uint8Array.from([...bytes, ...new Uint8Array(length - bytes.length)]);

/** How a ClientHello that offers PSKs varies. */
export interface PskHelloOptions {
  readonly groups: readonly number[];
  readonly shares: readonly KeyShare[];
  readonly identities: readonly PskIdentityOffer[];
  /** The hash the binders use, which the chosen suite determines. */
  readonly hash?: HashName;
  /** The binder lengths to write, one per identity. */
  readonly binderLengths?: readonly number[];
  readonly suites?: readonly number[];
  readonly modes?: readonly number[];
  readonly protocols?: readonly Uint8Array[];
  readonly omit?: readonly number[];
  /** Extensions to write before the PSK ones, in order. */
  readonly extra?: readonly Extension[];
  /** The handshake bytes before this ClientHello in the binder transcript. */
  readonly before?: Uint8Array;
}

/**
 * Builds a ClientHello that offers PSKs, and the binder each identity must carry.
 *
 * It writes a placeholder binder, takes the ClientHello up to the binders list, computes each binder
 * over that prefix, and appends the real list. The result shares no code with the package's parser
 * or schedule.
 */
export const pskHello = Effect.fnUntraced(function* ({
  groups,
  shares,
  identities,
  hash = "SHA-256",
  binderLengths = identities.map(() => hashLength(hash)),
  suites = CLIENT_HELLO.suites,
  modes = [PSK_DHE_KE],
  protocols = CLIENT_HELLO.protocols,
  omit = [],
  extra = [],
  before = new Uint8Array(),
}: PskHelloOptions) {
  const write = (binders: readonly Uint8Array[]) =>
    clientHello({
      ...CLIENT_HELLO,
      groups,
      shares,
      suites,
      protocols,
      omit,
      extra: [
        ...extra,
        [PSK_KEY_EXCHANGE_MODES, [modes.length, ...modes]],
        [
          PRE_SHARED_KEY,
          offeredPsks(
            identities.map(({ identity, age }): EncodedIdentity => [identity, age]),
            binders,
          ),
        ],
      ],
    });
  const placeholder = write(binderLengths.map((length) => new Uint8Array(length)));
  const bindersLength = 2 + binderLengths.reduce((total, length) => total + 1 + length, 0);
  const truncated = placeholder.subarray(0, placeholder.length - bindersLength);
  const transcriptHash = yield* digest(hash, before, truncated);
  const binders = yield* Effect.forEach(identities, ({ psk }, index) =>
    Effect.map(binder(hash, psk, transcriptHash), (bytes) => atLength(bytes, binderLengths[index])),
  );
  const message = Bytes.concat([
    truncated,
    Uint8Array.from(list(binders.flatMap((bytes) => [bytes.length, ...bytes]))),
  ]);
  return { message, truncated, binders } satisfies PskClientHello;
});

/** One handshake message: its type and its body. */
export interface HandshakeMessage {
  readonly type: number;
  readonly body: Uint8Array;
}

/** Splits a handshake byte string into its messages, reading only the framing (RFC 8446 §4). */
export const messages = (bytes: Uint8Array): readonly HandshakeMessage[] => {
  const found: HandshakeMessage[] = [];
  let at = 0;
  while (at < bytes.length) {
    const length = bytes[at + 1] * 65536 + bytes[at + 2] * 256 + bytes[at + 3];
    found.push({ type: bytes[at], body: bytes.subarray(at + 4, at + 4 + length) });
    at += 4 + length;
  }
  return found;
};

/** The ServerHello a resuming client must read (RFC 8446 §4.1.3). */
export interface ServerHelloFields {
  readonly suite: number;
  readonly random: Uint8Array;
  /** The server's encoded key share. */
  readonly keyShare: Uint8Array;
  /** The identity the server selected, when it resumed (RFC 8446 §4.2.11). */
  readonly selectedIdentity: Option.Option<number>;
  /** The extensions it carried, by type. */
  readonly extensions: ReadonlyMap<number, Uint8Array>;
}

/** Reads a ServerHello, walking its framing without the package's reader (RFC 8446 §4.1.3). */
export const readServerHello = (initial: Uint8Array): ServerHelloFields => {
  const body = messages(initial)[0];
  if (body === undefined || body.type !== 2) throw new TypeError("Expected a ServerHello.");
  const bytes = body.body;
  const random = bytes.subarray(2, 34);
  const suite = bytes[35] * 256 + bytes[36];
  const extensionsLength = bytes[38] * 256 + bytes[39];
  const extensions = new Map<number, Uint8Array>();
  let at = 40;
  const end = 40 + extensionsLength;
  while (at < end) {
    const type = bytes[at] * 256 + bytes[at + 1];
    const length = bytes[at + 2] * 256 + bytes[at + 3];
    extensions.set(type, bytes.subarray(at + 4, at + 4 + length));
    at += 4 + length;
  }
  const keyShare = extensions.get(51);
  if (keyShare === undefined) throw new TypeError("The ServerHello carries no key_share.");
  const selected = extensions.get(PRE_SHARED_KEY);
  return {
    suite,
    random,
    keyShare: keyShare.subarray(4),
    selectedIdentity:
      selected === undefined ? Option.none() : Option.some(selected[0] * 256 + selected[1]),
    extensions,
  };
};

/** resumption_master_secret over the transcript through the client Finished (RFC 8446 §7.1). */
export const resumptionMasterSecret = (
  name: HashName,
  masterSecret: Uint8Array,
  ...parts: Uint8Array[]
) => derive(name, masterSecret, "res master", ...parts);

/** The PSK a ticket's nonce derives from a resumption master secret (RFC 8446 §4.6.1). */
export const resumptionPsk = (name: HashName, resumptionSecret: Uint8Array, nonce: Uint8Array) =>
  expandLabel(name, resumptionSecret, "resumption", nonce);

/** The client's view of the traffic secrets a resumed flight implies. */
export interface PskProof {
  readonly shared: Uint8Array;
  readonly masterSecret: Uint8Array;
  readonly handshake: { readonly client: Uint8Array; readonly server: Uint8Array };
  readonly application: { readonly client: Uint8Array; readonly server: Uint8Array };
  /** The Finished the client sends, which the server verifies. */
  readonly finished: Uint8Array;
  /** The Finished the server must have sent, over the flight it built. */
  readonly serverFinished: Uint8Array;
}

/** What a resuming client needs to derive the secrets and the Finished a flight implies. */
export interface PskProofOptions {
  readonly hash: HashName;
  /** The PSK the handshake resumes, or none when it is a full handshake. */
  readonly psk: Option.Option<Uint8Array>;
  /** The client whose share the server answered, which owns the group's secret. */
  readonly client: Client;
  readonly serverShare: Uint8Array;
  /** The complete messages the transcript hashes before the flight. */
  readonly before: readonly Uint8Array[];
  readonly initial: Uint8Array;
  readonly handshake: Uint8Array;
}

/**
 * Derives the traffic secrets a resumed flight implies, and both Finished messages.
 *
 * The schedule starts at the early secret the PSK seeds, so a server that derived it from a
 * different PSK, or from no PSK, disagrees at the first handshake secret.
 */
export const pskProof = Effect.fnUntraced(function* ({
  hash,
  psk,
  client,
  serverShare,
  before,
  initial,
  handshake,
}: PskProofOptions) {
  const shared = yield* client.secret(serverShare);
  const hellos = Bytes.concat([...before, initial]);
  const early = yield* earlySecret(hash, psk);
  const handshakeSecret = yield* Effect.flatMap(derive(hash, early, "derived"), (salt) =>
    hmac(hash, salt, shared),
  );
  const handshakeSecrets = {
    client: yield* derive(hash, handshakeSecret, "c hs traffic", hellos),
    server: yield* derive(hash, handshakeSecret, "s hs traffic", hellos),
  };
  const master = yield* Effect.flatMap(derive(hash, handshakeSecret, "derived"), (salt) =>
    hmac(hash, salt, zero(hash)),
  );
  const throughFlight = Bytes.concat([hellos, handshake]);
  const application = {
    client: yield* derive(hash, master, "c ap traffic", throughFlight),
    server: yield* derive(hash, master, "s ap traffic", throughFlight),
  };
  const beforeFinished = handshake.subarray(0, handshake.length - (4 + hashLength(hash)));
  const serverFinished = yield* finishedTag(hash, handshakeSecrets.server, hellos, beforeFinished);
  const framed = (verifyData: Uint8Array) =>
    Uint8Array.of(20, 0, 0, hashLength(hash), ...verifyData);
  const finished = yield* finishedTag(hash, handshakeSecrets.client, hellos, handshake);
  return {
    shared,
    masterSecret: master,
    handshake: handshakeSecrets,
    application,
    finished: framed(finished),
    serverFinished: framed(serverFinished),
  } satisfies PskProof;
});
