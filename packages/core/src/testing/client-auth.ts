import { AsnParser } from "@peculiar/asn1-schema";
import { AlgorithmIdentifier, SubjectPublicKeyInfo } from "@peculiar/asn1-x509";
import { Effect, Option } from "effect";
import { frame } from "./client-hello";
import type { Client } from "./client";
import { certificateChain, type LeafCertificateOptions } from "./credentials";
import {
  digest,
  finishedTag,
  type HashName,
  type PskProof,
  pskProof,
  readServerHello,
} from "./psk-client";

/** The key types a test client certificate can hold. */
export type ClientKeyKind = "P-256" | "P-384" | "Ed25519" | "RSA";

/** A client certificate chain and the WebCrypto key that proves possession of its leaf. */
export interface ClientCredentials {
  readonly chain: readonly Uint8Array[];
  readonly privateKey: CryptoKey;
  readonly kind: ClientKeyKind;
  /** The signature scheme the CertificateVerify names. */
  readonly scheme: number;
}

const SCHEMES = {
  "P-256": 0x0403,
  "P-384": 0x0503,
  Ed25519: 0x0807,
  RSA: 0x0804,
} satisfies Record<ClientKeyKind, number>;

const KEY_ALGORITHMS: Record<ClientKeyKind, Algorithm | EcKeyGenParams | RsaHashedKeyGenParams> = {
  "P-256": { name: "ECDSA", namedCurve: "P-256" },
  "P-384": { name: "ECDSA", namedCurve: "P-384" },
  Ed25519: { name: "Ed25519" },
  RSA: {
    name: "RSA-PSS",
    modulusLength: 2048,
    publicExponent: Uint8Array.of(1, 0, 1),
    hash: "SHA-256",
  },
};

const SIGN_ALGORITHMS: Record<ClientKeyKind, Algorithm | EcdsaParams | RsaPssParams> = {
  "P-256": { name: "ECDSA", hash: "SHA-256" },
  "P-384": { name: "ECDSA", hash: "SHA-384" },
  Ed25519: { name: "Ed25519" },
  RSA: { name: "RSA-PSS", saltLength: 32 },
};

const u16 = (value: number) => [value >> 8, value & 255];

const u24 = (value: number) => [value >>> 16, (value >>> 8) & 255, value & 255];

/** A DER length prefix, as the test certificates write one. */
const derLength = (length: number): number[] =>
  length < 0x80 ? [length] : length < 0x100 ? [0x81, length] : [0x82, length >> 8, length & 255];

/** A positive DER INTEGER from a magnitude, as the test certificates write one. */
const derInteger = (magnitude: readonly number[]): number[] => {
  const firstNonzero = magnitude.findIndex((byte) => byte !== 0);
  const value = firstNonzero === -1 ? magnitude.slice(-1) : magnitude.slice(firstNonzero);
  const sign = value[0] >= 0x80 ? [0] : [];
  return [0x02, ...derLength(value.length + sign.length), ...sign, ...value];
};

/** An RSAPublicKey whose modulus has exactly `bits` bits, with `zeros` extra leading bytes. */
const rsaPublicKey = (bits: number, zeros: number): number[] => {
  const size = Math.ceil(bits / 8);
  const magnitude = new Uint8Array(size).fill(0x11);
  const highest = (bits - 1) % 8;
  magnitude[0] = 1 << highest;
  const sign = magnitude[0] >= 0x80 ? [0] : [];
  const content = [...new Uint8Array(zeros), ...sign, ...magnitude];
  const modulus = [0x02, ...derLength(content.length), ...content];
  const body = [...modulus, ...derInteger([1, 0, 1])];
  return [0x30, ...derLength(body.length), ...body];
};

/** An rsaEncryption SubjectPublicKeyInfo with a modulus of exactly `bits` bits. */
const rsaSpki = (bits: number, zeros: number): SubjectPublicKeyInfo =>
  new SubjectPublicKeyInfo({
    algorithm: new AlgorithmIdentifier({
      algorithm: "1.2.840.113549.1.1.1",
      parameters: Uint8Array.of(5, 0).buffer,
    }),
    subjectPublicKey: Uint8Array.from(rsaPublicKey(bits, zeros)).buffer,
  });

/** A DER ECDSA-Sig-Value for a raw `r‖s` signature, as a TLS CertificateVerify carries one. */
export const ecdsaSignature = (raw: Uint8Array): Uint8Array => {
  const coordinate = (bytes: Uint8Array) => derInteger([...bytes]);
  const first = raw.subarray(0, raw.length / 2);
  const second = raw.subarray(raw.length / 2);
  const body = [...coordinate(first), ...coordinate(second)];
  return Uint8Array.from([0x30, ...derLength(body.length), ...body]);
};

/** Generates a client key, its test chain, and the signature scheme it uses. */
export const clientCredentials = (kind: ClientKeyKind, options: LeafCertificateOptions = {}) =>
  Effect.gen(function* () {
    const pair = yield* Effect.promise(() =>
      crypto.subtle.generateKey(KEY_ALGORITHMS[kind], true, ["sign", "verify"]),
    );
    if (!("privateKey" in pair)) throw new TypeError("Expected a key pair.");
    const spki = new Uint8Array(
      yield* Effect.promise(() => crypto.subtle.exportKey("spki", pair.publicKey)),
    );
    const chain = yield* certificateChain(AsnParser.parse(spki, SubjectPublicKeyInfo), options);
    return {
      chain,
      privateKey: pair.privateKey,
      kind,
      scheme: SCHEMES[kind],
    } satisfies ClientCredentials;
  });

/** A chain whose leaf holds an RSA key of exactly `bits` bits, which no key has to back. */
export const rsaChain = (bits: number, options: LeafCertificateOptions = {}, zeros = 0) =>
  certificateChain(rsaSpki(bits, zeros), options);

/** A chain whose leaf holds a P-384 key, which this server does not verify with. */
export const p384Chain = Effect.gen(function* () {
  const pair = yield* Effect.promise(() =>
    crypto.subtle.generateKey(KEY_ALGORITHMS["P-384"], true, ["sign", "verify"]),
  );
  if (!("privateKey" in pair)) throw new TypeError("Expected a key pair.");
  const spki = new Uint8Array(
    yield* Effect.promise(() => crypto.subtle.exportKey("spki", pair.publicKey)),
  );
  return yield* certificateChain(AsnParser.parse(spki, SubjectPublicKeyInfo));
});

/** What a client signs: 64 spaces, a context string, a zero, and a transcript hash (RFC 8446 §4.4.3). */
export const verifyContent = (context: string, transcriptHash: Uint8Array) =>
  Uint8Array.of(
    ...new Uint8Array(64).fill(0x20),
    ...new TextEncoder().encode(context),
    0,
    ...transcriptHash,
  );

/** Signs content with a client's WebCrypto key, and encodes the signature as TLS carries it. */
export const signContent = (
  credentials: ClientCredentials,
  content: Uint8Array,
): Effect.Effect<Uint8Array> =>
  Effect.map(
    Effect.promise(() =>
      crypto.subtle.sign(
        SIGN_ALGORITHMS[credentials.kind],
        credentials.privateKey,
        Uint8Array.from(content),
      ),
    ),
    (raw) => {
      const bytes = new Uint8Array(raw);
      return credentials.kind === "P-256" || credentials.kind === "P-384"
        ? ecdsaSignature(bytes)
        : bytes;
    },
  );

/** Signs the transcript hash a client CertificateVerify covers, with WebCrypto. */
export const signClientVerify = (
  credentials: ClientCredentials,
  transcriptHash: Uint8Array,
): Effect.Effect<Uint8Array> =>
  signContent(credentials, verifyContent("TLS 1.3, client CertificateVerify", transcriptHash));

/** A handshake message: its type, a three-byte length, and its body. */
const message = (type: number, body: readonly number[]) =>
  Uint8Array.from([type, ...u24(body.length), ...body]);

/** What a test writes differently in a client Certificate message. */
export interface CertificateMessageOptions {
  readonly context?: Uint8Array;
  /** Extension bytes to write in every CertificateEntry. */
  readonly extensions?: Uint8Array;
  /** Bytes to append inside the message, after the certificate list. */
  readonly trailing?: Uint8Array;
}

/** Encodes a client Certificate message, which shares no code with the parser. */
export const clientCertificateMessage = (
  chain: readonly Uint8Array[],
  {
    context = new Uint8Array(),
    extensions = new Uint8Array(),
    trailing = new Uint8Array(),
  }: CertificateMessageOptions = {},
) => {
  const entries = chain.flatMap((certificate) => [
    ...u24(certificate.length),
    ...certificate,
    ...u16(extensions.length),
    ...extensions,
  ]);
  return message(11, [context.length, ...context, ...u24(entries.length), ...entries, ...trailing]);
};

/** Encodes a client CertificateVerify message, which shares no code with the parser. */
export const clientCertificateVerifyMessage = (scheme: number, signature: Uint8Array) =>
  message(15, [...u16(scheme), ...u16(signature.length), ...signature]);

/** The fields of the CertificateRequest a server sent. */
export interface CertificateRequestView {
  readonly context: Uint8Array;
  /** The extension types it carried, in order. */
  readonly extensions: readonly number[];
  /** The signature schemes it offered, in order. */
  readonly schemes: readonly number[];
}

/** Reads a CertificateRequest, walking its framing without the package's reader. */
export const readCertificateRequest = (bytes: Uint8Array): CertificateRequestView => {
  if (bytes[0] !== 13) throw new TypeError("Expected a CertificateRequest.");
  const body = bytes.subarray(4);
  const contextLength = body[0];
  const context = body.subarray(1, 1 + contextLength);
  const at = 1 + contextLength;
  const extensionsLength = body[at] * 256 + body[at + 1];
  const extensions: number[] = [];
  const schemes: number[] = [];
  let cursor = at + 2;
  const end = cursor + extensionsLength;
  while (cursor < end) {
    const type = body[cursor] * 256 + body[cursor + 1];
    const length = body[cursor + 2] * 256 + body[cursor + 3];
    extensions.push(type);
    if (type === 13) {
      const list = body.subarray(cursor + 4, cursor + 4 + length);
      for (let index = 2; index < list.length; index += 2) {
        schemes.push(list[index] * 256 + list[index + 1]);
      }
    }
    cursor += 4 + length;
  }
  return { context, extensions, schemes };
};

/** The client handshake secret and the server Finished a flight implies, derived independently. */
export const clientFlightProof = Effect.fnUntraced(function* ({
  hash,
  client,
  before,
  initial,
  handshake,
}: {
  readonly hash: HashName;
  readonly client: Client;
  readonly before: readonly Uint8Array[];
  readonly initial: Uint8Array;
  readonly handshake: Uint8Array;
}) {
  return yield* pskProof({
    hash,
    psk: Option.none(),
    client,
    serverShare: readServerHello(initial).keyShare,
    before,
    initial,
    handshake,
  });
});

/** The client Finished over the messages it sent, as an independent WebCrypto HMAC computes it. */
export const clientFinished = (
  hash: HashName,
  clientHandshakeSecret: Uint8Array,
  ...parts: readonly Uint8Array[]
) => Effect.map(finishedTag(hash, clientHandshakeSecret, ...parts), (tag) => frame(20, [...tag]));

/** What a client-authenticated handshake needs of the server flight. */
export interface ClientAuthOptions {
  readonly hash: HashName;
  readonly client: Client;
  readonly before: readonly Uint8Array[];
  readonly initial: Uint8Array;
  readonly handshake: Uint8Array;
  readonly credentials: ClientCredentials;
}

/** Builds the client's Certificate, CertificateVerify and Finished for a server flight. */
export const clientAuthFlight = Effect.fnUntraced(function* ({
  hash,
  client,
  before,
  initial,
  handshake,
  credentials,
}: ClientAuthOptions) {
  const proof = yield* clientFlightProof({ hash, client, before, initial, handshake });
  const certificate = clientCertificateMessage(credentials.chain);
  const transcript = yield* digest(hash, ...before, initial, handshake, certificate);
  const signature = yield* signClientVerify(credentials, transcript);
  const certificateVerify = clientCertificateVerifyMessage(credentials.scheme, signature);
  const finished = yield* clientFinished(
    hash,
    proof.handshake.client,
    ...before,
    initial,
    handshake,
    certificate,
    certificateVerify,
  );
  return { certificate, certificateVerify, finished };
});

/** Builds the client's empty Certificate and Finished, which answers an optional request. */
export const anonymousFlight = Effect.fnUntraced(function* ({
  hash,
  client,
  before,
  initial,
  handshake,
}: Omit<ClientAuthOptions, "credentials">) {
  const proof = yield* clientFlightProof({ hash, client, before, initial, handshake });
  const certificate = clientCertificateMessage([]);
  const finished = yield* clientFinished(
    hash,
    proof.handshake.client,
    ...before,
    initial,
    handshake,
    certificate,
  );
  return { certificate, finished };
});

/** The handshake bytes a case reads, and the client application secret it expects. */
export type ClientAuthProof = PskProof;

/** A suite's hash name, as the test client's WebCrypto calls spell it. */
export const hashOf = (suite: number): HashName => (suite === 0x1302 ? "SHA-384" : "SHA-256");
