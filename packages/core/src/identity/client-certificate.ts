import { AsnSerializer } from "@peculiar/asn1-schema";
import { id_kp_clientAuth, type SubjectPublicKeyInfo } from "@peculiar/asn1-x509";
import { Effect, Option, Result } from "effect";
import { Digest, KeyFormat, Signature } from "effect/crypto";
import { Alert, alert, illegal, refuse, type TlsAlert } from "../errors";
import { HandshakeType } from "../wire/codes";
import { readMessage, TlsReader } from "../wire/reader";
import { join, snapshot } from "../wire/writer";
import { parseCertificate, type CertificateRules } from "./credentials";
import { derElement } from "./der";
import {
  CLIENT_CERTIFICATE_SCHEMES,
  type ClientCertificateScheme,
  type ServerKeyAlgorithm,
} from "./signature-scheme";

/** The leaf's public key, and the key type its CertificateVerify must name. */
export interface ClientLeaf {
  readonly algorithm: ServerKeyAlgorithm;
  readonly publicKey: Signature.PublicKey<ServerKeyAlgorithm>;
}

/** A client's DER chain, and the leaf key its CertificateVerify must use. */
export interface ClientCertificate {
  /** DER certificates, leaf first, copied out of the message. */
  readonly chain: readonly Uint8Array[];
  readonly leaf: ClientLeaf;
}

/** The DER algorithm identifiers a leaf key may name. */
const RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const ED25519 = "1.3.101.112";

/** The RSA modulus this server accepts, in bits (Go's `crypto/tls` uses the same bound). */
const MIN_RSA_BITS = 2048;
const MAX_RSA_BITS = 8192;

const DER_SEQUENCE = 48;
const DER_INTEGER = 2;

const badCertificate = (message: string) => alert(Alert.BadCertificate, message);

const unsupportedCertificate = (message: string) => alert(Alert.UnsupportedCertificate, message);

/** The checks a client certificate must pass, which RFC 8446 §6.2 names separately. */
const CLIENT_CERTIFICATE_RULES: CertificateRules<TlsAlert> = {
  usage: "client authentication",
  purpose: id_kp_clientAuth,
  malformed: badCertificate,
  unsupported: unsupportedCertificate,
};

/** The bits in an RSAPublicKey modulus, or none when the bytes are not one. */
const rsaModulusBits = (publicKey: Uint8Array): Option.Option<number> => {
  const sequence = derElement(publicKey);
  if (Option.isNone(sequence) || sequence.value.tag !== DER_SEQUENCE) return Option.none();
  const modulus = derElement(sequence.value.content);
  if (Option.isNone(modulus) || modulus.value.tag !== DER_INTEGER) return Option.none();
  const bytes = modulus.value.content;
  const first = bytes.findIndex((byte) => byte !== 0);
  return first === -1
    ? Option.some(0)
    : Option.some((bytes.length - first) * 8 - (Math.clz32(bytes[first]) - 24));
};

/** The algorithm to import a leaf's key with; the import rejects an EC curve this server does not use. */
const leafAlgorithm = (spki: SubjectPublicKeyInfo): Result.Result<ServerKeyAlgorithm, TlsAlert> => {
  const { algorithm } = spki;
  if (algorithm.algorithm === ED25519) return Result.succeed(Signature.ed25519);
  if (algorithm.algorithm === EC_PUBLIC_KEY) return Result.succeed(Signature.ecdsaP256);
  if (algorithm.algorithm !== RSA_ENCRYPTION) {
    return refuse(
      Alert.UnsupportedCertificate,
      `Unsupported client certificate key algorithm ${algorithm.algorithm}.`,
    );
  }
  return Option.match(rsaModulusBits(new Uint8Array(spki.subjectPublicKey)), {
    onNone: () =>
      refuse(Alert.UnsupportedCertificate, "The client certificate's RSA key does not parse."),
    onSome: (bits) =>
      bits < MIN_RSA_BITS || bits > MAX_RSA_BITS
        ? refuse(
            Alert.UnsupportedCertificate,
            `A client RSA key must be ${MIN_RSA_BITS} to ${MAX_RSA_BITS} bits.`,
          )
        : Result.succeed(Signature.rsaPss({ hash: Digest.sha256, modulusLength: bits })),
  });
};

/** Imports a leaf's public key with the algorithm its SubjectPublicKeyInfo names. */
const readLeaf = Effect.fnUntraced(function* (spki: SubjectPublicKeyInfo) {
  const algorithm = yield* Effect.fromResult(leafAlgorithm(spki));
  const der = new Uint8Array(AsnSerializer.serialize(spki));
  const publicKey = yield* KeyFormat.decodePublic(KeyFormat.spki, algorithm, der).pipe(
    Effect.catchReason("CryptoError", "InvalidKey", () =>
      Effect.fail(
        unsupportedCertificate(
          "The client certificate's key is not one this server verifies with.",
        ),
      ),
    ),
  );
  return { algorithm, publicKey } satisfies ClientLeaf;
});

/** Reads one CertificateEntry, whose extensions this server never requested (RFC 8446 §4.2). */
const readEntry = (cursor: TlsReader) =>
  Result.gen(function* () {
    const certificate = yield* cursor.readField(3, 1);
    const extensions = yield* cursor.readField(2);
    if (extensions.bytes.length > 0) {
      return yield* refuse(
        Alert.UnsupportedExtension,
        "The client certificate carries an extension this server did not request.",
      );
    }
    return snapshot(certificate.bytes);
  });

/** Reads the chain a client's Certificate message carries, which may be empty (RFC 8446 §4.4.2). */
export const readClientCertificate = (message: Uint8Array) =>
  Result.gen(function* () {
    const body = yield* readMessage(message, HandshakeType.Certificate);
    const context = yield* body.readField(1);
    if (context.bytes.length > 0) {
      return yield* illegal("The client Certificate carries a non-empty request context.");
    }
    const list = yield* body.readVector(3);
    yield* body.end();
    const chain: Uint8Array[] = [];
    while (list.remaining > 0) chain.push(yield* readEntry(list));
    return chain;
  });

/**
 * Reads a client's Certificate message into its chain and the leaf key to verify with.
 *
 * `None` means the client sent no certificate. A chain that is not one DER X.509 v3 value per
 * certificate, or whose leaf usage or key this server cannot accept, fails with the alert RFC 8446
 * §6.2 names.
 */
export const clientCertificate = Effect.fnUntraced(function* (message: Uint8Array) {
  const chain = yield* Effect.fromResult(readClientCertificate(message));
  if (chain.length === 0) return Option.none<ClientCertificate>();
  const spki = yield* Effect.fromResult(parseCertificate(chain[0], 0, CLIENT_CERTIFICATE_RULES));
  for (let index = 1; index < chain.length; index++) {
    yield* Effect.fromResult(parseCertificate(chain[index], index, CLIENT_CERTIFICATE_RULES));
  }
  return Option.some({ chain, leaf: yield* readLeaf(spki) } satisfies ClientCertificate);
});

/** The context string a client's CertificateVerify signs (RFC 8446 §4.4.3). */
const CLIENT_VERIFY_CONTEXT = new TextEncoder().encode("TLS 1.3, client CertificateVerify\0");

/** What a client signs: 64 spaces, the context string, and the transcript hash (RFC 8446 §4.4.3). */
const clientVerifyContent = (transcriptHash: Uint8Array) =>
  join(new Uint8Array(64).fill(0x20), CLIENT_VERIFY_CONTEXT, transcriptHash);

/** The scheme and signature of a client's CertificateVerify message (RFC 8446 §4.4.3). */
interface ClientCertificateVerify {
  readonly scheme: number;
  readonly signature: Uint8Array;
}

/** Reads a CertificateVerify message's scheme and signature, without checking either. */
export const readClientCertificateVerify = (message: Uint8Array) =>
  Result.gen(function* () {
    const body = yield* readMessage(message, HandshakeType.CertificateVerify);
    const scheme = yield* body.readUint(2);
    const signature = yield* body.readField(2);
    yield* body.end();
    return { scheme, signature: signature.bytes } satisfies ClientCertificateVerify;
  });

/** The scheme this server offered that `id` names, or none when it offered no such scheme. */
const offeredScheme = (id: number): Option.Option<ClientCertificateScheme> =>
  Option.fromUndefinedOr(CLIENT_CERTIFICATE_SCHEMES.find(({ scheme }) => scheme.id === id));

/**
 * Proves the client holds the leaf key, over the transcript through its Certificate.
 *
 * A scheme this server did not offer, or one that does not fit the leaf key, is `illegal_parameter`
 * (RFC 8446 §4.4.3). A signature that does not verify, including a badly encoded ECDSA one, is
 * `decrypt_error`.
 */
export const verifyClientCertificateVerify = Effect.fnUntraced(function* (
  message: Uint8Array,
  leaf: ClientLeaf,
  transcriptHash: Uint8Array,
) {
  const { scheme, signature } = yield* Effect.fromResult(readClientCertificateVerify(message));
  const offered = yield* Option.match(offeredScheme(scheme), {
    onNone: () =>
      alert(
        Alert.IllegalParameter,
        "The client CertificateVerify names a scheme this server did not offer.",
      ),
    onSome: (value) =>
      value.key === leaf.algorithm._tag
        ? Effect.succeed(value)
        : alert(
            Alert.IllegalParameter,
            "The client CertificateVerify scheme does not fit the client certificate's key.",
          ),
  });
  const decoded = yield* Option.match(offered.scheme.decode(signature), {
    onNone: () =>
      alert(Alert.DecryptError, "The client CertificateVerify signature is not a DER ECDSA one."),
    onSome: Effect.succeed,
  });
  const verified = yield* Signature.Signature.use((signatures) =>
    signatures.verify(leaf.publicKey, decoded, clientVerifyContent(transcriptHash)),
  );
  if (!verified) {
    return yield* alert(
      Alert.DecryptError,
      "The client CertificateVerify signature does not verify.",
    );
  }
});
