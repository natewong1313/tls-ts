import { Option } from "effect";
import type { Signature } from "effect/crypto";
import { join, vector } from "../wire/writer";
import { derElement, type DerElement } from "./der";

/**
 * The key types a server signs with, and accepts in a client certificate.
 *
 * An RSA key must use SHA-256 and a 32-byte salt.
 */
export type ServerKeyAlgorithm = Signature.Ecdsa<"P-256"> | Signature.RsaPss | Signature.Ed25519;

/** How TLS names a signature algorithm and encodes its signatures (RFC 8446 §4.2.3). */
export interface SignatureScheme {
  readonly id: number;
  readonly encode: (signature: Uint8Array) => Uint8Array;
  /** Reads a signature this scheme wrote, or none when the bytes are not one. */
  readonly decode: (signature: Uint8Array) => Option.Option<Uint8Array>;
}

const DER_INTEGER = 2;
const DER_SEQUENCE = 48;
const COORDINATE_LENGTH = 32;

const derInteger = (bytes: Uint8Array) => {
  const firstNonzero = bytes.findIndex((byte) => byte !== 0);
  const magnitude = bytes.subarray(firstNonzero === -1 ? bytes.length - 1 : firstNonzero);
  const sign = new Uint8Array(magnitude[0] >= 128 ? 1 : 0);
  return join(Uint8Array.of(DER_INTEGER), vector(1, sign, magnitude));
};

const derSignature = (raw: Uint8Array) =>
  join(
    Uint8Array.of(DER_SEQUENCE),
    vector(
      1,
      derInteger(raw.subarray(0, COORDINATE_LENGTH)),
      derInteger(raw.subarray(COORDINATE_LENGTH)),
    ),
  );

/** One ECDSA coordinate's magnitude, with the leading zero a positive integer may need removed. */
const magnitude = (content: Uint8Array): Option.Option<Uint8Array> => {
  if (content.length === 0 || content.length > COORDINATE_LENGTH + 1) return Option.none();
  const [first] = content;
  if (first !== 0) return first >= 0x80 ? Option.none() : Option.some(content);
  return content.length > 1 && content[1] < 0x80 ? Option.none() : Option.some(content.subarray(1));
};

/** Reads one DER element whose length is short form, as an ECDSA coordinate's always is. */
const shortElement = (bytes: Uint8Array): Option.Option<DerElement> =>
  bytes.length < 2 || (bytes[1] & 0x80) !== 0 ? Option.none() : derElement(bytes);

/** One ECDSA-Sig-Value integer as the fixed-width coordinate a verifier expects. */
const coordinate = (bytes: Uint8Array) =>
  Option.flatMap(shortElement(bytes), (element) =>
    element.tag === DER_INTEGER
      ? Option.map(magnitude(element.content), (value) => ({
          value: join(new Uint8Array(COORDINATE_LENGTH - value.length), value),
          rest: element.rest,
        }))
      : Option.none(),
  );

/**
 * Reads a DER ECDSA-Sig-Value as the raw `r‖s` this package verifies, or none when it is not one.
 *
 * Each integer is at most 33 bytes, a leading zero only makes a 32-byte value positive, and no byte
 * follows the two integers.
 */
export const decodeEcdsaSignature = (signature: Uint8Array): Option.Option<Uint8Array> => {
  const sequence = shortElement(signature);
  if (Option.isNone(sequence)) return Option.none();
  if (sequence.value.tag !== DER_SEQUENCE || sequence.value.rest.length > 0) return Option.none();
  const first = coordinate(sequence.value.content);
  if (Option.isNone(first)) return Option.none();
  const second = coordinate(first.value.rest);
  return Option.isNone(second) || second.value.rest.length > 0
    ? Option.none()
    : Option.some(join(first.value.value, second.value.value));
};

const unchanged = (signature: Uint8Array) => signature;

/** The scheme for each key type: ecdsa_secp256r1_sha256, ed25519 and rsa_pss_rsae_sha256. */
export const SIGNATURE_SCHEMES = {
  Ecdsa: { id: 0x0403, encode: derSignature, decode: decodeEcdsaSignature },
  Ed25519: { id: 0x0807, encode: unchanged, decode: Option.some },
  RsaPss: { id: 0x0804, encode: unchanged, decode: Option.some },
} satisfies Record<ServerKeyAlgorithm["_tag"], SignatureScheme>;

/** One scheme a client certificate may use, and the leaf key type it requires. */
export interface ClientCertificateScheme {
  readonly scheme: SignatureScheme;
  readonly key: ServerKeyAlgorithm["_tag"];
}

/** The schemes a client certificate may use, in the order CertificateRequest offers them. */
export const CLIENT_CERTIFICATE_SCHEMES: readonly ClientCertificateScheme[] = [
  { scheme: SIGNATURE_SCHEMES.Ecdsa, key: "Ecdsa" },
  { scheme: SIGNATURE_SCHEMES.Ed25519, key: "Ed25519" },
  { scheme: SIGNATURE_SCHEMES.RsaPss, key: "RsaPss" },
];
