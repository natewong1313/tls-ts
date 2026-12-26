import type { Signature } from "effect/crypto";
import { join, vector } from "../wire/writer";

/**
 * The key types a server may sign with.
 *
 * An RSA key must use SHA-256 and a 32-byte salt.
 */
export type ServerKeyAlgorithm = Signature.Ecdsa<"P-256"> | Signature.RsaPss | Signature.Ed25519;

/** How TLS names a signature algorithm and encodes its signatures (RFC 8446 §4.2.3). */
export interface SignatureScheme {
  readonly id: number;
  readonly encode: (signature: Uint8Array) => Uint8Array;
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

const unchanged = (signature: Uint8Array) => signature;

/** The scheme for each key type: ecdsa_secp256r1_sha256, ed25519 and rsa_pss_rsae_sha256. */
export const SIGNATURE_SCHEMES = {
  Ecdsa: { id: 0x0403, encode: derSignature },
  Ed25519: { id: 0x0807, encode: unchanged },
  RsaPss: { id: 0x0804, encode: unchanged },
} satisfies Record<ServerKeyAlgorithm["_tag"], SignatureScheme>;
