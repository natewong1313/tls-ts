import { KeyAgreement } from "effect/crypto";

/** A group for key exchange (RFC 8446 §4.2.7). */
export interface NamedGroup {
  readonly id: number;
  readonly algorithm: KeyAgreement.X25519 | KeyAgreement.Ecdh<"P-256">;
  /** Whether a client's share has the length and format of the group (RFC 8446 §4.2.8.2). */
  readonly isShare: (key: Uint8Array) => boolean;
}

const UNCOMPRESSED_POINT = 4;

/** The supported groups, in the server's order of preference. */
export const NAMED_GROUPS: readonly NamedGroup[] = [
  {
    id: 29,
    algorithm: KeyAgreement.x25519,
    isShare: (key) => key.length === 32,
  },
  {
    id: 23,
    algorithm: KeyAgreement.ecdhP256,
    isShare: (key) => key.length === 65 && key[0] === UNCOMPRESSED_POINT,
  },
];
