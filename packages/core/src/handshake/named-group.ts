import { Option } from "effect";
import { KeyAgreement } from "effect/crypto";
import { ENCAPSULATION_KEY_LENGTH } from "../identity/kem";
import { NamedGroup } from "../wire/codes";

/** The ML-KEM-768 half of a hybrid group, whose share comes before the classical one (RFC 10024 §4.1). */
export interface Hybrid {
  /** Bytes of the client's encapsulation key, at the start of its share. */
  readonly encapsulationKeyLength: number;
}

/** The classical exchange a group runs. */
type Exchange = KeyAgreement.X25519 | KeyAgreement.Ecdh<"P-256"> | KeyAgreement.Ecdh<"P-384">;

/** A group for key exchange (RFC 8446 §4.2.7). */
export interface SupportedGroup {
  readonly id: NamedGroup;
  /** The classical exchange, whose share ends a hybrid group's share. */
  readonly algorithm: Exchange;
  /** The ML-KEM-768 encapsulation this group combines with the classical exchange. */
  readonly hybrid: Option.Option<Hybrid>;
  /** Whether a client's share has the length and format of the group (RFC 8446 §4.2.8.2, RFC 10024 §4.1). */
  readonly isShare: (key: Uint8Array) => boolean;
}

const UNCOMPRESSED_POINT = 4;

/** Bytes of one coordinate on P-256 and on P-384 (RFC 8446 §4.2.8.2). */
const P256_COORDINATE_LENGTH = 32;
const P384_COORDINATE_LENGTH = 48;

/** Whether `key` is the uncompressed point a share for a NIST curve carries (RFC 8446 §4.2.8.2). */
const isUncompressedPoint = (coordinateLength: number, key: Uint8Array) =>
  key.length === 1 + 2 * coordinateLength && key[0] === UNCOMPRESSED_POINT;

/** Bytes of an X25519 share, the length of an X25519 public key (RFC 7748 §6.1). */
const X25519_SHARE_LENGTH = 32;

const ML_KEM_768: Hybrid = { encapsulationKeyLength: ENCAPSULATION_KEY_LENGTH };

/** Bytes of a client's share for X25519MLKEM768 (RFC 10024 §4.1). */
const X25519_MLKEM768_SHARE_LENGTH = ENCAPSULATION_KEY_LENGTH + X25519_SHARE_LENGTH;

/** The groups this server can run. */
export const NAMED_GROUPS: readonly SupportedGroup[] = [
  {
    id: NamedGroup.X25519,
    algorithm: KeyAgreement.x25519,
    hybrid: Option.none(),
    isShare: (key) => key.length === X25519_SHARE_LENGTH,
  },
  {
    id: NamedGroup.SecP256r1,
    algorithm: KeyAgreement.ecdhP256,
    hybrid: Option.none(),
    isShare: (key) => isUncompressedPoint(P256_COORDINATE_LENGTH, key),
  },
  {
    id: NamedGroup.SecP384r1,
    algorithm: KeyAgreement.ecdhP384,
    hybrid: Option.none(),
    isShare: (key) => isUncompressedPoint(P384_COORDINATE_LENGTH, key),
  },
  {
    id: NamedGroup.X25519MlKem768,
    algorithm: KeyAgreement.x25519,
    hybrid: Option.some(ML_KEM_768),
    isShare: (key) => key.length === X25519_MLKEM768_SHARE_LENGTH,
  },
];

const BY_CODE = new Map<NamedGroup, SupportedGroup>(NAMED_GROUPS.map((group) => [group.id, group]));

/** The group with this code; `makeServerIdentity` refused every code this table lacks. */
const groupOf = (code: NamedGroup): SupportedGroup => {
  const group = BY_CODE.get(code);
  if (group === undefined) throw new RangeError(`No group ${code}.`);
  return group;
};

/** The groups a configuration names, in its order. */
export const groupsFor = (codes: readonly NamedGroup[]): readonly SupportedGroup[] =>
  codes.map(groupOf);
