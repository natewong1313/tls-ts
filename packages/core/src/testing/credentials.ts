import { AsnParser, AsnSerializer, OctetString } from "@peculiar/asn1-schema";
import {
  AlgorithmIdentifier,
  AttributeTypeAndValue,
  AttributeValue,
  BasicConstraints,
  Certificate,
  ExtendedKeyUsage,
  Extension,
  Extensions,
  id_ce_basicConstraints,
  id_ce_extKeyUsage,
  id_ce_keyUsage,
  id_kp_clientAuth,
  id_kp_serverAuth,
  KeyUsage,
  KeyUsageFlags,
  Name,
  RelativeDistinguishedName,
  SubjectPublicKeyInfo,
  TBSCertificate,
  Validity,
  Version,
} from "@peculiar/asn1-x509";
import { Effect } from "effect";
import { Digest, KeyFormat, Signature } from "effect/crypto";

const name = (commonName: string) =>
  new Name([
    new RelativeDistinguishedName([
      new AttributeTypeAndValue({
        type: "2.5.4.3",
        value: new AttributeValue({ utf8String: commonName }),
      }),
    ]),
  ]);

const extension = (extnID: string, value: BasicConstraints | KeyUsage | ExtendedKeyUsage) =>
  new Extension({
    extnID,
    critical: true,
    extnValue: new OctetString(AsnSerializer.serialize(value)),
  });

const issuer = name("TLS Test CA");
const signatureAlgorithm = new AlgorithmIdentifier({ algorithm: "1.3.101.112" });
const validity = new Validity({
  notBefore: new Date("2025-01-01T00:00:00Z"),
  notAfter: new Date("2030-01-01T00:00:00Z"),
});

const issue = Effect.fnUntraced(function* (
  signer: Signature.PrivateKey<Signature.Ed25519>,
  spki: SubjectPublicKeyInfo,
  subject: Name,
  serial: number,
  extensions: Extensions,
  version: Version = Version.v3,
) {
  const tbsCertificate = new TBSCertificate({
    version,
    serialNumber: Uint8Array.of(serial).buffer,
    issuer,
    subject,
    signature: signatureAlgorithm,
    validity,
    subjectPublicKeyInfo: spki,
    extensions,
  });
  const bytes = new Uint8Array(AsnSerializer.serialize(tbsCertificate));
  const signature = yield* Signature.Signature.use((s) => s.sign(signer, bytes));
  return new Uint8Array(
    AsnSerializer.serialize(
      new Certificate({
        tbsCertificate,
        signatureAlgorithm,
        signatureValue: Uint8Array.from(signature).buffer,
      }),
    ),
  );
});

/** The usage extensions a test leaf certificate carries. */
export interface LeafUsage {
  /** The key usage flags, or `null` to leave the extension out. */
  readonly keyUsage?: KeyUsageFlags | null;
  /** The extended key usage OIDs, or `null` to leave the extension out. */
  readonly extendedKeyUsage?: readonly string[] | null;
  /** Write keyUsage twice, which a certificate must not do. */
  readonly duplicateKeyUsage?: boolean;
}

/** The leaf extensions a test writes, which a case changes to break one rule. */
export const leafExtensions = ({
  keyUsage = KeyUsageFlags.digitalSignature,
  extendedKeyUsage = [id_kp_clientAuth],
  duplicateKeyUsage = false,
}: LeafUsage = {}) => {
  const usage = keyUsage === null ? [] : [extension(id_ce_keyUsage, new KeyUsage(keyUsage))];
  return new Extensions([
    extension(id_ce_basicConstraints, new BasicConstraints({ cA: false })),
    ...usage,
    ...(duplicateKeyUsage ? usage : []),
    ...(extendedKeyUsage === null
      ? []
      : [extension(id_ce_extKeyUsage, new ExtendedKeyUsage([...extendedKeyUsage]))]),
  ]);
};

/** What a test leaf certificate may change besides its usage. */
export interface LeafCertificateOptions extends LeafUsage {
  readonly version?: Version;
  readonly commonName?: string;
}

/** Issues a leaf and its test root for `spki`, leaf first. */
export const certificateChain = Effect.fnUntraced(function* (
  spki: SubjectPublicKeyInfo,
  { version = Version.v3, commonName = "localhost", ...usage }: LeafCertificateOptions = {},
) {
  const signatures = yield* Signature.Signature;
  const ca = yield* signatures.generateKeyPair(Signature.ed25519);
  const root = yield* issue(
    ca.privateKey,
    AsnParser.parse(yield* KeyFormat.encode(KeyFormat.spki, ca.publicKey), SubjectPublicKeyInfo),
    issuer,
    1,
    new Extensions([
      extension(id_ce_basicConstraints, new BasicConstraints({ cA: true })),
      extension(id_ce_keyUsage, new KeyUsage(KeyUsageFlags.keyCertSign)),
    ]),
  );
  const leaf = yield* issue(
    ca.privateKey,
    spki,
    name(commonName),
    2,
    leafExtensions(usage),
    version,
  );
  return [leaf, root] as const;
});

type LeafKeyPair =
  | Signature.KeyPair<Signature.Ed25519>
  | Signature.KeyPair<Signature.Ecdsa<"P-256">>
  | Signature.KeyPair<Signature.RsaPss>;

const credentials = Effect.fnUntraced(function* ({ privateKey, publicKey }: LeafKeyPair) {
  const spki = yield* KeyFormat.encode(KeyFormat.spki, publicKey);
  const certificateChain = yield* credentialsChain(spki);
  return { certificateChain, privateKey, publicKey };
});

/** A server leaf and its test issuer, for a key pair this file generated. */
const credentialsChain = (spki: Uint8Array) =>
  certificateChain(AsnParser.parse(spki, SubjectPublicKeyInfo), {
    extendedKeyUsage: [id_kp_serverAuth],
  });

/** A fresh Ed25519 leaf and its test issuer. */
export const ed25519Credentials = Signature.Signature.use((s) =>
  s.generateKeyPair(Signature.ed25519),
).pipe(Effect.flatMap(credentials));

/** A fresh P-256 leaf and its test issuer. */
export const p256Credentials = Signature.Signature.use((s) =>
  s.generateKeyPair(Signature.ecdsaP256),
).pipe(Effect.flatMap(credentials));

/** A fresh RSA leaf and its test issuer. */
export const rsaCredentials = Signature.Signature.use((s) =>
  s.generateKeyPair(Signature.rsaPss({ hash: Digest.sha256, modulusLength: 2048 })),
).pipe(Effect.flatMap(credentials));
