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
import type { ServerIdentityOptions } from "../identity/server-identity";
import type { ServerKeyAlgorithm } from "../identity/signature-scheme";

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
  publicKey: KeyFormat.PublicKey<ServerKeyAlgorithm>,
  subject: Name,
  serial: number,
  extensions: Extensions,
) {
  const spki = yield* KeyFormat.encode(KeyFormat.spki, publicKey);
  const tbsCertificate = new TBSCertificate({
    version: Version.v3,
    serialNumber: Uint8Array.of(serial).buffer,
    issuer,
    subject,
    signature: signatureAlgorithm,
    validity,
    subjectPublicKeyInfo: AsnParser.parse(spki, SubjectPublicKeyInfo),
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

type LeafKeyPair =
  | Signature.KeyPair<Signature.Ed25519>
  | Signature.KeyPair<Signature.Ecdsa<"P-256">>
  | Signature.KeyPair<Signature.RsaPss>;

const credentials = Effect.fnUntraced(function* ({ privateKey, publicKey }: LeafKeyPair) {
  const signatures = yield* Signature.Signature;
  const ca = yield* signatures.generateKeyPair(Signature.ed25519);

  const root = yield* issue(
    ca.privateKey,
    ca.publicKey,
    issuer,
    1,
    new Extensions([
      extension(id_ce_basicConstraints, new BasicConstraints({ cA: true })),
      extension(id_ce_keyUsage, new KeyUsage(KeyUsageFlags.keyCertSign)),
    ]),
  );
  const leaf = yield* issue(
    ca.privateKey,
    publicKey,
    name("localhost"),
    2,
    new Extensions([
      extension(id_ce_basicConstraints, new BasicConstraints({ cA: false })),
      extension(id_ce_keyUsage, new KeyUsage(KeyUsageFlags.digitalSignature)),
      extension(id_ce_extKeyUsage, new ExtendedKeyUsage([id_kp_serverAuth])),
    ]),
  );
  const certificateChain: ServerIdentityOptions["certificateChain"] = [leaf, root];
  return { certificateChain, privateKey, publicKey };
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
