import { AsnParser, AsnSerializer } from "@peculiar/asn1-schema";
import {
  anyExtendedKeyUsage,
  Certificate,
  ExtendedKeyUsage,
  id_ce_extKeyUsage,
  id_ce_keyUsage,
  id_kp_serverAuth,
  KeyUsage,
  KeyUsageFlags,
  SubjectPublicKeyInfo,
  Version,
} from "@peculiar/asn1-x509";
import { Bytes, Effect, Result } from "effect";
import { KeyFormat, Signature } from "effect/crypto";
import { InvalidServerIdentity } from "../errors";
import type { ServerKeyAlgorithm } from "./signature-scheme";

const invalid = (message: string) => new InvalidServerIdentity({ message });

/** How a certificate check reports a broken certificate, and which usage its leaf must allow. */
export interface CertificateRules<E> {
  /** The extended key usage the leaf must allow, as the failure message names it. */
  readonly usage: string;
  /** The extended key usage OID the leaf must list, or `anyExtendedKeyUsage`. */
  readonly purpose: string;
  /** The error for a certificate that does not parse, or repeats an extension. */
  readonly malformed: (message: string) => E;
  /** The error for a leaf whose key usage or extended key usage this server cannot accept. */
  readonly unsupported: (message: string) => E;
}

/** Require a DER round trip because the ASN.1 parser accepts BER and ignores trailing bytes. */
const decode = <A, E>(
  input: Uint8Array,
  schema: new () => A,
  field: string,
  fail: (message: string) => E,
) =>
  Result.gen(function* () {
    const { value, encoded } = yield* Result.try({
      try: () => {
        const value = AsnParser.parse(input, schema);
        return { value, encoded: new Uint8Array(AsnSerializer.serialize(value)) };
      },
      catch: () => fail(`Cannot parse ${field}.`),
    });
    if (!Bytes.Equivalence(input, encoded)) {
      return yield* Result.fail(fail(`Expected one DER value for ${field}.`));
    }
    return value;
  });

/**
 * Parses one certificate and returns its subject public key.
 *
 * Every certificate must be one DER X.509 v3 value. The leaf, at index 0, must allow digital
 * signatures when it names a key usage, and the extended key usage `rules` asks for when it names
 * one. `rules` also decides the error each failure reports.
 */
export const parseCertificate = <E>(
  bytes: Uint8Array,
  index: number,
  rules: CertificateRules<E>,
): Result.Result<SubjectPublicKeyInfo, E> =>
  Result.gen(function* () {
    const name = `certificate at chain index ${index}`;
    const { tbsCertificate, signatureAlgorithm, signatureValue } = yield* decode(
      bytes,
      Certificate,
      name,
      rules.malformed,
    );
    if (tbsCertificate.version !== Version.v3) {
      return yield* Result.fail(rules.malformed(`Expected an X.509 v3 ${name}.`));
    }
    if (!signatureAlgorithm.isEqual(tbsCertificate.signature) || !signatureValue.byteLength) {
      return yield* Result.fail(rules.malformed(`Inconsistent signature fields in ${name}.`));
    }
    const seen = new Set<string>();
    for (const { extnID, extnValue } of tbsCertificate.extensions ?? []) {
      if (seen.has(extnID)) {
        return yield* Result.fail(rules.malformed(`Duplicate extension in ${name}.`));
      }
      seen.add(extnID);
      if (index !== 0) continue;
      if (extnID === id_ce_keyUsage) {
        const usage = yield* decode(
          new Uint8Array(extnValue.buffer),
          KeyUsage,
          "key usage",
          rules.malformed,
        );
        if (!(usage.toNumber() & KeyUsageFlags.digitalSignature)) {
          return yield* Result.fail(
            rules.unsupported("The leaf certificate must allow digital signatures."),
          );
        }
      }
      if (extnID === id_ce_extKeyUsage) {
        const usage = yield* decode(
          new Uint8Array(extnValue.buffer),
          ExtendedKeyUsage,
          "extended key usage",
          rules.malformed,
        );
        if (!usage.includes(rules.purpose) && !usage.includes(anyExtendedKeyUsage)) {
          return yield* Result.fail(
            rules.unsupported(`The leaf certificate must allow TLS ${rules.usage}.`),
          );
        }
      }
    }
    return tbsCertificate.subjectPublicKeyInfo;
  });

/** The checks a configured server certificate must pass, which all report `InvalidServerIdentity`. */
const SERVER_CERTIFICATE_RULES: CertificateRules<InvalidServerIdentity> = {
  usage: "server authentication",
  purpose: id_kp_serverAuth,
  malformed: invalid,
  unsupported: invalid,
};

/** Sign outside the TLS transcript domain so a non-extractable key can prove it matches the leaf. */
const keyCheck = new TextEncoder().encode("tls-ts server credential check");

/**
 * Checks a configured chain and the leaf's signing capability before the first handshake.
 *
 * The peer still verifies the certification path, names and dates.
 */
export const validateCredentials = Effect.fn("Tls.validateCredentials")(
  function* ({
    certificateChain,
    privateKey,
  }: {
    readonly certificateChain: readonly Uint8Array[];
    readonly privateKey: Signature.PrivateKey<ServerKeyAlgorithm>;
  }) {
    const leaf = yield* Effect.fromResult(
      parseCertificate(certificateChain[0], 0, SERVER_CERTIFICATE_RULES),
    );
    for (let i = 1; i < certificateChain.length; i++) {
      yield* Effect.fromResult(parseCertificate(certificateChain[i], i, SERVER_CERTIFICATE_RULES));
    }
    const spki = new Uint8Array(AsnSerializer.serialize(leaf));
    const publicKey = yield* KeyFormat.decodePublic(KeyFormat.spki, privateKey.algorithm, spki);
    const signatures = yield* Signature.Signature;
    const signature = yield* signatures.sign(privateKey, keyCheck);
    if (!(yield* signatures.verify(publicKey, signature, keyCheck))) {
      return yield* invalid("The private key does not match the leaf certificate.");
    }
  },
  Effect.catchTag("CryptoError", () =>
    Effect.fail(invalid("Cannot use the leaf certificate with this signing key.")),
  ),
);
