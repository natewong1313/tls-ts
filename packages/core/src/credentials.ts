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
  Version,
} from "@peculiar/asn1-x509";
import { Effect, Result } from "effect";
import { KeyFormat, Signature } from "effect/crypto";
import { InvalidServerIdentity } from "./errors";
import type { ServerIdentityOptions } from "./server-identity";

const invalid = (message: string) => new InvalidServerIdentity({ message });

/** Require a DER round trip because the ASN.1 parser accepts BER and ignores trailing bytes. */
const decode = <A>(input: Uint8Array, schema: new () => A, field: string) =>
  Result.gen(function* () {
    const { value, encoded } = yield* Result.try({
      try: () => {
        const value = AsnParser.parse(input, schema);
        return { value, encoded: new Uint8Array(AsnSerializer.serialize(value)) };
      },
      catch: () => invalid(`Cannot parse ${field}.`),
    });
    if (input.length !== encoded.length || !encoded.every((byte, i) => byte === input[i])) {
      return yield* Result.fail(invalid(`Expected one DER value for ${field}.`));
    }
    return value;
  });

const parseCertificate = (bytes: Uint8Array, index: number) =>
  Result.gen(function* () {
    const name = `certificate at chain index ${index}`;
    const { tbsCertificate, signatureAlgorithm, signatureValue } = yield* decode(
      bytes,
      Certificate,
      name,
    );
    if (tbsCertificate.version !== Version.v3) {
      return yield* Result.fail(invalid(`Expected an X.509 v3 ${name}.`));
    }
    if (!signatureAlgorithm.isEqual(tbsCertificate.signature) || !signatureValue.byteLength) {
      return yield* Result.fail(invalid(`Inconsistent signature fields in ${name}.`));
    }
    const seen = new Set<string>();
    for (const { extnID, extnValue } of tbsCertificate.extensions ?? []) {
      if (seen.has(extnID)) return yield* Result.fail(invalid(`Duplicate extension in ${name}.`));
      seen.add(extnID);
      if (index !== 0) continue;
      if (extnID === id_ce_keyUsage) {
        const usage = yield* decode(new Uint8Array(extnValue.buffer), KeyUsage, "key usage");
        if (!(usage.toNumber() & KeyUsageFlags.digitalSignature)) {
          return yield* Result.fail(invalid("The leaf certificate must allow digital signatures."));
        }
      }
      if (extnID === id_ce_extKeyUsage) {
        const usage = yield* decode(
          new Uint8Array(extnValue.buffer),
          ExtendedKeyUsage,
          "extended key usage",
        );
        if (!usage.includes(id_kp_serverAuth) && !usage.includes(anyExtendedKeyUsage)) {
          return yield* Result.fail(
            invalid("The leaf certificate must allow TLS server authentication."),
          );
        }
      }
    }
    return tbsCertificate.subjectPublicKeyInfo;
  });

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
  }: Pick<ServerIdentityOptions, "privateKey"> & {
    readonly certificateChain: readonly Uint8Array[];
  }) {
    const leaf = yield* Effect.fromResult(parseCertificate(certificateChain[0], 0));
    for (let i = 1; i < certificateChain.length; i++) {
      yield* Effect.fromResult(parseCertificate(certificateChain[i], i));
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
