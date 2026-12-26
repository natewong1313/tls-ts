import { it } from "@effect/vitest";
import { AsnParser, AsnSerializer, OctetString } from "@peculiar/asn1-schema";
import {
  Certificate,
  Extension,
  Extensions,
  ExtendedKeyUsage,
  KeyUsage,
  KeyUsageFlags,
  Version,
  id_ce_keyUsage,
  id_ce_extKeyUsage,
  id_kp_clientAuth,
  id_kp_serverAuth,
  anyExtendedKeyUsage,
} from "@peculiar/asn1-x509";
import { byteString, checkProperty, integer, pick } from "../testing/arbitraries";
import { Arbitrary, Effect, Option } from "effect";
import { Digest, KeyFormat, Signature } from "effect/crypto";
import { expect } from "vite-plus/test";
import { makeServerIdentity, tlsLayer } from "../index";
import { ed25519Credentials, p256Credentials, rsaCredentials } from "../testing/credentials";
import { h3 } from "../testing/client-hello";

type Options = Parameters<typeof makeServerIdentity>[0];
const check = (
  privateKey: Options["privateKey"],
  ...certificateChain: [Uint8Array, ...Uint8Array[]]
) => makeServerIdentity({ privateKey, certificateChain, protocols: [h3] });

const rewrite = (leaf: Uint8Array, change: (cert: Certificate) => void) => {
  const cert = AsnParser.parse(leaf, Certificate);
  change(cert);
  return new Uint8Array(AsnSerializer.serialize(cert));
};

const withUsage = (leaf: Uint8Array, ...values: Extension[]) =>
  rewrite(leaf, (cert) => {
    cert.tbsCertificate.extensions = new Extensions(values);
  });

const usage = (extnID: string, value: KeyUsage | ExtendedKeyUsage) =>
  new Extension({
    extnID,
    extnValue: new OctetString(AsnSerializer.serialize(value)),
  });

it.effect(
  "accepts real leaf-first chains for every signing scheme and rejects unrelated keys",
  () =>
    Effect.gen(function* () {
      for (const source of [ed25519Credentials, p256Credentials, rsaCredentials]) {
        const { certificateChain, privateKey } = yield* source;
        yield* check(privateKey, ...certificateChain);
        const other = yield* source;
        const error = yield* Effect.flip(check(other.privateKey, ...certificateChain));
        expect(error.message).toMatch(/does not match/);
      }
    }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects an incompatible signing algorithm before serving", () =>
  Effect.gen(function* () {
    const { certificateChain } = yield* ed25519Credentials;
    const { privateKey } = yield* p256Credentials;
    expect((yield* Effect.flip(check(privateKey, ...certificateChain)))._tag).toBe(
      "InvalidServerIdentity",
    );
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("requires signing and TLS server authentication whenever usage is restricted", () =>
  Effect.gen(function* () {
    const {
      certificateChain: [leaf],
      privateKey,
    } = yield* ed25519Credentials;
    const digital = usage(id_ce_keyUsage, new KeyUsage(KeyUsageFlags.digitalSignature));
    const encipher = usage(id_ce_keyUsage, new KeyUsage(KeyUsageFlags.keyEncipherment));
    const client = usage(id_ce_extKeyUsage, new ExtendedKeyUsage([id_kp_clientAuth]));
    const both = usage(
      id_ce_extKeyUsage,
      new ExtendedKeyUsage([id_kp_clientAuth, id_kp_serverAuth]),
    );
    const any = usage(id_ce_extKeyUsage, new ExtendedKeyUsage([anyExtendedKeyUsage]));
    const invalid = new Extension({ extnID: id_ce_keyUsage, extnValue: new OctetString([1, 2]) });
    for (const permitted of [[digital], [any], [both], [both, digital]]) {
      yield* check(privateKey, withUsage(leaf, ...permitted));
    }
    for (const denied of [
      [encipher],
      [client],
      [both, encipher],
      [client, digital],
      [digital, digital],
      [invalid],
    ]) {
      expect((yield* Effect.flip(check(privateKey, withUsage(leaf, ...denied))))._tag).toBe(
        "InvalidServerIdentity",
      );
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("requires v3 and consistent signature fields throughout the chain", () =>
  Effect.gen(function* () {
    const {
      certificateChain: [leaf, root],
      privateKey,
    } = yield* ed25519Credentials;
    const v2 = rewrite(root, (cert) => {
      cert.tbsCertificate.version = Version.v2;
      delete cert.tbsCertificate.extensions;
    });
    const malformed = rewrite(leaf, (cert) => {
      cert.signatureAlgorithm.algorithm = "1.3.101.113";
    });
    expect((yield* Effect.flip(check(privateKey, leaf, v2))).message).toMatch(/X.509 v3/);
    expect((yield* Effect.flip(check(privateKey, malformed))).message).toMatch(/signature fields/);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects arbitrary truncations and trailers anywhere in the chain", () =>
  Effect.gen(function* () {
    const {
      certificateChain: [leaf, issuer],
      privateKey,
    } = yield* ed25519Credentials;
    yield* checkProperty(
      Arbitrary.all({
        position: pick(["leaf", "issuer"]),
        mode: pick(["truncate", "append"]),
        index: integer(0, 65535),
        tail: byteString(1, 32),
      }),
      ["leaf", "issuer", "truncate", "append"],
      ({ position, mode, index, tail }, reached) =>
        Effect.gen(function* () {
          reached(position);
          reached(mode);
          const original = position === "leaf" ? leaf : issuer;
          const der =
            mode === "truncate"
              ? original.slice(0, index % original.length)
              : Uint8Array.of(...original, ...tail);
          const error = yield* Effect.flip(
            position === "leaf" ? check(privateKey, der, issuer) : check(privateKey, leaf, der),
          );
          expect(error._tag).toBe("InvalidServerIdentity");
        }),
      Option.some({ runs: 150 }),
    );
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect(
  "uses the imported RSA modulus size regardless of the requested key generation size",
  () =>
    Effect.gen(function* () {
      const { certificateChain } = yield* ed25519Credentials;
      const weak = yield* Signature.Signature.use((s) =>
        s.generateKeyPair(Signature.rsaPss({ hash: Digest.sha256, modulusLength: 1024 })),
      );
      const encoded = yield* KeyFormat.encode(KeyFormat.pkcs8, weak.privateKey);
      const imported = yield* KeyFormat.decodePrivate(
        KeyFormat.pkcs8,
        Signature.rsaPssSha256,
        encoded,
      );
      expect(imported.algorithm.modulusLength).toBe(1024);
      expect((yield* Effect.flip(check(imported, ...certificateChain))).message).toMatch(/2048/);
    }).pipe(Effect.provide(tlsLayer)),
);

it.effect(
  "allows an unrestricted signing certificate and rejects trailing data inside a usage extension",
  () =>
    Effect.gen(function* () {
      const {
        certificateChain: [leaf],
        privateKey,
      } = yield* ed25519Credentials;
      yield* check(
        privateKey,
        rewrite(leaf, (cert) => {
          delete cert.tbsCertificate.extensions;
        }),
      );
      const malformed = new Extension({
        extnID: id_ce_keyUsage,
        extnValue: new OctetString([3, 2, 7, 128, 0]),
      });
      expect((yield* Effect.flip(check(privateKey, withUsage(leaf, malformed)))).message).toMatch(
        /DER/,
      );
    }).pipe(Effect.provide(tlsLayer)),
);
