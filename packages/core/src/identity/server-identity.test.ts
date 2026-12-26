import { it } from "@effect/vitest";
import { Effect, Layer, Option } from "effect";
import { Signature, WebCrypto } from "effect/crypto";
import { expect } from "vite-plus/test";
import {
  InvalidServerIdentity,
  makeServerIdentity,
  NamedGroup,
  type ServerCredentialOptions,
  type ServerNamedCredentialOptions,
  tlsLayer,
} from "../index";
import { signingIdentity } from "./server-identity";
import { h3 } from "../testing/client-hello";
import { ed25519Credentials, p256Credentials, rsaCredentials } from "../testing/credentials";

const copyChain = (
  chain: readonly [Uint8Array, ...Uint8Array[]],
): [Uint8Array, ...Uint8Array[]] => {
  const [leaf, ...rest] = chain;
  return [Uint8Array.from(leaf), ...rest.map((certificate) => Uint8Array.from(certificate))];
};

const options = Effect.map(
  ed25519Credentials,
  ({ privateKey, certificateChain }) =>
    ({
      privateKey,
      certificateChain,
      protocols: [h3],
    }) satisfies Parameters<typeof makeServerIdentity>[0],
);

it.effect("reports invalid ALPN names as a failure", () =>
  Effect.gen(function* () {
    const identity = yield* options;
    for (const protocols of [[], [new Uint8Array()], [new Uint8Array(256)]]) {
      const failure = yield* Effect.flip(makeServerIdentity({ ...identity, protocols }));
      expect(failure).toBeInstanceOf(InvalidServerIdentity);
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("reports credential failures at startup before accepting connections", () =>
  Effect.gen(function* () {
    const base = yield* options;
    const signatures = yield* Signature.Signature;
    const other = yield* signatures.generateKeyPair(Signature.ed25519);
    const rsa = yield* signatures.generateKeyPair(Signature.rsaPssSha384);
    const unusable: readonly Partial<Parameters<typeof makeServerIdentity>[0]>[] = [
      { certificateChain: [new Uint8Array()] },
      { certificateChain: [new Uint8Array(0xffffff - 8)] },
      { certificateChain: [Uint8Array.of(1, 2)] },
      { privateKey: other.privateKey },
      { privateKey: rsa.privateKey },
    ];
    for (const change of unusable) {
      const failure = yield* Effect.flip(makeServerIdentity({ ...base, ...change }));
      expect(failure).toBeInstanceOf(InvalidServerIdentity);
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("validates every credential in server order and keeps each chain isolated", () =>
  Effect.gen(function* () {
    const ed = yield* ed25519Credentials;
    const p256 = yield* p256Credentials;
    const rsa = yield* rsaCredentials;
    const credentials: [ServerCredentialOptions, ...ServerCredentialOptions[]] = [
      { certificateChain: copyChain(ed.certificateChain), privateKey: ed.privateKey },
      { certificateChain: copyChain(p256.certificateChain), privateKey: p256.privateKey },
      { certificateChain: copyChain(rsa.certificateChain), privateKey: rsa.privateKey },
    ];
    const protocols = [h3.slice()];
    const signing = signingIdentity(yield* makeServerIdentity({ protocols, credentials }));
    const encoded = signing.credentials.map(({ certificate }) => certificate.slice());
    protocols[0].fill(0);
    for (const { certificateChain } of credentials) {
      for (const certificate of certificateChain) certificate.fill(0);
    }
    expect(signing.protocols).toEqual([h3]);
    expect(signing.credentials.map(({ signatureScheme }) => signatureScheme)).toEqual([
      0x0807, 0x0403, 0x0804,
    ]);
    expect(signing.credentials.map(({ certificate }) => certificate)).toEqual(encoded);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects an invalid later credential before serving", () =>
  Effect.gen(function* () {
    const first = yield* ed25519Credentials;
    const second = yield* ed25519Credentials;
    const other = yield* ed25519Credentials;
    const mismatched: [ServerCredentialOptions, ...ServerCredentialOptions[]] = [
      { certificateChain: first.certificateChain, privateKey: first.privateKey },
      { certificateChain: second.certificateChain, privateKey: other.privateKey },
    ];
    const failure = yield* Effect.flip(
      makeServerIdentity({ protocols: [h3], credentials: mismatched }),
    );
    expect(failure).toBeInstanceOf(InvalidServerIdentity);
    expect(failure.message).toMatch(/does not match/);
    const malformed: [ServerCredentialOptions, ...ServerCredentialOptions[]] = [
      { certificateChain: first.certificateChain, privateKey: first.privateKey },
      { certificateChain: [Uint8Array.of(1, 2)], privateKey: second.privateKey },
    ];
    expect(
      yield* Effect.flip(makeServerIdentity({ protocols: [h3], credentials: malformed })),
    ).toBeInstanceOf(InvalidServerIdentity);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("keeps validated certificate and ALPN bytes isolated from callers", () =>
  Effect.gen(function* () {
    const base = yield* options;
    const protocol = h3.slice();
    const [leaf, ...issuers] = base.certificateChain;
    const certificate = Uint8Array.from(leaf);
    const signing = signingIdentity(
      yield* makeServerIdentity({
        ...base,
        protocols: [protocol],
        certificateChain: [certificate, ...issuers],
      }),
    );
    const encoded = signing.credentials[0].certificate.slice();
    protocol.fill(0);
    certificate.fill(0);
    expect(signing.protocols).toEqual([h3]);
    expect(signing.credentials[0].certificate).toEqual(encoded);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("groups named credentials by normalized hostname in server order", () =>
  Effect.gen(function* () {
    const first = yield* ed25519Credentials;
    const second = yield* p256Credentials;
    const third = yield* ed25519Credentials;
    const credentials: [ServerNamedCredentialOptions, ...ServerNamedCredentialOptions[]] = [
      { ...first, serverName: "Example.COM" },
      { ...second, serverName: "example.com" },
      { ...third, serverName: "b.example" },
    ];
    const signing = signingIdentity(yield* makeServerIdentity({ protocols: [h3], credentials }));
    expect(signing.hosts).toEqual(
      Option.some(
        new Map([
          ["example.com", [0, 1]],
          ["b.example", [2]],
        ]),
      ),
    );
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects invalid host bindings before serving", () =>
  Effect.gen(function* () {
    const credential = yield* ed25519Credentials;
    const failure = yield* Effect.flip(
      makeServerIdentity({
        protocols: [h3],
        credentials: [{ ...credential, serverName: "test." }],
      }),
    );
    expect(failure).toBeInstanceOf(InvalidServerIdentity);
  }).pipe(Effect.provide(tlsLayer)),
);

/** The WebCrypto object a runtime without ML-KEM-768 presents: every other call reaches the platform. */
const withoutMlKem = (): Crypto => {
  const { subtle } = globalThis.crypto;
  return {
    getRandomValues: (array) => globalThis.crypto.getRandomValues(array),
    randomUUID: () => globalThis.crypto.randomUUID(),
    subtle: {
      decrypt: subtle.decrypt.bind(subtle),
      deriveBits: subtle.deriveBits.bind(subtle),
      deriveKey: subtle.deriveKey.bind(subtle),
      digest: subtle.digest.bind(subtle),
      encrypt: subtle.encrypt.bind(subtle),
      exportKey: subtle.exportKey.bind(subtle),
      generateKey: subtle.generateKey.bind(subtle),
      importKey: subtle.importKey.bind(subtle),
      sign: subtle.sign.bind(subtle),
      unwrapKey: subtle.unwrapKey.bind(subtle),
      verify: subtle.verify.bind(subtle),
      wrapKey: subtle.wrapKey.bind(subtle),
    },
  };
};

it.effect("defaults to X25519 then secp256r1, and copies the groups it is given", () =>
  Effect.gen(function* () {
    const base = yield* options;
    const defaults = signingIdentity(yield* makeServerIdentity(base));
    expect(defaults.namedGroups).toEqual([NamedGroup.X25519, NamedGroup.SecP256r1]);
    const namedGroups = [NamedGroup.SecP256r1, NamedGroup.X25519];
    const signing = signingIdentity(yield* makeServerIdentity({ ...base, namedGroups }));
    namedGroups.reverse();
    expect(signing.namedGroups).toEqual([NamedGroup.SecP256r1, NamedGroup.X25519]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("reports an empty group list as a failure", () =>
  Effect.gen(function* () {
    const base = yield* options;
    const failure = yield* Effect.flip(makeServerIdentity({ ...base, namedGroups: [] }));
    expect(failure).toBeInstanceOf(InvalidServerIdentity);
    expect(failure.message).toBe("Cannot serve this identity: it needs at least one group.");
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("refuses X25519MLKEM768 on a runtime without ML-KEM-768", () =>
  Effect.gen(function* () {
    const base = yield* options;
    const refused = yield* Effect.flip(
      makeServerIdentity({
        ...base,
        namedGroups: [NamedGroup.X25519MlKem768, NamedGroup.X25519],
      }),
    );
    expect(refused).toBeInstanceOf(InvalidServerIdentity);
    expect(refused.message).toBe(
      "Cannot serve this identity: group 4588 needs ML-KEM-768, which this runtime does not provide.",
    );
    const classical = signingIdentity(yield* makeServerIdentity(base));
    expect(classical.namedGroups).toEqual([NamedGroup.X25519, NamedGroup.SecP256r1]);
  }).pipe(Effect.provide(Layer.provide(tlsLayer, WebCrypto.layer(withoutMlKem())))),
);
