import { it } from "@effect/vitest";
import { Effect, Option } from "effect";
import { Signature } from "effect/crypto";
import { expect } from "vite-plus/test";
import {
  InvalidServerIdentity,
  makeServerIdentity,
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
