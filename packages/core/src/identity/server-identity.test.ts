import { it } from "@effect/vitest";
import { Effect } from "effect";
import { Signature } from "effect/crypto";
import { expect } from "vite-plus/test";
import { InvalidServerIdentity, makeServerIdentity, tlsLayer } from "../index";
import { signingIdentity } from "./server-identity";
import { h3 } from "../testing/client-hello";
import { ed25519Credentials } from "../testing/credentials";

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
    const encoded = signing.certificate.slice();
    protocol.fill(0);
    certificate.fill(0);
    expect(signing.protocols).toEqual([h3]);
    expect(signing.certificate).toEqual(encoded);
  }).pipe(Effect.provide(tlsLayer)),
);
