import { it } from "@effect/vitest";
import { Cause, Effect } from "effect";
import { Signature } from "effect/crypto";
import { expect } from "vite-plus/test";
import { InvalidServerIdentity, makeServerIdentity, tlsLayer } from "./index";
import { h3 } from "./testing/client-hello";
import { ed25519Credentials } from "./testing/credentials";

const options = Effect.map(
  ed25519Credentials,
  ({ privateKey, certificateChain }) =>
    ({
      privateKey,
      certificateChain,
      protocols: [h3],
    }) satisfies Parameters<typeof makeServerIdentity>[0],
);

it.effect("treats invalid ALPN configuration as a defect", () =>
  Effect.gen(function* () {
    const identity = yield* options;
    for (const protocols of [[], [new Uint8Array()], [new Uint8Array(256)]]) {
      const cause = yield* makeServerIdentity({ ...identity, protocols }).pipe(
        Effect.sandbox,
        Effect.flip,
      );
      expect(Cause.squash(cause)).toBeInstanceOf(InvalidServerIdentity);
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
    const identity = yield* makeServerIdentity({
      ...base,
      protocols: [protocol],
      certificateChain: [certificate, ...issuers],
    });
    const encoded = identity.certificate.slice();
    protocol.fill(0);
    certificate.fill(0);
    identity.protocols[0].fill(0);
    identity.certificate.fill(0);
    expect(identity.protocols).toEqual([h3]);
    expect(identity.certificate).toEqual(encoded);
  }).pipe(Effect.provide(tlsLayer)),
);
