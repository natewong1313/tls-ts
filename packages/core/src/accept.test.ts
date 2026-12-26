import { it } from "@effect/vitest";
import { Cause, Effect, Layer, Logger, Redacted, Result } from "effect";
import { CryptoError, KeyAgreement, Signature } from "effect/crypto";
import { expect } from "vite-plus/test";
import { accept, tlsLayer, makeServerIdentity } from "./index";
import { handshakeKeys, hash, serverFinished } from "./schedule";
import { ed25519Credentials, p256Credentials, rsaCredentials } from "./testing/credentials";
import { encode, fields, frame, h2, h3, list } from "./testing/client-hello";

const setup = Effect.fnUntraced(function* (group: number) {
  const agreement = yield* KeyAgreement.KeyAgreement;
  const pair = yield* agreement.generateKeyPair(
    group === 29 ? KeyAgreement.x25519 : KeyAgreement.ecdhP256,
  );
  const signing = yield* ed25519Credentials;
  const options = {
    privateKey: signing.privateKey,
    certificateChain: signing.certificateChain,
    protocols: [h3, h2],
  } satisfies Parameters<typeof makeServerIdentity>[0];
  const identity = yield* makeServerIdentity(options);
  const clientHello = encode(
    fields(group, yield* KeyAgreement.toBytes(pair.publicKey), Uint8Array.of(7), h3),
  );
  return {
    options,
    identity,
    opening: { clientHello, transportParameters: Uint8Array.of(2) },
    pair,
    signing,
  };
});

for (const group of [29, 23]) {
  it.effect(`completes group ${group} once under concurrent delivery`, () =>
    Effect.gen(function* () {
      const { identity, opening, pair, signing } = yield* setup(group);
      const flight = yield* accept(identity, opening);
      expect(flight.protocol).toEqual(h3);
      expect(flight.peerTransportParameters).toEqual(Uint8Array.of(7));
      expect(flight.initial[0]).toBe(2);
      expect(flight.handshake[0]).toBe(8);
      const publicKey = yield* KeyAgreement.publicKey(
        pair.publicKey.algorithm,
        flight.initial.slice(58),
      );
      const shared = yield* KeyAgreement.KeyAgreement.use((a) =>
        a.deriveSharedSecret(pair.privateKey, publicKey),
      );
      const keys = yield* handshakeKeys(shared, yield* hash(opening.clientHello, flight.initial));
      expect(keys.handshake).toEqual(Redacted.value(flight.handshakeSecrets));
      const ee = frame(8, list([0, 16, 0, 5, 0, 3, 2, ...h3, 0, 57, 0, 1, 2]));
      const entries = signing.certificateChain.flatMap((cert) => [0, ...list([...cert]), 0, 0]);
      const certificate = frame(11, [0, 0, ...list(entries)]);
      const prefix = Uint8Array.of(...ee, ...certificate);
      expect(flight.handshake.slice(0, prefix.length)).toEqual(prefix);
      const signed = Uint8Array.of(
        ...new Uint8Array(64).fill(32),
        ...new TextEncoder().encode("TLS 1.3, server CertificateVerify"),
        0,
        ...(yield* hash(opening.clientHello, flight.initial, prefix)),
      );
      const cv = flight.handshake.slice(prefix.length, -36);
      expect(cv.slice(0, 8)).toEqual(Uint8Array.of(15, 0, 0, 68, 8, 7, 0, 64));
      expect(
        yield* Signature.Signature.use((s) => s.verify(signing.publicKey, cv.slice(8), signed)),
      ).toBe(true);
      const serverTag = yield* serverFinished(
        keys.handshake.server,
        yield* hash(opening.clientHello, flight.initial, prefix, cv),
      );
      expect(flight.handshake.slice(-36)).toEqual(frame(20, [...serverTag]));
      const digest = yield* hash(opening.clientHello, flight.initial, flight.handshake);
      const application = yield* keys.application(digest);
      expect(Redacted.value(flight.serverApplicationSecret)).toEqual(application.server);
      const tag = yield* serverFinished(Redacted.value(flight.handshakeSecrets).client, digest);
      const finish = flight.finish(frame(20, [...tag]));
      const attempts = yield* Effect.all([Effect.result(finish), Effect.result(finish)], {
        concurrency: 2,
      });
      expect(attempts.filter(Result.isSuccess).map((r) => Redacted.value(r.success))).toEqual([
        application.client,
      ]);
      expect(attempts.filter(Result.isFailure)).toMatchObject([{ failure: { description: 10 } }]);
    }).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("rejects invalid key shares and consumes failed Finished attempts", () =>
  Effect.gen(function* () {
    const { identity, opening } = yield* setup(29);
    for (const [group, key] of [
      [29, new Uint8Array(32)],
      [23, Uint8Array.of(4, ...new Uint8Array(64))],
    ] satisfies [number, Uint8Array][]) {
      const clientHello = encode(fields(group, key, h3, h3));
      const failure = yield* Effect.flip(accept(identity, { ...opening, clientHello }));
      expect(failure).toMatchObject({ description: 47 });
    }
    for (const [type, length, description] of [
      [20, 31, 50],
      [20, 32, 51],
      [24, 32, 10],
    ]) {
      const flight = yield* accept(identity, opening);
      const finish = flight.finish(frame(type, [...new Uint8Array(length)]));
      expect((yield* Effect.flip(finish)).description).toBe(description);
      expect((yield* Effect.flip(finish)).description).toBe(10);
    }
  }).pipe(Effect.provide(tlsLayer)),
);

const decodeEcdsa = (der: Uint8Array) => {
  expect(der[0]).toBe(48);
  expect(der[1]).toBe(der.length - 2);
  let offset = 2;
  const raw = new Uint8Array(64);
  for (const end of [32, 64]) {
    expect(der[offset++]).toBe(2);
    const length = der[offset++];
    expect(length).toBeGreaterThan(0);
    expect(der[offset]).toBeLessThan(128);
    if (der[offset] === 0 && length > 1) expect(der[offset + 1]).toBeGreaterThanOrEqual(128);
    const part = der.slice(offset, offset + length);
    const magnitude = part[0] === 0 ? part.slice(1) : part;
    expect(magnitude.length).toBeLessThanOrEqual(32);
    raw.set(magnitude, end - magnitude.length);
    offset += length;
  }
  expect(offset).toBe(der.length);
  return raw;
};

for (const { name, credentials } of [
  { name: "ECDSA", credentials: p256Credentials },
  { name: "RSA-PSS", credentials: rsaCredentials },
]) {
  it.effect(`verifies the ${name} CertificateVerify over the exact transcript`, () =>
    Effect.gen(function* () {
      const { options, opening } = yield* setup(29);
      const signatures = yield* Signature.Signature;
      const signing = yield* credentials;
      const identity = yield* makeServerIdentity({
        ...options,
        privateKey: signing.privateKey,
        certificateChain: signing.certificateChain,
      });
      const flight = yield* accept(identity, opening);
      const messages = flight.handshake;
      const next = (offset: number) =>
        offset +
        4 +
        messages[offset + 1] * 65536 +
        messages[offset + 2] * 256 +
        messages[offset + 3];
      const start = next(next(0));
      const proof = messages.slice(start, next(start));
      const ecdsa = signing.privateKey.algorithm._tag === "Ecdsa";
      expect(proof[0]).toBe(15);
      expect(proof[4] * 256 + proof[5]).toBe(ecdsa ? 0x403 : 0x804);
      expect(proof[6] * 256 + proof[7]).toBe(proof.length - 8);
      const signature = ecdsa ? decodeEcdsa(proof.slice(8)) : proof.slice(8);
      const signed = Uint8Array.of(
        ...new Uint8Array(64).fill(32),
        ...new TextEncoder().encode("TLS 1.3, server CertificateVerify"),
        0,
        ...(yield* hash(opening.clientHello, flight.initial, messages.slice(0, start))),
      );
      expect(yield* signatures.verify(signing.publicKey, signature, signed)).toBe(true);
    }).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("fills EncryptedExtensions to its limit, and treats a longer one as a defect", () =>
  Effect.gen(function* () {
    const { identity, opening } = yield* setup(29);
    const flight = yield* accept(identity, {
      ...opening,
      transportParameters: new Uint8Array(65522),
    });
    expect(flight.handshake.slice(4, 6)).toEqual(Uint8Array.of(255, 255));
    const cause = yield* Effect.sandbox(
      accept(identity, { ...opening, transportParameters: new Uint8Array(65523) }),
    ).pipe(Effect.flip);
    expect(Cause.squash(cause)).toBeInstanceOf(RangeError);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("logs why its own cryptography failed, and tells the client only that it did", () =>
  Effect.gen(function* () {
    const { identity, opening } = yield* setup(29);
    const logged: unknown[] = [];
    const error = new CryptoError.CryptoError({
      module: "Signature",
      method: "sign",
      reason: new CryptoError.InvalidKey({ description: "unusable" }),
    });
    const failing = Layer.effect(
      Signature.Signature,
      Signature.Signature.use((signatures) =>
        Effect.succeed({ ...signatures, sign: () => Effect.fail(error) }),
      ),
    );
    const logger = Logger.layer([Logger.make(({ message }) => void logged.push(message))]);
    const failure = yield* accept(identity, opening).pipe(
      Effect.flip,
      Effect.provide(Layer.merge(failing, logger)),
    );
    expect(failure).toMatchObject({ description: 80, message: "TLS cryptography failed." });
    expect(logged).toEqual([["TLS cryptography failed.", error]]);
  }).pipe(Effect.provide(tlsLayer)),
);
