import { it } from "@effect/vitest";
import { Cause, Effect, Layer, Logger, Redacted, Result } from "effect";
import { CryptoError, KeyAgreement, Signature } from "effect/crypto";
import { expect } from "vite-plus/test";
import { CipherSuite, ConnectionEvent, makeServerIdentity, tlsLayer } from "../index";
import { openConnection } from "../testing/connection";
import { ed25519Credentials, p256Credentials, rsaCredentials } from "../testing/credentials";
import {
  encode,
  fields,
  frame,
  h2,
  h3,
  list,
  serverName,
  standard,
  word,
} from "../testing/client-hello";
import { suiteFor } from "./schedule";

/** The suites a ClientHello here offers, so the server's configuration decides between them. */
const OFFERED = [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384] as const;

const setup = Effect.fnUntraced(function* (group: number, suite: CipherSuite) {
  const agreement = yield* KeyAgreement.KeyAgreement;
  const pair = yield* agreement.generateKeyPair(
    group === 29 ? KeyAgreement.x25519 : KeyAgreement.ecdhP256,
  );
  const signing = yield* ed25519Credentials;
  const options = {
    privateKey: signing.privateKey,
    certificateChain: signing.certificateChain,
    protocols: [h3, h2],
    cipherSuites: [suite],
  } satisfies Parameters<typeof makeServerIdentity>[0];
  const identity = yield* makeServerIdentity(options);
  const clientHello = encode(
    fields(group, yield* KeyAgreement.toBytes(pair.publicKey), Uint8Array.of(7), h3),
    new Uint8Array(0),
    OFFERED,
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
  for (const suite of OFFERED) {
    it.effect(
      `completes group ${group} under cipher suite ${suite} once under concurrent delivery`,
      () =>
        Effect.gen(function* () {
          const { identity, opening, pair, signing } = yield* setup(group, suite);
          const schedule = suiteFor(suite).schedule;
          const finishedLength = 4 + schedule.digestLength;
          const { connection, flight } = yield* openConnection(identity, opening);
          expect(flight.cipherSuite).toBe(suite);
          expect(flight.initial.slice(39, 41)).toEqual(Uint8Array.of(0x13, suite & 0xff));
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
          const keys = yield* schedule.handshakeKeys(
            shared,
            yield* schedule.hash(opening.clientHello, flight.initial),
          );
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
            ...(yield* schedule.hash(opening.clientHello, flight.initial, prefix)),
          );
          const cv = flight.handshake.slice(prefix.length, -finishedLength);
          expect(cv.slice(0, 8)).toEqual(Uint8Array.of(15, 0, 0, 68, 8, 7, 0, 64));
          expect(
            yield* Signature.Signature.use((s) => s.verify(signing.publicKey, cv.slice(8), signed)),
          ).toBe(true);
          const serverTag = yield* schedule.serverFinished(
            keys.handshake.server,
            yield* schedule.hash(opening.clientHello, flight.initial, prefix, cv),
          );
          expect(flight.handshake.slice(-finishedLength)).toEqual(frame(20, [...serverTag]));
          const digest = yield* schedule.hash(
            opening.clientHello,
            flight.initial,
            flight.handshake,
          );
          const application = yield* keys.application(digest);
          expect(Redacted.value(flight.serverApplicationSecret)).toEqual(application.server);
          const tag = yield* schedule.serverFinished(
            Redacted.value(flight.handshakeSecrets).client,
            digest,
          );
          const finish = connection.read(frame(20, [...tag]));
          const attempts = yield* Effect.all([Effect.result(finish), Effect.result(finish)], {
            concurrency: 2,
          });
          expect(attempts.filter(Result.isSuccess)).toHaveLength(1);
          const events = yield* connection.output;
          expect(events.filter(ConnectionEvent.$is("Complete"))).toHaveLength(events.length);
          expect(
            events
              .filter(ConnectionEvent.$is("Complete"))
              .map((event) => Redacted.value(event.clientApplicationSecret)),
          ).toEqual([application.client]);
          expect(attempts.filter(Result.isFailure)).toMatchObject([
            { failure: { description: 10 } },
          ]);
        }).pipe(Effect.provide(tlsLayer)),
    );
  }
}

it.effect("rejects invalid key shares", () =>
  Effect.gen(function* () {
    const { identity, opening } = yield* setup(29, CipherSuite.Aes128GcmSha256);
    for (const [group, key] of [
      [29, new Uint8Array(32)],
      [23, Uint8Array.of(4, ...new Uint8Array(64))],
    ] satisfies [number, Uint8Array][]) {
      const clientHello = encode(fields(group, key, h3, h3));
      const failure = yield* Effect.flip(openConnection(identity, { ...opening, clientHello }));
      expect(failure).toMatchObject({ description: 47 });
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

it.effect("selects the first compatible credential in server order", () =>
  Effect.gen(function* () {
    const p256 = yield* p256Credentials;
    const ed = yield* ed25519Credentials;
    const rsa = yield* rsaCredentials;
    const identity = yield* makeServerIdentity({
      protocols: [h3],
      credentials: [p256, ed, rsa],
    });
    const agreement = yield* KeyAgreement.KeyAgreement;
    const pair = yield* agreement.generateKeyPair(KeyAgreement.x25519);
    const key = yield* KeyAgreement.toBytes(pair.publicKey);
    const cases = [
      { schemes: [0x0807, 0x0403, 0x0804], selected: p256, scheme: 0x0403 },
      { schemes: [0x0807, 0x0804], selected: ed, scheme: 0x0807 },
      { schemes: [0x0804], selected: rsa, scheme: 0x0804 },
    ];
    for (const { schemes, selected, scheme } of cases) {
      const clientHello = encode(
        fields(29, key, Uint8Array.of(7), h3).set(13, list(schemes.flatMap(word))),
      );
      const { flight } = yield* openConnection(identity, {
        clientHello,
        transportParameters: Uint8Array.of(2),
      });
      const next = (offset: number) =>
        offset +
        4 +
        flight.handshake[offset + 1] * 65536 +
        flight.handshake[offset + 2] * 256 +
        flight.handshake[offset + 3];
      const certificateStart = next(0);
      const certificateEnd = next(certificateStart);
      const entries = selected.certificateChain.flatMap((cert) => [0, ...list([...cert]), 0, 0]);
      expect(flight.handshake.slice(certificateStart, certificateEnd)).toEqual(
        frame(11, [0, 0, ...list(entries)]),
      );
      const proofStart = certificateEnd;
      const proof = flight.handshake.slice(proofStart, next(proofStart));
      expect(proof[0]).toBe(15);
      expect(proof[4] * 256 + proof[5]).toBe(scheme);
      const signature = scheme === 0x0403 ? decodeEcdsa(proof.slice(8)) : proof.slice(8);
      const signed = Uint8Array.of(
        ...new Uint8Array(64).fill(32),
        ...new TextEncoder().encode("TLS 1.3, server CertificateVerify"),
        0,
        ...(yield* suiteFor(CipherSuite.Aes128GcmSha256).schedule.hash(
          clientHello,
          flight.initial,
          flight.handshake.slice(0, proofStart),
        )),
      );
      expect(
        yield* Signature.Signature.use((s) => s.verify(selected.publicKey, signature, signed)),
      ).toBe(true);
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("fills EncryptedExtensions to its limit, and treats a longer one as a defect", () =>
  Effect.gen(function* () {
    const { identity, opening } = yield* setup(29, CipherSuite.Aes128GcmSha256);
    const { flight } = yield* openConnection(identity, {
      ...opening,
      transportParameters: new Uint8Array(65522),
    });
    expect(flight.handshake.slice(4, 6)).toEqual(Uint8Array.of(255, 255));
    const cause = yield* Effect.sandbox(
      openConnection(identity, { ...opening, transportParameters: new Uint8Array(65523) }),
    ).pipe(Effect.flip);
    expect(Cause.squash(cause)).toBeInstanceOf(RangeError);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("logs why its own cryptography failed, and tells the client only that it did", () =>
  Effect.gen(function* () {
    const { identity, opening } = yield* setup(29, CipherSuite.Aes128GcmSha256);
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
    const failure = yield* openConnection(identity, opening).pipe(
      Effect.flip,
      Effect.provide(Layer.merge(failing, logger)),
    );
    expect(failure).toMatchObject({ description: 80, message: "TLS cryptography failed." });
    expect(logged).toEqual([["TLS cryptography failed.", error]]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("acknowledges SNI and sends only the requested host's chain", () =>
  Effect.gen(function* () {
    const a = yield* ed25519Credentials;
    const b = yield* p256Credentials;
    const identity = yield* makeServerIdentity({
      protocols: [h3],
      credentials: [
        { ...a, serverName: "a.test" },
        { ...b, serverName: "B.TEST" },
      ],
    });
    const open = (extensions: ReturnType<typeof standard>) =>
      openConnection(identity, {
        clientHello: encode(extensions),
        transportParameters: Uint8Array.of(2),
      });
    const named = (name: string) => standard().set(0, serverName(name)[1]);
    const ee = frame(8, list([0, 0, 0, 0, 0, 16, 0, 5, 0, 3, 2, ...h3, 0, 57, 0, 1, 2]));
    for (const [name, credential] of [
      ["A.test", a],
      ["b.test", b],
    ] as const) {
      const { flight } = yield* open(named(name));
      const entries = credential.certificateChain.flatMap((cert) => [0, ...list([...cert]), 0, 0]);
      const prefix = Uint8Array.of(...ee, ...frame(11, [0, 0, ...list(entries)]));
      expect(flight.handshake.slice(0, prefix.length)).toEqual(prefix);
    }
    expect(yield* Effect.flip(open(standard()))).toMatchObject({ description: 109 });
    expect(yield* Effect.flip(open(named("other.test")))).toMatchObject({ description: 112 });
    expect(yield* Effect.flip(open(named("b.test").set(13, list([8, 7]))))).toMatchObject({
      description: 40,
    });
  }).pipe(Effect.provide(tlsLayer)),
);
