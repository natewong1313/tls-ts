import { Effect } from "effect";
import { KeyFormat } from "effect/crypto";
import { expect, it } from "vite-plus/test";
import { encode, h3, standard } from "../../core/src/testing/client-hello";
import {
  ed25519Credentials,
  p256Credentials,
  rsaCredentials,
} from "../../core/src/testing/credentials";
import { tlsLayer } from "@natewong1313/tls-ts-effect-sdk";
import {
  createServerConnection,
  InvalidServerIdentity,
  makeServerIdentity,
  QuicProtocolViolation,
  Secret,
  TlsAlert,
} from "./index";

const cases = [
  { credentials: ed25519Credentials, algorithm: { name: "Ed25519" } },
  { credentials: p256Credentials, algorithm: { name: "ECDSA", namedCurve: "P-256" } },
  { credentials: rsaCredentials, algorithm: { name: "RSA-PSS", hash: "SHA-256" } },
];

/** Effect builds the fixture and WebCrypto provides the non-extractable CryptoKey a caller supplies. */
const options = async ({ credentials, algorithm }: (typeof cases)[number]) => {
  const { certificateChain, privateKey } = await Effect.runPromise(
    credentials.pipe(Effect.provide(tlsLayer)),
  );
  const bytes = await Effect.runPromise(KeyFormat.encode(KeyFormat.pkcs8, privateKey));
  const key = await crypto.subtle.importKey("pkcs8", new Uint8Array(bytes), algorithm, false, [
    "sign",
  ]);
  return { certificateChain, privateKey: key, protocols: [h3.slice()] };
};

it("keeps a secret out of strings, templates and JSON", () => {
  const secret = new Secret(Uint8Array.of(1, 2, 3));
  expect(secret.value()).toEqual(Uint8Array.of(1, 2, 3));
  expect(String(secret)).toBe("[redacted]");
  expect(JSON.stringify({ secret })).toBe('{"secret":"[redacted]"}');
});

for (const entry of cases) {
  it(`serves non-extractable ${entry.algorithm.name} keys and drains a flight once`, async () => {
    const input = await options(entry);
    const identity = makeServerIdentity(input);
    input.protocols[0].fill(0);
    input.certificateChain[0].fill(0);
    const connection = createServerConnection(await identity, Uint8Array.of(9));
    await connection.read(encode(standard()));
    const invalid = connection.read(Uint8Array.of(24, 0, 0, 0));
    await expect(invalid).rejects.toBeInstanceOf(TlsAlert);
    await expect(invalid).rejects.toMatchObject({ description: 10 });
    const [event] = connection.output();
    if (event === undefined || !("handshake" in event))
      throw new Error("Expected a server flight.");
    expect(event.protocol).toEqual(h3);
    expect(event.peerTransportParameters).toEqual(Uint8Array.of(7));
    expect(event.handshakeSecrets.value().client).toHaveLength(32);
    expect(event.handshakeSecrets.value().server).toHaveLength(32);
    expect(event.serverApplicationSecret.value()).toHaveLength(32);
    expect(String(event.handshakeSecrets)).toBe("[redacted]");
    expect(connection.output()).toEqual([]);
  });
}

it("copies later credentials before key import and validates the whole list", async () => {
  const first = await options(cases[0]);
  const second = await options(cases[1]);
  const config = { protocols: [h3], credentials: [first, second] } satisfies Parameters<
    typeof makeServerIdentity
  >[0];
  const identity = makeServerIdentity(config);
  second.certificateChain[0].fill(0);
  const connection = createServerConnection(await identity, Uint8Array.of(9));
  await connection.read(encode(standard().set(13, [0, 2, 4, 3])));
  expect(connection.output()).toHaveLength(1);
  await expect(makeServerIdentity(config)).rejects.toBeInstanceOf(InvalidServerIdentity);
});

it("reports configuration and certificate failures as native errors", async () => {
  const input = await options(cases[0]);
  for (const protocols of [[], [new Uint8Array()], [new Uint8Array(256)]]) {
    await expect(makeServerIdentity({ ...input, protocols })).rejects.toBeInstanceOf(
      InvalidServerIdentity,
    );
  }
  await expect(
    makeServerIdentity({ ...input, certificateChain: [Uint8Array.of(1)] }),
  ).rejects.toBeInstanceOf(InvalidServerIdentity);
});

it("rejects unsupported keys and public keys", async () => {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, [
    "sign",
    "verify",
  ]);
  const input = await options(cases[0]);
  const supported = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
    "sign",
    "verify",
  ]);
  for (const privateKey of [pair.privateKey, supported.publicKey]) {
    await expect(makeServerIdentity({ ...input, privateKey })).rejects.toBeInstanceOf(
      InvalidServerIdentity,
    );
  }
});

it("reports a nonempty session ID as a native QUIC error", async () => {
  const connection = createServerConnection(
    await makeServerIdentity(await options(cases[0])),
    Uint8Array.of(9),
  );
  await expect(connection.read(encode(standard(), Uint8Array.of(1)))).rejects.toBeInstanceOf(
    QuicProtocolViolation,
  );
});

it("rejects mixed host bindings and copies each name before key import", async () => {
  const plain = await options(cases[0]);
  const named = { ...(await options(cases[1])), serverName: "second.test" };
  const protocols = [h3];
  await expect(
    makeServerIdentity({ protocols, credentials: [plain, named] }),
  ).rejects.toBeInstanceOf(InvalidServerIdentity);
  await expect(
    makeServerIdentity({ protocols, credentials: [named, plain] }),
  ).rejects.toBeInstanceOf(InvalidServerIdentity);
  const pending = makeServerIdentity({ protocols, credentials: [named] });
  named.serverName = "other.test";
  const connection = createServerConnection(await pending, Uint8Array.of(9));
  const name = new TextEncoder().encode("second.test");
  await connection.read(
    encode(standard().set(0, [0, name.length + 3, 0, 0, name.length, ...name])),
  );
  expect(connection.output()).toHaveLength(1);
});
