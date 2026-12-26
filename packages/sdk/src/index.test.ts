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
  CipherSuite,
  createServerConnection,
  InvalidServerIdentity,
  InvalidSessionTickets,
  makeServerIdentity,
  makeSessionTickets,
  NamedGroup,
  QuicProtocolViolation,
  Secret,
  TlsAlert,
} from "./index";

/** Bytes of a ServerHello that carries a 32-byte X25519 share. */
const X25519_SERVER_HELLO_LENGTH = 90;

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

it("keeps the configured suite order through retry and enforces the Finished length", async () => {
  const input = await options(cases[0]);
  const cipherSuites = [CipherSuite.Aes256GcmSha384, CipherSuite.Aes128GcmSha256];
  const identity = makeServerIdentity({ ...input, cipherSuites });
  cipherSuites.reverse();
  const connection = createServerConnection(await identity, Uint8Array.of(9));
  const hello = (extensions: ReturnType<typeof standard>) =>
    encode(extensions, new Uint8Array(), [0x1301, 0x1302]);
  await connection.read(hello(standard().set(51, [0, 0])));
  expect(connection.output()).toMatchObject([{ cipherSuite: 0x1302 }]);
  await connection.read(hello(standard()));
  const [flight] = connection.output();
  if (!("handshake" in flight)) throw new Error("Expected a server flight.");
  expect(flight.cipherSuite).toBe(0x1302);
  expect(flight.handshakeSecrets.value().server).toHaveLength(48);
  await expect(
    connection.read(Uint8Array.of(20, 0, 0, 32, ...new Uint8Array(32))),
  ).rejects.toMatchObject({ description: 50 });
});

it("negotiates ChaCha20-Poly1305 from a mixed offer and reports SHA-256 secrets", async () => {
  const input = await options(cases[0]);
  const cipherSuites = [CipherSuite.ChaCha20Poly1305Sha256, CipherSuite.Aes128GcmSha256];
  const identity = makeServerIdentity({ ...input, cipherSuites });
  cipherSuites.reverse();
  const connection = createServerConnection(await identity, Uint8Array.of(9));
  await connection.read(encode(standard(), new Uint8Array(), [0x1301, 0x1303]));
  const [flight] = connection.output();
  if (!("handshake" in flight)) throw new Error("Expected a server flight.");
  expect(flight.cipherSuite).toBe(0x1303);
  expect(flight.handshakeSecrets.value().server).toHaveLength(32);
  expect(flight.serverApplicationSecret.value()).toHaveLength(32);
});

it("defaults to AES-128 and rejects an empty suite list", async () => {
  const input = await options(cases[0]);
  await expect(makeServerIdentity({ ...input, cipherSuites: [] })).rejects.toBeInstanceOf(
    InvalidServerIdentity,
  );
  const connection = createServerConnection(await makeServerIdentity(input), Uint8Array.of(9));
  await expect(
    connection.read(encode(standard(), new Uint8Array(), [0x1302])),
  ).rejects.toMatchObject({ description: 40 });
  const chacha = createServerConnection(await makeServerIdentity(input), Uint8Array.of(9));
  await expect(chacha.read(encode(standard(), new Uint8Array(), [0x1303]))).rejects.toMatchObject({
    description: 40,
  });
});

it("reports an invalid ticket configuration as a native error", async () => {
  const invalid = makeSessionTickets({ keys: [new Uint8Array(16)], lifetimeSeconds: 3600 });
  await expect(invalid).rejects.toBeInstanceOf(InvalidSessionTickets);
  await expect(invalid).rejects.toMatchObject({
    name: "InvalidSessionTickets",
    message: "Cannot issue session tickets: every key must be 32 bytes.",
  });
  const longContext = makeSessionTickets({
    keys: [new Uint8Array(32)],
    lifetimeSeconds: 3600,
    earlyData: {
      context: new Uint8Array(1025),
      approve: () => true,
      claim: () => true,
    },
  });
  await expect(longContext).rejects.toBeInstanceOf(InvalidSessionTickets);
  await expect(longContext).rejects.toMatchObject({
    message: "Cannot issue session tickets: the early data context must be 0 to 1024 bytes.",
  });
});

it("accepts X25519MLKEM768 and rejects a group list it cannot serve", async () => {
  const input = await options(cases[0]);
  await expect(makeServerIdentity({ ...input, namedGroups: [] })).rejects.toBeInstanceOf(
    InvalidServerIdentity,
  );
  const identity = await makeServerIdentity({
    ...input,
    namedGroups: [NamedGroup.X25519MlKem768, NamedGroup.X25519],
  });
  const connection = createServerConnection(identity, Uint8Array.of(9));
  await connection.read(encode(standard()));
  const [flight] = connection.output();
  if (flight === undefined || !("handshake" in flight)) {
    throw new Error("Expected a server flight.");
  }
  expect(flight.initial).toHaveLength(X25519_SERVER_HELLO_LENGTH);
});
