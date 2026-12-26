import { it } from "@effect/vitest";
import { KeyUsageFlags, Version, id_kp_serverAuth } from "@peculiar/asn1-x509";
import { Arbitrary, Cause, Deferred, Effect, Exit, Fiber, Option, Redacted, Result } from "effect";
import { expect } from "vite-plus/test";
import {
  Alert,
  type ClientAuthentication,
  type ClientCertificateVerdict,
  type CompleteEvent,
  type ConnectionEvent,
  createServerConnection,
  makeServerIdentity,
  makeSessionTickets,
  type ServerConnection,
  type ServerFlightEvent,
  type ServerIdentity,
  type ServerConnectionOptions,
  tlsLayer,
} from "./index";
import { checkVerdict } from "./handshake/client-auth";
import { suiteFor } from "./handshake/schedule";
import {
  clientCertificate,
  readClientCertificate,
  readClientCertificateVerify,
} from "./identity/client-certificate";
import { decodeEcdsaSignature } from "./identity/signature-scheme";
import { byteString, checkProperty, integer, pick } from "./testing/arbitraries";
import {
  anonymousFlight,
  clientAuthFlight,
  clientCertificateMessage,
  clientCertificateVerifyMessage,
  clientCredentials,
  clientFlightProof,
  type ClientCredentials,
  type ClientKeyKind,
  ecdsaSignature,
  hashOf,
  p384Chain,
  readCertificateRequest,
  rsaChain,
  signClientVerify,
  signContent,
  verifyContent,
} from "./testing/client-auth";
import { type Client, hello, makeClient, messageHash, P256, X25519 } from "./testing/client";
import { frame, h3 } from "./testing/client-hello";
import { ed25519Credentials } from "./testing/credentials";
import {
  digest,
  hashLength,
  messages,
  type PskProof,
  pskHello,
  resumptionMasterSecret,
  resumptionPsk,
} from "./testing/psk-client";
import { decodeTicket } from "./testing/session-ticket";
import { CipherSuite } from "./wire/codes";

/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);

/** The AES-256-GCM key that seals every ticket here. */
const TICKET_KEY = Uint8Array.from({ length: 32 }, (_, index) => index + 1);

/** `psk_dhe_ke`, which a client that will resume with (EC)DHE sends (RFC 8446 §4.2.9). */
const PSK_DHE_KE: readonly [number, number[]] = [45, [1, 1]];

/** The suites every key type runs under. */
const SUITES = [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384] as const;

/** The key types a client certificate here uses. */
const KINDS: readonly ClientKeyKind[] = ["P-256", "Ed25519", "RSA"];

/** One way a client can offer its share. */
interface Flow {
  readonly name: string;
  readonly groups: readonly number[];
  readonly retry: boolean;
}

const FLOWS: readonly Flow[] = [
  { name: "directly", groups: [X25519], retry: false },
  { name: "after a HelloRetryRequest", groups: [P256, X25519], retry: true },
];

/** A server identity and the Ed25519 key it signs with. */
interface Fixture {
  readonly identity: ServerIdentity;
  readonly signing: Effect.Success<typeof ed25519Credentials>;
}

const identities = new Map<CipherSuite, Promise<Fixture>>();

const identityPromise = (suite: CipherSuite) => {
  const cached = identities.get(suite);
  if (cached !== undefined) return cached;
  const created = Effect.runPromise(
    Effect.gen(function* () {
      const signing = yield* ed25519Credentials;
      const identity = yield* makeServerIdentity({
        cipherSuites: [suite],
        privateKey: signing.privateKey,
        certificateChain: signing.certificateChain,
        protocols: [h3],
      });
      return { identity, signing } satisfies Fixture;
    }).pipe(Effect.provide(tlsLayer)),
  );
  identities.set(suite, created);
  return created;
};

const fixture = (suite: CipherSuite) => Effect.promise(() => identityPromise(suite));

const clients = new Map<ClientKeyKind, Promise<ClientCredentials>>();

const clientPromise = (kind: ClientKeyKind) => {
  const cached = clients.get(kind);
  if (cached !== undefined) return cached;
  const created = Effect.runPromise(clientCredentials(kind).pipe(Effect.provide(tlsLayer)));
  clients.set(kind, created);
  return created;
};

const clientOf = (kind: ClientKeyKind) => Effect.promise(() => clientPromise(kind));

const only = <A>(items: readonly A[]): A => {
  if (items.length !== 1) throw new RangeError(`Expected one event, got ${items.length}.`);
  return items[0];
};

const flightOf = (events: readonly ConnectionEvent[]): ServerFlightEvent => {
  const event = only(events);
  if (event._tag !== "ServerFlight") {
    throw new TypeError(`Expected a ServerFlight event, got ${event._tag}.`);
  }
  return event;
};

const completeOf = (events: readonly ConnectionEvent[]): CompleteEvent => {
  const event = only(events);
  if (event._tag !== "Complete") {
    throw new TypeError(`Expected a Complete event, got ${event._tag}.`);
  }
  return event;
};

/** Opens a connection with client authentication and reads its ClientHello, and a retry if asked. */
const open = Effect.fnUntraced(function* (
  identity: ServerIdentity,
  flow: Flow,
  suite: CipherSuite,
  clientAuthentication: ClientAuthentication,
) {
  const client = yield* makeClient(X25519);
  const connection = createServerConnection(identity, SERVER_PARAMETERS.slice(), {
    clientAuthentication,
  });
  const shares = [[client.group, client.key]] as const;
  const first = flow.retry
    ? hello(flow.groups, [], undefined, [suite])
    : hello(flow.groups, [...shares], undefined, [suite]);
  yield* connection.read(first);
  if (!flow.retry) {
    return { connection, flight: flightOf(yield* connection.output), before: [first], client };
  }
  const retry = only(yield* connection.output);
  if (retry._tag !== "Initial") throw new TypeError("Expected a HelloRetryRequest.");
  const second = hello(flow.groups, [...shares], undefined, [suite]);
  yield* connection.read(second);
  return {
    connection,
    flight: flightOf(yield* connection.output),
    before: [messageHash(yield* suiteFor(suite).schedule.hash(first)), retry.initial, second],
    client,
  };
});

/** A verifier that answers with one verdict and records nothing. */
const verdict = (value: ClientCertificateVerdict): ClientAuthentication => ({
  verify: () => Effect.succeed(value),
});

/** The proof a flight implies, and the client's last flight built from it. */
const proofAndFlight = Effect.fnUntraced(function* ({
  suite,
  client,
  before,
  flight,
  credentials,
}: {
  readonly suite: CipherSuite;
  readonly client: Client;
  readonly before: readonly Uint8Array[];
  readonly flight: ServerFlightEvent;
  readonly credentials: ClientCredentials;
}) {
  const hash = hashOf(suite);
  const proof = yield* clientFlightProof({
    hash,
    client,
    before,
    initial: flight.initial,
    handshake: flight.handshake,
  });
  const last = yield* clientAuthFlight({
    hash,
    client,
    before,
    initial: flight.initial,
    handshake: flight.handshake,
    credentials,
  });
  return { proof, last };
});

const completeAuthentication = Effect.fnUntraced(function* (
  connection: ServerConnection,
  {
    proof,
    last,
  }: {
    readonly proof: PskProof;
    readonly last: {
      readonly certificate: Uint8Array;
      readonly certificateVerify: Uint8Array;
      readonly finished: Uint8Array;
    };
  },
) {
  yield* connection.read(last.certificate);
  expect(yield* connection.output).toEqual([]);
  yield* connection.read(last.certificateVerify);
  expect(yield* connection.output).toEqual([]);
  yield* connection.read(last.finished);
  const complete = completeOf(yield* connection.output);
  expect(Redacted.value(complete.clientApplicationSecret)).toEqual(proof.application.client);
  return complete;
});

for (const suite of SUITES) {
  for (const kind of KINDS) {
    for (const flow of FLOWS) {
      for (const required of [true, false]) {
        it.effect(
          `authenticates a ${kind} client with suite ${suite}, ${flow.name}, required ${required}`,
          () =>
            Effect.gen(function* () {
              const { identity } = yield* fixture(suite);
              const credentials = yield* clientOf(kind);
              const { connection, flight, before, client } = yield* open(identity, flow, suite, {
                verify: () => Effect.succeed("trusted"),
                required,
              });
              expect(flight.resumed).toBe(false);
              const body = messages(flight.handshake);
              expect(body.map(({ type }) => type)).toEqual([8, 13, 11, 15, 20]);
              const request = readCertificateRequest(frame(13, [...body[1].body]));
              expect(request.context).toEqual(new Uint8Array());
              expect(request.extensions).toEqual([13]);
              expect(request.schemes).toEqual([0x0403, 0x0807, 0x0804]);
              const hash = hashOf(suite);
              const proof = yield* clientFlightProof({
                hash,
                client,
                before,
                initial: flight.initial,
                handshake: flight.handshake,
              });
              expect(Redacted.value(flight.handshakeSecrets)).toEqual(proof.handshake);
              expect(Redacted.value(flight.serverApplicationSecret)).toEqual(
                proof.application.server,
              );
              expect(flight.handshake.slice(-(4 + hashLength(hash)))).toEqual(proof.serverFinished);
              const { last } = yield* proofAndFlight({
                suite,
                client,
                before,
                flight,
                credentials,
              });
              const complete = yield* completeAuthentication(connection, { proof, last });
              expect(Option.getOrThrow(complete.clientCertificateChain)).toEqual(credentials.chain);
              expect(complete.sessionTickets).toEqual([]);
              expect(yield* Effect.flip(connection.read(last.finished))).toMatchObject({
                description: 10,
              });
            }).pipe(Effect.provide(tlsLayer)),
        );
      }
    }
  }
}

it.effect("accepts a client that sends no certificate when authentication is optional", () =>
  Effect.gen(function* () {
    const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
    let calls = 0;
    const { connection, flight, before, client } = yield* open(
      identity,
      FLOWS[0],
      CipherSuite.Aes128GcmSha256,
      {
        verify: () => {
          calls++;
          return Effect.succeed("trusted");
        },
        required: false,
      },
    );
    const proof = yield* clientFlightProof({
      hash: "SHA-256",
      client,
      before,
      initial: flight.initial,
      handshake: flight.handshake,
    });
    const last = yield* anonymousFlight({
      hash: "SHA-256",
      client,
      before,
      initial: flight.initial,
      handshake: flight.handshake,
    });
    yield* connection.read(last.certificate);
    expect(yield* connection.output).toEqual([]);
    yield* connection.read(last.finished);
    const complete = completeOf(yield* connection.output);
    expect(complete.clientCertificateChain).toEqual(Option.none());
    expect(Redacted.value(complete.clientApplicationSecret)).toEqual(proof.application.client);
    expect(calls).toBe(0);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("requires a certificate when the client sends none", () =>
  Effect.gen(function* () {
    const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const { connection, flight, before, client } = yield* open(
      identity,
      FLOWS[0],
      CipherSuite.Aes128GcmSha256,
      verdict("trusted"),
    );
    const last = yield* anonymousFlight({
      hash: "SHA-256",
      client,
      before,
      initial: flight.initial,
      handshake: flight.handshake,
    });
    expect(yield* Effect.flip(connection.read(last.certificate))).toMatchObject({
      description: Alert.CertificateRequired,
    });
    expect(yield* connection.output).toEqual([]);
    expect(yield* Effect.flip(connection.read(last.finished))).toMatchObject({ description: 10 });
  }).pipe(Effect.provide(tlsLayer)),
);

const REJECTIONS = [
  ["bad_certificate", Alert.BadCertificate],
  ["certificate_revoked", Alert.CertificateRevoked],
  ["certificate_expired", Alert.CertificateExpired],
  ["certificate_unknown", Alert.CertificateUnknown],
  ["unknown_ca", Alert.UnknownCa],
  ["access_denied", Alert.AccessDenied],
] as const satisfies readonly (readonly [string, Alert])[];

for (const [name, description] of REJECTIONS) {
  it.effect(`fails with ${description} when the verifier rejects with ${name}`, () =>
    Effect.gen(function* () {
      const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
      const credentials = yield* clientOf("P-256");
      const { connection, flight, before, client } = yield* open(
        identity,
        FLOWS[0],
        CipherSuite.Aes128GcmSha256,
        verdict(name),
      );
      const { last } = yield* proofAndFlight({
        suite: CipherSuite.Aes128GcmSha256,
        client,
        before,
        flight,
        credentials,
      });
      yield* connection.read(last.certificate);
      expect(yield* Effect.flip(connection.read(last.certificateVerify))).toMatchObject({
        description,
      });
      expect(yield* connection.output).toEqual([]);
    }).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("maps a verdict this package does not define to internal_error", () =>
  Effect.gen(function* () {
    expect(yield* checkVerdict("trusted")).toBeUndefined();
    expect(yield* Effect.flip(checkVerdict("not_a_verdict"))).toMatchObject({
      description: Alert.InternalError,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

/** Reaches the state after the client Certificate, with a chain and a CertificateVerify to come. */
const afterCertificate = Effect.fnUntraced(function* (
  suite: CipherSuite,
  credentials: ClientCredentials,
  clientAuthentication: ClientAuthentication = verdict("trusted"),
) {
  const { identity } = yield* fixture(suite);
  const opened = yield* open(identity, FLOWS[0], suite, clientAuthentication);
  const built = yield* proofAndFlight({ suite, ...opened, credentials });
  yield* opened.connection.read(built.last.certificate);
  expect(yield* opened.connection.output).toEqual([]);
  return { ...opened, ...built };
});

it.effect("rejects a signature that does not verify", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { connection, last } = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials);
    const broken = last.certificateVerify.slice();
    broken[broken.length - 1] ^= 1;
    expect(yield* Effect.flip(connection.read(broken))).toMatchObject({
      description: Alert.DecryptError,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a signature under the server CertificateVerify context", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { connection, flight, before } = yield* afterCertificate(
      CipherSuite.Aes128GcmSha256,
      credentials,
    );
    const certificate = clientCertificateMessage(credentials.chain);
    const transcript = yield* digest(
      "SHA-256",
      ...before,
      flight.initial,
      flight.handshake,
      certificate,
    );
    const signature = yield* signContent(
      credentials,
      verifyContent("TLS 1.3, server CertificateVerify", transcript),
    );
    const message = clientCertificateVerifyMessage(credentials.scheme, signature);
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({
      description: Alert.DecryptError,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a signature over the wrong transcript", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { connection } = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials);
    const signature = yield* signClientVerify(credentials, new Uint8Array(32));
    const message = clientCertificateVerifyMessage(credentials.scheme, signature);
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({
      description: Alert.DecryptError,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a scheme that does not fit the leaf key", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { connection, last } = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials);
    const message = clientCertificateVerifyMessage(0x0807, last.certificateVerify.slice(8));
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({
      description: Alert.IllegalParameter,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a scheme the server did not offer", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { connection, last } = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials);
    const message = clientCertificateVerifyMessage(0x0503, last.certificateVerify.slice(8));
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({
      description: Alert.IllegalParameter,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

/** Reads a Certificate message the test built, and returns the alert it failed with. */
const certificateFailure = Effect.fnUntraced(function* (chain: readonly Uint8Array[]) {
  const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
  const { connection } = yield* open(
    identity,
    FLOWS[0],
    CipherSuite.Aes128GcmSha256,
    verdict("trusted"),
  );
  const failure = yield* Effect.flip(connection.read(clientCertificateMessage(chain)));
  return failure;
});

it.effect("rejects a P-384 leaf key", () =>
  Effect.gen(function* () {
    const chain = yield* p384Chain.pipe(Effect.provide(tlsLayer));
    expect(yield* certificateFailure(chain)).toMatchObject({
      description: Alert.UnsupportedCertificate,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

for (const bits of [1024, 8193]) {
  it.effect(`rejects a client RSA key of ${bits} bits`, () =>
    Effect.gen(function* () {
      const chain = yield* rsaChain(bits).pipe(Effect.provide(tlsLayer));
      expect(yield* certificateFailure(chain)).toMatchObject({
        description: Alert.UnsupportedCertificate,
      });
    }).pipe(Effect.provide(tlsLayer)),
  );
}

it.effect("does not let leading zeros hide an RSA key under 2048 bits", () =>
  Effect.gen(function* () {
    const chain = yield* rsaChain(1024, {}, 128).pipe(Effect.provide(tlsLayer));
    expect(yield* certificateFailure(chain)).toMatchObject({
      description: Alert.UnsupportedCertificate,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("accepts a client RSA key of 8192 bits", () =>
  Effect.gen(function* () {
    const chain = yield* rsaChain(8192).pipe(Effect.provide(tlsLayer));
    const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const { connection } = yield* open(
      identity,
      FLOWS[0],
      CipherSuite.Aes128GcmSha256,
      verdict("trusted"),
    );
    yield* connection.read(clientCertificateMessage(chain));
    expect(yield* connection.output).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a leaf that does not allow digital signatures", () =>
  Effect.gen(function* () {
    const credentials = yield* clientCredentials("P-256", {
      keyUsage: KeyUsageFlags.keyEncipherment,
    }).pipe(Effect.provide(tlsLayer));
    expect(yield* certificateFailure(credentials.chain)).toMatchObject({
      description: Alert.UnsupportedCertificate,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a leaf that only allows TLS server authentication", () =>
  Effect.gen(function* () {
    const credentials = yield* clientCredentials("P-256", {
      extendedKeyUsage: [id_kp_serverAuth],
    }).pipe(Effect.provide(tlsLayer));
    expect(yield* certificateFailure(credentials.chain)).toMatchObject({
      description: Alert.UnsupportedCertificate,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a certificate that is not DER", () =>
  Effect.gen(function* () {
    const failure = yield* certificateFailure([Uint8Array.of(1, 2, 3, 4)]);
    expect(failure).toMatchObject({ description: Alert.BadCertificate });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a certificate that repeats an extension", () =>
  Effect.gen(function* () {
    const credentials = yield* clientCredentials("P-256", {
      duplicateKeyUsage: true,
    }).pipe(Effect.provide(tlsLayer));
    expect(yield* certificateFailure(credentials.chain)).toMatchObject({
      description: Alert.BadCertificate,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a non-empty request context", () =>
  Effect.gen(function* () {
    const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const { connection } = yield* open(
      identity,
      FLOWS[0],
      CipherSuite.Aes128GcmSha256,
      verdict("trusted"),
    );
    const message = clientCertificateMessage([], { context: Uint8Array.of(1) });
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({
      description: Alert.IllegalParameter,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects an extension in a certificate entry", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const { connection } = yield* open(
      identity,
      FLOWS[0],
      CipherSuite.Aes128GcmSha256,
      verdict("trusted"),
    );
    const message = clientCertificateMessage(credentials.chain, {
      extensions: Uint8Array.of(0, 5, 0, 1, 0),
    });
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({
      description: Alert.UnsupportedExtension,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects trailing bytes in a Certificate message", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const { connection } = yield* open(
      identity,
      FLOWS[0],
      CipherSuite.Aes128GcmSha256,
      verdict("trusted"),
    );
    const message = clientCertificateMessage(credentials.chain, { trailing: Uint8Array.of(7) });
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({
      description: Alert.DecodeError,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a Finished before the client Certificate", () =>
  Effect.gen(function* () {
    const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const { connection } = yield* open(
      identity,
      FLOWS[0],
      CipherSuite.Aes128GcmSha256,
      verdict("trusted"),
    );
    expect(yield* Effect.flip(connection.read(frame(20, [...new Uint8Array(32)])))).toMatchObject({
      description: Alert.UnexpectedMessage,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a CertificateVerify after an empty Certificate", () =>
  Effect.gen(function* () {
    const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const { connection, flight, before, client } = yield* open(
      identity,
      FLOWS[0],
      CipherSuite.Aes128GcmSha256,
      { verify: () => Effect.succeed("trusted"), required: false },
    );
    const last = yield* anonymousFlight({
      hash: "SHA-256",
      client,
      before,
      initial: flight.initial,
      handshake: flight.handshake,
    });
    yield* connection.read(last.certificate);
    const credentials = yield* clientOf("P-256");
    const message = clientCertificateVerifyMessage(credentials.scheme, new Uint8Array(64));
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({
      description: Alert.UnexpectedMessage,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a second Certificate where a CertificateVerify belongs", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { connection } = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials);
    const message = clientCertificateMessage(credentials.chain);
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({
      description: Alert.UnexpectedMessage,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a second Certificate after a CertificateVerify", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { connection, last } = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials);
    yield* connection.read(last.certificateVerify);
    const message = clientCertificateMessage(credentials.chain);
    expect(yield* Effect.flip(connection.read(message))).toMatchObject({
      description: Alert.UnexpectedMessage,
    });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("calls the verifier once, and only after the client proves possession", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const received: (readonly Uint8Array[])[] = [];
    const { connection, last } = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials, {
      verify: (chain) => {
        received.push(chain);
        return Effect.succeed("trusted");
      },
    });
    expect(received).toEqual([]);
    yield* connection.read(last.certificateVerify);
    expect(received).toHaveLength(1);
    expect(received[0]).toEqual(credentials.chain);
    yield* connection.read(last.finished);
    expect(received).toHaveLength(1);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("does not call the verifier when the CertificateVerify does not verify", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    let calls = 0;
    const { connection, last } = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials, {
      verify: () => {
        calls++;
        return Effect.succeed("trusted");
      },
    });
    const broken = last.certificateVerify.slice();
    broken[broken.length - 1] ^= 1;
    expect(yield* Effect.flip(connection.read(broken))).toMatchObject({
      description: Alert.DecryptError,
    });
    expect(calls).toBe(0);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("keeps the chain when the verifier changes the copies it receives", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { connection, last, proof } = yield* afterCertificate(
      CipherSuite.Aes128GcmSha256,
      credentials,
      {
        verify: (chain) => {
          chain[0].fill(0);
          return Effect.succeed("trusted");
        },
      },
    );
    yield* connection.read(last.certificateVerify);
    yield* connection.read(last.finished);
    const complete = completeOf(yield* connection.output);
    expect(Option.getOrThrow(complete.clientCertificateChain)).toEqual(credentials.chain);
    expect(Redacted.value(complete.clientApplicationSecret)).toEqual(proof.application.client);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("fails the connection when the verifier is interrupted", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const started = yield* Deferred.make<void>();
    const gate = yield* Deferred.make<void>();
    const { connection, last } = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials, {
      verify: () =>
        Effect.andThen(Deferred.succeed(started, undefined), Deferred.await(gate)).pipe(
          Effect.as("trusted"),
        ),
    });
    const fiber = yield* Effect.forkChild(connection.read(last.certificateVerify));
    yield* Deferred.await(started);
    yield* Fiber.interrupt(fiber);
    expect(yield* Effect.flip(connection.read(last.finished))).toMatchObject({ description: 10 });
    expect(yield* connection.output).toEqual([]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("leaves a verifier that dies a defect, and fails the connection", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    const { connection, last } = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials, {
      verify: () => Effect.die(new Error("the verifier died")),
    });
    const exit = yield* Effect.exit(connection.read(last.certificateVerify));
    expect(Exit.isFailure(exit) && Cause.hasDies(exit.cause)).toBe(true);
    expect(yield* Effect.flip(connection.read(last.finished))).toMatchObject({ description: 10 });
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("keeps one connection's client authentication out of another", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("P-256");
    let rejectedCalls = 0;
    const rejected = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials, {
      verify: () => {
        rejectedCalls++;
        return Effect.succeed("access_denied");
      },
    });
    expect(
      yield* Effect.flip(rejected.connection.read(rejected.last.certificateVerify)),
    ).toMatchObject({ description: Alert.AccessDenied });
    const accepted = yield* afterCertificate(CipherSuite.Aes128GcmSha256, credentials);
    yield* accepted.connection.read(accepted.last.certificateVerify);
    yield* accepted.connection.read(accepted.last.finished);
    const complete = completeOf(yield* accepted.connection.output);
    expect(Option.isSome(complete.clientCertificateChain)).toBe(true);
    expect(rejectedCalls).toBe(1);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("leaves a handshake without client authentication unchanged", () =>
  Effect.gen(function* () {
    const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const client = yield* makeClient(X25519);
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const first = hello([X25519], [[client.group, client.key]], undefined, [
      CipherSuite.Aes128GcmSha256,
    ]);
    yield* connection.read(first);
    const flight = flightOf(yield* connection.output);
    expect(messages(flight.handshake).map(({ type }) => type)).toEqual([8, 11, 15, 20]);
    const proof = yield* clientFlightProof({
      hash: "SHA-256",
      client,
      before: [first],
      initial: flight.initial,
      handshake: flight.handshake,
    });
    yield* connection.read(proof.finished);
    const complete = completeOf(yield* connection.output);
    expect(complete.clientCertificateChain).toEqual(Option.none());
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("does not resume a ticket a client offers when client authentication is set", () =>
  Effect.gen(function* () {
    const { identity } = yield* fixture(CipherSuite.Aes128GcmSha256);
    const tickets = yield* makeSessionTickets({
      keys: [Redacted.make(TICKET_KEY.slice())],
      lifetimeSeconds: 3600,
      count: 1,
    });
    const first = yield* makeClient(X25519);
    const plain = createServerConnection(identity, SERVER_PARAMETERS.slice(), { tickets });
    const helloWithPsk = hello(
      [X25519],
      [[first.group, first.key]],
      undefined,
      [CipherSuite.Aes128GcmSha256],
      [PSK_DHE_KE],
    );
    yield* plain.read(helloWithPsk);
    const fullFlight = flightOf(yield* plain.output);
    const fullProof = yield* clientFlightProof({
      hash: "SHA-256",
      client: first,
      before: [helloWithPsk],
      initial: fullFlight.initial,
      handshake: fullFlight.handshake,
    });
    yield* plain.read(fullProof.finished);
    const full = completeOf(yield* plain.output);
    const { ticket, nonce } = decodeTicket(full.sessionTickets[0]);
    const secret = yield* resumptionMasterSecret(
      "SHA-256",
      fullProof.masterSecret,
      helloWithPsk,
      fullFlight.initial,
      fullFlight.handshake,
      fullProof.finished,
    );
    const psk = yield* resumptionPsk("SHA-256", secret, nonce);
    const second = yield* makeClient(X25519);
    const resuming = yield* pskHello({
      groups: [X25519],
      shares: [[X25519, second.key]],
      identities: [{ identity: ticket, psk, age: 0 }],
      suites: [CipherSuite.Aes128GcmSha256],
    });
    const credentials = yield* clientOf("P-256");
    const clientAuthentication = verdict("trusted");
    const other = yield* Effect.gen(function* () {
      const signing = yield* ed25519Credentials;
      return yield* makeServerIdentity({
        cipherSuites: [CipherSuite.Aes128GcmSha256],
        privateKey: signing.privateKey,
        certificateChain: signing.certificateChain,
        protocols: [h3],
      });
    }).pipe(Effect.provide(tlsLayer));
    // oxlint-disable-next-line typescript/consistent-type-assertions, typescript/no-unsafe-type-assertion -- An untyped JavaScript caller can pass both fields, which the options type forbids.
    const options = { tickets, clientAuthentication } as unknown as ServerConnectionOptions;
    const connection = createServerConnection(other, SERVER_PARAMETERS.slice(), options);
    yield* connection.read(resuming.message);
    const flight = flightOf(yield* connection.output);
    expect(flight.resumed).toBe(false);
    expect(messages(flight.handshake).map(({ type }) => type)).toEqual([8, 13, 11, 15, 20]);
    const last = yield* clientAuthFlight({
      hash: "SHA-256",
      client: second,
      before: [resuming.message],
      initial: flight.initial,
      handshake: flight.handshake,
      credentials,
    });
    const proof = yield* clientFlightProof({
      hash: "SHA-256",
      client: second,
      before: [resuming.message],
      initial: flight.initial,
      handshake: flight.handshake,
    });
    const complete = yield* completeAuthentication(connection, { proof, last });
    expect(complete.sessionTickets).toEqual([]);
    expect(Option.isSome(complete.clientCertificateChain)).toBe(true);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects every truncation of a Certificate message", () =>
  Effect.sync(() => {
    const message = clientCertificateMessage([Uint8Array.of(1, 2, 3), Uint8Array.of(4, 5, 6)]);
    for (let length = 0; length < message.length; length++) {
      expect(Result.isFailure(readClientCertificate(message.subarray(0, length)))).toBe(true);
    }
  }),
);

it.effect("rejects every truncation of a CertificateVerify message", () =>
  Effect.sync(() => {
    const message = clientCertificateVerifyMessage(0x0403, new Uint8Array(70).fill(9));
    for (let length = 0; length < message.length; length++) {
      expect(Result.isFailure(readClientCertificateVerify(message.subarray(0, length)))).toBe(true);
    }
  }),
);

it.effect("reads a Certificate message a separate encoder wrote", () =>
  checkProperty(
    Arbitrary.all({
      chain: Arbitrary.array(byteString(1, 40), { minLength: 0, maxLength: 3 }),
      context: byteString(0, 4),
      extensions: byteString(0, 6),
      trailing: byteString(0, 4),
    }),
    [
      "empty chain",
      "one certificate",
      "several certificates",
      "empty context",
      "non-empty context",
      "no extensions",
      "extensions",
      "no trailing bytes",
      "trailing bytes",
    ],
    ({ chain, context, extensions, trailing }, reached) =>
      Effect.sync(() => {
        reached(
          chain.length === 0
            ? "empty chain"
            : chain.length === 1
              ? "one certificate"
              : "several certificates",
        );
        reached(context.length === 0 ? "empty context" : "non-empty context");
        reached(extensions.length === 0 ? "no extensions" : "extensions");
        reached(trailing.length === 0 ? "no trailing bytes" : "trailing bytes");
        const message = clientCertificateMessage(chain, { context, extensions, trailing });
        const read = readClientCertificate(message);
        const alertOf = () => {
          if (Result.isFailure(read)) return read.failure.description;
          throw new Error("Expected the Certificate message to fail.");
        };
        if (context.length > 0) {
          expect(alertOf()).toBe(Alert.IllegalParameter);
          return;
        }
        if (trailing.length > 0) {
          expect(alertOf()).toBe(Alert.DecodeError);
          return;
        }
        if (extensions.length > 0 && chain.length > 0) {
          expect(alertOf()).toBe(Alert.UnsupportedExtension);
          return;
        }
        expect(read).toEqual(Result.succeed(chain));
      }),
  ),
);

it.effect("reads a CertificateVerify message a separate encoder wrote", () =>
  checkProperty(
    Arbitrary.all({ scheme: integer(0, 0xffff), signature: byteString(0, 80) }),
    ["empty signature", "one-byte signature", "long signature", "scheme 0"],
    ({ scheme, signature }, reached) =>
      Effect.sync(() => {
        reached(
          signature.length === 0
            ? "empty signature"
            : signature.length === 1
              ? "one-byte signature"
              : "long signature",
        );
        if (scheme === 0) reached("scheme 0");
        const message = clientCertificateVerifyMessage(scheme, signature);
        expect(readClientCertificateVerify(message)).toEqual(Result.succeed({ scheme, signature }));
        for (let length = 0; length < message.length; length++) {
          expect(Result.isFailure(readClientCertificateVerify(message.subarray(0, length)))).toBe(
            true,
          );
        }
      }),
  ),
);

/** A 32-byte ECDSA coordinate, with leading zeros removed and then padded back. */
const coordinate = (bytes: Uint8Array) => {
  const firstNonzero = bytes.findIndex((byte) => byte !== 0);
  const value = firstNonzero === -1 ? new Uint8Array(1) : bytes.subarray(firstNonzero);
  return Uint8Array.from([...new Uint8Array(32 - value.length), ...value]);
};

it.effect("reads a DER ECDSA signature a separate encoder wrote", () =>
  checkProperty(
    Arbitrary.all({
      r: Arbitrary.all({ head: pick([0x01, 0x7f, 0x80, 0xff]), tail: byteString(31, 31) }),
      s: Arbitrary.all({ head: pick([0x01, 0x7f, 0x80, 0xff]), tail: byteString(31, 31) }),
      short: pick([true, false]),
    }),
    ["short coordinate", "full coordinate", "high bit set", "low bit set"],
    ({ r, s, short }, reached) =>
      Effect.sync(() => {
        const magnitude = (value: { head: number; tail: Uint8Array }) =>
          short ? Uint8Array.of(value.head) : Uint8Array.from([value.head, ...value.tail]);
        const first = magnitude(r);
        const second = magnitude(s);
        reached(short ? "short coordinate" : "full coordinate");
        reached(r.head >= 0x80 ? "high bit set" : "low bit set");
        const raw = Uint8Array.from([...coordinate(first), ...coordinate(second)]);
        const der = ecdsaSignature(raw);
        expect(decodeEcdsaSignature(der)).toEqual(Option.some(raw));
        expect(decodeEcdsaSignature(Uint8Array.from([...der, 0]))).toEqual(Option.none());
        expect(decodeEcdsaSignature(der.subarray(0, der.length - 1))).toEqual(Option.none());
      }),
  ),
);

/** Reads a client Certificate message and returns the alert it failed with. */
const readFailure = (message: Uint8Array) =>
  clientCertificate(message).pipe(
    Effect.catchTag("CryptoError", (error) => Effect.die(error)),
    Effect.matchEffect({
      onFailure: (failure) => Effect.succeed(failure),
      onSuccess: () => Effect.die(new Error("Expected the certificate to fail.")),
    }),
  );

it.effect("reads an RSA leaf key", () =>
  Effect.gen(function* () {
    const credentials = yield* clientOf("RSA");
    const certificate = yield* clientCertificate(clientCertificateMessage(credentials.chain));
    expect(Option.isSome(certificate)).toBe(true);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a leaf certificate whose version is not v3", () =>
  Effect.gen(function* () {
    const credentials = yield* clientCredentials("P-256", { version: Version.v1 }).pipe(
      Effect.provide(tlsLayer),
    );
    const failure = yield* readFailure(clientCertificateMessage(credentials.chain));
    expect(failure.description).toBe(Alert.BadCertificate);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("keeps a leaf with no key usage or extended key usage", () =>
  Effect.gen(function* () {
    const credentials = yield* clientCredentials("Ed25519", {
      keyUsage: null,
      extendedKeyUsage: null,
    }).pipe(Effect.provide(tlsLayer));
    const certificate = yield* clientCertificate(clientCertificateMessage(credentials.chain));
    expect(Option.isSome(certificate)).toBe(true);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a leaf whose key usage omits digital signatures", () =>
  Effect.gen(function* () {
    const credentials = yield* clientCredentials("P-256", {
      keyUsage: KeyUsageFlags.keyEncipherment,
    }).pipe(Effect.provide(tlsLayer));
    expect((yield* readFailure(clientCertificateMessage(credentials.chain))).description).toBe(
      Alert.UnsupportedCertificate,
    );
  }).pipe(Effect.provide(tlsLayer)),
);
