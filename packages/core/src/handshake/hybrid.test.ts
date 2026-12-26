import { it } from "@effect/vitest";
import { Bytes, Effect, Layer, Logger, Option, Redacted } from "effect";
import { CryptoError } from "effect/crypto";
import { expect } from "vite-plus/test";
import {
  type CompleteEvent,
  type ConnectionEvent,
  createServerConnection,
  type InitialEvent,
  makeServerIdentity,
  makeSessionTickets,
  type ServerConnection,
  type ServerFlightEvent,
  tlsLayer,
} from "../index";
import { Kem } from "../identity/kem";
import { NamedGroup } from "../wire/codes";
import {
  clientProof,
  hello,
  type HybridClient,
  makeClient,
  makeHybridClient,
  messageHash,
  X25519,
  X25519MLKEM768,
} from "../testing/client";
import { h3, type KeyShare } from "../testing/client-hello";
import { ed25519Credentials } from "../testing/credentials";
import {
  messages,
  pskHello,
  pskProof,
  readServerHello,
  resumptionMasterSecret,
  resumptionPsk,
} from "../testing/psk-client";
import { decodeTicket } from "../testing/session-ticket";
import { sha256Schedule, suiteFor } from "./schedule";

/** The server's encoded transport parameters, carried in EncryptedExtensions (RFC 9001 §8.2). */
const SERVER_PARAMETERS = Uint8Array.of(9, 8);

/** Bytes of a client's share for X25519MLKEM768 (RFC 10024 §4.1). */
const CLIENT_SHARE_LENGTH = 1216;

/** Bytes of the ML-KEM-768 encapsulation key, which starts that share. */
const ENCAPSULATION_KEY_LENGTH = 1184;

/** Bytes of the server's share for X25519MLKEM768 (RFC 10024 §4.2). */
const SERVER_SHARE_LENGTH = 1120;

/** The AES-256-GCM key that seals every ticket here. */
const TICKET_KEY = Uint8Array.from({ length: 32 }, (_, index) => index + 1);

/** `psk_dhe_ke`, which a client that will resume with (EC)DHE sends (RFC 8446 §4.2.9). */
const PSK_DHE_KE: readonly [number, number[]] = [45, [1, 1]];

/** A server with one Ed25519 credential, and the named groups a case configures. */
const server = Effect.fnUntraced(function* (namedGroups?: readonly NamedGroup[]) {
  const signing = yield* ed25519Credentials;
  return yield* makeServerIdentity({
    protocols: [h3],
    privateKey: signing.privateKey,
    certificateChain: signing.certificateChain,
    ...(namedGroups === undefined ? {} : { namedGroups }),
  });
});

/** Opens a connection, reads one message, and returns the events it produced. */
const read = (connection: ServerConnection, message: Uint8Array) =>
  connection.read(message).pipe(Effect.andThen(connection.output));

const only = <A>(items: readonly A[]): A => {
  if (items.length !== 1) throw new RangeError(`Expected one event, got ${items.length}.`);
  return items[0];
};

const flightOf = (events: readonly ConnectionEvent[]): ServerFlightEvent => {
  const event = only(events);
  if (event._tag !== "ServerFlight") throw new TypeError(`Expected a flight, got ${event._tag}.`);
  return event;
};

const initialOf = (events: readonly ConnectionEvent[]): InitialEvent => {
  const event = only(events);
  if (event._tag !== "Initial") throw new TypeError(`Expected a retry, got ${event._tag}.`);
  return event;
};

const completeOf = (events: readonly ConnectionEvent[]): CompleteEvent => {
  const event = only(events);
  if (event._tag !== "Complete") throw new TypeError(`Expected Complete, got ${event._tag}.`);
  return event;
};

/** The server's share, read from the ServerHello without the package's reader. */
const serverShare = (flight: ServerFlightEvent) => readServerHello(flight.initial).keyShare;

/** The group a HelloRetryRequest names, which its key_share extension ends with (RFC 8446 §4.1.4). */
const requestedGroup = (retry: Uint8Array) => retry.slice(-2);

const code = (group: NamedGroup) => Uint8Array.of(group >> 8, group & 255);

/** A hybrid share: the group's parts in the order RFC 10024 §4.1 gives them. */
const hybridShare = (client: HybridClient): KeyShare => [X25519MLKEM768, client.key];

/** The same share with the classical part first, which the group does not allow. */
const swappedShare = (client: HybridClient) =>
  Bytes.concat([client.x25519, client.encapsulationKey]);

/** The share with its first coefficient above the ML-KEM modulus of 3329, which the check refuses (FIPS 203 §7.2). */
const outOfRangeKey = (client: HybridClient) => {
  const key = client.key.slice();
  key.set([0xff, 0xff, 0xff], 0);
  return key;
};

/** A share whose X25519 part is a low-order point, which agrees on an all-zero secret. */
const lowOrderKey = (client: HybridClient) =>
  Bytes.concat([client.encapsulationKey, new Uint8Array(32)]);

it.effect("completes a handshake with an X25519MLKEM768 share", () =>
  Effect.gen(function* () {
    const identity = yield* server([NamedGroup.X25519MlKem768]);
    const client = yield* makeHybridClient();
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const first = hello([X25519MLKEM768], [hybridShare(client)]);
    const flight = flightOf(yield* read(connection, first));
    expect(serverShare(flight)).toHaveLength(SERVER_SHARE_LENGTH);
    expect(flight.protocol).toEqual(h3);
    const proof = yield* clientProof(client, flight, [first]);
    expect(Redacted.value(flight.handshakeSecrets)).toEqual(proof.keys.handshake);
    expect(Redacted.value(flight.serverApplicationSecret)).toEqual(proof.application.server);
    const complete = completeOf(yield* read(connection, proof.finished));
    expect(Redacted.value(complete.clientApplicationSecret)).toEqual(proof.application.client);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("lays out the client share as the encapsulation key, then the X25519 key", () =>
  Effect.gen(function* () {
    const client = yield* makeHybridClient();
    expect(client.encapsulationKey).toHaveLength(ENCAPSULATION_KEY_LENGTH);
    expect(client.x25519).toHaveLength(32);
    expect(client.key).toHaveLength(CLIENT_SHARE_LENGTH);
    expect(client.key).toEqual(Bytes.concat([client.encapsulationKey, client.x25519]));
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("takes the shared secret as the ML-KEM secret, then the X25519 secret", () =>
  Effect.gen(function* () {
    const identity = yield* server([NamedGroup.X25519MlKem768]);
    const client = yield* makeHybridClient();
    const first = hello([X25519MLKEM768], [hybridShare(client)]);
    const flight = flightOf(
      yield* read(createServerConnection(identity, SERVER_PARAMETERS.slice()), first),
    );
    const { schedule } = suiteFor(flight.cipherSuite);
    const secret = yield* client.secret(serverShare(flight));
    expect(secret).toHaveLength(64);
    const classicalFirst = Bytes.concat([secret.subarray(32), secret.subarray(0, 32)]);
    const keys = yield* schedule.handshakeKeys(
      classicalFirst,
      yield* schedule.hash(first, flight.initial),
      Option.none(),
    );
    expect(Redacted.value(flight.handshakeSecrets)).not.toEqual(keys.handshake);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("asks for X25519MLKEM768 when the client lists it without a share", () =>
  Effect.gen(function* () {
    const identity = yield* server([NamedGroup.X25519MlKem768, NamedGroup.X25519]);
    const client = yield* makeHybridClient();
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const first = hello([X25519MLKEM768, X25519], []);
    const retry = initialOf(yield* read(connection, first));
    expect(requestedGroup(retry.initial)).toEqual(code(NamedGroup.X25519MlKem768));
    const second = hello([X25519MLKEM768, X25519], [hybridShare(client)]);
    const flight = flightOf(yield* read(connection, second));
    const before = [
      messageHash(yield* sha256Schedule.hash(first)),
      retry.initial,
      second,
    ] satisfies readonly Uint8Array[];
    const proof = yield* clientProof(client, flight, before);
    expect(Redacted.value(flight.handshakeSecrets)).toEqual(proof.keys.handshake);
  }).pipe(Effect.provide(tlsLayer)),
);

/** One negotiation case: the server's order, the client's offer, and the share the flight should carry. */
interface Case {
  readonly name: string;
  readonly namedGroups: readonly NamedGroup[];
  readonly groups: readonly number[];
  readonly shares: readonly KeyShare[];
  readonly serverShareLength: number;
}

it.effect("negotiates the first group in server order that the client shared", () =>
  Effect.gen(function* () {
    const hybrid = yield* makeHybridClient();
    const classical = yield* makeClient(X25519);
    const cases: readonly Case[] = [
      {
        name: "the hybrid first",
        namedGroups: [NamedGroup.X25519MlKem768, NamedGroup.X25519],
        groups: [X25519, X25519MLKEM768],
        shares: [[X25519, classical.key], hybridShare(hybrid)],
        serverShareLength: SERVER_SHARE_LENGTH,
      },
      {
        name: "X25519 first",
        namedGroups: [NamedGroup.X25519, NamedGroup.X25519MlKem768],
        groups: [X25519MLKEM768, X25519],
        shares: [hybridShare(hybrid), [X25519, classical.key]],
        serverShareLength: 32,
      },
      {
        name: "only the classical share",
        namedGroups: [NamedGroup.X25519MlKem768, NamedGroup.X25519],
        groups: [X25519MLKEM768, X25519],
        shares: [[X25519, classical.key]],
        serverShareLength: 32,
      },
    ];
    for (const { name, namedGroups, groups, shares, serverShareLength } of cases) {
      const identity = yield* server(namedGroups);
      const events = yield* read(
        createServerConnection(identity, SERVER_PARAMETERS.slice()),
        hello(groups, shares),
      );
      expect(
        events.map(({ _tag }) => _tag),
        name,
      ).toEqual(["ServerFlight"]);
      expect(serverShare(flightOf(events)), name).toHaveLength(serverShareLength);
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("never selects or requests X25519MLKEM768 without the option", () =>
  Effect.gen(function* () {
    const identity = yield* server();
    const hybrid = yield* makeHybridClient();
    const unshared = hello([X25519MLKEM768], [hybridShare(hybrid)]);
    const rejected = createServerConnection(identity, SERVER_PARAMETERS.slice());
    expect(yield* Effect.flip(rejected.read(unshared))).toMatchObject({ description: 40 });
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const retry = initialOf(yield* read(connection, hello([X25519MLKEM768, X25519], [])));
    expect(requestedGroup(retry.initial)).toEqual(code(NamedGroup.X25519));
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("rejects a hybrid share whose length or encoding is wrong", () =>
  Effect.gen(function* () {
    const identity = yield* server([NamedGroup.X25519MlKem768]);
    const client = yield* makeHybridClient();
    const cases: readonly [string, Uint8Array][] = [
      ["one byte short", client.key.slice(0, CLIENT_SHARE_LENGTH - 1)],
      ["one byte long", Bytes.concat([client.key, Uint8Array.of(0)])],
      ["an out-of-range coefficient", outOfRangeKey(client)],
      ["a low-order X25519 key", lowOrderKey(client)],
      ["the parts swapped", swappedShare(client)],
    ];
    for (const [name, key] of cases) {
      const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
      const failure = yield* Effect.flip(
        connection.read(hello([X25519MLKEM768], [[X25519MLKEM768, key]])),
      );
      expect(failure, name).toMatchObject({ _tag: "TlsAlert", description: 47 });
    }
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("resumes a session over X25519MLKEM768", () =>
  Effect.gen(function* () {
    const identity = yield* server([NamedGroup.X25519MlKem768]);
    const tickets = yield* makeSessionTickets({
      keys: [Redacted.make(TICKET_KEY.slice())],
      lifetimeSeconds: 3600,
      count: 1,
    });
    const connect = () => createServerConnection(identity, SERVER_PARAMETERS.slice(), { tickets });
    const client = yield* makeHybridClient();
    const issued = connect();
    const first = hello([X25519MLKEM768], [hybridShare(client)], new Uint8Array(), undefined, [
      PSK_DHE_KE,
    ]);
    const flight = flightOf(yield* read(issued, first));
    const proof = yield* pskProof({
      hash: "SHA-256",
      psk: Option.none(),
      client,
      serverShare: serverShare(flight),
      before: [first],
      initial: flight.initial,
      handshake: flight.handshake,
    });
    const ticketMessage = completeOf(yield* read(issued, proof.finished)).sessionTickets[0];
    const { ticket, nonce } = decodeTicket(ticketMessage);
    const master = yield* resumptionMasterSecret(
      "SHA-256",
      proof.masterSecret,
      first,
      flight.initial,
      flight.handshake,
      proof.finished,
    );
    const psk = yield* resumptionPsk("SHA-256", master, nonce);

    const resumedClient = yield* makeHybridClient();
    const second = yield* pskHello({
      groups: [X25519MLKEM768],
      shares: [hybridShare(resumedClient)],
      identities: [{ identity: ticket, psk, age: 0 }],
    });
    const connection = connect();
    const resumed = flightOf(yield* read(connection, second.message));
    expect(resumed.resumed).toBe(true);
    expect(messages(resumed.handshake).map(({ type }) => type)).toEqual([8, 20]);
    expect(serverShare(resumed)).toHaveLength(SERVER_SHARE_LENGTH);
    const resumedProof = yield* pskProof({
      hash: "SHA-256",
      psk: Option.some(psk),
      client: resumedClient,
      serverShare: serverShare(resumed),
      before: [second.message],
      initial: resumed.initial,
      handshake: resumed.handshake,
    });
    expect(Redacted.value(resumed.handshakeSecrets)).toEqual(resumedProof.handshake);
    const complete = completeOf(yield* read(connection, resumedProof.finished));
    expect(Redacted.value(complete.clientApplicationSecret)).toEqual(
      resumedProof.application.client,
    );
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("reports a failing runtime as its own failure, not the client's key", () =>
  Effect.gen(function* () {
    const identity = yield* server([NamedGroup.X25519MlKem768]);
    const client = yield* makeHybridClient();
    const logged: unknown[] = [];
    const error = new CryptoError.CryptoError({
      module: "Kem",
      method: "encapsulate",
      reason: new CryptoError.Unsupported({
        description: "This runtime does not provide ML-KEM-768",
      }),
    });
    const failing = Layer.succeed(Kem, Kem.of({ encapsulate: () => Effect.fail(error) }));
    const logger = Logger.layer([Logger.make(({ message }) => void logged.push(message))]);
    const connection = createServerConnection(identity, SERVER_PARAMETERS.slice());
    const failure = yield* connection
      .read(hello([X25519MLKEM768], [hybridShare(client)]))
      .pipe(Effect.flip, Effect.provide(Layer.merge(failing, logger)));
    expect(failure).toMatchObject({ description: 80 });
    expect(logged).toEqual([["TLS cryptography failed.", error]]);
  }).pipe(Effect.provide(tlsLayer)),
);

it.effect("grows the ClientHello by 1184 bytes and the ServerHello by 1088", () =>
  Effect.gen(function* () {
    const identity = yield* server([NamedGroup.X25519MlKem768, NamedGroup.X25519]);
    const hybrid = yield* makeHybridClient();
    const classical = yield* makeClient(X25519);
    const hybridHello = hello([X25519MLKEM768], [hybridShare(hybrid)]);
    const classicalHello = hello([X25519], [[X25519, classical.key]]);
    expect(hybridHello.length).toBe(1317);
    expect(hybridHello.length - classicalHello.length).toBe(1184);
    const hybridFlight = flightOf(
      yield* read(createServerConnection(identity, SERVER_PARAMETERS.slice()), hybridHello),
    );
    const classicalFlight = flightOf(
      yield* read(createServerConnection(identity, SERVER_PARAMETERS.slice()), classicalHello),
    );
    expect(hybridFlight.initial.length).toBe(1178);
    expect(hybridFlight.initial.length - classicalFlight.initial.length).toBe(1088);
    expect(serverShare(hybridFlight)).toHaveLength(SERVER_SHARE_LENGTH);
  }).pipe(Effect.provide(tlsLayer)),
);
