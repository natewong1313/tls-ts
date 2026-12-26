import { Data, Effect, Option, Redacted, Result } from "effect";
import { type CryptoError, KeyAgreement, type Mac, SecureRandom } from "effect/crypto";
import { Hex } from "effect/encoding";
import { Alert, alert } from "../errors";
import type { ClientCertificate } from "../identity/client-certificate";
import { Kem } from "../identity/kem";
import {
  credentialAt,
  type ServerCredential,
  type SigningIdentity,
} from "../identity/server-identity";
import {
  type CipherSuite,
  ExtensionType,
  HandshakeType,
  LEGACY_VERSION,
  NULL_COMPRESSION,
  TLS_1_3,
} from "../wire/codes";
import { extension, join, message, snapshot, u16, vector } from "../wire/writer";
import { certificateRequest, type ClientAuthentication } from "./client-auth";
import type { Hybrid, SupportedGroup } from "./named-group";
import type { ClientShare, ReadyFields } from "./negotiation";
import type { KeySchedule, TrafficSecrets } from "./schedule";
import {
  type Resumption,
  type SessionTickets,
  type TicketIssuer,
  ticketIssuer,
} from "./session-ticket";

/**
 * The server's reply to a ClientHello.
 *
 * Treat its bytes as immutable.
 */
export interface ServerFlight {
  /** ServerHello, to send in Initial packets. */
  readonly initial: Uint8Array;
  /** EncryptedExtensions through Finished, to send in Handshake packets. */
  readonly handshake: Uint8Array;
  /** The negotiated cipher suite (RFC 8446 §4.1.3). */
  readonly cipherSuite: CipherSuite;
  /** The negotiated ALPN name. */
  readonly protocol: Uint8Array;
  /**
   * The client's encoded transport parameters.
   *
   * Validate them before sending the flight.
   */
  readonly peerTransportParameters: Uint8Array;
  readonly handshakeSecrets: Redacted.Redacted<TrafficSecrets>;
  /** Protects 1-RTT packets the server sends. */
  readonly serverApplicationSecret: Redacted.Redacted<Uint8Array>;
  /** Whether the client's PSK was accepted, so this flight carries no certificate (RFC 8446 §4.4.2). */
  readonly resumed: boolean;
  /**
   * Protects the client's 0-RTT packets, absent unless the server accepted early data.
   *
   * When it is absent, the caller must discard any 0-RTT packets it received (RFC 9001 §4.6.2).
   */
  readonly clientEarlySecret: Option.Option<Redacted.Redacted<Uint8Array>>;
}

/** What the server keeps until the client's Finished arrives. */
export interface PendingFinished {
  /** Checks the client's verify_data against the transcript the flight ends. */
  readonly verify: (
    verifyData: Uint8Array,
  ) => Effect.Effect<boolean, CryptoError.CryptoError, Mac.Mac>;
  /** Bytes in the verify_data the schedule's hash produces (RFC 8446 §4.4.4). */
  readonly verifyDataLength: number;
  /** Protects 1-RTT packets the client sends, and is released only once `verify` succeeds. */
  readonly clientApplicationSecret: Redacted.Redacted<Uint8Array>;
  /** Issues the tickets the client Finished unlocks, when this connection issues any. */
  readonly issueTickets: Option.Option<TicketIssuer>;
  /** The client's authenticated DER chain, which only `Complete` reports. */
  readonly clientCertificateChain: Option.Option<readonly Uint8Array[]>;
}

/** What the server keeps until the client's Certificate arrives. */
export interface PendingClientCertificate {
  /** The transcript through the server Finished. */
  readonly transcript: Uint8Array;
  /** The suite's schedule, which hashes the transcript the client's messages extend. */
  readonly schedule: KeySchedule;
  /** The client handshake traffic secret the deferred Finished verifier is built from. */
  readonly clientHandshakeSecret: Redacted.Redacted<Uint8Array>;
  /** Bytes in the verify_data the schedule's hash produces (RFC 8446 §4.4.4). */
  readonly verifyDataLength: number;
  /** Protects 1-RTT packets the client sends, and is released only once the client Finished verifies. */
  readonly clientApplicationSecret: Redacted.Redacted<Uint8Array>;
  /** What the caller checks, and whether a client may decline. */
  readonly authentication: ClientAuthentication;
}

/** What the server keeps between the client's Certificate and its CertificateVerify. */
export interface PendingClientVerify {
  readonly pending: PendingClientCertificate;
  /** The chain and leaf key the client Certificate carried. */
  readonly certificate: ClientCertificate;
  /** The transcript through the client Certificate. */
  readonly transcript: Uint8Array;
}

/** What the server keeps after sending its flight, until the client's next message. */
export type Pending = Data.TaggedEnum<{
  Finished: PendingFinished;
  ClientCertificate: PendingClientCertificate;
}>;

/** Constructs and matches the pending states, as `Pending.$match(pending, { ... })`. */
export const Pending = Data.taggedEnum<Pending>();

/**
 * Builds the check of the client's Finished over the messages its certificate exchange added.
 *
 * A client-authenticated handshake issues no ticket: a resumed handshake carries no client
 * Certificate, so a ticket would let a later connection skip the check (RFC 8446 §4.4).
 */
export const pendingFinished = Effect.fnUntraced(function* (
  pending: PendingClientCertificate,
  transcript: Uint8Array,
  clientCertificateChain: Option.Option<readonly Uint8Array[]>,
) {
  return {
    verify: yield* pending.schedule.clientVerifier(
      Redacted.value(pending.clientHandshakeSecret),
      yield* pending.schedule.hash(transcript),
    ),
    verifyDataLength: pending.verifyDataLength,
    clientApplicationSecret: pending.clientApplicationSecret,
    issueTickets: Option.none(),
    clientCertificateChain,
  } satisfies PendingFinished;
});

const encryptedExtensions = (
  protocol: Uint8Array,
  transportParameters: Uint8Array,
  serverName: Option.Option<string>,
  earlyData: boolean,
) =>
  message(
    HandshakeType.EncryptedExtensions,
    vector(
      2,
      ...Option.match(serverName, {
        onNone: () => [],
        onSome: () => [extension(ExtensionType.ServerName)],
      }),
      extension(ExtensionType.Alpn, vector(2, vector(1, protocol))),
      extension(ExtensionType.QuicTransportParameters, transportParameters),
      ...(earlyData ? [extension(ExtensionType.EarlyData)] : []),
    ),
  );

/** The classical exchange: the server's share, and the secret it agrees on. */
const classicalSecret = Effect.fnUntraced(function* (
  { algorithm }: SupportedGroup,
  key: Uint8Array,
) {
  const agreement = yield* KeyAgreement.KeyAgreement;
  const pair = yield* agreement.generateKeyPair(algorithm);
  const publicKey = yield* KeyAgreement.toBytes(pair.publicKey);
  const shared = yield* KeyAgreement.publicKey(algorithm, key).pipe(
    Effect.flatMap((peer) => agreement.deriveSharedSecret(pair.privateKey, peer)),
    Effect.catchReason("CryptoError", "InvalidKey", () =>
      Effect.fail(alert(Alert.IllegalParameter, "Invalid peer key share.")),
    ),
  );
  return { publicKey, shared };
});

/**
 * The hybrid exchange: the ML-KEM encapsulation, then the classical agreement.
 *
 * The share and the secret both start with the ML-KEM half (RFC 10024 §§4.2, 4.3).
 */
const hybridSecret = Effect.fnUntraced(function* (
  group: SupportedGroup,
  { encapsulationKeyLength }: Hybrid,
  key: Uint8Array,
) {
  const encapsulation = yield* Kem.use((kem) =>
    kem.encapsulate(key.subarray(0, encapsulationKeyLength)),
  ).pipe(
    Effect.catchReason("CryptoError", "InvalidKey", () =>
      Effect.fail(alert(Alert.IllegalParameter, "Invalid ML-KEM-768 encapsulation key.")),
    ),
  );
  const classical = yield* classicalSecret(group, key.subarray(encapsulationKeyLength));
  return {
    publicKey: join(encapsulation.ciphertext, classical.publicKey),
    shared: join(encapsulation.sharedKey, classical.shared),
  };
});

/** The group's key exchange: the server's share, and the secret both sides derive. */
const agreeOnSecret = Effect.fnUntraced(function* ({ group, key }: ClientShare) {
  return yield* Option.match(group.hybrid, {
    onNone: () => classicalSecret(group, key),
    onSome: (hybrid) => hybridSecret(group, hybrid, key),
  });
});

/** SHA-256 of "HelloRetryRequest", which marks a ServerHello as a retry (RFC 8446 §4.1.3). */
const HELLO_RETRY_REQUEST_RANDOM = Result.getOrThrow(
  Hex.decode("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"),
);

/** Writes the layout ServerHello and HelloRetryRequest share (RFC 8446 §4.1.3). */
const encodeServerHello = (
  random: Uint8Array,
  suite: CipherSuite,
  keyShare: readonly Uint8Array[],
  selectedIdentity: Option.Option<number>,
) => {
  const emptySessionId = vector(1);
  return message(
    HandshakeType.ServerHello,
    u16(LEGACY_VERSION),
    random,
    emptySessionId,
    u16(suite),
    Uint8Array.of(NULL_COMPRESSION),
    vector(
      2,
      extension(ExtensionType.SupportedVersions, u16(TLS_1_3)),
      extension(ExtensionType.KeyShare, ...keyShare),
      ...Option.match(selectedIdentity, {
        onNone: () => [],
        onSome: (index) => [extension(ExtensionType.PreSharedKey, u16(index))],
      }),
    ),
  );
};

/**
 * Asks for a second ClientHello with a key share in one group (RFC 8446 §4.1.4).
 *
 * It names the cipher suite the ServerHello will use. RFC 9001 §8.4 prohibits the middlebox
 * compatibility mode that fills legacy_session_id, and QUIC validates the client's address in its
 * Retry, so this echoes an empty session ID and sends no cookie.
 */
export const helloRetryRequest = (group: SupportedGroup, suite: CipherSuite) =>
  encodeServerHello(HELLO_RETRY_REQUEST_RANDOM, suite, [u16(group.id)], Option.none());

const serverHello = (
  group: SupportedGroup,
  suite: CipherSuite,
  publicKey: Uint8Array,
  selectedIdentity: Option.Option<number>,
) =>
  Effect.map(
    SecureRandom.SecureRandom.use((source) => source.randomBytes(32)),
    (random) =>
      encodeServerHello(random, suite, [u16(group.id), vector(2, publicKey)], selectedIdentity),
  );

/** Sends EncryptedExtensions and the server Finished, which end a resumed handshake (RFC 8446 §4.4). */
const finish = Effect.fnUntraced(function* (
  schedule: KeySchedule,
  serverSecret: Uint8Array,
  hellos: Uint8Array,
  extensions: Uint8Array,
) {
  const verifyData = yield* schedule.serverFinished(
    serverSecret,
    yield* schedule.hash(hellos, extensions),
  );
  return join(extensions, message(HandshakeType.Finished, verifyData));
});

/** Signs and authenticates everything sent so far, and returns the whole Handshake flight. */
const authenticate = Effect.fnUntraced(function* (
  credential: ServerCredential,
  schedule: KeySchedule,
  serverSecret: Uint8Array,
  hellos: Uint8Array,
  extensions: Uint8Array,
) {
  const unsigned = join(extensions, credential.certificate);
  const proof = yield* credential.certificateVerify(yield* schedule.hash(hellos, unsigned));
  return yield* finish(schedule, serverSecret, hellos, join(unsigned, proof));
});

/**
 * The tickets a flight will issue: the caller configured them, and the client offered psk_dhe_ke
 * (RFC 8446 §4.2.9).
 */
const ticketsToIssue = (offer: ReadyFields, tickets: Option.Option<SessionTickets>) =>
  offer.pskDheKe ? tickets : Option.none();

/**
 * The hostname EncryptedExtensions acknowledges.
 *
 * RFC 6066 §3 says a server resuming a session must not include server_name, and RFC 8446 §4.2.11
 * gives TLS 1.3 no reason to: the client names its host again in the resumption ClientHello.
 */
const acknowledgedName = (offer: ReadyFields, resumption: Option.Option<Resumption>) =>
  Option.match(resumption, {
    onNone: () => offer.serverName,
    onSome: () => Option.none(),
  });

/**
 * Builds the server's flight for a ClientHello that needs no retry, and what it keeps of the client.
 *
 * @param transcript - The handshake messages before the ServerHello: the ClientHello, or the
 * messages that replace it after a HelloRetryRequest (RFC 8446 §4.4.1).
 * @param tickets - The caller's ticket configuration, which the flight keeps only when it will
 * issue tickets.
 * @param resumption - The PSK this flight resumes, which replaces the certificate it would sign with.
 * @param clientEarlySecret - The secret of accepted 0-RTT data, which the flight acknowledges (RFC 8446 §4.2.10).
 * @param clientAuthentication - The check of a client certificate, when the caller asks for one. A
 * resumed handshake carries no CertificateRequest (RFC 8446 §4.3.2).
 */
export const buildFlight = Effect.fnUntraced(function* (
  identity: SigningIdentity,
  transportParameters: Uint8Array,
  offer: ReadyFields,
  transcript: Uint8Array,
  tickets: Option.Option<SessionTickets>,
  resumption: Option.Option<Resumption>,
  clientEarlySecret: Option.Option<Redacted.Redacted<Uint8Array>>,
  clientAuthentication: Option.Option<ClientAuthentication>,
) {
  const schedule = offer.suite.schedule;
  const extensions = encryptedExtensions(
    offer.protocol,
    transportParameters,
    acknowledgedName(offer, resumption),
    Option.isSome(clientEarlySecret),
  );
  const request = Option.map(
    Option.isSome(resumption) ? Option.none<ClientAuthentication>() : clientAuthentication,
    (authentication) => ({ authentication, message: certificateRequest() }),
  );
  const prefix = Option.match(request, {
    onNone: () => extensions,
    onSome: ({ message }) => join(extensions, message),
  });
  const { publicKey, shared } = yield* agreeOnSecret(offer.share);
  const initial = yield* serverHello(
    offer.share.group,
    offer.suite.code,
    publicKey,
    Option.map(resumption, ({ selectedIdentity }) => selectedIdentity),
  );

  const hellos = join(transcript, initial);
  const keys = yield* schedule.handshakeKeys(
    shared,
    yield* schedule.hash(hellos),
    Option.map(resumption, ({ psk }) => psk),
  );
  const handshake = yield* Option.match(resumption, {
    onNone: () =>
      Effect.flatMap(Effect.fromResult(offer.credential), (index) =>
        authenticate(
          credentialAt(identity, index),
          schedule,
          keys.handshake.server,
          hellos,
          prefix,
        ),
      ),
    onSome: () => finish(schedule, keys.handshake.server, hellos, prefix),
  });
  const sent = join(hellos, handshake);
  const transcriptHash = yield* schedule.hash(sent);
  const application = yield* keys.application(transcriptHash);

  const flight: ServerFlight = {
    initial,
    handshake,
    cipherSuite: offer.suite.code,
    protocol: snapshot(offer.protocol),
    peerTransportParameters: snapshot(offer.transportParameters),
    handshakeSecrets: Redacted.make(keys.handshake),
    serverApplicationSecret: Redacted.make(application.server),
    resumed: Option.isSome(resumption),
    clientEarlySecret,
  };
  const pending = yield* Option.match(request, {
    onNone: () =>
      Effect.map(schedule.clientVerifier(keys.handshake.client, transcriptHash), (verify) =>
        Pending.Finished({
          verify,
          verifyDataLength: schedule.digestLength,
          clientApplicationSecret: Redacted.make(application.client),
          issueTickets: Option.map(ticketsToIssue(offer, tickets), (config) =>
            ticketIssuer(
              config,
              {
                suite: offer.suite,
                serverName: offer.serverName,
                protocol: offer.protocol,
                masterSecret: keys.resumptionMasterSecret,
                transcript: sent,
              },
              resumption,
            ),
          ),
          clientCertificateChain: Option.none(),
        }),
      ),
    onSome: ({ authentication }) =>
      Effect.succeed(
        Pending.ClientCertificate({
          transcript: sent,
          schedule,
          clientHandshakeSecret: Redacted.make(keys.handshake.client),
          verifyDataLength: schedule.digestLength,
          clientApplicationSecret: Redacted.make(application.client),
          authentication,
        }),
      ),
  });
  return { flight, pending };
});
