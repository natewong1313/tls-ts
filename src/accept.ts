import { Effect, Redacted } from "effect";
import { KeyAgreement, type Mac, SecureRandom } from "effect/crypto";
import { snapshot } from "./bytes";
import {
  Alert,
  alert,
  cryptographyFailed,
  type QuicProtocolViolation,
  type TlsAlert,
} from "./errors";
import { FinishedGate } from "./gate";
import { type ClientShare, parseHello, type ReadyOpening } from "./hello";
import type { NamedGroup } from "./named-group";
import {
  clientVerifier,
  handshakeKeys,
  hash,
  serverFinished,
  type TrafficSecrets,
} from "./schedule";
import type { ServerIdentity } from "./server-identity";
import {
  ExtensionType,
  extension,
  HandshakeType,
  join,
  LEGACY_VERSION,
  message,
  NULL_COMPRESSION,
  TLS_1_3,
  TLS_AES_128_GCM_SHA256,
  u16,
  vector,
} from "./wire";

/** Every way `accept` can fail. */
export type AcceptError = QuicProtocolViolation | TlsAlert;

/** What one connection brings to its handshake. */
export interface ClientOpening {
  /** The complete ClientHello message, with its 4-byte header. */
  readonly clientHello: Uint8Array;
  /** The server's encoded transport parameters for this connection, at most about 64 KiB. */
  readonly transportParameters: Uint8Array;
}

/**
 * Verifies the client's Finished message, and returns the client's 1-RTT secret.
 *
 * Only success completes the handshake. The first attempt is the only one, even if it fails or is
 * interrupted; later ones fail with `unexpected_message`.
 */
export type Finish = (
  clientFinished: Uint8Array,
) => Effect.Effect<Redacted.Redacted<Uint8Array>, TlsAlert, Mac.Mac>;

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
  readonly finish: Finish;
}

/** What a server flight carries, apart from the step that finishes the handshake. */
export type ServerFlightFields = Omit<ServerFlight, "finish">;

/** What the server needs from a ClientHello it can answer. */
export type ClientHelloOffer = Omit<ReadyOpening, "_tag">;

const encryptedExtensions = (protocol: Uint8Array, transportParameters: Uint8Array) =>
  message(
    HandshakeType.EncryptedExtensions,
    vector(
      2,
      extension(ExtensionType.Alpn, vector(2, vector(1, protocol))),
      extension(ExtensionType.QuicTransportParameters, transportParameters),
    ),
  );

const agreeOnSecret = Effect.fnUntraced(function* ({ group, key }: ClientShare) {
  const agreement = yield* KeyAgreement.KeyAgreement;
  const pair = yield* agreement.generateKeyPair(group.algorithm);
  const publicKey = yield* KeyAgreement.toBytes(pair.publicKey);
  const shared = yield* KeyAgreement.publicKey(group.algorithm, key).pipe(
    Effect.flatMap((peer) => agreement.deriveSharedSecret(pair.privateKey, peer)),
    Effect.catchReason("CryptoError", "InvalidKey", () =>
      Effect.fail(alert(Alert.IllegalParameter, "Invalid peer key share.")),
    ),
  );
  return { publicKey, shared };
});

const serverHello = Effect.fnUntraced(function* (group: NamedGroup, publicKey: Uint8Array) {
  const random = yield* SecureRandom.SecureRandom.use((source) => source.randomBytes(32));
  const emptySessionId = vector(1);
  return message(
    HandshakeType.ServerHello,
    u16(LEGACY_VERSION),
    random,
    emptySessionId,
    u16(TLS_AES_128_GCM_SHA256),
    Uint8Array.of(NULL_COMPRESSION),
    vector(
      2,
      extension(ExtensionType.SupportedVersions, u16(TLS_1_3)),
      extension(ExtensionType.KeyShare, u16(group.id), vector(2, publicKey)),
    ),
  );
});

/** SHA-256 of "HelloRetryRequest", which marks a ServerHello as a retry (RFC 8446 §4.1.3). */
const HELLO_RETRY_REQUEST_RANDOM = Uint8Array.of(
  0xcf,
  0x21,
  0xad,
  0x74,
  0xe5,
  0x9a,
  0x61,
  0x11,
  0xbe,
  0x1d,
  0x8c,
  0x02,
  0x1e,
  0x65,
  0xb8,
  0x91,
  0xc2,
  0xa2,
  0x11,
  0x16,
  0x7a,
  0xbb,
  0x8c,
  0x5e,
  0x07,
  0x9e,
  0x09,
  0xe2,
  0xc8,
  0xa8,
  0x33,
  0x9c,
);

/**
 * Asks for a second ClientHello with a key share in one group (RFC 8446 §4.1.4).
 *
 * It names the cipher suite the ServerHello will use. RFC 9001 §8.4 prohibits the middlebox
 * compatibility mode that fills legacy_session_id, and QUIC validates the client's address in its
 * Retry, so this echoes an empty session ID and sends no cookie.
 */
export const helloRetryRequest = (group: NamedGroup) =>
  message(
    HandshakeType.ServerHello,
    u16(LEGACY_VERSION),
    HELLO_RETRY_REQUEST_RANDOM,
    vector(1),
    u16(TLS_AES_128_GCM_SHA256),
    Uint8Array.of(NULL_COMPRESSION),
    vector(
      2,
      extension(ExtensionType.SupportedVersions, u16(TLS_1_3)),
      extension(ExtensionType.KeyShare, u16(group.id)),
    ),
  );

/** Signs and authenticates everything sent so far, and returns the whole Handshake flight. */
const authenticate = Effect.fnUntraced(function* (
  identity: ServerIdentity,
  serverSecret: Uint8Array,
  hellos: Uint8Array,
  extensions: Uint8Array,
) {
  const unsigned = join(extensions, identity.certificate);
  const proof = yield* identity.certificateVerify(yield* hash(hellos, unsigned));
  const signed = join(unsigned, proof);
  const verifyData = yield* serverFinished(serverSecret, yield* hash(hellos, signed));
  return join(signed, message(HandshakeType.Finished, verifyData));
});

const makeFinish = Effect.fnUntraced(function* (
  handshakeSecret: Uint8Array,
  transcriptHash: Uint8Array,
  applicationSecret: Uint8Array,
) {
  const verify = yield* clientVerifier(handshakeSecret, transcriptHash);
  const gate = new FinishedGate();
  return Effect.fn("Tls.finish")(
    function* (clientFinished: Uint8Array) {
      const verifyData = yield* Effect.fromResult(gate.claim(clientFinished));
      if (!(yield* verify(verifyData))) {
        return yield* alert(Alert.DecryptError, "Client Finished verification failed.");
      }
      return Redacted.make(applicationSecret);
    },
    Effect.catchTag("CryptoError", cryptographyFailed("Could not verify Finished.")),
  );
});

/**
 * Builds the server's flight for a ClientHello that needs no retry.
 *
 * @param transcript - The handshake messages before the ServerHello: the ClientHello, or the
 * messages that replace it after a HelloRetryRequest (RFC 8446 §4.4.1).
 */
export const buildFlight = Effect.fnUntraced(function* (
  identity: ServerIdentity,
  transportParameters: Uint8Array,
  offer: ClientHelloOffer,
  transcript: Uint8Array,
) {
  const extensions = encryptedExtensions(offer.protocol, transportParameters);
  const { publicKey, shared } = yield* agreeOnSecret(offer.share);
  const initial = yield* serverHello(offer.share.group, publicKey);

  const hellos = join(transcript, initial);
  const keys = yield* handshakeKeys(shared, yield* hash(hellos));
  const handshake = yield* authenticate(identity, keys.handshake.server, hellos, extensions);
  const transcriptHash = yield* hash(hellos, handshake);
  const application = yield* keys.application(transcriptHash);

  return {
    initial,
    handshake,
    protocol: snapshot(offer.protocol),
    peerTransportParameters: snapshot(offer.transportParameters),
    handshakeSecrets: Redacted.make(keys.handshake),
    serverApplicationSecret: Redacted.make(application.server),
    finish: yield* makeFinish(keys.handshake.client, transcriptHash, application.client),
  } satisfies ServerFlight;
});

/**
 * Answers one ClientHello with the server's whole flight.
 *
 * Close the connection on any failure. Transport parameters too long for their extension are a
 * defect.
 */
export const accept = Effect.fn("Tls.accept")(
  function* (identity: ServerIdentity, opening: ClientOpening) {
    const clientHello = snapshot(opening.clientHello);
    const transportParameters = snapshot(opening.transportParameters);
    const offer = yield* Effect.fromResult(parseHello(clientHello, identity));
    return yield* buildFlight(identity, transportParameters, offer, clientHello);
  },
  Effect.catchTag("CryptoError", cryptographyFailed("TLS cryptography failed.")),
);
