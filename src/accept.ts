import { Effect, Redacted } from "effect";
import { KeyAgreement, type Mac, SecureRandom } from "effect/crypto";
import {
  Alert,
  alert,
  cryptographyFailed,
  type QuicProtocolViolation,
  type TlsAlert,
} from "./errors";
import { FinishedGate } from "./gate";
import { type ClientShare, parseHello } from "./hello";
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
  /**
   * Verifies the client's Finished message, and returns the client's 1-RTT secret.
   *
   * Only success completes the handshake. The first attempt is the only one, even if it fails or is
   * interrupted; later ones fail with `unexpected_message`.
   */
  readonly finish: (
    clientFinished: Uint8Array,
  ) => Effect.Effect<Redacted.Redacted<Uint8Array>, TlsAlert, Mac.Mac>;
}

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
 * Answers one ClientHello with the server's whole flight.
 *
 * Close the connection on any failure. Transport parameters too long for their extension are a
 * defect.
 */
export const accept = Effect.fn("Tls.accept")(
  function* (identity: ServerIdentity, opening: ClientOpening) {
    const clientHello = opening.clientHello.slice();
    const offer = yield* Effect.fromResult(parseHello(clientHello, identity));
    const extensions = encryptedExtensions(offer.protocol, opening.transportParameters);
    const { publicKey, shared } = yield* agreeOnSecret(offer.share);
    const initial = yield* serverHello(offer.share.group, publicKey);

    const hellos = join(clientHello, initial);
    const keys = yield* handshakeKeys(shared, yield* hash(hellos));
    const handshake = yield* authenticate(identity, keys.handshake.server, hellos, extensions);
    const transcriptHash = yield* hash(hellos, handshake);
    const application = yield* keys.application(transcriptHash);

    const flight: ServerFlight = {
      initial,
      handshake,
      protocol: offer.protocol,
      peerTransportParameters: offer.transportParameters.slice(),
      handshakeSecrets: Redacted.make(keys.handshake),
      serverApplicationSecret: Redacted.make(application.server),
      finish: yield* makeFinish(keys.handshake.client, transcriptHash, application.client),
    };
    return flight;
  },
  Effect.catchTag("CryptoError", cryptographyFailed("TLS cryptography failed.")),
);
