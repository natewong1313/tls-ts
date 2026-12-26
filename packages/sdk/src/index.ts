// traits-ignore-file flat-tag-over-variant-guards: Native events and errors carry no `_tag`. Callers tell events apart by their fields and errors by `instanceof`.
import { Data, Effect, ManagedRuntime, Option, Redacted, Schema } from "effect";
import { Digest, Signature } from "effect/crypto";
import {
  type ConnectionEvent as EffectConnectionEvent,
  createServerConnection as createEffectConnection,
  InvalidServerIdentity as EffectInvalidServerIdentity,
  type ServerIdentity as EffectServerIdentity,
  makeServerIdentity as makeEffectIdentity,
  type ServerKeyAlgorithm,
  tlsLayer,
} from "@natewong1313/tls-ts-effect-sdk";

const inspectSymbol: unique symbol = Symbol.for("nodejs.util.inspect.custom");

/**
 * A secret the caller may read, and that prints redacted.
 *
 * `String`, template literals, `JSON.stringify` and Node's `util.inspect` show `[redacted]`;
 * `value` returns the secret. Redaction does not erase memory.
 */
export class Secret<T> {
  readonly #value: T;

  constructor(value: T) {
    this.#value = value;
  }

  /** The secret; treat byte values as immutable. */
  value(): T {
    return this.#value;
  }

  /** Hides the secret from `String` and template literals. */
  toString(): string {
    return "[redacted]";
  }

  /** Hides the secret from `JSON.stringify`. */
  toJSON(): string {
    return "[redacted]";
  }

  /** Hides the secret from `util.inspect` and `console.log` in Node. */
  [inspectSymbol](): string {
    return "[redacted]";
  }
}

/** The secrets each side protects its packets with, at one encryption level. */
export interface TrafficSecrets {
  readonly client: Uint8Array;
  readonly server: Uint8Array;
}

/** The HelloRetryRequest, and the transport parameters of the ClientHello it answers. */
export interface InitialEvent {
  /** The HelloRetryRequest message, to send in Initial packets. */
  readonly initial: Uint8Array;
  /**
   * The client's encoded transport parameters.
   *
   * Validate them before sending this message.
   */
  readonly peerTransportParameters: Uint8Array;
}

/** The server's answer to a ClientHello it can proceed with. */
export interface ServerFlightEvent {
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
  readonly handshakeSecrets: Secret<TrafficSecrets>;
  /** Protects 1-RTT packets the server sends. */
  readonly serverApplicationSecret: Secret<Uint8Array>;
}

/** The handshake is complete, and the client's 1-RTT secret is ready. */
export interface CompleteEvent {
  /** Protects 1-RTT packets the client sends. */
  readonly clientApplicationSecret: Secret<Uint8Array>;
}

/**
 * One handshake step's result: bytes to send, or a secret to keep.
 *
 * Only a `ServerFlightEvent` has `handshake`, and only a `CompleteEvent` has
 * `clientApplicationSecret`, so `"handshake" in event` narrows the type.
 */
export type ConnectionEvent = InitialEvent | ServerFlightEvent | CompleteEvent;

/** What a caller chooses about a server, for all its connections. */
export interface ServerIdentityOptions {
  /**
   * DER certificates, leaf first.
   *
   * The caller is responsible for chain trust, validity dates and host names.
   */
  readonly certificateChain: readonly [Uint8Array, ...Uint8Array[]];
  /**
   * The key the server signs with: ECDSA P-256, RSA-PSS with SHA-256, or Ed25519.
   *
   * It may be non-extractable.
   */
  readonly privateKey: CryptoKey;
  /** ALPN names in order of preference, each 1 to 255 bytes. */
  readonly protocols: readonly Uint8Array[];
}

const identityBrand: unique symbol = Symbol("tls-ts.ServerIdentity");

/**
 * A checked server configuration, shared by every connection.
 *
 * Build it with `makeServerIdentity`.
 */
export interface ServerIdentity {
  /** Keeps the identity opaque, so only `makeServerIdentity` builds one. */
  readonly [identityBrand]: true;
}

/**
 * The handshake failed.
 *
 * QUIC closes with 0x100 plus `description` (RFC 9001 §4.8).
 */
export class TlsAlert extends Error {
  /** The alert description (RFC 8446 §6). */
  readonly description: number;

  constructor(description: number, message: string) {
    super(message);
    this.name = "TlsAlert";
    this.description = description;
  }
}

/**
 * The ClientHello breaks a rule of QUIC, not TLS.
 *
 * QUIC closes with PROTOCOL_VIOLATION.
 */
export class QuicProtocolViolation extends Error {
  constructor(message: string) {
    super(message);
    this.name = "QuicProtocolViolation";
  }
}

/**
 * The server's own certificates, key or protocols cannot be served.
 *
 * Invalid credentials are startup failures.
 */
export class InvalidServerIdentity extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidServerIdentity";
  }
}

/**
 * The WebCrypto services one handshake uses, built once for the module.
 *
 * Every layer is a `Layer.effect` with no finalizer, and the native API has no close step, so one
 * runtime serves every identity and connection without leaking a scope.
 */
const runtime = ManagedRuntime.make(tlsLayer);

const identities = new WeakMap<ServerIdentity, EffectServerIdentity>();

const invalid = (reason: string) =>
  new InvalidServerIdentity(`Cannot serve this identity: ${reason}`);

const isSha256 = (hash: unknown) =>
  typeof hash === "object" && hash !== null && "name" in hash && hash.name === "SHA-256";

/**
 * The signature algorithm a WebCrypto key signs with, when this server supports it.
 *
 * Only the key's `algorithm` field is read, so a non-extractable key works.
 */
const serverKeyAlgorithm = (cryptoKey: CryptoKey): Option.Option<ServerKeyAlgorithm> => {
  const { algorithm } = cryptoKey;
  switch (algorithm.name) {
    case "Ed25519":
      return Option.some(Signature.ed25519);
    case "ECDSA":
      return "namedCurve" in algorithm && algorithm.namedCurve === "P-256"
        ? Option.some(Signature.ecdsaP256)
        : Option.none();
    case "RSA-PSS":
      return "hash" in algorithm &&
        isSha256(algorithm.hash) &&
        "modulusLength" in algorithm &&
        typeof algorithm.modulusLength === "number"
        ? Option.some(
            Signature.rsaPss({ hash: Digest.sha256, modulusLength: algorithm.modulusLength }),
          )
        : Option.none();
    default:
      return Option.none();
  }
};

/**
 * Core's `InvalidServerIdentity` as the native one.
 *
 * Core reports invalid credentials as a failure and invalid ALPN configuration as a defect, so both
 * channels need this mapping.
 */
const nativeIdentityError = (error: EffectInvalidServerIdentity) =>
  new InvalidServerIdentity(error.message);

/** Maps core's invalid identity, and keeps every other defect a defect. */
const identityDefect = (defect: unknown) =>
  Schema.is(EffectInvalidServerIdentity)(defect)
    ? Effect.fail(nativeIdentityError(defect))
    : Effect.die(defect);

/** Copies a chain before the first await, keeping its leaf required. */
const copyChain = (
  chain: readonly [Uint8Array, ...Uint8Array[]],
): [Uint8Array, ...Uint8Array[]] => {
  const [leaf, ...rest] = chain;
  return [Uint8Array.from(leaf), ...rest.map((certificate) => Uint8Array.from(certificate))];
};

/**
 * Checks and encodes a server's configuration. Call it once, before serving.
 *
 * The key may be non-extractable, but it must be a private key with the `sign` usage. A failure is
 * an `InvalidServerIdentity`.
 */
export const makeServerIdentity = async ({
  certificateChain,
  privateKey: cryptoKey,
  protocols,
}: ServerIdentityOptions): Promise<ServerIdentity> => {
  const chain = copyChain(certificateChain);
  const names = protocols.map((protocol) => Uint8Array.from(protocol));
  const algorithm = serverKeyAlgorithm(cryptoKey);
  if (Option.isNone(algorithm)) {
    throw invalid("the key must be ECDSA P-256, RSA-PSS with SHA-256, or Ed25519.");
  }
  const identity = await runtime.runPromise(
    Effect.gen(function* () {
      const privateKey = yield* Signature.privateKeyFromCryptoKey(algorithm.value, cryptoKey);
      return yield* makeEffectIdentity({ certificateChain: chain, privateKey, protocols: names });
    }).pipe(
      Effect.catchTags({
        CryptoError: () =>
          Effect.fail(invalid("the key must be a private key with the sign usage.")),
        InvalidServerIdentity: (error) => Effect.fail(nativeIdentityError(error)),
      }),
      Effect.catchDefect(identityDefect),
    ),
  );
  const native: ServerIdentity = { [identityBrand]: true };
  identities.set(native, identity);
  return Object.freeze(native);
};

/** The core identity behind a native one. */
const coreIdentity = (identity: ServerIdentity) => {
  const core = identities.get(identity);
  if (core === undefined) throw new TypeError("Build the identity with makeServerIdentity.");
  return core;
};

/** Matches core's events, whose matcher the effect SDK does not export. */
const EffectEvent = Data.taggedEnum<EffectConnectionEvent>();

/** Maps one core event, turning each redacted secret into a `Secret`. */
const nativeEvent = (event: EffectConnectionEvent): ConnectionEvent =>
  EffectEvent.$match(event, {
    Initial: ({ initial, peerTransportParameters }): InitialEvent => ({
      initial,
      peerTransportParameters,
    }),
    ServerFlight: ({
      initial,
      handshake,
      protocol,
      peerTransportParameters,
      handshakeSecrets,
      serverApplicationSecret,
    }): ServerFlightEvent => ({
      initial,
      handshake,
      protocol,
      peerTransportParameters,
      handshakeSecrets: new Secret<TrafficSecrets>(Redacted.value(handshakeSecrets)),
      serverApplicationSecret: new Secret<Uint8Array>(Redacted.value(serverApplicationSecret)),
    }),
    Complete: ({ clientApplicationSecret }): CompleteEvent => ({
      clientApplicationSecret: new Secret<Uint8Array>(Redacted.value(clientApplicationSecret)),
    }),
  });

/**
 * One server handshake, tracked between messages.
 *
 * Close the connection when `read` fails.
 */
export interface ServerConnection {
  /**
   * Processes one complete handshake message, with its 4-byte header.
   *
   * Reads run one at a time. A read that starts and does not succeed ends the connection.
   */
  read(completeMessage: Uint8Array): Promise<void>;
  /**
   * Takes the events produced since the last call.
   *
   * Events wait here until a caller drains them, so a read that fails loses none.
   */
  output(): readonly ConnectionEvent[];
}

/**
 * Starts one server handshake.
 *
 * The connection copies `transportParameters`, so the caller may reuse its buffer. Send the events
 * `output` drains.
 */
export const createServerConnection = (
  identity: ServerIdentity,
  transportParameters: Uint8Array,
): ServerConnection => {
  const connection = createEffectConnection(coreIdentity(identity), transportParameters);
  return {
    read: (completeMessage) =>
      runtime.runPromise(
        connection.read(completeMessage).pipe(
          Effect.catchTags({
            TlsAlert: (error) => Effect.fail(new TlsAlert(error.description, error.message)),
            // This failure only becomes the promise's rejection, where native callers use `instanceof`.
            // oxlint-disable-next-line effecttsgo/global-error-in-effect-failure
            QuicProtocolViolation: (error) => Effect.fail(new QuicProtocolViolation(error.message)),
          }),
        ),
      ),
    output: () => runtime.runSync(connection.output).map(nativeEvent),
  };
};
