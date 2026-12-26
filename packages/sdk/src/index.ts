// traits-ignore-file flat-tag-over-variant-guards: Native events and errors carry no `_tag`. Callers tell events apart by their fields and errors by `instanceof`.
import { Array as Arr, Effect, ManagedRuntime, Option, Redacted } from "effect";
import { Digest, Signature } from "effect/crypto";
import {
  CipherSuite as CoreCipherSuite,
  type ClientAuthentication as EffectClientAuthentication,
  ConnectionEvent as EffectConnectionEvent,
  createServerConnection as createEffectConnection,
  type EarlyData as EffectEarlyData,
  type EarlyDataOffer as EffectEarlyDataOffer,
  type ServerIdentity as EffectServerIdentity,
  type InvalidServerIdentity as EffectInvalidServerIdentity,
  type InvalidSessionTickets as EffectInvalidSessionTickets,
  makeServerIdentity as makeEffectIdentity,
  makeSessionTickets as makeEffectTickets,
  NamedGroup as CoreNamedGroup,
  type ServerKeyAlgorithm,
  type SessionTickets as EffectSessionTickets,
  tlsLayer,
} from "@natewong1313/tls-ts-effect-sdk";

export const CipherSuite = { ...CoreCipherSuite } as const;
export type CipherSuite = (typeof CipherSuite)[keyof typeof CipherSuite];

export const NamedGroup = { ...CoreNamedGroup } as const;
export type NamedGroup = (typeof NamedGroup)[keyof typeof NamedGroup];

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
  /** The cipher suite the retry names, and the ServerHello will use (RFC 8446 §4.1.4). */
  readonly cipherSuite: CipherSuite;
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
  readonly handshakeSecrets: Secret<TrafficSecrets>;
  /** Protects 1-RTT packets the server sends. */
  readonly serverApplicationSecret: Secret<Uint8Array>;
  /** Whether the client's PSK was accepted, so this flight carries no certificate (RFC 8446 §4.4.2). */
  readonly resumed: boolean;
  /**
   * Protects the client's 0-RTT packets, `undefined` unless the server accepted early data.
   *
   * When it is `undefined`, discard any 0-RTT packets you received (RFC 9001 §4.6.2).
   */
  readonly clientEarlySecret: Secret<Uint8Array> | undefined;
}

/** The handshake is complete, and the client's 1-RTT secret is ready. */
export interface CompleteEvent {
  /** Protects 1-RTT packets the client sends. */
  readonly clientApplicationSecret: Secret<Uint8Array>;
  /**
   * Complete NewSessionTicket messages, to send in 1-RTT CRYPTO frames.
   *
   * Empty when the server issues none. Retransmit these bytes as they are; the connection never
   * issues a ticket twice.
   */
  readonly sessionTickets: readonly Uint8Array[];
  /**
   * The client's authenticated DER chain, leaf first.
   *
   * It is `undefined` when the caller asked for no client certificate, and when a client that could
   * decline sent none.
   */
  readonly clientCertificateChain: readonly Uint8Array[] | undefined;
}

/**
 * One handshake step's result: bytes to send, or a secret to keep.
 *
 * Only a `ServerFlightEvent` has `handshake`, and only a `CompleteEvent` has
 * `clientApplicationSecret`, so `"handshake" in event` narrows the type.
 */
export type ConnectionEvent = InitialEvent | ServerFlightEvent | CompleteEvent;

/** One certificate chain and the key that signs with it. */
export interface ServerCredentialOptions {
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
}

/** One certificate chain and its key, bound to the DNS hostname it serves. */
export interface ServerNamedCredentialOptions extends ServerCredentialOptions {
  /** The exact ASCII DNS hostname this credential serves; compared case-insensitively. */
  readonly serverName: string;
}

interface ServerPreferences {
  /** ALPN names in order of preference, each 1 to 255 bytes. */
  readonly protocols: readonly Uint8Array[];
  /**
   * The cipher suites to negotiate, in server preference order.
   *
   * Omit it for TLS_AES_128_GCM_SHA256 alone. Each entry must be a `CipherSuite` code.
   */
  readonly cipherSuites?: readonly CipherSuite[];
  /**
   * The named groups to negotiate, in server preference order.
   *
   * Omit it for X25519, then secp256r1. secp384r1 stays off by default because it costs more server
   * work per handshake, and X25519MLKEM768 needs a runtime with ML-KEM-768. Each entry must be a
   * `NamedGroup` code.
   */
  readonly namedGroups?: readonly NamedGroup[];
}

/** What a caller chooses about a server with one certificate chain. */
export interface ServerIdentityOptions extends ServerCredentialOptions, ServerPreferences {}

/** What a caller chooses about a server that tries several certificate chains. */
export interface ServerCredentialsOptions extends ServerPreferences {
  /**
   * At least one certificate chain and its key, in the order the server tries them.
   *
   * A handshake uses the first one whose signature scheme the client offers.
   */
  readonly credentials: readonly [ServerCredentialOptions, ...ServerCredentialOptions[]];
}

/** What a caller chooses about a server that selects a credential by server_name (RFC 6066 §3). */
export interface ServerNamedCredentialsOptions extends ServerPreferences {
  /**
   * At least one hostname-bound credential, in server preference order.
   *
   * A handshake uses the first credential for the ClientHello's hostname whose signature scheme the
   * client offers. A hostname with no credential gets `unrecognized_name`, and a ClientHello with no
   * server_name gets `missing_extension`.
   */
  readonly credentials: readonly [ServerNamedCredentialOptions, ...ServerNamedCredentialOptions[]];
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
 * The server cannot issue resumption tickets with the keys or policy it was given.
 *
 * Invalid ticket configuration is a startup failure.
 */
export class InvalidSessionTickets extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidSessionTickets";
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

const nativeIdentityError = ({ message }: EffectInvalidServerIdentity) =>
  new InvalidServerIdentity(message);

/** Copies a chain before the first await, keeping its leaf required. */
const copyChain = (
  chain: readonly [Uint8Array, ...Uint8Array[]],
): [Uint8Array, ...Uint8Array[]] => {
  if (chain.length === 0) throw invalid("the chain must contain nonempty certificates.");
  const [leaf, ...rest] = chain;
  return [Uint8Array.from(leaf), ...rest.map((certificate) => Uint8Array.from(certificate))];
};

/** The credential pairs a caller configured, in server order. */
const credentialOptions = (
  options: ServerIdentityOptions | ServerCredentialsOptions | ServerNamedCredentialsOptions,
): readonly (ServerCredentialOptions | ServerNamedCredentialOptions)[] =>
  "credentials" in options ? options.credentials : [options];

/** A copied chain and its key, with the algorithm that key signs with. */
interface PreparedCredential {
  readonly certificateChain: readonly [Uint8Array, ...Uint8Array[]];
  readonly serverName: Option.Option<string>;
  readonly cryptoKey: CryptoKey;
  readonly algorithm: ServerKeyAlgorithm;
}

/** Copies a credential and reads its key algorithm before the first await. */
const prepareCredential = (
  credential: ServerCredentialOptions | ServerNamedCredentialOptions,
): PreparedCredential => {
  const { certificateChain, privateKey } = credential;
  const algorithm = serverKeyAlgorithm(privateKey);
  if (Option.isNone(algorithm)) {
    throw invalid("the key must be ECDSA P-256, RSA-PSS with SHA-256, or Ed25519.");
  }
  return {
    certificateChain: copyChain(certificateChain),
    serverName: "serverName" in credential ? Option.some(credential.serverName) : Option.none(),
    cryptoKey: privateKey,
    algorithm: algorithm.value,
  };
};

/**
 * Checks and encodes a server's configuration. Call it once, before serving.
 *
 * A caller gives one credential pair, a nonempty list in server order, or a nonempty list bound to
 * ASCII DNS hostnames. Every pair is checked; a handshake uses the first whose signature scheme the
 * client offers. A named list requires server_name and selects only among the credentials bound to
 * the hostname it carries. The key may be non-extractable, but it must be a private key with the
 * `sign` usage. A failure, including a cipher suite or named group this server cannot run, is an
 * `InvalidServerIdentity`.
 */
export const makeServerIdentity = async (
  options: ServerIdentityOptions | ServerCredentialsOptions | ServerNamedCredentialsOptions,
): Promise<ServerIdentity> => {
  const configured = credentialOptions(options);
  const credentials = configured.map(prepareCredential);
  const names = options.protocols.map((protocol) => Uint8Array.from(protocol));
  const suites = options.cipherSuites === undefined ? undefined : [...options.cipherSuites];
  const groups = options.namedGroups === undefined ? undefined : [...options.namedGroups];
  if (!Arr.isArrayNonEmpty(credentials)) {
    throw invalid("it needs at least one credential.");
  }
  const identity = await runtime.runPromise(
    Effect.gen(function* () {
      const coreCredentials = yield* Effect.forEach(
        credentials,
        ({ certificateChain, cryptoKey, algorithm, serverName }) =>
          Signature.privateKeyFromCryptoKey(algorithm, cryptoKey).pipe(
            Effect.map((privateKey) =>
              Option.isSome(serverName)
                ? { certificateChain, privateKey, serverName: serverName.value }
                : { certificateChain, privateKey },
            ),
          ),
      );
      return yield* makeEffectIdentity({
        credentials: coreCredentials,
        protocols: names,
        ...(suites === undefined ? {} : { cipherSuites: suites }),
        ...(groups === undefined ? {} : { namedGroups: groups }),
      });
    }).pipe(
      Effect.catchTags({
        CryptoError: () =>
          Effect.fail(invalid("the key must be a private key with the sign usage.")),
        InvalidServerIdentity: (error) => Effect.fail(nativeIdentityError(error)),
      }),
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

/**
 * What a caller decides about one offer of 0-RTT data (RFC 8446 §4.2.10).
 *
 * `serverName` is the hostname the ticket's connection served, or `undefined` when the configuration
 * is not named.
 */
export interface EarlyDataOffer {
  /** The ALPN protocol this handshake negotiated (RFC 7301 §3.2). */
  readonly protocol: Uint8Array;
  readonly serverName: string | undefined;
  /** The caller's context sealed in the ticket, which may differ from the current one. */
  readonly context: Uint8Array;
  /** The ticket's age by the server clock, in milliseconds. */
  readonly ageMillis: number;
}

/** The record a caller must keep to accept one ClientHello at most once (RFC 8446 §8.2). */
export interface EarlyDataClaim {
  /** The verified binder of the selected identity, which no attacker can vary (RFC 8446 §8.2). */
  readonly replayKey: Uint8Array;
  /** The server time at which the freshness check alone rejects this ClientHello (RFC 8446 §8.3). */
  readonly expiresAtMillis: number;
}

/**
 * The caller's policy for 0-RTT data.
 *
 * `claim` must record the key and answer whether it is new in one step, and every server that holds
 * the keys must share that record. One process alone limits a replay to once per process.
 */
export interface EarlyData {
  /** Caller bytes sealed into every ticket this configuration issues, at most 1024. */
  readonly context: Uint8Array;
  /**
   * Whether this offer may use 0-RTT. Only exactly `true` accepts.
   *
   * A callback that throws, rejects or returns anything else declines early data, and the handshake
   * continues as an ordinary resumption. What it threw is logged.
   */
  readonly approve: (offer: EarlyDataOffer) => boolean | Promise<boolean>;
  /**
   * Records the replay key and answers whether this is its first use.
   *
   * Only exactly `true` accepts, and a callback that throws or rejects declines early data.
   */
  readonly claim: (claim: EarlyDataClaim) => boolean | Promise<boolean>;
}

/**
 * What a caller chooses about the tickets a server issues and accepts.
 *
 * The server keeps no ticket state: each ticket carries its own state, sealed with the caller's
 * keys. A key set is safe to share only between servers with the same identity and the same policy.
 *
 * Every seal uses a fresh random 96-bit nonce, so retire a key after 2^32 tickets. A stolen ticket
 * and the key that seals it reveal the PSK inside; the (EC)DHE exchange that `psk_dhe_ke` names
 * still protects the resumed connection.
 */
export interface SessionTicketsOptions {
  /**
   * AES-256-GCM keys, newest first.
   *
   * The first key seals every ticket, and every key opens one, so rotating means building a new
   * value with the new key first.
   */
  readonly keys: readonly Uint8Array[];
  /** How long a ticket stays valid: 1 to 604800 seconds (RFC 8446 §4.6.1). */
  readonly lifetimeSeconds: number;
  /**
   * How many tickets one handshake sends, from 1 to 8.
   *
   * Omit it for 2.
   */
  readonly count?: number;
  /**
   * Accepts 0-RTT data, with the caller's approval and replay policy.
   *
   * Omit it to answer every `early_data` offer with a 1-RTT handshake.
   */
  readonly earlyData?: EarlyData;
}

/** A native early data callback that threw or rejected; it declines 0-RTT and logs the cause. */
class EarlyDataCallbackFailure {
  readonly cause: unknown;

  constructor(cause: unknown) {
    this.cause = cause;
  }
}

/** Runs a native callback, where only exactly `true` accepts and a throw or rejection declines. */
const answered = (run: () => boolean | Promise<boolean>, message: string) =>
  Effect.tryPromise({
    try: async () => (await run()) === true,
    catch: (cause) => new EarlyDataCallbackFailure(cause),
  }).pipe(
    Effect.tapError(({ cause }) => Effect.logError(message, cause)),
    Effect.orElseSucceed(() => false),
  );

/** Wraps a native policy in the Effect one the core reads. */
const coreEarlyData = (policy: EarlyData): EffectEarlyData => ({
  context: Uint8Array.from(policy.context),
  approve: (offer: EffectEarlyDataOffer) =>
    answered(
      () =>
        policy.approve({
          protocol: offer.protocol,
          serverName: Option.getOrUndefined(offer.serverName),
          context: offer.context,
          ageMillis: offer.ageMillis,
        }),
      "The early data approver failed.",
    ),
  claim: (record) => answered(() => policy.claim(record), "The early data claim failed."),
});

const ticketsBrand: unique symbol = Symbol("tls-ts.SessionTickets");

/**
 * Checked ticket keys and policy, shared by every connection.
 *
 * Build it with `makeSessionTickets`.
 */
export interface SessionTickets {
  /** Keeps the tickets opaque, so only `makeSessionTickets` builds one. */
  readonly [ticketsBrand]: true;
}

const ticketConfigs = new WeakMap<SessionTickets, EffectSessionTickets>();

const nativeTicketsError = ({ message }: EffectInvalidSessionTickets) =>
  new InvalidSessionTickets(message);

/**
 * Checks and copies a ticket configuration. Call it once per key set, before serving.
 *
 * A key that is not 32 bytes, a lifetime outside 1 to 604800 seconds, a count outside 1 to 8, or an
 * early data context longer than 1024 bytes is an `InvalidSessionTickets`.
 */
export const makeSessionTickets = async (
  options: SessionTicketsOptions,
): Promise<SessionTickets> => {
  const keys = options.keys.map((key) => Redacted.make(Uint8Array.from(key)));
  const earlyData = options.earlyData === undefined ? undefined : coreEarlyData(options.earlyData);
  const config = await runtime.runPromise(
    makeEffectTickets({
      keys,
      lifetimeSeconds: options.lifetimeSeconds,
      ...(options.count === undefined ? {} : { count: options.count }),
      ...(earlyData === undefined ? {} : { earlyData }),
    }).pipe(
      Effect.catchTags({
        InvalidSessionTickets: (error) => Effect.fail(nativeTicketsError(error)),
      }),
    ),
  );
  const native: SessionTickets = { [ticketsBrand]: true };
  ticketConfigs.set(native, config);
  return Object.freeze(native);
};

/** The core ticket configuration behind a native one. */
const coreTickets = (tickets: SessionTickets) => {
  const core = ticketConfigs.get(tickets);
  if (core === undefined) throw new TypeError("Build the tickets with makeSessionTickets.");
  return core;
};

/** Wraps a redacted core secret in the native `Secret` type. */
const nativeSecret = <T>(secret: Redacted.Redacted<T>): Secret<T> =>
  new Secret<T>(Redacted.value(secret));

/** Maps one core event, turning each redacted secret into a `Secret`. */
const nativeEvent = (event: EffectConnectionEvent): ConnectionEvent =>
  EffectConnectionEvent.$match(event, {
    Initial: ({ initial, cipherSuite, peerTransportParameters }): InitialEvent => ({
      initial,
      cipherSuite,
      peerTransportParameters,
    }),
    ServerFlight: ({
      initial,
      handshake,
      cipherSuite,
      protocol,
      peerTransportParameters,
      handshakeSecrets,
      serverApplicationSecret,
      resumed,
      clientEarlySecret,
    }): ServerFlightEvent => ({
      initial,
      handshake,
      cipherSuite,
      protocol,
      peerTransportParameters,
      handshakeSecrets: nativeSecret(handshakeSecrets),
      serverApplicationSecret: nativeSecret(serverApplicationSecret),
      resumed,
      clientEarlySecret: Option.getOrUndefined(Option.map(clientEarlySecret, nativeSecret)),
    }),
    Complete: ({
      clientApplicationSecret,
      sessionTickets,
      clientCertificateChain,
    }): CompleteEvent => ({
      clientApplicationSecret: nativeSecret(clientApplicationSecret),
      sessionTickets,
      clientCertificateChain: Option.getOrUndefined(clientCertificateChain),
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

/** The certificate alerts a native verifier may name (RFC 8446 §6.2). */
export type ClientCertificateRejection =
  | "bad_certificate"
  | "certificate_revoked"
  | "certificate_expired"
  | "certificate_unknown"
  | "unknown_ca"
  | "access_denied";

/** What a native verifier decides about a client's certificate chain. */
export type ClientCertificateVerdict = "trusted" | ClientCertificateRejection;

/**
 * How a caller authenticates a client's certificate chain.
 *
 * The package checks the message structure, the certificates' DER and X.509 shape, the leaf's usage
 * and key, and that the client holds the key. It does not build a path, check names, dates or
 * revocation, or consult a trust store: `verify` owns all of that.
 */
export interface ClientAuthentication {
  /**
   * Decides whether the chain is trusted.
   *
   * It receives the DER chain, leaf first, as copies, and runs only after the client has proved it
   * holds the leaf key. Return exactly `"trusted"` to accept the client, or the certificate alert
   * that rejects it. A callback that throws, rejects or returns anything else ends the handshake
   * with `internal_error`. What it threw is logged, and the peer never learns why.
   */
  readonly verify: (
    chain: readonly Uint8Array[],
  ) => ClientCertificateVerdict | Promise<ClientCertificateVerdict>;
  /**
   * Whether a client that sends no certificate is refused.
   *
   * Omit it for `true`.
   */
  readonly required?: boolean;
}

/**
 * What a caller chooses about one connection.
 *
 * `tickets` and `clientAuthentication` cannot both be given: a resumed handshake carries no client
 * Certificate (RFC 8446 §4.4), so a ticket would skip the check. At run time `clientAuthentication`
 * wins.
 */
export type ServerConnectionOptions =
  | {
      /**
       * Issues resumption tickets after the client Finished, and accepts the ones it issued.
       *
       * Omit it to issue none and to answer a PSK offer with a full handshake.
       */
      readonly tickets?: SessionTickets;
      readonly clientAuthentication?: never;
    }
  | {
      /**
       * Asks the client for a certificate, and checks the chain it sends.
       *
       * The connection then issues no ticket and accepts no PSK, so it always runs a full handshake.
       * The server application secret is released with the flight, before the client is
       * authenticated: send nothing meant only for an authenticated client until `Complete`.
       */
      readonly clientAuthentication: ClientAuthentication;
      readonly tickets?: never;
    };

/** A native verifier that threw or rejected with `cause`; the peer sees `internal_error`. */
class VerifierFailure {
  readonly cause: unknown;

  constructor(cause: unknown) {
    this.cause = cause;
  }
}

/** The alert for a failure of the server's own (RFC 8446 §6.2). */
const INTERNAL_ERROR = 80;

/** Wraps a native verifier in the Effect one the core runs after the client proves possession. */
const coreAuthentication = ({
  verify,
  required,
}: ClientAuthentication): EffectClientAuthentication => ({
  verify: (chain) =>
    Effect.tryPromise({
      try: async () => verify(chain),
      catch: (cause) => new VerifierFailure(cause),
    }).pipe(
      Effect.tapError(({ cause }) =>
        Effect.logError("The client certificate verifier failed.", cause),
      ),
      Effect.orDie,
    ),
  ...(required === undefined ? {} : { required }),
});

/**
 * Starts one server handshake.
 *
 * The connection copies `transportParameters`, so the caller may reuse its buffer. Send the events
 * `output` drains.
 */
export const createServerConnection = (
  identity: ServerIdentity,
  transportParameters: Uint8Array,
  options?: ServerConnectionOptions,
): ServerConnection => {
  const authentication = options?.clientAuthentication;
  const chosen = options?.tickets;
  const connection = createEffectConnection(
    coreIdentity(identity),
    transportParameters,
    authentication === undefined
      ? chosen === undefined
        ? {}
        : { tickets: coreTickets(chosen) }
      : { clientAuthentication: coreAuthentication(authentication) },
  );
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
          Effect.catchDefect((defect) =>
            defect instanceof VerifierFailure
              ? Effect.fail(new TlsAlert(INTERNAL_ERROR, "The client certificate verifier failed."))
              : Effect.die(defect),
          ),
        ),
      ),
    output: () => runtime.runSync(connection.output).map(nativeEvent),
  };
};
