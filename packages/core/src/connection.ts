import { Data, Effect, Option, Redacted, Result, Semaphore } from "effect";
import { Alert, alert, cryptographyFailed, type HandshakeError } from "./errors";
import { checkVerdict, type ClientAuthentication } from "./handshake/client-auth";
import { acceptEarlyData } from "./handshake/early-data";
import { parseSecondHello } from "./handshake/hello-retry";
import { parseOpening, type ReadyFields, type RetryFields } from "./handshake/negotiation";
import { acceptPsk } from "./handshake/pre-shared-key";
import {
  buildFlight,
  helloRetryRequest,
  Pending,
  type PendingClientCertificate,
  type PendingClientVerify,
  type PendingFinished,
  pendingFinished,
  type ServerFlight,
} from "./handshake/server-flight";
import type { SessionTickets } from "./handshake/session-ticket";
import { clientCertificate, verifyClientCertificateVerify } from "./identity/client-certificate";
import {
  type ServerIdentity,
  type SigningIdentity,
  signingIdentity,
} from "./identity/server-identity";
import type { TlsCrypto } from "./tls-layer";
import { type CipherSuite, HandshakeType } from "./wire/codes";
import { readMessage } from "./wire/reader";
import { join, snapshot } from "./wire/writer";

/** What an `Initial` event carries. */
interface InitialFields {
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

/** What a `Complete` event carries. */
interface CompleteFields {
  /** Protects 1-RTT packets the client sends. */
  readonly clientApplicationSecret: Redacted.Redacted<Uint8Array>;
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
   * It is absent when the caller asked for no client certificate, and when a client that could
   * decline sent none.
   */
  readonly clientCertificateChain: Option.Option<readonly Uint8Array[]>;
}

/** One handshake step's result: bytes to send, or a secret to keep. */
export type ConnectionEvent = Data.TaggedEnum<{
  Initial: InitialFields;
  ServerFlight: ServerFlight;
  Complete: CompleteFields;
}>;

/** Constructs and matches connection events, as `ConnectionEvent.$match(event, { ... })`. */
export const ConnectionEvent = Data.taggedEnum<ConnectionEvent>();

/** The HelloRetryRequest, and the transport parameters of the ClientHello it answers. */
export type InitialEvent = Data.TaggedEnum.Value<ConnectionEvent, "Initial">;

/** The server's answer to a ClientHello it can proceed with. */
export type ServerFlightEvent = Data.TaggedEnum.Value<ConnectionEvent, "ServerFlight">;

/** The handshake is complete, and the client's 1-RTT secret is ready. */
export type CompleteEvent = Data.TaggedEnum.Value<ConnectionEvent, "Complete">;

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

/**
 * One server handshake, tracked between messages.
 *
 * Close the connection when `read` fails.
 */
export interface ServerConnection {
  /**
   * Processes one complete handshake message, with its 4-byte header.
   *
   * Reads run one at a time. A read that starts and does not succeed ends the connection, even when
   * it is interrupted, because the caller cannot tell how far it got. A read interrupted while
   * waiting for another one to finish changes nothing.
   */
  read(completeMessage: Uint8Array): Effect.Effect<void, HandshakeError, TlsCrypto>;
  /**
   * Takes the events produced since the last call.
   *
   * Events wait here until a caller drains them, so a read that fails or is interrupted loses none.
   */
  readonly output: Effect.Effect<readonly ConnectionEvent[]>;
}

/** What the state after a HelloRetryRequest carries. */
interface RetriedFields {
  /** The first ClientHello, whose hash replaces it in the transcript (RFC 8446 §4.4.1). */
  readonly first: Uint8Array;
  readonly opening: RetryFields;
  /** The HelloRetryRequest sent in answer to the first ClientHello. */
  readonly retry: Uint8Array;
}

/** Where one connection's handshake has reached. */
type State = Data.TaggedEnum<{
  Start: {};
  Retried: RetriedFields;
  AwaitingClientCertificate: PendingClientCertificate;
  AwaitingClientCertificateVerify: PendingClientVerify;
  AwaitingFinished: PendingFinished;
  Complete: {};
  Failed: {};
}>;

const State = Data.taggedEnum<State>();

/** What reading one message does: the state it reaches, and the event it produces, if any. */
interface Step {
  readonly next: State;
  readonly event: Option.Option<ConnectionEvent>;
}

/** The server's side of one connection, which no message changes. */
interface Local {
  readonly identity: SigningIdentity;
  readonly transportParameters: Uint8Array;
  readonly tickets: Option.Option<SessionTickets>;
  readonly clientAuthentication: Option.Option<ClientAuthentication>;
}

const answer = Effect.fnUntraced(function* (
  { identity, transportParameters, tickets, clientAuthentication }: Local,
  offer: ReadyFields,
  transcript: Uint8Array,
  binderBefore: Uint8Array,
  hello: Option.Option<Uint8Array>,
) {
  const resumption = yield* acceptPsk(tickets, offer, binderBefore);
  const clientEarlySecret = yield* acceptEarlyData({
    tickets,
    offered: offer.earlyData,
    hello,
    resumption,
    protocol: offer.protocol,
    serverName: offer.serverName,
    schedule: offer.suite.schedule,
  });
  const { flight, pending } = yield* buildFlight(
    identity,
    transportParameters,
    offer,
    transcript,
    tickets,
    resumption,
    clientEarlySecret,
    clientAuthentication,
  );
  return {
    next: Pending.$match(pending, {
      Finished: (pending) => State.AwaitingFinished(pending),
      ClientCertificate: (pending) => State.AwaitingClientCertificate(pending),
    }),
    event: Option.some(ConnectionEvent.ServerFlight(flight)),
  };
});

const requestRetry = (first: Uint8Array, opening: RetryFields): Step => {
  const retry = helloRetryRequest(opening.group, opening.suite.code);
  return {
    next: State.Retried({ first, opening, retry }),
    event: Option.some(
      ConnectionEvent.Initial({
        initial: snapshot(retry),
        cipherSuite: opening.suite.code,
        peerTransportParameters: snapshot(opening.transportParameters),
      }),
    ),
  };
};

/** The bytes before a first ClientHello in the transcript its binders cover (RFC 8446 §4.2.11.2). */
const EMPTY = new Uint8Array();

const readHello = Effect.fnUntraced(function* (local: Local, clientHello: Uint8Array) {
  const opening = yield* Effect.fromResult(parseOpening(clientHello, local.identity));
  return opening._tag === "Retry"
    ? requestRetry(clientHello, opening)
    : yield* answer(local, opening, clientHello, EMPTY, Option.some(clientHello));
});

const readRetriedHello = Effect.fnUntraced(function* (
  local: Local,
  { first, opening, retry }: RetriedFields,
  second: Uint8Array,
) {
  const offer = yield* Effect.fromResult(parseSecondHello(opening, second, local.identity));
  const prefix = yield* opening.suite.schedule.retryPrefix(first);
  const before = join(prefix, retry);
  return yield* answer(local, offer, join(before, second), before, Option.none());
});

const verifyData = (message: Uint8Array, length: number) =>
  Result.gen(function* () {
    const body = yield* readMessage(message, HandshakeType.Finished);
    const bytes = yield* body.readBytes(length);
    yield* body.end();
    return bytes;
  });

const readFinished = Effect.fnUntraced(function* (
  {
    verify,
    verifyDataLength,
    clientApplicationSecret,
    issueTickets,
    clientCertificateChain,
  }: PendingFinished,
  message: Uint8Array,
) {
  if (!(yield* verify(yield* Effect.fromResult(verifyData(message, verifyDataLength))))) {
    return yield* alert(Alert.DecryptError, "Client Finished verification failed.");
  }
  const sessionTickets = yield* Option.match(issueTickets, {
    onNone: () => Effect.succeed<readonly Uint8Array[]>([]),
    onSome: (issue) => issue(message),
  });
  return {
    next: State.Complete(),
    event: Option.some(
      ConnectionEvent.Complete({
        clientApplicationSecret,
        sessionTickets,
        clientCertificateChain,
      }),
    ),
  };
});

const readClientCertificate = Effect.fnUntraced(function* (
  pending: PendingClientCertificate,
  message: Uint8Array,
) {
  const certificate = yield* clientCertificate(message);
  const transcript = join(pending.transcript, message);
  if (Option.isSome(certificate)) {
    return {
      next: State.AwaitingClientCertificateVerify({
        pending,
        certificate: certificate.value,
        transcript,
      }),
      event: Option.none(),
    };
  }
  if (pending.authentication.required ?? true) {
    return yield* alert(Alert.CertificateRequired, "The client sent no certificate.");
  }
  return {
    next: State.AwaitingFinished(yield* pendingFinished(pending, transcript, Option.none())),
    event: Option.none(),
  };
});

const readClientCertificateVerify = Effect.fnUntraced(function* (
  { pending, certificate, transcript }: PendingClientVerify,
  message: Uint8Array,
) {
  yield* verifyClientCertificateVerify(
    message,
    certificate.leaf,
    yield* pending.schedule.hash(transcript),
  );
  const verdict = yield* pending.authentication.verify(certificate.chain.map(snapshot));
  yield* checkVerdict(verdict);
  return {
    next: State.AwaitingFinished(
      yield* pendingFinished(pending, join(transcript, message), Option.some(certificate.chain)),
    ),
    event: Option.none(),
  };
});

/** Reads one message in the state the handshake has reached, and changes nothing itself. */
const step = Effect.fn("Tls.read")(
  (local: Local, state: State, message: Uint8Array) =>
    State.$match(state, {
      Start: () => readHello(local, message),
      Retried: (retried) => readRetriedHello(local, retried, message),
      AwaitingClientCertificate: (pending) => readClientCertificate(pending, message),
      AwaitingClientCertificateVerify: (pending) => readClientCertificateVerify(pending, message),
      AwaitingFinished: (pending) => readFinished(pending, message),
      Complete: () => alert(Alert.UnexpectedMessage, "The handshake is already complete."),
      Failed: () => alert(Alert.UnexpectedMessage, "The handshake has already failed."),
    }),
  Effect.catchTag("CryptoError", cryptographyFailed("TLS cryptography failed.")),
);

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
  const clientAuthentication = Option.fromUndefinedOr(options?.clientAuthentication);
  const local: Local = {
    identity: signingIdentity(identity),
    transportParameters: snapshot(transportParameters),
    tickets: Option.isSome(clientAuthentication)
      ? Option.none()
      : Option.fromUndefinedOr(options?.tickets),
    clientAuthentication,
  };
  const serial = Semaphore.makeUnsafe(1);
  let state: State = State.Start();
  let events: readonly ConnectionEvent[] = [];

  const commit = ({ next, event }: Step) => {
    state = next;
    events = Option.match(event, {
      onNone: () => events,
      onSome: (value) => [...events, value],
    });
  };

  const fail = Effect.sync(() => {
    state = State.Failed();
  });

  const drain = () => {
    const drained = events;
    events = [];
    return drained;
  };

  const advance = (message: Uint8Array) =>
    Effect.suspend(() => step(local, state, message)).pipe(
      Effect.map(commit),
      Effect.onError(() => fail),
    );

  return {
    read: (completeMessage) => serial.withPermit(advance(snapshot(completeMessage))),
    output: Effect.sync(drain),
  };
};
