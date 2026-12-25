import { Effect, Exit, Redacted, Semaphore } from "effect";
import type { Digest, KeyAgreement, Mac, SecureRandom, Signature } from "effect/crypto";
import {
  type AcceptError,
  buildFlight,
  type ClientHelloOffer,
  type Finish,
  helloRetryRequest,
  type ServerFlightFields,
} from "./accept";
import { snapshot } from "./bytes";
import { Alert, alert, cryptographyFailed } from "./errors";
import { parseOpening, parseSecondHello, type RetryOpening } from "./hello";
import { retryTranscript } from "./retry-transcript";
import type { ServerIdentity } from "./server-identity";

/** The cryptography one handshake read needs, which the caller provides once. */
type HandshakeCrypto =
  | Digest.Digest
  | KeyAgreement.KeyAgreement
  | Mac.Mac
  | SecureRandom.SecureRandom
  | Signature.Signature;

/** The HelloRetryRequest, and the transport parameters of the ClientHello it answers. */
export interface InitialEvent {
  readonly _tag: "Initial";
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
export type ServerFlightEvent = ServerFlightFields & { readonly _tag: "ServerFlight" };

/** The handshake is complete, and the client's 1-RTT secret is ready. */
export interface CompleteEvent {
  readonly _tag: "Complete";
  /** Protects 1-RTT packets the client sends. */
  readonly clientApplicationSecret: Redacted.Redacted<Uint8Array>;
}

/** One handshake step's result: bytes to send, or a secret to keep. */
export type ConnectionEvent = InitialEvent | ServerFlightEvent | CompleteEvent;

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
  read(completeMessage: Uint8Array): Effect.Effect<void, AcceptError, HandshakeCrypto>;
  /**
   * Takes the events produced since the last call.
   *
   * Events wait here until a caller drains them, so a read that fails or is interrupted loses none.
   */
  readonly output: Effect.Effect<readonly ConnectionEvent[]>;
}

/** Where one connection's handshake has reached. */
type State =
  | { readonly _tag: "Start" }
  | {
      readonly _tag: "Retried";
      /** The first ClientHello, whose hash replaces it in the transcript (RFC 8446 §4.4.1). */
      readonly first: Uint8Array;
      readonly opening: RetryOpening;
      /** The HelloRetryRequest sent in answer to the first ClientHello. */
      readonly retry: Uint8Array;
    }
  | { readonly _tag: "AwaitingFinished"; readonly finish: Finish }
  | { readonly _tag: "Complete" }
  | { readonly _tag: "Failed" };

/** The state between a HelloRetryRequest and the ClientHello that answers it. */
type Retried = Extract<State, { readonly _tag: "Retried" }>;

/** Whether no later message can move the handshake. */
const isTerminal = (current: State) => current._tag === "Complete" || current._tag === "Failed";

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
  const parameters = snapshot(transportParameters);
  const serial = Semaphore.makeUnsafe(1);
  let state: State = { _tag: "Start" };
  let events: readonly ConnectionEvent[] = [];

  const emit = (event: ConnectionEvent) => {
    events = [...events, event];
  };

  const end = () => {
    if (!isTerminal(state)) state = { _tag: "Failed" };
  };

  const endUnlessSuccess = (exit: Exit.Exit<void, AcceptError>) =>
    Exit.isSuccess(exit) ? Effect.void : Effect.sync(end);

  const answer = Effect.fnUntraced(function* (offer: ClientHelloOffer, transcript: Uint8Array) {
    const accepted = yield* buildFlight(identity, parameters, offer, transcript).pipe(
      Effect.catchTag("CryptoError", cryptographyFailed("TLS cryptography failed.")),
    );
    const { finish, ...flight } = accepted;
    state = { _tag: "AwaitingFinished", finish };
    emit({ _tag: "ServerFlight", ...flight });
  });

  const open = Effect.fnUntraced(function* (clientHello: Uint8Array) {
    const opening = yield* Effect.fromResult(parseOpening(clientHello, identity));
    if (opening._tag === "Retry") {
      const retry = helloRetryRequest(opening.group);
      state = { _tag: "Retried", first: clientHello, opening, retry };
      emit({
        _tag: "Initial",
        initial: snapshot(retry),
        peerTransportParameters: snapshot(opening.transportParameters),
      });
      return;
    }
    yield* answer(opening, clientHello);
  });

  const retried = Effect.fnUntraced(function* (second: Uint8Array, previous: Retried) {
    const offer = yield* Effect.fromResult(parseSecondHello(previous.opening, second, identity));
    yield* answer(offer, yield* retryTranscript(previous.first, previous.retry, second));
  });

  const complete = Effect.fnUntraced(function* (clientFinished: Uint8Array, verify: Finish) {
    const clientApplicationSecret = yield* verify(clientFinished);
    state = { _tag: "Complete" };
    emit({ _tag: "Complete", clientApplicationSecret });
  });

  const process = Effect.fn("Tls.read")(function* (message: Uint8Array) {
    const current = state;
    switch (current._tag) {
      case "Start":
        return yield* open(message);
      case "Retried":
        return yield* retried(message, current);
      case "AwaitingFinished":
        return yield* complete(message, current.finish);
      case "Complete":
        return yield* alert(Alert.UnexpectedMessage, "The handshake is already complete.");
      case "Failed":
        return yield* alert(Alert.UnexpectedMessage, "The handshake has already failed.");
    }
  });

  const drain = () => {
    const drained = events;
    events = [];
    return drained;
  };

  return {
    read: (completeMessage) =>
      serial.withPermits(1)(
        process(snapshot(completeMessage)).pipe(Effect.onExit(endUnlessSuccess)),
      ),
    output: Effect.sync(drain),
  };
};
