import { Effect } from "effect";
import { createServerConnection, type ServerConnection, type ServerIdentity } from "../index";

/** A ClientHello the server can answer, and the server's encoded transport parameters. */
export interface AnswerableHello {
  readonly clientHello: Uint8Array;
  readonly transportParameters: Uint8Array;
}

/** Reads one message, and returns the one event it must produce. */
export const readOne = Effect.fnUntraced(function* (
  connection: ServerConnection,
  message: Uint8Array,
) {
  yield* connection.read(message);
  const events = yield* connection.output;
  if (events.length !== 1) {
    return yield* Effect.die(new RangeError(`Expected one event, got ${events.length}.`));
  }
  return events[0];
});

/** Opens a connection with a ClientHello that needs no retry, and returns the server's flight. */
export const openConnection = Effect.fnUntraced(function* (
  identity: ServerIdentity,
  { clientHello, transportParameters }: AnswerableHello,
) {
  const connection = createServerConnection(identity, transportParameters);
  const flight = yield* readOne(connection, clientHello);
  if (flight._tag !== "ServerFlight") {
    return yield* Effect.die(new TypeError(`Expected a ServerFlight event, got ${flight._tag}.`));
  }
  return { connection, flight };
});
