import { Effect, Redacted } from "effect";
import { KeyFormat, Signature } from "effect/crypto";
import {
  createServerConnection,
  makeServerIdentity,
  type ServerFlightEvent,
  tlsLayer,
} from "@natewong1313/tls-ts/effect";
import { clientFinished } from "../shared/client-finished.ts";
import { clientHello, serverTransportParameters } from "../shared/client-hello.ts";
import { certificateChain, privateKeyPkcs8, protocols } from "../shared/credential.ts";
import { describeComplete, describeFlight } from "../shared/flight.ts";

/** The example stands in for the client, so it builds the Finished the client would send. */
const finishedFor = (flight: ServerFlightEvent) =>
  Effect.promise(() =>
    clientFinished(Redacted.value(flight.handshakeSecrets).client, {
      clientHello,
      initial: flight.initial,
      handshake: flight.handshake,
    }),
  );

const handshake = Effect.gen(function* () {
  const privateKey = yield* KeyFormat.decodePrivate(
    KeyFormat.pkcs8,
    Signature.ed25519,
    privateKeyPkcs8,
  );
  const identity = yield* makeServerIdentity({ certificateChain, privateKey, protocols });
  const connection = createServerConnection(identity, serverTransportParameters);

  yield* connection.read(clientHello);
  const flightEvents = yield* connection.output;
  const [flight] = flightEvents;
  if (flightEvents.length !== 1 || flight._tag !== "ServerFlight")
    throw new Error("Expected one ServerFlight event.");

  yield* connection.read(yield* finishedFor(flight));
  const completeEvents = yield* connection.output;
  const [complete] = completeEvents;
  if (completeEvents.length !== 1 || complete._tag !== "Complete")
    throw new Error("Expected one Complete event.");

  return [
    ...describeFlight({
      protocol: flight.protocol,
      initial: flight.initial,
      handshake: flight.handshake,
      peerTransportParameters: flight.peerTransportParameters,
      serverApplicationSecretLength: Redacted.value(flight.serverApplicationSecret).length,
    }),
    describeComplete(Redacted.value(complete.clientApplicationSecret).length),
  ];
});

for (const line of await Effect.runPromise(handshake.pipe(Effect.provide(tlsLayer)))) {
  console.log(line);
}
