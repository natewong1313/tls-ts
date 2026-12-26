import { createServerConnection, makeServerIdentity } from "@natewong1313/tls-ts";
import { clientFinished } from "../shared/client-finished.ts";
import { clientHello, serverTransportParameters } from "../shared/client-hello.ts";
import { certificateChain, privateKeyPkcs8, protocols } from "../shared/credential.ts";
import { describeComplete, describeFlight } from "../shared/flight.ts";

/** The test key behind the leaf certificate. */
const privateKey = await crypto.subtle.importKey(
  "pkcs8",
  privateKeyPkcs8,
  { name: "Ed25519" },
  false,
  ["sign"],
);

const identity = await makeServerIdentity({ certificateChain, privateKey, protocols });
const connection = createServerConnection(identity, serverTransportParameters);

await connection.read(clientHello);
const flightEvents = connection.output();
const [flight] = flightEvents;
if (flightEvents.length !== 1 || !("handshake" in flight))
  throw new Error("Expected one ServerFlight event.");

/** The example stands in for the client, so it builds the Finished the client would send. */
const finished = await clientFinished(flight.handshakeSecrets.value().client, {
  clientHello,
  initial: flight.initial,
  handshake: flight.handshake,
});

await connection.read(finished);
const completeEvents = connection.output();
const [complete] = completeEvents;
if (completeEvents.length !== 1 || !("clientApplicationSecret" in complete))
  throw new Error("Expected one Complete event.");

for (const line of describeFlight({
  protocol: flight.protocol,
  initial: flight.initial,
  handshake: flight.handshake,
  peerTransportParameters: flight.peerTransportParameters,
  serverApplicationSecretLength: flight.serverApplicationSecret.value().length,
})) {
  console.log(line);
}

console.log(describeComplete(complete.clientApplicationSecret.value().length));
