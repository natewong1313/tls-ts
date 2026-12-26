import { createServerConnection, makeServerIdentity } from "@natewong1313/tls-ts";
import { certificateChain, clientHello, privateKeyPkcs8, protocols } from "./fixtures.ts";

const privateKey = await crypto.subtle.importKey(
  "pkcs8",
  privateKeyPkcs8,
  { name: "Ed25519" },
  false,
  ["sign"],
);
const identity = await makeServerIdentity({ certificateChain, privateKey, protocols });
const connection = createServerConnection(identity, Uint8Array.of(1));

await connection.read(clientHello);
const [flight] = connection.output();
if (flight === undefined || !("handshake" in flight)) throw new Error("Expected a server flight.");
console.log(`native: a server flight of ${flight.handshake.length} bytes`);
