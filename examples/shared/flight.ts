import { describeHandshake } from "./handshake.ts";

/** What an example prints about a server flight: its public fields, and no secret. */
export interface FlightReport {
  readonly protocol: Uint8Array;
  readonly initial: Uint8Array;
  readonly handshake: Uint8Array;
  readonly peerTransportParameters: Uint8Array;
  /** The length of the server's 1-RTT secret, which stands in for the secret itself. */
  readonly serverApplicationSecretLength: number;
}

const decoder = new TextDecoder();

/** Describes a server flight without revealing a secret. */
export const describeFlight = (flight: FlightReport): readonly string[] => [
  `protocol ${decoder.decode(flight.protocol)}`,
  `initial ${flight.initial.length} bytes: ${describeHandshake(flight.initial)}`,
  `handshake ${flight.handshake.length} bytes: ${describeHandshake(flight.handshake)}`,
  `peer transport parameters ${flight.peerTransportParameters.length} bytes`,
  `server application secret ${flight.serverApplicationSecretLength} bytes`,
];

/** Describes the end of the handshake without revealing the client's secret. */
export const describeComplete = (clientApplicationSecretLength: number) =>
  `client application secret ${clientApplicationSecretLength} bytes`;
