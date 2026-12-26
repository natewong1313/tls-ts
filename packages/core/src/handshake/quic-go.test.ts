import { it } from "@effect/vitest";
import { Effect } from "effect";
import { expect } from "vite-plus/test";
import { makeServerIdentity, tlsLayer } from "../index";
import { openConnection } from "../testing/connection";
import { p256Credentials } from "../testing/credentials";
import { QUIC_GO_CLIENT_HELLOS } from "../testing/quic-go-client-hellos";
import { HandshakeType } from "../wire/codes";

const protocol = new TextEncoder().encode("quic-echo-example");

for (const [index, clientHello] of QUIC_GO_CLIENT_HELLOS.entries()) {
  it.effect(`negotiates ALPN from quic-go ClientHello ${index}`, () =>
    Effect.gen(function* () {
      const { privateKey, certificateChain } = yield* p256Credentials;
      const identity = yield* makeServerIdentity({
        privateKey,
        certificateChain,
        protocols: [protocol],
      });
      const { flight } = yield* openConnection(identity, {
        clientHello,
        transportParameters: new Uint8Array(),
      });
      expect(flight.protocol).toEqual(protocol);
      expect(flight.peerTransportParameters.length).toBeGreaterThan(0);
      expect(flight.initial[0]).toBe(HandshakeType.ServerHello);
    }).pipe(Effect.provide(tlsLayer)),
  );
}
