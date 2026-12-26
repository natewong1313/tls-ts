import { it } from "@effect/vitest";
import { Effect } from "effect";
import { expect } from "vite-plus/test";
import { tlsLayer } from "../index";
import { handshakeKeys, clientVerifier } from "./schedule";
const hex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (x) => Number.parseInt(x, 16));
it.effect(
  "matches both directions of RFC 8448 section 3 and authenticates only the exact Finished",
  () =>
    Effect.gen(function* () {
      const keys = yield* handshakeKeys(
        hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"),
        hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"),
      );
      expect(keys.handshake.client).toEqual(
        hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"),
      );
      expect(keys.handshake.server).toEqual(
        hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"),
      );
      const digest = hex("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");
      const application = yield* keys.application(digest);
      expect(application.client).toEqual(
        hex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"),
      );
      expect(application.server).toEqual(
        hex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"),
      );
      const verify = yield* clientVerifier(keys.handshake.client, digest);
      const finished = hex("a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61");
      expect(yield* verify(finished)).toBe(true);
      for (let bit = 0; bit < 256; bit++) {
        const corrupt = finished.slice();
        corrupt[bit >> 3] ^= 1 << (bit % 8);
        expect(yield* verify(corrupt)).toBe(false);
      }
    }).pipe(Effect.provide(tlsLayer)),
);
