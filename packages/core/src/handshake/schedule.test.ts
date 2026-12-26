import { it } from "@effect/vitest";
import { Effect, Option } from "effect";
import { expect } from "vite-plus/test";
import { tlsLayer } from "../index";
import { sha256Schedule, sha384Schedule } from "./schedule";
const hex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (x) => Number.parseInt(x, 16));
it.effect(
  "matches both directions of RFC 8448 section 3 and authenticates only the exact Finished",
  () =>
    Effect.gen(function* () {
      const keys = yield* sha256Schedule.handshakeKeys(
        hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"),
        hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"),
        Option.none(),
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
      const verify = yield* sha256Schedule.clientVerifier(keys.handshake.client, digest);
      const finished = hex("a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61");
      expect(yield* verify(finished)).toBe(true);
      for (let bit = 0; bit < 256; bit++) {
        const corrupt = finished.slice();
        corrupt[bit >> 3] ^= 1 << (bit % 8);
        expect(yield* verify(corrupt)).toBe(false);
      }
      const resumptionMasterSecret = yield* keys.resumptionMasterSecret(
        hex("209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d"),
      );
      expect(resumptionMasterSecret).toEqual(
        hex("7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c"),
      );
      expect(yield* sha256Schedule.resumptionPsk(resumptionMasterSecret, hex("0000"))).toEqual(
        hex("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3"),
      );
    }).pipe(Effect.provide(tlsLayer)),
);

/**
 * Known answers from aioquic's KeySchedule for 0x1302. Extract without a PSK, extract bytes
 * 0 through 31, then hash "hellos". After the master extract, append "authentication" for the
 * server tag and the framed server Finished for the application secrets and client tag.
 */
it.effect("matches SHA-384 traffic secrets and both Finished tags", () =>
  Effect.gen(function* () {
    const shared = Uint8Array.from({ length: 32 }, (_, i) => i);
    const hellos = new TextEncoder().encode("hellos");
    const authentication = new TextEncoder().encode("authentication");
    const keys = yield* sha384Schedule.handshakeKeys(
      shared,
      yield* sha384Schedule.hash(hellos),
      Option.none(),
    );
    expect(keys.handshake.client).toEqual(
      hex(
        "9dcf1ba444642408b31e8f6142555fc555dd5cd1ff61b34cc69696d1be4ea9c6cfd344d527ed2c0f91b53d35d7950302",
      ),
    );
    expect(keys.handshake.server).toEqual(
      hex(
        "aac6a34edaa7a14268fca9d220f70859ad9d584372fd9148de7f6433a0fecb33b4122d66968586a7eea5973c035ea283",
      ),
    );
    const tag = yield* sha384Schedule.serverFinished(
      keys.handshake.server,
      yield* sha384Schedule.hash(hellos, authentication),
    );
    expect(tag).toEqual(
      hex(
        "b6873f3b8a34068f63025fd8f07db7efc450761765ae166999cf91e2851d776a256df0501770335571e20cfcae99050f",
      ),
    );
    const digest = yield* sha384Schedule.hash(
      hellos,
      authentication,
      Uint8Array.of(20, 0, 0, 48, ...tag),
    );
    const application = yield* keys.application(digest);
    expect(application.client).toEqual(
      hex(
        "74f2a3f13cc38bf2135226cc99ec50e5bb91379b33fd7805a86744395503f01254b89684a47af39dee4e6f4d050dfa47",
      ),
    );
    expect(application.server).toEqual(
      hex(
        "0be2184e29b8978d52b0afdf0d28adfc486458978140eed8f329d720c45cddf3b8fb4ddf5da1037b6f8ce888726d6ba2",
      ),
    );
    const verify = yield* sha384Schedule.clientVerifier(keys.handshake.client, digest);
    const finished = hex(
      "87efad3ec5d35eecc8b247c1a386459b8303db182630966f5ab72c9585e0824e816a95af8d2890dbaaea461227418cef",
    );
    expect(yield* verify(finished)).toBe(true);
    for (let bit = 0; bit < 384; bit++) {
      const corrupt = finished.slice();
      corrupt[bit >> 3] ^= 1 << (bit % 8);
      expect(yield* verify(corrupt)).toBe(false);
    }
  }).pipe(Effect.provide(tlsLayer)),
);

/** RFC 8448 §4's ClientHello, whose whole encoding the early secret hashes. */
const RFC8448_CLIENT_HELLO = [
  "010001fc03031bc3ceb6bbe39cff938355b5a50adb6db21b7a6af649d7b4bc41",
  "9d7876487d95000006130113031302010001cd0000000b000900000673657276",
  "6572ff01000100000a00140012001d0017001800190100010101020103010400",
  "3300260024001d0020e4ffb68ac05f8d96c99da26698346c6be16482badddafe",
  "051a66b4f18d668f0b002a0000002b0003020304000d0020001e040305030603",
  "020308040805080604010501060102010402050206020202002d00020101001c",
  "0002400100150057000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "2900dd00b800b22c035d829359ee5ff7af4ec900000000262a6494dc486d2c8a",
  "34cb33fa90bf1b0070ad3c498883c9367c09a2be785abc55cd226097a3a98211",
  "7283f82a03a143efd3ff5dd36d64e861be7fd61d2827db279cce145077d454a3",
  "664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529513e3da2677fa5906c5b",
  "3f7d8f92f228bda40dda721470f9fbf297b5aea617646fac5c03272e970727c6",
  "21a79141ef5f7de6505e5bfbc388e93343694093934ae4d357fad6aacb002120",
  "3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d",
].join("");

it.effect("matches RFC 8448 section 4's client_early_traffic_secret", () =>
  Effect.gen(function* () {
    const psk = hex("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3");
    const clientHello = hex(RFC8448_CLIENT_HELLO);
    expect(clientHello).toHaveLength(512);
    expect(
      yield* sha256Schedule.clientEarlyTraffic(psk, yield* sha256Schedule.hash(clientHello)),
    ).toEqual(hex("3fbbe6a60deb66c30a32795aba0eff7eaa10105586e7be5c09678d63b6caab62"));
  }).pipe(Effect.provide(tlsLayer)),
);
