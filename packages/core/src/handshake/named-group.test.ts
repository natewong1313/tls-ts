import { it } from "@effect/vitest";
import { Effect, Result } from "effect";
import { KeyAgreement, KeyFormat } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import { expect } from "vite-plus/test";
import { tlsLayer } from "../index";
import { byteString, checkProperty } from "../testing/arbitraries";
import { NamedGroup, SUPPORTED_NAMED_GROUPS } from "../wire/codes";
import { groupsFor, NAMED_GROUPS } from "./named-group";
import { shareFor } from "./negotiation";

/** Bytes of a client's share for X25519MLKEM768 (RFC 10024 §4.1). */
const HYBRID_SHARE_LENGTH = 1216;

/** Bytes of a client's share for secp384r1 (RFC 8446 §4.2.8.2). */
const P384_SHARE_LENGTH = 97;

/** The `legacy_form` byte an uncompressed point starts with (RFC 8446 §4.2.8.2). */
const UNCOMPRESSED_POINT = 4;

/** The bytes one coordinate on P-384 occupies. */
const P384_COORDINATE_LENGTH = 48;

const hybrid = groupsFor([NamedGroup.X25519MlKem768])[0];
const p384 = groupsFor([NamedGroup.SecP384r1])[0];

const hex = (bytes: string) =>
  Uint8Array.from(bytes.match(/../gu) ?? [], (pair) => Number.parseInt(pair, 16));

/**
 * RFC 5903 §8.2: the initiator's private key and public point, the responder's public point, and
 * the x coordinate they agree on.
 */
const RFC_5903_8_2 = {
  privateKey:
    "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655E35B538041E649EE3FAEF896783AB194",
  publicX:
    "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6DE3AC808ACB4BDB4C88732AEE95F41AA",
  publicY:
    "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38EEB9FCFF3C2C947DAE69B4C634573A81C",
  peerX:
    "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D0D1AC43A0336DEF96FDA41D0774A3571",
  peerY:
    "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FFF83FA40142209DFF5EAAD96DB9E6386C",
  secret:
    "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4D603135569B9E9D09CF5D4A270F59746",
} as const;

it("runs every group code a configuration can name", () => {
  expect(NAMED_GROUPS.map(({ id }) => id)).toEqual(SUPPORTED_NAMED_GROUPS);
});

it("keeps the order a configuration gives its groups", () => {
  const codes = [NamedGroup.SecP256r1, NamedGroup.X25519MlKem768, NamedGroup.X25519];
  expect(groupsFor(codes).map(({ id }) => id)).toEqual(codes);
});

it("accepts a hybrid share only at its exact length (RFC 10024 §4.1)", () => {
  for (let length = 0; length <= 2 * HYBRID_SHARE_LENGTH; length++) {
    const result = shareFor(hybrid, new Uint8Array(length).fill(0xff));
    expect(Result.isSuccess(result), `length ${length}`).toBe(length === HYBRID_SHARE_LENGTH);
    if (Result.isFailure(result)) expect(result.failure).toMatchObject({ description: 47 });
  }
});

it.effect("leaves the contents of a hybrid share to the platform (FIPS 203 §7.2)", () =>
  checkProperty(byteString(HYBRID_SHARE_LENGTH, HYBRID_SHARE_LENGTH), [], (key) =>
    Effect.sync(() => {
      expect(shareFor(hybrid, key)).toMatchObject({ _tag: "Success" });
    }),
  ),
);

it("accepts a P-384 share only at 97 bytes, and only as an uncompressed point (RFC 8446 §4.2.8.2)", () => {
  for (let length = 0; length <= 2 * P384_SHARE_LENGTH; length++) {
    const result = shareFor(p384, new Uint8Array(length).fill(UNCOMPRESSED_POINT));
    expect(Result.isSuccess(result), `length ${length}`).toBe(length === P384_SHARE_LENGTH);
    if (Result.isFailure(result)) expect(result.failure).toMatchObject({ description: 47 });
  }
  for (let form = 0; form <= 0xff; form++) {
    const key = new Uint8Array(P384_SHARE_LENGTH).fill(7);
    key[0] = form;
    expect(Result.isSuccess(shareFor(p384, key)), `legacy_form ${form}`).toBe(
      form === UNCOMPRESSED_POINT,
    );
  }
});

it.effect("leaves the coordinates of a P-384 point to the platform (RFC 8446 §4.2.8.2)", () =>
  checkProperty(byteString(2 * P384_COORDINATE_LENGTH, 2 * P384_COORDINATE_LENGTH), [], (body) =>
    Effect.sync(() => {
      const key = Uint8Array.of(UNCOMPRESSED_POINT, ...body);
      expect(shareFor(p384, key)).toEqual(Result.succeed({ group: p384, key }));
    }),
  ),
);

it.effect("agrees with the RFC 5903 §8.2 secp384r1 vector", () =>
  Effect.gen(function* () {
    const privateKey = yield* KeyFormat.decodePrivate(KeyFormat.jwk, KeyAgreement.ecdhP384, {
      kty: "EC",
      crv: "P-384",
      d: Base64Url.encode(hex(RFC_5903_8_2.privateKey)),
      x: Base64Url.encode(hex(RFC_5903_8_2.publicX)),
      y: Base64Url.encode(hex(RFC_5903_8_2.publicY)),
    });
    const peer = yield* KeyAgreement.publicKey(
      KeyAgreement.ecdhP384,
      Uint8Array.of(UNCOMPRESSED_POINT, ...hex(RFC_5903_8_2.peerX), ...hex(RFC_5903_8_2.peerY)),
    );
    const agreement = yield* KeyAgreement.KeyAgreement;
    expect(yield* agreement.deriveSharedSecret(privateKey, peer)).toEqual(hex(RFC_5903_8_2.secret));
  }).pipe(Effect.provide(tlsLayer)),
);
