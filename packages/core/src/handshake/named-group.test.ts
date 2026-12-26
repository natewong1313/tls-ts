import { it } from "@effect/vitest";
import { Effect, Result } from "effect";
import { expect } from "vite-plus/test";
import { byteString, checkProperty } from "../testing/arbitraries";
import { NamedGroup, SUPPORTED_NAMED_GROUPS } from "../wire/codes";
import { groupsFor, NAMED_GROUPS } from "./named-group";
import { shareFor } from "./negotiation";

/** Bytes of a client's share for X25519MLKEM768 (RFC 10024 §4.1). */
const HYBRID_SHARE_LENGTH = 1216;

const hybrid = groupsFor([NamedGroup.X25519MlKem768])[0];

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
