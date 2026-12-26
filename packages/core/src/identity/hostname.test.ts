import { Option } from "effect";
import { expect, it } from "vite-plus/test";
import { normalizeHostname } from "./hostname";

it("limits a DNS label to 63 bytes and a full name to 253 bytes", () => {
  const label = "a".repeat(63);
  const longest = [label, label, label, "b".repeat(61)].join(".");
  expect(normalizeHostname(longest)).toEqual(Option.some(longest));
  for (const name of [
    longest + "a",
    label + "a",
    "-a",
    "a-",
    "",
    ".a",
    "a..b",
    "K.example",
    "é.example",
    "::1",
  ]) {
    expect(normalizeHostname(name), name).toEqual(Option.none());
  }
});
