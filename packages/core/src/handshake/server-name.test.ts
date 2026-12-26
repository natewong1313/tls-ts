import { it } from "@effect/vitest";
import { Effect, Result } from "effect";
import { expect } from "vite-plus/test";
import { checkProperty, dnsHostname } from "../testing/arbitraries";
import { encode, list, serverName, serverNameList, standard } from "../testing/client-hello";
import { readClientHello } from "./client-hello";
import { readServerName, ServerNameOffer } from "./server-name";

const ascii = (text: string) => [...new TextEncoder().encode(text)];

const extensionsOf = (content: number[]) =>
  Result.getOrThrow(readClientHello(encode(standard().set(0, content)))).extensions;

const read = (content: number[]) => readServerName(extensionsOf(content));

const rejects = (content: number[], description: number) =>
  expect(read(content)).toMatchObject({
    _tag: "Failure",
    failure: { _tag: "TlsAlert", description },
  });

it.effect("reads arbitrary ASCII DNS hostnames and compares them case-insensitively", () =>
  checkProperty(dnsHostname(), ["one-label", "multi-label"], (hostname, reached) => {
    reached(hostname.includes(".") ? "multi-label" : "one-label");
    expect(read(serverName(hostname)[1])).toEqual(
      Result.succeed(ServerNameOffer.Host({ hostname })),
    );
    expect(read(serverName(hostname.toUpperCase())[1])).toEqual(
      Result.succeed(ServerNameOffer.Host({ hostname })),
    );
    return Effect.void;
  }),
);

it("reports a ClientHello without server_name as absent", () => {
  expect(readServerName(Result.getOrThrow(readClientHello(encode(standard()))).extensions)).toEqual(
    Result.succeed(ServerNameOffer.Absent()),
  );
});

it("skips name types it does not know through their 16-bit length", () => {
  const hostname = "a.example";
  expect(read(serverNameList([7, [1, 2]])[1])).toEqual(
    Result.succeed(ServerNameOffer.NoHostName()),
  );
  expect(read(serverNameList([7, [1, 2]], [0, ascii(hostname)])[1])).toEqual(
    Result.succeed(ServerNameOffer.Host({ hostname })),
  );
});

it("rejects malformed and duplicated ServerNameLists", () => {
  const hostname = ascii("a.example");
  for (const [content, description] of [
    [[], 50],
    [[0, 0], 50],
    [[...serverName("a.example")[1], 0], 50],
    [serverNameList([0, []])[1], 50],
    [list([7, 0, 5, 1, 2]), 50],
    [serverNameList([0, hostname], [0, hostname])[1], 47],
    [serverNameList([7, [1]], [7, [2]])[1], 47],
    [serverNameList([0, [0x80]])[1], 47],
    [serverName("1.2.3.4")[1], 47],
    [serverName("example.com.")[1], 47],
    [serverName("a_b.example")[1], 47],
    [serverName("1234")[1], 47],
  ] satisfies readonly (readonly [number[], number])[]) {
    rejects(content, description);
  }
});
