import { Data, Option, Result } from "effect";
import { illegal } from "../errors";
import { normalizeHostname } from "../identity/hostname";
import { ExtensionType } from "../wire/codes";
import { TlsReader } from "../wire/reader";
import type { Extensions } from "./client-hello";

/** The only ServerName name type TLS defines (RFC 6066 §3). */
const HOST_NAME = 0;

/** What a ClientHello's server_name extension offers. */
export type ServerNameOffer = Data.TaggedEnum<{
  /** The ClientHello has no server_name extension. */
  Absent: {};
  /** The extension has no host_name entry this server can use. */
  NoHostName: {};
  /** The extension names one ASCII DNS hostname, lowercased. */
  Host: { readonly hostname: string };
}>;

/** Constructs and matches server_name offers, as `ServerNameOffer.$match(offer, { ... })`. */
export const ServerNameOffer = Data.taggedEnum<ServerNameOffer>();

/**
 * Reads the server_name extension a ClientHello carries (RFC 6066 §3).
 *
 * It checks the ServerNameList framing, refuses a repeated name type, and skips name types it does
 * not know through the 16-bit length every future name type must begin with. A host_name that is not
 * an ASCII DNS hostname is illegal_parameter, because it parses but breaks the rule RFC 6066 sets.
 */
export const readServerName = (extensions: Extensions) =>
  Result.gen(function* () {
    const field = extensions.get(ExtensionType.ServerName);
    if (field === undefined) return ServerNameOffer.Absent();
    const content = new TlsReader(field);
    const list = yield* content.readVector(2, 1);
    yield* content.end();
    const seen = new Set<number>();
    let offer: ServerNameOffer = ServerNameOffer.NoHostName();
    while (list.remaining > 0) {
      const type = yield* list.readUint(1);
      if (seen.has(type)) return yield* illegal(`Duplicate server name type ${type}.`);
      seen.add(type);
      const { bytes } = yield* list.readField(2, 1);
      if (type !== HOST_NAME) continue;
      if (bytes.length > 253) return yield* illegal("The DNS hostname exceeds 253 bytes.");
      const hostname = normalizeHostname(String.fromCharCode(...bytes));
      if (Option.isNone(hostname)) return yield* illegal("Expected an ASCII DNS hostname.");
      offer = ServerNameOffer.Host({ hostname: hostname.value });
    }
    return offer;
  });
