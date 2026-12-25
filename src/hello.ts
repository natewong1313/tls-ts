import { Result } from "effect";
import { Alert, alert, illegal, QuicProtocolViolation, type TlsAlert } from "./errors";
import { NAMED_GROUPS, type NamedGroup } from "./named-group";
import type { ServerIdentity } from "./server-identity";
import {
  ExtensionType,
  HandshakeType,
  LEGACY_VERSION,
  NULL_COMPRESSION,
  readMessage,
  TLS_1_3,
  TLS_AES_128_GCM_SHA256,
  type TlsReader,
} from "./wire";

/** The key share the server chose from the client's. */
export interface ClientShare {
  readonly group: NamedGroup;
  readonly key: Uint8Array;
}

type Extensions = ReadonlyMap<number, TlsReader>;

const required = (extensions: Extensions, type: number, missing: Alert) => {
  const content = extensions.get(type);
  return content === undefined
    ? Result.fail(alert(missing, `Missing ClientHello extension ${type}.`))
    : Result.succeed(content);
};

/**
 * Reads the extensions, leaving the contents of each to whoever uses it.
 *
 * This server never resumes a session, so of a PSK offer it checks only what RFC 8446 requires of
 * every server: that it comes last (§4.2.11), and names its key exchange modes (§4.2.9).
 */
const readExtensions = (cursor: TlsReader) =>
  Result.gen(function* () {
    const extensions = new Map<number, TlsReader>();
    while (cursor.remaining > 0) {
      if (extensions.has(ExtensionType.PreSharedKey)) {
        return yield* illegal("pre_shared_key must be the last extension.");
      }
      const type = yield* cursor.readUint(2);
      const content = yield* cursor.readVector(2);
      if (extensions.has(type)) return yield* illegal(`Duplicate extension ${type}.`);
      extensions.set(type, content);
    }
    if (extensions.has(ExtensionType.PreSharedKey)) {
      yield* required(extensions, ExtensionType.PskKeyExchangeModes, Alert.MissingExtension);
    }
    return extensions;
  });

/** Reads an extension that holds one vector and nothing else. */
const onlyVector = (content: TlsReader, width: 1 | 2, min: number) =>
  Result.gen(function* () {
    const vector = yield* content.readVector(width, min);
    yield* content.end();
    return vector;
  });

/** Reads the key shares, which must follow the order of supported_groups (RFC 8446 §4.2.8). */
const readShares = (groups: readonly number[], cursor: TlsReader) =>
  Result.gen(function* () {
    const shares = new Map<number, Uint8Array>();
    const order = new Map(groups.map((group, index) => [group, index]));
    let previous = -1;
    while (cursor.remaining > 0) {
      const group = yield* cursor.readUint(2);
      const key = yield* cursor.readVector(2, 1);
      const index = order.get(group);
      if (index === undefined || index <= previous) {
        return yield* illegal("Key shares must follow supported_groups without duplicates.");
      }
      previous = index;
      shares.set(group, key.readRemaining());
    }
    return shares;
  });

const selectShare = (
  shares: ReadonlyMap<number, Uint8Array>,
): Result.Result<ClientShare, TlsAlert> => {
  for (const group of NAMED_GROUPS) {
    const key = shares.get(group.id);
    if (key === undefined) continue;
    return group.isShare(key)
      ? Result.succeed({ group, key })
      : illegal(`Malformed ${group.algorithm.name} key share.`);
  }
  return Result.fail(alert(Alert.HandshakeFailure, "No usable key share."));
};

/** Maps equal byte strings to equal strings, so a `Set` can hold them. */
const byteKey = (bytes: Uint8Array) => String.fromCharCode(...bytes);

const selectProtocol = (protocols: readonly Uint8Array[], cursor: TlsReader) =>
  Result.gen(function* () {
    const offered = new Set<string>();
    while (cursor.remaining > 0) {
      const name = yield* cursor.readVector(1, 1);
      offered.add(byteKey(name.readRemaining()));
    }
    const selected = protocols.find((protocol) => offered.has(byteKey(protocol)));
    if (selected === undefined) {
      return yield* Result.fail(
        alert(Alert.NoApplicationProtocol, "No shared application protocol."),
      );
    }
    return selected;
  });

/**
 * Reads a ClientHello and chooses what to negotiate from it.
 *
 * The chosen share and the client's transport parameters are views of `bytes`.
 */
export const parseHello = (
  bytes: Uint8Array,
  { protocols, signatureScheme }: Pick<ServerIdentity, "protocols" | "signatureScheme">,
) =>
  Result.gen(function* () {
    const cursor = yield* readMessage(bytes, HandshakeType.ClientHello);
    if ((yield* cursor.readUint(2)) !== LEGACY_VERSION) {
      return yield* Result.fail(alert(Alert.ProtocolVersion, "Invalid legacy version."));
    }
    yield* cursor.readBytes(32);
    const sessionId = yield* cursor.readVector(1, 0, 32);
    if (sessionId.remaining > 0) {
      return yield* Result.fail(
        new QuicProtocolViolation({ message: "QUIC requires an empty legacy_session_id." }),
      );
    }
    const suites = yield* (yield* cursor.readVector(2, 2)).readCodes();
    const compression = (yield* cursor.readVector(1, 1)).readRemaining();
    if (compression.length !== 1 || compression[0] !== NULL_COMPRESSION) {
      return yield* illegal("Expected null compression.");
    }
    const extensions = yield* readExtensions(yield* cursor.readVector(2));
    yield* cursor.end();

    const versions = yield* required(
      extensions,
      ExtensionType.SupportedVersions,
      Alert.ProtocolVersion,
    );
    if (!(yield* (yield* onlyVector(versions, 1, 2)).readCodes()).includes(TLS_1_3)) {
      return yield* Result.fail(alert(Alert.ProtocolVersion, "TLS 1.3 required."));
    }
    if (!suites.includes(TLS_AES_128_GCM_SHA256)) {
      return yield* Result.fail(alert(Alert.HandshakeFailure, "TLS_AES_128_GCM_SHA256 required."));
    }
    const schemes = yield* required(
      extensions,
      ExtensionType.SignatureAlgorithms,
      Alert.MissingExtension,
    );
    if (!(yield* (yield* onlyVector(schemes, 2, 2)).readCodes()).includes(signatureScheme)) {
      return yield* Result.fail(alert(Alert.HandshakeFailure, "No shared signature scheme."));
    }
    const groups = yield* required(
      extensions,
      ExtensionType.SupportedGroups,
      Alert.MissingExtension,
    );
    const groupIds = yield* (yield* onlyVector(groups, 2, 2)).readCodes();
    const shares = yield* required(extensions, ExtensionType.KeyShare, Alert.MissingExtension);
    const share = yield* selectShare(yield* readShares(groupIds, yield* onlyVector(shares, 2, 0)));
    const alpn = yield* required(extensions, ExtensionType.Alpn, Alert.NoApplicationProtocol);
    const protocol = yield* selectProtocol(protocols, yield* onlyVector(alpn, 2, 2));
    const parameters = yield* required(
      extensions,
      ExtensionType.QuicTransportParameters,
      Alert.MissingExtension,
    );
    return { share, protocol, transportParameters: parameters.readRemaining() };
  });
