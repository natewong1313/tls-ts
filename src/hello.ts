import { Bytes, Data, Option, Result } from "effect";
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
  TlsReader,
} from "./wire";

/** The key share the server chose from the client's. */
export interface ClientShare {
  readonly group: NamedGroup;
  readonly key: Uint8Array;
}

/** Every way reading a ClientHello can fail. */
export type HelloError = QuicProtocolViolation | TlsAlert;

/** What the server has from a ClientHello it can answer without a retry. */
export interface ReadyFields {
  readonly share: ClientShare;
  readonly protocol: Uint8Array;
  readonly transportParameters: Uint8Array;
}

/** What the server has from a ClientHello it needs a retry to answer. */
export interface RetryFields {
  /** The group to ask for: a group both endpoints support, which the client did not share. */
  readonly group: NamedGroup;
  /** The client's encoded transport parameters, from the first ClientHello. */
  readonly transportParameters: Uint8Array;
  /** The first ClientHello's parsed fields, which the retried one must repeat (RFC 8446 §4.1.2). */
  readonly hello: ClientHelloFields;
}

/** What the server can do with a first ClientHello. */
export type Opening = Data.TaggedEnum<{
  Retry: RetryFields;
  Ready: ReadyFields;
}>;

const Opening = Data.taggedEnum<Opening>();

/** The server needs another ClientHello to have a key share it can use (RFC 8446 §4.1.4). */
export type RetryOpening = Data.TaggedEnum.Value<Opening, "Retry">;

/** The server has what it needs from the ClientHello. */
export type ReadyOpening = Data.TaggedEnum.Value<Opening, "Ready">;

/** `early_data`, which a retried ClientHello must drop and must never add (RFC 8446 §4.1.2). */
const EARLY_DATA = 42;

/** `cookie`, which only a HelloRetryRequest that carried one lets a client include (RFC 8446 §4.1.2). */
const COOKIE = 44;

/** `padding`, whose presence and length a retried ClientHello may change (RFC 8446 §4.1.2). */
const PADDING = 21;

/** The extensions a retried ClientHello may change or leave out, so neither their position nor their bytes are compared (RFC 8446 §4.1.2). */
const OPTIONAL_EXTENSIONS: readonly number[] = [
  EARLY_DATA,
  COOKIE,
  PADDING,
  ExtensionType.PreSharedKey,
];

/** The extensions of a ClientHello by type, in the order the message holds them. */
export type Extensions = ReadonlyMap<number, TlsReader>;

/**
 * A ClientHello as its message holds it, before any extension is interpreted.
 *
 * The byte views share the message, and a reader may already have been read: `TlsReader.content`
 * and `TlsReader.clone` give the bytes again.
 */
export interface ClientHelloFields {
  readonly legacyVersion: number;
  readonly random: Uint8Array;
  readonly sessionId: Uint8Array;
  /** The cipher suite vector, which `interpretHello` reads as codes. */
  readonly suites: TlsReader;
  readonly compression: Uint8Array;
  readonly extensions: Extensions;
}

/** What the server negotiates from a ClientHello it can answer without a retry. */
interface HelloOffer {
  readonly groups: readonly number[];
  readonly shares: ReadonlyMap<number, Uint8Array>;
  readonly protocol: Uint8Array;
  readonly transportParameters: Uint8Array;
}

const required = (extensions: Extensions, type: number, missing: Alert) => {
  const content = extensions.get(type);
  return content === undefined
    ? Result.fail(alert(missing, `Missing ClientHello extension ${type}.`))
    : Result.succeed(content);
};

/**
 * Reads the extensions, leaving the contents of each to whoever uses it.
 *
 * This server never resumes a session, so of a first ClientHello's PSK offer it checks only what
 * RFC 8446 requires of every server: that it comes last (§4.2.11), and names its key exchange modes
 * (§4.2.9). A retried ClientHello's offer is compared with the first one separately.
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

/** The share the server would use, chosen in its own order of preference. */
const preferredShare = (shares: ReadonlyMap<number, Uint8Array>): Option.Option<ClientShare> => {
  for (const group of NAMED_GROUPS) {
    const key = shares.get(group.id);
    if (key !== undefined) return Option.some({ group, key });
  }
  return Option.none();
};

/** Checks that a share has the encoding of its group (RFC 8446 §4.2.8.2). */
const shareFor = (group: NamedGroup, key: Uint8Array): Result.Result<ClientShare, TlsAlert> =>
  group.isShare(key)
    ? Result.succeed({ group, key })
    : illegal(`Malformed ${group.algorithm.name} key share.`);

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

/** Reads a ClientHello, and interprets none of it. */
const readRawHello = (bytes: Uint8Array) =>
  Result.gen(function* () {
    const body = yield* readMessage(bytes, HandshakeType.ClientHello);
    const legacyVersion = yield* body.readUint(2);
    const random = yield* body.readBytes(32);
    const sessionId = (yield* body.readVector(1, 0, 32)).content;
    const suites = yield* body.readVector(2, 2);
    const compression = (yield* body.readVector(1, 1)).content;
    const extensions = yield* readExtensions(yield* body.readVector(2));
    yield* body.end();
    return { legacyVersion, random, sessionId, suites, compression, extensions };
  });

/** Reads what the server negotiates from a ClientHello, leaving the choice of share to its caller. */
const interpretHello = (
  hello: ClientHelloFields,
  { protocols, signatureScheme }: Pick<ServerIdentity, "protocols" | "signatureScheme">,
) =>
  Result.gen(function* () {
    const extensions = hello.extensions;
    if (hello.legacyVersion !== LEGACY_VERSION) {
      return yield* Result.fail(alert(Alert.ProtocolVersion, "Invalid legacy version."));
    }
    if (hello.sessionId.length > 0) {
      return yield* Result.fail(
        new QuicProtocolViolation({ message: "QUIC requires an empty legacy_session_id." }),
      );
    }
    if (hello.compression.length !== 1 || hello.compression[0] !== NULL_COMPRESSION) {
      return yield* illegal("Expected null compression.");
    }
    const suites = yield* hello.suites.readCodes();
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
    const offered = yield* readShares(groupIds, yield* onlyVector(shares, 2, 0));
    const alpn = yield* required(extensions, ExtensionType.Alpn, Alert.NoApplicationProtocol);
    const protocol = yield* selectProtocol(protocols, yield* onlyVector(alpn, 2, 2));
    const parameters = yield* required(
      extensions,
      ExtensionType.QuicTransportParameters,
      Alert.MissingExtension,
    );
    return {
      groups: groupIds,
      shares: offered,
      protocol,
      transportParameters: parameters.content,
    };
  });

/** The group to ask for: the server's first choice among those the client listed. */
const retryGroup = (groups: readonly number[]) =>
  Option.fromUndefinedOr(NAMED_GROUPS.find((group) => groups.includes(group.id)));

const ready = (
  share: ClientShare,
  { protocol, transportParameters }: Pick<ReadyFields, "protocol" | "transportParameters">,
): ReadyFields => ({ share, protocol, transportParameters });

const retry = (hello: ClientHelloFields, group: NamedGroup, offer: HelloOffer): RetryFields => ({
  group,
  transportParameters: offer.transportParameters,
  hello,
});

/** Says what the server can do with a ClientHello whose extensions it has interpreted. */
const opening = (
  hello: ClientHelloFields,
  offer: HelloOffer,
): Result.Result<Opening, HelloError> => {
  const share = preferredShare(offer.shares);
  if (Option.isSome(share)) {
    const chosen = shareFor(share.value.group, share.value.key);
    return Result.map(chosen, (chosenShare) => Opening.Ready(ready(chosenShare, offer)));
  }
  return Option.match(retryGroup(offer.groups), {
    onNone: () => Result.fail(alert(Alert.HandshakeFailure, "No shared group.")),
    onSome: (group) => Result.succeed(Opening.Retry(retry(hello, group, offer))),
  });
};

/**
 * Reads a first ClientHello and says whether the server can proceed or needs a retry.
 *
 * A retry asks for a group both endpoints support, which the client did not share, so the group it
 * names always differs from every share of the first ClientHello (RFC 8446 §§4.1.4, 4.2.8).
 */
export const parseOpening = (
  bytes: Uint8Array,
  identity: Pick<ServerIdentity, "protocols" | "signatureScheme">,
): Result.Result<Opening, HelloError> =>
  Result.gen(function* () {
    const hello = yield* readRawHello(bytes);
    const offer = yield* interpretHello(hello, identity);
    return yield* opening(hello, offer);
  });

/**
 * Reads a ClientHello the server answers without a retry.
 *
 * `accept` has no way to send a HelloRetryRequest, so a ClientHello that needs one is a handshake
 * failure. A connection calls `parseOpening` and answers the retry itself.
 */
export const parseHello = (
  bytes: Uint8Array,
  identity: Pick<ServerIdentity, "protocols" | "signatureScheme">,
): Result.Result<ReadyFields, HelloError> =>
  Result.flatMap(parseOpening(bytes, identity), (opening) =>
    opening._tag === "Ready"
      ? Result.succeed(ready(opening.share, opening))
      : Result.fail(alert(Alert.HandshakeFailure, "No usable key share.")),
  );

/** Fails unless two fields hold the same bytes (RFC 8446 §4.1.2). */
const sameBytes = (name: string, first: Uint8Array, second: Uint8Array) =>
  Bytes.Equivalence(first, second)
    ? Result.void
    : illegal(`${name} changed after a HelloRetryRequest.`);

/** Fails when a retried ClientHello carries an extension it may not have there (RFC 8446 §4.1.2). */
const absent = (extensions: Extensions, type: number, message: string) =>
  extensions.has(type) ? illegal(message) : Result.void;

/** The extensions a retried ClientHello must repeat: everything a retry may not add, drop or move. */
const fixedExtensions = (extensions: Extensions) =>
  [...extensions].filter(([type]) => !OPTIONAL_EXTENSIONS.includes(type));

/**
 * Fails unless both ClientHellos carry the same fixed extensions in the same order.
 *
 * `key_share` keeps its place but its content changes by design, so only its type is compared.
 */
const sameFixed = (first: Extensions, second: Extensions) =>
  Result.gen(function* () {
    const wanted = fixedExtensions(first);
    const found = fixedExtensions(second);
    if (wanted.length !== found.length) {
      return yield* illegal("Extensions changed after a HelloRetryRequest.");
    }
    for (const [index, [type, content]] of wanted.entries()) {
      const [otherType, other] = found[index];
      if (otherType !== type) {
        return yield* illegal("Extensions are in a different order after a HelloRetryRequest.");
      }
      if (type !== ExtensionType.KeyShare) {
        yield* sameBytes(`Extension ${type}`, content.content, other.content);
      }
    }
  });

/**
 * The identities a pre_shared_key offer names, in order, leaving ages and binders out (RFC 8446 §4.2.11).
 *
 * It reads a copy of `content`, so a ClientHello kept as evidence can be compared more than once.
 */
const pskIdentities = (content: TlsReader): Result.Result<readonly Uint8Array[], TlsAlert> =>
  Result.gen(function* () {
    const identities = yield* content.clone().readVector(2, 7);
    const names: Uint8Array[] = [];
    while (identities.remaining > 0) {
      names.push((yield* identities.readVector(2, 1)).content);
      yield* identities.readBytes(4);
    }
    return names;
  });

/** Whether `kept` is `offered` with some identities dropped, and the rest in the same order. */
const isOrderedSubset = (offered: readonly Uint8Array[], kept: readonly Uint8Array[]) => {
  let next = 0;
  for (const identity of kept) {
    while (next < offered.length && !Bytes.Equivalence(offered[next], identity)) next++;
    if (next === offered.length) return false;
    next++;
  }
  return true;
};

/** Fails unless the kept identities are the offered ones with some dropped, in the same order. */
const sameIdentities = (offered: TlsReader, kept: TlsReader): Result.Result<void, TlsAlert> =>
  Result.gen(function* () {
    const identities = yield* pskIdentities(offered);
    const remaining = yield* pskIdentities(kept);
    if (!isOrderedSubset(identities, remaining)) {
      return yield* illegal(
        "A retried pre_shared_key offer must keep an ordered subset of its identities.",
      );
    }
  });

/** Fails unless the retried PSK offer keeps an ordered subset of the identities first offered. */
const samePsk = (first: Extensions, second: Extensions) => {
  const offered = first.get(ExtensionType.PreSharedKey);
  const kept = second.get(ExtensionType.PreSharedKey);
  if (kept === undefined) return Result.void;
  if (offered === undefined) return illegal("A retried ClientHello cannot add pre_shared_key.");
  return sameIdentities(offered, kept);
};

/** Fails unless the extensions are the same, apart from the ones a retry may change. */
const sameExtensions = (first: Extensions, second: Extensions) =>
  Result.gen(function* () {
    yield* absent(second, EARLY_DATA, "early_data is not permitted after a HelloRetryRequest.");
    yield* absent(second, COOKIE, "The HelloRetryRequest carried no cookie.");
    yield* sameFixed(first, second);
    yield* samePsk(first, second);
  });

/**
 * Fails unless `second` is `first` with only the changes RFC 8446 §4.1.2 allows.
 *
 * Both ClientHellos are interpreted before they are compared, so the fields with one legal value —
 * legacy_version, legacy_session_id and legacy_compression_methods — need no comparison here.
 */
const checkUnchanged = (first: ClientHelloFields, second: ClientHelloFields) =>
  Result.gen(function* () {
    yield* sameBytes("random", first.random, second.random);
    yield* sameBytes("cipher_suites", first.suites.content, second.suites.content);
    yield* sameExtensions(first.extensions, second.extensions);
  });

/** Checks the one share a retried ClientHello may offer (RFC 8446 §§4.1.2, 4.2.8). */
const retriedShare = (group: NamedGroup, shares: ReadonlyMap<number, Uint8Array>) =>
  Result.gen(function* () {
    if (shares.size !== 1) {
      return yield* illegal("A retried ClientHello must offer exactly one key share.");
    }
    const key = shares.get(group.id);
    if (key === undefined) {
      return yield* illegal(`A retried ClientHello must offer a key share for group ${group.id}.`);
    }
    return yield* shareFor(group, key);
  });

/**
 * Reads the ClientHello a client sends in answer to a HelloRetryRequest.
 *
 * RFC 8446 §4.1.2 binds the client to resend the first ClientHello, changing only its key shares,
 * `early_data`, `pre_shared_key` identities and ages, padding, and a `cookie` the server provided.
 * This server sends no cookie, so it refuses one, and it compares every other extension byte for
 * byte, which rustls does not: a changed `quic_transport_parameters` would contradict the values the
 * caller may already have given QUIC (RFC 9001 §8.2).
 */
export const parseSecondHello = (
  opening: RetryOpening,
  secondBytes: Uint8Array,
  identity: Pick<ServerIdentity, "protocols" | "signatureScheme">,
): Result.Result<ReadyFields, HelloError> =>
  Result.gen(function* () {
    const second = yield* readRawHello(secondBytes);
    const offer = yield* interpretHello(second, identity);
    const share = yield* retriedShare(opening.group, offer.shares);
    yield* checkUnchanged(opening.hello, second);
    return ready(share, offer);
  });
