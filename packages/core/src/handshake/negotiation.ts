import { Bytes, Data, Option, Result } from "effect";
import {
  Alert,
  type HandshakeError,
  illegal,
  malformed,
  QuicProtocolViolation,
  refuse,
  type TlsAlert,
} from "../errors";
import {
  type CipherSuite,
  ExtensionType,
  LEGACY_VERSION,
  type NamedGroup,
  NULL_COMPRESSION,
  TLS_1_3,
} from "../wire/codes";
import { type Field, TlsReader } from "../wire/reader";
import { type ClientHello, type Extensions, readClientHello, required } from "./client-hello";
import { groupsFor, type SupportedGroup } from "./named-group";
import { type PskOffer, type PskRequest, readOfferedPsks } from "./pre-shared-key";
import { suiteFor, type SuiteSchedule } from "./schedule";
import { readServerName, ServerNameOffer } from "./server-name";

/** What the server brings to a negotiation. */
export interface ServerPreferences {
  /** ALPN names in order of preference. */
  readonly protocols: readonly Uint8Array[];
  /** Cipher suites in server preference order. */
  readonly cipherSuites: readonly CipherSuite[];
  /** Named groups in server preference order (RFC 8446 §4.2.7). */
  readonly namedGroups: readonly NamedGroup[];
  /** What the server can sign with, in server preference order. */
  readonly credentials: readonly { readonly signatureScheme: number }[];
  /** The credential positions that serve each hostname, when the configuration is named. */
  readonly hosts: Option.Option<ReadonlyMap<string, readonly number[]>>;
}

/** The key share the server chose from the client's. */
export interface ClientShare {
  readonly group: SupportedGroup;
  readonly key: Uint8Array;
}

/**
 * The credential a full handshake signs with, or the alert it needs.
 *
 * RFC 8446 §9.2 makes signature_algorithms required only for certificate authentication, so a
 * ClientHello that offers a PSK may leave it out, and the alert waits until no PSK is accepted. A
 * ClientHello without a PSK fails at once.
 */
type Credential = Result.Result<number, TlsAlert>;

/** What the server has from a ClientHello it can answer without a retry. */
export interface ReadyFields extends PskRequest {
  readonly share: ClientShare;
  readonly protocol: Uint8Array;
  readonly transportParameters: Uint8Array;
  readonly credential: Credential;
  /** Whether the ClientHello asked to send 0-RTT data (RFC 8446 §4.2.10). */
  readonly earlyData: boolean;
}

/** What the server has from a ClientHello it needs a retry to answer. */
export interface RetryFields {
  /** The group to ask for: a group both endpoints support, which the client did not share. */
  readonly group: SupportedGroup;
  /** The negotiated suite, which the HelloRetryRequest and the retried ClientHello must keep. */
  readonly suite: SuiteSchedule;
  /** The client's encoded transport parameters, from the first ClientHello. */
  readonly transportParameters: Uint8Array;
  /** The first ClientHello, whose fields the retried one must repeat (RFC 8446 §4.1.2). */
  readonly hello: ClientHello;
  /** The credential the first ClientHello chose, or the alert a full handshake needs. */
  readonly credential: Credential;
}

/** What the server can do with a first ClientHello. */
export type Opening = Data.TaggedEnum<{
  Retry: RetryFields;
  Ready: ReadyFields;
}>;

const Opening = Data.taggedEnum<Opening>();

/** What a ClientHello offers that this server can use, before it chooses a key share. */
interface HelloOffer {
  readonly groups: readonly number[];
  readonly shares: ReadonlyMap<number, Uint8Array>;
  readonly suite: SuiteSchedule;
  readonly protocol: Uint8Array;
  readonly transportParameters: Uint8Array;
  readonly credential: Credential;
  /** The hostname it named, and the credentials that may serve it. */
  readonly host: HostChoice;
  /** Whether it offered `psk_dhe_ke` (RFC 8446 §4.2.9). */
  readonly pskDheKe: boolean;
  /** The pre_shared_key offer it made, when it made one (RFC 8446 §4.2.11). */
  readonly psk: Option.Option<PskOffer>;
  /** Whether it offered `early_data`, which only a PSK handshake can use (RFC 8446 §4.2.10). */
  readonly earlyData: boolean;
}

/** The server_name a ClientHello offered, and the credentials it allows. */
interface HostChoice {
  readonly serverName: Option.Option<string>;
  readonly candidates: readonly number[];
}

/** An extension that holds one vector and nothing else. */
interface VectorShape {
  /** Bytes in the vector's length prefix. */
  readonly width: 1 | 2;
  /** The shortest vector allowed, in bytes. */
  readonly min: number;
}

/** An extension this server requires, which holds one vector and nothing else. */
interface ListExtension extends VectorShape {
  readonly type: number;
  /** The alert a ClientHello without the extension gets. */
  readonly missing: Alert;
}

const SUPPORTED_VERSIONS: ListExtension = {
  type: ExtensionType.SupportedVersions,
  missing: Alert.ProtocolVersion,
  width: 1,
  min: 2,
};

/** `signature_algorithms`, which only a full handshake needs (RFC 8446 §9.2). */
const SIGNATURE_ALGORITHMS: VectorShape = { width: 2, min: 2 };

const SUPPORTED_GROUPS: ListExtension = {
  type: ExtensionType.SupportedGroups,
  missing: Alert.MissingExtension,
  width: 2,
  min: 2,
};

/** `key_share`, which may be empty to ask for a HelloRetryRequest (RFC 8446 §4.2.8). */
const KEY_SHARE: ListExtension = {
  type: ExtensionType.KeyShare,
  missing: Alert.MissingExtension,
  width: 2,
  min: 0,
};

const ALPN: ListExtension = {
  type: ExtensionType.Alpn,
  missing: Alert.NoApplicationProtocol,
  width: 2,
  min: 2,
};

/** `psk_dhe_ke`, the only mode this server resumes with (RFC 8446 §4.2.9). */
const PSK_DHE_KE = 1;

const readVector = (field: Field, { width, min }: VectorShape) =>
  Result.gen(function* () {
    const content = new TlsReader(field);
    const list = yield* content.readVector(width, min);
    yield* content.end();
    return list;
  });

const readList = (extensions: Extensions, { type, missing, ...shape }: ListExtension) =>
  Result.flatMap(required(extensions, type, missing), (field) => readVector(field, shape));

const readCodeList = (extensions: Extensions, extension: ListExtension) =>
  Result.flatMap(readList(extensions, extension), (list) => list.readCodes());

/**
 * The signature schemes a ClientHello offers, or none when it leaves the extension out.
 *
 * A present extension always holds at least one scheme, so an empty list means the extension is
 * missing, which only a full handshake treats as a failure (RFC 8446 §9.2).
 */
const readSignatureSchemes = (
  extensions: Extensions,
): Result.Result<readonly number[], TlsAlert> => {
  const field = extensions.get(ExtensionType.SignatureAlgorithms);
  return field === undefined
    ? Result.succeed([])
    : Result.flatMap(readVector(field, SIGNATURE_ALGORITHMS), (list) => list.readCodes());
};

/** Reads the key shares, which must follow the order of supported_groups (RFC 8446 §4.2.8). */
const readShares = (groups: readonly number[], cursor: TlsReader) =>
  Result.gen(function* () {
    const shares = new Map<number, Uint8Array>();
    const order = new Map(groups.map((group, index) => [group, index]));
    let previous = -1;
    while (cursor.remaining > 0) {
      const group = yield* cursor.readUint(2);
      const key = yield* cursor.readField(2, 1);
      const index = order.get(group);
      if (index === undefined || index <= previous) {
        return yield* illegal("Key shares must follow supported_groups without duplicates.");
      }
      previous = index;
      shares.set(group, key.bytes);
    }
    return shares;
  });

const selectProtocol = (protocols: readonly Uint8Array[], cursor: TlsReader) =>
  Result.gen(function* () {
    const offered: Uint8Array[] = [];
    while (cursor.remaining > 0) offered.push((yield* cursor.readField(1, 1)).bytes);
    const selected = protocols.find((protocol) =>
      offered.some((name) => Bytes.Equivalence(name, protocol)),
    );
    return (
      selected ?? (yield* refuse(Alert.NoApplicationProtocol, "No shared application protocol."))
    );
  });

/**
 * Whether the client offered `psk_dhe_ke` (RFC 8446 §4.2.9).
 *
 * The extension is optional: a ClientHello that omits it offers no PSK. Its content is
 * `PskKeyExchangeMode ke_modes<1..255>`, so an empty list breaks the struct.
 */
const readPskDheKe = (extensions: Extensions): Result.Result<boolean, TlsAlert> =>
  Result.gen(function* () {
    const field = extensions.get(ExtensionType.PskKeyExchangeModes);
    if (field === undefined) return false;
    const content = new TlsReader(field);
    const modes = yield* content.readField(1, 1);
    yield* content.end();
    return modes.bytes.includes(PSK_DHE_KE);
  });

/** Checks the fields that TLS 1.3 over QUIC gives one legal value (RFC 8446 §4.1.2, RFC 9001 §8.4). */
const checkLegacyFields = ({
  legacyVersion,
  sessionId,
  compression,
}: ClientHello): Result.Result<void, HandshakeError> => {
  if (legacyVersion !== LEGACY_VERSION) {
    return refuse(Alert.ProtocolVersion, "Invalid legacy version.");
  }
  if (sessionId.length > 0) {
    return Result.fail(
      new QuicProtocolViolation({ message: "QUIC requires an empty legacy_session_id." }),
    );
  }
  return compression.length === 1 && compression[0] === NULL_COMPRESSION
    ? Result.void
    : illegal("Expected null compression.");
};

/** The first configured cipher suite the client offered (RFC 8446 §4.1.2). */
const selectSuite = (
  { cipherSuites }: ServerPreferences,
  offered: readonly number[],
): Result.Result<SuiteSchedule, TlsAlert> => {
  const code = cipherSuites.find((candidate) => offered.includes(candidate));
  return code === undefined
    ? refuse(Alert.HandshakeFailure, "No shared cipher suite.")
    : Result.succeed(suiteFor(code));
};

/** The first credential whose signature scheme the client offers, or the alert a full handshake needs. */
const selectCredential = (
  { credentials }: ServerPreferences,
  offered: readonly number[],
  candidates: readonly number[],
): Credential => {
  if (offered.length === 0) {
    return refuse(
      Alert.MissingExtension,
      `Missing ClientHello extension ${ExtensionType.SignatureAlgorithms}.`,
    );
  }
  const index = candidates.find((candidate) =>
    offered.includes(credentials[candidate].signatureScheme),
  );
  return index === undefined
    ? refuse(Alert.HandshakeFailure, "No shared signature scheme.")
    : Result.succeed(index);
};

/** Every credential, in server preference order, when the configuration is not named. */
const allCredentials = ({ credentials }: ServerPreferences): readonly number[] =>
  credentials.map((_, index) => index);

/** The credentials a named configuration allows for the hostname the ClientHello named. */
const namedCandidates = (
  hosts: ReadonlyMap<string, readonly number[]>,
  offer: ServerNameOffer,
): Result.Result<HostChoice, HandshakeError> =>
  ServerNameOffer.$match(offer, {
    Absent: () => refuse(Alert.MissingExtension, "The server requires server_name."),
    NoHostName: () => refuse(Alert.UnrecognizedName, "server_name names no DNS hostname."),
    Host: ({ hostname }) => {
      const candidates = hosts.get(hostname);
      return candidates === undefined
        ? refuse(Alert.UnrecognizedName, "No credential for this server name.")
        : Result.succeed({ serverName: Option.some(hostname), candidates });
    },
  });

/** The credentials a ClientHello may use, in server preference order. */
const credentialCandidates = (
  extensions: Extensions,
  preferences: ServerPreferences,
): Result.Result<HostChoice, HandshakeError> =>
  Option.match(preferences.hosts, {
    onNone: () =>
      Result.succeed({ serverName: Option.none(), candidates: allCredentials(preferences) }),
    onSome: (hosts) =>
      Result.flatMap(readServerName(extensions), (offer) => namedCandidates(hosts, offer)),
  });

/** Reads the pre_shared_key offer, and the ClientHello prefix its binders cover (RFC 8446 §4.2.11). */
const readPsk = (message: Uint8Array, extensions: Extensions) =>
  Result.gen(function* () {
    const field = extensions.get(ExtensionType.PreSharedKey);
    if (field === undefined) return Option.none<PskOffer>();
    const psks = yield* readOfferedPsks(field);
    return Option.some({ psks, truncated: message.subarray(0, psks.bindersOffset) });
  });

/**
 * Whether the ClientHello asks to send 0-RTT data (RFC 8446 §4.2.10).
 *
 * The extension body is `Empty`, so any byte in it is `decode_error` (§6.2).
 */
const readEarlyData = (extensions: Extensions): Result.Result<boolean, TlsAlert> => {
  const field = extensions.get(ExtensionType.EarlyData);
  if (field === undefined) return Result.succeed(false);
  return field.bytes.length === 0
    ? Result.succeed(true)
    : malformed(`The early_data extension must be empty, but ${field.bytes.length} bytes follow.`);
};

/** Reads what a ClientHello offers, leaving the choice of credential and key share to its caller. */
export const readOffer = (
  message: Uint8Array,
  hello: ClientHello,
  preferences: ServerPreferences,
): Result.Result<HelloOffer, HandshakeError> =>
  Result.gen(function* () {
    const { extensions } = hello;
    yield* checkLegacyFields(hello);
    const suites = yield* new TlsReader(hello.suites).readCodes();
    if (!(yield* readCodeList(extensions, SUPPORTED_VERSIONS)).includes(TLS_1_3)) {
      return yield* refuse(Alert.ProtocolVersion, "TLS 1.3 required.");
    }
    const suite = yield* selectSuite(preferences, suites);
    const signatureSchemes = yield* readSignatureSchemes(extensions);
    const groups = yield* readCodeList(extensions, SUPPORTED_GROUPS);
    const shares = yield* readShares(groups, yield* readList(extensions, KEY_SHARE));
    const protocol = yield* selectProtocol(
      preferences.protocols,
      yield* readList(extensions, ALPN),
    );
    const parameters = yield* required(
      extensions,
      ExtensionType.QuicTransportParameters,
      Alert.MissingExtension,
    );
    const host = yield* credentialCandidates(extensions, preferences);
    const pskDheKe = yield* readPskDheKe(extensions);
    const psk = yield* readPsk(message, extensions);
    const earlyData = yield* readEarlyData(extensions);
    const credential = selectCredential(preferences, signatureSchemes, host.candidates);
    if (Option.isNone(psk)) yield* credential;
    return {
      groups,
      shares,
      suite,
      protocol,
      transportParameters: parameters.bytes,
      credential,
      host,
      pskDheKe,
      psk,
      earlyData,
    };
  });

/** Checks that a share has the encoding of its group (RFC 8446 §4.2.8.2, RFC 10024 §4.1). */
export const shareFor = (
  group: SupportedGroup,
  key: Uint8Array,
): Result.Result<ClientShare, TlsAlert> =>
  group.isShare(key)
    ? Result.succeed({ group, key })
    : illegal(`Malformed key share for group ${group.id}.`);

/** Chooses between the shares a ClientHello carries and asking for another. */
const choose = (
  hello: ClientHello,
  {
    groups,
    shares,
    suite,
    protocol,
    transportParameters,
    host,
    pskDheKe,
    psk,
    earlyData,
    credential,
  }: HelloOffer,
  namedGroups: readonly SupportedGroup[],
): Result.Result<Opening, HandshakeError> => {
  for (const group of namedGroups) {
    const key = shares.get(group.id);
    if (key !== undefined) {
      return Result.map(shareFor(group, key), (share) =>
        Opening.Ready({
          share,
          suite,
          protocol,
          transportParameters,
          credential,
          serverName: host.serverName,
          pskDheKe,
          psk,
          earlyData,
        }),
      );
    }
  }
  const group = namedGroups.find(({ id }) => groups.includes(id));
  return group === undefined
    ? refuse(Alert.HandshakeFailure, "No shared group.")
    : Result.succeed(Opening.Retry({ group, suite, transportParameters, hello, credential }));
};

/**
 * Reads a first ClientHello and says whether the server can proceed or needs a retry.
 *
 * A retry asks for a group both endpoints support, which the client did not share, so the group it
 * names always differs from every share of the first ClientHello (RFC 8446 §§4.1.4, 4.2.8).
 */
export const parseOpening = (
  message: Uint8Array,
  preferences: ServerPreferences,
): Result.Result<Opening, HandshakeError> =>
  Result.gen(function* () {
    const hello = yield* readClientHello(message);
    const offer = yield* readOffer(message, hello, preferences);
    return yield* choose(hello, offer, groupsFor(preferences.namedGroups));
  });
