import { Bytes, Result } from "effect";
import { type HandshakeError, illegal, type TlsAlert } from "../errors";
import { ExtensionType } from "../wire/codes";
import { type Field, TlsReader } from "../wire/reader";
import { type ClientHello, type Extensions, readClientHello } from "./client-hello";
import type { NamedGroup } from "./named-group";
import {
  type ReadyFields,
  readOffer,
  type RetryFields,
  type ServerPreferences,
  shareFor,
} from "./negotiation";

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
    for (const [index, [type, field]] of wanted.entries()) {
      const [otherType, other] = found[index];
      if (otherType !== type) {
        return yield* illegal("Extensions are in a different order after a HelloRetryRequest.");
      }
      if (type !== ExtensionType.KeyShare) {
        yield* sameBytes(`Extension ${type}`, field.bytes, other.bytes);
      }
    }
  });

/** The identities a pre_shared_key offer names, in order, leaving ages and binders out (RFC 8446 §4.2.11). */
const pskIdentities = (offer: Field): Result.Result<readonly Uint8Array[], TlsAlert> =>
  Result.gen(function* () {
    const identities = yield* new TlsReader(offer).readVector(2, 7);
    const names: Uint8Array[] = [];
    while (identities.remaining > 0) {
      names.push((yield* identities.readField(2, 1)).bytes);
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
const sameIdentities = (offered: Field, kept: Field): Result.Result<void, TlsAlert> =>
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
const checkUnchanged = (first: ClientHello, second: ClientHello) =>
  Result.gen(function* () {
    yield* sameBytes("random", first.random, second.random);
    yield* sameBytes("cipher_suites", first.suites.bytes, second.suites.bytes);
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
 * The cipher suites must repeat byte for byte, so the suite the first ClientHello selected stays.
 * This server sends no cookie, so it refuses one, and it compares every other extension byte for
 * byte, which rustls does not: a changed `quic_transport_parameters` would contradict the values the
 * caller may already have given QUIC (RFC 9001 §8.2).
 */
export const parseSecondHello = (
  opening: RetryFields,
  message: Uint8Array,
  preferences: ServerPreferences,
): Result.Result<ReadyFields, HandshakeError> =>
  Result.gen(function* () {
    const second = yield* readClientHello(message);
    const { shares, protocol, transportParameters, host, pskDheKe } = yield* readOffer(
      second,
      preferences,
    );
    const share = yield* retriedShare(opening.group, shares);
    yield* checkUnchanged(opening.hello, second);
    return {
      share,
      suite: opening.suite,
      protocol,
      transportParameters,
      credential: opening.credential,
      serverName: host.serverName,
      pskDheKe,
    };
  });
