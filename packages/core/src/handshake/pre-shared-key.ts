import { Clock, Effect, Equal, Option, Result } from "effect";
import { Alert, alert, illegal } from "../errors";
import { type Field, TlsReader } from "../wire/reader";
import type { SuiteSchedule } from "./schedule";
import {
  openTicket,
  type Resumption,
  type SessionTickets,
  type TicketState,
} from "./session-ticket";

/** How many identities one handshake tries to open, so a long list cannot spend unbounded work. */
const MAX_OPEN_ATTEMPTS = 8;

/** One PSK identity a ClientHello offers (RFC 8446 §4.2.11). */
export interface PskIdentity {
  readonly identity: Uint8Array;
  /** The ticket age the client obscures with ticket_age_add, which only 0-RTT would read (§8.3). */
  readonly obfuscatedAge: number;
}

/** The pre_shared_key offer of a ClientHello, as RFC 8446 §4.2.11 lays it out. */
export interface OfferedPsks {
  readonly identities: readonly PskIdentity[];
  readonly binders: readonly Uint8Array[];
  /** Where the binders list starts in the ClientHello, which truncation cuts at (§4.2.11.2). */
  readonly bindersOffset: number;
}

/** What a ClientHello's pre_shared_key extension offers this server. */
export interface PskOffer {
  readonly psks: OfferedPsks;
  /** The ClientHello up to the binders list, which the binders cover (RFC 8446 §4.2.11.2). */
  readonly truncated: Uint8Array;
}

/** What accepting a PSK reads of the ClientHello the server answers. */
export interface PskRequest {
  /** The offer the client made, when it made one. */
  readonly psk: Option.Option<PskOffer>;
  /** The suite this handshake chose, which the ticket must share (RFC 8446 §4.6.1). */
  readonly suite: SuiteSchedule;
  /** The hostname the credentials matched, which the ticket must share (RFC 6066 §3). */
  readonly serverName: Option.Option<string>;
  /** Whether the client offered `psk_dhe_ke`, the only mode this server resumes with (RFC 8446 §4.2.9). */
  readonly pskDheKe: boolean;
}

/** Where the binders list starts, which truncating the ClientHello cuts at (RFC 8446 §4.2.11.2). */
const bindersStart = (identities: Field) => identities.offset + identities.bytes.length;

/** The identities of an offer, each with the age it obscures (RFC 8446 §4.2.11). */
const readIdentities = (cursor: TlsReader) =>
  Result.gen(function* () {
    const identities: PskIdentity[] = [];
    while (cursor.remaining > 0) {
      const identity = yield* cursor.readField(2, 1);
      identities.push({ identity: identity.bytes, obfuscatedAge: yield* cursor.readUint32() });
    }
    return identities;
  });

/** The binders of an offer, each the Finished construction over a PSK (RFC 8446 §4.2.11.2). */
const readBinders = (cursor: TlsReader) =>
  Result.gen(function* () {
    const binders: Uint8Array[] = [];
    while (cursor.remaining > 0) binders.push((yield* cursor.readField(1, 32, 255)).bytes);
    return binders;
  });

/**
 * Reads a pre_shared_key offer (RFC 8446 §4.2.11).
 *
 * A list outside the bounds its struct declares is decode_error, and an identity without a binder,
 * or the reverse, is illegal_parameter, because the message parses but its two lists disagree
 * (§6.2).
 */
export const readOfferedPsks = (field: Field) =>
  Result.gen(function* () {
    const content = new TlsReader(field);
    const identitiesField = yield* content.readField(2, 7);
    const identities = yield* readIdentities(new TlsReader(identitiesField));
    const binders = yield* readBinders(yield* content.readVector(2, 33));
    yield* content.end();
    if (binders.length !== identities.length) {
      return yield* illegal("A pre_shared_key offer needs one binder per identity.");
    }
    return {
      identities,
      binders,
      bindersOffset: bindersStart(identitiesField),
    };
  });

/** One identity this server accepted, and where it sits in the client's list. */
interface Chosen {
  readonly index: number;
  readonly state: TicketState;
}

/** Whether the server's clock is past the ticket's lifetime, which counts from its issue time. */
const isExpired = ({ issuedAtMillis, lifetimeSeconds }: TicketState, now: number) =>
  now - issuedAtMillis > lifetimeSeconds * 1000;

/** Whether a ticket's state lets this handshake resume it (RFC 8446 §§4.6.1, 4.2.11). */
const isUsable = (
  state: TicketState,
  { code, schedule }: SuiteSchedule,
  serverName: Option.Option<string>,
  now: number,
) =>
  state.suite === code &&
  state.psk.length === schedule.digestLength &&
  Equal.equals(state.serverName, serverName) &&
  !isExpired(state, now);

/**
 * The first identity in the client's order that this server can resume with.
 *
 * Only the first `MAX_OPEN_ATTEMPTS` identities are considered, so one ClientHello cannot spend
 * unbounded work on the cipher. An identity that opens but whose state this handshake cannot use is
 * skipped, never reported as a defect.
 */
const chooseIdentity = Effect.fnUntraced(function* (
  config: SessionTickets,
  { identities }: OfferedPsks,
  suite: SuiteSchedule,
  serverName: Option.Option<string>,
) {
  const now = yield* Clock.currentTimeMillis;
  for (const [index, { identity }] of identities.slice(0, MAX_OPEN_ATTEMPTS).entries()) {
    const opened = yield* openTicket(config, identity);
    if (Option.isSome(opened) && isUsable(opened.value, suite, serverName, now)) {
      return Option.some<Chosen>({ index, state: opened.value });
    }
  }
  return Option.none<Chosen>();
});

/**
 * Checks only the selected identity's binder, which RFC 8446 §4.2.11 asks a server to do.
 *
 * §6.2 names decrypt_error for a binder that does not verify, so a bad one ends the handshake
 * rather than falling back to a full one.
 */
const verifyBinder = Effect.fnUntraced(function* (
  suite: SuiteSchedule,
  { psks, truncated }: PskOffer,
  { index, state }: Chosen,
  binderBefore: Uint8Array,
) {
  const transcript = yield* suite.schedule.hash(binderBefore, truncated);
  const verify = yield* suite.schedule.binderVerifier(state.psk, transcript);
  if (!(yield* verify(psks.binders[index]))) {
    return yield* alert(Alert.DecryptError, "The PSK binder does not verify.");
  }
  return Option.some<Resumption>({
    psk: state.psk,
    selectedIdentity: index,
    establishedAtMillis: state.establishedAtMillis,
    issuedAtMillis: state.issuedAtMillis,
    ageAdd: state.ageAdd,
    obfuscatedAge: psks.identities[index].obfuscatedAge,
    binder: psks.binders[index],
    earlyData: state.earlyData,
  });
});

/**
 * Accepts the first identity this server can resume with, or none when it cannot resume at all.
 *
 * @param binderBefore - The handshake bytes before the ClientHello in the binder transcript: nothing,
 * or after a HelloRetryRequest the message_hash and the HelloRetryRequest (RFC 8446 §4.2.11.2).
 */
export const acceptPsk = Effect.fn("Tls.acceptPsk")(function* (
  tickets: Option.Option<SessionTickets>,
  request: PskRequest,
  binderBefore: Uint8Array,
) {
  if (Option.isNone(tickets) || Option.isNone(request.psk) || !request.pskDheKe) {
    return Option.none<Resumption>();
  }
  const config = tickets.value;
  const offer = request.psk.value;
  const chosen = yield* chooseIdentity(config, offer.psks, request.suite, request.serverName);
  return yield* Option.match(chosen, {
    onNone: () => Effect.succeed(Option.none<Resumption>()),
    onSome: (value) => verifyBinder(request.suite, offer, value, binderBefore),
  });
});
