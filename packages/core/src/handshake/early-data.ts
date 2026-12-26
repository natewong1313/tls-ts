import { Bytes, Clock, Effect, Option, Redacted } from "effect";
import { snapshot } from "../wire/writer";
import type { KeySchedule } from "./schedule";
import {
  type EarlyDataClaim,
  type EarlyDataOffer,
  earlyDataPolicy,
  type Resumption,
  type SessionTickets,
  type TicketEarlyData,
} from "./session-ticket";

/** How far the client's ticket age may differ from the server's before 0-RTT is refused (RFC 8446 §8.3). */
const MAX_FRESHNESS_SKEW_MILLIS = 10_000;

/** What accepting 0-RTT needs to know about the ClientHello and the ticket it resumed. */
export interface EarlyDataRequest {
  readonly tickets: Option.Option<SessionTickets>;
  /** Whether the ClientHello carried `early_data` (RFC 8446 §4.2.10). */
  readonly offered: boolean;
  /** The whole first ClientHello, absent after a HelloRetryRequest, which refuses early data. */
  readonly hello: Option.Option<Uint8Array>;
  /** The PSK this handshake resumes, when one verified. */
  readonly resumption: Option.Option<Resumption>;
  /** The ALPN protocol this handshake negotiated (RFC 7301 §3.2). */
  readonly protocol: Uint8Array;
  /** The hostname the credentials matched (RFC 6066 §3). */
  readonly serverName: Option.Option<string>;
  /** The suite's key schedule, which derives the early secret (RFC 8446 §7.1). */
  readonly schedule: KeySchedule;
}

/** An offer that passed every check, with the values the caller's callbacks need. */
interface Candidate {
  readonly approve: (offer: EarlyDataOffer) => Effect.Effect<boolean>;
  readonly claim: (claim: EarlyDataClaim) => Effect.Effect<boolean>;
  readonly offer: EarlyDataOffer;
  readonly record: EarlyDataClaim;
  readonly psk: Uint8Array;
  readonly hello: Uint8Array;
}

/**
 * The client's view of a ticket's age, from the value it obscured (RFC 8446 §4.2.11.1).
 *
 * The subtraction is modulo 2^32, so an age add near the top of the range wraps instead of going
 * negative.
 */
export const clientAgeMillis = (obfuscatedAge: number, ageAdd: number) =>
  (obfuscatedAge - ageAdd) >>> 0;

/** The server's view of a ticket's age, where an issue time in the future counts as zero. */
const serverAgeMillis = (issuedAtMillis: number, now: number) => Math.max(0, now - issuedAtMillis);

/** Whether the client's ticket age is close enough to the server's for 0-RTT (RFC 8446 §8.3). */
const isFresh = (clientAge: number, serverAge: number) =>
  Math.abs(clientAge - serverAge) <= MAX_FRESHNESS_SKEW_MILLIS;

/**
 * The first server millisecond at which the freshness check alone rejects this ClientHello.
 *
 * At that instant the ages differ by one more than the window, so a caller may drop the record then.
 */
const expiresAtMillis = (issuedAtMillis: number, clientAge: number) =>
  issuedAtMillis + clientAge + MAX_FRESHNESS_SKEW_MILLIS + 1;

/** What the ticket allows about 0-RTT, when this handshake negotiated the ALPN the ticket seals. */
const earlyDataFor = (
  resumption: Resumption,
  protocol: Uint8Array,
): Option.Option<TicketEarlyData> =>
  Option.filter(resumption.earlyData, ({ alpn }) => Bytes.Equivalence(alpn, protocol));

/**
 * The checks that need no callback, in the order RFC 8446 §4.2.10 and §8.3 state them.
 *
 * The suite and the hostname are already equal, because a ticket that fails them is never selected.
 */
const candidate = Effect.fnUntraced(function* ({
  tickets,
  offered,
  hello,
  resumption,
  protocol,
  serverName,
}: EarlyDataRequest) {
  const policy = Option.flatMap(tickets, earlyDataPolicy);
  if (Option.isNone(policy) || !offered || Option.isNone(hello)) return Option.none<Candidate>();
  if (Option.isNone(resumption) || resumption.value.selectedIdentity !== 0) {
    return Option.none<Candidate>();
  }
  const resumed = resumption.value;
  const earlyData = earlyDataFor(resumed, protocol);
  if (Option.isNone(earlyData)) return Option.none<Candidate>();
  const now = yield* Clock.currentTimeMillis;
  const serverAge = serverAgeMillis(resumed.issuedAtMillis, now);
  const clientAge = clientAgeMillis(resumed.obfuscatedAge, resumed.ageAdd);
  if (!isFresh(clientAge, serverAge)) return Option.none<Candidate>();
  return Option.some<Candidate>({
    approve: policy.value.approve,
    claim: policy.value.claim,
    offer: {
      protocol: snapshot(protocol),
      serverName,
      context: snapshot(earlyData.value.context),
      ageMillis: serverAge,
    },
    record: {
      replayKey: snapshot(resumed.binder),
      expiresAtMillis: expiresAtMillis(resumed.issuedAtMillis, clientAge),
    },
    psk: resumed.psk,
    hello: hello.value,
  });
});

/**
 * Decides whether this ClientHello may use 0-RTT, and derives client_early_traffic_secret when it may
 * (RFC 8446 §7.1).
 *
 * Every check runs before either callback, and the binder is verified before this function. A
 * refusal is not an error: the handshake continues as a 1-RTT resumption or a full handshake.
 */
export const acceptEarlyData = Effect.fn("Tls.acceptEarlyData")(function* (
  request: EarlyDataRequest,
) {
  const found = yield* candidate(request);
  if (Option.isNone(found)) return Option.none<Redacted.Redacted<Uint8Array>>();
  const { approve, claim, offer, record, psk, hello } = found.value;
  if ((yield* approve(offer)) !== true) return Option.none<Redacted.Redacted<Uint8Array>>();
  if ((yield* claim(record)) !== true) return Option.none<Redacted.Redacted<Uint8Array>>();
  const transcript = yield* request.schedule.hash(hello);
  const secret = yield* request.schedule.clientEarlyTraffic(psk, transcript);
  return Option.some(Redacted.make(secret));
});
