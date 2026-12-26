import { Effect } from "effect";
import { hash } from "./schedule";
import { HandshakeType, join, message } from "./wire";

/**
 * Joins the transcript that follows a HelloRetryRequest.
 *
 * RFC 8446 §4.4.1 replaces ClientHello1 with a message_hash message carrying Hash(ClientHello1), so
 * the transcript continues with that message, the HelloRetryRequest, and the second ClientHello. Each
 * is a complete handshake message, which QUIC carries without a record layer (RFC 9001 §3); the
 * caller adds the messages that follow and hashes the transcript.
 */
export const retryTranscript = (first: Uint8Array, retry: Uint8Array, second: Uint8Array) =>
  Effect.map(hash(first), (digest) =>
    join(message(HandshakeType.MessageHash, digest), retry, second),
  );
