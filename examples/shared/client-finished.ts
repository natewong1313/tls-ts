/** The handshake messages the client's Finished covers. */
export interface Transcript {
  readonly clientHello: Uint8Array;
  readonly initial: Uint8Array;
  readonly handshake: Uint8Array;
}

const encoder = new TextEncoder();

const join = (...parts: readonly Uint8Array[]): Uint8Array => {
  const joined = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    joined.set(part, offset);
    offset += part.length;
  }
  return joined;
};

/** Copies bytes into an `ArrayBuffer`-backed view, which WebCrypto accepts as a `BufferSource`. */
const buffer = (bytes: Uint8Array) => new Uint8Array(bytes);

const sha256 = async (data: Uint8Array) =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", buffer(data)));

const hmac = async (key: Uint8Array, data: Uint8Array) => {
  const imported = await crypto.subtle.importKey(
    "raw",
    buffer(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", imported, buffer(data)));
};

/**
 * The HKDF label for a 32-byte output and one block.
 *
 * Its parts are the output length, the label with its `tls13 ` prefix, the context, and block
 * counter 1 (RFC 8446 §7.1).
 */
const hkdfLabel = (name: string, context: Uint8Array) =>
  join(
    Uint8Array.of(0, 32, 6 + name.length),
    encoder.encode(`tls13 ${name}`),
    Uint8Array.of(context.length),
    context,
    Uint8Array.of(1),
  );

const finishedMessage = (verifyData: Uint8Array) =>
  join(Uint8Array.of(20, 0, 0, verifyData.length), verifyData);

/**
 * Builds the client's Finished message, with its 4-byte header.
 *
 * No client runs here: the example plays the client, using the client handshake secret that the
 * server flight already carries. A real client derives that secret from its own key share. The
 * transcript is every handshake message through the server's Finished (RFC 8446 §4.4.4).
 */
export const clientFinished = async (clientHandshakeSecret: Uint8Array, transcript: Transcript) => {
  const finishedKey = await hmac(clientHandshakeSecret, hkdfLabel("finished", new Uint8Array()));
  const digest = await sha256(
    join(transcript.clientHello, transcript.initial, transcript.handshake),
  );
  return finishedMessage(await hmac(finishedKey, digest));
};
