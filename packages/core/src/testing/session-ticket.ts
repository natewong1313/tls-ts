/** A cursor over one message, which shares no code with `wire/reader.ts`. */
export const cursor = (bytes: Uint8Array) => {
  let at = 0;
  const take = (length: number) => {
    if (at + length > bytes.length) throw new RangeError(`Only ${bytes.length - at} bytes remain.`);
    at += length;
    return bytes.subarray(at - length, at);
  };
  return {
    take,
    uint: (width: number) => take(width).reduce((value, byte) => value * 256 + byte, 0),
    get done() {
      return at === bytes.length;
    },
  };
};

/** A NewSessionTicket as RFC 8446 §4.6.1 lays it out. */
export interface DecodedTicket {
  readonly lifetime: number;
  readonly ageAdd: number;
  readonly nonce: Uint8Array;
  readonly ticket: Uint8Array;
  readonly extensions: Uint8Array;
}

/**
 * Reads one complete NewSessionTicket message.
 *
 * @throws `TypeError` when the message is not one, or `RangeError` when it is short.
 */
export const decodeTicket = (message: Uint8Array): DecodedTicket => {
  const outer = cursor(message);
  if (outer.uint(1) !== 4) throw new TypeError("Expected a NewSessionTicket.");
  const body = cursor(outer.take(outer.uint(3)));
  const lifetime = body.uint(4);
  const ageAdd = body.uint(4);
  const nonce = body.take(body.uint(1));
  const ticket = body.take(body.uint(2));
  const extensions = body.take(body.uint(2));
  if (!body.done || !outer.done) throw new TypeError("The NewSessionTicket has trailing bytes.");
  return { lifetime, ageAdd, nonce, ticket, extensions };
};
