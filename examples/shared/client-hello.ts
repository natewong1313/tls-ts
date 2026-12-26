import { hex } from "./bytes.ts";

/**
 * A complete ClientHello, with its 4-byte header.
 *
 * It offers X25519, Ed25519, and `h2` then `h3`, so the examples need no client and no network. Its
 * QUIC transport parameters are placeholders for the transport: an initial source connection ID,
 * `initial_max_data` of 65536, and a 30-second `max_idle_timeout` (RFC 9000 §18.2).
 */
export const clientHello = hex(`
    0100009403030000000000000000000000000000000000000000000000000000
    000000000000000002130101000069002b0003020304000a00040002001d0033
    00260024001d0020e63c8f335492637a3bdf8c38c0c99955506a05c8e5b4c60c
    f4fa9750ba598848000d00080006080704030804001000080006026832026833
    003900140f08010203040506070804048001000001027530
`);

/**
 * The server's encoded QUIC transport parameters, which it sends in EncryptedExtensions.
 *
 * The values are placeholders for the transport. A server sends the original destination connection
 * ID and its initial source connection ID, then `initial_max_data` of 65536 and a 30-second
 * `max_idle_timeout` (RFC 9000 §18.2).
 */
export const serverTransportParameters = hex(`
    00080102030405060708
    0f080102030405060708
    040480010000
    01027530
`);
