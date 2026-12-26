/** Decodes a hex fixture, which keeps long byte strings readable in source. */
const hex = (text: string): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(text.replace(/\s/gu, "").match(/.{2}/gu) ?? [], (pair) =>
    Number.parseInt(pair, 16),
  );

/** A complete ClientHello, with its 4-byte header, that offers X25519, Ed25519 and `h3`. */
export const clientHello = hex(`
    0100009403030000000000000000000000000000000000000000000000000000
    000000000000000002130101000069002b0003020304000a00040002001d0033
    00260024001d0020e63c8f335492637a3bdf8c38c0c99955506a05c8e5b4c60c
    f4fa9750ba598848000d00080006080704030804001000080006026832026833
    003900140f08010203040506070804048001000001027530
`);

/**
 * An Ed25519 private key in PKCS#8 DER.
 *
 * Test-only: a test CA issued the certificate below, and nothing here is trusted.
 */
export const privateKeyPkcs8 = hex(`
    302e020100300506032b65700422042069fe8a709c7bcd7b9d0219934e03d325
    636e809894e77c891857a81af209bd9d
`);

const leaf = hex(`
    308201103081c3a003020102020102300506032b657030163114301206035504
    030c0b544c532054657374204341301e170d3235303130313030303030305a17
    0d3330303130313030303030305a30143112301006035504030c096c6f63616c
    686f7374302a300506032b657003210060789a8187402093942b39d4efad8abf
    b5cb9c9d760f19825c269d1ae5271c4da3383036300c0603551d130101ff0402
    3000300e0603551d0f0101ff04040302078030160603551d250101ff040c300a
    06082b06010505070301300506032b6570034100bae29e4304e30f3ff002ba55
    603023f13d1e2d410f2ddef813106e82df45771696ca4c132d29f30804286bbf
    c6d5aecd0e4c714f299b5051aa88b82c866b1f07
`);

/** The leaf certificate alone, because the server does not check chain trust. */
export const certificateChain: [Uint8Array, ...Uint8Array[]] = [leaf];

/** The one ALPN name this server serves: `h3`. */
export const protocols: Uint8Array[] = [Uint8Array.of(104, 51)];
