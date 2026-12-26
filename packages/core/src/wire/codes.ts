/** The handshake messages of a server without client certificates or tickets (RFC 8446 §4). */
export const HandshakeType = {
  ClientHello: 1,
  ServerHello: 2,
  EncryptedExtensions: 8,
  Certificate: 11,
  CertificateVerify: 15,
  Finished: 20,
  MessageHash: 254,
} as const;

export type HandshakeType = (typeof HandshakeType)[keyof typeof HandshakeType];

/** The extensions this server reads or writes (RFC 6066 §3, RFC 8446 §4.2, RFC 9001 §8.2). */
export const ExtensionType = {
  ServerName: 0,
  SupportedGroups: 10,
  SignatureAlgorithms: 13,
  Alpn: 16,
  PreSharedKey: 41,
  SupportedVersions: 43,
  PskKeyExchangeModes: 45,
  KeyShare: 51,
  QuicTransportParameters: 57,
} as const;

export type ExtensionType = (typeof ExtensionType)[keyof typeof ExtensionType];

/** What TLS 1.3 puts in the version fields that middleboxes read (RFC 8446 §4.1.2). */
export const LEGACY_VERSION = 0x0303;
export const TLS_1_3 = 0x0304;
export const NULL_COMPRESSION = 0;

/** The cipher suites a caller can configure (RFC 8446 Appendix B.4). */
export const CipherSuite = {
  Aes128GcmSha256: 0x1301,
  Aes256GcmSha384: 0x1302,
  ChaCha20Poly1305Sha256: 0x1303,
} as const;

export type CipherSuite = (typeof CipherSuite)[keyof typeof CipherSuite];

/** The cipher suites this server can run (RFC 8446 Appendix B.4). */
export const SUPPORTED_CIPHER_SUITES = Object.values(CipherSuite);

/** Bytes in a length prefix. */
export type Width = 1 | 2 | 3;
