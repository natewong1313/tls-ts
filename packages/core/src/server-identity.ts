import { Effect } from "effect";
import { type CryptoError, Digest, Signature } from "effect/crypto";
import { validateCredentials } from "./credentials";
import { InvalidServerIdentity } from "./errors";
import { SIGNATURE_SCHEMES, type ServerKeyAlgorithm } from "./signature-scheme";
import { HandshakeType, join, message, u16, vector } from "./wire";

/** What a caller chooses about a server, for all its connections. */
export interface ServerIdentityOptions {
  /**
   * DER certificates, leaf first.
   *
   * The caller is responsible for chain trust, validity dates and host names.
   */
  readonly certificateChain: readonly [Uint8Array, ...Uint8Array[]];
  readonly privateKey: Signature.PrivateKey<ServerKeyAlgorithm>;
  /** ALPN names in order of preference, each 1 to 255 bytes. */
  readonly protocols: readonly Uint8Array[];
}

/**
 * A checked server configuration, shared by every connection.
 *
 * Build it with `makeServerIdentity`.
 */
export interface ServerIdentity {
  readonly protocols: readonly Uint8Array[];
  /** The one signature scheme the private key can sign with. */
  readonly signatureScheme: number;
  /** The encoded Certificate message. */
  readonly certificate: Uint8Array;
  /** Signs a transcript hash, and returns the encoded CertificateVerify message. */
  readonly certificateVerify: (
    transcriptHash: Uint8Array,
  ) => Effect.Effect<Uint8Array, CryptoError.CryptoError, Signature.Signature>;
}

const MIN_RSA_BITS = 2048;

const isServable = (algorithm: ServerKeyAlgorithm) =>
  algorithm._tag !== "RsaPss" ||
  (algorithm.hash.name === Digest.sha256.name &&
    algorithm.saltLength === Digest.sha256.outputLength &&
    algorithm.modulusLength >= MIN_RSA_BITS);

const invalid = (reason: string) =>
  new InvalidServerIdentity({ message: `Cannot serve this identity: ${reason}` });

const encodeCertificate = (chain: readonly Uint8Array[]) => {
  const requestContext = vector(1);
  const noExtensions = vector(2);
  const entries = chain.map((certificate) => join(vector(3, certificate), noExtensions));
  return message(HandshakeType.Certificate, requestContext, vector(3, ...entries));
};

/** What the server signs (RFC 8446 §4.4.3). */
const signedContent = (transcriptHash: Uint8Array) =>
  join(
    new Uint8Array(64).fill(0x20),
    new TextEncoder().encode("TLS 1.3, server CertificateVerify\0"),
    transcriptHash,
  );

/**
 * Checks and encodes a server's configuration. Call it once, before serving.
 *
 * Invalid credentials fail with `InvalidServerIdentity`. Invalid ALPN configuration is a defect.
 */
export const makeServerIdentity = Effect.fn("Tls.makeServerIdentity")(function* ({
  certificateChain,
  privateKey,
  protocols,
}: ServerIdentityOptions) {
  if (!isServable(privateKey.algorithm)) {
    return yield* invalid("RSA needs SHA-256, a 32-byte salt and at least 2048 bits.");
  }
  if (protocols.length === 0 || protocols.some(({ length }) => length < 1 || length > 255)) {
    return yield* Effect.die(invalid("it needs at least one protocol, each 1 to 255 bytes."));
  }
  if (!certificateChain.length || certificateChain.some(({ length }) => length === 0)) {
    return yield* invalid("the chain must contain nonempty certificates.");
  }
  if (certificateChain.reduce((size, cert) => size + 5 + cert.length, 4) > 0xffffff) {
    return yield* invalid("the Certificate message exceeds the 24-bit handshake length.");
  }
  const chain = certificateChain.map((cert) => Uint8Array.from(cert));
  const names = protocols.map((protocol) => Uint8Array.from(protocol));
  yield* validateCredentials({ certificateChain: chain, privateKey });
  const certificate = encodeCertificate(chain);
  const scheme = SIGNATURE_SCHEMES[privateKey.algorithm._tag];
  const identity: ServerIdentity = {
    get protocols() {
      return names.map((name) => name.slice());
    },
    signatureScheme: scheme.id,
    get certificate() {
      return certificate.slice();
    },
    certificateVerify: (transcriptHash) =>
      Signature.Signature.use((signatures) =>
        signatures.sign(privateKey, signedContent(transcriptHash)),
      ).pipe(
        Effect.map((signature) =>
          message(
            HandshakeType.CertificateVerify,
            u16(scheme.id),
            vector(2, scheme.encode(signature)),
          ),
        ),
      ),
  };
  return Object.freeze(identity);
});
