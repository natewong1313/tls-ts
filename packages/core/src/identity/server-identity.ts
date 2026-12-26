import { Array as Arr, Effect } from "effect";
import { type CryptoError, Digest, Signature } from "effect/crypto";
import { InvalidServerIdentity } from "../errors";
import { HandshakeType } from "../wire/codes";
import { join, message, snapshot, u16, vector } from "../wire/writer";
import { validateCredentials } from "./credentials";
import { SIGNATURE_SCHEMES, type ServerKeyAlgorithm } from "./signature-scheme";

/** One certificate chain and the key that signs with it. */
export interface ServerCredentialOptions {
  /**
   * DER certificates, leaf first.
   *
   * The caller is responsible for chain trust, validity dates and host names.
   */
  readonly certificateChain: readonly [Uint8Array, ...Uint8Array[]];
  readonly privateKey: Signature.PrivateKey<ServerKeyAlgorithm>;
}

/** What a caller chooses about a server with one certificate chain. */
export interface ServerIdentityOptions extends ServerCredentialOptions {
  /** ALPN names in order of preference, each 1 to 255 bytes. */
  readonly protocols: readonly Uint8Array[];
}

/** What a caller chooses about a server that tries several certificate chains. */
export interface ServerCredentialsOptions {
  /** ALPN names in order of preference, each 1 to 255 bytes. */
  readonly protocols: readonly Uint8Array[];
  /**
   * At least one certificate chain and its key, in the order the server tries them.
   *
   * A handshake uses the first one whose signature scheme the client offers.
   */
  readonly credentials: readonly [ServerCredentialOptions, ...ServerCredentialOptions[]];
}

/** One checked certificate chain and signing key. */
export interface ServerCredential {
  /** The one signature scheme the private key can sign with. */
  readonly signatureScheme: number;
  /** The encoded Certificate message. */
  readonly certificate: Uint8Array;
  /** Signs a transcript hash, and returns the encoded CertificateVerify message. */
  readonly certificateVerify: (
    transcriptHash: Uint8Array,
  ) => Effect.Effect<Uint8Array, CryptoError.CryptoError, Signature.Signature>;
}

/** What a handshake uses of a checked server configuration. */
export interface SigningIdentity {
  /** ALPN names in order of preference. */
  readonly protocols: readonly Uint8Array[];
  /** At least one credential, in server preference order. */
  readonly credentials: readonly [ServerCredential, ...ServerCredential[]];
}

const SigningIdentityId: unique symbol = Symbol("tls-ts/SigningIdentity");

/**
 * A checked server configuration, shared by every connection.
 *
 * Build it with `makeServerIdentity`. Its contents are private to this package, so a caller cannot
 * change the bytes a later handshake sends.
 */
export interface ServerIdentity {
  readonly [SigningIdentityId]: SigningIdentity;
}

/** Opens an identity for the handshake; `index.ts` does not export it. */
export const signingIdentity = (identity: ServerIdentity) => identity[SigningIdentityId];

/**
 * The credential at `index`.
 *
 * A connection stores only an index it selected from this identity, so a missing one is a defect.
 */
export const credentialAt = (identity: SigningIdentity, index: number): ServerCredential => {
  const credential = identity.credentials[index];
  if (credential === undefined) throw new RangeError(`No credential at index ${index}.`);
  return credential;
};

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

/** The credential pairs a caller configured, in server order. */
const credentialOptions = (
  options: ServerIdentityOptions | ServerCredentialsOptions,
): readonly ServerCredentialOptions[] =>
  "credentials" in options ? options.credentials : [options];

/** Copies a chain before the first suspension, keeping the key as the caller gave it. */
const copyCredential = ({ certificateChain, privateKey }: ServerCredentialOptions) => ({
  certificateChain: certificateChain.map(snapshot),
  privateKey,
});

/** Checks one credential pair, and encodes the messages a handshake sends from it. */
const makeCredential = Effect.fnUntraced(function* ({
  certificateChain,
  privateKey,
}: {
  readonly certificateChain: readonly Uint8Array[];
  readonly privateKey: Signature.PrivateKey<ServerKeyAlgorithm>;
}) {
  yield* validateCredentials({ certificateChain, privateKey });
  const scheme = SIGNATURE_SCHEMES[privateKey.algorithm._tag];
  return {
    signatureScheme: scheme.id,
    certificate: encodeCertificate(certificateChain),
    certificateVerify: (transcriptHash: Uint8Array) =>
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
  } satisfies ServerCredential;
});

/**
 * Checks and encodes a server's configuration. Call it once, before serving.
 *
 * A caller gives either one credential pair or a nonempty list in server order. Every pair is
 * checked; a handshake uses the first whose signature scheme the client offers. Credentials or ALPN
 * names it cannot serve fail with `InvalidServerIdentity`.
 */
export const makeServerIdentity = Effect.fn("Tls.makeServerIdentity")(function* (
  options: ServerIdentityOptions | ServerCredentialsOptions,
) {
  const configured = credentialOptions(options);
  const credentials = configured.map(copyCredential);
  const names = options.protocols.map(snapshot);
  if (!Arr.isArrayNonEmpty(credentials)) {
    return yield* invalid("it needs at least one credential.");
  }
  if (names.length === 0 || names.some(({ length }) => length < 1 || length > 255)) {
    return yield* invalid("it needs at least one protocol, each 1 to 255 bytes.");
  }
  for (const { privateKey, certificateChain } of credentials) {
    if (!isServable(privateKey.algorithm)) {
      return yield* invalid("RSA needs SHA-256, a 32-byte salt and at least 2048 bits.");
    }

    if (!certificateChain.length || certificateChain.some(({ length }) => length === 0)) {
      return yield* invalid("the chain must contain nonempty certificates.");
    }
    if (certificateChain.reduce((size, cert) => size + 5 + cert.length, 4) > 0xffffff) {
      return yield* invalid("the Certificate message exceeds the 24-bit handshake length.");
    }
  }
  const checked = yield* Effect.forEach(credentials, makeCredential);
  const signing: SigningIdentity = { protocols: names, credentials: checked };
  const identity: ServerIdentity = { [SigningIdentityId]: signing };
  return Object.freeze(identity);
});
