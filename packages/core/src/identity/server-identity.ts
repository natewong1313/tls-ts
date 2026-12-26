import { Array as Arr, Effect, Option, Result } from "effect";
import { type CryptoError, Digest, Signature } from "effect/crypto";
import { InvalidServerIdentity } from "../errors";
import {
  CipherSuite,
  HandshakeType,
  NamedGroup,
  SUPPORTED_CIPHER_SUITES,
  SUPPORTED_NAMED_GROUPS,
} from "../wire/codes";
import { join, message, snapshot, u16, vector } from "../wire/writer";
import { validateCredentials } from "./credentials";
import { normalizeHostname } from "./hostname";
import { ENCAPSULATION_KEY_LENGTH, Kem } from "./kem";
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

/** One certificate chain and its key, bound to the DNS hostname it serves. */
export interface ServerNamedCredentialOptions extends ServerCredentialOptions {
  /** The exact ASCII DNS hostname this credential serves; compared case-insensitively. */
  readonly serverName: string;
}

interface ServerPreferences {
  /** ALPN names in order of preference, each 1 to 255 bytes. */
  readonly protocols: readonly Uint8Array[];
  /**
   * The cipher suites to negotiate, in server preference order.
   *
   * Omit it for TLS_AES_128_GCM_SHA256 alone. Each entry must be a `CipherSuite` code.
   */
  readonly cipherSuites?: readonly CipherSuite[];
  /**
   * The named groups to negotiate, in server preference order.
   *
   * Omit it for X25519, then secp256r1. secp384r1 stays off by default because it costs more server
   * work per handshake, and X25519MLKEM768 needs a runtime with ML-KEM-768. Each entry must be a
   * `NamedGroup` code.
   */
  readonly namedGroups?: readonly NamedGroup[];
}

/** What a caller chooses about a server with one certificate chain. */
export interface ServerIdentityOptions extends ServerCredentialOptions, ServerPreferences {}

/** What a caller chooses about a server that tries several certificate chains. */
export interface ServerCredentialsOptions extends ServerPreferences {
  /**
   * At least one certificate chain and its key, in the order the server tries them.
   *
   * A handshake uses the first one whose signature scheme the client offers.
   */
  readonly credentials: readonly [ServerCredentialOptions, ...ServerCredentialOptions[]];
}

/** What a caller chooses about a server that selects a credential by server_name (RFC 6066 §3). */
export interface ServerNamedCredentialsOptions extends ServerPreferences {
  /**
   * At least one hostname-bound credential, in server preference order.
   *
   * A handshake uses the first credential for the ClientHello's hostname whose signature scheme the
   * client offers. A hostname with no credential gets `unrecognized_name`, and a ClientHello with no
   * server_name gets `missing_extension`.
   */
  readonly credentials: readonly [ServerNamedCredentialOptions, ...ServerNamedCredentialOptions[]];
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
  /** Cipher suites in server preference order, each one this server can run. */
  readonly cipherSuites: readonly CipherSuite[];
  /** Named groups in server preference order, each one this server can run. */
  readonly namedGroups: readonly NamedGroup[];
  /** At least one credential, in server preference order. */
  readonly credentials: readonly [ServerCredential, ...ServerCredential[]];
  /** The credential positions that serve each hostname, when the configuration is named. */
  readonly hosts: Option.Option<ReadonlyMap<string, readonly number[]>>;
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

/** What a configuration without a `cipherSuites` list negotiates (RFC 8446 §9.1). */
const DEFAULT_CIPHER_SUITES: readonly CipherSuite[] = [CipherSuite.Aes128GcmSha256];

/** What a configuration without a `namedGroups` list negotiates. */
const DEFAULT_NAMED_GROUPS: readonly NamedGroup[] = [NamedGroup.X25519, NamedGroup.SecP256r1];

const MIN_RSA_BITS = 2048;

const isServable = (algorithm: ServerKeyAlgorithm) =>
  algorithm._tag !== "RsaPss" ||
  (algorithm.hash.name === Digest.sha256.name &&
    algorithm.saltLength === Digest.sha256.outputLength &&
    algorithm.modulusLength >= MIN_RSA_BITS);

const invalid = (reason: string) =>
  new InvalidServerIdentity({ message: `Cannot serve this identity: ${reason}` });

/** The codes a configuration names, copied and checked against the ones this server can run. */
const configuredCodes = <A extends number>(
  codes: readonly number[] | undefined,
  supported: readonly A[],
  fallback: readonly A[],
  kind: string,
) => {
  const chosen: A[] = [];
  for (const code of codes ?? fallback) {
    const match = supported.find((candidate) => candidate === code);
    if (match === undefined) return Result.fail(invalid(`it cannot serve ${kind} ${code}.`));
    chosen.push(match);
  }
  return chosen.length === 0
    ? Result.fail(invalid(`it needs at least one ${kind}.`))
    : Result.succeed<readonly A[]>(chosen);
};

const configuredSuites = (codes: readonly number[] | undefined) =>
  configuredCodes(codes, SUPPORTED_CIPHER_SUITES, DEFAULT_CIPHER_SUITES, "cipher suite");

const configuredGroups = (codes: readonly number[] | undefined) =>
  configuredCodes(codes, SUPPORTED_NAMED_GROUPS, DEFAULT_NAMED_GROUPS, "group");

/**
 * Fails when a configured group needs ML-KEM-768 and the runtime cannot encapsulate with it.
 *
 * A key of zeros is a valid encapsulation key, so the probe asks the runtime and needs no key
 * generation. It runs only for a configuration that names the hybrid group.
 */
const checkMlKem = (groups: readonly NamedGroup[]) =>
  groups.includes(NamedGroup.X25519MlKem768)
    ? Kem.use((kem) => kem.encapsulate(new Uint8Array(ENCAPSULATION_KEY_LENGTH))).pipe(
        Effect.catchTag("CryptoError", () =>
          Effect.fail(
            invalid(
              `group ${NamedGroup.X25519MlKem768} needs ML-KEM-768, which this runtime does not provide.`,
            ),
          ),
        ),
        Effect.asVoid,
      )
    : Effect.void;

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
  options: ServerIdentityOptions | ServerCredentialsOptions | ServerNamedCredentialsOptions,
): readonly (ServerCredentialOptions | ServerNamedCredentialOptions)[] =>
  "credentials" in options ? options.credentials : [options];

/** The credential positions that serve each hostname, in server order. */
const hostIndex = (
  credentials: readonly (ServerCredentialOptions | ServerNamedCredentialOptions)[],
) => {
  if (!credentials.some((credential) => "serverName" in credential))
    return Result.succeed(Option.none());
  const hosts = new Map<string, number[]>();
  for (const [position, credential] of credentials.entries()) {
    if (!("serverName" in credential))
      return Result.fail(invalid("Every credential must name a host when one does."));
    const name = credential.serverName;
    const hostname = normalizeHostname(name);
    if (Option.isNone(hostname)) {
      return Result.fail(invalid("Expected an ASCII DNS hostname."));
    }
    const positions = hosts.get(hostname.value);
    if (positions === undefined) hosts.set(hostname.value, [position]);
    else positions.push(position);
  }
  return Result.succeed(Option.some(hosts));
};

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
 * A caller gives one credential pair, a nonempty list in server order, or a nonempty list bound to
 * ASCII DNS hostnames. Every pair is checked; a handshake uses the first whose signature scheme the
 * client offers. A named list requires server_name and selects only among the credentials bound to
 * the hostname it carries. Credentials, hostnames, ALPN names, cipher suites or named groups it
 * cannot serve fail with `InvalidServerIdentity`.
 */
export const makeServerIdentity = Effect.fn("Tls.makeServerIdentity")(function* (
  options: ServerIdentityOptions | ServerCredentialsOptions | ServerNamedCredentialsOptions,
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
  const suites = configuredSuites(options.cipherSuites);
  const groups = configuredGroups(options.namedGroups);
  const hosts = yield* Effect.fromResult(hostIndex(configured));
  const cipherSuites = yield* Effect.fromResult(suites);
  const namedGroups = yield* Effect.fromResult(groups);
  yield* checkMlKem(namedGroups);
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
  const signing: SigningIdentity = {
    protocols: names,
    cipherSuites,
    namedGroups,
    credentials: checked,
    hosts,
  };
  const identity: ServerIdentity = { [SigningIdentityId]: signing };
  return Object.freeze(identity);
});
