import { Context, Effect, Layer, Option, Predicate } from "effect";
import { CryptoError, WebCrypto } from "effect/crypto";

/** Bytes of an ML-KEM-768 encapsulation key, which a client sends in its share (RFC 10024 §4.1). */
export const ENCAPSULATION_KEY_LENGTH = 1184;

/** The WebCrypto name of ML-KEM-768 (FIPS 203). */
const ALGORITHM = "ML-KEM-768";

/** What encapsulating to a peer's encapsulation key produces (RFC 10024 §§4.2, 4.3). */
export interface Encapsulation {
  /** The ciphertext the server sends in its share. */
  readonly ciphertext: Uint8Array;
  /** The secret the key schedule combines with the classical one. */
  readonly sharedKey: Uint8Array;
}

/** The WebCrypto calls ML-KEM-768 needs, which the DOM typings do not declare. */
interface MlKemSubtle {
  readonly importKey: (
    format: string,
    keyData: Uint8Array,
    algorithm: string,
    extractable: boolean,
    usages: readonly string[],
  ) => Promise<unknown>;
  readonly encapsulateBits: (algorithm: string, key: unknown) => Promise<unknown>;
}

const isMlKemSubtle = (value: unknown): value is MlKemSubtle =>
  Predicate.hasProperty(value, "importKey") &&
  Predicate.hasProperty(value, "encapsulateBits") &&
  typeof value.importKey === "function" &&
  typeof value.encapsulateBits === "function";

/**
 * Why a platform call failed.
 *
 * `DataError` is a key the platform refused, which only the peer's bytes can cause. Every other
 * exception means this runtime cannot encapsulate, including the `TypeError` Node raises for a usage
 * it does not know and the `NotSupportedError` a Worker raises without the algorithm.
 */
const reasonFor = (cause: unknown): CryptoError.CryptoErrorReason =>
  Predicate.hasProperty(cause, "name") && cause.name === "DataError"
    ? new CryptoError.InvalidKey({ description: `Not an ${ALGORITHM} encapsulation key`, cause })
    : new CryptoError.Unsupported({
        description: `This runtime does not provide ${ALGORITHM}`,
        cause,
      });

const failed = (method: string, reason: CryptoError.CryptoErrorReason) =>
  Effect.fail(new CryptoError.CryptoError({ module: "Kem", method, reason }));

/** Runs one platform call, naming it in the error it fails with. */
const platform = <A>(method: string, run: () => Promise<A>) =>
  Effect.tryPromise({
    try: run,
    catch: (cause) =>
      new CryptoError.CryptoError({ module: "Kem", method, reason: reasonFor(cause) }),
  });

const bytes = (value: unknown) =>
  value instanceof ArrayBuffer ? Option.some(new Uint8Array(value)) : Option.none<Uint8Array>();

/** The shared key and ciphertext the platform returns, which it types as `ArrayBuffer`s. */
const encapsulation = (value: unknown) =>
  Predicate.hasProperty(value, "sharedKey") && Predicate.hasProperty(value, "ciphertext")
    ? Option.all({ sharedKey: bytes(value.sharedKey), ciphertext: bytes(value.ciphertext) })
    : Option.none<Encapsulation>();

const encapsulate = Effect.fnUntraced(function* (
  subtle: MlKemSubtle,
  encapsulationKey: Uint8Array,
) {
  const key = yield* platform("importKey", () =>
    subtle.importKey("raw-public", encapsulationKey, ALGORITHM, true, ["encapsulateBits"]),
  );
  const result = yield* platform("encapsulateBits", () => subtle.encapsulateBits(ALGORITHM, key));
  return yield* Option.match(encapsulation(result), {
    onNone: () =>
      failed(
        "encapsulate",
        new CryptoError.Unsupported({
          description: `${ALGORITHM} returned no shared key and ciphertext`,
        }),
      ),
    onSome: (value) => Effect.succeed(value),
  });
});

/**
 * ML-KEM-768 encapsulation, which the X25519MLKEM768 group needs (RFC 10024 §4.2).
 *
 * The platform runs it; this package holds no lattice code, and decapsulation belongs to clients.
 */
export class Kem extends Context.Service<
  Kem,
  {
    /**
     * Encapsulates to a peer's encapsulation key, and returns the ciphertext to send.
     *
     * A key the platform refuses fails with `InvalidKey`, which is the peer's fault; a runtime
     * without ML-KEM-768 fails with `Unsupported`.
     */
    readonly encapsulate: (
      encapsulationKey: Uint8Array,
    ) => Effect.Effect<Encapsulation, CryptoError.CryptoError>;
  }
>()("tls/Kem") {}

/**
 * Layer that provides `Kem` on the `WebCrypto` reference.
 *
 * A runtime whose `subtle` lacks ML-KEM-768 fails every encapsulation with `Unsupported`.
 */
export const layerWebCrypto: Layer.Layer<Kem> = Layer.effect(
  Kem,
  Effect.gen(function* () {
    const { subtle } = yield* WebCrypto.WebCrypto;
    const supported = Option.liftPredicate(isMlKemSubtle)(subtle);
    return Kem.of({
      encapsulate: (encapsulationKey) =>
        Option.match(supported, {
          onNone: () =>
            failed(
              "encapsulate",
              new CryptoError.Unsupported({
                description: `This runtime does not provide ${ALGORITHM}`,
              }),
            ),
          onSome: (mlKem) => encapsulate(mlKem, encapsulationKey),
        }),
    });
  }),
);
