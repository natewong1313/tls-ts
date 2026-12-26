import { Effect, Option, Predicate } from "effect";

/** The WebCrypto name of ML-KEM-768 (FIPS 203). */
const ALGORITHM = "ML-KEM-768";

/** The ML-KEM-768 calls a client needs, which the DOM typings do not declare. */
interface MlKemSubtle {
  readonly generateKey: (
    algorithm: { readonly name: string },
    extractable: boolean,
    usages: readonly string[],
  ) => Promise<unknown>;
  readonly exportKey: (format: string, key: unknown) => Promise<unknown>;
  readonly decapsulateBits: (
    algorithm: string,
    key: unknown,
    ciphertext: Uint8Array,
  ) => Promise<unknown>;
}

const isMlKemSubtle = (value: unknown): value is MlKemSubtle =>
  Predicate.hasProperty(value, "generateKey") &&
  Predicate.hasProperty(value, "exportKey") &&
  Predicate.hasProperty(value, "decapsulateBits") &&
  typeof value.generateKey === "function" &&
  typeof value.exportKey === "function" &&
  typeof value.decapsulateBits === "function";

/** The platform's ML-KEM-768 calls, which every hybrid test needs. */
const mlKemSubtle = (): MlKemSubtle =>
  Option.getOrThrow(Option.liftPredicate(isMlKemSubtle)(globalThis.crypto.subtle));

const asBytes = (value: unknown): Uint8Array => {
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  throw new TypeError("Expected an ArrayBuffer from WebCrypto.");
};

interface MlKemPair {
  readonly privateKey: unknown;
  readonly publicKey: unknown;
}

const asPair = (value: unknown): MlKemPair => {
  if (Predicate.hasProperty(value, "privateKey") && Predicate.hasProperty(value, "publicKey")) {
    return { privateKey: value.privateKey, publicKey: value.publicKey };
  }
  throw new TypeError("Expected an ML-KEM-768 key pair.");
};

/** A client's ML-KEM-768 key, which only it can decapsulate to. */
export interface MlKemClient {
  /** The encapsulation key the client offers, which the server encapsulates to. */
  readonly encapsulationKey: Uint8Array;
  /** The secret the server's ciphertext decapsulates to. */
  readonly decapsulate: (ciphertext: Uint8Array) => Effect.Effect<Uint8Array>;
}

/**
 * A fresh ML-KEM-768 key pair, and the decapsulation of a server's ciphertext.
 *
 * It calls WebCrypto directly, so it shares no code with the package's `Kem` service.
 */
export const makeMlKemClient = Effect.fnUntraced(function* () {
  const subtle = mlKemSubtle();
  const pair = asPair(
    yield* Effect.promise(() =>
      subtle.generateKey({ name: ALGORITHM }, true, ["encapsulateBits", "decapsulateBits"]),
    ),
  );
  const encapsulationKey = asBytes(
    yield* Effect.promise(() => subtle.exportKey("raw-public", pair.publicKey)),
  );
  return {
    encapsulationKey,
    decapsulate: (ciphertext) =>
      Effect.map(
        Effect.promise(() => subtle.decapsulateBits(ALGORITHM, pair.privateKey, ciphertext)),
        asBytes,
      ),
  } satisfies MlKemClient;
});
