import { Layer } from "effect";
import { Digest, KeyAgreement, Mac, SecureRandom, Signature } from "effect/crypto";

/** The cryptography a handshake needs, on the runtime's WebCrypto. */
export const tlsLayer = Layer.mergeAll(
  Digest.layerWebCrypto,
  KeyAgreement.layerWebCrypto,
  Mac.layerWebCrypto,
  Signature.layerWebCrypto,
).pipe(Layer.provideMerge(SecureRandom.layerWebCrypto));
