import { Layer } from "effect";
import { Aead, Digest, KeyAgreement, Mac, SecureRandom, Signature } from "effect/crypto";
import * as Kem from "./identity/kem";

/** The cryptography a handshake needs, on the runtime's WebCrypto. */
export const tlsLayer = Layer.mergeAll(
  Aead.layerWebCrypto,
  Digest.layerWebCrypto,
  Kem.layerWebCrypto,
  KeyAgreement.layerWebCrypto,
  Mac.layerWebCrypto,
  Signature.layerWebCrypto,
).pipe(Layer.provideMerge(SecureRandom.layerWebCrypto));

/** The services `tlsLayer` provides, which reading a message needs. */
export type TlsCrypto = Layer.Success<typeof tlsLayer>;
