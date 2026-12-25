---
name: effect-module-over-platform-api
subject: Code in an Effect codebase that calls a platform API, such as
  WebCrypto, for which the installed Effect version ships a module.
requirement: Use the Effect module and match its typed errors by tag or reason,
  instead of calling the platform API and inspecting thrown exceptions with
  `instanceof`.
purpose: Expected failures arrive typed, and unexpected ones stay defects,
  without each call site classifying foreign exceptions.
---

```ts
// instead of crypto.subtle.decrypt and `error instanceof DOMException`
aead.decrypt(key, ciphertext, { nonce, aad }).pipe(
  Effect.catchReason(
    "CryptoError",
    "DecryptionFailed",
    () => Effect.fail(new PacketDropped({ ... })),
    (_, error) => Effect.die(error),
  ),
);
```
