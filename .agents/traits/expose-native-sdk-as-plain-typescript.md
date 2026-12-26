---
name: expose-native-sdk-as-plain-typescript
subject: Native TypeScript SDK public API
requirement: The native TypeScript SDK public API must be usable through plain
  TypeScript values and promises without requiring callers to import Effect,
  provide layers, or run Effect programs.
applicability: Applies to callers of the native TypeScript SDK public API.
purpose: Keep the native calling experience simple while allowing the shared
  core to retain Effect's safety guarantees.
---
Callers should not need to understand or invoke Effect-specific concepts to use the native SDK.