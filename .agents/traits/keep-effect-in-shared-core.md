---
name: keep-effect-in-shared-core
subject: Shared Effect core and native TypeScript SDK dependency graph
requirement: Keep Effect in the shared core. The native TypeScript SDK may
  depend on and install Effect directly or transitively.
applicability: Applies to the shared core, the native TypeScript SDK, and its
  consumer dependencies. Separate Effect integrations and the separate Effect
  SDK may use Effect and expose Effect types and operations; repository-only
  development tools may use Effect.
purpose: Preserve Effect's safety guarantees in one shared implementation
  without requiring a separate implementation for the native SDK.
---
The native TypeScript SDK's public API remains usable without Effect-specific caller setup even though Effect may be present in its dependencies.