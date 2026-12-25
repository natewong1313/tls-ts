---
name: state-tag-over-state-value
subject: How code outside a state machine reads which state its actor is in.
requirement: Read the dotted state tag — `taggedState(snapshot)._tag`, or the
  `_tag` of the tagged state a capability exposes — rather than the nested
  `StateValue` object, and never recompute the tag from a state value.
applicability: "Applies to code consuming a snapshot: tests, reporters, routing.
  Code inside the machine config uses `matches(...)` instead."
purpose: The tag is the library's documented, exhaustively typed view of the
  state, so a caller matches on the lifecycle without knowing how states nest,
  and adding a state breaks the caller at compile time instead of leaving a
  string that silently never matches. A hand-rolled traversal can also disagree
  with the library about parallel states, which have no single path.
---
```ts
// instead of actor.getSnapshot().value compared against { open: { connecting: "handshaking" } }
import { taggedState } from "@xstate/effect";
const state = Effect.sync(() => taggedState(actor.getSnapshot()));
const tag = taggedState(snapshot)._tag; // "open.connecting.handshaking"
```

The tag type is the literal union of the machine's states, so `Match.tag` over it is exhaustive.