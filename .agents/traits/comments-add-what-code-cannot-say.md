---
name: comments-add-what-code-cannot-say
subject: A code comment or JSDoc block, and what it tells the reader beyond the
  code it describes.
requirement: A comment states something the reader cannot get from the code or
  signature, such as an invariant, a rule from a specification, a side effect, a
  trade-off, or the reason for a choice. It does not repeat what the names,
  argument types, or return type already say, and it does not narrate what the
  code does step by step.
applicability: Tool directives and license headers are exempt. A short JSDoc
  summary sentence is allowed when the rest of the comment adds a fact.
purpose: Readers learn to trust comments when each one carries new information.
  Repeated information costs reading time and goes stale when the code changes.
---

```ts
// Avoid: repeats the signature
/** Takes a connection ID and returns an Option of a Connection. */

// Prefer: adds a fact
/** Returns none for a closed connection, even while its ID is still reserved. */
declare const find: (id: ConnectionId) => Option.Option<Connection>;
```
