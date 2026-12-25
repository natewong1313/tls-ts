---
name: comments-in-plain-language
subject: The wording of a code comment or JSDoc block.
requirement: "Comments use plain, brief language and call each thing by its real
  name: the identifier in the code or the established term in the relevant
  specification. They do not use a term invented for that comment, vague jargon,
  or a stock metaphor, and they prefer short words and the active voice. Brevity
  never removes a fact the reader needs."
applicability: Exact technical and protocol terms count as real names, not
  jargon. Break a wording preference when following it would make the comment
  less clear.
purpose: Comments are mainly for people. A reader should understand one on the
  first pass, without decoding a private vocabulary.
---

Based on the rules in George Orwell's [Politics and the English Language](https://www.orwellfoundation.com/the-orwell-foundation/orwell/essays-and-other-works/politics-and-the-english-language/).

```ts
// Avoid
/** Orchestrates the admission seam so stale flows are gracefully reaped. */

// Prefer
/** Closes connections that have received nothing for 30 seconds. */
```
