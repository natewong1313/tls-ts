# Comments

Comments are for people. Write one only when it tells the reader something the code cannot.

## Where a comment goes

Do not write comments inside a block: a function body, a generator, a callback, a branch, or a loop.
A comment there usually means the code is not obvious. Move the code into a function whose name says
what it does. If the reader still needs a reason, put it above that function.

```ts
// Instead of this
const selectShare = (shares: ReadonlyMap<number, Uint8Array>) => {
  // Only a share in our preference order is usable.
  for (const group of NAMED_GROUPS) if (shares.has(group.id)) return group;
};

// Write this
const isPreferred = (group: NamedGroup, shares: ReadonlyMap<number, Uint8Array>) =>
  shares.has(group.id);

const selectShare = (shares: ReadonlyMap<number, Uint8Array>) =>
  NAMED_GROUPS.find((group) => isPreferred(group, shares));
```

Do not delete a reason just to satisfy this rule. A race, an RFC requirement, or a security
constraint must survive the move.

If a doc comment has to explain the steps inside its function, change the code instead of moving the
comment up. A doc comment tells callers what the function promises, not how its body works.

Two comments may stay inside a block, because they must sit next to the line they describe:

- a `// SAFETY:` comment above a type assertion
- a directive such as `// oxlint-disable-next-line`, with the comment that explains it

Tests follow the same rule. Put the scenario in the test name or in the name of a helper.

## JSDoc

Every exported symbol, and every public member of an exported class, has a `/** ... */` comment at
its declaration. State the most important fact the signature cannot show: an invariant, an RFC rule,
a side effect, or a trade-off. A re-export relies on the original declaration.

Skip the comment when the declaration already says everything: a literal union such as `Alert`,
a one-field read such as `TlsReader.readRemaining`, or a one-line generator wrapper such as `hash`.

Use single-line JSDoc for one sentence only. Use multiple lines for anything longer:

```ts
/** Why the handshake failed. */

/**
 * Sends one handshake message.
 *
 * A message that cannot be sent is lost with its packet, like any other.
 */
```

Do not add `**Details**` or `**Gotchas**` headings. Write plain paragraphs, with the most important
one first.

## Wording

- Use plain language. Be brief, but keep every fact the reader needs.
- Call things by their real names: the identifier in the code or the term in the RFC. Do not invent
  a term for one comment, and do not use vague jargon.
- Do not repeat what the argument names, argument types, or return type already say.

Follow George Orwell's rules from
[Politics and the English Language](https://www.orwellfoundation.com/the-orwell-foundation/orwell/essays-and-other-works/politics-and-the-english-language/):

1. Never use a metaphor, simile, or other figure of speech which you are used to seeing in print.
2. Never use a long word where a short one will do.
3. If it is possible to cut a word out, always cut it out.
4. Never use the passive where you can use the active.
5. Never use a foreign phrase, a scientific word, or a jargon word if you can think of an everyday
   English equivalent.
6. Break any of these rules sooner than say anything outright barbarous.

An exact protocol term, such as "key share" or "transcript hash", is a real name, not jargon.

## Enforcement

Two rules in `dev-tooling/oxlint/plugin.ts` check what a linter can see: `tls/no-comments-in-blocks` and
`tls/jsdoc-shape`. Reviewers check the wording.
