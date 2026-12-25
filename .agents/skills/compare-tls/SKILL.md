---
name: compare-tls
description: >-
  Compares a TLS 1.3 design choice with what RFC 8446 requires and what rustls does, and asks the user
  to pick when the RFC leaves it open. Use before planning or writing a TLS protocol feature; before
  adding or changing a public name, signature, option or error in this package; when choosing a limit,
  default, cipher suite or what to do with a malformed, unexpected or unsupported message; and when
  asked how rustls or another TLS library does something.
---

# Compare with the RFC and rustls

Find out what the RFC requires and what an established implementation does before tls-ts commits to a
design. The result is one of three verdicts for each question: **required**, **settled** or **split**.
You act on the first two. The user decides a split.

Your memory of TLS and rustls is out of date and blends versions together. Every claim about either
comes from a line you opened in this session.

## 1. Write down the questions

Turn the task into questions that have different possible answers: "What does the server send when the
client offers no usable key share?", not "How should HelloRetryRequest work?". A feature usually holds
two to five. Cover both sides where the task has them:

- **Behaviour**: what goes on the wire, what is rejected with which alert, what is ignored, what ends
  the handshake.
- **API**: what the caller holds, what it is called, how it learns of success and failure, what it can
  configure, and what stays the caller's job.

Then drop the ones already answered. `dev-tooling/agent-docs/tls-decisions.md` holds the user's
earlier choices, and a comment near our code that gives a reason is a decision too.

## 2. Read the RFC

The full text is in `dev-tooling/reference-repos/rfcs/`, as `rfc8446.txt` (TLS 1.3), `rfc9001.txt`
(QUIC's use of TLS), `rfc8448.txt` (test vectors), `rfc7301.txt` (ALPN), `rfc5280.txt` (certificates),
`rfc8017.txt` (RSA-PSS) and `rfc8032.txt` (Ed25519). Note the exact words. MUST makes the answer
**required**, and the implementations then only show how to do it. SHOULD, MAY and silence leave a
question to compare.

Read the section that governs the message *and* the one that governs the extension inside it: RFC 8446
§4.2.8 decides the order of key shares, while §4.2.1 decides what a duplicate extension means.

## 3. Read rustls

rustls is cloned into `dev-tooling/reference-repos/`. **That directory is gitignored, so a plain `rg`,
or any search tool that honours `.gitignore`, finds nothing there and reports no error.** Use
`rg --no-ignore` or `grep -r`. If the directory is missing, run `vp run setup-agents`.

`dev-tooling/agent-docs/tls-references.md` maps each topic to the rustls file and function. Start
there, then:

- Open the function a search hit is in and follow it to the effect. A function called `check` may
  return a decision the caller overrides.
- Read the `#[cfg(test)]` module below it: a test states the case the author cared about.
- Look for the reason: the comment, the test, then the pull request through `gh` when the code is
  silent. An implementation that gives a reason counts for more than one that merely does something.

rustls is one voice, not a quorum. When the RFC leaves a question open and rustls's answer could be
its own policy, add a second implementation to `REFERENCE_REPOSITORIES` in
`dev-tooling/agent-config/setup-agents.mjs` with a fixed commit, add its paths to
`tls-references.md`, and run `vp run setup-agents`. Say which implementations you read, and never
present one library's policy as consensus.

This step is done when each question has what the RFC says with its section, and what rustls does with
the `file:line` that shows it, or a note that rustls does not handle the case.

## 4. Test each answer against tls-ts

A popular answer may rest on something this package does not have. Check it against:

- **The platform.** The cryptography is WebCrypto through `effect/crypto`, because the package runs in
  Node and in a Cloudflare Worker. There is no `node:crypto`, no filesystem, no native module, and no
  TLS record layer. A suite or group WebCrypto cannot provide is not available here.
- **Effect.** Secret material is `Redacted`, failures are typed by tag, and the caller owns the
  connection. Take the semantics, and express them that way rather than copying `Result`, callbacks or
  session objects.
- **The repo.** The package consumes complete handshake messages, returns immutable bytes, and leaves
  CRYPTO reassembly, packet protection, transport parameter validation and retransmission to the
  caller. `docs/progress.md` lists what is deliberately out of scope.

Then give each question its verdict:

- **Required**: the RFC says MUST. Do it.
- **Settled**: one answer fits us best for a reason you can state from the evidence, whether because
  the RFC and rustls agree or because rustls's reason does not apply here. Do it, and report it. An
  exact limit or a private detail that is cheap to change is settled too: pick one and say whose it is.
- **Split**: at least two answers survive, serious implementations stand behind each, and the choice is
  visible to callers or costly to undo. What is left is what tls-ts should feel like, so it is the
  user's.

When you cannot tell settled from split on a public API, call it split. On internals, call it settled.

## 5. Take each split to the user

Ask before writing code that depends on the answer, with the harness's question tool if it has one.
Being asked to plan or build a feature does not answer its splits: only the user naming a choice, or
telling you to choose, does. Keep going on work that does not depend on it. Put related splits in one
round. For each, give:

1. The question in one sentence, and why it matters to someone using tls-ts.
2. Two to four options. For each: a few lines of how calling tls-ts would look, who does it that way,
   and what it costs.
3. Your recommendation, first in the list, with the reason.

Write it for someone who has not read rustls, and do not present a split as a consensus to get it
through. If you cannot reach the user, because you are a subagent or the run is unattended, return the
question in this form as your result and leave that part unbuilt.

Record each answer in `dev-tooling/agent-docs/tls-decisions.md`, in the form given there, so nobody
asks again. If the user gives a preference that reaches beyond this one question, use the `traits`
skill too.

## 6. Report

Before the code, or as the whole answer if you were only asked to compare:

- **A table**: question, what the RFC says with its section, what rustls does with `file:line`, what
  tls-ts does now, verdict.
- **What we will do** for each question, with the reason.
- **Differences on purpose**: where tls-ts leaves the common path. Give the reason in a comment at that
  code too, following `dev-tooling/agent-docs/comments.md`.
- **Not checked**: implementations you skipped, and claims you could not trace to code.

Use the RFC and the implementation to learn behaviour and design, and write our own code. When a change
exists already, run the same steps on it and report where it differs without a reason.
