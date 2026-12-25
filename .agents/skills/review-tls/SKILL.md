---
name: review-tls
description: >-
  Reviews a change to TLS behaviour against RFC 8446, RFC 9001 and rustls: finds rules that were
  misread, half applied or left out, and tests or comments that state a wrong rule as fact. Use after
  changing what the code accepts, rejects or sends in handshake parsing, extensions, the key schedule,
  certificate authentication, Finished verification or alerts, or after changing a test or comment that
  cites an RFC, before calling the work done.
---

# Review TLS behaviour

Check a change against what the RFCs say. Your memory of TLS is good enough to be wrong with
confidence, and the author's reading is what you are here to test.

**A test, a comment or a citation in this repo is a claim, not evidence.** The same agent often writes
the code, its comment and its test, so one misreading appears three times and passes every check.

## 1. Scope

Review the files or commits you were given. Otherwise review the uncommitted change: `git status
--short`, `git diff HEAD`, and every untracked file. Read each changed file whole, and the callers that
decide what happens to its result.

`dev-tooling/agent-docs/tls-references.md` says where the RFC text and rustls's code for a topic are.
Read it first. **Those files are gitignored: use `rg --no-ignore` or `grep -r`**, because a plain `rg`
finds nothing and reports no error. If they are missing, run `vp run setup-agents`.

## 2. List the rules

Write down every protocol decision the change makes: each value it accepts or refuses, each extension,
length bound, comparison, alert description, secret and message it sends or ignores. Take them from the
code, not from the comments. Include what the change leaves out: read the RFC section for the feature
from start to end and note each MUST, SHOULD and MAY that applies to a server here.

## 3. Check each rule against the text

For each decision, open the RFC section and find the sentence that decides it. Then check:

- **The citation.** Does the cited section exist and say this? Is another section stricter?
- **Notes and pointers.** Read a table's notes and column keys, and every section the text refers to
  for this case. RFC 8446 §4.4.1, for example, is where an unused PSK offer is handled, not §4.2.11.
- **Who and when.** Does the rule bind the sender or the receiver, the client or the server, and in
  which message and handshake state? A rule about what may be sent often comes with another about what
  to do on receiving it.
- **Strength.** A missed MUST is a bug. A missed SHOULD needs a reason. A MAY is a choice.
- **Edges.** Is the limit inclusive? Check the first and last allowed value, zero, an empty vector, the
  largest length a two- or three-byte prefix can hold, and a value that is out of order or repeated.
- **What happens on failure.** Is it an alert, and which description? Is the connection closed, the
  message ignored, or the handshake restarted? A `decode_error` where the RFC asks for
  `illegal_parameter` (or the reverse) is a finding, because QUIC sends it to the peer as
  `0x100 + description` (RFC 9001 §4.8).
- **Order.** Is a check made before the transcript is updated, or after? Is the transcript hashed over
  exactly the messages the RFC names, in the order they were sent?
- **Secrets.** Is each direction, handshake and application secret derived with the RFC's label and
  transcript hash (RFC 8446 §7.1)? Does anything log, copy or retain key material the caller expects to
  be dropped?

## 4. Compare rustls

For each decision that matters, find the same one in rustls and in its tests. Read to the end of the
function, and the caller if the check is not there.

- rustls agrees with the change: record it and move on.
- rustls differs: go back to the RFC text and find out who is right. Do not count votes.
- rustls's tests cover a case this change does not: say which case, and what this code does with it.

rustls may have a policy the RFC leaves open. A different policy is not a finding. If the question
turns on that policy and it is visible to callers, it belongs to `compare-tls` and the user, not here.

## 5. Prove each finding

Keep a finding only if you can give all four:

1. The project `file:line`.
2. The RFC sentence, quoted word for word from the file, with its section. Never quote from memory.
3. The input that shows it: the bytes, message or extension, what this code does with it, and what the
   RFC requires. When it is cheap, run it in a small test, then delete the test.
4. What rustls does, with its `file:line`.

If a test in this repo asserts the wrong behaviour, name it in the finding: the fix has to change it.
A missing rule is a finding when the change adds the thing the rule governs, even if an input the rule
needs does not exist yet: a new alert without its RFC description is a finding. Rules for parts nobody
has started go under "Not built yet". A comment or citation that states a wrong rule is a finding even
when the code is right.

Report only protocol behaviour. Style and Effect have their own reviews. Label what you could not
settle as a question. Do not pad the list: no findings is a good result.

## 6. Finish

If you made the change, fix what you proved: correct the test first and watch it fail, then the code,
then every comment that repeats the mistake. Rerun the checks and review the fix. If you were only
asked to review, edit nothing. Leave problems that predate the change alone and list them apart.

Report, most serious first:

- **Findings**: the four points above, and whether each is fixed.
- **Already there**: problems outside the change, one line each, with the RFC section.
- **Checked and fine**: each rule from step 2, with the section that decides it.
- **Not built yet**: rules that will apply later, one line each.
- **Not checked**: anything you skipped or could not run.
