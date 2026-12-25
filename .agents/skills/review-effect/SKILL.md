---
name: review-effect
description: >-
  Reviews a change that uses Effect against the installed Effect source and two real codebases built
  on it (executor and shaledb): finds hand-written code Effect already provides, v3 habits that are
  wrong in v4, and mistakes with errors, resources, fibers and services. Use after editing TypeScript
  that imports from effect or @effect/*, including tests, before calling the work done.
---

# Review Effect usage

Check a change against what Effect really provides. Your memory of Effect is mostly v3; this repo runs
v4, where names, modules and some behaviour changed. So look up every claim, including the ones you
feel sure of.

## 1. Scope

Review the files or commits you were given. Otherwise review the uncommitted change: `git status
--short`, `git diff HEAD`, and every untracked file. Read each changed file whole, and the callers of
any signature that changed.

Run `vp run check` and `vp test run <changed suites>` first. Do not report what they already report.
Read the comments near the code and `dev-tooling/agent-docs/code-style.md`: a deviation they explain
is a decision, not a finding, unless its reason is false.

## 2. Where the answers are

| Question                          | Look in                                                                      |
| --------------------------------- | ---------------------------------------------------------------------------- |
| Does this exist, what does it do? | `node_modules/effect/src/`: JSDoc and code, exact version   |
| Which module fits this job?       | the file names there, then `node_modules/effect/ai-docs/` and its `AGENTS.md` |
| What replaced this v3 name?       | `dev-tooling/reference-repos/effect/MIGRATION.md` and `migration/`           |
| What happens in an edge case?     | `dev-tooling/reference-repos/effect/packages/effect/test/`                   |
| How do real projects do this?     | `dev-tooling/reference-repos/executor/{packages,apps}`, `shaledb/packages`   |
| What are shaledb's rules?         | `dev-tooling/reference-repos/shaledb/docs/{coding-standards,errors,testing}.md` |

**The reference repos are gitignored, so a plain `rg`, or any search tool that honours `.gitignore`,
finds nothing there and reports no error.** Use `rg --no-ignore` or `grep -r`. No matches means
nothing until the same command finds a name you know is there, such as `Effect.gen`.

The installed source decides what exists. The clone and both projects may use other versions, so
confirm in the installed source any API you recommend. When sources disagree, follow this repo's
`code-style.md`, then Effect's docs, then executor and shaledb. The projects show how a pattern is
used; that one of them does something is not proof that it is right.

## 3. Look for what Effect already does

List every helper, class, type guard, loop, timer, cache, queue, lock, map of running things and
platform API call the change adds. For each one, write down what it does in a few words, then search
the module names and JSDoc for that behaviour, not for the name the author chose. These are the usual
ones:

| Hand-written                                         | Look at                                               |
| ---------------------------------------------------- | ----------------------------------------------------- |
| Retry, backoff or polling loop                       | `Effect.retry`, `Effect.repeat`, `Schedule`           |
| `Date.now`, `setTimeout`, `Math.random`              | `Clock`, `DateTime`, `Effect.sleep`, `Random`         |
| Array used as a queue, flag that wakes a waiter      | `Queue`, `PubSub`, `Deferred`, `Latch`                |
| Counter or promise chain used as a lock              | `Semaphore`, `PartitionedSemaphore`                   |
| `Map` of fibers, `Map` with reference counts         | `FiberMap`, `FiberSet`, `FiberHandle`, `RcMap`, `LayerMap` |
| Memo or expiry map                                   | `Effect.cached`, `Cache`, `ScopedCache`               |
| `Ref` plus "has it changed" signalling               | `SubscriptionRef`                                     |
| `try`/`finally`, or cleanup the caller must remember | `Effect.acquireRelease`, `Effect.acquireUseRelease`   |
| Type guard, deep equality, byte or text encoding     | `Predicate`, `Schema.is`, `Equal`, `Bytes`, `effect/encoding` |
| WebCrypto, `fetch`, `process.env`                    | `effect/crypto`, `effect/http`, `Config`              |
| Loop of effects collecting into an array             | `Effect.forEach`, `Effect.all`, `Effect.partition`    |

## 4. Check the behaviour

- **Errors.** Each expected failure is typed and handled by tag. Look for a broad `Effect.catch`,
  `mapError`, `ignore`, `option` or `orDie` that hides a failure the caller needs, and for
  `catchCause` that swallows defects or interruption.
- **Resources.** What is acquired is released when the fiber fails or is interrupted at any `yield*`.
  Check that the scope closes when the comment or caller expects it to.
- **Fibers.** Each fork has an owner that outlives it and no longer. `forkDetach` needs a reason, and
  someone must see a forked fiber's failure.
- **Interleaving.** Another fiber can run, or an interrupt arrive, at any `yield*`, even one whose
  effect never suspends: the scheduler preempts a fiber that has used up its operations
  (`MaxOpsBeforeYield` in `Scheduler.ts`). So these are findings although a short test will not show
  them: a read, a `yield*`, then a write based on the read (`Ref.get` then `Ref.set`; use
  `Ref.update` or `Ref.modify`), and an acquire followed by a separate `Effect.addFinalizer`.
- **Bounds.** `Effect.forEach` and `Effect.all` run in sequence unless given `concurrency`. Check that
  either choice is meant, and that queues and retries have limits.
- **Running effects.** `Effect.run*` belongs at the edge of the program. Inside, it loses services,
  tracing and interruption. An Effect that is built but never yielded or returned does nothing.
- **Services.** Dependencies stay in the requirements until the composition root. Look for a layer
  provided inside a library function, and for a service passed as an argument.
- **Shape.** `Effect.fn` or `Effect.fnUntraced` for a function whose body is only `Effect.gen`.
- **Tests.** `it.effect` with `TestClock`, not real time; a test Layer, not a spy.

## 5. Prove each finding

Keep a finding only if you can give all four:

1. The project `file:line`.
2. The Effect, executor or shaledb `file:line` you opened that shows the better way or the broken
   rule. An API needs a line from the installed source.
3. What goes wrong now, or which code disappears. "More idiomatic" alone is not a finding. Claim only
   effects you read in the source or saw happen, and leave out extra ones you assume.
4. The replacement, and why it behaves the same here. Check order, concurrency, interruption, error
   type and requirements. If the behaviour differs on purpose, drop the finding.

Report only how the change uses Effect. File layout, missing comments, unused exports and wider test
coverage belong to other reviews. A bug in the logic that you proved on the way is worth reporting.

Plain TypeScript is fine for pure, synchronous code. Do not ask for an Effect module where a `Map` or
a `for` loop local to one function does the job.

When it is cheap, settle a doubt about runtime behaviour with a small test, then delete it. Label what
you could not settle as a question. Do not pad the list: no findings is a good result.

## 6. Finish

If you made the change, fix what you proved, rerun the checks, and review the fix. If you were only
asked to review, edit nothing. Leave problems that predate the change alone and list them apart.

Report, most serious first:

- **Findings**: the four points above, and whether each is fixed.
- **Already there**: problems outside the change, one line each. Name the problem only, unless you
  checked the replacement as in step 5.
- **Checked and fine**: each helper from step 3 with what you searched for, so a reader can see the
  coverage.
- **Not checked**: anything you skipped or could not run.
