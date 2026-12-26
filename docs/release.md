# Cutting a release

`release.yml` publishes `@natewong1313/tls-ts` to npm from a `v*` tag. It authenticates with the
GitHub OIDC token through [trusted publishing](https://docs.npmjs.com/trusted-publishers), so no npm
token is stored in the repository, and npm attaches a provenance attestation to every publish.

The `verify` job runs [verify.yml](../.github/workflows/verify.yml) unchanged: the checks, the suites,
and a packed tarball. The `publish` job downloads that tarball and publishes it without installing a
single dependency, so nothing runs in the job that holds the OIDC token.

## What npm requires

Four things must match, and npm reports all four failures as `ENEEDAUTH`, which only means "npm found
no credential" — never "the registry said no". Check them in this order.

| Setting              | Value                                       |
| -------------------- | ------------------------------------------- |
| Organization or user | `natewong1313`                              |
| Repository           | `tls-ts`                                    |
| Workflow filename    | `release.yml` — the file, not the full path |
| Environment name     | `npm` — the same string as `environment:`   |

The fields are case-sensitive. npm does not validate them when you save the configuration, so a wrong
value only shows up on the next publish.

Two more settings on the same page decide whether the publish is allowed at all:

- **Allowed actions.** A configuration created after 2026-09-03 allows `npm stage publish` by default
  and allows direct `npm publish` only if you select it. This workflow publishes directly, so
  **Allow npm publish** must be ticked.
- **Expiry.** A new configuration must complete one successful publish within two days. After that it
  expires, cannot be edited, and has to be deleted and created again. Create the configuration when
  you are ready to tag, not before.

`package.json` also has to point at the repository npm compares it with. The publish job checks
`repository.url` against `https://github.com/$GITHUB_REPOSITORY` and fails before publishing when they
differ, because npm requires an exact match.

Provenance needs a public repository. This one is public, so the attestation names a source anyone can
open. A private repository would publish without one.

## Cutting a release

1. Land the change on `main` and leave the working tree clean.
2. Add the version section to [CHANGELOG.md](../CHANGELOG.md), above the previous one.
3. Bump and tag: `pnpm version 0.2.0`. This commits the bump to `package.json` and creates `v0.2.0`.
4. Push the commit, then the tag: `git push origin main`, then `git push origin v0.2.0`.

The tag runs the workflow. The publish job stops early, green, when the version is already on the
registry, so re-running a tag that shipped is harmless.

To try the pipeline without publishing, run the _release_ workflow from the Actions tab with
`dry_run` left at `true`. That runs both jobs and skips the publish step.

## Checking the result

```sh
npm view @natewong1313/tls-ts@0.2.0 dist.attestations
```

An empty result means the publish carried no attestation. The npm package page shows a provenance
badge beside the version when it did.

The publish job prints the OIDC claims npm compares against — `repository`, `environment`,
`job_workflow_ref` — before it publishes. When the claims and the npm configuration disagree, the log
shows which side is wrong.

## When the publish fails

`ENEEDAUTH` means npm never exchanged the OIDC token. It looked for a stored token, found none, and
stopped. Read the printed claims first, then compare them with the npm settings.

| Log or symptom                               | Cause                                                                           |
| -------------------------------------------- | ------------------------------------------------------------------------------- |
| `environment: (absent)` in the claims        | The job lost `environment: npm`, so npm compared an empty environment.          |
| Environment in the claims differs from npm's | One of the two was renamed. Rename the other.                                   |
| `job_workflow_ref` names another workflow    | `npm publish` moved into a called workflow. npm validates the caller.           |
| `id-token: write` missing                    | The claims step fails before the publish step, because there is no token.       |
| `403` or "not authorized", not `ENEEDAUTH`   | The configuration does not allow direct `npm publish`. See Allowed actions.     |
| Everything matches, still `ENEEDAUTH`        | The configuration expired. Delete it, create it again, publish within two days. |

Keep `npm publish` in `release.yml`. npm validates the filename of the workflow that calls a reusable
workflow, so moving the publish into `verify.yml` changes the identity it checks.

## Staged publishes

npm 11 stages a publish when the 2FA proof is deferred, and the errors never use the word "staged". A
staged version leaves the package document answering 404 while the version document answers, creates
a `0.0.0-stage` placeholder version, and refuses the real publish with
`409 Cannot publish over previously staged version`. This package carries `0.0.0-stage` from the
staging of 0.1.0.

Trusted publishing does not stage unless the configuration allows only `npm stage publish`. If a
version does end up staged, approve it with `npm stage approve` before publishing anything else.

## Recovering a tag that failed

The tag is not the problem; the configuration is. Fix the npm settings, then re-run the failed
workflow from the Actions tab. The publish step publishes the tarball from that run, and the version
check skips nothing, because nothing reached the registry.

Do not delete the tag and re-tag a different commit: the tag must name the commit that matches the
tarball, and npm records that commit in the attestation.

When the version is wrong rather than the configuration, delete the tag (`git push origin :v0.1.1`)
and cut the correct one from the corrected commit.
