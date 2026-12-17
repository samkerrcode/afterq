# Releasing

How to publish the Rust crates. Bindings (PyPI, npm, C) get their own sections when they
exist (Phase 7); their naming and version rules are in [ROADMAP.md › MVP](../ROADMAP.md#mvp-afterq-01-after-phase-2-only-when-the-maintainer-asks).

Nothing is published without the maintainer's explicit go-ahead: a maintainer pushes the
tag and approves the publish job. A published version can never be deleted or re-used, only
yanked.

## What is published

Four crates, always together and at one version (`[workspace.package] version`; the internal
dependencies are exact `=` pins), in this order:

1. `afterq-core`
2. `afterq-backend-rustcrypto`
3. `afterq`
4. `afterq-cli`

Every other package (`afterq-kat`, `afterq-examples`, `xtask`) has `publish = false`.

## Compatibility rules

These apply to every release from 0.1.0 on. A **Breaking** entry in the CHANGELOG is a
bullet that starts with `**Breaking:**`, under Changed or Removed. The reasons are in
[ROADMAP.md › Stability promises](../ROADMAP.md#stability-promises-for-embedding).

| Change since the last release | Version bump | CHANGELOG |
|---|---|---|
| Bug fixes, docs, new API that breaks no caller, new registry entries that add no variant to an exhaustive enum | patch (0.1.0 → 0.1.1) | **Added** / **Fixed** |
| Any public API change that can break a caller (a signature, a removed or renamed item, a new required argument, a new variant in an exhaustive public enum such as `Status`, a changed default that refuses what used to work) | minor (0.1 → 0.2) | **Breaking**, with what to do instead |
| A build stops opening a format it used to open (for example `PQE1` after `PQE2` arrives); allowed only once an earlier release could open the old format and write its successor | minor | **Breaking**; the old magic is still recognized and refused with `Unsupported` |
| A change to what any released format's bytes mean | **never**: define a new format with a new magic (`PQE2`, `PQP2`, …) through SPEC.md first | |
| Reusing a wire ID that has appeared in a release | **never** | |

All four crates share one version, so a breaking change in any of them is a minor bump for
all four. "Breaking" includes `afterq-core` and `afterq-backend-rustcrypto`, even though
they are internal. `afterq` re-exports much of `afterq-core` (`Error`, `Status`, `Suite`,
the identifier types, `registry`, `Backend`, the `primitives` and `secret` modules), so a
change to any re-exported `afterq-core` item is a change to `afterq`'s public API and is
judged by the table above.

What the public API covers: every public item of the four crates, including `afterq::format`,
`afterq::armor` and `afterq::registry`, except

- `afterq::hpke`, which is low level and whose module docs say it is not covered by any
  stability promise (whether it stays public in 0.2 is decision R2,
  [#25](https://github.com/samkerrcode/afterq/issues/25)), and
- `afterq`'s `test-support` feature, which has no effect since 0.1.1 and is removed in
  0.2.0 ([#24](https://github.com/samkerrcode/afterq/issues/24)). Its HPKE internals were
  removed in 0.1.1 under this exemption.

A breaking change to an exempt item still goes in the CHANGELOG, under Changed.

Before a release, answer these from `git diff vLAST..HEAD`:

1. Do the committed golden vectors for every released format still pass, byte for byte
   (`cargo xtask vectors --check`), with no file in `tests/vectors/pqe1/` edited or deleted?
   If a vector had to change, stop: that is a format change and needs a new magic.
2. Does anything under **Breaking** exist? Then the release is a minor bump, never a patch.
3. Is every public item that was removed or changed listed, with its replacement?
4. Do the README and crate docs still describe the format's status correctly? Until G1b
   closes, `PQE1` is a released wire format whose cryptographic assurance is provisional: its
   bytes, registry assignments and golden vectors are fixed, but it may be superseded by
   `PQE2`
   ([ROADMAP.md › G1](../ROADMAP.md#phase-1-gate-g1-before-the-first-golden-vector-is-committed)).

## How a release runs

A release is a pushed tag. Pushing `vX.Y.Z` starts the
[release workflow](../.github/workflows/release.yml), which:

1. Runs every CI check on the tagged commit (it calls `ci.yml`).
2. Checks that the tag matches the version of all four crates, that the tagged commit is on
   `main` or a `hotfix/` branch, that `CHANGELOG.md` has a section for the version, and that
   the crates pass `cargo publish --dry-run`.
3. Creates a **draft** GitHub release with an outline of the notes, the install commands and
   the CHANGELOG section in a comment. Nobody else sees a draft.
4. Once the draft exists, waits for a maintainer to approve the `release` environment, then
   publishes the crates
   that are not yet on crates.io, in order. It authenticates with crates.io
   [Trusted Publishing](https://crates.io/docs/trusted-publishing): GitHub vouches for the
   workflow run and crates.io issues a token that expires after the run, so no crates.io API
   token is stored in the repository.

The release carries no binaries: the CLI is installed from crates.io with `cargo install
afterq-cli`, which builds it from the published sources (decision in
[ROADMAP.md › Release automation](../ROADMAP.md#release-automation-after-the-mvp)).

## One-time setup

Do these in this order, so the workflow can never publish without an approval.

1. **The `release` environment** (repository Settings → Environments → New environment,
   named `release`): add the maintainers as **required reviewers** (with one maintainer,
   leave "Prevent self-review" off, or nobody can approve), and under deployment branches and
   tags allow only tags matching `v*`. GitHub creates a missing environment
   without protection the first time a job names it, so create this one first.
2. **A tag ruleset** (Settings → Rules → Rulesets → New tag ruleset): target tags matching
   `v*`, restrict creations, updates and deletions, and allow only the maintainers to bypass.
   Only a maintainer can then start a release, and a pushed tag can't be moved.
3. **Trusted Publishing on crates.io:** for each of the four crates, in its Settings → Trusted
   Publishing, add a GitHub publisher with repository owner `samkerrcode`, repository
   `afterq`, workflow `release.yml` and environment `release`.
4. Add a second crates.io owner (`cargo owner --add`) so the crates can't be orphaned.
5. Once a release has gone through the workflow, revoke the API token used for 0.1.0 by hand.
   Keep the steps in [Publishing by hand](#publishing-by-hand) for when the workflow can't be
   used.

## Steps

1. On a branch `release/X.Y.Z`, after checking the [compatibility rules](#compatibility-rules):
   - Set `version` in `[workspace.package]` and the three `=X.Y.Z` pins in
     `[workspace.dependencies]` of the root `Cargo.toml`.
   - Move the `[Unreleased]` notes in `CHANGELOG.md` to `## [X.Y.Z] - <date>` and update the
     links at the bottom.
   - The README's crates.io and docs.rs badges update themselves; check that the README's
     status text (roadmap line, phase badge) still matches.
2. Check everything locally:

   ```sh
   cargo xtask ci --strict
   cargo package -p afterq-core -p afterq-backend-rustcrypto -p afterq -p afterq-cli
   cargo package --list -p afterq       # repeat per crate: LICENSE-* and README.md present
   for c in afterq-core afterq-backend-rustcrypto afterq afterq-cli; do
     cmp LICENSE-APACHE crates/$c/LICENSE-APACHE && cmp LICENSE-MIT crates/$c/LICENSE-MIT
   done                                 # the crates carry copies, not links: keep them identical
   ```

   `cargo package` builds each crate from its packaged sources, as crates.io will.
3. Open a PR, let CI pass, and merge it to `main`.
4. From an up-to-date, clean `main`, tag the merge commit and push the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag -a vX.Y.Z -m "AfterQ X.Y.Z"
   git push origin vX.Y.Z
   ```

5. Watch the **Release** run in the Actions tab. When CI and the checks pass, it creates the
   draft release and asks for a review of the `release` environment. Approve it (**Review
   deployments**) to publish the crates. Cargo publishes them in dependency order and waits
   for each to appear in the index.
6. Rewrite the draft's notes, then publish the GitHub release, after the crates are on
   crates.io so its install commands work. Write the notes for someone seeing the project
   for the first time rather than pasting the CHANGELOG section: GitHub renders every line
   break in release notes, so hard-wrapped CHANGELOG text reads badly there. Use one line per
   paragraph and this outline (the draft has it): a one-line summary; the "experimental,
   unaudited" warning with the format status; install; highlights; what is not done yet;
   help wanted and how to report vulnerabilities; a link to the full CHANGELOG. Link to files
   at the tag (`blob/vX.Y.Z/...`), not `main`. The v0.1.0 release is the model. Notes can be
   edited after publishing.
7. Verify:
   - docs.rs builds `afterq` (features `rustcrypto` and `std`, from
     `[package.metadata.docs.rs]`).
   - In an empty directory, `cargo install --locked afterq-cli` installs a working `afterq`, and
     `afterq --version` reports X.Y.Z.
   - A new project with `cargo add afterq` builds the README example.

## Publishing by hand

For when the workflow can't be used (GitHub Actions or crates.io Trusted Publishing is
down, or a crate must be published that the workflow doesn't know about):

1. On crates.io, create an API token with the scopes `publish-new` and `publish-update`,
   limited to the crate pattern `afterq*`, with a short expiry. Run `cargo login` and paste
   it.
2. From the tagged commit, with steps 1–3 done:

   ```sh
   cargo publish --dry-run -p afterq-core -p afterq-backend-rustcrypto -p afterq -p afterq-cli
   cargo publish           -p afterq-core -p afterq-backend-rustcrypto -p afterq -p afterq-cli
   ```

   If it stops part-way, fix the cause and re-run for the crates not yet published.
3. Create the GitHub release yourself (`gh release create vX.Y.Z --draft --verify-tag
   --notes-file notes.md`), finish the notes as in step 6 and publish it. Revoke the token.

## Hotfix releases

Normally a fix lands on `main` and ships with the next release. When a security fix can't
wait and `main` holds changes that aren't ready to release (or that need a minor bump):

1. Branch from the affected release's tag: `git switch -c hotfix/X.Y.Z+1 vX.Y.Z`.
2. Apply only the fix there (cherry-pick it from `main`, or make it on the branch and then on
   `main`), bump the patch version and the `=` pins, and add a CHANGELOG section.
3. Check as in [Steps](#steps) 2, push the hotfix branch, then tag its last commit and push
   the tag as in step 4 (from the hotfix branch instead of `main`). The workflow accepts a
   tag on a pushed `hotfix/` branch; finish with steps 5 to 7. The compatibility rules apply
   unchanged: a patch release never breaks a caller.
4. Merge the CHANGELOG entry back to `main` so its history stays complete.

Only the latest minor series gets patch releases while the project is `0.x`
([SECURITY.md › Supported versions](../SECURITY.md#supported-versions)).

## If something goes wrong

- **The workflow fails before publishing** (CI, a check, the dry run): nothing is on
  crates.io yet. Delete the tag and any draft (`gh release delete vX.Y.Z`;
  `git push origin :refs/tags/vX.Y.Z`; `git tag -d vX.Y.Z`; the tag ruleset needs a
  maintainer's bypass), fix the cause through a PR, and tag again.
- **Publishing fails part-way:** the crates already published can't be taken back. Fix the
  cause (often a crates.io outage or the Trusted Publishing setup) and re-run the failed
  jobs: the publish job skips the crates already on crates.io. If the fix needs a code
  change, the version is used up: yank what was published and release the next patch.
- A broken release: `cargo yank --version X.Y.Z <crate>` for each affected crate, then
  publish a fixed patch release. Yanking stops new lockfiles from choosing the version; it
  does not delete it.
- A security problem: follow [SECURITY.md](../SECURITY.md) first.
