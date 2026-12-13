# Releasing

How to publish the Rust crates. Bindings (PyPI, npm, C) get their own sections when they
exist (Phase 7); their naming and version rules are in [ROADMAP.md › MVP](../ROADMAP.md#mvp-afterq-01-after-phase-2-only-when-the-maintainer-asks).

Nothing is published without the maintainer's explicit go-ahead. A published version can
never be deleted or re-used, only yanked.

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

- `afterq::hpke`, which is public only for the known-answer harness and whose module docs
  say it is not covered by any stability promise, and
- anything behind `afterq`'s `test-support` feature (hidden from the docs).

A breaking change to an exempt item still goes in the CHANGELOG, under Changed.

Before a release, answer these from `git diff vLAST..HEAD`:

1. Do the committed golden vectors for every released format still pass, byte for byte
   (`cargo xtask vectors --check`), with no file in `tests/vectors/pqe1/` edited or deleted?
   If a vector had to change, stop: that is a format change and needs a new magic.
2. Does anything under **Breaking** exist? Then the release is a minor bump, never a patch.
3. Is every public item that was removed or changed listed, with its replacement?
4. Do the README and crate docs still describe the format's status correctly
   ("provisional and unstable" until G1b closes)?

## One-time setup

1. Sign in to crates.io with GitHub and verify the account's email address.
2. Create an API token with the scopes `publish-new` and `publish-update`, limited to the
   crate pattern `afterq*`, with an expiry. Run `cargo login` and paste it.
3. After the first release, consider crates.io Trusted Publishing from a GitHub Actions
   workflow, so later releases need no long-lived token, and add a second owner
   (`cargo owner --add`) so the crates can't be orphaned.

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
4. From an up-to-date, clean `main`:

   ```sh
   cargo publish --dry-run -p afterq-core -p afterq-backend-rustcrypto -p afterq -p afterq-cli
   cargo publish           -p afterq-core -p afterq-backend-rustcrypto -p afterq -p afterq-cli
   ```

   Cargo publishes them in dependency order and waits for each to appear in the index. If
   it stops part-way, fix the cause and re-run for the crates not yet published.
5. Tag and push: `git tag -a vX.Y.Z -m "AfterQ X.Y.Z"` and `git push origin vX.Y.Z`. Create a
   GitHub release from the tag (`gh release create vX.Y.Z --notes-file notes.md`). Write the
   notes for someone seeing the project for the first time rather than pasting the CHANGELOG
   section: GitHub renders every line break in release notes, so hard-wrapped CHANGELOG text
   reads badly there. Use one line per paragraph and this outline: a one-line summary; the
   "experimental, unaudited" warning with the format status; install; highlights; what is not
   done yet; help wanted and how to report vulnerabilities; a link to the full CHANGELOG. Link
   to files at the tag (`blob/vX.Y.Z/...`), not `main`. The v0.1.0 release is the model. Notes
   can be edited after publishing (`gh release edit vX.Y.Z --notes-file notes.md`).
6. Verify:
   - docs.rs builds `afterq` (features `rustcrypto` and `std`, from
     `[package.metadata.docs.rs]`).
   - In an empty directory, `cargo install --locked afterq-cli` installs a working `afterq`, and
     `afterq --version` reports X.Y.Z.
   - A new project with `cargo add afterq` builds the README example.

## Hotfix releases

Normally a fix lands on `main` and ships with the next release. When a security fix can't
wait and `main` holds changes that aren't ready to release (or that need a minor bump):

1. Branch from the affected release's tag: `git switch -c hotfix/X.Y.Z+1 vX.Y.Z`.
2. Apply only the fix there (cherry-pick it from `main`, or make it on the branch and then on
   `main`), bump the patch version and the `=` pins, and add a CHANGELOG section.
3. Check, publish and tag as in [Steps](#steps) 2, 4 and 5, from the hotfix branch instead
   of `main`. The compatibility rules apply unchanged: a patch release never breaks a caller.
4. Merge the CHANGELOG entry back to `main` so its history stays complete.

Only the latest minor series gets patch releases while the project is `0.x`
([SECURITY.md › Supported versions](../SECURITY.md#supported-versions)).

## If something goes wrong

- A broken release: `cargo yank --version X.Y.Z <crate>` for each affected crate, then
  publish a fixed patch release. Yanking stops new lockfiles from choosing the version; it
  does not delete it.
- A security problem: follow [SECURITY.md](../SECURITY.md) first.
