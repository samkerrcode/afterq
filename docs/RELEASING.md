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

## One-time setup

1. Sign in to crates.io with GitHub and verify the account's email address.
2. Create an API token with the scopes `publish-new` and `publish-update`, limited to the
   crate pattern `afterq*`, with an expiry. Run `cargo login` and paste it.
3. After the first release, consider crates.io Trusted Publishing from a GitHub Actions
   workflow, so later releases need no long-lived token, and add a second owner
   (`cargo owner --add`) so the crates can't be orphaned.

## Steps

1. On a branch `release/X.Y.Z`:
   - Set `version` in `[workspace.package]` and the three `=X.Y.Z` pins in
     `[workspace.dependencies]` of the root `Cargo.toml`.
   - Move the `[Unreleased]` notes in `CHANGELOG.md` to `## [X.Y.Z] - <date>` and update the
     links at the bottom.
   - Update the version badge in `README.md`.
2. Check everything locally:

   ```sh
   cargo xtask ci --strict
   cargo package -p afterq-core -p afterq-backend-rustcrypto -p afterq -p afterq-cli
   cargo package --list -p afterq       # repeat per crate: LICENSE-* and README.md present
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
   GitHub release from the tag with the CHANGELOG section as its notes.
6. Verify:
   - docs.rs builds `afterq` (features `rustcrypto` and `std`, from
     `[package.metadata.docs.rs]`).
   - In an empty directory, `cargo install afterq-cli` installs a working `afterq`, and
     `afterq --version` reports X.Y.Z.
   - A new project with `cargo add afterq` builds the README example.

## If something goes wrong

- A broken release: `cargo yank --version X.Y.Z <crate>` for each affected crate, then
  publish a fixed patch release. Yanking stops new lockfiles from choosing the version; it
  does not delete it.
- A security problem: follow [SECURITY.md](../SECURITY.md) first.
