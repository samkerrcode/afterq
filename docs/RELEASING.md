# Releasing

How to publish the Rust crates and, in [its own section](#the-python-package), the Python
package, which has its own workflow and `py-vX.Y.Z` tags. Those don't match the `vX.Y.Z` tags
that release the crates. The npm and C bindings (Phase 7B) get sections when they exist. The bindings' naming and
version rules are in [ROADMAP.md › MVP](../ROADMAP.md#mvp-afterq-01-after-phase-2-only-when-the-maintainer-asks).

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
bullet that starts with `**Breaking:**`, under Changed or Removed. Write it exactly so: the
release commands refuse near misses such as `**Breaking**:` or `**BREAKING:**` rather than
guess. The reasons are in
[ROADMAP.md › Stability promises](../ROADMAP.md#stability-promises-for-embedding).

| Change since the last release | Version bump | CHANGELOG |
|---|---|---|
| Bug fixes, docs, new API that breaks no caller, new registry entries that add no variant to an exhaustive enum | patch (0.1.0 → 0.1.1) | **Added** / **Fixed** |
| Any public API change that can break a caller (a signature, a removed or renamed item, a new required argument, a new variant in an exhaustive public enum such as `io::Overwrite`, a changed default that refuses what used to work) | minor (0.1 → 0.2) | **Breaking**, with what to do instead |
| A build stops opening a format it used to open (for example `PQE1` after `PQE2` arrives); allowed only once an earlier release could open the old format and write its successor | minor | **Breaking**; the old magic is still recognized and refused with `Unsupported` |
| A change to what any released format's bytes mean | **never**: define a new format with a new magic (`PQE2`, `PQP2`, …) through SPEC.md first | |
| Reusing a wire ID that has appeared in a release | **never** | |

All four crates share one version, so a breaking change is a minor bump for all four.

**What the public API covers** (decision R3,
[#46](https://github.com/samkerrcode/afterq/issues/46)): what `afterq` exports, in the two public
categories of [DESIGN.md › Public API surface](DESIGN.md#public-api-surface), plus `afterq-cli`'s
commands and options. Nothing `afterq` exports is exempt.

- `afterq` exports many `afterq-core` items: `Error`, `Status`, `Suite`, `SecretVec`, the
  identifier types, `BackendInfo` and its field types, and the whole `registry` module. A change
  to one of them, or to its public methods and fields, is a change to `afterq`'s public API and is
  judged by the table above.
- Items reached only through `afterq-core` or `afterq-backend-rustcrypto` are internal. Changing
  them is not breaking and needs no CHANGELOG entry.

**0.2.0 is the transition.** In 0.1.x every public item of the four crates counted, except
`afterq::hpke` and a feature for tests, which were exempt. 0.2.0 is still judged by that wider
rule, and marks every removal `**Breaking:**`, including the two exempt items, because callers may
have to act. A 0.1.x hotfix follows the rules in its own branch's copy of this file.

Before a release, answer these from `git diff vLAST..HEAD`:

1. Do the committed golden vectors for every released format still pass, byte for byte
   (`cargo xtask vectors --check`), with every released key, key-record reject and vector
   still present and unchanged? The generator may add entries. If a released entry had to
   change, stop: that is a format change and needs a new magic.
2. Does anything under **Breaking** exist? Then the release is a minor bump, never a patch.
3. Is every public item that was removed or changed listed, with its replacement?
4. Do the README and crate docs still describe the format's status correctly? Until G1b
   closes, `PQE1` is a released wire format whose cryptographic assurance is provisional: its
   bytes, registry assignments and golden vectors are fixed, but it may be superseded by
   `PQE2`
   ([ROADMAP.md › G1](../ROADMAP.md#phase-1-gate-g1-before-the-first-golden-vector-is-committed)).

### Compatibility checks in CI

Decision R4 (2026-12-28), built in
[#45](https://github.com/samkerrcode/afterq/issues/45): the `compat` job of
[ci.yml](../.github/workflows/ci.yml) runs both checks, and `CI result` requires it. These
checks don't see changed behavior or defaults, or changes to the CLI, so the review of the
diff stays.

**Released artifacts** (`cargo xtask artifacts --tags`). Std-only code that does not use the
generator compares each released entry of `tests/vectors/pqe1/vectors.json` with a committed
baseline, [`compat/released-artifacts.txt`](../compat/released-artifacts.txt).

- An entry is identified by format, collection (`keys`, `key_rejects` or `vectors`) and
  `name`. A duplicate name fails.
- The SHA-256 covers the entry's exact bytes in the file, from its opening to its closing
  brace, without the comma that follows. Reformatting a released entry therefore fails.
- A changed or missing entry fails. A new entry is allowed, and joins the baseline when the
  release that first ships it is prepared (`release prepare` adds it, `release check` requires
  it). Baseline records are only ever added.
- **The baseline is checked against the release tags.** CI reads the vector file at each
  released tag and requires the baseline to match it: the same entries and hashes, each
  recorded for the lowest version that has it. Changing an entry and its hash in one PR
  therefore still fails. The tag ruleset keeps a tag from being moved. `cargo test` checks the
  baseline alone, so it works without tags.
- Outside the entries, `format` must stay `PQE1`. The descriptive fields (`spec`, `status`,
  `status_note`, `source`, `fields`) may be corrected. Any other new field fails until the
  check knows whether it holds entries.
- The first baseline is 0.1.0. The file is the same in 0.1.1.

**What was released** comes from the release tags, for both checks. CHANGELOG.md is part of the
change being checked, so a section that went missing from it would otherwise move the comparison
to an older release. It must have a section for every tag up to the workspace version, and for
every tag that the checked commit contains. Any other tag belongs to another line (`main`'s next
minor seen from a hotfix branch, or a hotfix that is not back on `main` yet) and is not required.
Every section except the newest must have a tag.

**Public API** (`cargo xtask api`). `cargo-semver-checks`, at a pinned version and in CI only,
runs three times:

| Crate | Features | Protects |
|---|---|---|
| `afterq` | `--default-features` | The default `no_std` API |
| `afterq` | `--default-features --features std` | The API with `afterq::io` |
| `afterq-core` | `--default-features` (`alloc`) | The items `afterq` re-exports |

A trial of 0.52.0 on this repository (2026-12-28) showed why each part is needed:

- Left to itself, the tool turns on nearly every feature, and `afterq` does not build with
  more than one backend.
- A function that became `std`-only passed the `std` run and failed the default one.
- A variant added to `Status` in `afterq-core` passed the `afterq` run and failed the
  `afterq-core` one.
- `--release-type major` skips every check, so it can't be used to let intended breaks
  through. The tool always runs as for a patch.

**What it does not see.** Three kinds of break passed all three runs on this repository
(0.52.0, 2026-12-28):

- `afterq` no longer re-exports an item that `afterq-core` still has (`Backend`, `SharedSecret`,
  and in a trial `SecretVec`).
- A constant changes its type (`Suite::ALL`, from an array to a slice).
- A function changes the type of a parameter (in a trial, `seal_detached`).

[`crates/afterq/tests/public_api.rs`](../crates/afterq/tests/public_api.rs) covers part of this.
It uses `afterq` as another crate does: it names every item re-exported at the crate root, fixes
the types of the main constants and functions, and fails to compile if the backend interface, the
primitives or HPKE are exported again. It does not cover every signature, so the review of the
diff has to. If that file must change to compile, the change is a breaking one: it needs a
**Breaking** entry, and there is no finding to record in `compat/api-findings.json`.

**Every finding fails until it is listed.** A committed list,
[`compat/api-findings.json`](../compat/api-findings.json), holds two kinds of record, each for
one exact finding: the baseline release, the release it is for, the crate, the configurations it
affects (`default`, `std`), the item and the lint. If the finding later affects other
configurations, for example because a function that became `std`-only is then removed, the record
no longer matches and the change is reviewed again. The check prints the record to add for each
finding that has none.

- An **accepted break** (`breaking`) also names its **Breaking** entry in the CHANGELOG, by
  quoting part of it. The quote must match exactly one entry, though one entry may explain many
  findings, and the release must be one that may break callers.
- An **internal change** (`internal`) is a finding in `afterq-core` on something `afterq` does
  not export ([DESIGN.md › Public API surface](DESIGN.md#public-api-surface)), with the reason.
  A person makes that call; the check does not guess. It is refused for releases up to 0.2.0,
  where every `afterq-core` item still counts as public (see above).

The findings include a new `#[deprecated]` or `#[must_use]`. Cargo's semver rules don't call these
breaking, but the new warnings fail the build of a caller who denies warnings. It is AfterQ's own,
deliberately conservative policy that they need a record too, and so wait for a release that may
break callers.

A record for the current baseline that matches no finding fails as stale. Records for older
baselines have no effect, so nothing has to be cleared at release time.

**Which release is the baseline.** The workspace version `V` decides:

| Situation | Baseline |
|---|---|
| Tag `vV` exists and is not the commit being checked: a normal PR, `main`, or work on a hotfix branch | `vV` |
| `vV` does not exist yet, or is the commit being checked: a release PR, or the tag run | The release before `V` |

A release is thus never compared with itself. The CI job checks out the full history with every
tag, so a tag it doesn't find does not exist. CHANGELOG.md is an input to both checks, so a pull
request that changes only that file runs CI in full, unlike other documentation.

## How a release runs

A release is a pushed tag. Pushing `vX.Y.Z` starts the
[release workflow](../.github/workflows/release.yml), which:

1. Runs every CI check on the tagged commit (it calls `ci.yml`).
2. Checks that the tagged commit is on `main` or a `hotfix/` branch, then runs the
   [release preflight](#the-release-preflight) for the tag's version: the same check CI ran
   on the release PR.
3. Creates a **draft** GitHub release with an outline of the notes, the install commands and
   the CHANGELOG section in a comment. Nobody else sees a draft.
4. Once the draft exists, waits for a maintainer to approve the `crates.io` environment,
   then publishes the crates that are not yet on crates.io, in order. It looks each crate up in
   the crates.io index first: the version is there (skipped), the index answers without it
   (published), or the lookup fails, which is retried a few times and then stops the job. A
   failed lookup is never taken for "not yet published". It authenticates with crates.io
   [Trusted Publishing](https://crates.io/docs/trusted-publishing): GitHub vouches for the
   workflow run and crates.io issues a token that expires after the run, so no crates.io API
   token is stored in the repository.

Each job writes a short summary to the run's page: the tag and commit, the preflight, the
draft, which crates were published or skipped, and what is left to do by hand.

The release carries no binaries: the CLI is installed from crates.io with `cargo install
afterq-cli`, which builds it from the published sources (decision in
[ROADMAP.md › Release automation](../ROADMAP.md#release-automation-after-the-mvp)).

### Which commit a package was built from

The release tag is the record: version X.Y.Z of every crate is built from the commit that `vX.Y.Z`
points to. A tag ruleset protects it from being moved or deleted ([One-time
setup](#one-time-setup), step 2), and the release workflow publishes from a fresh checkout of it.

The packages themselves don't name their commit. Cargo normally writes it to
`.cargo_vcs_info.json`, but it can't open this repository, which uses Git's SHA-256 object format
([rust-lang/cargo#14942](https://github.com/rust-lang/cargo/issues/14942)). For the same reason
Cargo does not refuse uncommitted changes here, and it packages files that `.gitignore` names,
without a warning. The [release preflight](#the-release-preflight) makes up for both: it refuses
them, and compares every packaged file with the commit. Keep those checks when Cargo supports the
format: they don't depend on it.

To check a published package, compare its files with the tag. Only `Cargo.toml` and `Cargo.lock`
are written by Cargo, and `.cargo_vcs_info.json` once Cargo supports the format; the crate's own
manifest is in the package as `Cargo.toml.orig`.

## One-time setup

Do these in this order, so the workflow can never publish without an approval.

1. **The `crates.io` environment** (repository Settings → Environments → New environment,
   named `crates.io`): add the maintainers as **required reviewers** (with one maintainer,
   leave "Prevent self-review" off, or nobody can approve), turn off "Allow administrators to
   bypass configured protection rules", so that an administrator can't skip the approval
   either, and under deployment branches and tags allow only tags matching `v*`. GitHub
   creates a missing environment without protection the first time a job names it, so create
   this one first.
2. **A tag ruleset** (Settings → Rules → Rulesets → New tag ruleset): target tags matching
   `v*`, restrict creations, updates and deletions, and allow only the maintainers to bypass.
   Only a maintainer can then start a release, and a pushed tag can't be moved.
3. **Trusted Publishing on crates.io:** for each of the four crates, in its Settings → Trusted
   Publishing, add a GitHub publisher with repository owner `samkerrcode`, repository
   `afterq`, workflow `release.yml` and environment `crates.io`.
4. Add a second crates.io owner (`cargo owner --add`) so the crates can't be orphaned.
5. Once a release has gone through the workflow, revoke the API token used for 0.1.0 by hand.
   Keep the steps in [Publishing by hand](#publishing-by-hand) for when the workflow can't be
   used.

## Steps

Version selection, the compatibility review, the tag, the approval and publishing the
GitHub release stay with the maintainer. The commands below prepare and check; none of them
commits, pushes, tags or publishes.

1. **Finish the milestone.** Merge the remaining changes for the release, then check them
   against the [compatibility rules](#compatibility-rules) (`git diff vLAST..HEAD`) and
   choose the version. Look through the
   [watch list](STANDARDS.md#watch-list-and-triggers) in STANDARDS.md for triggers that are
   due, and record what was checked.
2. **Prepare** on a branch `release/X.Y.Z`, from an up-to-date `main` with no uncommitted
   changes:

   ```sh
   git switch main && git pull --ff-only && git fetch --tags && git switch -c release/X.Y.Z
   cargo --locked xtask release prepare X.Y.Z --dry-run   # validates and reports; writes nothing
   cargo --locked xtask release prepare X.Y.Z             # --date YYYY-MM-DD sets the date (default: today, UTC)
   git diff
   ```

   Run xtask through `cargo --locked`: a plain `cargo xtask` lets cargo refresh a stale
   `Cargo.lock` while it builds xtask, before `prepare` (even `--dry-run`) or `check` runs.
   `git fetch --tags` matters because `prepare` checks the tag against local tags only.

   `prepare` changes only the release metadata:

   - `Cargo.toml`: `version` in `[workspace.package]` and the `=X.Y.Z` pins of the internal
     crates in `[workspace.dependencies]`. Other pins (such as `x-wing`'s) are untouched.
   - `Cargo.lock`: the workspace packages' versions, through `cargo update --workspace`.
     `prepare` computes the expected lockfile first (the input with only those version lines
     changed) and afterwards requires cargo's result to match it byte for byte, so no
     dependency or other entry can change unnoticed.
   - `CHANGELOG.md`: the `[Unreleased]` notes move, verbatim, under `## [X.Y.Z] - <date>`;
     `[Unreleased]` stays, empty; the links at the bottom compare `vX.Y.Z...HEAD` and
     `vLAST...vX.Y.Z`. It never writes or rewrites notes.
   - `README.md`: the demo download (`archive/refs/tags/vX.Y.Z.tar.gz`, `cd afterq-X.Y.Z`).
     Historical mentions of earlier versions stay.
   - `compat/released-artifacts.txt`: a record for each golden vector entry that X.Y.Z ships
     first. It refuses if a released entry changed.

   It refuses, before writing anything: a version that is not the next patch, minor or major
   version after the last release (so a duplicate, an older version or a typo), a tag that
   exists already, a patch release whose notes declare a `**Breaking:**` change, a near-miss
   spelling of one, empty `[Unreleased]` notes, a `Cargo.lock` that is not at the current
   version, uncommitted changes to those five files, and any layout of them it doesn't
   expect. Only `cargo update --workspace` runs after the writes; if it fails, or its
   `Cargo.lock` differs from the expected one, all five files are restored. It enforces
   *declared* breaking changes only; the compatibility review in step 1 is still needed.

   `prepare` transforms; `release check` validates. Running `prepare` again on a prepared
   tree changes nothing and says so, but that is not a check of the release. If notes land
   under `[Unreleased]` after preparing, `prepare` stops and says to move them into
   `[X.Y.Z]` or tag a commit from before they landed.

   By hand: update the README's release status, the Status column of the release table
   under Roadmap (the new version becomes "Current release", the one before it "Released"),
   and check that the status line above that table still matches.
   ROADMAP.md is updated by hand too, and only for what has actually happened.
3. **Commit** only the release files, then **check** locally:

   ```sh
   git add Cargo.toml Cargo.lock CHANGELOG.md README.md compat/released-artifacts.txt
   git commit -m "chore(release): prepare X.Y.Z"
   cargo xtask ci --strict
   cargo --locked xtask release check X.Y.Z
   ```

   `release check` is described [below](#the-release-preflight). It refuses uncommitted and
   untracked files, so commit first, ROADMAP.md included if you changed it. If it finds a
   problem, fix it, commit and run it again.
4. **Open the release PR:** `git push -u origin release/X.Y.Z`.

   Title it `chore(release): prepare X.Y.Z`. On a pull request from a `release/X.Y.Z` branch,
   CI also runs the release preflight (the `release preflight` job), and `CI result`
   requires it to pass. Merge the PR: `main` is then ready to tag, with no further edits. If
   anything else lands on `main` before the tag, re-check the commit you will tag; a change
   with notes under `[Unreleased]` makes the preflight on the tag fail, because those notes
   would ship in X.Y.Z without being in its section.
5. **Tag** the merge commit from an up-to-date `main` with no uncommitted changes, and push
   the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag -a vX.Y.Z -m "AfterQ X.Y.Z"
   git push origin vX.Y.Z
   ```

6. Watch the **Release** run in the Actions tab. When CI and the checks pass, it creates the
   draft release and asks for a review of the `crates.io` environment. Inspect the commit and
   the draft, then approve it (**Review deployments**) to publish the crates. Cargo
   publishes them in dependency order and waits for each to appear in the index. The tag is
   a real publication, not a test.
7. Rewrite the draft's notes, then publish the GitHub release, after the crates are on
   crates.io so its install commands work. Write the notes for someone seeing the project
   for the first time rather than pasting the CHANGELOG section: GitHub renders every line
   break in release notes, so hard-wrapped CHANGELOG text reads badly there. Use one line per
   paragraph and this outline (the draft has it): a one-line summary; the "experimental,
   unaudited" warning with the format status; install; highlights; what is not done yet;
   help wanted and how to report vulnerabilities; a link to the full CHANGELOG. Link to files
   at the tag (`blob/vX.Y.Z/...`), not `main`. The v0.1.0 release is the model. Notes can be
   edited after publishing.
8. Verify:
   - All four crates are on crates.io at X.Y.Z.
   - docs.rs builds `afterq` (features `rustcrypto` and `std`, from
     `[package.metadata.docs.rs]`).
   - In an empty directory, `cargo install --locked afterq-cli@X.Y.Z` installs a working
     `afterq`, and `afterq --version` reports X.Y.Z.
   - A new project with `cargo add afterq@X.Y.Z` builds the README example.
9. **Only after the first release through the `crates.io` environment**
   ([#96](https://github.com/samkerrcode/afterq/issues/96)): once the workflow has published all
   four crates, remove the Trusted Publisher that names the environment `release` from each
   crate, then delete that environment in the repository settings. Tick the item in ROADMAP.md,
   delete this step and close #96.

## The release preflight

`cargo --locked xtask release check X.Y.Z` runs locally (step 3), on the release PR and on
the tag. It reads; it changes nothing outside `target/`. It checks that:

- everything is committed: no file is changed or untracked, anywhere in the repository. If git is
  missing or fails, so does the check;
- the workspace version is X.Y.Z, exactly the four crates above are publishable, each is at
  X.Y.Z, and each internal dependency is pinned to `=X.Y.Z` and published before the crate
  that uses it; the release workflow's `CRATES` lists the same crates in the same order;
- `Cargo.lock` has every workspace package at X.Y.Z. `--locked` makes cargo refuse to
  refresh a stale lockfile while building xtask, before the check could see it;
- each published crate's license files are identical to the repository's;
- `CHANGELOG.md` has exactly one `[X.Y.Z]` section, the newest, with a valid date no earlier
  than the previous release's and with notes; `[Unreleased]` is empty; X.Y.Z is the next
  patch, minor or major version after the previous release; a patch release declares no
  `**Breaking:**` change; and the `[Unreleased]` and `[X.Y.Z]` comparison links are right;
- the README's demo download names X.Y.Z;
- no released golden vector entry changed, and every entry is recorded in
  `compat/released-artifacts.txt`;
- the four crates pass a locked `cargo publish --dry-run`, which packages each crate and
  builds it from its packaged sources as crates.io will; the packaged README and license
  files are then compared with the repository's;
- every packaged file is byte for byte the commit's, except those that Cargo writes: `Cargo.toml`,
  `Cargo.lock` and, once it supports this repository's format, `.cargo_vcs_info.json`. This finds
  ignored files too, which Cargo packages here ([why](#which-commit-a-package-was-built-from)).

It does not replace the compatibility review, and it cannot tell whether the tag will be on
`main`: the release workflow checks that separately.

## Publishing by hand

For when the workflow can't be used (GitHub Actions or crates.io Trusted Publishing is
down, or a crate must be published that the workflow doesn't know about):

1. On crates.io, create an API token with the scopes `publish-new` and `publish-update`,
   limited to the crate pattern `afterq*`, with a short expiry. Run `cargo login` and paste
   it.
2. With steps 1–5 done, publish from a fresh clone of the tag, never from your working folder:
   Cargo would not warn about uncommitted or ignored files there
   ([why](#which-commit-a-package-was-built-from)).

   ```sh
   git clone --branch vX.Y.Z https://github.com/samkerrcode/afterq afterq-X.Y.Z && cd afterq-X.Y.Z
   cargo --locked xtask release check X.Y.Z   # includes the publish dry run
   cargo publish --locked -p afterq-core -p afterq-backend-rustcrypto -p afterq -p afterq-cli
   ```

   If it stops part-way, fix the cause and re-run for the crates not yet published.
3. Create the GitHub release yourself (`gh release create vX.Y.Z --draft --verify-tag
   --notes-file notes.md`), finish the notes as in step 7 and publish it. Revoke the token.

## Hotfix releases

Normally a fix lands on `main` and ships with the next release. When a security fix can't
wait and `main` holds changes that aren't ready to release (or that need a minor bump):

1. Branch from the affected release's tag: `git switch -c hotfix/X.Y.Z+1 vX.Y.Z`.
2. Apply only the fix there (cherry-pick it from `main`, or make it on the branch and then on
   `main`) with its notes under `[Unreleased]`, then run
   `cargo --locked xtask release prepare X.Y.Z+1` on the branch.

   A tag runs the release workflow of its own commit. Up to `v0.2.0` that workflow names the
   publishing environment `release`, which `crates.io` replaces, so on a branch from one of those
   tags also change the `publish` job in `.github/workflows/release.yml` to
   `environment: crates.io`. Otherwise crates.io refuses the token once the old Trusted
   Publishers are gone ([#96](https://github.com/samkerrcode/afterq/issues/96)).
3. Commit and check as in [Steps](#steps) 3. CI runs the release preflight only on `release/` PRs, so
   run `cargo --locked xtask release check X.Y.Z+1` yourself; the tag run repeats it. Push
   the hotfix branch, then tag its last commit and push the tag as in step 5 (from the
   hotfix branch instead of `main`). The workflow accepts a tag on a pushed `hotfix/`
   branch; finish with steps 6 to 8. The compatibility rules apply unchanged: a patch
   release never breaks a caller.
4. Bring the release back to `main` through a PR, so that `main` records X.Y.Z+1 as the
   last release. Merging only the CHANGELOG entry is not enough: `prepare` requires the
   workspace version, the newest CHANGELOG section and the README's demo download to agree,
   and refuses otherwise. On a branch from `main`, `git merge hotfix/X.Y.Z+1` and resolve
   conflicts so that:
   - `Cargo.toml` has the hotfix's version and `=` pins, and `Cargo.lock` has `main`'s
     dependencies with the workspace packages at X.Y.Z+1 (take `main`'s `Cargo.lock`, then
     `cargo update --workspace`);
   - `README.md`'s demo download names X.Y.Z+1;
   - `compat/released-artifacts.txt` has the hotfix's records, if it added any;
   - `CHANGELOG.md` has the `[X.Y.Z+1]` section and its link under `main`'s `[Unreleased]`,
     whose notes stay, minus the fix's own note if the fix also landed on `main`.

   The hotfix is now the baseline of the [public API check](#compatibility-checks-in-ci), so the
   records in `compat/api-findings.json` for the release before it no longer accept anything.
   Run `cargo xtask api`, review each finding against X.Y.Z+1, and add a record for each one that
   still applies. Leave the old records as they are. Until the hotfix is back on `main`, CI
   fails the release PR for `main`'s next release.

   Then `cargo test -p xtask` passes, and `cargo --locked xtask release prepare <next>
   --dry-run` accepts the next version.

Only the latest minor series gets patch releases while the project is `0.x`
([SECURITY.md › Supported versions](../SECURITY.md#supported-versions)).

## If something goes wrong

- **The workflow fails before publishing** (CI, a check, the dry run): nothing is on
  crates.io yet. Delete the tag and any draft (`gh release delete vX.Y.Z`;
  `git push origin :refs/tags/vX.Y.Z`; `git tag -d vX.Y.Z`; the tag ruleset needs a
  maintainer's bypass), fix the cause through a PR, and tag again.
- **The publish job can't read the crates.io index** (the summary says "lookup failed"):
  nothing was published by that run. Re-run the failed jobs once the index is reachable. If
  the index answers 404 for a whole crate, investigate before anything else: every crate
  has existed since 0.1.0. A crate's first version is published by hand, since crates.io
  Trusted Publishing is configured per existing crate.
- **The publish job gets no crates.io token** (the summary says "No crates.io token"):
  nothing was published. Check each crate's Trusted Publishing configuration
  ([One-time setup](#one-time-setup), step 3: repository, `release.yml`, environment
  `crates.io`) and re-run the failed jobs.
- **Publishing fails part-way:** the crates already published can't be taken back. Fix the
  cause (often a crates.io outage or the Trusted Publishing setup) and re-run the failed
  jobs: the publish job skips the crates already on crates.io. If the fix needs a code
  change, the version is used up: yank what was published and release the next patch.
- A broken release: `cargo yank --version X.Y.Z <crate>` for each affected crate, then
  publish a fixed patch release. Yanking stops new lockfiles from choosing the version; it
  does not delete it.
- A security problem: follow [SECURITY.md](../SECURITY.md) first.

## Updating the GitHub Actions

Every action in `.github/workflows/` is pinned to a commit, with its version in a comment.
[Dependabot](../.github/dependabot.yml) looks for new versions once a month, skips those less than
a week old, and puts the updates in one pull request. Nothing merges by itself.

Review an update to an action that `release.yml` or `release-python.yml` uses, directly or through
a workflow they call, like any other change to publishing:

1. **Read the action's changes, not only its version or release notes:** the pull request links
   them, or open `https://github.com/OWNER/ACTION/compare/OLD_COMMIT...NEW_COMMIT`. For an action
   that runs bundled code (`dist/`), check that its source changes explain the change to the bundle.
2. **Check that the pin is the commit of the version in the comment:**
   `gh api repos/OWNER/ACTION/commits/vX.Y.Z --jq .sha` prints that commit.
3. **Look for changes in the permissions, inputs or network access it needs.**

Passing CI is not enough for `rust-lang/crates-io-auth-action` and
`pypa/gh-action-pypi-publish`: they run only when a release is published, so no pull request tests
them. They also handle the credentials that publish the packages. If a change is unclear, leave
that action at its old version.

## The Python package

`afterq` on PyPI is built from `crates/afterq-py` (D7.2-Py). It has its own version, changelog
(`crates/afterq-py/CHANGELOG.md`), tags (`py-vX.Y.Z`) and workflow
([`release-python.yml`](../.github/workflows/release-python.yml)). It wraps an `afterq` that is
already on crates.io, so the Rust release always comes first. Its minor version is that of the Rust
library inside; patch versions are independent.

### When a Rust release needs a Python release

A wheel contains its Rust code, and its users can't update that code themselves.

- **A new Rust minor:** a new Python minor, when the maintainer decides to follow.
- **A Rust patch, or a new version of a dependency, that fixes a security or correctness bug the
  package is exposed to:** a Python patch release, soon after.
- **Any other Rust patch:** none needed.

The [advisory workflow](../.github/workflows/advisories.yml) checks the lockfile of the newest
`py-v*` tag and of `main` every week. When it fails, decide whether the package is exposed.

### One-time setup of the Python release

A maintainer does this by hand, in this order, so that the workflow can never publish without an
approval.

1. Look at `https://pypi.org/project/afterq/`: it must not exist. If the name is taken, D7.2-Py
   needs another one.
2. **The `pypi` environment** (repository Settings → Environments → New environment, named `pypi`):
   the maintainers as **required reviewers** ("Prevent self-review" stays off while there is only
   one), "Allow administrators to bypass configured protection rules" off, and under deployment
   branches and tags only tags matching `py-v*`.
3. **A tag ruleset** (Settings → Rules → Rulesets → New tag ruleset) for tags matching `py-v*`, with
   the same rules and bypass as the one for `v*`.
4. **The Trusted Publisher on PyPI.** The project doesn't exist before its first release, so add a
   *pending* publisher: PyPI account → Publishing → Add a new pending publisher → GitHub.

   | Field | Value |
   |---|---|
   | PyPI project name | `afterq` |
   | Owner | `samkerrcode` |
   | Repository name | `afterq` |
   | Workflow name | `release-python.yml` |
   | Environment name | `pypi` |

   A pending publisher does **not** reserve the name. The first release creates the project and
   turns this into its ordinary publisher.
5. After the first release, add a second owner to the PyPI project, so that it can't be orphaned.

No API token is needed or stored at any point.

### Steps of a Python release

1. On a branch `release/py-X.Y.Z` from `main`:
   - `crates/afterq-py/Cargo.toml`: the version and, to wrap another Rust release, the `=` pin on
     `afterq`. Then `cargo update --manifest-path crates/afterq-py/Cargo.toml --workspace`, and
     `python3 crates/afterq-py/tools/third_party_licenses.py` if dependencies changed.
   - `crates/afterq-py/CHANGELOG.md`: put `## [X.Y.Z] - YYYY-MM-DD` between `## [Unreleased]` and
     its notes.
   - The status in `README.md`.
   - For the first release only: remove the "none yet" in `SECURITY.md` and the build from the clone
     in `docs/demos/phase-7a.md`.
2. `python3 crates/afterq-py/tools/release_check.py X.Y.Z` and `cargo xtask python`. Open the PR.
   From the branch's name, CI knows to check the release's metadata, and it builds and tests every
   file.
3. Merge it, then tag the merged commit on `main` and push the tag: `git tag -a py-vX.Y.Z -m
   "Python afterq X.Y.Z"`, `git push origin py-vX.Y.Z`.
4. The workflow checks that the tag is on `main` or a `hotfix/` branch, and builds and tests every
   file again. The job "files to publish" checks the metadata and the contents of each file, and the
   run's summary page lists them with their SHA-256. Then the workflow creates a **draft** GitHub
   release, as for the crates. Look at the list and the draft, then approve the `pypi`
   environment. The publish job runs no code from the repository: it compares the files with those
   checksums and uploads them, each with a provenance attestation.
5. In a new environment, `pip install afterq==X.Y.Z`, then run the
   [notebook](demos/phase-7a.md). Look at the project page: the warning comes first, the links
   work, and each file shows its provenance.
6. Only then, rewrite the draft's notes as for the crates ([Steps](#steps), step 7). Say which Rust
   release the package wraps, and link to files at `blob/py-vX.Y.Z/...`. The py-v0.2.0 release is
   the model. Then publish it:

   ```sh
   gh release edit py-vX.Y.Z --draft=false --latest=false
   ```

   On the web page, clear **Set as the latest release** instead: "Latest" stays with the Rust
   release. Immutable releases are enabled in this repository, so publishing locks the tag for good,
   even against the ruleset's bypass. The notes can still be edited. Check that the release shows
   as immutable, and that `gh release list` still marks the Rust release as Latest.

Never upload a wheel built on your own machine: it has local paths in it, no attestation, and has
not been through the tests on the other platforms. A hotfix works as for the crates, from a branch
`hotfix/py-X.Y.Z` made from the tag `py-vX.Y.(Z-1)`.

### If a Python release goes wrong

- **Before the publish job:** nothing is on PyPI. Delete the draft, if there is one, and the tag
  (`gh release delete py-vX.Y.Z`; `git push origin :refs/tags/py-vX.Y.Z`; `git tag -d py-vX.Y.Z`;
  this needs the ruleset's bypass), fix the cause through a PR, and tag again. A draft left behind
  would be kept by the next run, with its old notes.
- **The draft can't be created:** the publish job doesn't start. Re-run the failed job. It leaves a
  release that already exists as it is.
- **PyPI refuses the publisher** (`invalid-publisher`): nothing was published. Compare PyPI's
  setting with the table above, then re-run the failed job.
- **The upload stops part-way:** re-run the failed job. PyPI accepts a file it already has if it is
  identical. Re-run only that job: a new build makes different files, which PyPI refuses.
- **A broken release:** yank it on PyPI (project → Manage → Releases → Options → Yank) and publish a
  fixed patch. A file name can never be used again, even after a deletion.

### Updating the build tools

Versions and reasons are in [STANDARDS.md](STANDARDS.md#python-package-pyo3-and-build-tools); the
one-week rule applies.

- **maturin, mypy:** edit `requirements/*.in` (and `pyproject.toml` for maturin), then regenerate the
  `.txt` file with the command in its first lines.
- **The manylinux containers:** both digests in `python.yml`, from the same build date.
- **A new Python version:** `NEWEST_PYTHON` in `python.yml`. The `abi3` wheels need no change.
