<!--
Pull requests are for issues labeled `approved`, except small fixes (typos, broken links,
tests). See CONTRIBUTING.md. Security fixes: don't open a public PR; report privately per SECURITY.md.
Title: `<type>: summary`, the same type as the branch (for example `fix: reject a zero chunk size`).
-->

Fixes #

## What and why

<!-- One short paragraph. -->

## Verification

- [ ] `cargo xtask ci` passes (fmt, clippy, tests, KATs, golden vectors, deny)
- [ ] The wire format is unchanged, or SPEC.md is updated and the vectors were regenerated with `cargo xtask vectors`; committed vectors for a released format are untouched
- [ ] New cryptography uses a standard construction, cited in a code comment and in `docs/STANDARDS.md`, or there is none
- [ ] No new dependencies, or each is justified below
- [ ] `CHANGELOG.md` updated under `[Unreleased]` (with **Breaking** for a breaking change), or nothing user-visible changed
- [ ] No real secret keys or plaintext in tests, fixtures or logs

## AI assistance

<!-- Which models or tools were used, if any. -->

## Notes for reviewers
