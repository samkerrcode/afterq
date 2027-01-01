# Contributing to AfterQ

Thanks for your interest. AfterQ is an **experimental, unaudited** R&D project in early
development, so the most useful contributions right now are reviews of the design and the
cryptographic decisions, test vectors, and careful bug reports.

**Security issues:** don't open a public issue. Follow [SECURITY.md](SECURITY.md).

## Where things are written down

| Question | Read |
|---|---|
| What is being worked on, phase by phase, and which decisions are open | [ROADMAP.md](ROADMAP.md) |
| Architecture, layers, suites, lifecycle, crypto agility | [docs/DESIGN.md](docs/DESIGN.md) |
| Standards, drafts, codepoints and crate versions in use | [docs/STANDARDS.md](docs/STANDARDS.md) |
| Rules that always hold, and the build commands | [AGENTS.md](AGENTS.md) (written for AI agents, and equally binding for people) |

A change to the design starts as an edit to DESIGN.md (or, from Phase 1, `docs/SPEC.md`),
not as code. Decisions marked **Review** in the roadmap need a second reader.

## Issues

Pick the form that fits on the [new issue](https://github.com/samkerrcode/afterq/issues/new/choose)
page:

| Form | For |
|---|---|
| Bug report | Something broken, or behavior that differs from the docs or SPEC.md |
| Feature request | A new capability the roadmap doesn't plan |
| Enhancement request | A better version of something that exists: speed, ergonomics, docs, hardening |
| Algorithm or standard update | A new algorithm, draft revision, codepoint, status or crate update |
| Design or spec review | A gap or problem in SPEC.md, DESIGN.md, the threat model or a decision |

Questions and open-ended ideas go to [Discussions](https://github.com/samkerrcode/afterq/discussions).
A maintainer triages each issue and adds the `approved` label when the work should go ahead.
Never post real secret keys or plaintext; throwaway keys made for a report are fine.

## Branches and pull requests

- Branch off `main` and open a pull request back to `main`. There is no long-lived
  development branch. Unless you have write access, work in a fork.
- Name branches `<type>/<slug>`, in lowercase with hyphens, for example
  `fix/zero-chunk-size` or `feat/libcrux-backend`. The types:

  | Type | For |
  |---|---|
  | `feat` | New capability, including a new algorithm (the Algorithm track) |
  | `fix` | Bug fix |
  | `perf` | Performance, with numbers in the PR |
  | `refactor` | Code change that changes no behavior |
  | `test` | Tests, fuzzing, known-answer or third-party vectors |
  | `docs` | Documentation, examples and demos |
  | `ci` | CI workflows and `xtask` |
  | `chore` | Dependencies, tooling, repository housekeeping |
  | `design` | DESIGN.md or ROADMAP.md decisions, with no code |
  | `spec` | Any change to SPEC.md or the wire format, with its regenerated golden vectors |

  Maintainers also use `release/X.Y.Z` and `hotfix/X.Y.Z` as described in
  [docs/RELEASING.md](docs/RELEASING.md).
- Write the PR title as `<type>: summary`, with the branch's type
  (`fix: reject a zero chunk size`). Pull requests are squash-merged, and the title becomes
  the commit message.
- One branch, one pull request, one issue. Open a draft PR early for longer work so CI
  runs on it. Branches are deleted on merge; start a fresh one from `main` for the next change.
- A wire-format change goes on its own `spec/` branch, never mixed into a feature branch, so
  it gets its own review.
- Security fixes use `fix/` with a neutral slug: don't name a branch, commit or PR in a way
  that discloses a vulnerability before the fix is released.
- Dependabot opens the pull requests that update the pinned GitHub Actions. Review them as
  described in [docs/RELEASING.md](docs/RELEASING.md#updating-the-github-actions).
- Don't bump versions in a feature PR; releases are cut by a maintainer
  ([docs/RELEASING.md](docs/RELEASING.md)).

## Building and testing

The toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it on first use. The
minimum supported Rust version is 1.88.

```sh
cargo test --workspace          # unit, integration and known-answer tests
cargo xtask kat --verbose       # known-answer test report
cargo run --release --example kem_roundtrip
cargo xtask ci                  # everything CI checks
```

Pull requests must pass `cargo xtask ci` (CI runs the same steps) and fill in the checklist
in the pull request template. On GitHub, the one required check is **CI result**: it passes
when every CI job passes. A pull request that changes only Markdown files (other than
`docs/SPEC.md`) skips the build jobs, and CI result passes without them. `just` recipes in
the `justfile` are optional shortcuts for the same commands.

## Working with AI agents

Most of AfterQ's code is written and reviewed with frontier AI models, and contributors are
encouraged to work the same way: [AGENTS.md](AGENTS.md) gives an agent the project's rules
and commands. You remain responsible for what you submit, and the pull request template asks
which models or tools you used. An AI review is not an expert review: it does not stand in
for the sign-offs tracked as `expert-review` issues, such as gate G1b.

## Rules for code

The full list is in [AGENTS.md](AGENTS.md). The ones most often relevant:

- **Don't invent cryptography.** Use standard constructions and cite the source document and
  section in a code comment and in `docs/STANDARDS.md`.
- **Only backend crates import cryptography libraries.** `afterq-core` defines interfaces and
  data; it is `#![no_std]` and `#![forbid(unsafe_code)]`.
- **Algorithms are registry data.** Sizes and identifiers come from `afterq_core::registry`,
  never from constants elsewhere. Adding an algorithm follows the "Algorithm track"
  checklist in the roadmap.
- **Exactly one backend per build**, with no fallback to another library.
- **Secrets** use zeroizing types with redacted `Debug` and constant-time comparison.
  Errors are opaque and never say why decryption failed.
- **Hostile input:** check every length before allocating; reject anything undefined.

## Test vectors

Third-party vectors live in `tests/vectors/`, in paths that mirror their upstream location.
They are never edited by hand. Each file is listed in `tests/vectors/manifest.json` with its
SHA-256, upstream URL, commit or revision and retrieval date; the harness refuses a file
whose digest does not match. To add or update one, see
[tests/vectors/README.md](tests/vectors/README.md).

## Licensing

AfterQ is dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your
option. Unless you state otherwise, any contribution you intentionally submit for inclusion
in AfterQ, as defined in the Apache-2.0 license, is dual-licensed as above, without any
additional terms or conditions.
