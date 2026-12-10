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

## Building and testing

The toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it on first use. The
minimum supported Rust version is 1.88.

```sh
cargo test --workspace          # unit, integration and known-answer tests
cargo xtask kat --verbose       # known-answer test report
cargo run --release --example kem_roundtrip
cargo xtask ci                  # everything CI checks
```

Pull requests must pass `cargo xtask ci` (CI runs the same steps). `just` recipes in the
`justfile` are optional shortcuts for the same commands.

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
