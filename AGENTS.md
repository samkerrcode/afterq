# AGENTS.md

This file provides guidance to AI agents when working with code in this repository.

AfterQ (crate and CLI: `afterq`) is an open-source Rust library (plus CLI and adapters) for post-quantum envelope encryption with key lifecycle management. It is an R&D project that is also meant to be embedded in other projects.

## Where things are written down

This file does **not** repeat plans or design. Read the source document instead, and update *that* document when something changes, never this file:

| Question | Source of truth |
|---|---|
| What to work on next, phase status, task checklists, demos, use cases | [ROADMAP.md](ROADMAP.md) |
| Architecture, layers, suites, lifecycle, crypto agility, open design questions | [docs/DESIGN.md](docs/DESIGN.md) |
| Exact wire format (once it exists, from Phase 1) | `docs/SPEC.md`, authoritative over DESIGN.md for bytes |
| External standards and drafts, versions and codepoints in use | `docs/STANDARDS.md` (from Phase 0) |
| Which decisions are open, their proposed answers, and when each must be made | "Decisions by phase" in [ROADMAP.md](ROADMAP.md) |

## How to work in this repo

- **Find the current task:** the earliest phase in ROADMAP.md that has unticked boxes. Tick boxes as tasks are finished. Don't start later-phase work unless asked.
- **Decisions come before the code that depends on them.** Check the phase's decisions and gate in ROADMAP.md first. If a decision is unrecorded, record the proposed answer (or ask, for ones marked Review) before writing that code. Don't decide a later phase's question early.
- **Design changes:** edit DESIGN.md (or SPEC.md, once it exists), and the roadmap if the plan changes. If code and docs disagree, raise it; don't silently pick one.
- **Adding or changing an algorithm:** follow the "Algorithm track" checklist in ROADMAP.md.
- **Every phase ends with a runnable demo.** Examples and demos must run from a clean clone with no cloud accounts or secrets. Docker emulators are fine.
- When build or test tooling is added, put the commands in the **Commands** section below. That section is the one place where this file holds facts directly.

## Rules that always hold

These are invariants, not plans. The rationale is in DESIGN.md.

- **Don't invent cryptography.** Use standard constructions (HPKE, X-Wing, COSE, STREAM, HKDF) and cite the source in code comments and in `docs/STANDARDS.md`.
- **Layering:** only L0 backend crates import crypto libraries. L1 (envelope) must never depend on L2 (keyring).
- **Exactly one backend feature per build.** Never fall back to another library. An algorithm the compiled backend lacks gives an "unsupported" error.
- **Algorithms are registry data.** Never hard-code an algorithm choice or size outside the registry and backends. A new algorithm must not require a change to the wire-format parser.
- **The wire format changes only through the spec:** update SPEC.md, regenerate golden vectors with `cargo xtask vectors`, and never edit or delete committed golden vectors for a format version that has shipped.
- **Hostile input:** parsers check every length against a limit before allocating, and reject anything the spec doesn't define. `open` verifies `header_mac` before it releases any plaintext.
- **A rewriter authenticates the complete input header before it publishes a replacement.** Unwrapping the DEK is not enough.
- **Rewrap is not revocation.** It keeps the DEK. Never describe or use rewrap as the response to a compromised key or a broken KEM; that is re-seal.
- **Secrets:** use zeroizing types, redacted `Debug`, constant-time comparisons. Errors are opaque and must not reveal why decryption failed. `afterq-core` is `#![forbid(unsafe_code)]`.
- **Test vectors record where they came from** (URL plus commit or date).
- Releases stay `0.x` and are marked "experimental, unaudited" until an external audit.

## Commands

None yet. The repository has no code; Phase 0 creates the workspace. When it does, document here:
- build, test, lint (`fmt`, `clippy`, `cargo-deny`)
- how to run a single test
- how to select each backend feature (`rustcrypto`, `libcrux`, `aws-lc-rs`)
- `cargo xtask` subcommands (`kat`, `vectors`, …) and `just` demo targets
