# Pre-0.1.1 architecture review

> The record behind the roadmap changes of [#44](https://github.com/samkerrcode/afterq/issues/44)
> ([ROADMAP.md](../../ROADMAP.md)). This was an AI review of the architecture and the plan. It
> is **not** a cryptographic audit and **not** expert assurance: the `expert-review` issues
> are unaffected by it.

| | |
|---|---|
| Scope | Architecture, roadmap sequencing, release readiness for 0.1.1: the checkout, the published 0.1.0 API, milestones and open issues, CI results, DESIGN.md, SPEC.md, RELEASING.md |
| Reviewer | AI architecture review. A static read; the latest CI run (#49, `main` at `81dbdff`) was checked, but the reviewer ran no tests |
| Date | 2026-12-17 (maintainer's local date) |
| Revision reviewed | `main` at `81dbdff` (0.1.0 plus the 0.1.1 work) |
| Outcome | **Proceed with 0.1.1** after a small release-readiness pass. Keep the four layers, the profile/wrapping split, attached and detached headers and the algorithm policy. No redesign and no new wire format. The main risks are compatibility as the project evolves, an unproven backend abstraction, and the size of Phase 4 |

## Findings and their disposition

| # | Finding | Priority | Disposition |
|---|---|---|---|
| 1 | SPEC.md, STANDARDS.md, the registry docs and the G1b text still said `PQE1`, its registry assignments and golden vectors "may change", contradicting the rules adopted for 0.1.0 | High, before 0.1.1 | **0.1.1, [#41](https://github.com/samkerrcode/afterq/issues/41).** One set of terms: bytes, released IDs and vectors fixed; assurance provisional; an expert finding may supersede `PQE1`, never redefine it |
| 2 | User-facing claims stronger than the contract: owner-only files (Unix only), "never leaves plaintext behind" (the destination only), "any size" (SPEC.md § 9 limits), and a `keygen --force` warning saying "delete it" | High, before 0.1.1 | **0.1.1, [#42](https://github.com/samkerrcode/afterq/issues/42)** |
| 3 | Release automation implemented but its setup not recorded; `draft` and `publish` ran independently while RELEASING.md describes a sequence | Release prerequisite | **0.1.1, [#43](https://github.com/samkerrcode/afterq/issues/43).** Checking the setup also found that the `release` environment had **no required reviewer**, only the `v*` tag policy, so the publish job would not have waited for approval. A reviewer was added on 2026-12-17 |
| 4 | Of the open issues, only #38 is a candidate for 0.1.1, and it is optional; #28 should put reporting and mismatched-key detection before cleanup | Planning | #38 and #30 go to 0.2.0 (maintainer, 2026-12-17); #28 reordered (comment on the issue) |
| 5 | The public API is a large compatibility commitment for an envelope library (primitives, backend traits, registry, secrets, `format`, `hpke`) | High, 0.2.0 | **R3, [#46](https://github.com/samkerrcode/afterq/issues/46)**; includes R2 ([#25](https://github.com/samkerrcode/afterq/issues/25)) |
| 6 | The golden-vector check compares files with the current generator, which can rewrite them; nothing independently shows that what 0.1.0 shipped is unchanged | High, 0.2.0 | **R4, [#45](https://github.com/samkerrcode/afterq/issues/45)**, with an API comparison against the last release |
| 7 | The keyring cannot plug into today's sealed `Keys` trait, and the L2 crate boundary is open | High, before Phase 4 | **D4.8, [#39](https://github.com/samkerrcode/afterq/issues/39)**; DESIGN.md Q28 |
| 8 | Backend capabilities are more than algorithm availability; wire interoperability and key portability are separate promises | High, Phase 3 | **D3.3 expanded** (capability columns) |
| 9 | `no_std`, allocation-free, fixed buffers and embedded-suitable are four claims | Medium, Phase 3 | **D3.6**; DESIGN.md Q31. The `Embedded` row no longer says "fixed buffers" |
| 10 | The algorithm track applied one checklist, including a Phase 4 rewrap run, to every kind of algorithm; DESIGN.md described varint stanza lengths that SPEC.md does not use | Medium | **Algorithm track split by kind**; DESIGN.md › Extension points states the `u16` limits |
| 11 | Phase 4 is the largest risk: storage, lifecycle, rotation, authority, audit, concurrency and recovery in one phase, with no combined storage-consistency contract | High | **Phase 4 split into 4A–4E** (maintainer, 2026-12-17); **D4.9, [#40](https://github.com/samkerrcode/afterq/issues/40)**; DESIGN.md Q29; re-estimate after Phase 3 |
| 12 | Expert review is non-blocking but at risk of being postponed indefinitely; an independent implementation (#8) is different evidence from a second backend | Medium | **Assurance track** in ROADMAP.md, with a priority order (#3 and #8 first) |
| 13 | Sequencing: a second backend before the keyring; Phase 3 need not block Phase 4 design as a whole; COSE independent of sender authentication | Planning | **Phase 3 split into 3A–3C**; 0.3.0 for 3A, re-evaluated before 0.2.0 (maintainer, 2026-12-17); Phase 6 notes |
| 14 | Protect the focus: lifecycle (U4, U10), not more algorithms, bindings or integrations | Planning | **Project framing** in ROADMAP.md |

## Kept as they are

- The four layers, and L1 staying usable without L2.
- Payload profiles separate from recipient wrapping.
- Attached and detached headers, with the attached case shown honestly.
- Explicit algorithm policy: opt-in to `Experimental`, separate seal and open policies, no backend fallback, recognized versus supported versus allowed.
- The test infrastructure, and R1's choice to keep test access to secrets out of published crates.
- The 0.1.1 milestone as scoped. No completed issue is reopened.
- No new algorithms now: the next proof of agility is a second backend, a revised algorithm and a real migration.

## Follow-up: review of the `PQE1` status wording (#41, PR #47)

A second AI review, 2026-12-17, of issue #41 and PR #47 (a static read). It is **not** expert
assurance either.

**Verdict.** Freeze `PQE1`'s released byte semantics, registry assignments and golden
vectors permanently. Keep its cryptographic assurance provisional until independent review.
Don't introduce `PQE2` speculatively, and don't require `PQE1` to survive until 1.0 either.
No known roadmap requirement forces a successor format. The residual risk is the envelope
composition itself, which #3, #4, #7 and #8 cover. Neither 0.1.1 nor Phase 3 waits on it. The
principle: *freeze what has shipped, not what the format is allowed to become.*

| # | Finding | Priority | Disposition |
|---|---|---|---|
| F1 | ROADMAP › Stability promises had two apparent freezes: the bytes from 0.1 and "`PQE1` structure frozen" at Phase 4 | Medium | **PR #47:** Phase 4 is now a format-readiness checkpoint at G4. **This PR:** decision D4.10 lists what that check answers |
| F2 | "A finding that changes the transcript is a new format" was too absolute: a new construction can be a distinct registry assignment or extension | Medium | **PR #47:** scoped to reinterpreting a released transcript or assignment, with an explicit warning against fitting a fundamentally different construction into `PQE1` |
| F3 | SPEC.md § 13, STANDARDS.md and `tests/vectors/README.md` still called the vectors "provisional until 0.1" | Low | **PR #47:** "frozen since 0.1.0; vectors may be added, never changed or removed" |
| F4 | "Status: provisional" as SPEC.md's headline hides that the bytes are fixed | Low | **PR #47:** "released wire format; cryptographic assurance provisional", also used in the README and crate notices |
| F5 | Released IDs staying recognized is not the same as staying openable | Low | **PR #47:** SPEC.md § 11 and the ROADMAP table separate the two |
| F6 | The frozen vector `r17-trailer` uses trailer type `0x0001` as unregistered | Note for Phase 6 | **This PR:** Phase 6 notes make it a constraint on D6.1 |
| F7 | Regeneration checks agreement, not historical immutability | Low (not blocking) | Already [#45](https://github.com/samkerrcode/afterq/issues/45) (R4, 0.2.0) |

## Follow-up: review of this roadmap update (PR #50)

A third AI review, 2026-12-17, of PR #50 against issue #44, SPEC.md and the golden-vector
generator (a static read). It is **not** expert assurance either. It found every requirement of
#44 met and the technical statements correct, and asked for these changes, all made in PR #50:

| # | Finding | Priority | Disposition |
|---|---|---|---|
| P1 | G4 had to pass before any keyring API, yet required tests of features built in 4B–4D | Medium | G4 approves the design: decisions recorded, reviews done, acceptance tests specified. Each test must pass at the exit of its sub-phase (rewrap 4B, freshness and crash recovery 4C, audit checkpoints 4D) |
| P2 | The recipient-algorithm criterion assumed mixed recipients for HPKE KDF and AEAD changes, which SPEC.md § 7 fixes per suite | Medium | Mixed-recipient check only where suite and recipient policy allow it; for suite-wide HPKE changes, existing objects still open and the migration path and older readers' behaviour are documented |
| P3 | Phase 3 decision heading, timing and matrix dimensions disagreed with the 3A–3C split | Low | Heading renamed; D3.1–D3.6 by sub-phase; D3.5's claim for `libcrux` ships with 3A; backend × capability × algorithm × vector throughout |
| P4 | R4 said the public API stays "unchanged", though 0.2.0 makes reviewed breaking changes | Low | R4 rejects unintended breaking changes; intentional ones in a minor release are reviewed and recorded under Breaking |
| P5 | 4B's exit criterion did not separate rewrap from re-seal | Low | Rewrap reads and rewrites zero payload bytes (detached headers); re-seal rewrites the payload under a new DEK |
| P6 | U10 appeared in both 4B and 4E without saying how they differ | Low | 4B: library-level migration at small scale; 4E: the full CLI demo with `inspect` output and a migration report |
| P7 | The branch predated #47–#49 | Low | Rebased on main; #41–#43 are done, so their readiness items are ticked here rather than in the release PR |
