# Gate G1a: AI review of Phase 1

> The record that [ROADMAP.md](../../ROADMAP.md#phase-1-gate-g1-before-the-first-golden-vector-is-committed)
> asks for before Phase 1 closes. G1a is an AI review. It lets R&D continue; it is **not**
> expert assurance. Expert sign-off (G1b) is tracked in the `expert-review` issues, and until it
> is recorded `PQE1` stays provisional: the golden vectors are provisional and the registry
> assignments are not fixed.
>
> **Update, 2026-12-17:** the previous sentence describes the state before 0.1.0. Since 0.1.0
> shipped `PQE1`, its bytes, golden vectors and registry assignments are fixed; "provisional"
> now refers to the assurance only, and an expert finding may supersede `PQE1` with `PQE2`
> but never redefine it ([#41](https://github.com/samkerrcode/afterq/issues/41)).

| | |
|---|---|
| Gate | G1a (AI review of the review packet: SPEC.md § 6, § 4.2 and § 6.8, the threat model and the Phase 1 code) |
| Reviewer | AI review in two passes: a first review, and a second that re-checked every finding, set the final severities and added findings A–E |
| Date | 2026-12-11 (maintainer's local date) |
| Revision reviewed | `phase-1` at `1a134ed`. Both passes were static reads; neither ran the tests |
| Fixes | In the commit that adds this file, checked with `cargo xtask ci` |
| Outcome | **G1a passed** once the fixes below were made. No finding changed the wire bytes. Golden vectors were regenerated only to add new vectors; no existing vector changed |

## Findings and their disposition

Severities are the second pass's (the first pass's, where different, in brackets).

| # | Finding | Severity | Disposition |
|---|---|---|---|
| 1 | One-shot `open` reserved the plaintext before checking R25 for the whole payload | Low [High] | **Fixed.** `stream::open_plan` checks the split and both R25 limits from the payload length before anything is reserved, and the reservation is fallible (`try_reserve_exact`; failure is `Crypto`, not an abort). The plaintext is never longer than the input, so the threat model now says memory is bounded by the input length. Not done: a caller-set plaintext ceiling, which belongs to the Phase 2 streaming API. Test: `open_plan_checks_limits_before_allocating`, with synthetic lengths |
| 2 | The non-seeking reader (`Framer`) does not keep the `F + T + 1` bound: quadratic copying for one large push, every frame returned at once | High for Phase 2; not a merge blocker | **Deferred: the first Phase 2 streaming task.** Phase 1 uses it only in tests. Marked as a test prototype in the code, in SPEC.md § 4.2 and as residual risk 5 in THREAT_MODEL.md |
| 3 | The commitment claim was stated absolutely ("there are no two pairs") but argued from infeasibility, and the branch "unwraps a different DEK, `header_mac` fails, next candidate opens" had no test | Medium | **Fixed.** SPEC.md § 6.7 now makes a computational claim, scoped to readers who pass `header_mac`, and names its additional assumptions: HKDF and HMAC collision resistant for adversarially chosen inputs, beyond their PRF security. Same in DESIGN.md and THREAT_MODEL.md. New golden vector `decoy-dek-first`; the KAT harness checks that the decoy stanza unwraps to its recorded DEK and that `header_mac` fails under it |
| 4 | Timing and identity claims too broad: the timing note said "does not depend on secret data", and the swap row could be read as authenticating origin | Low [Medium] | **Fixed in the docs.** Contexts are identifiers, not secrets, and the result of `open` is already a context-equality oracle; the A2 swap row and the SPEC.md § 6.6 identity row point at the missing sender authentication; a service exposing `NoRecipient` remotely can reveal which key it uses. No dummy work added |
| 5 | HPKE `export` allocated before checking the requested length; KAT-only internals in the normal API | Low [Medium] | **Fixed.** `export` refuses a length above the KDF's maximum output or 65535 before allocating (test in `contexts_sequence_and_export`). The raw `key_schedule` and the key, base-nonce and exporter-secret getters exist only with the new `test-support` feature, which `afterq-kat` enables; the second copy of the AEAD key is kept only with it; `base_nonce` and the per-message nonce are zeroizing |
| 6 | Rule order not interoperably specified: the code checks R21 before R20 and applies R9–R14 per item in one pass, while SPEC.md said "in numbered order"; `?` after the first unwrap could leak a non-`Crypto` error from a future backend | Medium | **Fixed.** SPEC.md § 8 now states the order the code follows (one pass over the header, first failure wins; R19, R21, then R20 and R22 per candidate). Mixed-failure vectors `r13-before-later-r12`, `r14-before-later-r13`, `r21-before-r20`. R18 now checks in public that v0 has a key schedule for the profile (two-stage KDF, nonce long enough), and every step after the first unwrap returns `Crypto` by construction (`envelope::unwrap_and_verify`) |
| A | A suite does not constrain the recipient's KEM: `seal(Suite::Cnsa2, …)` to an X-Wing key succeeds, and `OpenPolicy` cannot require a KEM | Medium (design) | **Deferred: decision D2.6, Phase 2.** Documented on `seal` meanwhile |
| B | ROADMAP and AGENTS.md disagreed on when Phase 2 can start: D1.3–D1.5 and task 5 stayed unticked until G1b | Medium (process) | **Fixed.** This record; the boxes are split into G1a (ticked) and G1b (open, marked non-blocking); AGENTS.md says non-blocking boxes do not hold a phase open; README status updated |
| C | `key_id` hashes the draft wire ID, so a key's fingerprint changes when its algorithm gets a final ID | Low–Medium (design) | **Deferred: Phase 2, before D2.2** is recorded |
| D | Fuzzing covers only `Header::parse` and `open`; no `seal`/`open` benchmark | Low | **Deferred: Phase 2** (fuzz the new reader, `PublicKey::from_bytes`, key files and armor; benchmark baseline before multi-recipient work) |
| E1 | `FixedHeader::chunk_size` shifted by an unchecked `chunk_log2` | Nit | **Fixed.** Returns `None` outside 10 ..= 20 |
| E2 | Decision dates vs. the reviewer's clock | Nit | ROADMAP.md says dates are the maintainer's local date |

## Kept as they are

Both passes agreed on these, and they are unchanged:

- **D1.3 and D1.4, the transcript bytes.** Distinct labels over the fixed header and the
  length-prefixed context; the 22-byte HPKE `aad`; the context not an HPKE input. Phase 2
  examples should show an unambiguous encoding of application fields inside the context,
  because the outer length prefix cannot repair an ambiguous concatenation.
- **D1.5, the final-chunk framing and the trailer reservation.** Only the reader's buffering
  changes (finding 2). Verified output stays the CLI default (D2.3).
- **The AEAD limits** stay provisional and are not raised; the AES-256-GCM figure is a
  single-key confidentiality bound. The multi-key analysis stays with the expert reviewer
  ([#5](https://github.com/samkerrcode/afterq/issues/5)).
- No transcript path was found by which one object's DEK derives another independently
  sealed object's keys.

## Checked and found sound

Header MAC comparison is constant time; KEM seeds and shared secrets are wiped in the backend;
the parser bounds every length before allocating; the RFC 9180 and HPKE-PQ-05 vectors are
backed by manifest entries with pinned commits; the STREAM split rejects every short or
empty-after-full last chunk.

## What G1a does not replace

- Expert review of the transcript, the framing, the error classes, the AEAD limits and the
  threat model: issues [#3](https://github.com/samkerrcode/afterq/issues/3)–[#7](https://github.com/samkerrcode/afterq/issues/7).
- A second implementation written from the spec alone ([#8](https://github.com/samkerrcode/afterq/issues/8)).
  The KAT harness re-derives the transcript independently, but it shares the production
  header parser and HPKE key schedule.
