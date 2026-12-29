# Pre-0.2.0 reviews

> The record of the two reviews of `main` before 0.2.0
> ([ROADMAP.md › Releases after 0.1](../../ROADMAP.md#releases-after-01)). Both were AI reviews.
> They are **not** a cryptographic audit and **not** expert assurance: the `expert-review` issues
> are unaffected by them.

## Release review

The first review looked for defects that should hold the release. Its text was not kept, so this
list comes from the issues that name it as their source, and from
[#71](https://github.com/samkerrcode/afterq/issues/71).

| | |
|---|---|
| Date | 2026-12-29 or shortly before (the issues give no date) |
| Revision | [#67](https://github.com/samkerrcode/afterq/issues/67) was reproduced on `f42e6ad` |
| Outcome | One release blocker and three smaller items, all fixed on `main` for 0.2.0. The scope was then frozen |

| Finding | Priority | Disposition |
|---|---|---|
| `--force` can replace a secret key or the command's own input | **Release blocker** | [#67](https://github.com/samkerrcode/afterq/issues/67), fixed in [#72](https://github.com/samkerrcode/afterq/pull/72). The review of that fix added [#73](https://github.com/samkerrcode/afterq/issues/73) and [#74](https://github.com/samkerrcode/afterq/issues/74), fixed in [#77](https://github.com/samkerrcode/afterq/pull/77) and [#76](https://github.com/samkerrcode/afterq/pull/76). No hotfix for 0.1.x |
| `publish` and `open_to_path` do not report a leftover hidden name | For 0.2.0, because the fix breaks callers | [#68](https://github.com/samkerrcode/afterq/issues/68), fixed in [#75](https://github.com/samkerrcode/afterq/pull/75) |
| `Opener` and `io::OpenReader` are not `Send` | For 0.2.0 | [#69](https://github.com/samkerrcode/afterq/issues/69), fixed in #75 |
| File names that are not valid Unicode make the CLI panic | Optional for 0.2.0 | [#70](https://github.com/samkerrcode/afterq/issues/70), fixed in [#78](https://github.com/samkerrcode/afterq/pull/78). Its review left [#80](https://github.com/samkerrcode/afterq/issues/80), which can follow in a patch release |

## Design review

The second review asked whether 0.2.0 is ready, whether the design holds for the bindings that
follow, and how to plan the WASM package.

| | |
|---|---|
| Date | 2026-12-29 (maintainer's local date) |
| Revision reviewed | `main` at `7f8f6e7` |
| Method | A static read of the repository and its GitHub issues. The reviewer ran no builds or tests |
| Outcome | **Add no features. Release 0.2.0 after small housekeeping, then start Python.** WASM becomes its own milestone after Python, with a narrower demo than messaging between peers |

Each finding was checked against the code, the issues or the original source before it was
accepted.

### Before the release

| # | Finding | Checked | Disposition |
|---|---|---|---|
| 1 | `--context-hex +f` is read as `0f`. Refusing it later would need a minor release | Confirmed: `u8::from_str_radix` accepts a leading `+` | [#79](https://github.com/samkerrcode/afterq/issues/79), fixed for 0.2.0 in [#89](https://github.com/samkerrcode/afterq/pull/89) |
| 2 | SECURITY.md names 0.1.x as the latest release, and nothing in the release steps updates it | Confirmed | It no longer names a version, so there is nothing to update. The CHANGELOG and the checklist in #71 tell users of the 0.1.x CLI to upgrade |
| 3 | The standards check is overdue | Partly: the quarterly check was not due, but the `getrandom` trigger of 2026-12-14 was | Full check done 2026-12-29 ([STANDARDS.md](../STANDARDS.md)). Nothing changes for 0.2.0. It also found that `ml-kem` 0.3.8 needs Rust 1.89, and that the HPKE revision is in the RFC Editor queue. `getrandom` stays at 0.4.3 until after the release ([#83](https://github.com/samkerrcode/afterq/issues/83)); the MSRV is [#84](https://github.com/samkerrcode/afterq/issues/84). RELEASING.md step 1 now includes the watch list |
| 4 | Creating the npm organization `afterq` is still open | The box in ROADMAP.md › MVP is not ticked; npm itself was not checked | Open. Only a maintainer can do it. It reserves the `@afterq` scope, not the package name `afterq`, which ROADMAP.md now says |
| 5 | The first pre-0.2.0 review has no record | Confirmed | This file |
| 6 | The CHANGELOG does not say that `afterq::SharedSecret`, at the crate root, is gone | Confirmed | Added to the **Breaking** entry |

The review did not compare every signature with 0.1.1. That was done afterwards, for every
`pub fn` in `afterq` and `afterq-core`. Of the functions that remain, only
`io::StagedFile::publish` and `io::open_to_path` changed their signature. The removed ones are
`backend()` and those of `hpke`. All of these have a **Breaking** entry. The rest of the
compatibility review in #71 is still to do.

The review of [#89](https://github.com/samkerrcode/afterq/pull/89), the fix for #79, found that the
CHANGELOG listed new refusals of the CLI only under **Fixed**, although RELEASING.md counts its
options as public API. Those of #38, #67, #70, #73, #74 and #79 are now **Breaking** entries.

### The design

These hold, as far as a read can show: the layering; `open` verifies `header_mac` before it
decrypts any payload; the key schedule matches SPEC.md; the exports match DESIGN.md. The review
is no substitute for gate G1b.

None of the following blocks 0.2.0.

| # | Finding | Disposition |
|---|---|---|
| 7 | `Opener<'k>` borrows its keys, which makes it hard to offer as a streaming object of its own in a language binding | [#86](https://github.com/samkerrcode/afterq/issues/86), decided with the WASM package. Adding a constructor breaks no caller |
| 8 | The check that input and output are different files exists only in the CLI, so every adapter writes its own | [#81](https://github.com/samkerrcode/afterq/issues/81), after Python |
| 9 | `afterq::io` promises helpers that mainly serve the CLI | [#82](https://github.com/samkerrcode/afterq/issues/82), for 0.3.0 |
| 10 | 32-bit code is built but never run | [#87](https://github.com/samkerrcode/afterq/issues/87) |
| 11 | No optimization is warranted: streaming is close to the speed of plain AES-GCM, and X-Wing dominates small messages | No action |

### The WASM package

The review recommended following the Python pattern, starting after Python with a fixed amount of
time, and changing the demo. A page that looks like a chat would show unauthenticated messages,
because anyone can seal to a public key and there is no sender authentication before Phase 6. The
demo is therefore a file exchanged with the CLI (U7) and a sealed inbox (U11).

It is a **draft** milestone: [#85](https://github.com/samkerrcode/afterq/issues/85), with #86, #87
and the demo, [#88](https://github.com/samkerrcode/afterq/issues/88). Decisions D7.1-Wasm and
D7.2-Wasm are proposed in ROADMAP.md and not made.
