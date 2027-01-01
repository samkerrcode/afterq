# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) with `0.x` releases.
Everything here is **experimental and unaudited**.

## [Unreleased]

## [0.2.1] - 2027-01-01

### Fixed

- `afterq`'s messages tell apart files whose names are not valid Unicode. Such a name is now
  quoted, with escapes for what is not Unicode, for example `"alice-\xFF.key"` on Unix. Before,
  each such part was shown as `�`, so a message about a hidden file or a secret key kept aside
  could fit more than one file. Other names are shown as before.
  ([#80](https://github.com/samkerrcode/afterq/issues/80))

## [0.2.0] - 2026-12-29

### Added

- `afterq leftovers FILE` lists the hidden files that an interrupted command may have left next
  to `FILE` or `FILE.pub`, without running a command that writes there. It goes by file names
  only, and opens, changes and deletes nothing.
  ([#28](https://github.com/samkerrcode/afterq/issues/28))
- `afterq leftovers --delete FILE` deletes those of these files that are unfinished output. It
  reads them first, and keeps every file that shows signs of a secret key, including one that
  0.1.0 kept aside under the name of unfinished output. If it cannot examine or delete a file, it
  goes on with the others and then fails. Do not run it while another `afterq` command is writing
  `FILE` or `FILE.pub`: it may make that command fail. (#28)
- `afterq inspect` on a key file, and `afterq keygen`, say if `FILE` and `FILE.pub` do not belong
  together. A `keygen --force` killed between publishing the two files leaves them so, and files
  sealed to that `FILE.pub` cannot be opened with that `FILE`. To compare them, `inspect FILE.pub`
  now also reads `FILE`, if it exists. (#28)
- `afterq::VERSION`, the version of the library. A language binding or a diagnostic can report
  it; `CARGO_PKG_VERSION` there would be its own version.
  ([#46](https://github.com/samkerrcode/afterq/issues/46))
- `Opener` and `io::OpenReader` (over a reader that is `Send`) are now `Send`, as `Sealer`
  already was, so opening a stream can continue on another thread. For this, `Keys` now requires
  `Sync`, which both types that implement it already are. With it, `Opener` is also `Sync`, and
  so is `OpenReader` over a reader that is `Sync`.
  ([#69](https://github.com/samkerrcode/afterq/issues/69))
- `io::StagedFile::publish_checked` publishes like `publish`, but calls a check of yours just
  before the file is put at the destination, after it is synced. The check can refuse, for
  example if the destination is no longer the file you meant to replace.
  ([#73](https://github.com/samkerrcode/afterq/issues/73))

### Changed

- **Breaking:** **`afterq seal --force` and `open --force` refuse to replace their input, a key file
  they were given, or another file they recognize as an AfterQ secret key.** This fixes a bug that
  could destroy a key. Before, `open` could replace the key it had just used, or the encrypted
  file, with the plaintext, and `seal` could replace a recipient's key, all with exit status 0.
  The input includes redirected standard input, and links to these files are refused too. They
  also refuse an existing output that they cannot read or compare. `keygen --force` still replaces
  the secret key in `FILE`, but refuses if `FILE.pub` holds a secret key or cannot be read. Choose
  another output, or move the existing file away first. What is not recognized is in
  [THREAT_MODEL.md](docs/THREAT_MODEL.md#residual-risks-to-review), risk 10. All 0.1.x versions
  have this bug and get no fix for it: upgrade the CLI to 0.2.0.
  ([#67](https://github.com/samkerrcode/afterq/issues/67))
- **Breaking:** with `--force`, `afterq seal`, `open` and `keygen` check the destination again just
  before publishing. If they detect that it was changed, moved or deleted since they started, or
  that a file appeared where there was none, they fail, leave what is there alone and try to
  delete the new output. Before, a file that took the name during a long run was replaced,
  whatever it was. Check that file, then run the command again. If `keygen` fails late, it also
  takes back only its own new secret key, not a file that took its place. Which changes they
  cannot detect is in
  [THREAT_MODEL.md](docs/THREAT_MODEL.md#residual-risks-to-review), risk 10.
  ([#73](https://github.com/samkerrcode/afterq/issues/73))
- **Breaking:** `afterq seal`, `open` and `keygen` refuse an existing output that is not a regular
  file, with or without `--force`: a directory, a named pipe, a socket, a device, or a link to one
  of these. Before, `--force` replaced all but a directory with a regular file, including a link to
  a directory, with exit status 0. A directory was refused only after all the work. To write into a
  pipe with `seal` or `open`, leave out `-o` and redirect standard output; `open` then holds the
  plaintext in memory until it is verified, up to 64 MiB. `keygen` always needs a file. A link to a
  regular file or to nothing is still replaced, but one that cannot be followed, such as a link to
  itself, is refused.
  ([#74](https://github.com/samkerrcode/afterq/issues/74))
- **Breaking:** `afterq seal -o OUT` refuses when `OUT` exists and it cannot find out whether it is
  the input file. Before, it went on as if the two were different files. Choose another output, or
  move the existing file away first. Input from a pipe or a terminal is not affected. On Windows,
  standard input whose file information cannot be read still counts as a pipe.
  ([#38](https://github.com/samkerrcode/afterq/issues/38))
- **Breaking:** after a command, as in `afterq inspect --help=x`, `--help=x` and `--=x` are now usage
  errors (exit status 2). Before, the `x` was ignored. Write `--help` or `--` without a value.
  ([#70](https://github.com/samkerrcode/afterq/issues/70))
- **Breaking:** `io::StagedFile::publish` returns `io::PublishOutcome` instead of `()`, and
  `io::open_to_path` returns `io::OpenFileOutcome` instead of the number of bytes. Both now
  report a hidden name (`.NAME.afterq-…`) that the finished file may have kept because it could
  not be removed; before, the library ignored that. For the old byte count, use
  `.bytes_written`. Code that ignores the result still compiles, but gets a compiler warning
  (`#[must_use]`): look at `leftover` (`.publication.leftover` after `open_to_path`), because
  while that name exists, deleting only the destination leaves the contents on disk.
  ([#68](https://github.com/samkerrcode/afterq/issues/68))
- `afterq open -o`, `seal -o` and `keygen` describe at most 3 leftover hidden files for each
  output and count the rest, which `afterq leftovers` lists. Files that may be an earlier secret
  key are always described: those kept aside, and any next to a key file. (#28)
- **Breaking:** `--context-hex` accepts only the digits `0-9`, `a-f` and `A-F`; anything else is a
  usage error (exit status 2). Before, a plus sign passed as the first character of a pair, so
  `+f` was read as the byte `0f`, and a typing mistake sealed a file with a context that was not
  meant. Such a file still opens: give the byte that was used, here `0f`.
  ([#79](https://github.com/samkerrcode/afterq/issues/79))
- **Breaking:** `Component` and `ValidatedModule`, the field types of `BackendInfo`, moved from
  `afterq::primitives` to the crate root. Use `afterq::Component` and `afterq::ValidatedModule`.
  ([#46](https://github.com/samkerrcode/afterq/issues/46))
- **Breaking:** `Status`, `Class`, `registry::KdfShape`, `registry::Source`, `BackendInfo`,
  `Component` and `ValidatedModule` are now `#[non_exhaustive]`, so they can grow later without
  breaking callers. Add a `_` arm where you match one of the enums and `..` where you destructure
  one of the structs. The structs can no longer be built with a literal; get them from the
  registry or `backend_info()`. ([#46](https://github.com/samkerrcode/afterq/issues/46))
- **Breaking:** `Suite::ALL` and `armor::Label::ALL` are now slices (`&'static [Suite]`,
  `&'static [Label]`) instead of arrays, so a new suite or label no longer changes their type.
  Where you iterate over them by value, write `for &suite in Suite::ALL` or
  `Suite::ALL.iter().copied()`.
  ([#46](https://github.com/samkerrcode/afterq/issues/46))
- **Breaking:** `Keys` is only an argument type: its method `find` can no longer be called from
  other crates. Pass a `SecretKey` or a `KeySet` to `open` as before, which keeps the indexed
  lookup. To look a key up yourself, compare `kem()` and `key_id()` over `KeySet::iter()`, which
  is a linear scan.
  ([#46](https://github.com/samkerrcode/afterq/issues/46))

### Removed

- **Breaking:** `afterq` no longer exports its primitives or its backend: the module
  `afterq::primitives`, the trait `Backend` and the function `backend()` are gone. Use `seal` and
  `open`, and `backend_info()` to see what a build contains. AfterQ is a library for envelope
  encryption, not for bare KEMs, AEADs or hashes; for those, depend on a library that offers
  them. ([#46](https://github.com/samkerrcode/afterq/issues/46))
- **Breaking:** the module `afterq::secret` is gone, with `SharedSecret` and `ct_eq`, and so is
  `SharedSecret` at the crate root (`afterq::SharedSecret`). No function of `afterq` takes or
  returns one any more. `SecretVec` stays, as `afterq::SecretVec`. To compare secrets in constant
  time, use a crate such as `subtle`. ([#46](https://github.com/samkerrcode/afterq/issues/46))
- **Breaking:** the module `afterq::hpke` is no longer public. Use `seal` and `open`, or their
  detached and streaming forms. The module was low level and documented as having no stability
  promise, and no standalone use of it was known. The wire format and the HPKE code that `seal`
  and `open` run are unchanged. ([#25](https://github.com/samkerrcode/afterq/issues/25))
- **Breaking:** Removed the inert `afterq` feature `test-support`, which has had no effect since
  0.1.1. When upgrading to 0.2.0, remove it from your dependency's feature list. No replacement
  is needed. ([#24](https://github.com/samkerrcode/afterq/issues/24))

### Fixed

- `afterq open -o`, `seal -o` and `keygen` warn if a finished file also keeps its hidden name
  (`.NAME.afterq-…`) because that name could not be removed. After `open -o`, deleting only the
  visible file would leave the plaintext on disk.
  ([#30](https://github.com/samkerrcode/afterq/issues/30))
- `afterq` no longer panics on an argument that is not valid Unicode. File names are used exactly
  as given, in every place that takes one, including `--output=FILE` on Unix and Windows
  (elsewhere, give a name that is not Unicode as a separate argument). Messages show the part
  that is not Unicode as `�`. Anything else, such as a `--context` or a suite, must be valid
  Unicode, or it is a usage error (exit status 2); `--context-hex` takes any bytes.
  ([#70](https://github.com/samkerrcode/afterq/issues/70))
- When these commands refuse to replace an existing file that is empty, they say that it may be
  a placeholder left by an interrupted command. This can happen on file systems without hard
  links. ([#30](https://github.com/samkerrcode/afterq/issues/30))

## [0.1.1] - 2026-12-17

### Added

- `afterq open -o`, `seal -o` and `keygen` now warn about possible leftover hidden files
  (`.NAME.afterq-…`) next to their output
  ([#13](https://github.com/samkerrcode/afterq/issues/13)). An interrupted command can leave
  unverified plaintext, incomplete output or a secret key on disk. For a secret key kept
  aside by `keygen --force`, the warning says to check its fingerprint with `afterq inspect`
  before restoring it. The warnings go by file names only: a file may still be in use, or
  hold the only copy of a secret key, so nothing is opened or deleted. If the directory
  cannot be read, a warning says so and the command goes on.
- The library adds `io::leftover_files`, `io::LeftoverFile` and `io::sibling_kept_path`, for
  applications that want to report these files. They list candidates by name only. (#13)

### Fixed

- Cargo feature unification can no longer turn on HPKE test internals in an application
  build. No build of `afterq` exposes the raw HPKE key schedule or its AEAD key, base nonce
  or exporter secret, and a `KeySchedule` no longer keeps a second copy of the raw AEAD key,
  even in tests. ([#19](https://github.com/samkerrcode/afterq/issues/19))
- On Windows, `afterq seal -o OUT --force` now refuses an output that is a hard link to the
  input, or the file behind standard input, as it already did on Unix
  ([#14](https://github.com/samkerrcode/afterq/issues/14)). Stable Rust has no Windows file
  identity, so this is a best-effort check: it holds the input open and opens the output
  sharing nothing, only when size, times and attributes match exactly. A different file
  that matches exactly and that another program has open is refused too.
- Claims that went further than the implementation are qualified
  ([#42](https://github.com/samkerrcode/afterq/issues/42)). Secret key files are owner-only
  on Unix (mode `0600`). Elsewhere they get the directory's default permissions:
  `afterq --help` says so, and `keygen`'s output there says the file uses default
  permissions instead of "owner-only". Verified output (`open -o`, `io::open_to_path`)
  promises that no plaintext reaches the destination before the file is authenticated, not
  that no plaintext is ever written to disk. Removing the hidden staged file after an error
  is best effort: it stays if the removal fails or the process is killed. Streaming works in constant
  memory up to the suite's per-object limit (SPEC.md § 9), not for "any size". When
  `keygen --force` cannot remove the replaced secret key, its warning no longer says to
  delete it: like the other recovery messages, it says to keep it until no file you need is
  sealed to it.

### Changed

- The `afterq` feature `test-support` now does nothing; it will be removed in 0.2.0
  ([#24](https://github.com/samkerrcode/afterq/issues/24)). Remove it from your dependency's
  feature list. The hidden, semver-exempt `afterq::hpke::key_schedule` and the
  `KeySchedule::key`, `base_nonce` and `exporter_secret` getters are removed. They were
  never meant for applications, and nothing replaces them. (#19)
- The known-answer harness now compiles `afterq`'s HPKE key-schedule source privately to check
  intermediate values, with the same coverage as before. It also opens the HPKE-PQ vectors
  through the public `afterq::hpke` API (2 more checks). No algorithm, registry entry or wire
  byte changed, and the golden vectors are byte-identical. (#19)
- `keygen --force` keeps the old secret key aside as `.FILE.afterq-old-…` (was
  `.FILE.afterq-…`), so it can be told apart from an unfinished file. A `.FILE.afterq-…`
  file left by 0.1.0 may still hold an earlier secret key: the warning for it says so. (#13)
- Hidden file names keep the destination's name exactly as the file system gives it. Before,
  a name that is not valid Unicode was copied lossily, so different such destinations shared
  hidden names. Hidden files that 0.1.0 left for such a destination are not found. (#13)
- SPEC.md, STANDARDS.md and the `afterq_core::registry` docs no longer say that `PQE1`, its
  registry assignments or its golden vectors may change before the expert review. Since
  0.1.0 they are fixed, as the 0.1.0 compatibility rules already said: "provisional" refers
  to the assurance, and an expert finding may supersede `PQE1` with a new format (`PQE2`)
  but never redefine it. SPEC.md's status now reads "released wire format; cryptographic
  assurance provisional", and the README and crate notices say the same instead of
  "unstable". A released ID is always recognized; whether a build still opens it depends on
  the migration rule, the backend and the caller's policy. No byte, vector or registry entry
  changed. ([#41](https://github.com/samkerrcode/afterq/issues/41))
- The README leads with what works today: a quick start whose Rust example is a complete
  program, a table of current capabilities, one section for security limits and
  compatibility, and a release roadmap that names 0.2.0's API consolidation. Rotation by
  rewrap is described as planned (Phase 4); it is to read no payload bytes only when headers
  are stored apart from payloads, and a compromised key still needs a re-seal. The envelope
  explanation says that the payload key is derived from the data key, the header and the
  context. The README and crate notices say "no independent expert security review or
  audit" instead of "no security review", since the transcript has had an AI review (G1a).
  The crate READMEs point to `afterq`'s API documentation, and the backend's lists its
  algorithms. The full architecture diagram moved to DESIGN.md.
- `afterq --version` says `(experimental, unaudited; PQE1)` instead of "PQE1 format
  provisional". The `afterq` crate description and its rustdoc no longer mention key
  lifecycle management, which is planned (Phase 4), not available. The README's
  compatibility note promises patch compatibility for the supported public API, which
  excludes `afterq::hpke` and the `test-support` feature (RELEASING.md).

## [0.1.0] - 2026-12-12

The first release on crates.io: `afterq` (the library) and `afterq-cli` (the `afterq` tool),
with the internal crates `afterq-core` and `afterq-backend-rustcrypto`. **Experimental,
unaudited.** The `PQE1` wire format is provisional and **unstable** until the transcript has
been reviewed by an expert (gate G1b; decision D2.5): its bytes never change, but a later
0.x release may replace it with a new format (`PQE2`) and eventually stop opening files
written by this one. The `PQE1` golden vectors are frozen: they record what 0.1.0 writes.

### Added

- Release metadata: `repository`, copies of the license files in every published crate,
  READMEs for the two internal crates, keywords and categories for `afterq-cli`.
- Compatibility rules from this release on (ROADMAP.md › Stability promises): a released
  format's bytes never change in place (a change gives a new magic, `PQE2`); a later 0.x may
  stop opening `PQE1`, but only after an earlier release could open it and write its
  successor, and it still refuses `PQE1` with `Unsupported`; breaking API changes come only
  in minor releases, under **Breaking**.
- Tests that compare against repository files (`docs/SPEC.md`, the golden vectors, the
  workspace `Cargo.lock`) skip themselves when a published crate is tested on its own.
- Decision D2.7: algorithm status stays one linear order in `SealPolicy` and `OpenPolicy`;
  a separate switch to refuse `Experimental` can be added later without breaking callers.

- Phase 2. The `PQE1` format is unchanged and still provisional (decision D2.5): every
  earlier golden vector is byte-identical.
- The `afterq` command-line tool (crate `afterq-cli`): `keygen`, `seal`, `open`, `inspect`.
  Owner-only secret key files that are never overwritten without `--force`; verified output
  (`open -o` writes a temporary file and renames it only after the whole file is
  authenticated); `--provisional` streaming; armor; `--require-suite`; `--allow-experimental`.
  No new dependencies.
- Several recipients: 1–256 per object (`MAX_RECIPIENTS`), identical keys deduplicated, the
  post-quantum recipient rule. Suites name the recipient KEMs they seal to (`Cnsa2`:
  ML-KEM-1024 only; decision D2.6); `OpenPolicy::with_required_suite`.
- `SealPolicy`: sealing with an `Experimental` algorithm, which today is every suite, needs
  `SealPolicy::allow_experimental()` (decision D2.1).
- Streaming `Sealer` and `Opener`, attached and detached, in constant memory. The `Opener`'s
  output is provisional until `finish` returns `Ok` (decision D2.3).
- Feature `std` (not a backend) with `afterq::io`: `SealWriter`, `seal_stream`, `OpenReader`,
  `open_stream`, the verified `open_to_vec` and `open_to_path`, `ArmorWriter`, `ArmorReader`.
- Key fingerprints (`Fingerprint`, SHA-256 over the key family and the public key), key records
  `PQP1`/`PQS1`, RFC 7468 armor (`afterq::armor`) and `KeySet` (decision D2.2; SPEC.md § 5,
  rules K1–K4 and A1–A4). Registry fields `KemInfo::key_family` and
  `SuiteSpec::recipient_kems`.
- Golden vectors `four-recipients-mixed`, `r18-required-suite`, `r20-required-suite`; each
  key's fingerprint and armor; 20 key-record and armor rejects.
- Fuzz targets for the streaming `Opener` (checked against one-shot `open`), key records and
  armor.
- Demos: `examples/archive_stream.rs` and `demos/archive.sh` (U1), `demos/multi-recipient.sh`
  (U2), `demos/tamper.sh` (U3), `examples/queue_message.rs` (U11); a page per phase in
  `docs/demos/` with VHS tapes and the GIFs rendered from them. The envelope benchmark (`crates/afterq/benches/envelope.rs`)
  adds small-message and bulk tables to `docs/benchmarks.md`.
- Phase 2 PR review follow-ups (2026-12-12), each with a regression test:
  - `afterq seal -o` writes to a hidden staged file and publishes it only when complete, and
    refuses an output that is the input file (any name, hard links included), so `--force`
    can no longer seal a file onto itself and lose it, and a failed seal leaves an existing
    output as it was.
  - `afterq keygen` writes and syncs both files before publishing either. With `--force` the
    old secret key is moved aside and put back if the new pair cannot be published; without
    it neither file can replace an existing one.
  - `afterq::io::StagedFile` (and `Access`, `sibling_temp_path`), which `open_to_path` and
    the CLI share. `Overwrite::Never` on a file system without hard links reserves the name
    by exclusive creation instead of checking and then renaming; cleanup after a successful
    publish no longer reports an error; the directory is synced after the rename (Unix).
  - `SealWriter` and `ArmorWriter`: any error is final (a retry used to seal the same
    plaintext twice and could finish "successfully"), and one large `write` is taken 64 KiB at
    a time. `Sealer` stays failed after an error, as `Opener` does.
  - `ArmorReader`: a format error is repeated by every later read (it used to become a clean
    end of input), nothing from a rejected line is returned, and a line cut by an inner read
    error is resumed.
  - `OpenReader`: a read into an empty buffer reads nothing and is not end of stream.
  - `armor::Encoder` no longer derives `Debug` (it printed held-back secret key bytes) and
    wipes its scratch; `armor::decode` wipes its output when it fails. The `io` adapters wipe
    their plaintext and key-text buffers and grow them without leaving copies;
    `io::is_limit_exceeded` tells `open_to_vec`'s size limit from other `InvalidInput` errors.
  - CLI: `inspect` and `open` read the first 64 bytes in full before telling armor from
    binary (a pipe can deliver fewer); a repeated `-k` key is reported; the `--require-suite`
    help says what is checked; key files are read without reallocation and wiped.
  - Streaming throughput: full chunks are sealed straight from the input, chunks are opened in
    the caller's output instead of being copied out and wiped, and held-back plaintext is
    wiped with one vectorized fill instead of byte by byte. The bulk benchmark drains its
    output buffer per piece and reports the median of five runs.
  - The fuzzer checks `io::OpenReader` (directly and through `io::ArmorReader`) over a reader
    with short reads and transient errors against one-shot `open`, `io::ArmorReader` against
    `armor::decode`, and `io::SealWriter` over a failing sink.
  - The examples and tests create their temporary directories exclusively under random names
    and remove only those.

- Phase 1 (provisional: the transcript passed an AI review, gate G1a, and awaits expert
  review, G1b; record in `docs/reviews/g1a.md`):
  `docs/SPEC.md` v0 for the `PQE1` wire format, with numbered must-reject rules R1–R25 and the
  transcript as a review packet; `docs/THREAT_MODEL.md` v0.
- One-shot `afterq::seal`, `seal_detached`, `open` and `open_detached` for one recipient, with
  a caller context and a non-exhaustive `OpenPolicy`; recipient keys (`SecretKey`,
  `PublicKey`) with standalone `key_id`; header inspection in `afterq::format`.
- HPKE base mode (RFC 9180) over the L0 traits in `afterq::hpke`, tested with the
  draft-ietf-hpke-pq-05 vectors and the RFC 9180 vectors.
- Chunked payload (STREAM) with the Tink nonce layout, the final-chunk framing of decision
  D1.5 and per-object AEAD limits.
- Registry: stanza type `0x0001` (HPKE), extension types `0x0001` (padding) and `0x8002`
  (trailer), suite IDs, and per-AEAD usage limits. Errors `Malformed` and `NoRecipient`.
- Golden vectors for `PQE1` (`tests/vectors/pqe1/`, provisional), generated and checked by
  `cargo xtask vectors [--check]`, with an annotated object in SPEC.md; the KAT harness opens
  them and re-derives their transcript independently.
- A std-only mutation fuzzer for the header parser and `open` (`cargo xtask fuzz`), run
  briefly in `cargo xtask ci` and as a time-boxed CI job.
- Demo `examples/hello_seal.rs`.
- Golden vectors from the G1a review: `decoy-dek-first` (a stanza that unwraps a different
  DEK, fails `header_mac`, and the next candidate opens) and the mixed-failure vectors
  `r13-before-later-r12`, `r14-before-later-r13` and `r21-before-r20`.
- `afterq` feature `test-support` (not a backend): HPKE key-schedule internals for the KAT
  harness only. Hidden from the docs and outside semver: never enable it in an application.

- Phase 0: Cargo workspace with `afterq-core` (L0 traits, algorithm registry, secret
  types, opaque error; `no_std`), `afterq-backend-rustcrypto` (the first backend), `afterq`
  (public crate; backend selection), `afterq-kat` (known-answer test harness) and `xtask`.
- Algorithm registry with wire IDs, HPKE IDs, private-use and GREASE ranges, payload
  profiles and suites. All identifiers are provisional until Phase 1.
- RustCrypto backend: ML-KEM-768, ML-KEM-1024, X-Wing, AES-256-GCM, ChaCha20-Poly1305,
  XChaCha20-Poly1305, HKDF-SHA256/384, HMAC-SHA256/384, SHA-256/384.
- Known-answer tests from NIST ACVP and CAVP, Wycheproof, the X-Wing draft and RFCs 5869
  and 4231, with provenance and SHA-256 digests in `tests/vectors/manifest.json`; negative
  tests; `cargo xtask kat`.
- Demo `examples/kem_roundtrip.rs` and the first benchmark table, `docs/benchmarks.md`.

### Changed

- **Breaking:** `seal` and `seal_detached` take a `&SealPolicy` after the context; `open` and
  `open_detached` take `&dyn Keys` (a `SecretKey` or a `KeySet`).
- `PublicKey::key_id` is now the first 16 bytes of the fingerprint, which hashes the key family
  before the key (the bytes are unchanged for every registered KEM, because each key family is
  its wire ID); `PublicKey` and `SecretKey` gain key records and armor.
- The streaming reader (`stream::Framer`) keeps a fixed memory bound of one chunk on the wire
  plus the trailer and one byte (G1a finding 2).
- `Error::Malformed` displays as "malformed input": it also covers key records and armor.

- G1a review fixes (no change to the wire bytes). One-shot `open` checks R23 and R25 from the
  payload length before it reserves the plaintext, and reserves fallibly. HPKE `export`
  refuses an over-long length before allocating. `hpke::key_schedule` and the
  `KeySchedule` getters need the `test-support` feature; HPKE nonces are zeroized.
  R18 also refuses, in public, a profile v0 has no key schedule for, and every failure after
  the first unwrap is `Crypto` by construction. `FixedHeader::chunk_size` returns an
  `Option`. SPEC.md states the rule order (one pass over the header; R21 before R20) and makes
  the key-commitment claim computational; THREAT_MODEL.md narrows the timing, identity and
  memory claims.

[Unreleased]: https://github.com/samkerrcode/afterq/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/samkerrcode/afterq/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/samkerrcode/afterq/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/samkerrcode/afterq/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/samkerrcode/afterq/releases/tag/v0.1.0
