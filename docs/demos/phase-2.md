# Phase 2 demos: the CLI, streaming and several recipients

> Experimental, unaudited. Don't use AfterQ to protect real data. The `PQE1` format is
> provisional until its transcript has had an expert review (gate G1b), and every suite is
> `Experimental`, so sealing needs `--allow-experimental` (decision D2.1).

Phase 2 adds the `afterq` command-line tool (`keygen`, `seal`, `open`, `inspect`), streaming
in constant memory, up to 256 recipients per file, suites that constrain their recipients,
an algorithm-status policy on both sides, and armored key files
([ROADMAP.md › Phase 2](../../ROADMAP.md)). Four demos cover use cases U1, U2, U3 and U11.
Everything runs from a clean clone with no accounts or secrets.

| Demo | Use case | Run | Recording (tape) |
|---|---|---|---|
| [CLI quick tour](#cli-quick-tour) | — | the commands below | [GIF](phase-2-cli.gif) ([tape](phase-2-cli.tape)) |
| [Archive stream](#u1-archives-and-backups) | U1 | `demos/archive.sh`, `cargo run --release --example archive_stream` | [GIF](phase-2-archive.gif) ([tape](phase-2-archive.tape)) |
| [Team sharing](#u2-team-file-sharing) | U2 | `demos/multi-recipient.sh` | [GIF](phase-2-multi-recipient.gif) ([tape](phase-2-multi-recipient.tape)) |
| [Tamper evidence](#u3-tamper-evidence) | U3 | `demos/tamper.sh` | [GIF](phase-2-tamper.gif) ([tape](phase-2-tamper.tape)) |
| [Queue messages](#u11-store-and-forward-messages) | U11 | `cargo run --release --example queue_message` | — |

`cargo xtask examples` runs all of them (CI does too, with a 256 MiB archive). The shell
demos need `bash` and build the CLI if the `AFTERQ` variable does not name a binary.

**Recordings.** The GIFs are rendered from the [VHS](https://github.com/charmbracelet/vhs) `.tape` files beside them: after `cargo build --release -p afterq-cli`, `vhs docs/demos/<name>.tape` regenerates `docs/demos/<name>.gif` (VHS needs `ttyd` and ffmpeg 4.0 or newer). Key fingerprints differ on every run. The archive recording uses 256 MiB; the 4 GiB figures below are from a separate run.

## Install the CLI

```sh
cargo install --locked afterq-cli           # the released CLI from crates.io, into ~/.cargo/bin
```

The shell demos below are scripts in the repository. To run them against the installed CLI,
clone the release that `afterq --version` names and set `AFTERQ`:

```sh
git clone --branch vX.Y.Z https://github.com/samkerrcode/afterq && cd afterq   # your version
export AFTERQ="$(command -v afterq)"
```

If `AFTERQ` is unset, the scripts build `afterq` from the clone instead, which is what
`cargo xtask examples` and CI do. The `cargo run --example` demos always build from the
clone. To work on the CLI itself: `cargo install --path crates/afterq-cli`, or run it in place
with `cargo run --release -p afterq-cli -- <command> ...`.

## CLI quick tour

![The CLI quick tour: keygen, the Experimental opt-in, seal, inspect, open, a wrong context](phase-2-cli.gif)

```text
$ afterq keygen -o alice.key
Generated a key pair: X-Wing (hybrid, Experimental).
  secret key:  alice.key (owner-only; keep it private)
  public key:  alice.key.pub (give this to senders)
  fingerprint: 574524b047caa7aeb2693f3f75819594d7a65d20691f70d10aeef55ecb2032df

$ echo "the quarterly numbers" > report.txt
$ afterq seal -r alice.key.pub -c reports/q4 -o report.pqe report.txt
afterq: suite default or a recipient key uses Experimental algorithms (every post-quantum KEM is still a draft or newly standardized); pass --allow-experimental to seal anyway
$ afterq seal -r alice.key.pub -c reports/q4 --allow-experimental -o report.pqe report.txt
$ afterq inspect report.pqe
AfterQ encrypted file (format PQE1, provisional)
  header:      1272 bytes, authenticated by header_mac (not checked: that needs a key)
  payload:     38 bytes, about 1 chunk(s) of up to 65536 bytes
  profile:     aes256gcm-sha256 (0x0001) [Recommended], the profile of suite default
               KDF HKDF-SHA256 [Recommended], AEAD AES-256-GCM [Recommended], MAC HMAC-SHA256 [Recommended]
  recipients:  1
    1. HPKE  KEM X-Wing (hybrid) [Experimental]
             wrap HKDF-SHA256 [Recommended], AES-256-GCM [Recommended]
             key ID 574524b047caa7aeb2693f3f75819594
  extensions:  none
Nothing was decrypted. The header is unauthenticated until a key opens it.
$ afterq open -k alice.key -c reports/q4 report.pqe
the quarterly numbers
$ afterq open -k alice.key -c reports/q3 report.pqe
afterq: open: decryption failed: wrong key or context, or the file was changed or truncated
```

Things to know:

- **The context** (`-c`) names the object: the same bytes are needed to open it, and they
  are not stored in the file. A file moved to another name fails to open.
- **`open -o FILE` is verified:** the plaintext goes to a temporary file that is renamed into
  place only after the whole file has been authenticated. On standard output, `open` holds
  up to 64 MiB in memory until then; `--provisional` streams unverified plaintext instead,
  for consumers that can discard it if the command fails (decision D2.3).
- **Key files** are armored text. Secret key files are created owner-only on Unix
  (elsewhere with the directory's default permissions), are never replaced without
  `--force`, and are **not encrypted at rest** in this version. With `--force`, the old
  secret key is kept until the new pair is in place.
- **`seal -o FILE`** writes the sealed file under a hidden name and renames it into place
  when it is complete.
- **`--force`** replaces an existing output, but `seal` and `open` refuse one that is their
  input, a key file they were given, another secret key file, or a file they cannot check.
  Since 0.2.0, only a regular file is ever replaced, not a directory, a named pipe or a device.
- `-a` writes the encrypted file as armor (`-----BEGIN AFTERQ ENCRYPTED FILE-----`); `open`
  and `inspect` detect armor by themselves.
- `afterq --help` lists every option. Exit status: 0 success, 1 failure, 2 usage error.

## U1: archives and backups

![demos/archive.sh: a 256 MiB file sealed and opened with 1 MiB of peak memory](phase-2-archive.gif)

A large file sealed and opened in constant memory. Two forms:

```sh
demos/archive.sh                                       # the CLI, 256 MiB
SIZE_MIB=4096 demos/archive.sh                          # 4 GiB (needs ~12 GiB free)
cargo run --release --example archive_stream            # the library, 256 MiB
cargo run --release --example archive_stream -- --mib 4096
```

The example generates its plaintext on the fly, seals it through `io::SealWriter` into a
file, opens it with the verified `io::open_to_path`, compares the result with the generator,
shows that a truncated archive leaves no file, and checks that resident memory stays flat.
The 4 GiB run, on the machine in [docs/benchmarks.md](../benchmarks.md):

```text
AfterQ Phase 2 demo: archive stream, 4096 MiB (experimental, unaudited)

sealed   4294967296 bytes -> 4296017144 bytes in 11.5 s (355 MiB/s)
opened   4294967296 bytes in 12.4 s (330 MiB/s), verified before publication

  [ok] the restored file is byte-for-byte the original
  [ok] a truncated archive fails (Error::Crypto) and leaves no file

peak resident memory 1.8 MiB (at start 1.1 MiB) for a 4096 MiB stream
  [ok] memory stays flat: growth under 48 MiB

PASS
```

`/usr/bin/time -l` reported a maximum resident set of 1.9 MB for the same run. The speed
here includes writing and reading the files; the bulk table in the benchmarks has the
in-memory streaming rate.

## U2: team file sharing

![demos/multi-recipient.sh: one file, three recipients with three KEMs](phase-2-multi-recipient.gif)

```sh
demos/multi-recipient.sh
```

Three people with three different post-quantum KEMs (X-Wing, ML-KEM-768, ML-KEM-1024) get one
file; each opens it, an outsider and a wrong context cannot, and `Cnsa2` refuses an X-Wing
recipient (decision D2.6). An excerpt:

```text
  recipients:  3
    1. HPKE  KEM X-Wing (hybrid) [Experimental]
             wrap HKDF-SHA256 [Recommended], AES-256-GCM [Recommended]
             key ID edff9928cb2195e87bbf5f6f30eb8d7e
    2. HPKE  KEM ML-KEM-768 (post-quantum) [Experimental]
             wrap HKDF-SHA256 [Recommended], AES-256-GCM [Recommended]
             key ID e4b20370cc14caa17c51905c84f447e0
    3. HPKE  KEM ML-KEM-1024 (post-quantum) [Experimental]
             wrap HKDF-SHA256 [Recommended], AES-256-GCM [Recommended]
             key ID 88ba623c5838a9c4eba35108c1980b5c
  extensions:  none
Nothing was decrypted. The header is unauthenticated until a key opens it.

Each recipient opens it; someone else cannot
  [ok]   alice opens it
  [ok]   alice has the plan
  [ok]   bob opens it
  [ok]   bob has the plan
  [ok]   carol opens it
  [ok]   carol has the plan
  [ok]   mallory's key is not addressed
         afterq: open: the file is not addressed to any of the given keys
  [ok]   the right key with the wrong context fails
         afterq: open: decryption failed: wrong key or context, or the file was changed or truncated

A suite constrains its recipients: Cnsa2 seals only to ML-KEM-1024
  [ok]   cnsa2 refuses an X-Wing recipient
         afterq: suite cnsa2 does not seal to X-Wing keys (alice.key.pub); it takes ML-KEM-1024
$ afterq seal -s cnsa2 -r carol.key.pub --allow-experimental -o cnsa.pqe plan.txt
  [ok]   carol opens it, requiring the suite
  [ok]   a Default file is refused when cnsa2 is required
         afterq: open: refused by policy (an algorithm's status, the required suite, or the unwrap budget)

PASS
```

## U3: tamper evidence

![demos/tamper.sh: every change, truncation and swap fails and leaves no output](phase-2-tamper.gif)

```sh
demos/tamper.sh
```

A 200 KB file (three 64 KiB chunks) is changed in every way a storage adversary can: header
fields, `header_mac`, payload bits, the last tag, truncation, a dropped last chunk, appended
bytes, swapped chunks, and two whole objects swapped. Every case fails, and none leaves an
output file:

```text
Changed bytes
  [ok]   chunk size out of range (2^21): rejected before any key is used
         afterq: open: not a valid AfterQ file or key (malformed)
  [ok]     ... and leaves no output file
  [ok]   chunk size 2^16 changed to 2^17 (header_mac fails)
  [ok]   payload nonce changed (header_mac fails)
  [ok]   header_mac changed
  [ok]   a payload bit in the first chunk
  [ok]   the last tag
Truncation, extension and reordering
  [ok]   one byte cut from the end
  [ok]   the last chunk dropped
  [ok]   a byte appended
  [ok]   chunks 1 and 2 swapped
Object swap: two files sealed to the same key, each bound to its own name
  [ok]   invoice 43's file opened as invoice 42
         afterq: open: decryption failed: wrong key or context, or the file was changed or truncated
  [ok]   each opens under its own name
PASS
```

(Each case also prints its error and `... and leaves no output file`; trimmed here.)
Parsing errors before any key is used say what is wrong; everything after the first unwrap
is one opaque error by design.

## U11: store-and-forward messages

```sh
cargo run --release --example queue_message
```

Small events sealed into a local directory queue. The context binds each envelope to its
tenant, queue and message ID, with each field length-prefixed so that no two field lists
encode alike. A redelivered message is dropped by its ID (AfterQ gives no freshness; replay
handling is the application's), and an envelope renamed to another message ID fails:

```text
consumer: reading the queue directory
  msg-0001.pqe: delivered 256 bytes
  msg-0002.pqe: delivered 256 bytes
  msg-0002.redelivered.pqe: duplicate of msg-0002, dropped
  msg-0099.pqe: refused (cryptographic operation failed)

  [ok] msg-0001 and msg-0002 delivered once each, with their events
  [ok] an envelope moved to another message ID fails (Error::Crypto)
  [ok] the same envelope under another queue fails (Error::Crypto)
  [ok] length prefixes keep field boundaries: ("ab", "c") and ("a", "bc") differ
  [ok] the audit key opens the same envelope

One-shot seal and open of a 256-byte event (median of 101, this machine):

| Suite | Recipients | Envelope bytes | Overhead | Seal | Open |
|---|--:|--:|--:|--:|--:|
| Default | 1 | 1544 | 1288 | 146 µs | 187 µs |
| Default | 4 | 5144 | 4888 | 546 µs | 203 µs |
| Embedded | 1 | 1512 | 1256 | 46 µs | 51 µs |
| Embedded | 4 | 5016 | 4760 | 148 µs | 66 µs |
```

Every suite at 1 and 4 recipients is in [docs/benchmarks.md › Envelopes](../benchmarks.md#envelopes).

## The library behind it

```rust
use afterq::{OpenPolicy, Opener, SealPolicy, Sealer, SecretKey, Suite};

let alice = SecretKey::generate_for(Suite::Default)?;
let bob = SecretKey::generate(afterq::KemId::ML_KEM_1024)?;

// Seal in pieces to two recipients.
let mut sealer = Sealer::new(
    Suite::Default,
    &[alice.public_key(), bob.public_key()],
    b"reports/q4",
    &SealPolicy::allow_experimental(),
)?;
let mut sealed = Vec::new();
sealer.update(b"the quarterly ", &mut sealed)?;
sealer.update(b"numbers", &mut sealed)?;
sealer.finish(&mut sealed)?;

// Open in pieces. Output is provisional until finish returns Ok.
let mut opener = Opener::new(&bob, b"reports/q4", &OpenPolicy::default())?;
let mut plaintext = Vec::new();
for piece in sealed.chunks(1000) {
    opener.update(piece, &mut plaintext)?;
}
opener.finish(&mut plaintext)?;
assert_eq!(plaintext, b"the quarterly numbers");
```

Sources: [crates/afterq-cli](../../crates/afterq-cli), [demos/](../../demos),
[examples/archive_stream.rs](../../examples/archive_stream.rs),
[examples/queue_message.rs](../../examples/queue_message.rs).
