# Threat model, v0

> **Status: v0, updated for Phase 2.** It covers layer 1: one-shot and streaming `seal` and
> `open` of a `PQE1` object to one or more recipients, key records and armor, and the
> command-line tool; it records decision D1.9. It starts from
> [DESIGN.md › Security scope](DESIGN.md#security-scope) and is completed in Phase 8. AfterQ
> is experimental and unaudited.

## Assets

| Asset | Property wanted |
|---|---|
| The plaintext of a sealed object | Confidentiality now and after large quantum computers exist; integrity |
| The DEK of an object | Never leaves memory; one DEK per object; wiped after use |
| Recipient secret keys (seeds) | Held by the application or, from Phase 4, the keyring. AfterQ wipes its in-memory copies. The CLI stores them as unencrypted key files (SPEC.md § 5.3), owner-only on Unix and with the directory's default permissions elsewhere (expert review #17), never replaced without `--force`; with it, the old key is kept aside until the new pair is in place and put back if publishing fails. `seal` and `open` never replace a key file they were given, nor, as far as they recognize one, any other secret key (Residual risk 10) |
| Plaintext on disk | `afterq open -o` and `io::open_to_path` put plaintext at the destination only after the whole object is authenticated; the file is owner-only on Unix. Until then it is in a hidden file, owner-only on Unix, next to the destination (`.NAME.afterq-…`). AfterQ tries to remove it on any error; it stays if that removal fails or the process is killed (see Residual risks) |
| The input of `afterq seal` and `afterq open` | Never replaced by the command's own output: an output that is the input file under any name is refused, and an output is published only once complete |
| Object identity | An object opens only as the object the caller asked for (through the caller context) |
| The reading process | Bounded memory and work on any input, no crash |

## Adversaries

| | Adversary | Can |
|---|---|---|
| A1 | **Harvest now, decrypt later** | Record objects today and attack them later with a cryptographically relevant quantum computer |
| A2 | **Storage or network** | Read, change, truncate, reorder, duplicate, swap or restore any stored or transmitted bytes: whole objects, headers, payloads, chunks. Holds no recipient key |
| A3 | **Malicious sender** | Choose every byte of an object it seals, including the profile, the stanzas and a different DEK for each stanza |
| A4 | **Hostile input** | Feed any bytes to the parser and to `open`, aiming at a crash, unbounded memory or work, or an error that leaks something |
| A5 | **Malicious recipient** | Holds the DEK of every object sealed to it and can seal new objects to anyone's public key |
| A6 | **Local timing observer** | Measure how long `seal` and `open` take |

## What v0 claims

| Against | Claim | Mechanism (SPEC.md) |
|---|---|---|
| A1 | Payloads and DEKs stay confidential | HPKE with ML-KEM or X-Wing (§ 6.4); 256-bit symmetric keys throughout |
| A2 | Any change to an object is detected before plaintext is released: header bytes, chunk order, truncation, trailing bytes | `header_mac` over every header byte (§ 6.3); STREAM chunks with counter and last flag (§ 4); one-shot `open` returns only after every chunk verifies |
| A2 | Two complete objects sealed to the same key cannot be swapped, **if** the caller gives them different contexts. This protects existing objects; it does not authenticate where an object came from (see *Sender authentication* under Non-goals) | The context is in every subkey; a mismatch fails `header_mac` (§ 6.2, D1.4) |
| A2 | A stanza cannot be moved to another object | HPKE `info` contains the fixed header with the object's unique payload nonce (§ 6.4) |
| A3 | Every reader who gets past `header_mac` sees the same plaintext or the same failure. A malicious sender can still make some recipients fail outright | Key commitment through `header_mac` (§ 6.7): a computational claim, under collision-resistance assumptions on HKDF and HMAC beyond their PRF security. In full play since Phase 2, which seals to up to 256 recipients |
| A1 | No recipient set weakens a file: a post-quantum file never also has a classical-only stanza, and a `Cnsa2` file wraps only to ML-KEM-1024 | The post-quantum recipient rule and the suite's recipient KEMs, checked by `seal` (§ 7, D2.6); a caller can require a suite when opening (R18, R20) |
| A4 | No crash; memory bounded by the input length (one-shot `open` holds the input and a plaintext no longer than it) or, for the streaming opener, by the header (≤ 1 MiB) plus one chunk on the wire plus one byte, with every length in the header checked against a limit before allocation; work bounded by the stanza count and the caller's unwrap budget over all its keys | Rules R1–R21 (§ 8); limits (§ 9); R23 and R25 checked from the payload length before the plaintext is reserved; the bounded reader (§ 4.2); key records K1–K4 and strict armor A1–A4 (§ 5); fuzzing, with the streaming opener checked against one-shot `open` |
| A2 | A truncated or changed stream never becomes a verified output | `finish` authenticates the last chunk; the verified paths hold plaintext back until then (D2.3). Output of the streaming `Opener` before `finish` is provisional and documented as such |
| A4 | Errors reveal nothing secret | Errors before the first unwrap depend only on the header, the caller key's public half and the policy; everything after is one opaque `Crypto` error (§ 8) |
| A6 | AfterQ's own code does not branch on, or index by, secret key material or the DEK | Constant-time MAC comparison. Timing does show how far `open` got, which depends on the caller's context (see below). Primitives inherit the backend's claims |

## Non-goals

These are outside what layer 1 gives. The README states them (decision D2.4).

- **Freshness and rollback (decision D1.9).** Layer 1 gives identity through the context and
  **does not give freshness**. An old object or header that was once valid for the same
  context still opens. An adversary who controls storage can restore it, including after a
  recipient was removed by a rewrap. Detecting that needs state the adversary cannot roll
  back; Phase 4 offers it as an optional manifest (DESIGN.md › Object identity and freshness).
- **Rewrap is not revocation.** Rewrap keeps the DEK. A removed recipient who kept the DEK, or
  an old header, can still read the payload. The response to a compromised key is re-seal.
- **Sender authentication.** HPKE base mode does not authenticate the sender: anyone with a
  recipient's public key can seal to it. Signatures arrive in Phase 6.
- **Secret keys at rest.** Key files are protected by file permissions only; anyone who can
  read a secret key file can open everything sealed to it. Passphrase or hardware
  protection belongs to the keyring (Phase 4).
- **Provisional streaming output.** A consumer of the streaming `Opener` (or `afterq open
  --provisional`) that acts on plaintext before `finish` succeeds can act on a truncated
  object. The verified paths exist for consumers that cannot hold back.
- **What a recipient does with the DEK (A5).** A recipient can decrypt, re-encrypt, or forge
  a different object for the other recipients of a multi-recipient object. Only a signature
  rules out the last.
- **Recipient anonymity.** `key_id` is in clear, so objects sealed to the same key are
  linkable, and the stanzas show how many recipients there are and which KEMs they use.
- **Hiding the length.** The payload length and the chunk count are visible.
- **Session properties.** No forward secrecy, no replay detection, no ordering between
  objects. This is not a session protocol (DESIGN.md › Small messages).
- **Compromise of the machine** that seals or opens, a broken random number generator, and
  side channels inside a backend beyond what its upstream claims.

## Assumptions

- The backend's random number generator is a CSPRNG. A repeated DEK or payload nonce breaks
  the object's confidentiality.
- ML-KEM and X-Wing are IND-CCA secure; HKDF and HMAC are PRFs; the AEADs are secure within
  their limits; HPKE base mode is IND-CCA secure with these KEMs. **For key commitment only
  (A3):** HKDF is collision resistant in its inputs and HMAC in its key, at full output
  length, when the adversary chooses the inputs (SPEC.md § 6.7). X-Wing and the HPKE-PQ codepoints are drafts
  (STANDARDS.md).
- **The caller chooses contexts that identify objects.** If two objects share a context (for
  example the empty context everywhere), A2 can swap them. Contexts hold stable identity only
  (tenant, object ID, purpose), never a key version, so they survive rotation.
- Wiping secrets is best effort: AfterQ zeroizes its own buffers but cannot clear copies made
  by the operating system (swap, core dumps) or by the compiler. This includes the `std`
  adapters' plaintext and key-text buffers, which grow without leaving copies; buffers the
  caller passes in (the output of `Opener::update`, the plaintext `open` or `open_to_vec`
  returns) are the caller's to wipe. In Python nobody can: decrypted data and exported keys are
  `bytes` objects, which can't be wiped reliably.

## Error and timing notes

- **What a caller learns from errors.** `Malformed`, `UnknownAlgorithm`, `Unsupported`,
  `Policy` and `NoRecipient` are decided on public data. `NoRecipient` says that no stanza
  names the caller's key, which anyone can see by reading the header if they know the key
  (SPEC.md reviewer question 7). Locally that is harmless. A service that passes it on to
  remote callers tells them whether an object was sealed to the key the service uses, which
  can reveal that key to a caller who did not already know it; such a service should report
  `NoRecipient` and `Crypto` the same way.
- **Contexts are identifiers, not secrets.** Anyone can seal to a public key, so an adversary
  who can submit objects to a service and see whether they open already learns whether a
  guessed context is the one the service supplies: the plain result of `open` is a
  context-equality oracle. Never put a secret in a context.
- **Where a `Crypto` failure happened** can show in timing: a failed unwrap or `header_mac`
  returns before any chunk is processed, and a failed chunk after the earlier chunks. That
  depends on bytes the adversary chose and on whether the caller's context matches, both
  already visible in the result of `open`; it does not depend on the bits of the secret key
  or the DEK beyond that. AfterQ adds no dummy work to hide it. ML-KEM and X-Wing
  decapsulation never fail on a malformed ciphertext (implicit rejection); the HPKE open of
  `wrapped_dek` fails instead.
- **Work per open** is at most one parse of a header of at most 1 MiB, at most `max_unwrap_attempts`
  (default 16) decapsulations, and one pass over the payload.

## Residual risks to review

1. The transcript (SPEC.md § 6) is our own composition. It has had an AI review (gate G1a,
   2026-12-11; [record](reviews/g1a.md)) but no expert review (G1b), so `PQE1` stays
   provisional.
2. X-Wing and the HPKE codepoints for ML-KEM are drafts; their wire IDs are private use.
3. Fuzzing is mutation-based and not coverage-guided (ROADMAP task 18).
4. There is no automated constant-time testing yet (Phase 8).
5. ~~The non-seeking reader does not keep its memory bound.~~ Resolved in Phase 2: the
   reader holds at most `F + T + 1` bytes, tested byte by byte, in irregular pieces and as
   one slice (SPEC.md § 4.2); a 4 GiB stream opens with a peak resident set under 2 MB.
6. Releasing chunk-authenticated plaintext before `finish` (D2.3) is a deliberate trade-off,
   awaiting expert review (issue #10).
7. Fingerprints survive a draft-to-final codepoint change through the key family (D2.2);
   whether one key may be used under both codepoints is awaiting expert review (issue #11).
8. **Verified output and a killed process.** `io::open_to_path` writes unverified plaintext
   to a hidden file in the destination directory (owner-only on Unix; elsewhere with the
   directory's default permissions) and tries to remove it on any error. The removal is
   best effort: if it fails the file stays, and a process killed by `SIGKILL`, by `SIGINT`
   without a handler, or by a power loss cannot remove it at all. Unverified plaintext is never put under the destination name. The same
   holds for the CLI's staged sealed files and key files, and for the old secret key that
   `keygen --force` keeps aside until the new pair is published (`.NAME.afterq-old-…`;
   0.1.0 used the staged form, `.NAME.afterq-…`).
   Mitigated, not removed (issue #13): `io::leftover_files` lists entries with these names,
   and `afterq open -o`, `seal -o` and `keygen` warn about any they find for their output.
   This goes by name only. A match does not show that a file is abandoned, that AfterQ made
   it, or what it holds: a running command's files match too, and so does a published
   file's second name if removing that name after the hard link failed. `StagedFile::publish`
   and `open_to_path` report that failure in their result (`PublishOutcome::leftover`, issue
   #68), because only they know which hidden name was used, and the CLI warns about it (issue
   #30). An application that ignores it and later deletes only the destination leaves the
   plaintext on disk. The result reports the failed removal, not a later look at the name, so
   the CLI says to check the published file before removing the hidden name. No warning is no guarantee either: a directory that cannot be listed is reported, but names are
   compared exactly (not case-insensitively). Nothing restores these files, and only
   `afterq leftovers --delete` deletes any (below), because a kept-aside key may be the only
   copy of a key that existing files need. The
   CLI says to check a kept-aside key's fingerprint with `afterq inspect` before restoring
   it, and never to delete either key until it is known to be unneeded.
   `afterq leftovers FILE` gives the same report without writing anything (issue #28).
   `afterq leftovers --delete FILE` (decision R5) deletes the regular files among them whose
   names are not the kept-aside form and whose contents show no sign of a secret key: neither
   the armor label anywhere, nor the start of a key record. It keeps what it cannot examine
   and what changes while it is examined. Limits:
   - It assumes that nobody hostile can write to the directory. It skips symbolic links and,
     just before deleting, checks that the name still belongs to the file it read (on Unix by
     device and inode, elsewhere by length and time only), but the check and the deletion are
     two steps. Someone who can swap the file in between can also delete keys directly.
   - It cannot tell a running command's file from an abandoned one, so it should not run while
     another command writes `FILE` or `FILE.pub`. If it deletes the file before the command
     publishes it, that command fails and does not replace its destination. It does not undo
     a completed publication.
   - Deleting is not a secure erase: the contents may be recoverable from the disk.

   A `keygen --force` killed after it published the new secret key and before the new public
   key leaves `FILE` and `FILE.pub` from different pairs: data sealed to that `FILE.pub` needs
   the kept-aside key. `afterq inspect` on either file and the next `keygen` compare the two
   and say so. `seal` and `open` do not check. `keygen --force` still replaces a mismatched
   pair: it deletes the secret key that was in `FILE` once the new pair is in place, and the
   warning says so, but it does not remove a key kept aside earlier.
9. **Publishing without hard links.** `Overwrite::Never` links the finished file into place,
   which fails if the name exists. Where the file system has no hard links it reserves the
   name by exclusive creation and renames over the reservation: a process that deletes the
   reservation and puts its own file there in that moment would have it replaced. A
   process killed between the reservation and the rename leaves it as an empty
   file (owner-only on Unix) under the destination name. Later commands refuse that name
   without `--force`, and the CLI says that an empty file there may be such a placeholder
   (issue #30).
10. **`--force` and the wrong destination** (issue #67). Authenticating the input does not help
   if the destination is the mistake. Before anything is staged, `seal` and `open` refuse an
   existing output that is their input or a `-r` or `-k` file under any name (compared by
   identity, whatever it holds), that starts as a secret key file does, or that they cannot
   compare or read. `keygen` refuses if `FILE.pub` holds a secret key or cannot be read.
   Limits:
   - A secret key that the command was not given is recognized by the first bytes only: the
     armor's `BEGIN` line or the start of a key record. A key with a damaged start, or further
     inside another file (an archive, a note, another tool's format), is not, and `--force`
     replaces it.
   - These checks come before the work, so the command also remembers what was at the
     destination, and with `--force` compares again just before publishing (issue #73). If that
     is no longer the same, unchanged file, it refuses and tries to delete the new output. As
     after any failure, that can fail and leave the hidden file, which for `open` holds
     decrypted data (risk 8). If nothing was
     there, publishing itself refuses a file that has appeared, in one step (risk 9 has the
     exception, on file systems without hard links). To replace a file takes two steps, the
     comparison and the rename, and `std` cannot join them: a file that takes the name between
     them, after the output has been synced, is still replaced. `keygen` moves the old secret key
     aside before it compares it, so it deletes no other file. If it fails after publishing the
     new secret key, it compares `FILE` with that key before it removes it or puts the old one
     over it, with the same gap between the two steps. If another file is there, it leaves that
     file, and says where it keeps the old key.
   - "The same file" is judged by device and inode (on Unix), size and modification time. A
     change that keeps all of these, made by someone who sets the time back, is not noticed.
     Elsewhere only size and time are compared.
   - On Windows, `std` gives no file identity (issue #14), so two names count as one file if
     their size, times and attributes agree and the output cannot be opened exclusively while
     the input is open. Standard input whose file information cannot be read counts as a pipe
     or a console, so if it is a redirected file after all, it is not protected.
   - `seal`, `open` and `keygen` replace only a regular file, a link to one, or a link to
     nothing (issue #74). They refuse anything else, such as a named pipe, a device or a link
     to a directory.
   - Only the CLI checks. `io::open_to_path` and `StagedFile::publish` with `Overwrite::Allow`
     replace whatever is there. An application can make its own check with
     `StagedFile::publish_checked`.

## What later phases add

| Phase | Changes to this model |
|---|---|
| 2 | Done: several recipients and the post-quantum recipient rule (A3 key commitment fully in play); suites that constrain recipients (D2.6); streaming with explicitly provisional output and verified paths (D2.3); the `Experimental` opt-in for sealing (D2.1); key records and strict armor; the CLI |
| 4 | Keyring and rewrap: the rewriter authenticates the complete header and supplies the context; optional freshness manifest; candidate limits per `key_id` |
| 6 | Sender signatures in the trailer; an expected-signer policy |
| 8 | This document completed; constant-time tests; fuzz corpus in CI |
