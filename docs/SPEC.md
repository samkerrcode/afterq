# `PQE1` wire format, v0

> **Status: released wire format; cryptographic assurance provisional.** Wire compatibility:
> fixed since 0.1.0. Security: experimental, unaudited, awaiting independent review.
>
> This is the first version of the specification (ROADMAP Phase 1;
> Phase 2 added key records and armor in § 5, several recipients and the seal policy in § 7,
> and key sets and a required suite in § 8, none of which changes an object's bytes). The
> transcript (§ 6) is our own composition of standard parts. It has passed an AI review
> (gate G1a, 2026-12-11, [record](reviews/g1a.md)) and is **awaiting expert review** (G1b;
> decisions D1.3–D1.5). Since 0.1.0 this format has shipped, so its bytes, its registry
> assignments and its golden vectors are **fixed**: what is provisional is the assurance, not
> the bytes. An expert finding may lead to a successor format with a new magic (`PQE2`) that
> later releases write instead, and a later 0.x release may stop opening `PQE1` under the
> migration rule; it never redefines `PQE1`. Freeze what has shipped, not what the format is
> allowed to become: new algorithms, stanza types and extensions arrive through the extension
> points (DESIGN.md › Extension points) (decision D2.5, as amended for 0.1.0;
> [ROADMAP.md › Stability promises](../ROADMAP.md#stability-promises-for-embedding)).
> AfterQ is experimental and unaudited: don't use it to protect real data.

This document is authoritative for bytes. [DESIGN.md](DESIGN.md) explains why the format
looks the way it does; where the two disagree, this document wins and DESIGN.md is a bug.
Registry values and the documents they come from are in [STANDARDS.md](STANDARDS.md).

Contents: [1 Conventions](#1-conventions) · [2 Object](#2-object) ·
[3 Header](#3-header) · [4 Payload](#4-payload) · [5 Recipient keys](#5-recipient-keys) ·
[6 Transcript](#6-transcript-the-review-packet) · [7 Sealing](#7-sealing) ·
[8 Opening and must-reject rules](#8-opening-and-must-reject-rules) · [9 Limits](#9-limits) ·
[10 Rewriting](#10-rewriting) · [11 Registry values](#11-registry-values-used-by-v0) ·
[12 Decisions recorded here](#12-decisions-recorded-here) ·
[13 Golden vectors and an annotated object](#13-golden-vectors-and-an-annotated-object)

## 1. Conventions

- `‖` is concatenation. `u8`, `u16`, `u32` are unsigned integers of 1, 2 and 4 bytes,
  **big-endian**. `u16(x)` is `x` encoded as a `u16`. `x[a..b]` is bytes `a` (inclusive) to
  `b` (exclusive).
- Every length on the wire has a fixed width, so every value has exactly one encoding. There
  are no varints (decision D1.1, open question 11).
- **Must reject** rules are numbered R1–R25 (§ 8). Tests, vectors and error messages cite
  them by number. A reader rejects anything this document does not define.
- Identifiers are 16-bit registry values (§ 11). `0x0000` is never assigned; `0xFE00`–`0xFEFF`
  is private use (draft algorithms); the 16 values `0x?A?A` are GREASE (RFC 8701 pattern)
  and are never assigned.
- `Nk`, `Nn`, `Nt` are the payload AEAD's key, nonce and tag lengths; `Nm` and `Nh` are the
  header MAC's key and tag lengths. The payload profile (§ 11) fixes all five.

## 2. Object

An object is a **header** followed by a **payload**, and, only when the `TRAILER` flag is
set, a **trailer**:

```text
object = header ‖ payload [‖ trailer]
```

- **Attached** placement stores the object as one byte string. **Detached** placement
  stores the header and the payload (with any trailer) as two byte strings. The bytes are
  identical: attached is the concatenation of detached, and nothing in the payload depends on
  where the header is kept (decision D1.7). A detached header is exactly `header_len` bytes
  (R7).
- The header can be replaced without touching the payload: chunks authenticate only the
  32-byte fixed header (§ 4), never the stanzas. This is what makes header-only rewrap
  possible (DESIGN.md › Header placement).

## 3. Header

```text
header       = fixed_header      32 bytes
             ‖ header_len        u32     length of the whole header, fixed header to header_mac
             ‖ stanza_count      u16     1 ..= 256
             ‖ stanza*                   stanza_count times
             ‖ ext_count         u16     0 ..= 64
             ‖ extension*                ext_count times, types strictly increasing
             ‖ header_mac        Nh bytes

stanza       = stanza_type u16 ‖ stanza_len u32 ‖ body (stanza_len bytes)
extension    = ext_type u16    ‖ ext_len u32    ‖ body (ext_len bytes)
```

### 3.1 Fixed header

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 4 | `magic` = `50 51 45 31` ("PQE1") | The only version indicator. A change to anything in this document that an existing reader would misread gives a new magic (`PQE2`); there is no version byte (decision D1.1, open question 12) |
| 4 | 2 | `profile` | Payload profile ID (§ 11). Fixes the KDF, payload AEAD and header MAC for the life of the object |
| 6 | 1 | `chunk_log2` | Chunks hold `2^chunk_log2` plaintext bytes; 10 ..= 20 (1 KiB to 1 MiB); writers use 16 (64 KiB) by default |
| 7 | 1 | `flags` | Bit 0 (`0x01`) `TRAILER`: a trailer follows the payload (§ 4.4). Bits 1–7 are reserved and must be zero |
| 8 | 24 | `payload_nonce` | Fresh random bytes for every object; the key-schedule salt (§ 6) |

The fixed header is the AAD of every chunk and an input to every subkey and to the HPKE
`info` of every stanza.

### 3.2 `header_len`

`header_len` is the length of the whole header, from the first byte of `magic` to the last
byte of `header_mac`. It lets a reader bound its allocation, find the payload and split off a
detached header without parsing stanzas. It is outside the fixed header because rewrap
changes it, and it is covered by `header_mac`. (DESIGN.md's draft counted from `header_len`
onwards; counting from the start makes `header ‖ payload` splittable at `header_len`.)

The smallest possible value is `40 + Nh` (no stanzas, no extensions); the largest a reader
accepts is 1 MiB (R6).

### 3.3 Stanzas

A stanza gives one recipient a way to recover the DEK. Stanzas appear in the order the
writer chose. A reader must not depend on the order except as the order in which it tries
candidates (§ 8). The same key may appear in more than one stanza.

A reader parses a stanza whose type it knows; it skips a stanza of any other type, without
error, as opaque bytes. Both are covered by `header_mac`.

**Type `0x0001`, HPKE.** The DEK wrapped for one recipient public key with HPKE base mode
(§ 6.4):

```text
hpke_body = kem_id u16 ‖ kdf_id u16 ‖ aead_id u16 ‖ key_id (16 bytes)   the stanza metadata (22 bytes)
          ‖ enc_len u16 ‖ enc (enc_len bytes)                           the KEM ciphertext
          ‖ wrapped_len u16 ‖ wrapped_dek (wrapped_len bytes)           HPKE ciphertext of the DEK
```

- `kem_id`, `kdf_id`, `aead_id` are AfterQ **wire IDs** (§ 11). HPKE computations use the
  corresponding HPKE codepoints from the registry.
- `key_id` is 16 opaque bytes to the format, a lookup hint, never trusted (§ 5.2).
- The body must parse exactly, with nothing left over (R10). `enc_len` must equal the KEM's
  ciphertext length and `wrapped_len` must be `32 + Nt(aead_id)` (R20).

### 3.4 Extensions

Bit 15 of `ext_type` is the **critical** bit. A reader rejects an unknown critical extension
(R13) and skips an unknown non-critical one. Types are **strictly increasing** as `u16`
values (R12), which also rules out duplicates. Registered types have unique low 15 bits, so a
type and the same type with the critical bit flipped never both mean something.

| Type | Name | Critical | Body | Use |
|---|---|---|---|---|
| `0x0001` | `padding` | no | any number of `0x00` bytes, nothing else (R14) | Lets a rewritten header keep its length, for in-place rewrap of attached objects (D1.7) |
| `0x8002` | `trailer` | yes | `trailer_type u16 ‖ trailer_len u32`, exactly 6 bytes, `trailer_len` 1 ..= 65536 (R14) | Declares the trailer (§ 4.4). Present exactly when the `TRAILER` flag is set (R16) |

### 3.5 `header_mac`

`Nh` bytes: the profile's MAC, untruncated, over every header byte before it (§ 6.3).

### 3.6 GREASE

Writers may add stanzas of a GREASE stanza type (`0x0A0A`, `0x1A1A`, … `0xFAFA`) and
extensions of a **non-critical** GREASE type (`0x0A0A` … `0x7A7A`), with any body, to keep
readers honest about skipping. A critical GREASE type (`0x8A8A` … `0xFAFA` as an extension)
must be rejected, like any unknown critical extension. The golden vectors include both
cases.

### 3.7 Sizes

| Recipient | Stanza bytes | Header with one stanza, no extensions |
|---|---|---|
| X-Wing (`Default`, `DefaultXChaCha`) | 6 + 22 + 2 + 1120 + 2 + 48 = 1200 | 32 + 4 + 2 + 1200 + 2 + 32 = **1272** |
| ML-KEM-768 (`Embedded`) | 1168 | **1240** |
| ML-KEM-1024 (`Cnsa2`, `Nh` = 48) | 1648 | **1736** |

The payload adds `Nt` = 16 bytes per chunk, so a 32-byte message sealed with `Default` is
1272 + 32 + 16 = 1320 bytes. Each additional recipient adds one stanza.

## 4. Payload

### 4.1 Chunks

The plaintext is split into chunks of `C = 2^chunk_log2` bytes. Every chunk but the last
holds exactly `C` bytes; the last holds 1 to `C` bytes, and 0 bytes only when it is the only
chunk (an empty plaintext). So a plaintext of `P` bytes has exactly one encoding, with
`n = max(1, ⌈P / C⌉)` chunks.

Chunk `i` (counting from 0) is sealed with the profile's AEAD (§ 6.5):

```text
chunk_i = AEAD.Seal(payload_key, nonce_i, aad = fixed_header, plaintext_chunk_i)   len + Nt bytes
nonce_i = nonce_prefix ‖ u32(i) ‖ u8(last)      last = 1 for chunk n-1, else 0
payload = chunk_0 ‖ chunk_1 ‖ … ‖ chunk_(n-1)
```

The payload length is `P + n·Nt`. The last-chunk flag is an input to the nonce, not a byte on
the wire. This is the STREAM construction (Hoang, Reyhanitabar, Rogaway and Vizár,
CRYPTO 2015) with the nonce layout of Tink's AES-GCM-HKDF streaming AEAD.

### 4.2 Reading without seeking (decision D1.5)

Let `F = C + Nt` be the size of a full chunk on the wire and `T` the declared trailer length
(0 without a trailer). A reader that cannot seek:

1. Buffers input. While it holds **more than `F + T` bytes**, the first `F` bytes are a chunk
   that is not the last: it opens chunk `i` with `last = 0`, releases nothing yet if it
   promises verified output (DESIGN.md › Opening), and continues with `i + 1`.
2. At end of input it holds `L` bytes, `L ≤ F + T`. The last `T` are the trailer; the first
   `L − T` are the last chunk, opened with `last = 1`. It rejects (R23) if `L − T < Nt`, or if
   `L − T = Nt` (an empty last chunk) and `i > 0`.

So it never holds more than `F + T + 1` bytes, and it knows a chunk is not the last before it
opens it. A reader that knows the payload length `L_p` up front reaches the same split:
`n = 1` if `L_p ≤ F`, else `n = ⌈L_p / F⌉` with a last chunk of `L_p − (n − 1)·F` bytes.

**Byte examples** with `chunk_log2 = 10` (`C` = 1024, `F` = 1040), `Nt` = 16, and a
hypothetical 48-byte trailer (v0 registers no trailer type, so a v0 reader refuses every
object with a trailer: R17; the columns show the framing the reservation commits to):

| Plaintext | Chunks (plaintext bytes) | Payload | With a 48-byte trailer | What a non-seeking reader does |
|---|---|---|---|---|
| 0 bytes | one: 0, last | 16 | 64 | Holds 16 (64) bytes at end of input; the last chunk is a bare tag, allowed because it is chunk 0 |
| 100 bytes | one: 100, last | 116 | 164 | Holds 116 (164); last chunk 116 bytes |
| 1024 bytes (exactly full) | one: 1024, last | 1040 | 1088 | Holds 1040 (1088) = `F + T` at end of input, never more: the full chunk is the last |
| 1025 bytes | 1024; 1, last | 1057 | 1105 | Once it holds 1041 (1089) bytes, chunk 0 is not the last; at end of input 17 (65) remain |
| 2048 bytes | 1024; 1024, last | 2080 | 2128 | Chunk 0 released at 1041 (1089) bytes held; the second full chunk is the last |
| 1024 bytes, then 16 more bytes appended | — | 1056 | — | Rejected (R23): an empty last chunk after a full chunk |

The positive rows are golden vectors `chunks-1024/plaintext-{0,100,1024,1025,2048}`; the last
row is `r23-empty-chunk-after-full`. Unit tests run the same examples through the
non-seeking reader with trailers of 0, 1, 48 and 3309 bytes.

The implementation (`stream::Framer`, Phase 2) keeps the bound: one buffer of `F + T + 1`
bytes, reserved when the header has verified, from which each chunk known not to be the last
is opened in place and dropped. Unit tests feed the same input byte by byte, in irregular
pieces and as one slice, and check the chunks, the trailer and the bytes held. The streaming
opener holds at most the header (≤ 1 MiB, released once verified) and this buffer. The
one-shot `open`, which has the whole payload, uses the length-based split.

### 4.3 What the payload rules give

Reordering, dropping, duplicating or truncating chunks changes a nonce and fails
authentication; truncation at a chunk boundary leaves a last chunk sealed with `last = 0`,
which fails. Trailing bytes change the split and fail. Every failure in the payload is the
opaque `Crypto` error (R23–R25).

### 4.4 The trailer reservation

The trailer is reserved for a later signature (DESIGN.md › open question 13, Phase 6), so
that adding one is not a structural change:

- The `TRAILER` flag and the critical `trailer` extension declare it, with its type and exact
  length. Both are in the header, so both are covered by `header_mac`, and a reader that does
  not know the trailer type refuses the object instead of misreading it.
- A declared length was chosen over per-chunk framing (decision D1.5): no per-chunk overhead,
  and a non-seeking reader holds back only `T + 1` bytes more (§ 4.2). The cost: a writer must
  know the trailer length before it writes the header, so a trailer type must have a fixed
  length (or be padded to one).
- The trailer is not part of any chunk. Its integrity is the job of its type.
- **v0 registers no trailer type.** A v0 reader rejects every object whose header declares a
  trailer (R17), and a v0 writer never sets the flag.

## 5. Recipient keys

### 5.1 Encodings

| KEM | Public key | Secret key stored as |
|---|---|---|
| ML-KEM-768 | 1184 bytes, FIPS 203 `ek` | 64-byte seed `d ‖ z` (FIPS 203) |
| ML-KEM-1024 | 1568 bytes, FIPS 203 `ek` | 64-byte seed `d ‖ z` |
| X-Wing | 1216 bytes (draft-connolly-cfrg-xwing-kem-11) | 32-byte seed |

Public keys are validated when they are parsed (for ML-KEM, the FIPS 203 §7.2 modulus
check), not when they are first used.

### 5.2 Fingerprint and `key_id` (decision D2.2)

```text
fingerprint = SHA-256( u16(key_family) ‖ public_key )        32 bytes
key_id      = fingerprint[0..16]                              a standalone key's stanza key_id
```

`key_family` is a registry field of the KEM. For every KEM registered today it equals the
KEM's wire ID, so `key_id = SHA-256(u16(kem wire ID) ‖ public_key)[0..16]`, the Phase 1 rule,
byte for byte. When a draft algorithm gets its final codepoint (DESIGN.md › Draft tracking),
the final registry entry carries the **draft's** `key_family` if and only if its public keys
are byte-identical to the draft's; a key then keeps its fingerprint and `key_id` across the
change, and a user re-checking a fingerprint out of band sees the same value. If the
encodings differ, the final entry is its own family, and its keys are new keys.

Hashing the family as well as the key keeps a key from being confused across algorithms
whose public keys could have the same length. Whether one key may be used under both a
draft and a final codepoint is an open question for expert review (issue #11); until it is
answered, a key is used under the one KEM ID it was created for, and stanzas name that ID.

The keyring (Phase 4) fills `key_id` with a key version ID instead; the format treats it as
opaque. It is visible in clear, so objects sealed to the same key are linkable: recipient
anonymity is a non-goal ([THREAT_MODEL.md](THREAT_MODEL.md)). The fingerprint is not
secret, and a user compares it in full (64 hex digits) when checking a key out of band.

### 5.3 Key records

A key is stored and exchanged as a record, usually armored (§ 5.5). Big-endian, as § 1.

```text
public key record  = "PQP1" ‖ u16 kem_id ‖ public_key
secret key record  = "PQS1" ‖ u16 kem_id ‖ u8 encoding ‖ key
```

`kem_id` is the KEM's wire ID. `encoding` is `0x01` for the seed (§ 5.1), which is what
AfterQ writes, or `0x02` for the algorithm's expanded private key (for ML-KEM, the FIPS 203
`dk`), reserved for backends that cannot import seeds (decision D3.1); X-Wing defines no
expanded encoding. The key's length is the registry's for that KEM and encoding: a record has
no length field of its own and no room for anything else.

A record names no suite. A suite is the sender's choice at seal time; which suites seal to a
key follows from its KEM (§ 7). The suite IDs of § 11 are therefore not used by key records.

**Secret key records are not encrypted at rest** in this version: a secret key file is
protected by the file system (the CLI writes it owner-only on Unix and never replaces it
without an explicit flag).
Passphrase or hardware protection belongs to the keyring (Phase 4).

### 5.4 Key-record rules

A reader checks, in this order, and rejects with:

| Rule | Reject when | Error |
|---|---|---|
| K1 | The record is shorter than its fixed fields (6 bytes public, 7 secret), or its magic is not this record's. If the first three bytes match (`PQP`, `PQS`), it is another version of the record | `UnknownAlgorithm` if the first three bytes match, else `Malformed` |
| K2 | `kem_id` is not registered, or (secret) `encoding` is not one the registry defines for the KEM | `UnknownAlgorithm` |
| K3 | The key is not exactly the registry's length for the KEM and encoding | `Malformed` |
| K4 | The build lacks the KEM or cannot import the encoding → `Unsupported`; the public key fails validation (§ 5.1) → `InvalidPublicKey` | as listed |

A public key record is never read as a secret key record or the other way round (K1).
`vectors.json` › `key_rejects` has a must-reject case for each rule that can be built.

### 5.5 Armor

Key records, and envelopes when a text form is wanted, are armored with the **strict**
textual encoding of RFC 7468 (§ 3), narrowed to exactly one form per value:

```text
-----BEGIN <label>-----⏎
<base64 of the record, standard alphabet with padding (RFC 4648 § 4), 64 characters per line>⏎
<last line: 4 to 64 characters>⏎
-----END <label>-----⏎
```

Labels: `AFTERQ PUBLIC KEY`, `AFTERQ SECRET KEY`, `AFTERQ ENCRYPTED FILE` (an attached
object). Every line ends in a single LF (`⏎`), including the last. A reader rejects
(`Malformed`):

| Rule | Reject when |
|---|---|
| A1 | The text is longer than the reader's limit, checked before decoding: 4 MiB for an armored key |
| A2 | Anything but exactly the `BEGIN` line for the expected label, the data lines and the matching `END` line: other text before or after (comments, headers, blank lines), CR, spaces, a missing final LF |
| A3 | No data line, a data line other than the last that is not 64 characters, a last line that is not 4 to 64 characters, or a line whose length is not a multiple of 4 |
| A4 | A character outside the standard alphabet, padding anywhere but the end of the last line, more than two `=`, or non-zero unused bits in the last group |

So a decoded value re-encodes to exactly the text it came from; the fuzzer checks this
property. A streaming reader works one line at a time and never holds more than one line
(65 bytes) of text.

## 6. Transcript (the review packet)

This section is meant to be read on its own by a reviewer who has not read the rest of the
project. It fixes every input to every key derivation, MAC and HPKE call, and states what the
composition is claimed to give. It records decisions D1.3 (transcript and commitment claim),
D1.4 (caller context) and, with § 4.2, D1.5 (final-chunk framing). **Status: AI-reviewed
(G1a, 2026-12-11), which made the commitment claim of § 6.7 computational and scoped it;
awaiting expert review (G1b).** Reviewer questions are in § 6.8.

### 6.1 Inputs

| Input | Size | Source |
|---|---|---|
| `DEK` | 32 bytes | Fresh random for each object; used for exactly one object, never stored, cached or derived from anything else |
| `fixed_header` | 32 bytes | § 3.1: `magic ‖ profile ‖ chunk_log2 ‖ flags ‖ payload_nonce` |
| `payload_nonce` | 24 bytes | Fresh random for each object, `fixed_header[8..32]` |
| `context` | 0 ..= 4096 bytes | Supplied by the application on both sides (tenant, object ID, purpose); **not stored** in the object. The empty context is a value of its own |
| Recipient public key `pkR` | § 5.1 | Chosen by the sender |

The profile in the fixed header names the KDF (a two-stage KDF: `Extract`, `Expand`), the
payload AEAD and the header MAC. All three v0 profiles of § 11 use HKDF (RFC 5869) and
HMAC (RFC 2104).

### 6.2 Key schedule

```text
prk          = KDF.Extract(salt = payload_nonce, ikm = DEK)
info(label)  = u8(len(label)) ‖ label ‖ fixed_header ‖ u16(len(context)) ‖ context

payload_key  = KDF.Expand(prk, info("PQE1 payload key"),    Nk)
nonce_prefix = KDF.Expand(prk, info("PQE1 nonce prefix"),   Nn − 5)
mac_key      = KDF.Expand(prk, info("PQE1 header mac key"), Nm)
```

| Label (ASCII) | Length | Output length in the v0 profiles |
|---|---|---|
| `PQE1 payload key` | 16 | `Nk` = 32 |
| `PQE1 nonce prefix` | 17 | `Nn − 5` = 7 (12-byte nonces), 19 (XChaCha20-Poly1305, 24-byte nonces) |
| `PQE1 header mac key` | 19 | `Nm` = 32 (HMAC-SHA256), 48 (HMAC-SHA384) |

- `info` is an injective encoding of (label, fixed header, context): the label is
  length-prefixed, the fixed header has a fixed length and the context is length-prefixed.
  Labels are distinct and none is a prefix of another.
- The fixed header in every `info` binds each subkey to the format version (magic), profile,
  chunk size, flags and payload nonce. The context binds each subkey to the object's
  identity (decision D1.4).
- `mac_key` is exactly `Nm` bytes, the MAC's natural key length (equal to the hash output),
  so HMAC keys never need hashing or padding ambiguities between lengths.

### 6.3 `header_mac`

```text
header_mac = MAC(mac_key, header[0 .. header_len − Nh])
```

The MAC input is every header byte before the MAC: fixed header, `header_len`, stanza count,
every stanza (known or not), extension count and every extension. The tag is the full MAC
output (32 or 48 bytes). Readers compare it in constant time.

### 6.4 DEK wrap (one per stanza)

HPKE base mode, RFC 9180 §5.1 (`SetupBaseS`) and §6.1 (single-shot `Seal`), with the KEM of
the recipient key and the KDF and AEAD named in the stanza:

```text
info_w       = u8(13) ‖ "PQE1 dek wrap" ‖ fixed_header                      46 bytes
aad_w        = kem_id ‖ kdf_id ‖ aead_id ‖ key_id                            22 bytes (wire IDs)
enc, ctx     = SetupBaseS(pkR, info_w)
wrapped_dek  = ctx.Seal(aad_w, DEK)                                          32 + Nt bytes
```

- `aad_w` is the stanza metadata exactly as it appears in the stanza. Open question 14
  proposed `aad = key_id`; v0 also includes the three algorithm IDs. They are already bound by
  HPKE's `suite_id`, so the addition is redundant but costs nothing and makes the stanza
  metadata as a whole authenticated by the wrap. Reviewer question 3.
- `info_w` contains the fixed header, so a stanza only unwraps for the object it was made for
  (the payload nonce is unique): a stanza moved to another object fails at unwrap.
- The context is **not** an HPKE input. It enters through the key schedule, so a wrong
  context is found at `header_mac`, after a successful unwrap and before any plaintext
  (decision D1.4). A rewrap (Phase 4) must therefore supply the context to verify the header it
  replaces, which is intended: rewrap also checks identity.
- For X-Wing, ML-KEM-768 and ML-KEM-1024, `SetupBaseS` follows draft-ietf-hpke-pq-05 with
  HPKE KEM IDs `0x647A`, `0x0041` and `0x0042`. The implementation reproduces the RFC 9180
  vectors (key schedule, encryptions, exports) and the HPKE-PQ-05 vectors.

### 6.5 Chunks

```text
nonce_i = nonce_prefix ‖ u32(i) ‖ u8(last)          Nn bytes
chunk_i = AEAD.Seal(payload_key, nonce_i, fixed_header, plaintext_chunk_i)
```

The AAD is the 32-byte fixed header only, never the stanzas (decision Q1: chunks bind only
the fixed header, so rewrap never touches the payload). Each object has its own
`payload_key`, so nonces never repeat across objects; within an object the counter and the
last flag make them unique.

### 6.6 What is claimed

| Property | Against | Argument (informal) |
|---|---|---|
| Confidentiality of the DEK and payload | A passive adversary now, with a quantum computer later | IND-CCA security of HPKE base mode with a post-quantum or hybrid KEM; HKDF as a PRF keyed by the DEK; the AEAD with unique nonces under a fresh key |
| Integrity of the header | Anyone without the DEK | HMAC under `mac_key`, a PRF output of the DEK; covers every header byte |
| Integrity of the payload, order and completeness | Anyone without the DEK | STREAM (nOAE): counter and last flag in the nonce; one encoding per plaintext (§ 4.1) |
| Identity (the object the caller asked for) | A storage adversary swapping complete objects sealed to the same key | Every subkey depends on the context; a mismatch fails `header_mac` before any plaintext. Holds only if the caller's contexts differ between the objects. It stops existing objects being swapped; it does not authenticate where an object came from: anyone can seal a fresh object to the recipient's public key for the expected context (no sender authentication, below) |
| Key commitment | A malicious sender who picks every byte, including a different DEK per stanza | See § 6.7 |
| Version and profile separation | Cross-version or cross-profile confusion | Magic and profile are in the fixed header, which is in every `info`, the HPKE `info_w` and the chunk AAD |

Not claimed: sender authentication (HPKE base mode does not give it; a signature trailer is
Phase 6), freshness or rollback protection of stored headers, recipient anonymity, hiding
the payload length, and anything a recipient does with the DEK. See
[THREAT_MODEL.md](THREAT_MODEL.md).

### 6.7 The key-commitment claim

- **Adversary:** a malicious sender who chooses every byte of an object, including the
  profile, the stanzas and a different DEK for each recipient.
- **Claim (computational):** under the assumptions below, it is computationally infeasible
  to construct one object for which two different `(DEK, context)` pairs both pass
  `header_mac`. So any two readers who get past `header_mac` derive the same `payload_key` and
  `nonce_prefix`, and see the same plaintext or the same failure ("invisible salamanders" on
  non-committing AEADs such as GCM are ruled out).
- **Scope: readers who pass `header_mac`.** The claim does not say every recipient can open
  the object. A malicious sender can always give one recipient a stanza that does not unwrap,
  or one that wraps a DEK under which `header_mac` fails; that recipient gets `Crypto` while
  the others open. What is ruled out is two readers *opening* different plaintexts.
- **Argument:** fix the object, so the fixed header and the MAC input `m` are fixed, and
  suppose two pairs `(DEK₁, ctx₁) ≠ (DEK₂, ctx₂)` both verify: `MAC(k₁, m) = MAC(k₂, m)` with
  `kᵢ = Expand(Extract(nonce, DEKᵢ), info(label, fixed, ctxᵢ))`. Either
  - `k₁ = k₂`: a collision of the map `(DEK, context) ↦ mac_key`. The `info` encoding is
    injective, so the collision cannot come from an ambiguous encoding; but a fixed-length
    HKDF output is not injective, so this step needs HKDF (Extract with a salt the sender
    chose, then Expand) to be collision resistant in `(ikm, info)` for inputs the adversary
    chooses; or
  - `k₁ ≠ k₂` with equal tags: a collision of HMAC as a function of its key, on a fixed
    message the sender chose.
- **Assumptions:** neither step follows from HKDF and HMAC being PRFs under a random secret
  key, which is all confidentiality needs. The claim assumes in addition that both are
  collision resistant in the sense above, for SHA-256 and SHA-384 at the full output length
  and keys no longer than the hash block. These are assumptions, not results proved here;
  they are reviewer question 1.
- **Across profiles:** the profile is in the fixed header and so in the MAC input; one object
  has one profile, one MAC and one label set. The claim must hold for every registered profile,
  and for draft and final IDs of the same algorithm, because both appear in the fixed header.
- **What it needs from the reader:** `header_mac` is verified before any plaintext is
  released (R22 before R23–R25), and a candidate whose DEK unwraps but whose `header_mac`
  fails is skipped, never reported on its own (R22). The golden vector `decoy-dek-first`
  exercises that branch: it checks the reader's behaviour, not the claim.

### 6.8 Questions for the reviewer

1. Is the commitment argument of § 6.7 sound, and are its two additional assumptions
   reasonable: HKDF collision resistant in `(ikm, info)` with a sender-chosen salt, and HMAC
   collision resistant in its key on a sender-chosen message, for HMAC-SHA256 with 32-byte
   keys and HMAC-SHA384 with 48-byte keys?
2. Is binding the context only through the key schedule (not through HPKE `info`) the right
   choice, given that a wrong context is then detected after the unwrap rather than at it?
3. Is the 22-byte `aad_w` (algorithm IDs and `key_id`) preferable to `key_id` alone, or is
   anything lost by binding IDs that HPKE's `suite_id` already binds?
4. Is the declared-trailer-length framing (§ 4.2, § 4.4) sound for a non-seeking reader, and
   is anything lost against per-chunk framing for the future signature trailer?
5. Are the per-object AES-256-GCM limit (2^38 bytes, § 9) and the absence of a byte limit for
   ChaCha20-Poly1305 justified, given that each object has its own random key (multi-key
   setting, draft-irtf-cfrg-aead-limits-13 §7)?
6. Does anything in the transcript let a party holding a DEK for one object (a recipient, or
   the rewrap engine) affect a different object?
7. Is returning a distinct, public `NoRecipient` error (no stanza names the caller's key,
   § 8) acceptable? It reveals nothing the header does not already show in clear.

## 7. Sealing

A v0 writer:

1. Rejects, before anything else: a context longer than 4096 bytes, and a recipient list that
   is empty or longer than 256 keys (`InvalidLength`); a recipient whose KEM the suite does
   not seal to (`Policy`; decision D2.6: `Cnsa2` seals only to ML-KEM-1024, the other suites
   to any registered post-quantum or hybrid KEM); a recipient set that breaks the
   post-quantum recipient rule (`Policy`; DESIGN.md › Sealing, step 4: if any recipient is
   post-quantum or hybrid, none may be classical-only); and an algorithm, among the profile,
   the HPKE KDF and AEAD and every recipient's KEM, whose status is worse than the caller's
   **seal policy** allows (`Policy`; decision D2.1: the default allows only `Recommended`,
   `Experimental` and `Deprecated` need an explicit opt-in, `Forbidden` never seals).
   Identical recipient keys are sealed to once.
2. Draws a fresh 32-byte DEK and a fresh 24-byte `payload_nonce` from the backend's RNG.
3. Writes the fixed header with the suite's profile, `chunk_log2` = 16 and no flags.
4. Derives the subkeys (§ 6.2).
5. For each recipient, in the order given, wraps the DEK (§ 6.4) with a fresh encapsulation
   and writes an HPKE stanza with the recipient's KEM, the suite's HPKE KDF and AEAD, and the
   recipient's `key_id`.
6. Writes the header with `header_len`, the stanzas and any extensions, then `header_mac`
   (§ 6.3). The header must not exceed 1 MiB.
7. Seals the payload (§ 4.1), failing before it writes anything if the plaintext passes a
   limit of § 9.

The DEK and every subkey are wiped when sealing ends. A streaming writer (`Sealer`) does
steps 1–6 when it starts and step 7 as plaintext arrives, holding back at most one chunk of
plaintext so that it knows which chunk is the last; its output is byte for byte what the
one-shot writer produces from the same randomness.

## 8. Opening and must-reject rules

A reader is given the object, the caller's secret keys (one key, or a key set indexed by
KEM and `key_id`), the caller's context and the caller's **open policy** (decision D1.8;
DESIGN.md › Opening). None of these come from the object. It stops at the first rule that
fails, checking them in this order:

1. R1–R7, in numbered order, on the fixed header and `header_len`.
2. R8–R15 in **one pass** over the stanza and extension area, in byte order. Each count is
   checked when it is read (R8, R11), and each stanza or extension as it is read: R9 for its
   framing, then R10 for an HPKE stanza; R9, then R12, then R13 or R14 for an extension. So a
   failure in an earlier item wins over one in a later item, whatever their rule numbers.
   R15 and R16 follow the pass.
3. R17, R18, R19, then R21, which counts every candidate before any is examined; then, for
   each candidate in stanza order, R20 and R22.
4. R23–R25 on the payload, for the candidate that passed R22.

The golden vectors `r13-before-later-r12`, `r14-before-later-r13` and `r21-before-r20` fix this
order where two rules fail at once.

**Error classes.** R1–R21 are decided on public bytes (the header, the key's public half and
the policy), before any secret operation, and each says why: `Malformed` (bytes this format
does not allow), `UnknownAlgorithm` (a format, algorithm or feature this reader does not
know), `Unsupported` (known, but not in this build), `Policy` (the caller's policy refuses),
`NoRecipient` (no stanza names the caller's key). Everything from the first unwrap on
(R22–R25) is the single opaque `Crypto` error, which does not say what failed. A context over
4096 bytes is the caller's error, `InvalidLength`, before R1.

### Header structure (no allocation from an unchecked length)

| Rule | Reject when | Error |
|---|---|---|
| R1 | The input is shorter than 36 bytes (fixed header and `header_len`) | `Malformed` |
| R2 | `magic` is not `PQE1`. If it starts with `PQE`, it is another version of this format | `UnknownAlgorithm` if it starts with `PQE`, else `Malformed` |
| R3 | A reserved flag bit (bits 1–7) is set | `UnknownAlgorithm` |
| R4 | `chunk_log2` is outside 10 ..= 20 | `Malformed` |
| R5 | `profile` is not a registered payload profile | `UnknownAlgorithm` |
| R6 | `header_len` < `40 + Nh` or `header_len` > 1 MiB (1,048,576) | `Malformed` |
| R7 | Attached: `header_len` > the input length. Detached: `header_len` ≠ the header's length | `Malformed` |
| R8 | `stanza_count` is 0 or above 256 | `Malformed` |
| R9 | A stanza or extension, or a count, does not fit in the space before `header_mac` | `Malformed` |
| R10 | An HPKE stanza body does not parse exactly (§ 3.3) | `Malformed` |
| R11 | `ext_count` is above 64 | `Malformed` |
| R12 | Extension types are not strictly increasing (including a duplicate) | `Malformed` |
| R13 | An extension type is unknown and critical | `UnknownAlgorithm` |
| R14 | A registered extension's body is invalid: padding with a non-zero byte; a trailer body that is not 6 bytes or declares a length of 0 or above 65536 | `Malformed` |
| R15 | Bytes remain between the last extension and `header_mac` | `Malformed` |
| R16 | The `TRAILER` flag and the `trailer` extension disagree | `Malformed` |

### Before any secret operation

| Rule | Reject when | Error |
|---|---|---|
| R17 | A trailer is declared: v0 registers no trailer type | `UnknownAlgorithm` |
| R18 | The build does not implement the profile's KDF, AEAD or MAC, or v0 defines no key schedule for them (a one-stage KDF, or an AEAD nonce of 5 bytes or fewer); or the profile's status is worse than the policy's minimum; or the policy requires a suite (decision D2.6) and the profile is not that suite's | `Unsupported`; `Policy` |
| R19 | No HPKE stanza has the `key_id` and KEM of one of the caller's keys (an indexed lookup, never a trial of every key) | `NoRecipient` |
| R20 | For a stanza that names one of the caller's keys (a candidate): `enc_len` ≠ the KEM's ciphertext length, or `wrapped_len` ≠ `32 + Nt` → `Malformed`; the KDF or AEAD is unregistered or has no HPKE codepoint → `UnknownAlgorithm`; the KDF is not two-stage, or the build lacks the KEM, KDF or AEAD → `Unsupported`; an algorithm's status is worse than the policy's minimum, or the policy requires a suite and the stanza's KEM is not one the suite seals to or its KDF or AEAD is not the suite's → `Policy`. A candidate that fails is skipped; the first such error is returned only if no candidate gets to R22 | as listed |
| R21 | More stanzas name the caller's keys (all of them together) than the policy's unwrap budget (default 16). Checked before R20 (order above) | `Policy` |

### After the first unwrap (all `Crypto`)

| Rule | Reject when | Error |
|---|---|---|
| R22 | No candidate yields, in order: a successful HPKE open of `wrapped_dek`, a 32-byte DEK, and a `header_mac` that verifies under the subkeys from that DEK and the caller's context. Candidates are tried in stanza order; a failure at any step, including inside the key schedule, moves to the next | `Crypto` |
| R23 | The payload (minus any trailer) does not split into chunks (§ 4.2): shorter than `Nt`, or an empty last chunk after a full chunk | `Crypto` |
| R24 | A chunk does not authenticate (wrong position, truncation, reordering, changed bytes, trailing bytes) | `Crypto` |
| R25 | The payload has more than 2^32 chunks, or more plaintext than the AEAD's per-object limit (§ 9) | `Crypto` |

The one-shot `open` returns plaintext only after every chunk has authenticated, so no
partial plaintext is ever released. It checks R23 and R25 against the payload length before
it reserves memory for the plaintext, which is never longer than the payload it was given.

A **streaming reader** (`Opener`, Phase 2) applies R1–R6 to the first 36 bytes before it
buffers the header, R7–R22 once the whole header has arrived, and R23–R25 chunk by chunk
through the reader of § 4.2. It returns the same error as the one-shot reader for every
input (the fuzzer checks this). It releases each chunk's plaintext once that chunk has
authenticated, under a header whose `header_mac` has verified: that output is
**provisional** until the reader's `finish` succeeds, because a truncated object yields a
prefix of its plaintext before R23 or R24 rejects it (decision D2.3; DESIGN.md › Opening).
A reader that promises verified output holds the plaintext back (in memory, or in a
temporary file renamed into place) until `finish` succeeds.

Every rule has a golden vector except: R18 `Unsupported` and R20's one-stage-KDF case (no
v0 build lacks a profile algorithm, and no one-stage KDF is registered), and R25 (it needs a
256 GiB object; unit tests inject the counter state instead).

## 9. Limits

Recorded as decision D1.2 (open question 21).

| Limit | Value | Rule |
|---|---|---|
| Header size | `40 + Nh` ..= 1 MiB | R6 |
| Stanzas per header | 1 ..= 256 | R8 |
| Extensions per header | 0 ..= 64 | R11 |
| Unwrap attempts per open | Caller's policy; default 16 | R21 |
| Candidate keys per `key_id` | One in L1: a key set holds at most one key per (KEM, `key_id`). The keyring sets its own limit in Phase 4 | — |
| Context | 0 ..= 4096 bytes | `InvalidLength` |
| `chunk_log2` | 10 ..= 20 (1 KiB ..= 1 MiB plaintext per chunk) | R4 |
| Chunks per object | 2^32 (the counter) | R25 |
| Plaintext per object, AES-256-GCM | 2^38 bytes (256 GiB) | R25 |
| Plaintext per object, ChaCha20-Poly1305 and XChaCha20-Poly1305 | Only the chunk counter: 2^32 chunks (256 TiB at 64 KiB chunks) | R25 |
| Trailer | 1 ..= 65536 bytes (no trailer type in v0) | R14, R17 |
| Recipients per seal | 1 ..= 256, one stanza each | `InvalidLength` (writer) |
| Armored key | 4 MiB of text | A1 |

**Where the AES-256-GCM limit comes from.** For a single key, draft-irtf-cfrg-aead-limits-13
§6.2.1 keeps the confidentiality advantage below `p` when `q + s ≤ p^(1/2)·2^(129/2) − 1`,
counted in blocks. With at most 2^38 bytes (2^34 blocks) of plaintext, at most 2^28
chunks (the smallest chunk is 1 KiB) and two AAD blocks per chunk, `q + s < 2^34.1` blocks and
the advantage stays below 2^-60, the target TLS 1.3 uses (RFC 8446 §5.5). Every object has its
own payload key, so the limit is per object. ChaCha20-Poly1305 has no confidentiality limit at
these sizes (§6.3.1). The multi-key view across many objects (§7) is reviewer question 5.

A writer fails before it passes a limit (`InvalidLength`); a reader rejects (R25).

## 10. Rewriting

Rewrap arrives in Phase 4. These rules are fixed now because they constrain the format
(decision D1.6, open question 22):

- A rewriter authenticates the **complete** input header (R1–R22 with the caller's context)
  before it publishes a replacement. Unwrapping the DEK is not enough.
- It keeps the fixed header and the payload unchanged. It may add, remove or replace
  stanzas, recompute `header_len` and `header_mac`, and add or resize `padding`.
- If the input has a stanza type or a non-critical extension it does not know, it fails,
  unless the caller explicitly chooses to drop it or to keep its bytes unchanged. It never
  keeps an unknown critical extension (R13 already rejects it).
- Rewrap keeps the DEK. It is **not** a response to a compromised key or a broken KEM; that
  is re-seal, which draws a new DEK and payload nonce.

## 11. Registry values used by v0

STANDARDS.md has the sources and status of each. Wire IDs and the HPKE codepoints used in
HPKE computations:

| KEM | Wire ID | HPKE ID | `enc` | Public key |
|---|---|---|---|---|
| ML-KEM-768 | `0xFE41` | `0x0041` | 1088 | 1184 |
| ML-KEM-1024 | `0xFE42` | `0x0042` | 1568 | 1568 |
| X-Wing | `0xFE7A` | `0x647A` | 1120 | 1216 |

| KDF | Wire ID | HPKE ID | | AEAD | Wire ID | HPKE ID | `Nk`, `Nn`, `Nt` |
|---|---|---|---|---|---|---|---|
| HKDF-SHA256 | `0x0001` | `0x0001` | | AES-256-GCM | `0x0002` | `0x0002` | 32, 12, 16 |
| HKDF-SHA384 | `0x0002` | `0x0002` | | ChaCha20-Poly1305 | `0x0003` | `0x0003` | 32, 12, 16 |
| | | | | XChaCha20-Poly1305 | `0xFE01` | none (payload only) | 32, 24, 16 |

| Profile | ID | KDF | Payload AEAD | Header MAC (`Nm`, `Nh`) |
|---|---|---|---|---|
| `aes256gcm-sha256` | `0x0001` | HKDF-SHA256 | AES-256-GCM | HMAC-SHA256 (32, 32) |
| `xchacha20-sha256` | `0x0002` | HKDF-SHA256 | XChaCha20-Poly1305 | HMAC-SHA256 (32, 32) |
| `aes256gcm-sha384` | `0x0003` | HKDF-SHA384 | AES-256-GCM | HMAC-SHA384 (48, 48) |
| `chacha20-sha256` | `0x0004` | HKDF-SHA256 | ChaCha20-Poly1305 | HMAC-SHA256 (32, 32) |

Stanza types: `0x0001` HPKE. Extension types: `0x0001` padding, `0x8002` trailer. Suites are
writer defaults and do not appear on the wire; their registry IDs (`0x0001` `Default`,
`0x0002` `DefaultXChaCha`, `0x0003` `Cnsa2`, `0x0004` `Embedded`) stay reserved but are not
used by key records either (§ 5.3, decision D2.2). The recipient KEMs a suite seals to:
`Cnsa2`, ML-KEM-1024 only; the others, any registered post-quantum or hybrid KEM (§ 7).

| KEM | `key_family` (§ 5.2) |
|---|---|
| ML-KEM-768 | `0xFE41` |
| ML-KEM-1024 | `0xFE42` |
| X-Wing | `0xFE7A` |

These assignments are fixed for `PQE1`: they shipped in 0.1.0, and a wire ID that has
appeared in a release is never reassigned or reused. Expert review (G1b) may add assignments
or retire some, never change what one means. Draft algorithms keep their private-use wire
IDs until their specifications are final; a final ID is a new registry entry. A released ID
stays **recognized** and unambiguous forever, so `inspect` can always name it. Whether a
build can still **open** it is a separate matter: the migration rule, the compiled backend and
the caller's policy decide (DESIGN.md › Draft tracking).

## 12. Decisions recorded here

| Decision | Answer |
|---|---|
| D1.1 Encoding (Q8, Q9, Q11, Q12) | Fixed-width big-endian lengths (`u16` counts, `u32` lengths); stanzas in writer order, extensions strictly increasing, no duplicates; `magic` is the only version indicator (no `ver` byte) |
| D1.2 Limits (Q21) | § 9 |
| D1.3 Transcript and commitment claim (Q3, Q14, Q20) | § 6.2–6.7. AI-reviewed (G1a); **awaiting expert review** (G1b) |
| D1.4 Caller context (Q18) | In every subkey through `info`, with a `u16` length prefix, at most 4096 bytes; a mismatch fails at `header_mac`; rewrap supplies it. AI-reviewed (G1a); **awaiting expert review** (G1b) |
| D1.5 Final-chunk framing and trailer (Q19, Q13 framing) | Declared trailer length in a critical extension; § 4.2, § 4.4. AI-reviewed (G1a); **awaiting expert review** (G1b) |
| D1.6 Rewriter rules (Q22) | Fail on unknown stanzas and non-critical extensions unless the caller chooses drop or keep; § 10 |
| D1.7 Placement and padding (Q17, format part) | Attached = header ‖ payload, the concatenation of detached; one non-critical `padding` extension; § 2, § 3.4 |
| D1.10 Q1, Q2, Q4, Q5, Q6 | Confirmed: chunks bind only the fixed header (Q1); a 24-byte `payload_nonce` in the fixed header (Q2); each stanza carries its own HPKE KEM, KDF and AEAD IDs with length-prefixed fields (Q4); `key_id` is opaque to L1 and a public-key fingerprint when standalone (Q5); `Default` and `DefaultXChaCha` are separate suites (Q6) |
| D2.1 `Experimental` opt-in | The seal policy of § 7 step 1; the default allows only `Recommended` |
| D2.2 Key files and armor | Fingerprint and key family § 5.2; records § 5.3–5.4; armor § 5.5. Key identity across a codepoint change: **awaiting expert review** (#11) |
| D2.3 Streaming output | Provisional until `finish`; verified paths hold output back (§ 8). **Awaiting expert review** (#10) |
| D2.6 Suites and recipient KEMs | A suite names the recipient KEMs it seals to (§ 7); an open policy may require a suite (R18, R20) |

## 13. Golden vectors and an annotated object

`tests/vectors/pqe1/vectors.json` holds the golden vectors: a positive vector for every
suite, attached and detached; the chunk examples of § 4.2; GREASE stanzas and extensions;
several stanzas, including four recipients of three KEMs; a must-reject vector for every
rule that can be built (§ 8), including a required suite at R18 and R20; and the recipient
keys' fingerprints and armored records with must-reject key records and armor (§ 5.4, § 5.5,
`key_rejects`). Each
positive vector records its random inputs (DEK, payload nonce, encapsulation randomness) and
the derived values, so an independent implementation can reproduce its bytes. Recipient keys
are given as seeds. `cargo xtask vectors` regenerates the file and the block below; `cargo
test` fails if either is out of date. The committed `PQE1` golden vectors have been
**frozen** since 0.1.0 (decision D2.5): new vectors may be added, existing ones are never
changed or removed.

<!-- BEGIN GENERATED BLOCK (cargo xtask vectors): pqe1-hexdump -->
The `default/attached` vector of `tests/vectors/pqe1/vectors.json`: suite `Default`, recipient `x-wing-1` (an X-Wing key, imported from its seed in the same file), context `tenant-7/invoice-42`, plaintext `hello, post-quantum world` (25 bytes). Fields over 64 bytes are cut after 16 bytes; the JSON file has every byte. This block is generated by `cargo xtask vectors` and checked by `cargo test`: don't edit it by hand.

```text
000000  50 51 45 31                                      magic "PQE1"
000004  00 01                                            profile 0x0001 aes256gcm-sha256
000006  10                                               chunk_log2 16 (65536-byte chunks)
000007  00                                               flags
000008  3d c3 2b db 17 2d d0 3b 9f 4d 26 71 87 f6 ea 3b  payload_nonce
000018  db 38 c8 12 f2 35 4d 9c
000020  00 00 04 f8                                      header_len = 1272
000024  00 01                                            stanza_count = 1
000026  00 01                                            stanza_type 0x0001
000028  00 00 04 aa                                      stanza_len = 1194
00002c  fe 7a                                              kem X-Wing
00002e  00 01                                              kdf HKDF-SHA256
000030  00 02                                              aead AES-256-GCM
000032  4b 07 22 9b d7 04 6a de 3a 0d 8e ef dc 58 30 3d    key_id
000042  04 60                                              enc_len = 1120
000044  38 0f 8b 65 9b 45 cb 0a ad 4c 94 d4 38 d8 90 54    enc (KEM ciphertext)
        ... 1104 more bytes
0004a4  00 30                                              wrapped_len = 48
0004a6  2c 9d c9 be ab 8a 2c de e9 9a 98 26 12 9d b1 5a    wrapped_dek (DEK + HPKE tag)
0004b6  0c 2a c2 2c e4 62 21 07 be ba 62 c1 6c 48 f2 e0
0004c6  6f 46 b9 96 ed 01 b4 03 09 cd bb ad 39 23 e1 78
0004d6  00 00                                            ext_count = 0
0004d8  67 c9 e7 4e f7 35 9e ff db 38 72 1a 19 8c 9c 5d  header_mac (HMAC-SHA256)
0004e8  7e bf de a2 df 79 42 d5 c6 d8 bb 64 99 d5 12 3e
0004f8  b9 64 f7 ba e8 86 f8 fe e3 ea 3c 74 fe 46 0d c5  chunk 0 (final): ciphertext
000508  bb 6f 2c 46 a3 c2 1a a6 94
000511  45 62 53 28 b2 9e 1f be 20 9b c5 2c 96 1d 2d 25  chunk 0 (final): tag
```

Its inputs and intermediate values (§ Transcript defines each), in hex:

```text
context                   74656e616e742d372f696e766f6963652d3432
dek                       b31111bbf8974cde7f8f8eac2736402aadc1dcd911a5e19b6fdd633bb3dff814
payload_nonce             3dc32bdb172dd03b9f4d267187f6ea3bdb38c812f2354d9c
prk                       d10841cb92dca260c6b51c5003cb47609db9215f0a676720358c12bd829c5a4e
info(payload key)         1050514531207061796c6f6164206b657950514531000110003dc32bdb172dd0
                          3b9f4d267187f6ea3bdb38c812f2354d9c001374656e616e742d372f696e766f
                          6963652d3432
payload_key               f0234997b510b83108964e722ab3cf144aa2bdea4dc4cad19c96831f4e4d438c
info(nonce prefix)        1150514531206e6f6e63652070726566697850514531000110003dc32bdb172d
                          d03b9f4d267187f6ea3bdb38c812f2354d9c001374656e616e742d372f696e76
                          6f6963652d3432
nonce_prefix              57fa1dae77bc42
info(header mac key)      135051453120686561646572206d6163206b657950514531000110003dc32bdb
                          172dd03b9f4d267187f6ea3bdb38c812f2354d9c001374656e616e742d372f69
                          6e766f6963652d3432
mac_key                   a926d36cbbb8cae23c6887f66507241573edf3867ac9b35fa65b038fb37afbe1
chunk 0 nonce             57fa1dae77bc420000000001
hpke info                 0d505145312064656b207772617050514531000110003dc32bdb172dd03b9f4d
                          267187f6ea3bdb38c812f2354d9c
hpke aad                  fe7a000100024b07229bd7046ade3a0d8eefdc58303d
encapsulation randomness  e3696a471aba5b655d9faab4b7d3f548a8495e4ef29223138ba47075f57316a4
                          eaf5bdf7db22cce4f01ed8330dbe1ad2ad29a789ea1d842666c508e3cf3a3f48
shared_secret             eb3fbf9f1bea9fb2204c23bb27ad66a1831e4df2e3411e7711cd4a4aa90c0c80
hpke key                  b0ff8f7a7a4b4433e9b2a2241688b537c2ca74a8377bfb0505411530db10757a
hpke base_nonce           3bd4b879eed5f96027ab2e73
```

<!-- END GENERATED BLOCK: pqe1-hexdump -->
