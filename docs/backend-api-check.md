# Backend API check (Phase 0, task 9a)

A paper check, done before the L0 traits were written, that the traits can be implemented on
all three planned backends. Checked 2026-12-10 by reading the source of the versions listed.
Only RustCrypto is implemented in Phase 0; `libcrux` and `aws-lc-rs` arrive in Phase 3.

| Backend | Crates read |
|---|---|
| RustCrypto | `ml-kem` 0.3.7, `x-wing` 0.1.1, `aes-gcm` 0.11.1, `chacha20poly1305` 0.11.0, `hkdf` 0.13.0, `hmac` 0.13.0, `getrandom` 0.4 |
| libcrux | `libcrux-ml-kem` 0.0.13, `libcrux-kem`, and the libcrux AEAD, HKDF and HMAC crates of the same release |
| aws-lc-rs | `aws-lc-rs` 1.19.0 |

## The four questions

| Question | RustCrypto | libcrux | aws-lc-rs |
|---|---|---|---|
| Generate an ML-KEM key from a seed? | Yes: `DecapsulationKey::from_seed(d ‖ z)`; `to_seed()` exports it | Yes: key generation takes the 64-byte seed | **No.** `DecapsulationKey::generate()` only; no seed import or export |
| Import a stored ML-KEM private key? | Seed (preferred). Expanded FIPS 203 key through the deprecated `ExpandedKeyEncoding`, with the §7.3 hash check | Expanded key, with a separate `validate_private_key` | Expanded key only: `DecapsulationKey::new(alg, bytes)`; `key_bytes()` exports it. A key imported this way cannot return its encapsulation key directly, but the FIPS 203 expanded encoding contains it |
| Encapsulate with injected randomness? | Yes: `encapsulate_deterministic` (ML-KEM: 32 bytes; X-Wing: 64 bytes) | Yes, and *only* that way: encapsulation always takes caller randomness, so the backend supplies its RNG | **No.** `encapsulate()` takes no randomness, so committed encapsulation vectors can only be checked by decapsulation ("open-only") |
| Run on `no_std`? | Yes (randomness via a `getrandom` custom backend) | Yes | **No** (needs `std`) |
| X-Wing? | Yes (`x-wing`, draft 06 = revision-11 vectors) | Only as `XWingKemDraft06` in `libcrux-kem`; needs its own KAT run before it counts | No |
| Validate an encapsulation key (FIPS 203 §7.2)? | Yes, in `EncapsulationKey::new` | Yes, `validate_public_key` (separate call, returns `bool`) | Yes, on import |
| AEAD: in-place with a detached tag? | Yes: `encrypt_inout_detached` / `decrypt_inout_detached`; the tag is checked before decryption | Separate input and output buffers only: an in-place API needs one copy | Yes: `seal_in_place_separate_tag` / `open_in_place_separate_tag` |
| HKDF: extract and expand separately, multi-part input? | Yes: `HkdfExtract` takes IKM in parts; `expand_multi_info` | Extract and expand exist; `info` is one slice (concatenate first) | Yes: `Salt::extract`, `Prk::expand` with multi-part info |
| HMAC: constant-time verify? | Yes: `verify_slice` | Yes (`no_std`) | Yes: `hmac::verify` |

## What this means for the traits (decision D0.6)

The traits in `afterq-core` were shaped by these answers:

- **The backend owns the RNG.** RustCrypto and libcrux take randomness as input; aws-lc-rs
  draws its own. A trait that took an `&mut impl RngCore` could not be implemented on
  aws-lc-rs, so randomized operations take no RNG argument and each backend uses its own
  source (`Backend::rng()` exposes it).
- **Deterministic encapsulation is an optional capability** (`afterq_core::hazmat::KemDerand`,
  `DerandBackend`), not a `Kem` method, and `afterq` does not re-export it. aws-lc-rs will
  not offer it; Phase 3 checks it open-only (decision D3.2, open question 16).
- **Private keys carry an encoding tag** (`KeyEncoding::Seed` or `Expanded`) and a backend
  may refuse one with `Unsupported`. aws-lc-rs supports only `Expanded`; how a keyring moves
  between backends is decision D3.1 (open question 15). The registry records both sizes.
- **AEAD is in place with a detached tag.** Two of three backends do that natively; libcrux
  needs a copy, which its backend will do internally.
- **KDF inputs are lists of slices** (`&[&[u8]]`), so callers never concatenate secrets
  into temporary buffers. Backends without multi-part input concatenate into a zeroizing
  buffer internally.
- **`no_std` is not a requirement on every backend:** `Embedded` is served by RustCrypto
  and libcrux only.
