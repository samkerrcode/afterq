# afterq-backend-rustcrypto

**This is an internal crate.** Building an application? Depend on
[`afterq`](https://crates.io/crates/afterq) and read its
[API documentation](https://docs.rs/afterq) instead. This crate is published only because
`afterq` uses it as its default backend (feature `rustcrypto`); it has no stable API of its
own.

The `rustcrypto` backend of [AfterQ](https://github.com/samkerrcode/afterq): the layer 0
traits of [`afterq-core`](https://crates.io/crates/afterq-core) implemented with the
pure-Rust RustCrypto crates, pinned to exact versions
([STANDARDS.md](https://github.com/samkerrcode/afterq/blob/main/docs/STANDARDS.md) records
which crate implements each algorithm, and why).

| Kind | Algorithms |
|---|---|
| KEM | ML-KEM-768, ML-KEM-1024, X-Wing |
| AEAD | AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305 |
| KDF | HKDF-SHA256, HKDF-SHA384 |
| MAC | HMAC-SHA256, HMAC-SHA384 |
| Hash | SHA-256, SHA-384 |

The crate is `no_std` and builds for WASM. The typed algorithm implementations need no
allocator; the `alloc` feature (on by default) adds the `Backend` implementation and the
object-safe adapters. Randomness comes from `getrandom`: on `wasm32-unknown-unknown` and on
targets without an operating system, the final application must select a `getrandom`
backend (for example its `wasm_js` or `custom` backend; see the
[getrandom 0.4.3 documentation](https://docs.rs/getrandom/0.4.3/getrandom/)), or the build
fails.

> **Experimental, unaudited.** It has not undergone an independent expert security review
> or audit. Don't use it to protect real data. The `PQE1` wire format's bytes are fixed
> since 0.1.0, but its cryptographic assurance is provisional: a later 0.x release may
> replace it with a new format version and stop opening it.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
