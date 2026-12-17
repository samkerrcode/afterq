# afterq-backend-rustcrypto

The `rustcrypto` backend of [AfterQ](https://github.com/samkerrcode/afterq): the layer 0
traits of [`afterq-core`](https://crates.io/crates/afterq-core) implemented with the
pure-Rust RustCrypto crates, pinned to exact versions. `no_std`; builds for WASM.
Randomness comes from `getrandom`: on `wasm32-unknown-unknown` and on targets without an
operating system, the final application must select a `getrandom` backend (for example its
`wasm_js` or `custom` backend; see the `getrandom` documentation), or the build fails.

**This is an internal crate.** It is published only because [`afterq`](https://crates.io/crates/afterq)
depends on it, as its default backend (feature `rustcrypto`). It has no stable API of its
own: depend on `afterq` instead.

> **Experimental, unaudited.** Nothing here has had a security review. Don't use it to
> protect real data. The `PQE1` wire format's bytes are fixed since 0.1.0, but its
> cryptographic assurance is provisional: a later 0.x release may replace it with a new
> format version and stop opening it.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
