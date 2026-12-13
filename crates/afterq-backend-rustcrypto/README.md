# afterq-backend-rustcrypto

The `rustcrypto` backend of [AfterQ](https://github.com/samkerrcode/afterq): the layer 0
traits of [`afterq-core`](https://crates.io/crates/afterq-core) implemented with the
pure-Rust RustCrypto crates, pinned to exact versions. `no_std`; builds for WASM.

**This is an internal crate.** It is published only because [`afterq`](https://crates.io/crates/afterq)
depends on it, as its default backend (feature `rustcrypto`). It has no stable API of its
own: depend on `afterq` instead.

> **Experimental, unaudited.** Nothing here has had a security review. Don't use it to
> protect real data. The `PQE1` wire format is provisional and **unstable**: a later 0.x
> release may replace it with a new format version and stop opening it.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
