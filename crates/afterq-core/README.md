# afterq-core

Layer 0 of [AfterQ](https://github.com/samkerrcode/afterq): the primitive traits, the
algorithm registry, secret types and the error type. It contains no cryptography.

**This is an internal crate.** It is published only because [`afterq`](https://crates.io/crates/afterq)
depends on it. It has no stable API of its own: depend on `afterq` instead.

> **Experimental, unaudited.** Nothing here has had a security review. Don't use it to
> protect real data. The `PQE1` wire format is provisional and **unstable**: a later 0.x
> release may change it.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
