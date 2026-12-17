# afterq-core

Layer 0 of [AfterQ](https://github.com/samkerrcode/afterq): the primitive traits, the
algorithm registry, secret types and the error type. It contains no cryptography.

**This is an internal crate.** It is published only because [`afterq`](https://crates.io/crates/afterq)
depends on it. Depend on `afterq` instead: the items applications need are re-exported
there (`afterq::Error`, `afterq::Suite`, `afterq::registry`, …) and covered by `afterq`'s
semver rules. Items reached only through `afterq-core` have no stability promise.

> **Experimental, unaudited.** Nothing here has had a security review. Don't use it to
> protect real data. The `PQE1` wire format's bytes are fixed since 0.1.0, but its
> cryptographic assurance is provisional: a later 0.x release may replace it with a new
> format version and stop opening it.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
