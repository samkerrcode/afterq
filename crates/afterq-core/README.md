# afterq-core

**This is an internal crate.** Building an application? Depend on
[`afterq`](https://crates.io/crates/afterq) and read its
[API documentation](https://docs.rs/afterq) instead.

Layer 0 of [AfterQ](https://github.com/samkerrcode/afterq): the primitive traits, the
algorithm registry, secret types and the error type. It contains no implementations of
cryptographic algorithms; backend crates such as
[`afterq-backend-rustcrypto`](https://crates.io/crates/afterq-backend-rustcrypto) implement
its traits.

It is published only because `afterq` depends on it. The items applications need are
re-exported there (`afterq::Error`, `afterq::Suite`, `afterq::registry`, …) and covered by
`afterq`'s semver rules. Items reached only through `afterq-core` have no stability promise.

The crate is `no_std`. The typed primitive traits, the registry, `SharedSecret` and the
error types need no allocator; the `alloc` feature (on by default) adds `SecretVec`, the
object-safe traits, which select algorithms at run time, and the `Backend` trait.

> **Experimental, unaudited.** It has not undergone an independent expert security review
> or audit. Don't use it to protect real data. The `PQE1` wire format's bytes are fixed
> since 0.1.0, but its cryptographic assurance is provisional: a later 0.x release may
> replace it with a new format version and stop opening it.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
