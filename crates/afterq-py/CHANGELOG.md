# Changelog of the Python package

The Rust crates have [their own](https://github.com/samkerrcode/afterq/blob/main/CHANGELOG.md).
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The minor version
is that of the Rust library inside; patch versions are independent. Everything here is
**experimental and unaudited**.

## [Unreleased]

## [0.2.1] - 2026-12-31

The package works exactly as 0.2.0 does.

### Changed

- The project page on PyPI starts with the logo and with badges, among them the supported Python
  versions, the security status ("unaudited") and the repository's OpenSSF Scorecard.
  ([#105](https://github.com/samkerrcode/afterq/issues/105))
- The README gets to the first example sooner. It adds a list of features, links to its sections,
  an example with keys of different algorithms, and an overview of the API. The package has more
  keywords and a documentation link on PyPI.
- It wraps the Rust library 0.2.1, which fixes only the `afterq` command: the library's own code is
  that of 0.2.0.

## [0.2.0] - 2026-12-30

### Added

- The first version: `seal`, `open`, `seal_file` and `open_file`, with `SecretKey`, `PublicKey`,
  `Fingerprint` and `Suite`, one exception for each error of the Rust library, and type hints. It
  wraps the Rust library 0.2.0. ([#58](https://github.com/samkerrcode/afterq/issues/58))
