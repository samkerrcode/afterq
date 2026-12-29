//! Where the tests of this crate find files that only the AfterQ repository has. Test code
//! only.

use std::path::{Path, PathBuf};

/// The path of a file in the repository, from its path relative to the repository's root.
pub(crate) fn repo_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

/// Whether this crate is being built inside the AfterQ repository, where `docs/SPEC.md`
/// and `tests/vectors/` exist. False for the published package unpacked on its own (for
/// example by a distribution packager running `cargo test`), which ships neither.
pub(crate) fn in_repository() -> bool {
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).canonicalize();
    let in_repo = repo_path("crates/afterq").canonicalize();
    matches!((here, in_repo), (Ok(a), Ok(b)) if a == b)
}
