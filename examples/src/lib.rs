//! Examples live in this directory as `[[example]]` targets; see Cargo.toml. This library
//! holds what several of them share.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};

/// A new, private directory under the system's temporary directory, removed with
/// everything in it when dropped.
///
/// The directory is created exclusively under a fresh random name (owner-only on Unix), so
/// it is never one that already existed: dropping it removes only what this program made.
pub struct TempDir(PathBuf);

impl TempDir {
    /// Creates `<temp>/<prefix>-<16 random hex digits>`.
    pub fn new(prefix: &str) -> io::Result<Self> {
        for _ in 0..16 {
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u32(std::process::id());
            let name = format!("{prefix}-{:016x}", hasher.finish());
            let path = std::env::temp_dir().join(name);
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            // Not recursive: fails if the name exists, so an existing directory is never
            // taken over.
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary directory name",
        ))
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
