//! Adapters over `std::io` (feature `std`): seal and open streams and files in constant
//! memory, and read and write armor.
//!
//! Two levels of output, as decided in D2.3 (DESIGN.md › Opening):
//!
//! * **Verified.** [`open_to_path`] writes the plaintext to a temporary file next to the
//!   destination and renames it into place only after the whole object has been
//!   authenticated. A truncated or tampered input never leaves plaintext at the
//!   destination. Until then the plaintext is in that temporary file. AfterQ tries to
//!   remove it on any error, but it stays behind if the removal fails or the process is
//!   killed ([`leftover_files`] finds it). It is owner-only on Unix; elsewhere it gets the
//!   directory's default permissions.
//! * **Provisional.** [`open_stream`] and [`OpenReader`] release plaintext chunk by chunk as
//!   it is authenticated. The object as a whole is authenticated only when the stream ends
//!   without error: until then the plaintext may be a truncated prefix. Use them only where
//!   the consumer can discard what it has seen if the stream fails.
//!
//! Errors from AfterQ travel inside [`std::io::Error`] with kind
//! [`InvalidData`](std::io::ErrorKind::InvalidData); [`afterq_error`] gets them back out.
//!
//! **Failures are final.** Once a [`SealWriter`] or [`ArmorWriter`] has returned an error,
//! from AfterQ or from the writer under it, every later call fails: the output is
//! incomplete and must be discarded, never resumed. Readers keep going after an error from
//! the reader under them (an interrupted read can be retried), but not after a format or
//! authentication error, which every later read repeats.
//!
//! **Buffers.** The adapters wipe their own buffers of plaintext and of armored or decoded
//! key text when they are emptied and when the adapter is dropped, and grow plaintext
//! buffers without leaving copies behind. What a caller's own buffers receive is the
//! caller's to wipe. As everywhere in AfterQ this is best effort (`THREAT_MODEL.md` ›
//! Assumptions).

use std::boxed::Box;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::string::String;
use std::vec::Vec;

use afterq_core::{Error, Suite};
use zeroize::Zeroize;

use crate::armor::{self, Label};
use crate::envelope::{OpenPolicy, SealPolicy};
use crate::keys::{Keys, PublicKey};
use crate::stream::wipe_vec;
use crate::streaming::{Opener, Sealer};

/// How much input is read at a time.
const READ_SIZE: usize = 64 * 1024;
/// The most data a [`SealWriter`] or [`ArmorWriter`] takes in one `write`, so one large
/// write does not make it stage a large output.
const WRITE_PIECE: usize = 64 * 1024;

/// Wraps an AfterQ error in an `io::Error` of kind `InvalidData`.
pub fn io_error(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// The AfterQ error inside an `io::Error`, if it carries one.
pub fn afterq_error(e: &io::Error) -> Option<Error> {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
        .copied()
}

fn failed_earlier(what: &str) -> io::Error {
    io::Error::other(std::format!(
        "{what} failed earlier; its output is incomplete"
    ))
}

/// Makes room for `additional` more bytes in `v` without leaving a copy of its contents in
/// freed memory: a larger buffer is reserved, the contents moved to it, and the old one
/// wiped.
fn reserve_wiping(v: &mut Vec<u8>, additional: usize) -> io::Result<()> {
    if v.capacity() - v.len() >= additional {
        return Ok(());
    }
    let needed = v
        .len()
        .checked_add(additional)
        .ok_or(io::ErrorKind::OutOfMemory)?;
    let mut bigger = Vec::new();
    bigger
        .try_reserve_exact(needed.max(v.capacity().saturating_mul(2)))
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    bigger.extend_from_slice(v);
    wipe_vec(v);
    *v = bigger;
    Ok(())
}

/// A writer that seals what is written to it. Call [`SealWriter::finish`] at the end:
/// an object whose writer is dropped without it is incomplete and fails to open.
///
/// Each `write` takes at most 64 KiB of the caller's data and passes its output to the
/// inner writer before it returns, so memory stays bounded whatever the size of a write.
/// **An error is final:** after a `write` fails, from the sealer or from the inner writer,
/// the sealer has already taken that plaintext and the inner writer may hold part of its
/// output, so every later `write` and [`finish`](SealWriter::finish) fails and the object
/// must be discarded. A non-blocking inner writer (one that returns `WouldBlock`) is not
/// supported.
pub struct SealWriter<W: Write> {
    inner: W,
    /// `None` once a call has failed.
    sealer: Option<Sealer>,
    buf: Vec<u8>,
}

impl<W: Write> SealWriter<W> {
    /// Starts an attached object on `inner`, with the arguments of
    /// [`seal`](crate::seal). The header is written with the first output.
    pub fn new(
        inner: W,
        suite: Suite,
        recipients: &[&PublicKey],
        context: &[u8],
        policy: &SealPolicy,
    ) -> io::Result<Self> {
        let sealer = Sealer::new(suite, recipients, context, policy).map_err(io_error)?;
        Ok(Self {
            inner,
            sealer: Some(sealer),
            buf: Vec::new(),
        })
    }

    /// Seals the last chunk, writes it and returns the inner writer, flushed. Fails if an
    /// earlier call failed.
    pub fn finish(mut self) -> io::Result<W> {
        let sealer = self
            .sealer
            .take()
            .ok_or_else(|| failed_earlier("SealWriter"))?;
        sealer.finish(&mut self.buf).map_err(io_error)?;
        self.inner.write_all(&self.buf)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for SealWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let Self { inner, sealer, buf } = self;
        let active = sealer
            .as_mut()
            .ok_or_else(|| failed_earlier("SealWriter"))?;
        let piece = &data[..data.len().min(WRITE_PIECE)];
        let result = active
            .update(piece, buf)
            .map_err(io_error)
            .and_then(|()| inner.write_all(buf));
        buf.clear();
        match result {
            Ok(()) => Ok(piece.len()),
            Err(e) => {
                *sealer = None;
                Err(e)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Seals everything `input` yields to `output`, in constant memory. Returns the number of
/// plaintext bytes. On an error the output is incomplete.
pub fn seal_stream(
    suite: Suite,
    recipients: &[&PublicKey],
    context: &[u8],
    policy: &SealPolicy,
    mut input: impl Read,
    output: impl Write,
) -> io::Result<u64> {
    let mut writer = SealWriter::new(output, suite, recipients, context, policy)?;
    let n = io::copy(&mut input, &mut writer)?;
    writer.finish()?;
    Ok(n)
}

/// A reader of plaintext from a sealed stream. **Provisional:** each `read` returns
/// plaintext from chunks that have been authenticated, but the object is authenticated as
/// a whole only when a `read` into a **non-empty** buffer returns 0 (end of stream)
/// without an error first. A `read` into an empty buffer returns 0 without reading
/// anything and says nothing about the stream. A truncated object yields a prefix of its
/// plaintext and then an error, which every later `read` repeats.
///
/// An error from the inner reader is passed on and the read can be retried: nothing was
/// consumed.
///
/// It is `Send` if the inner reader is, so a stream can be continued on another thread.
pub struct OpenReader<'k, R: Read> {
    inner: R,
    opener: Option<Opener<'k>>,
    input: Box<[u8]>,
    out: Vec<u8>,
    pos: usize,
    failed: Option<Error>,
}

impl<'k, R: Read> OpenReader<'k, R> {
    /// A reader that opens the attached object `inner` yields.
    pub fn new(
        inner: R,
        keys: &'k dyn Keys,
        context: &[u8],
        policy: &OpenPolicy,
    ) -> io::Result<Self> {
        let opener = Opener::new(keys, context, policy).map_err(io_error)?;
        Ok(Self {
            inner,
            opener: Some(opener),
            input: std::vec![0; READ_SIZE].into_boxed_slice(),
            out: Vec::new(),
            pos: 0,
            failed: None,
        })
    }

    /// Reads input until there is plaintext to return or the stream has ended.
    fn fill(&mut self) -> io::Result<()> {
        while self.pos == self.out.len() {
            // What was returned is the caller's now; wipe this copy.
            self.out.as_mut_slice().zeroize();
            self.out.clear();
            self.pos = 0;
            let Some(opener) = self.opener.as_mut() else {
                return Ok(());
            };
            let n = match self.inner.read(&mut self.input) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            // An update releases at most what the opener holds plus what it is given, so
            // the output never reallocates (and leaves no copy) inside it.
            let room = n + opener.payload_buffer_bound().unwrap_or(0);
            reserve_wiping(&mut self.out, room)?;
            let result = if n == 0 {
                let opener = self.opener.take().expect("checked above");
                opener.finish(&mut self.out)
            } else {
                opener.update(&self.input[..n], &mut self.out)
            };
            if let Err(e) = result {
                // Plaintext not yet returned stays unreturned.
                self.out.as_mut_slice().zeroize();
                self.out.clear();
                self.opener = None;
                self.failed = Some(e);
                return Err(io_error(e));
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for OpenReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(e) = self.failed {
            return Err(io_error(e));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        self.fill()?;
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl<R: Read> Drop for OpenReader<'_, R> {
    fn drop(&mut self) {
        wipe_vec(&mut self.out);
    }
}

/// Opens the attached object `input` yields and writes the plaintext to `output` as it is
/// authenticated, in constant memory. Returns the number of plaintext bytes.
///
/// **Provisional output:** if this returns an error, `output` has received a prefix of
/// the plaintext that must be discarded. For a file, use [`open_to_path`] instead.
pub fn open_stream(
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    input: impl Read,
    mut output: impl Write,
) -> io::Result<u64> {
    let mut reader = OpenReader::new(input, keys, context, policy)?;
    let n = io::copy(&mut reader, &mut output)?;
    output.flush()?;
    Ok(n)
}

/// The error [`open_to_vec`] returns when the plaintext passes its limit.
#[derive(Debug)]
struct LimitExceeded(usize);

impl core::fmt::Display for LimitExceeded {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "plaintext larger than the {}-byte limit for in-memory output",
            self.0
        )
    }
}

impl std::error::Error for LimitExceeded {}

/// Whether `e` is the error [`open_to_vec`] returns when the plaintext passes its limit
/// (kind `InvalidInput`), and not some other error of that kind from the input.
pub fn is_limit_exceeded(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<LimitExceeded>())
}

/// A plaintext buffer that is wiped when dropped.
struct Wiped(Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        wipe_vec(&mut self.0);
    }
}

/// Opens the attached object `input` yields and returns the plaintext, **verified**: only
/// after the whole object has been authenticated. Reads in constant-size pieces and fails
/// with an error of kind `InvalidInput`, for which [`is_limit_exceeded`] is true, once
/// the plaintext passes `limit` bytes, so a large object cannot exhaust memory. On any
/// error the plaintext read so far is wiped; the buffer grows without leaving copies.
pub fn open_to_vec(
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    mut input: impl Read,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut opener = Opener::new(keys, context, policy).map_err(io_error)?;
    let mut buf = std::vec![0u8; READ_SIZE];
    let mut out = Wiped(Vec::new());
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        reserve_wiping(&mut out.0, n + opener.payload_buffer_bound().unwrap_or(0))?;
        opener.update(&buf[..n], &mut out.0).map_err(io_error)?;
        if out.0.len() > limit {
            return Err(too_large(limit));
        }
    }
    reserve_wiping(&mut out.0, opener.payload_buffer_bound().unwrap_or(0))?;
    opener.finish(&mut out.0).map_err(io_error)?;
    if out.0.len() > limit {
        return Err(too_large(limit));
    }
    Ok(core::mem::take(&mut out.0))
}

fn too_large(limit: usize) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, LimitExceeded(limit))
}

/// Whether a published file may replace an existing one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overwrite {
    /// Fail with [`io::ErrorKind::AlreadyExists`] if the destination exists.
    Never,
    /// Replace the destination.
    Allow,
}

/// Who may read and write a new file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Access {
    /// Only the owner (mode `0600` on Unix; elsewhere the platform's default).
    OwnerOnly,
    /// The platform's default for new files (on Unix, `0666` less the umask).
    Default,
}

fn create_new(path: &Path, access: Access) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if access == Access::OwnerOnly {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = access;
    options.open(path)
}

/// Creates a new file only the owner can read or write (on Unix; elsewhere the platform's
/// default permissions), failing if it exists.
pub fn create_private(path: &Path) -> io::Result<File> {
    create_new(path, Access::OwnerOnly)
}

/// The start of every hidden name for `dest`: `.NAME.afterq-`, with NAME exactly as the
/// file system gives it, even if it is not valid Unicode.
fn hidden_prefix(dest: &Path) -> io::Result<OsString> {
    let mut name = OsString::from(".");
    name.push(
        dest.file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?,
    );
    name.push(".afterq-");
    Ok(name)
}

/// The tag in a [`sibling_kept_path`] name.
const KEPT_TAG: &str = "old-";
/// The number of random hex digits that end a hidden name.
const HIDDEN_HEX_LEN: usize = 16;

fn hidden_path(dest: &Path, tag: &str) -> io::Result<PathBuf> {
    let mut random = [0u8; HIDDEN_HEX_LEN / 2];
    crate::backend().rng().fill(&mut random).map_err(io_error)?;
    let mut name = hidden_prefix(dest)?;
    name.push(tag);
    for b in random {
        name.push(std::format!("{b:02x}"));
    }
    Ok(dest.with_file_name(name))
}

/// A fresh hidden name in the directory of `dest`: `.NAME.afterq-` and 16 random hex
/// digits. Nothing is created.
pub fn sibling_temp_path(dest: &Path) -> io::Result<PathBuf> {
    hidden_path(dest, "")
}

/// A fresh hidden name in the directory of `dest` for the existing file there, kept aside
/// while it is replaced: `.NAME.afterq-old-` and 16 random hex digits. Nothing is created.
/// [`leftover_files`] reports such a name as [`kept_aside`](LeftoverFile::kept_aside).
pub fn sibling_kept_path(dest: &Path) -> io::Result<PathBuf> {
    hidden_path(dest, KEPT_TAG)
}

/// A directory entry whose name has the form of a hidden name for a destination, found by
/// [`leftover_files`]: a candidate, not a file known to be abandoned. Fields may be added
/// in a patch release.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeftoverFile {
    /// Where it is.
    pub path: PathBuf,
    /// Whether the name has the form [`sibling_kept_path`] makes, for a file kept aside
    /// while it is replaced. Otherwise it has the form [`sibling_temp_path`] makes, for a
    /// [`StagedFile`].
    ///
    /// This comes from the name alone. Nothing says what the entry holds, who made it,
    /// whether it is a regular file or whether a process still uses it. Releases before
    /// 0.1.1 also gave the [`sibling_temp_path`] form to the secret key that
    /// `afterq keygen --force` keeps aside, so either kind may hold a secret key.
    pub kept_aside: bool,
}

/// Lists the entries in the directory of `dest` whose names have the form that
/// [`sibling_temp_path`] and [`sibling_kept_path`] make for `dest`, sorted by path. A
/// destination without a directory is looked for in the current one.
///
/// What a killed process leaves behind has these names: an unfinished [`StagedFile`], which
/// may hold plaintext that was never authenticated, or a file kept aside while it was
/// replaced. A program that writes to `dest` with [`StagedFile`] or [`open_to_path`] can
/// call this first and tell its user, since nothing else will find these files (see
/// [`open_to_path`] › Limits).
///
/// The result is a list of candidates from one read of the directory, matched by name
/// alone, byte for byte (so on a case-insensitive file system a file staged for `F.BIN` is
/// not found for `f.bin`):
///
/// * A process that is still running, this one included, can have files on the list.
/// * Nothing shows that AfterQ made an entry, or what it holds. A secret key kept aside
///   may be the only one that opens existing files; see [`LeftoverFile::kept_aside`].
/// * Nothing is opened, followed, changed or removed.
///
/// # Errors
///
/// `InvalidInput` if `dest` has no file name, and any error from reading the directory,
/// including `NotFound` if it does not exist. An error means the directory was not fully
/// checked, not that it holds no such files.
///
/// # Example
///
/// ```
/// # fn main() -> std::io::Result<()> {
/// let dest = std::path::Path::new("report.txt");
/// for f in afterq::io::leftover_files(dest)? {
///     eprintln!("{} may be left from an interrupted write", f.path.display());
/// }
/// # Ok(())
/// # }
/// ```
pub fn leftover_files(dest: &Path) -> io::Result<Vec<LeftoverFile>> {
    let prefix = hidden_prefix(dest)?;
    let dir = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if let Some(kept_aside) = hidden_kind(&prefix, &file_name) {
            found.push(LeftoverFile {
                path: dest.with_file_name(&file_name),
                kept_aside,
            });
        }
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(found)
}

/// Whether `name` is `prefix` followed by exactly the rest of a generated hidden name, and
/// if so whether it is the kept-aside form. Compares the platform's own encoding of names,
/// so names that are not valid Unicode are never confused with one another.
fn hidden_kind(prefix: &OsStr, name: &OsStr) -> Option<bool> {
    let rest = name
        .as_encoded_bytes()
        .strip_prefix(prefix.as_encoded_bytes())?;
    let (kept_aside, hex) = match rest.strip_prefix(KEPT_TAG.as_bytes()) {
        Some(hex) => (true, hex),
        None => (false, rest),
    };
    // Exactly the generated form, so that `.a.afterq-b.afterq-…`, a file staged for
    // `a.afterq-b`, is not taken for one of `a`'s.
    let generated =
        hex.len() == HIDDEN_HEX_LEN && hex.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    generated.then_some(kept_aside)
}

/// What [`StagedFile::publish`] did besides putting the file at its destination. Fields may
/// be added in a patch release.
///
/// # Example
///
/// ```no_run
/// use std::io::Write;
/// use afterq::io::{Access, Overwrite, StagedFile};
///
/// # fn main() -> std::io::Result<()> {
/// let mut staged = StagedFile::new("report.txt".as_ref(), Access::OwnerOnly)?;
/// staged.write_all(b"contents")?;
/// if let Some(hidden) = staged.publish(Overwrite::Never)?.leftover {
///     eprintln!("report.txt may also still exist as {}", hidden.display());
/// }
/// # Ok(())
/// # }
/// ```
#[must_use = "check `leftover`: the published file may have kept a hidden name"]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublishOutcome {
    /// The hidden name the file was staged under, if removing it failed after the file was
    /// linked into place. `None` if no such name is left: it was removed, was already gone,
    /// or was renamed to the destination.
    ///
    /// The published file is complete either way. But the hidden name is a second name for
    /// it, so deleting only the destination would leave the contents on disk. Tell the user.
    ///
    /// The name *may* remain. This reports the failed removal, not a later look at the
    /// directory, and nothing says that the name still belongs to the same file by the time
    /// it is used: check that before removing it. It is not an abandoned staged file, which may hold plaintext that was
    /// never verified; [`leftover_files`] looks for those, and lists this name too, because
    /// the two look alike.
    pub leftover: Option<PathBuf>,
}

/// What [`open_to_path`] did. Fields may be added in a patch release.
#[must_use = "check `publication.leftover`: the decrypted file may have kept a hidden name"]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenFileOutcome {
    /// The number of plaintext bytes written to the destination.
    pub bytes_written: u64,
    /// How publishing the file went. Check its [`leftover`](PublishOutcome::leftover): it is
    /// a second name for the decrypted file.
    pub publication: PublishOutcome,
}

/// A new file that appears under its destination name only when it is complete.
///
/// It is written under a fresh hidden name in the destination's directory
/// ([`sibling_temp_path`]), created new, and removal is attempted if the `StagedFile` is
/// dropped without [`publish`](StagedFile::publish) (best effort: a failed removal is
/// ignored, because `Drop` cannot report it). Publishing syncs it to disk and then renames
/// it into place, or, to refuse an existing file, links it into place, so the destination
/// never holds a partial file. [`open_to_path`] stages its plaintext this way; the
/// command-line tool stages sealed files and key files.
///
/// If that removal fails, or the process is killed before the file is published or
/// removed, the hidden file stays behind. It is owner-only (on Unix) if it was created so.
/// [`leftover_files`] finds files with such names. A file that was published can keep its
/// hidden name too; [`PublishOutcome`] reports that.
pub struct StagedFile {
    file: Option<File>,
    temp: PathBuf,
    dest: PathBuf,
}

impl StagedFile {
    /// Creates the hidden file for `dest`, with the given access.
    pub fn new(dest: &Path, access: Access) -> io::Result<Self> {
        let mut attempts = 0;
        loop {
            let temp = sibling_temp_path(dest)?;
            match create_new(&temp, access) {
                Ok(file) => {
                    return Ok(Self {
                        file: Some(file),
                        temp,
                        dest: dest.to_path_buf(),
                    });
                }
                // A name taken by chance (2^-64): draw another, a few times.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < 3 => {
                    attempts += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The hidden name the file is written under until it is published.
    pub fn temp_path(&self) -> &Path {
        &self.temp
    }

    /// The destination.
    pub fn dest(&self) -> &Path {
        &self.dest
    }

    /// The file, for example to sync it before publishing several files.
    pub fn file(&self) -> &File {
        self.file.as_ref().expect("present until published")
    }

    /// Syncs the file and puts it at the destination. With [`Overwrite::Never`] an
    /// existing destination is never replaced: this fails with
    /// [`AlreadyExists`](io::ErrorKind::AlreadyExists) and removal of the staged file is
    /// attempted (best effort, as on drop).
    ///
    /// Once this returns `Ok` the destination holds the file. Two steps after that are
    /// best effort and do not turn success into an error: removing the hidden name when
    /// the file was linked into place (a leftover is a second name for the same file, not
    /// a copy, and is reported in [`PublishOutcome::leftover`]), and syncing the directory so
    /// that the new name survives a crash (on Unix; a failure is not reported).
    /// On a file system without hard links, `Never` first reserves the destination name by
    /// creating it exclusively, then renames over that reservation; a process that
    /// deletes the reservation and puts its own file there in between would have it
    /// replaced.
    pub fn publish(self, overwrite: Overwrite) -> io::Result<PublishOutcome> {
        self.publish_with(overwrite, &FileOps::STD, || Ok(()))
    }

    /// Like [`publish`](StagedFile::publish), but calls `check` once the file is synced and
    /// closed, just before it is put at the destination. If `check` fails, its error is
    /// returned, the destination is untouched, and removal of the staged file is attempted
    /// (best effort, as on drop).
    ///
    /// For example, `check` can refuse unless the destination is still the file that you
    /// decided to replace. This narrows the race with [`Overwrite::Allow`] but does not close
    /// it: a file that takes the name after `check` returns is replaced.
    pub fn publish_checked(
        self,
        overwrite: Overwrite,
        check: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<PublishOutcome> {
        self.publish_with(overwrite, &FileOps::STD, check)
    }

    fn publish_with(
        mut self,
        overwrite: Overwrite,
        ops: &FileOps,
        check: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<PublishOutcome> {
        let file = self.file.take().expect("present until published");
        file.sync_all()?;
        drop(file);
        // Last, with nothing slow after it.
        check()?;
        let outcome = publish(&self.temp, &self.dest, overwrite, ops)?;
        // Published: nothing for `Drop` to remove.
        self.temp = PathBuf::new();
        sync_parent(&self.dest);
        Ok(outcome)
    }
}

impl Write for StagedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file
            .as_mut()
            .expect("present until published")
            .write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.as_mut().expect("present until published").flush()
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.temp.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

/// The two steps of publishing that tests make fail: on a file system without hard links,
/// and when the hidden name cannot be removed.
struct FileOps {
    link: fn(&Path, &Path) -> io::Result<()>,
    /// Removes the hidden name of a file that was linked into place.
    unlink_temp: fn(&Path) -> io::Result<()>,
}

impl FileOps {
    const STD: Self = Self {
        link: |from, to| fs::hard_link(from, to),
        unlink_temp: |path| fs::remove_file(path),
    };
}

/// Puts a finished temporary file at `dest`.
fn publish(
    temp: &Path,
    dest: &Path,
    overwrite: Overwrite,
    ops: &FileOps,
) -> io::Result<PublishOutcome> {
    // A rename leaves no second name.
    let renamed = PublishOutcome { leftover: None };
    match overwrite {
        Overwrite::Allow => fs::rename(temp, dest).map(|()| renamed),
        Overwrite::Never => match (ops.link)(temp, dest) {
            // A hard link fails if `dest` exists, so nothing is replaced, even in a race.
            Ok(()) => {
                // Published. A leftover second name is reported, not worth failing for.
                let leftover = match (ops.unlink_temp)(temp) {
                    Ok(()) => None,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(_) => Some(temp.to_path_buf()),
                };
                Ok(PublishOutcome { leftover })
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
            // File systems without hard links: reserve the name atomically, then rename
            // over the reservation. Never a check followed by a rename.
            Err(_) => {
                let reservation = create_new(dest, Access::OwnerOnly)?;
                let reserved = reservation.metadata();
                // Closed before the rename and any removal: on Windows a file deleted
                // while a handle is open can linger, pending deletion.
                drop(reservation);
                let result = fs::rename(temp, dest);
                if result.is_err() && reserved.is_ok_and(|r| still_our_reservation(&r, dest)) {
                    let _ = fs::remove_file(dest);
                }
                result.map(|()| renamed)
            }
        },
    }
}

/// Whether `path` still names the empty reservation whose metadata is `a`, so that
/// removing it removes nothing but the reservation.
///
/// On Unix: the same device and inode. Elsewhere stable `std` has no file identity, so
/// this is a conservative stand-in: `path` is an empty regular file created at the same
/// instant as the reservation (on Windows, to 100 ns). Anything else is left alone.
fn still_our_reservation(a: &fs::Metadata, path: &Path) -> bool {
    let Ok(b) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        b.is_file()
            && a.len() == 0
            && b.len() == 0
            && matches!((a.created(), b.created()), (Ok(x), Ok(y)) if x == y)
    }
}

/// Syncs the directory holding `path`, so a rename into it survives a crash. Unix only;
/// best effort.
fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Opens the attached object `input` yields into the file `dest`. **Verified output:** the
/// plaintext goes to a [`StagedFile`] in the same directory (created new, owner-only on
/// Unix), which is synced and published at `dest` only after the whole object has been
/// authenticated. On any error `dest` is untouched and removal of the staged file is
/// attempted (best effort).
///
/// Returns the number of plaintext bytes, and whether the file may have kept its hidden name
/// as well ([`PublishOutcome::leftover`]). If it has, deleting only `dest` would leave the
/// plaintext on disk.
///
/// The output file is owner-only on Unix: it holds decrypted data.
///
/// **Limits.** The staged file holds plaintext that is not yet verified. If removing it
/// fails, or the process is killed while opening (`SIGKILL`, or `SIGINT` without a handler,
/// or a power loss), that hidden file (`.NAME.afterq-…`, owner-only on Unix) stays in the
/// destination directory.
/// Unverified plaintext is never put under the destination name. [`leftover_files`] lists
/// files with such names, for example to warn the user before the next write to `dest`.
pub fn open_to_path(
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    input: impl Read,
    dest: &Path,
    overwrite: Overwrite,
) -> io::Result<OpenFileOutcome> {
    open_to_path_with(keys, context, policy, input, dest, overwrite, &FileOps::STD)
}

fn open_to_path_with(
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    input: impl Read,
    dest: &Path,
    overwrite: Overwrite,
    ops: &FileOps,
) -> io::Result<OpenFileOutcome> {
    // Saves the work when the answer is already known; `publish` decides.
    if overwrite == Overwrite::Never && fs::symlink_metadata(dest).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination exists",
        ));
    }
    let mut writer = BufWriter::new(StagedFile::new(dest, Access::OwnerOnly)?);
    let bytes_written = open_stream(keys, context, policy, input, &mut writer)?;
    let staged = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    let publication = staged.publish_with(overwrite, ops, || Ok(()))?;
    Ok(OpenFileOutcome {
        bytes_written,
        publication,
    })
}

/// A writer that armors what is written to it. Call [`ArmorWriter::finish`] at the end.
///
/// Each `write` takes at most 64 KiB of the caller's data and passes its text on before
/// it returns. As with [`SealWriter`], an error is final: every later call fails. The text
/// it stages is wiped once written, as it can be a secret key's.
pub struct ArmorWriter<W: Write> {
    inner: W,
    /// `None` once a call has failed.
    encoder: Option<armor::Encoder>,
    text: String,
}

impl<W: Write> ArmorWriter<W> {
    /// An armor writer with this label.
    pub fn new(inner: W, label: Label) -> Self {
        Self {
            inner,
            encoder: Some(armor::Encoder::new(label)),
            // Room for the text of one piece and the line held back, so it never
            // reallocates (and leaves a copy behind).
            text: String::with_capacity(armor::encoded_len(label, WRITE_PIECE + armor::LINE_LEN)),
        }
    }

    /// Writes the last line and the `END` line and returns the inner writer, flushed.
    pub fn finish(mut self) -> io::Result<W> {
        let encoder = self
            .encoder
            .take()
            .ok_or_else(|| failed_earlier("ArmorWriter"))?;
        encoder.finish(&mut self.text).map_err(io_error)?;
        let written = self.inner.write_all(self.text.as_bytes());
        self.text.as_mut_str().zeroize();
        written?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for ArmorWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let Self {
            inner,
            encoder,
            text,
        } = self;
        let active = encoder
            .as_mut()
            .ok_or_else(|| failed_earlier("ArmorWriter"))?;
        let piece = &data[..data.len().min(WRITE_PIECE)];
        active.update(piece, text);
        let written = inner.write_all(text.as_bytes());
        text.as_mut_str().zeroize();
        text.clear();
        match written {
            Ok(()) => Ok(piece.len()),
            Err(e) => {
                *encoder = None;
                Err(e)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Where an [`ArmorReader`] is.
enum ArmorState {
    Reading(armor::Decoder),
    /// The `END` line and the end of input have been read.
    Done,
    /// A line broke the format; every later read fails with this error.
    Failed(Error),
}

/// A reader that decodes armored text strictly ([`crate::armor`]), a line at a time, in
/// constant memory. Any departure from the canonical form is an error of kind
/// `InvalidData` carrying [`Error::Malformed`], which every later read repeats; nothing
/// decoded from a rejected line is returned. An error from the inner reader is passed on
/// and the read can be retried: a partly read line is kept. The decoded bytes and the line
/// buffer are wiped as they are used, as they can be a secret key's.
pub struct ArmorReader<R: BufRead> {
    inner: R,
    state: ArmorState,
    line: Vec<u8>,
    out: Vec<u8>,
    pos: usize,
}

impl<R: BufRead> ArmorReader<R> {
    /// An armor reader for this label.
    pub fn new(inner: R, label: Label) -> Self {
        Self {
            inner,
            state: ArmorState::Reading(armor::Decoder::new(label)),
            line: Vec::with_capacity(armor::MAX_LINE_LEN + 1),
            out: Vec::with_capacity(armor::LINE_LEN / 4 * 3),
            pos: 0,
        }
    }

    /// Reads the rest of the current line: until its LF, past [`armor::MAX_LINE_LEN`]
    /// bytes, or the end of input. A line cut short by an error from the inner reader is
    /// kept, so a retried read continues it.
    fn read_line(&mut self) -> io::Result<()> {
        loop {
            let available = match self.inner.fill_buf() {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if available.is_empty() {
                return Ok(());
            }
            let room = armor::MAX_LINE_LEN + 1 - self.line.len();
            let (take, done) = match available.iter().position(|&b| b == b'\n') {
                Some(i) if i < room => (i + 1, true),
                _ => (available.len().min(room), false),
            };
            self.line.extend_from_slice(&available[..take]);
            self.inner.consume(take);
            if done || self.line.len() > armor::MAX_LINE_LEN {
                return Ok(());
            }
        }
    }

    /// Reads and decodes one line into `out`, or reaches the end.
    fn next_line(&mut self) -> io::Result<()> {
        self.read_line()?;
        let state = core::mem::replace(&mut self.state, ArmorState::Failed(Error::Malformed));
        let ArmorState::Reading(mut decoder) = state else {
            unreachable!("only called while reading")
        };
        let result = if decoder.is_done() {
            // Nothing may follow the END line.
            if self.line.is_empty() {
                decoder.finish().map(|()| ArmorState::Done)
            } else {
                Err(Error::Malformed)
            }
        } else if self.line.is_empty() {
            // The input ended before the END line.
            Err(Error::Malformed)
        } else {
            decoder
                .line(&self.line, &mut self.out)
                .map(|()| ArmorState::Reading(decoder))
        };
        self.line.as_mut_slice().zeroize();
        self.line.clear();
        match result {
            Ok(state) => {
                self.state = state;
                Ok(())
            }
            Err(e) => {
                // A rejected line may have decoded in part: none of it is returned.
                self.out.as_mut_slice().zeroize();
                self.out.clear();
                self.state = ArmorState::Failed(e);
                Err(io_error(e))
            }
        }
    }
}

impl<R: BufRead> Read for ArmorReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.out.len() {
            self.out.as_mut_slice().zeroize();
            self.out.clear();
            self.pos = 0;
            match self.state {
                ArmorState::Failed(e) => return Err(io_error(e)),
                ArmorState::Done => return Ok(0),
                ArmorState::Reading(_) if buf.is_empty() => return Ok(0),
                ArmorState::Reading(_) => self.next_line()?,
            }
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl<R: BufRead> Drop for ArmorReader<R> {
    fn drop(&mut self) {
        wipe_vec(&mut self.line);
        wipe_vec(&mut self.out);
    }
}

/// Whether a buffered reader's input starts with an armor `BEGIN` line for `label`
/// (without consuming anything). Reads at most one buffer: input that has delivered only
/// part of a line so far counts as armor if it is the start of the `BEGIN` line.
pub fn starts_with_armor<R: BufRead>(reader: &mut R, label: Label) -> io::Result<bool> {
    let begin = label.begin_line();
    let available = reader.fill_buf()?;
    Ok(available.starts_with(begin.as_bytes())
        || (available.len() < begin.len()
            && begin.as_bytes().starts_with(available)
            && !available.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SecretKey;
    use afterq_core::KemId;
    use std::io::{BufReader, Cursor};
    use std::string::ToString;

    const ALLOW: SealPolicy = SealPolicy::allow_experimental();

    /// A fresh directory for one test, created exclusively (never one that already
    /// existed) and removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let mut random = [0u8; 8];
            crate::backend().rng().fill(&mut random).unwrap();
            let tag: String = random.iter().map(|b| std::format!("{b:02x}")).collect();
            let dir = std::env::temp_dir().join(std::format!("afterq-io-test-{name}-{tag}"));
            fs::create_dir(&dir).unwrap();
            Scratch(dir)
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sealed(key: &SecretKey, pt: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        seal_stream(
            Suite::Default,
            &[key.public_key()],
            b"io",
            &ALLOW,
            pt,
            &mut out,
        )
        .unwrap();
        out
    }

    fn data(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251).to_le_bytes()[0]).collect()
    }

    /// A sink that takes at most `max` bytes per write, fails its `fail_at`-th write, and
    /// then accepts writes again, as a flaky pipe or socket can.
    struct FaultySink {
        got: Vec<u8>,
        max: usize,
        calls: usize,
        fail_at: Option<usize>,
    }

    impl FaultySink {
        fn new(max: usize, fail_at: Option<usize>) -> Self {
            Self {
                got: Vec::new(),
                max,
                calls: 0,
                fail_at,
            }
        }
    }

    impl Write for FaultySink {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if Some(self.calls) == self.fail_at {
                return Err(io::Error::other("injected"));
            }
            let n = b.len().min(self.max);
            self.got.extend_from_slice(&b[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A reader that returns its data in short pieces and now and then fails with
    /// `Interrupted` or a transient error, as a pipe or socket can.
    struct Flaky<'a> {
        data: &'a [u8],
        state: u64,
    }

    impl<'a> Flaky<'a> {
        fn new(data: &'a [u8], seed: u64) -> Self {
            Self {
                data,
                state: seed | 1,
            }
        }
    }

    impl Read for Flaky<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            match self.state % 5 {
                0 => Err(io::Error::from(io::ErrorKind::Interrupted)),
                1 => Err(io::Error::other("transient")),
                _ => {
                    let want = usize::try_from(self.state >> 40).unwrap() % 3000 + 1;
                    let n = want.min(buf.len()).min(self.data.len());
                    buf[..n].copy_from_slice(&self.data[..n]);
                    self.data = &self.data[n..];
                    Ok(n)
                }
            }
        }
    }

    fn is_transient(e: &io::Error) -> bool {
        e.kind() == io::ErrorKind::Other && e.to_string() == "transient"
    }

    /// Reads to the end in odd-sized pieces, retrying after transient errors.
    fn read_retrying(r: &mut impl Read) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 777];
        loop {
            match r.read(&mut buf) {
                Ok(0) => return Ok(out),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if is_transient(&e) => {}
                Err(e) => return Err(e),
            }
        }
    }

    #[test]
    fn streams_round_trip() {
        let key = SecretKey::generate(KemId::X_WING).unwrap();
        let pt: Vec<u8> = (0..300_000u32).map(|i| i.to_le_bytes()[0]).collect();
        let env = sealed(&key, &pt);
        assert_eq!(
            crate::open(&key, b"io", &OpenPolicy::default(), &env).unwrap(),
            pt
        );
        let mut out = Vec::new();
        let n = open_stream(&key, b"io", &OpenPolicy::default(), &env[..], &mut out).unwrap();
        assert_eq!(usize::try_from(n).unwrap(), pt.len());
        assert_eq!(out, pt);
        // A truncated stream fails, after a provisional prefix.
        let mut out = Vec::new();
        let err = open_stream(
            &key,
            b"io",
            &OpenPolicy::default(),
            &env[..env.len() - 1],
            &mut out,
        )
        .unwrap_err();
        assert_eq!(afterq_error(&err), Some(Error::Crypto));
        assert!(pt.starts_with(&out));
    }

    /// Review finding (Phase 2 PR): a sink error left the `SealWriter` usable, so a retried
    /// write sealed the same plaintext twice and `finish` returned `Ok` on an object that
    /// was not what the caller meant. Now the first error is final.
    #[test]
    fn a_seal_writer_error_is_final() {
        let key = SecretKey::generate(KemId::ML_KEM_768).unwrap();
        let pt = data(300_000);
        // Short writes alone are fine: the object is complete and opens.
        let mut w = SealWriter::new(
            FaultySink::new(1000, None),
            Suite::Default,
            &[key.public_key()],
            b"io",
            &ALLOW,
        )
        .unwrap();
        w.write_all(&pt).unwrap();
        let sink = w.finish().unwrap();
        let policy = OpenPolicy::default();
        assert_eq!(crate::open(&key, b"io", &policy, &sink.got).unwrap(), pt);

        // A failed write, then a sink that works again: every later call fails.
        let mut w = SealWriter::new(
            FaultySink::new(1000, Some(5)),
            Suite::Default,
            &[key.public_key()],
            b"io",
            &ALLOW,
        )
        .unwrap();
        assert_eq!(w.write_all(&pt).unwrap_err().to_string(), "injected");
        assert!(w.write(&pt).is_err());
        assert!(w.write(b"").is_err());
        assert!(w.finish().is_err());
    }

    /// One large `write` is taken a bounded piece at a time, not staged whole.
    #[test]
    fn writers_bound_one_large_write() {
        let key = SecretKey::generate(KemId::ML_KEM_768).unwrap();
        let big = data(4 << 20);
        let mut w = SealWriter::new(
            Vec::new(),
            Suite::Default,
            &[key.public_key()],
            b"io",
            &ALLOW,
        )
        .unwrap();
        assert_eq!(w.write(&big).unwrap(), WRITE_PIECE);
        w.write_all(&big[WRITE_PIECE..]).unwrap();
        assert!(w.buf.capacity() < 256 * 1024, "{}", w.buf.capacity());
        let env = w.finish().unwrap();
        let policy = OpenPolicy::default();
        assert_eq!(crate::open(&key, b"io", &policy, &env).unwrap(), big);

        let mut a = ArmorWriter::new(Vec::new(), Label::EncryptedFile);
        let capacity = a.text.capacity();
        assert_eq!(a.write(&big).unwrap(), WRITE_PIECE);
        a.write_all(&big[WRITE_PIECE..]).unwrap();
        assert_eq!(a.text.capacity(), capacity, "never reallocated");
        let text = a.finish().unwrap();
        assert_eq!(
            text,
            armor::encode(Label::EncryptedFile, &big)
                .unwrap()
                .into_bytes()
        );
    }

    #[test]
    fn an_armor_writer_error_is_final() {
        let mut a = ArmorWriter::new(FaultySink::new(100, Some(2)), Label::EncryptedFile);
        let d = data(10_000);
        assert!(a.write_all(&d).is_err());
        assert!(a.write(&d).is_err());
        assert!(a.finish().is_err());
    }

    /// Transient errors and short reads under the readers change nothing: the same
    /// plaintext comes out, also through armor, whose half-read lines are kept.
    #[test]
    fn readers_resume_after_inner_errors() {
        let key = SecretKey::generate(KemId::X_WING).unwrap();
        let pt = data(200_000);
        let env = sealed(&key, &pt);
        let text = armor::encode(Label::EncryptedFile, &env).unwrap();
        let policy = OpenPolicy::default();
        for seed in 1..6 {
            let mut r = OpenReader::new(Flaky::new(&env, seed), &key, b"io", &policy).unwrap();
            assert_eq!(read_retrying(&mut r).unwrap(), pt);

            let lines = BufReader::with_capacity(50, Flaky::new(text.as_bytes(), seed));
            let mut r = ArmorReader::new(lines, Label::EncryptedFile);
            assert_eq!(read_retrying(&mut r).unwrap(), env);

            let lines = BufReader::with_capacity(50, Flaky::new(text.as_bytes(), seed));
            let armored = ArmorReader::new(lines, Label::EncryptedFile);
            let mut r = OpenReader::new(armored, &key, b"io", &policy).unwrap();
            assert_eq!(read_retrying(&mut r).unwrap(), pt);
        }
        // A truncated object fails, and keeps failing.
        let cut = &env[..env.len() - 1];
        let mut r = OpenReader::new(Flaky::new(cut, 3), &key, b"io", &policy).unwrap();
        let err = read_retrying(&mut r).unwrap_err();
        assert_eq!(afterq_error(&err), Some(Error::Crypto));
        let again = r.read(&mut [0; 10]).unwrap_err();
        assert_eq!(afterq_error(&again), Some(Error::Crypto));
    }

    /// A read into an empty buffer reads nothing and is not the end of the stream.
    #[test]
    fn an_empty_read_is_not_the_end() {
        let key = SecretKey::generate(KemId::ML_KEM_768).unwrap();
        let pt = data(70_000);
        let env = sealed(&key, &pt);
        let mut r = OpenReader::new(&env[..], &key, b"io", &OpenPolicy::default()).unwrap();
        assert_eq!(r.read(&mut []).unwrap(), 0);
        let mut first = [0u8; 10];
        assert_eq!(r.read(&mut first).unwrap(), 10);
        assert_eq!(r.read(&mut []).unwrap(), 0);
        let mut rest = Vec::new();
        r.read_to_end(&mut rest).unwrap();
        assert_eq!([&first[..], &rest[..]].concat(), pt);
    }

    #[test]
    fn open_to_vec_is_verified_and_bounded() {
        let key = SecretKey::generate(KemId::X_WING).unwrap();
        let env = sealed(&key, &[1; 100_000]);
        let policy = OpenPolicy::default();
        let out = open_to_vec(&key, b"io", &policy, &env[..], 100_000).unwrap();
        assert_eq!(out, std::vec![1; 100_000]);
        let err = open_to_vec(&key, b"io", &policy, &env[..], 99_999).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(is_limit_exceeded(&err));
        let err = open_to_vec(&key, b"io", &policy, &env[..env.len() - 1], 1 << 20).unwrap_err();
        assert_eq!(afterq_error(&err), Some(Error::Crypto));
        assert!(!is_limit_exceeded(&err));
        // Another InvalidInput error, from the input, is not the limit.
        struct Refuses;
        impl Read for Refuses {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::InvalidInput, "bad input"))
            }
        }
        let err = open_to_vec(&key, b"io", &policy, Refuses, 1 << 20).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!is_limit_exceeded(&err));
    }

    #[test]
    fn open_to_path_is_verified_and_never_clobbers() {
        let dir = Scratch::new("verified");
        let key = SecretKey::generate(KemId::ML_KEM_768).unwrap();
        let pt = std::vec![7u8; 200_000];
        let env = sealed(&key, &pt);
        let dest = dir.0.join("out.bin");
        let policy = OpenPolicy::default();
        // A truncated or tampered object leaves nothing at the destination, and no
        // temporary file behind.
        let mut tampered = env.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        for bad in [&env[..env.len() - 100], &tampered[..]] {
            let err = open_to_path(&key, b"io", &policy, bad, &dest, Overwrite::Never).unwrap_err();
            assert_eq!(afterq_error(&err), Some(Error::Crypto));
            assert!(!dest.exists());
            assert!(dir.names().is_empty());
        }
        let done = OpenFileOutcome {
            bytes_written: 200_000,
            publication: PublishOutcome { leftover: None },
        };
        let outcome = open_to_path(&key, b"io", &policy, &env[..], &dest, Overwrite::Never);
        assert_eq!(outcome.unwrap(), done);
        assert_eq!(fs::read(&dest).unwrap(), pt);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dest).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // An existing file is not replaced unless allowed.
        let err =
            open_to_path(&key, b"io", &policy, &env[..], &dest, Overwrite::Never).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        let outcome = open_to_path(&key, b"io", &policy, &env[..], &dest, Overwrite::Allow);
        assert_eq!(outcome.unwrap(), done);
        assert_eq!(dir.names(), ["out.bin"]);
    }

    /// Issue #68: a hidden name that could not be removed after publishing is reported, by
    /// both functions, and the call still succeeds.
    #[test]
    fn a_hidden_name_that_cannot_be_removed_is_reported() {
        const REFUSED: FileOps = FileOps {
            unlink_temp: |_| Err(io::ErrorKind::PermissionDenied.into()),
            ..FileOps::STD
        };
        let dir = Scratch::new("second-name");
        let key = SecretKey::generate(KemId::X_WING).unwrap();
        let env = sealed(&key, b"plaintext");
        let policy = OpenPolicy::default();
        let staged = |name: &str| {
            let mut staged = StagedFile::new(&dir.0.join(name), Access::OwnerOnly).unwrap();
            staged.write_all(b"contents").unwrap();
            staged
        };

        let f = staged("staged");
        let hidden = f.temp_path().to_path_buf();
        let outcome = f
            .publish_with(Overwrite::Never, &REFUSED, || Ok(()))
            .unwrap();
        assert_eq!(outcome.leftover.as_ref(), Some(&hidden));
        // Dropping the staged file did not remove the name after all.
        assert_eq!(fs::read(&hidden).unwrap(), b"contents");
        assert_eq!(fs::read(dir.0.join("staged")).unwrap(), b"contents");

        let dest = dir.0.join("opened");
        let open = |overwrite, ops| {
            open_to_path_with(&key, b"io", &policy, &env[..], &dest, overwrite, ops).unwrap()
        };
        let outcome = open(Overwrite::Never, &REFUSED);
        assert_eq!(outcome.bytes_written, 9);
        let hidden = outcome.publication.leftover.unwrap();
        assert_eq!(fs::read(&hidden).unwrap(), b"plaintext");
        assert_eq!(fs::read(&dest).unwrap(), b"plaintext");
        // It is the one name with that form.
        let found = leftover_files(&dest).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, hidden);

        // A rename leaves no second name, so there is nothing to remove or report.
        let outcome = open(Overwrite::Allow, &REFUSED);
        assert_eq!(outcome.publication.leftover, None);
        let no_links = FileOps {
            link: |_, _| Err(io::ErrorKind::Unsupported.into()),
            ..REFUSED
        };
        let outcome = staged("renamed").publish_with(Overwrite::Never, &no_links, || Ok(()));
        assert_eq!(outcome.unwrap().leftover, None);

        // Already gone is as good as removed.
        let gone = FileOps {
            unlink_temp: |path| {
                fs::remove_file(path)?;
                fs::remove_file(path)
            },
            ..FileOps::STD
        };
        let outcome = staged("gone").publish_with(Overwrite::Never, &gone, || Ok(()));
        assert_eq!(outcome.unwrap().leftover, None);
    }

    #[test]
    fn staged_files_appear_whole_or_not_at_all() {
        let dir = Scratch::new("staged");
        let dest = dir.0.join("f");
        // Dropped unpublished: nothing is left.
        let mut staged = StagedFile::new(&dest, Access::Default).unwrap();
        staged.write_all(b"draft").unwrap();
        assert!(staged.temp_path().exists());
        assert!(!dest.exists());
        drop(staged);
        assert!(dir.names().is_empty());
        // Published: the destination, and only it.
        let mut staged = StagedFile::new(&dest, Access::Default).unwrap();
        staged.write_all(b"one").unwrap();
        let outcome = staged.publish(Overwrite::Never).unwrap();
        assert_eq!(outcome.leftover, None);
        assert_eq!(fs::read(&dest).unwrap(), b"one");
        assert_eq!(dir.names(), ["f"]);
        // Never: refused, the existing file unchanged, the staged file removed.
        let mut staged = StagedFile::new(&dest, Access::Default).unwrap();
        staged.write_all(b"two").unwrap();
        let err = staged.publish(Overwrite::Never).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&dest).unwrap(), b"one");
        assert_eq!(dir.names(), ["f"]);
        // Allow: replaced.
        let mut staged = StagedFile::new(&dest, Access::Default).unwrap();
        staged.write_all(b"three").unwrap();
        let outcome = staged.publish(Overwrite::Allow).unwrap();
        assert_eq!(outcome.leftover, None);
        assert_eq!(fs::read(&dest).unwrap(), b"three");
        assert_eq!(dir.names(), ["f"]);
    }

    /// Issue #73: the check comes before the destination changes, and its error stops that.
    #[test]
    fn a_check_can_refuse_to_publish() {
        let dir = Scratch::new("checked");
        let dest = dir.0.join("f");
        for overwrite in [Overwrite::Allow, Overwrite::Never] {
            let stage = || {
                let mut staged = StagedFile::new(&dest, Access::Default).unwrap();
                staged.write_all(b"new").unwrap();
                staged
            };
            let before = match overwrite {
                Overwrite::Allow => Some(&b"old"[..]),
                Overwrite::Never => None,
            };
            let _ = fs::remove_file(&dest);
            if let Some(bytes) = before {
                fs::write(&dest, bytes).unwrap();
            }
            let unchanged = || assert_eq!(fs::read(&dest).ok().as_deref(), before);
            let refused = stage().publish_checked(overwrite, || {
                unchanged();
                Err(io::Error::other("refused"))
            });
            assert_eq!(refused.unwrap_err().to_string(), "refused");
            unchanged();
            assert_eq!(dir.names().len(), usize::from(before.is_some()));

            let published = stage().publish_checked(overwrite, || {
                unchanged();
                Ok(())
            });
            assert_eq!(published.unwrap().leftover, None);
            assert_eq!(fs::read(&dest).unwrap(), b"new");
            assert_eq!(dir.names(), ["f"]);
        }
    }

    /// Issue #13: hidden files a killed process left behind can be found, and a file
    /// kept aside is told apart from an unfinished one. The names alone decide.
    #[test]
    fn leftover_files_are_found() {
        let dir = Scratch::new("leftover");
        let dest = dir.0.join("f.bin");
        assert!(leftover_files(&dest).unwrap().is_empty());
        // A staged file still in use (a running process's files are listed too), and a
        // file kept aside.
        let mut staged = StagedFile::new(&dest, Access::OwnerOnly).unwrap();
        staged.write_all(b"unverified").unwrap();
        let temp = staged.temp_path().to_path_buf();
        let kept = sibling_kept_path(&dest).unwrap();
        fs::write(&kept, b"old").unwrap();
        // Any entry with such a name is a candidate, a directory too.
        let odd = dir.0.join(".f.bin.afterq-00000000000000aa");
        fs::create_dir(&odd).unwrap();
        // Names that are not one of `dest`'s hidden names.
        for other in [
            "f.bin",
            ".f.bin.afterq-",
            ".f.bin.afterq-0123",
            ".f.bin.afterq-0123456789ABCDEF",
            ".f.bin.afterq-0123456789abcdef0",
            ".f.bin.afterq-x.afterq-0123456789abcdef",
            ".f.bin.afterq-new-0123456789abcdef",
            ".f.bin.afterq-old-old-0123456789abcdef",
            ".g.bin.afterq-0123456789abcdef",
            "..f.bin.afterq-0123456789abcdef",
        ] {
            fs::write(dir.0.join(other), b"").unwrap();
        }
        let mut want = std::vec![
            LeftoverFile {
                path: temp.clone(),
                kept_aside: false,
            },
            LeftoverFile {
                path: kept.clone(),
                kept_aside: true,
            },
            LeftoverFile {
                path: odd,
                kept_aside: false,
            },
        ];
        want.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(leftover_files(&dest).unwrap(), want);
        // Listing opens and changes nothing; the staged file is still usable and goes
        // away when dropped, as usual.
        assert_eq!(fs::read(&kept).unwrap(), b"old");
        staged.write_all(b" more").unwrap();
        drop(staged);
        assert!(!temp.exists());
        want.retain(|f| f.path != temp);
        assert_eq!(leftover_files(&dest).unwrap(), want);
        // A destination given without a directory is looked for in the current one.
        assert!(leftover_files(Path::new("no-such-afterq-file")).is_ok());
        // No file name, or no directory: an error, not an empty list.
        let err = leftover_files(Path::new("/")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let err = leftover_files(&dir.0.join("missing").join("f.bin")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    /// Review finding (PR #29): hidden names were made from a lossy copy of the
    /// destination's name, so distinct names that are not valid Unicode shared hidden
    /// names. Now the platform's own name is kept, when making names and when finding them.
    #[cfg(unix)]
    #[test]
    fn hidden_names_keep_names_that_are_not_unicode() {
        use std::os::unix::ffi::OsStrExt;
        fn os(b: &[u8]) -> &OsStr {
            OsStr::from_bytes(b)
        }
        let dest = Path::new(os(b"\xff.bin"));
        for (path, tag) in [
            (sibling_temp_path(dest).unwrap(), &b""[..]),
            (sibling_kept_path(dest).unwrap(), &b"old-"[..]),
        ] {
            let name = path.file_name().unwrap().as_bytes();
            let mut want = b".\xff.bin.afterq-".to_vec();
            want.extend_from_slice(tag);
            assert!(name.starts_with(&want), "{path:?}");
            assert_eq!(name.len(), want.len() + HIDDEN_HEX_LEN);
            assert_eq!(
                hidden_kind(&hidden_prefix(dest).unwrap(), os(name)),
                Some(!tag.is_empty())
            );
        }
        // Another invalid name, and the replacement character a lossy copy would give,
        // are different destinations.
        let name = os(b".\xff.bin.afterq-0123456789abcdef");
        for other in [&b"\xfe.bin"[..], "\u{fffd}.bin".as_bytes()] {
            let prefix = hidden_prefix(Path::new(os(other))).unwrap();
            assert_eq!(hidden_kind(&prefix, name), None);
        }
        assert_eq!(
            hidden_kind(&hidden_prefix(dest).unwrap(), name),
            Some(false)
        );
    }

    /// Review finding (Phase 2 PR): on a file system without hard links, `Never` checked
    /// for the destination and then renamed, so a file created in between was replaced.
    /// Now the name is reserved by exclusive creation: an existing file is never replaced.
    #[test]
    fn never_without_hard_links_reserves_the_name() {
        let dir = Scratch::new("nolinks");
        let (temp, dest) = (dir.0.join(".t"), dir.0.join("d"));
        let no_links = &FileOps {
            link: |_, _| Err(io::ErrorKind::Unsupported.into()),
            ..FileOps::STD
        };
        fs::write(&temp, b"new").unwrap();
        fs::write(&dest, b"old").unwrap();
        let err = publish(&temp, &dest, Overwrite::Never, no_links).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        fs::remove_file(&dest).unwrap();
        let outcome = publish(&temp, &dest, Overwrite::Never, no_links).unwrap();
        assert_eq!(outcome.leftover, None);
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert!(!temp.exists());
        // A rename that fails after the reservation takes the reservation away again.
        let missing = dir.0.join(".gone");
        let dest2 = dir.0.join("d2");
        assert!(publish(&missing, &dest2, Overwrite::Never, no_links).is_err());
        assert!(!dest2.exists());
    }

    #[test]
    fn armor_streams_match_the_whole_value_functions() {
        let data: Vec<u8> = (0..10_000u32).map(|i| i.to_le_bytes()[1]).collect();
        let mut w = ArmorWriter::new(Vec::new(), Label::EncryptedFile);
        for piece in data.chunks(777) {
            w.write_all(piece).unwrap();
        }
        let text = w.finish().unwrap();
        assert_eq!(
            text,
            armor::encode(Label::EncryptedFile, &data)
                .unwrap()
                .into_bytes()
        );
        let mut reader = BufReader::with_capacity(10, Cursor::new(&text));
        assert!(starts_with_armor(&mut reader, Label::EncryptedFile).unwrap());
        let mut r = ArmorReader::new(reader, Label::EncryptedFile);
        let mut back = Vec::new();
        r.read_to_end(&mut back).unwrap();
        assert_eq!(back, data);
        // Trailing text, an overlong line, and a missing END line are refused, and every
        // later read repeats the error (review finding, Phase 2 PR: a later read returned
        // a clean end of input).
        for bad in [
            [&text[..], b"x\n"].concat(),
            [&text[..10], &[b'A'; 200], &text[10..]].concat(),
            text[..text.len() - 30].to_vec(),
        ] {
            let mut r = ArmorReader::new(Cursor::new(bad), Label::EncryptedFile);
            let err = r.read_to_end(&mut Vec::new()).unwrap_err();
            assert_eq!(afterq_error(&err), Some(Error::Malformed));
            for _ in 0..2 {
                let again = r.read(&mut [0; 100]).unwrap_err();
                assert_eq!(afterq_error(&again), Some(Error::Malformed));
            }
        }
    }

    /// Review finding (Phase 2 PR): the groups of a rejected line decoded before the bad
    /// character were returned by the next read.
    #[test]
    fn nothing_of_a_rejected_line_is_returned() {
        let text = armor::encode(Label::EncryptedFile, &data(200)).unwrap();
        // Break the last character of the second data line: its first 15 groups decode.
        let mut bad = text.into_bytes();
        let second_line_end = bad
            .iter()
            .enumerate()
            .filter(|&(_, &b)| b == b'\n')
            .nth(2)
            .unwrap()
            .0;
        bad[second_line_end - 1] = b'!';
        let mut r = ArmorReader::new(Cursor::new(bad), Label::EncryptedFile);
        let mut got = Vec::new();
        let err = loop {
            let mut buf = [0u8; 7];
            match r.read(&mut buf) {
                Ok(0) => panic!("a malformed text read to the end"),
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => break e,
            }
        };
        assert_eq!(afterq_error(&err), Some(Error::Malformed));
        assert_eq!(got, data(200)[..48]);
        assert_eq!(
            afterq_error(&r.read(&mut [0; 100]).unwrap_err()),
            Some(Error::Malformed)
        );
    }
}
