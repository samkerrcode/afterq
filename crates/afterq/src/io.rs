//! Adapters over `std::io` (feature `std`): seal and open streams and files in constant
//! memory, and read and write armor.
//!
//! Two levels of output, as decided in D2.3 (DESIGN.md › Opening):
//!
//! * **Verified.** [`open_to_path`] writes the plaintext to a temporary file next to the
//!   destination and renames it into place only after the whole object has been
//!   authenticated. A truncated or tampered input never leaves plaintext at the
//!   destination.
//! * **Provisional.** [`open_stream`] and [`OpenReader`] release plaintext chunk by chunk as
//!   it is authenticated. The object as a whole is authenticated only when the stream ends
//!   without error: until then the plaintext may be a truncated prefix. Use them only where
//!   the consumer can discard what it has seen if the stream fails.
//!
//! Errors from AfterQ travel inside [`std::io::Error`] with kind
//! [`InvalidData`](std::io::ErrorKind::InvalidData); [`afterq_error`] gets them back out.

use std::boxed::Box;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::string::String;
use std::vec::Vec;

use afterq_core::{Error, Suite};

use crate::armor::{self, Label};
use crate::envelope::{OpenPolicy, SealPolicy};
use crate::keys::{Keys, PublicKey};
use crate::streaming::{Opener, Sealer};

/// How much input is read at a time.
const READ_SIZE: usize = 64 * 1024;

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

/// A writer that seals what is written to it. Call [`SealWriter::finish`] at the end:
/// an object whose writer is dropped without it is incomplete and fails to open.
pub struct SealWriter<W: Write> {
    inner: W,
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

    fn flush_buf(&mut self) -> io::Result<()> {
        self.inner.write_all(&self.buf)?;
        self.buf.clear();
        Ok(())
    }

    /// Seals the last chunk, writes it and returns the inner writer, flushed.
    pub fn finish(mut self) -> io::Result<W> {
        let sealer = self
            .sealer
            .take()
            .ok_or_else(|| io::Error::other("SealWriter already failed"))?;
        sealer.finish(&mut self.buf).map_err(io_error)?;
        self.flush_buf()?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for SealWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let sealer = self
            .sealer
            .as_mut()
            .ok_or_else(|| io::Error::other("SealWriter already failed"))?;
        if let Err(e) = sealer.update(data, &mut self.buf) {
            self.sealer = None;
            return Err(io_error(e));
        }
        self.flush_buf()?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Seals everything `input` yields to `output`, in constant memory. Returns the number of
/// plaintext bytes.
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
/// a whole only when `read` returns 0 (end of stream) without an error first. A truncated
/// object yields a prefix of its plaintext and then an error.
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
            let result = if n == 0 {
                let opener = self.opener.take().expect("checked above");
                opener.finish(&mut self.out)
            } else {
                opener.update(&self.input[..n], &mut self.out)
            };
            if let Err(e) = result {
                // Plaintext not yet returned stays unreturned.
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
        self.fill()?;
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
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

/// Opens the attached object `input` yields and returns the plaintext, **verified**: only
/// after the whole object has been authenticated. Reads in constant-size pieces and fails
/// with an error of kind `InvalidInput` once the plaintext passes `limit` bytes, so a large
/// object cannot exhaust memory.
pub fn open_to_vec(
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    mut input: impl Read,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut opener = Opener::new(keys, context, policy).map_err(io_error)?;
    let mut buf = std::vec![0u8; READ_SIZE];
    let mut out = Vec::new();
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        opener.update(&buf[..n], &mut out).map_err(io_error)?;
        if out.len() > limit {
            return Err(too_large(limit));
        }
    }
    opener.finish(&mut out).map_err(io_error)?;
    if out.len() > limit {
        return Err(too_large(limit));
    }
    Ok(out)
}

fn too_large(limit: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        std::format!("plaintext larger than the {limit}-byte limit for in-memory output"),
    )
}

/// Whether [`open_to_path`] may replace an existing file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overwrite {
    /// Fail with [`io::ErrorKind::AlreadyExists`] if the destination exists.
    Never,
    /// Replace the destination.
    Allow,
}

/// A temporary file in the destination's directory, removed on drop unless kept.
struct TempFile {
    path: PathBuf,
    keep: bool,
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Creates a new file only the owner can read or write (on Unix; elsewhere the platform's
/// default permissions), failing if it exists.
pub fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn temp_path(dest: &Path) -> io::Result<PathBuf> {
    let mut random = [0u8; 8];
    crate::backend().rng().fill(&mut random).map_err(io_error)?;
    let mut name = String::from(".");
    name.push_str(
        &dest
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?
            .to_string_lossy(),
    );
    name.push_str(".afterq-");
    for b in random {
        name.push_str(&std::format!("{b:02x}"));
    }
    Ok(dest.with_file_name(name))
}

/// Puts a finished temporary file at `dest`.
fn publish(temp: &Path, dest: &Path, overwrite: Overwrite) -> io::Result<()> {
    match overwrite {
        Overwrite::Allow => fs::rename(temp, dest),
        Overwrite::Never => match fs::hard_link(temp, dest) {
            // A hard link fails if `dest` exists, so nothing is replaced, even in a race.
            Ok(()) => fs::remove_file(temp),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
            // File systems without hard links: check, then rename.
            Err(_) if dest.exists() => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination exists",
            )),
            Err(_) => fs::rename(temp, dest),
        },
    }
}

/// Opens the attached object `input` yields into the file `dest`. **Verified output:** the
/// plaintext goes to a temporary file in the same directory (created new, owner-only on
/// Unix), which is synced and renamed to `dest` only after the whole object has been
/// authenticated. On any failure the temporary file is removed and `dest` is untouched.
/// Returns the number of plaintext bytes.
///
/// The output file is owner-only on Unix: it holds decrypted data.
pub fn open_to_path(
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    input: impl Read,
    dest: &Path,
    overwrite: Overwrite,
) -> io::Result<u64> {
    if overwrite == Overwrite::Never && dest.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination exists",
        ));
    }
    let path = temp_path(dest)?;
    let file = create_private(&path)?;
    let mut temp = TempFile { path, keep: false };
    let mut writer = BufWriter::new(file);
    let n = open_stream(keys, context, policy, input, &mut writer)?;
    let file = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    file.sync_all()?;
    drop(file);
    publish(&temp.path, dest, overwrite)?;
    temp.keep = true;
    Ok(n)
}

/// A writer that armors what is written to it. Call [`ArmorWriter::finish`] at the end.
pub struct ArmorWriter<W: Write> {
    inner: W,
    encoder: armor::Encoder,
    text: String,
}

impl<W: Write> ArmorWriter<W> {
    /// An armor writer with this label.
    pub fn new(inner: W, label: Label) -> Self {
        Self {
            inner,
            encoder: armor::Encoder::new(label),
            text: String::new(),
        }
    }

    /// Writes the last line and the `END` line and returns the inner writer, flushed.
    pub fn finish(mut self) -> io::Result<W> {
        self.encoder.finish(&mut self.text).map_err(io_error)?;
        self.inner.write_all(self.text.as_bytes())?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for ArmorWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.encoder.update(data, &mut self.text);
        self.inner.write_all(self.text.as_bytes())?;
        self.text.clear();
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A reader that decodes armored text strictly ([`crate::armor`]), a line at a time, in
/// constant memory. Any departure from the canonical form is an error of kind
/// `InvalidData` carrying [`Error::Malformed`].
pub struct ArmorReader<R: BufRead> {
    inner: R,
    decoder: Option<armor::Decoder>,
    line: Vec<u8>,
    out: Vec<u8>,
    pos: usize,
}

impl<R: BufRead> ArmorReader<R> {
    /// An armor reader for this label.
    pub fn new(inner: R, label: Label) -> Self {
        Self {
            inner,
            decoder: Some(armor::Decoder::new(label)),
            line: Vec::with_capacity(armor::MAX_LINE_LEN),
            out: Vec::new(),
            pos: 0,
        }
    }

    /// Reads one line, at most [`armor::MAX_LINE_LEN`] bytes with its LF.
    fn read_line(&mut self) -> io::Result<()> {
        self.line.clear();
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
}

impl<R: BufRead> Read for ArmorReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.out.len() {
            self.out.clear();
            self.pos = 0;
            let Some(done) = self.decoder.as_ref().map(armor::Decoder::is_done) else {
                return Ok(0);
            };
            self.read_line()?;
            let decoder = self.decoder.take().expect("checked above");
            if done {
                // Nothing may follow the END line.
                if !self.line.is_empty() {
                    return Err(io_error(Error::Malformed));
                }
                decoder.finish().map_err(io_error)?;
                return Ok(0);
            }
            if self.line.is_empty() {
                return Err(io_error(Error::Malformed));
            }
            let mut decoder = decoder;
            decoder.line(&self.line, &mut self.out).map_err(io_error)?;
            self.decoder = Some(decoder);
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Whether a buffered reader's input starts with an armor `BEGIN` line for `label`
/// (without consuming anything). Reads at most one buffer.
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

    const ALLOW: SealPolicy = SealPolicy::allow_experimental();

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(std::format!("afterq-io-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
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

    #[test]
    fn open_to_vec_is_verified_and_bounded() {
        let key = SecretKey::generate(KemId::X_WING).unwrap();
        let env = sealed(&key, &[1; 100_000]);
        let policy = OpenPolicy::default();
        let out = open_to_vec(&key, b"io", &policy, &env[..], 100_000).unwrap();
        assert_eq!(out, std::vec![1; 100_000]);
        let err = open_to_vec(&key, b"io", &policy, &env[..], 99_999).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let err = open_to_vec(&key, b"io", &policy, &env[..env.len() - 1], 1 << 20).unwrap_err();
        assert_eq!(afterq_error(&err), Some(Error::Crypto));
    }

    #[test]
    fn open_to_path_is_verified_and_never_clobbers() {
        let dir = scratch("verified");
        let key = SecretKey::generate(KemId::ML_KEM_768).unwrap();
        let pt = std::vec![7u8; 200_000];
        let env = sealed(&key, &pt);
        let dest = dir.join("out.bin");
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
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        }
        open_to_path(&key, b"io", &policy, &env[..], &dest, Overwrite::Never).unwrap();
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
        open_to_path(&key, b"io", &policy, &env[..], &dest, Overwrite::Allow).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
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
        // Trailing text, an overlong line, and a missing END line are refused.
        for bad in [
            [&text[..], b"x\n"].concat(),
            [&text[..10], &[b'A'; 200], &text[10..]].concat(),
            text[..text.len() - 30].to_vec(),
        ] {
            let mut r = ArmorReader::new(Cursor::new(bad), Label::EncryptedFile);
            let err = r.read_to_end(&mut Vec::new()).unwrap_err();
            assert_eq!(afterq_error(&err), Some(Error::Malformed));
        }
    }
}
