//! `seal_file` and `open_file`: constant memory, nothing under the destination's name until it
//! is complete, and for `open_file` until it is verified (DESIGN.md › Python, *Files*).

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read};
use std::path::{Path, PathBuf};

use afterq::io::{Access, Overwrite, PublishOutcome, StagedFile, io_error};
use afterq::{OpenPolicy, SealPolicy};
use pyo3::exceptions::{PyException, PyFileNotFoundError, PyRuntimeWarning, PyValueError};
use pyo3::prelude::*;

use crate::args::{Context, Flag, OneOrMore, Recipients, with_keys};
use crate::errors::from_io;
use crate::keys::{SecretKey, Suite};
use crate::message::seal_policy;

/// How much is read between two looks at Python's pending signals.
const SIGNAL_INTERVAL: usize = 8 << 20;

/// The source file. It lets Ctrl-C stop a long call, which Python by itself could only act on
/// after the call, and records whether an error was its own, so that the exception names the
/// right file.
struct Source {
    file: File,
    unchecked: usize,
    failed: bool,
}

impl Source {
    fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: File::open(path)?,
            unchecked: 0,
            failed: false,
        })
    }
}

impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.unchecked >= SIGNAL_INTERVAL {
            self.unchecked = 0;
            // `None` while the interpreter shuts down: there is nobody to tell.
            if let Some(Err(raised)) = Python::try_attach(|py| py.check_signals()) {
                return Err(io::Error::other(raised));
            }
        }
        let result = self.file.read(buf);
        match &result {
            Ok(n) => self.unchecked += n,
            Err(e) => self.failed = e.kind() != io::ErrorKind::Interrupted,
        }
        result
    }
}

/// Opens the source, and refuses a destination that is the same file under any name. Without
/// this, `overwrite=True` would replace the only copy of the data. `os.path.samefile` compares
/// file identities on every platform, which stable Rust can't do on Windows.
fn open_source(py: Python<'_>, source: &Path, destination: &Path) -> PyResult<Source> {
    // This can block: on a pipe until there is a writer, which may be another Python thread.
    let opened = py
        .detach(|| Source::open(source))
        .map_err(|e| from_io(e, source, true))?;
    let same = py
        .import("os.path")?
        .call_method1("samefile", (source.as_os_str(), destination.as_os_str()));
    match same {
        Ok(same) if same.is_truthy()? => Err(PyValueError::new_err(
            "source and destination are the same file",
        )),
        Ok(_) => Ok(opened),
        // The source is open, so this is about the destination: nothing is there.
        Err(e) if e.is_instance_of::<PyFileNotFoundError>(py) => Ok(opened),
        // They can't be compared: refuse.
        Err(e) => Err(e),
    }
}

fn overwrite_mode(overwrite: Flag) -> Overwrite {
    if overwrite.0 {
        Overwrite::Allow
    } else {
        Overwrite::Never
    }
}

/// The counterpart of `afterq::io::open_to_path`, which the library does not have
/// ([#81](https://github.com/samkerrcode/afterq/issues/81)). A sealed file gets the default
/// permissions of a new file.
fn seal_to_path(
    suite: afterq::Suite,
    recipients: &[&afterq::PublicKey],
    context: &[u8],
    policy: &SealPolicy,
    input: impl Read,
    dest: &Path,
    overwrite: Overwrite,
) -> io::Result<PublishOutcome> {
    // Saves the work when the answer is already known; `publish` decides.
    if overwrite == Overwrite::Never && fs::symlink_metadata(dest).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination exists",
        ));
    }
    let mut writer = BufWriter::new(StagedFile::new(dest, Access::Default)?);
    afterq::io::seal_stream(suite, recipients, context, policy, input, &mut writer)?;
    writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .publish(overwrite)
}

/// Warns if the published file may have kept its hidden name too. The call succeeded, so this
/// is never an exception, which would say that the destination is as it was.
fn warn_leftover(py: Python<'_>, outcome: &PublishOutcome, dest: &Path) -> PyResult<()> {
    let Some(hidden) = &outcome.leftover else {
        return Ok(());
    };
    let message = format!(
        "{} is complete, but it may also still exist under the hidden name {}: deleting only the \
         first would leave its contents on disk",
        dest.display(),
        hidden.display()
    );
    let message = std::ffi::CString::new(message).expect("a path has no NUL");
    match PyErr::warn(py, &py.get_type::<PyRuntimeWarning>(), &message, 1) {
        // The caller made warnings errors (`-W error`). `sys.unraisablehook` still reports it.
        Err(e) if e.is_instance_of::<PyException>(py) => {
            e.write_unraisable(py, None);
            Ok(())
        }
        // `Err` is now `KeyboardInterrupt` or the like, which is not about this call.
        result => result,
    }
}

/// Encrypts the file source into the new file destination, in constant memory.
///
/// An existing destination raises FileExistsError unless overwrite=True, and is left as it was
/// if anything fails. Source and destination must be different files. The other arguments are
/// those of seal().
#[pyfunction]
#[pyo3(
    signature = (source, destination, recipients, *, context = Context::default(),
                 suite = Suite::Default, allow_experimental = Flag(false),
                 overwrite = Flag(false)),
    text_signature = "(source, destination, recipients, *, context=b'', suite=Suite.DEFAULT, \
                      allow_experimental=False, overwrite=False)"
)]
#[allow(clippy::too_many_arguments)]
pub fn seal_file(
    py: Python<'_>,
    source: PathBuf,
    destination: PathBuf,
    recipients: Recipients,
    context: Context<'_>,
    suite: Suite,
    allow_experimental: Flag,
    overwrite: Flag,
) -> PyResult<()> {
    let mut input = open_source(py, &source, &destination)?;
    let recipients: Vec<_> = recipients.get().into_iter().map(|key| &key.0).collect();
    let context = context.as_bytes();
    let outcome = py
        .detach(|| {
            seal_to_path(
                suite.into(),
                &recipients,
                context,
                &seal_policy(allow_experimental),
                BufReader::with_capacity(1 << 16, &mut input),
                &destination,
                overwrite_mode(overwrite),
            )
        })
        .map_err(|e| {
            let path = if input.failed { &source } else { &destination };
            from_io(e, path, allow_experimental.0)
        })?;
    warn_leftover(py, &outcome, &destination)
}

/// Decrypts the file source into the new file destination, in constant memory.
///
/// destination appears only after all of source has been verified. Until then the data is in a
/// hidden file next to it, which stays behind if the process is killed. On Unix, only the owner
/// can read either file; on Windows, both have the permissions that the directory gives new files.
///
/// An existing destination raises FileExistsError unless overwrite=True, and is left as it was
/// if anything fails. Source and destination must be different files. The other arguments and
/// the errors are those of open().
#[pyfunction]
#[pyo3(
    signature = (source, destination, keys, *, context = Context::default(),
                 overwrite = Flag(false)),
    text_signature = "(source, destination, keys, *, context=b'', overwrite=False)"
)]
pub fn open_file(
    py: Python<'_>,
    source: PathBuf,
    destination: PathBuf,
    keys: OneOrMore<SecretKey>,
    context: Context<'_>,
    overwrite: Flag,
) -> PyResult<()> {
    let mut input = open_source(py, &source, &destination)?;
    let keys = keys.get();
    let context = context.as_bytes();
    let outcome = py
        .detach(|| {
            let open = |keys: &dyn afterq::Keys| {
                afterq::io::open_to_path(
                    keys,
                    context,
                    &OpenPolicy::default(),
                    &mut input,
                    &destination,
                    overwrite_mode(overwrite),
                )
            };
            with_keys(&keys, open, io_error)
        })
        .map_err(|e| {
            let path = if input.failed { &source } else { &destination };
            from_io(e, path, true)
        })?;
    warn_leftover(py, &outcome.publication, &destination)
}
