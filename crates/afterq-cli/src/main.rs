//! `afterq`: post-quantum file encryption from the command line (experimental, unaudited;
//! the `PQE1` file format's bytes are fixed, its cryptographic assurance provisional).
//!
//! A thin layer over the `afterq` library: it parses arguments, reads and writes files and
//! turns errors into messages. Every cryptographic and format decision is the library's.

mod args;
mod inspect;
mod recovery;

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use afterq::armor::Label;
use afterq::format::SECRET_KEY_MAGIC;
use afterq::io::{
    Access, ArmorReader, ArmorWriter, Overwrite, PublishOutcome, SealWriter, StagedFile,
    afterq_error, is_limit_exceeded, open_stream, open_to_vec, sibling_kept_path,
};
use afterq::{
    Error, KemId, KeySet, OpenPolicy, PublicKey, SealPolicy, SecretKey, SecretVec, Status, Suite,
};

use args::{Command, Keygen, Open, Seal, Usage};
use recovery::{same_entry, warn_leftovers, warn_mismatched_pair};

/// The most plaintext `afterq open` holds in memory when it writes verified output to
/// standard output (decision D2.3). Larger objects need `-o FILE` or `--provisional`.
const STDOUT_LIMIT: usize = 64 << 20;
/// The longest key file read.
const MAX_KEY_FILE: u64 = afterq::format::MAX_KEY_ARMOR_LEN as u64;

const HELP: &str = "\
afterq: post-quantum file encryption (experimental, unaudited; do not protect real data)

Usage:
  afterq keygen [--kem KEM | -s SUITE] -o FILE [--force]
  afterq seal -r PUBKEY... [-s SUITE] [-c CONTEXT] --allow-experimental [-a] [-o OUT] [--force] [IN]
  afterq open -k KEY... [-c CONTEXT] [--require-suite SUITE] [--provisional] [-o OUT] [--force] [IN]
  afterq inspect [IN]
  afterq leftovers [--delete] FILE
  afterq --version | --help

keygen   Writes a secret key to FILE and its public key to FILE.pub. On Unix the secret
         key file is owner-only (mode 0600); elsewhere it gets the directory's default
         permissions, so check who can read it.
seal     Encrypts IN (default: standard input) to each recipient public key.
open     Decrypts IN with any of the secret keys. With -o, the plaintext reaches OUT only
         after the whole file has been authenticated (until then it is in a hidden file
         next to OUT, owner-only on Unix, which a failed cleanup or a killed command can
         leave behind); on standard output it is held in memory (up to 64 MiB) until
         then, unless --provisional streams it unverified.
inspect  Describes an encrypted file or key file, and the status of every algorithm in it.
         Nothing is decrypted. For a key file (FILE or FILE.pub) it also reads the other one
         and says whether the two belong together.
leftovers
         Lists hidden files that an interrupted command may have left next to FILE or
         FILE.pub. It goes by their names: it opens, changes and deletes nothing. With
         --delete it reads them, deletes those that show no sign of a secret key, and keeps
         the others and whatever it cannot examine. The deletion is not a secure erase. Do
         not run it while another afterq command is writing FILE or FILE.pub: it cannot tell
         that command's hidden file from an abandoned one, and may make the command fail.

Options:
  -s, --suite SUITE         default, default-xchacha, cnsa2, embedded (default: default)
      --kem KEM             x-wing, ml-kem-768, ml-kem-1024
  -r, --recipient FILE      a public key file (repeat for several recipients, up to 256)
  -k, --key FILE            a secret key file (repeat to try several)
  -c, --context TEXT        the context the file is bound to; opening needs the same one
      --context-hex HEX     the context as hex bytes
      --allow-experimental  seal with Experimental algorithms (today: every suite)
      --require-suite SUITE refuse a file unless its payload and the recipient entry for
                            your key use SUITE's algorithms (other recipients' entries
                            are not checked)
  -a, --armor               write the encrypted file as ASCII armor
  -o, --output FILE         write to FILE instead of standard output
      --force               replace an existing output file, but never a directory, a named
                            pipe or a device. seal and open never replace the input, a key
                            file given with -r or -k, another file that starts as a secret
                            key does, or a file they cannot check; keygen replaces the secret
                            key in FILE, but never one in FILE.pub
      --provisional         stream unverified plaintext to standard output
      --delete              with leftovers: delete unfinished output, but no secret key

Exit status: 0 success, 1 failure, 2 usage error.
";

fn main() -> ExitCode {
    // Not `args()`, which panics if one is not valid Unicode, as a file name need not be.
    let argv: Vec<_> = std::env::args_os().skip(1).collect();
    let command = match args::parse(&argv) {
        Ok(c) => c,
        Err(Usage(message)) => {
            eprintln!("afterq: {message}\nRun `afterq --help` for usage.");
            return ExitCode::from(2);
        }
    };
    let result = match command {
        Command::Help => {
            print!("{HELP}");
            Ok(())
        }
        Command::Version => {
            version();
            Ok(())
        }
        Command::Keygen(k) => keygen(&k),
        Command::Seal(s) => seal(&s),
        Command::Open(o) => open(&o),
        Command::Inspect(input) => inspect::run(input.as_deref()),
        Command::Leftovers(l) => recovery::leftovers(&l.file, l.delete),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("afterq: {message}");
            ExitCode::FAILURE
        }
    }
}

fn version() {
    let info = afterq::backend_info();
    println!(
        "afterq {} (experimental, unaudited; PQE1)",
        env!("CARGO_PKG_VERSION")
    );
    println!("backend: {} ({})", info.name, info.summary);
    for c in info.components {
        println!("  {} {}: {}", c.name, c.version, c.provides);
    }
}

/// `path` as every message shows it (issue #80): as it is if it is valid Unicode, and otherwise
/// quoted, with escapes for what is not (`"alice-\xFF.key"`). `Path::display` would show each such
/// part as `�`, and different files alike. Only for messages, never to build a path.
pub(crate) fn show(path: &Path) -> Cow<'_, str> {
    match path.to_str() {
        Some(name) => name.into(),
        None => format!("{path:?}").into(),
    }
}

/// Words a library error for the command line. `Crypto` stays opaque, as the library
/// keeps it.
fn describe(e: Error) -> String {
    match e {
        Error::Malformed => "not a valid AfterQ file or key (malformed)".into(),
        Error::UnknownAlgorithm => {
            "uses an algorithm or format version this build does not know".into()
        }
        Error::Unsupported => "uses an algorithm this build's backend does not provide".into(),
        Error::Policy => {
            "refused by policy (an algorithm's status, the required suite, or the unwrap budget)"
                .into()
        }
        Error::NoRecipient => "the file is not addressed to any of the given keys".into(),
        Error::Crypto => "decryption failed: wrong key or context, or the file was changed \
                          or truncated"
            .into(),
        Error::InvalidPublicKey => "invalid public key".into(),
        Error::InvalidLength => "invalid length (a context longer than 4096 bytes, or too \
                                 many recipients)"
            .into(),
        other => other.to_string(),
    }
}

fn io_message(what: &str, e: &io::Error) -> String {
    match afterq_error(e) {
        Some(inner) => format!("{what}: {}", describe(inner)),
        None => format!("{what}: {e}"),
    }
}

/// Reads at most `limit` bytes into a buffer reserved once, so a secret key file's text is
/// never copied by a reallocation, and wiped when dropped.
pub(crate) fn read_key_file(reader: impl Read, limit: u64) -> io::Result<SecretVec> {
    let capacity = usize::try_from(limit + 1).expect("key files are small");
    let mut bytes = Vec::with_capacity(capacity);
    let read = reader.take(limit + 1).read_to_end(&mut bytes);
    // Hand the bytes to the wiping buffer before acting on the result.
    let text = SecretVec::new(bytes);
    read?;
    if text.expose_secret().len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too large for a key file",
        ));
    }
    Ok(text)
}

pub(crate) fn read_bounded(path: &Path, limit: u64) -> Result<SecretVec, String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", show(path)))?;
    read_key_file(file, limit).map_err(|e| format!("{}: {e}", show(path)))
}

/// Reads the public key in `path`. Refuses `output` if it is that file: see
/// [`refuse_same_file`].
fn load_public(path: &Path, output: Option<&Path>) -> Result<PublicKey, String> {
    let file = open_input(path)?;
    let text = read_key_file(&file, MAX_KEY_FILE).map_err(|e| format!("{}: {e}", show(path)))?;
    if Label::detect(text.expose_secret()) == Some(Label::SecretKey) {
        return Err(format!(
            "{}: this is a secret key; give the public key ({})",
            show(path),
            show(&public_path_for(path))
        ));
    }
    let key = PublicKey::from_armor(text.expose_secret())
        .map_err(|e| format!("{}: {}", show(path), describe(e)))?;
    refuse_key_file(path, "-r", file, output)?;
    Ok(key)
}

/// Reads the secret key in `path`. Refuses `output` if it is that file: see
/// [`refuse_same_file`].
fn load_secret(path: &Path, output: Option<&Path>) -> Result<SecretKey, String> {
    #[cfg(unix)]
    if let Ok(meta) = fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "afterq: warning: {} can be read by other users; run `chmod 600 {}`",
                show(path),
                show(path)
            );
        }
    }
    let file = open_input(path)?;
    let text = read_key_file(&file, MAX_KEY_FILE).map_err(|e| format!("{}: {e}", show(path)))?;
    let key = SecretKey::from_armor(text.expose_secret())
        .map_err(|e| format!("{}: {}", show(path), describe(e)))?;
    refuse_key_file(path, "-k", file, output)?;
    Ok(key)
}

fn kem_for(k: &Keygen) -> KemId {
    k.kem
        .unwrap_or_else(|| k.suite.unwrap_or(Suite::Default).spec().kem)
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Refuses to replace `path`. On a file system without hard links, a command killed while
/// publishing leaves an empty placeholder under the destination name (issue #30), which the
/// user would not recognize, so an empty file gets a hint.
fn exists_message(path: &Path) -> String {
    let mut message = format!("{} exists; pass --force to replace it", show(path));
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() == 0) {
        message.push_str(
            " (it is empty: it may be a placeholder that an interrupted `afterq` command left)",
        );
    }
    message
}

/// Writes `bytes` to a new staged file for `dest` and syncs it. Nothing appears at `dest`
/// until it is published.
fn stage(dest: &Path, access: Access, bytes: &[u8]) -> Result<StagedFile, String> {
    let mut staged = StagedFile::new(dest, access).map_err(|e| format!("{}: {e}", show(dest)))?;
    staged
        .write_all(bytes)
        .and_then(|()| staged.file().sync_all())
        .map_err(|e| format!("{}: {e}", show(dest)))?;
    Ok(staged)
}

/// `afterq keygen`. Both files are written and synced under hidden names first, so a
/// failure while writing changes nothing; only then are they published, the secret key
/// first. Without `--force` each is published only if its name is free, and the secret key
/// is taken back if the public key cannot be published. With `--force` an existing secret
/// key is first moved aside under a hidden name and put back if either file cannot be
/// published, so a failure never loses the key that opens existing files; it is deleted
/// only once the new pair is in place. If the process is killed in between, it is still
/// there, as `.FILE.afterq-old-…`, and the next `keygen` for FILE says so. It also says so if
/// the kill left the new secret key next to the old public key. Files that changed or appeared
/// since the start are not replaced, even with `--force`.
fn keygen(k: &Keygen) -> Result<(), String> {
    let kem = kem_for(k);
    let public_path = public_path_for(&k.output);
    let secret_dest = Destination::look(&k.output)?;
    let public_dest = Destination::look(&public_path)?;
    warn_leftovers(&k.output, true);
    warn_leftovers(&public_path, false);
    warn_mismatched_pair(&k.output, &public_path, k.force);
    for path in [&k.output, &public_path] {
        refuse_not_a_file(path, false)?;
    }
    // Only FILE is kept aside while it is replaced, so a secret key in FILE.pub would be lost.
    refuse_secret_key(&public_path)?;
    for path in [&k.output, &public_path] {
        if !k.force && exists(path) {
            return Err(exists_message(path));
        }
    }
    let key = SecretKey::generate(kem).map_err(describe)?;
    let secret = key.to_armor().map_err(describe)?;
    let staged_secret = stage(&k.output, Access::OwnerOnly, secret.expose_secret())?;
    let staged_public = stage(
        &public_path,
        Access::Default,
        key.public_key().to_armor().as_bytes(),
    )?;
    publish_key_pair(
        &secret_dest,
        &public_dest,
        staged_secret,
        staged_public,
        k.force,
    )?;
    let info = kem.expect_info();
    println!(
        "Generated a key pair: {} ({}, {}).",
        info.name, info.class, info.status
    );
    // `Access::OwnerOnly` sets mode 0600 on Unix only; elsewhere the file gets the
    // directory's default permissions, so say so instead of promising owner-only.
    let protection = if cfg!(unix) {
        "owner-only; keep it private"
    } else {
        "uses default permissions; check that only you can read it"
    };
    println!("  secret key:  {} ({protection})", show(&k.output));
    println!(
        "  public key:  {} (give this to senders)",
        show(&public_path)
    );
    println!("  fingerprint: {}", key.fingerprint());
    Ok(())
}

/// An output file's name, and what was there when the command began. The checks of a
/// destination come before the work, which can take minutes, so `--force` replaces only what they
/// saw (issue #73).
struct Destination<'a> {
    path: &'a Path,
    /// What the name itself belonged to: a link, not what it leads to, because publishing
    /// replaces the link.
    before: Option<fs::Metadata>,
}

impl<'a> Destination<'a> {
    /// Looks at `path`. Must come before every check of it, so that a change after a check is
    /// noticed.
    fn look(path: &'a Path) -> Result<Self, String> {
        let before = match fs::symlink_metadata(path) {
            Ok(m) => Some(m),
            Err(e) if is_missing(&e) => None,
            Err(e) => return Err(format!("{}: {e}", show(path))),
        };
        Ok(Self { path, before })
    }

    /// Whether the entry seen at the start is now at `path`, not written to since.
    fn is_at(&self, path: &Path) -> io::Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(now) => Ok(self.before.as_ref().is_some_and(|b| same_entry(b, &now))),
            Err(e) if is_missing(&e) => Ok(self.before.is_none()),
            Err(e) => Err(e),
        }
    }

    /// Refuses if the destination is no longer what it was at the start.
    fn refuse_changed(&self) -> Result<(), String> {
        match self.is_at(self.path) {
            Ok(true) => Ok(()),
            Ok(false) => Err(self.changed_message()),
            Err(e) => Err(format!(
                "could not check whether {} changed while this command ran ({e}), so it is not \
                 replaced; the new output is discarded",
                show(self.path)
            )),
        }
    }

    fn changed_message(&self) -> String {
        let what = match (&self.before, exists(self.path)) {
            (None, _) => "appeared",
            (Some(_), true) => "changed",
            (Some(_), false) => "was moved or deleted",
        };
        format!(
            "{} {what} while this command ran, so it is not replaced; the new output is \
             discarded. Check that file, then run the command again",
            show(self.path)
        )
    }

    /// Publishes `staged` here. With `force` it replaces the file seen at the start, and nothing
    /// else.
    ///
    /// If nothing was there, publishing itself refuses a file that has appeared since, in one
    /// step. Replacing takes two, the check and the rename: `std` cannot do both at once. So the
    /// check comes last, after the file is synced, which can take long. On a refusal the staged
    /// file is dropped, which tries to delete it.
    fn publish(&self, staged: StagedFile, force: bool) -> Result<(), String> {
        let mut refusal = None;
        let published = if force && self.before.is_some() {
            staged.publish_checked(Overwrite::Allow, || {
                self.refuse_changed().map_err(|why| {
                    refusal = Some(why);
                    io::ErrorKind::Other.into()
                })
            })
        } else {
            staged.publish(Overwrite::Never)
        };
        let outcome = published.map_err(|e| match refusal {
            Some(why) => why,
            None if e.kind() != io::ErrorKind::AlreadyExists => self.message(&e),
            None if force => self.changed_message(),
            None => exists_message(self.path),
        })?;
        warn_second_name(&outcome, self.path);
        Ok(())
    }

    fn message(&self, e: &io::Error) -> String {
        format!("{}: {e}", show(self.path))
    }
}

/// Warns if `dest` was published but may have kept the hidden name it was staged under
/// (issue #30).
fn warn_second_name(outcome: &PublishOutcome, dest: &Path) {
    if let Some(hidden) = &outcome.leftover {
        // Not `eprintln!`, which panics if it cannot write: `dest` is published, and `keygen`
        // may still have its public key to publish.
        let _ = writeln!(
            io::stderr(),
            "afterq: warning: {}",
            second_name_warning(hidden, dest)
        );
    }
}

/// What to say if the library could not remove `hidden`, the name `dest` was staged under. It
/// reports the failed removal and does not look at the names again, so this says what the
/// hidden one should be, and to check `dest` before removing it.
fn second_name_warning(hidden: &Path, dest: &Path) -> String {
    format!(
        "{} is complete, but {}, the hidden name it was written under, could not be removed. If \
         it is still there, it should be a second name for the same file, so the contents stay \
         on disk until both are gone. Check that {} is there and is what you expect, then remove \
         the hidden one by hand.",
        show(dest),
        show(hidden),
        show(dest)
    )
}

/// Moves `from` to `to` if that name is free: in one step where the file system has hard links,
/// otherwise after a look at it.
fn move_to_free_name(from: &Path, to: &Path) -> io::Result<()> {
    match fs::hard_link(from, to) {
        Ok(()) => {
            // If this fails, the hidden name is a second one for the same file, and the next
            // command for it says so.
            let _ = fs::remove_file(from);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
        Err(_) if exists(to) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(_) => fs::rename(from, to),
    }
}

/// After `keygen` failed because of `why`: puts the old secret key, kept as `backup`, back at
/// `path`, or with no old one removes the new one. `new` is the new secret key, if it was
/// published. Whatever else has the name by now is not this command's, and is left alone.
/// Returns `why`, and where the keys are if that needs saying.
fn undo_secret_key(
    path: &Path,
    new: Option<&Destination<'_>>,
    backup: Option<&Path>,
    why: String,
) -> String {
    let is_new = new.is_some_and(|new| new.is_at(path).unwrap_or(false));
    let Some(backup) = backup else {
        let is_gone = || fs::symlink_metadata(path).is_err_and(|e| is_missing(&e));
        return if is_new {
            match fs::remove_file(path) {
                Ok(()) => why,
                Err(e) => format!(
                    "{why}; the new secret key could not be removed ({e}) and is still at {}",
                    show(path)
                ),
            }
        } else if new.is_none() || is_gone() {
            why
        } else {
            format!(
                "{why}; {} may no longer be the new secret key, so it is left alone",
                show(path)
            )
        };
    };
    let put_back = if is_new {
        fs::rename(backup, path)
    } else {
        move_to_free_name(backup, path)
    };
    match put_back {
        Ok(()) => format!("{why}; the existing secret key is back in place"),
        Err(e) => format!(
            "{why}; the previous secret key could not be put back ({e}) and is kept as {}",
            show(backup)
        ),
    }
}

/// Publishes a staged key pair, over an existing one with `force`, without ever being left
/// without the old secret key on a failure. A file that is neither the one seen at the start nor
/// this command's own is not replaced or deleted (issue #73).
fn publish_key_pair(
    secret: &Destination<'_>,
    public: &Destination<'_>,
    staged_secret: StagedFile,
    staged_public: StagedFile,
    force: bool,
) -> Result<(), String> {
    // To recognize the new secret key once it is published.
    let new = Destination {
        path: secret.path,
        before: Some(
            staged_secret
                .file()
                .metadata()
                .map_err(|e| secret.message(&e))?,
        ),
    };
    let backup = if force && secret.before.is_some() {
        let backup = sibling_kept_path(secret.path).map_err(|e| secret.message(&e))?;
        fs::rename(secret.path, &backup).map_err(|e| {
            if is_missing(&e) {
                secret.changed_message()
            } else {
                secret.message(&e)
            }
        })?;
        Some(backup)
    } else {
        None
    };
    let undo = |new, why| undo_secret_key(secret.path, new, backup.as_deref(), why);
    // Checked only now, under its hidden name: this is the file that will be deleted.
    if let Some(b) = &backup
        && !secret.is_at(b).unwrap_or(false)
    {
        let why = format!(
            "{} changed while this command ran, so it is not replaced",
            show(secret.path)
        );
        return Err(undo(None, why));
    }
    // The name is free now: a file that takes it is not replaced.
    let free = Destination {
        path: secret.path,
        before: None,
    };
    free.publish(staged_secret, force)
        .map_err(|why| undo(None, why))?;
    public
        .publish(staged_public, force)
        .map_err(|why| undo(Some(&new), why))?;
    if let Some(b) = backup
        && let Err(e) = fs::remove_file(&b)
    {
        eprintln!(
            "afterq: warning: the replaced secret key could not be removed and is still at \
             {} ({e}). It may be the only copy of a key that opens your files: keep it until you \
             know that no file you need is sealed to it (`afterq inspect` shows its \
             fingerprint).",
            show(&b)
        );
    }
    Ok(())
}

pub(crate) fn public_path_for(secret: &Path) -> PathBuf {
    let mut name = secret.as_os_str().to_owned();
    name.push(".pub");
    PathBuf::from(name)
}

/// The input file, or standard input for none or `-`.
pub(crate) fn input_path(input: Option<&Path>) -> Option<&Path> {
    input.filter(|p| p.as_os_str() != "-")
}

fn open_input(path: &Path) -> Result<File, String> {
    File::open(path).map_err(|e| format!("{}: {e}", show(path)))
}

pub(crate) fn raw_input(input: Option<&Path>) -> Result<Box<dyn Read>, String> {
    Ok(match input_path(input) {
        None => Box::new(io::stdin()),
        Some(p) => Box::new(open_input(p)?),
    })
}

/// The input, and a second handle to the same open file for [`is_same_file`], if one can be had.
fn raw_input_and_handle(input: Option<&Path>) -> Result<(Box<dyn Read>, io::Result<File>), String> {
    Ok(match input_path(input) {
        None => (Box::new(io::stdin()), stdin_handle()),
        Some(p) => {
            let file = open_input(p)?;
            let handle = file.try_clone();
            (Box::new(file), handle)
        }
    })
}

/// A handle to whatever standard input is: a file, a pipe, a terminal.
fn stdin_handle() -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        io::stdin().as_fd().try_clone_to_owned().map(File::from)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        io::stdin().as_handle().try_clone_to_owned().map(File::from)
    }
    #[cfg(not(any(unix, windows)))]
    Err(io::ErrorKind::Unsupported.into())
}

/// The longest prefix looked at to tell armor from a binary file: more than any `BEGIN`
/// line.
const HEAD_LEN: usize = 64;

/// Reads the first bytes of the input `raw`, as many as [`HEAD_LEN`] unless it is
/// shorter: a pipe can deliver fewer in one read. Returns them and a reader of the whole
/// input, those bytes included.
pub(crate) fn peek_input(mut raw: Box<dyn Read>) -> Result<(Vec<u8>, Box<dyn BufRead>), String> {
    let mut head = vec![0u8; HEAD_LEN];
    let mut got = 0;
    while got < HEAD_LEN {
        match raw.read(&mut head[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    head.truncate(got);
    let reader = BufReader::with_capacity(1 << 16, Cursor::new(head.clone()).chain(raw));
    Ok((head, Box::new(reader)))
}

/// Checks the destination of `seal` and `open` before anything is staged: replacing the wrong
/// file loses it even if the output is correct (issue #67). Refuses `output` if it is the
/// input, if it is not a regular file (issue #74), if it holds a secret key, if any of this
/// cannot be found out, or, without `force`, if it exists. `input` is the argument, and `handle`
/// is a handle to the open input ([`raw_input_and_handle`]).
///
/// The key files given to the command are the other half of the check: [`load_public`] and
/// [`load_secret`] compare each with the output while they have it open. Holding them all open
/// until here could pass the limit on open files, with up to 256 recipients.
fn check_destination(
    input: Option<&Path>,
    handle: io::Result<File>,
    output: &Path,
    force: bool,
) -> Result<(), String> {
    refuse_same_file(input_path(input), handle, output, "the input file")?;
    refuse_not_a_file(output, true)?;
    refuse_secret_key(output)?;
    if !force && exists(output) {
        return Err(exists_message(output));
    }
    Ok(())
}

/// Refuses `output` if it is the key file `path`, which was given with `option` and is open
/// as `file`, whatever it holds and whether or not the command turns out to need it.
fn refuse_key_file(
    path: &Path,
    option: &str,
    file: File,
    output: Option<&Path>,
) -> Result<(), String> {
    let Some(output) = output else {
        return Ok(());
    };
    refuse_same_file(
        Some(path),
        Ok(file),
        output,
        format_args!(
            "a key file this command was given ({option} {})",
            show(path)
        ),
    )
}

/// Refuses `output` if it is the file `source`, described by `what`, or if that cannot be
/// found out.
fn refuse_same_file(
    source: Option<&Path>,
    handle: io::Result<File>,
    output: &Path,
    what: impl std::fmt::Display,
) -> Result<(), String> {
    let output_name = show(output);
    match is_same_file(source, handle, output) {
        Ok(false) => Ok(()),
        Ok(true) => Err(format!(
            "{output_name} is {what}; write the output somewhere else"
        )),
        Err(e) => Err(format!(
            "could not check whether {output_name} is {what} ({e}); write the output somewhere \
             else"
        )),
    }
}

/// Refuses `dest` if something is there that is not a regular file, or if that cannot be found
/// out (issue #74). Publishing puts a new file under the name `dest` and never writes into what
/// is there, so a pipe or a device would be lost and its reader get nothing. A link is judged by
/// what it leads to; one that leads to nothing may be replaced. `stdout` says whether the
/// command can write to standard output instead.
fn refuse_not_a_file(dest: &Path, stdout: bool) -> Result<(), String> {
    // Never opened: opening a named pipe would block.
    let file_type = match fs::metadata(dest) {
        Ok(m) if m.is_file() => return Ok(()),
        Ok(m) => m.file_type(),
        Err(e) if is_missing(&e) => return Ok(()),
        Err(e) => {
            return Err(format!(
                "could not check whether {} is a regular file ({e}), so it is not replaced; \
                 choose another output",
                show(dest)
            ));
        }
    };
    let (what, takes_output) = describe_file_type(file_type);
    let link = if fs::symlink_metadata(dest).is_ok_and(|m| m.is_symlink()) {
        "a link to "
    } else {
        ""
    };
    let advice = if takes_output && stdout {
        "to write into it, leave out -o and redirect standard output to it"
    } else {
        "choose another output"
    };
    Err(format!(
        "{} is {link}{what}, and only a regular file is ever replaced; {advice}",
        show(dest)
    ))
}

/// What a file that is not a regular one is, and whether to suggest redirecting output into it.
/// Not for a device: it may be a disk, which that would overwrite.
fn describe_file_type(t: fs::FileType) -> (&'static str, bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if t.is_fifo() {
            return ("a named pipe", true);
        }
        if t.is_char_device() || t.is_block_device() {
            return ("a device", false);
        }
        if t.is_socket() {
            return ("a socket", false);
        }
    }
    if t.is_dir() {
        ("a directory", false)
    } else {
        ("something else", false)
    }
}

/// Refuses to replace `dest` if it holds a secret key, or if that cannot be found out.
fn refuse_secret_key(dest: &Path) -> Result<(), String> {
    match holds_secret_key(dest) {
        Ok(false) => Ok(()),
        Ok(true) => Err(format!(
            "{} holds a secret key, which may be the only one that opens existing files, so it is \
             not replaced; choose another output, or move it away first",
            show(dest)
        )),
        Err(e) => Err(format!(
            "could not check whether {} holds a secret key ({e}), so it is not replaced; choose \
             another output, or move it away first",
            show(dest)
        )),
    }
}

/// Whether the file at `path`, or the one a link there leads to, starts as a secret key file
/// does: with the armor's `BEGIN` line, whatever ends that line, or with a bare key record.
/// `Ok(false)` if there is no regular file ([`refuse_not_a_file`] refuses those).
///
/// It reads only the start, so that replacing a large file stays cheap and a document that
/// quotes a key's label is not taken for a key. A key further inside a file, or one whose
/// start is damaged, is not recognized. `leftovers --delete` searches the whole file instead,
/// because there the user names no file to give up.
fn holds_secret_key(path: &Path) -> io::Result<bool> {
    // Before opening: opening a named pipe would block.
    match fs::metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Ok(false),
        Err(e) if is_missing(&e) => return Ok(false),
        Err(e) => return Err(e),
    }
    let mut head = Vec::with_capacity(HEAD_LEN);
    let read = File::open(path)?
        .take(HEAD_LEN as u64)
        .read_to_end(&mut head);
    // Part of the key may be in it: hand it to the wiping buffer before acting on the result.
    let head = SecretVec::new(head);
    read?;
    let head = head.expose_secret();
    let begin = Label::SecretKey.begin_line();
    Ok(head.starts_with(begin.trim_end().as_bytes()) || head.starts_with(&SECRET_KEY_MAGIC))
}

/// Whether `e` says that there is no file at a path, or that a link there leads to none.
fn is_missing(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// Whether `output` is the file `input` (the same file under any name, hard links included),
/// so that publishing over it would destroy that file. `input` is the command's input (none for
/// standard input) or a key file; `handle` is a handle to it, open.
///
/// `Ok(false)` if there is nothing to destroy: no file at `output`, or an input that is a
/// pipe, a terminal or another stream. An error means that both may be regular files and
/// could not be compared, so the caller must refuse (issue #38).
///
/// On Unix: the same device and inode. On Windows stable `std` exposes no file identity
/// (`MetadataExt::file_index` is unstable, issue #14), so this is a conservative,
/// best-effort stand-in: the check holds the input open for reading and opens `output`
/// sharing nothing, an open that fails if `output` is the input under any name. It is
/// tried only when both have the same size, creation and last-write times (to 100 ns)
/// and attributes. Both are read through open handles, from the file record rather than
/// the possibly stale directory entry of another hard link. The comparison makes it
/// unlikely that a different file which another process has open is refused, but does
/// not rule it out: any failure of that open counts as the same file, so an error is a
/// refusal, never a lost input. Elsewhere: canonical paths, which miss hard links and
/// standard input.
fn is_same_file(input: Option<&Path>, handle: io::Result<File>, output: &Path) -> io::Result<bool> {
    let out = match fs::metadata(output) {
        // Nothing there, or a link to nothing.
        Err(e) if is_missing(&e) => return Ok(false),
        out => out,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = input;
        let both = both_metadata(handle.and_then(|f| f.metadata()), out)?;
        Ok(both.is_some_and(|(a, b)| a.dev() == b.dev() && a.ino() == b.ino()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        // A path that has no canonical form is still compared below.
        if same_canonical_path(input, output).unwrap_or(false) {
            return Ok(true);
        }
        // `file` is held open (read access) until the probe below has run.
        let (file, meta) = match handle {
            Ok(file) => {
                let meta = file.metadata();
                // Consoles and pipes have no file record to read. `std` has no other way to
                // tell them from a file, and a file open for reading does have one.
                if meta.is_err() && input.is_none() {
                    return Ok(false);
                }
                (Some(file), meta)
            }
            Err(e) => (None, Err(e)),
        };
        let Some((a, b)) = both_metadata(meta, out)? else {
            return Ok(false);
        };
        let same_record = a.is_file()
            && b.is_file()
            && a.file_size() == b.file_size()
            && a.creation_time() == b.creation_time()
            && a.last_write_time() == b.last_write_time()
            && a.file_attributes() == b.file_attributes();
        if !same_record {
            return Ok(false);
        }
        let probe = fs::OpenOptions::new().read(true).share_mode(0).open(output);
        drop(file);
        Ok(probe.is_err())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (handle, out);
        same_canonical_path(input, output)
    }
}

/// The metadata of two files that may be the same one. `None` if one of them is known not to
/// be a regular file and the other can't be read: then they are not the same regular file.
/// An error if that is not known.
#[cfg(any(unix, windows))]
fn both_metadata(
    a: io::Result<fs::Metadata>,
    b: io::Result<fs::Metadata>,
) -> io::Result<Option<(fs::Metadata, fs::Metadata)>> {
    match (a, b) {
        (Ok(a), Ok(b)) => Ok(Some((a, b))),
        (Ok(known), Err(_)) | (Err(_), Ok(known)) if !known.is_file() => Ok(None),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

/// Whether `input` is a path that resolves to the same canonical path as `output`.
#[cfg(not(unix))]
fn same_canonical_path(input: Option<&Path>, output: &Path) -> io::Result<bool> {
    match input {
        Some(p) => Ok(fs::canonicalize(p)? == fs::canonicalize(output)?),
        None => Ok(false),
    }
}

fn seal(s: &Seal) -> Result<(), String> {
    let dest = s.output.as_deref().map(Destination::look).transpose()?;
    let recipients = s
        .recipients
        .iter()
        .map(|p| load_public(p, s.output.as_deref()).map(|k| (p, k)))
        .collect::<Result<Vec<_>, _>>()?;
    // Friendly versions of the library's policy checks; the library enforces them anyway.
    for (path, key) in &recipients {
        if !s.suite.allows_recipient(key.kem()) {
            return Err(format!(
                "suite {} does not seal to {} keys ({}); it takes {}",
                s.suite.cli_name(),
                key.kem(),
                show(path),
                allowed_kems(s.suite)
            ));
        }
    }
    let policy = if s.allow_experimental {
        SealPolicy::allow_experimental()
    } else {
        SealPolicy::default()
    };
    let worst = recipients
        .iter()
        .map(|(_, k)| k.kem().expect_info().status)
        .chain([s.suite.status()])
        .max()
        .unwrap_or(Status::Recommended);
    if worst > policy.minimum_status && worst <= Status::Experimental {
        return Err(format!(
            "suite {} or a recipient key uses Experimental algorithms (every post-quantum \
             KEM is still a draft or newly standardized); pass --allow-experimental to seal \
             anyway",
            s.suite.cli_name()
        ));
    }
    let keys: Vec<&PublicKey> = recipients.iter().map(|(_, k)| k).collect();

    if s.output.is_none() && !s.armor && io::stdout().is_terminal() {
        return Err(
            "refusing to write binary output to a terminal; use -o FILE or -a (armor)".into(),
        );
    }
    let (input, handle) = raw_input_and_handle(s.input.as_deref())?;
    let input = Box::new(BufReader::with_capacity(1 << 16, input));
    match &dest {
        Some(dest) => {
            let path = dest.path;
            warn_leftovers(path, exists(&public_path_for(path)));
            check_destination(s.input.as_deref(), handle, path, s.force)?;
            let staged = StagedFile::new(path, Access::Default)
                .map_err(|e| format!("{}: {e}", show(path)))?;
            let staged = seal_into(s, &keys, &policy, input, BufWriter::new(staged))
                .and_then(|w| w.into_inner().map_err(io::IntoInnerError::into_error))
                .map_err(|e| io_message("seal", &e))?;
            dest.publish(staged, s.force)?;
        }
        None => {
            seal_into(
                s,
                &keys,
                &policy,
                input,
                BufWriter::new(io::stdout().lock()),
            )
            .and_then(|mut w| w.flush())
            .map_err(|e| io_message("seal", &e))?;
        }
    }
    Ok(())
}

/// Seals `input` into `sink`, armored with `-a`, and returns the sink.
fn seal_into<W: Write>(
    s: &Seal,
    keys: &[&PublicKey],
    policy: &SealPolicy,
    mut input: Box<dyn BufRead>,
    sink: W,
) -> io::Result<W> {
    if s.armor {
        let armored = ArmorWriter::new(sink, Label::EncryptedFile);
        let mut w = SealWriter::new(armored, s.suite, keys, &s.context, policy)?;
        io::copy(&mut input, &mut w)?;
        w.finish()?.finish()
    } else {
        let mut w = SealWriter::new(sink, s.suite, keys, &s.context, policy)?;
        io::copy(&mut input, &mut w)?;
        w.finish()
    }
}

fn allowed_kems(suite: Suite) -> String {
    match suite.spec().recipient_kems {
        Some(kems) => kems
            .iter()
            .map(|k| k.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        None => "any post-quantum or hybrid KEM".into(),
    }
}

fn open(o: &Open) -> Result<(), String> {
    let dest = o.output.as_deref().map(Destination::look).transpose()?;
    let mut keys = KeySet::new();
    for path in &o.keys {
        if !keys.insert(load_secret(path, o.output.as_deref())?) {
            eprintln!(
                "afterq: warning: {} is the same key as an earlier -k; ignored",
                show(path)
            );
        }
    }
    let mut policy = OpenPolicy::default();
    if let Some(suite) = o.require_suite {
        policy = policy.with_required_suite(suite);
    }
    let (input, handle) = raw_input_and_handle(o.input.as_deref())?;
    if let Some(path) = &o.output {
        warn_leftovers(path, exists(&public_path_for(path)));
        check_destination(o.input.as_deref(), handle, path, o.force)?;
    }
    let (head, input) = peek_input(input)?;
    let input: Box<dyn Read> = if Label::detect(&head) == Some(Label::EncryptedFile) {
        Box::new(ArmorReader::new(input, Label::EncryptedFile))
    } else {
        Box::new(input)
    };
    match &dest {
        Some(dest) => {
            // The steps of `afterq::io::open_to_path`, taken here because the destination is
            // checked again just before publishing (issue #73). The plaintext is published only
            // once `open_stream` has returned `Ok`: the whole object is authenticated.
            let staged =
                StagedFile::new(dest.path, Access::OwnerOnly).map_err(|e| dest.message(&e))?;
            let mut writer = BufWriter::new(staged);
            let staged = open_stream(&keys, &o.context, &policy, input, &mut writer)
                .and_then(|_| writer.into_inner().map_err(io::IntoInnerError::into_error))
                .map_err(|e| io_message("open", &e))?;
            dest.publish(staged, o.force)?;
        }
        None if o.provisional => {
            let stdout = io::stdout().lock();
            open_stream(&keys, &o.context, &policy, input, BufWriter::new(stdout)).map_err(
                |e| {
                    io_message(
                        "open (the plaintext already written is incomplete or untrusted)",
                        &e,
                    )
                },
            )?;
        }
        None => {
            let plaintext =
                open_to_vec(&keys, &o.context, &policy, input, STDOUT_LIMIT).map_err(|e| {
                    if is_limit_exceeded(&e) {
                        "the plaintext is larger than 64 MiB; use -o FILE (verified) or \
                         --provisional (streamed, unverified)"
                            .to_owned()
                    } else {
                        io_message("open", &e)
                    }
                })?;
            let plaintext = SecretVec::new(plaintext);
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(plaintext.expose_secret())
                .and_then(|()| stdout.flush())
                .map_err(|e| format!("write: {e}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory for one test, removed on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            // A generated hidden name is as good a source of a fresh name as any.
            let base = std::env::temp_dir().join(format!("afterq-cli-unit-{name}"));
            let dir = afterq::io::sibling_temp_path(&base).unwrap();
            fs::create_dir(&dir).unwrap();
            Dir(dir)
        }

        fn file(&self, name: &str, contents: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Issue #80: names that are valid Unicode are shown as they are, and no two others alike.
    #[test]
    fn a_name_is_shown_without_loss() {
        for name in [
            "k.key",
            "a b",
            "dir/é\u{1f511}",
            r"C:\x",
            "it's \"x\"",
            "-",
            "",
        ] {
            assert_eq!(show(Path::new(name)), name);
        }
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let shown = |name: &[u8]| show(Path::new(OsStr::from_bytes(name))).into_owned();
            assert_eq!(shown(b"alice-\xfe.key"), r#""alice-\xFE.key""#);
            assert_eq!(shown(b"alice-\xff.key"), r#""alice-\xFF.key""#);
            // The text of an escape is not taken for one.
            assert_ne!(shown(b"\xff\xfe"), shown(br"\xFF\xFE"));
            assert_ne!(shown(b"\xff\xfe"), shown(b"\xff\\xFE"));
        }
        #[cfg(windows)]
        {
            use std::ffi::OsString;
            use std::os::windows::ffi::OsStringExt;
            let shown = |unit| show(Path::new(&OsString::from_wide(&[0x61, unit]))).into_owned();
            assert_eq!(shown(0xd800), r#""a\u{d800}""#);
            assert_eq!(shown(0xd801), r#""a\u{d801}""#);
        }
    }

    fn failure() -> io::Error {
        io::Error::other("no handle")
    }

    /// Issue #38: "not the input" and "could not tell" are different answers.
    #[cfg(any(unix, windows))]
    #[test]
    fn an_input_that_cannot_be_examined_is_not_taken_for_another_file() {
        let d = Dir::new("compare");
        let input = d.file("in", b"input");
        let output = d.file("out", b"output");
        let handle = || File::open(&input);
        let check = |handle, output: &Path| is_same_file(Some(&input), handle, output);

        assert!(check(handle(), &input).unwrap());
        assert!(!check(handle(), &output).unwrap());
        let e = check(Err(failure()), &output).unwrap_err();
        assert_eq!(e.to_string(), "no handle");
        // Nothing at the output, or no regular file: nothing the input could be.
        assert!(!check(Err(failure()), &d.0.join("missing")).unwrap());
        assert!(!check(Err(failure()), &output.join("below-a-file")).unwrap());
        assert!(!check(Err(failure()), &d.0).unwrap());
    }

    /// Issue #67: a key file is known by how it starts, not by a label somewhere in it.
    #[test]
    fn a_secret_key_file_is_recognized_by_its_start() {
        let d = Dir::new("recognize");
        let holds = |bytes: &[u8]| holds_secret_key(&d.file("f", bytes)).unwrap();
        let key = SecretKey::generate(KemId::X_WING).unwrap();
        let armor = key.to_armor().unwrap();
        let armor = armor.expose_secret();
        assert!(holds(armor));
        assert!(holds(key.to_record().unwrap().expose_secret()));
        // Cut short, or with the line endings changed: no longer valid, but repairable.
        assert!(holds(&armor[..60]));
        let crlf = String::from_utf8_lossy(armor).replace('\n', "\r\n");
        assert!(holds(crlf.as_bytes()));
        for other in [
            &b""[..],
            b"PQS",
            b"-----BEGIN AFTERQ SECRET",
            key.public_key().to_armor().as_bytes(),
            &key.public_key().to_record(),
            b"-----BEGIN AFTERQ ENCRYPTED FILE-----\n",
            &[b"A key file looks like this:\n", armor].concat(),
        ] {
            assert!(!holds(other), "{}", String::from_utf8_lossy(other));
        }
        // Nothing there, or no regular file.
        assert!(!holds_secret_key(&d.0.join("missing")).unwrap());
        assert!(!holds_secret_key(&d.0.join("f/below-a-file")).unwrap());
        assert!(!holds_secret_key(&d.0).unwrap());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn metadata_is_needed_only_where_both_may_be_regular_files() {
        let d = Dir::new("metadata");
        let file = || fs::metadata(d.file("f", b"x"));
        let dir = || fs::metadata(&d.0);
        let unknown = || Err(failure());
        assert!(both_metadata(file(), file()).unwrap().is_some());
        assert!(both_metadata(dir(), unknown()).unwrap().is_none());
        assert!(both_metadata(unknown(), dir()).unwrap().is_none());
        assert!(both_metadata(file(), unknown()).is_err());
        assert!(both_metadata(unknown(), file()).is_err());
        assert!(both_metadata(unknown(), unknown()).is_err());
    }

    /// The names in `d`, sorted.
    fn names(d: &Dir) -> Vec<String> {
        let entries = fs::read_dir(&d.0).unwrap();
        let mut names: Vec<_> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Runs `publish_key_pair` on `k` and `k.pub` in `d`, with `meanwhile` run after the look at
    /// both, and returns why it failed.
    fn publish_pair(d: &Dir, force: bool, meanwhile: impl FnOnce()) -> String {
        let (secret, public) = (d.0.join("k"), d.0.join("k.pub"));
        let secret_dest = Destination::look(&secret).unwrap();
        let public_dest = Destination::look(&public).unwrap();
        let staged_secret = stage(&secret, Access::OwnerOnly, b"new").unwrap();
        let staged_public = stage(&public, Access::Default, b"new").unwrap();
        meanwhile();
        publish_key_pair(
            &secret_dest,
            &public_dest,
            staged_secret,
            staged_public,
            force,
        )
        .unwrap_err()
    }

    /// Review finding (Phase 2 PR): if the new public key cannot be published after the new
    /// secret key was, the old secret key is put back, or with no old one the new one is
    /// removed. A directory makes that fail here; `keygen` itself refuses one (issue #74).
    #[test]
    fn a_late_failure_puts_the_old_secret_key_back() {
        let d = Dir::new("late-failure");
        fs::create_dir(d.0.join("k.pub")).unwrap();
        let secret = d.file("k", b"old");
        let why = publish_pair(&d, true, || ());
        assert!(
            why.contains("the existing secret key is back in place"),
            "{why}"
        );
        assert_eq!(fs::read(&secret).unwrap(), b"old");
        assert_eq!(names(&d), ["k", "k.pub"]);

        for force in [true, false] {
            let _ = fs::remove_file(&secret);
            let why = publish_pair(&d, force, || ());
            assert!(!why.contains("secret key"), "{why}");
            assert_eq!(names(&d), ["k.pub"]);
        }
    }

    /// Issue #73: undoing a failed `keygen` replaces and removes only the new secret key, not a
    /// file that took its place.
    #[test]
    fn undoing_spares_a_file_that_is_not_the_new_key() {
        let d = Dir::new("undo");
        let (secret, kept) = (d.0.join("k"), d.0.join("kept"));
        let undo = |new: Option<&Destination<'_>>, backup: Option<&Path>| {
            undo_secret_key(&secret, new, backup, "failed".into())
        };
        let new_key = || {
            d.file("k", b"new");
            Destination::look(&secret).unwrap()
        };

        // The new key is still there: removed, or replaced by the old one.
        assert_eq!(undo(Some(&new_key()), None), "failed");
        assert!(names(&d).is_empty());
        d.file("kept", b"old");
        let why = undo(Some(&new_key()), Some(&kept));
        assert!(why.contains("is back in place"), "{why}");
        assert_eq!(fs::read(&secret).unwrap(), b"old");
        assert_eq!(names(&d), ["k"]);

        // Another file took its place.
        let new = new_key();
        d.file("k", b"another file");
        let why = undo(Some(&new), None);
        assert!(why.contains("k may no longer be the new secret"), "{why}");
        assert_eq!(fs::read(&secret).unwrap(), b"another file");
        d.file("kept", b"old");
        // With or without the new key having been published.
        for new in [Some(&new), None] {
            let why = undo(new, Some(&kept));
            assert!(why.contains("is kept as "), "{why}");
            assert_eq!(fs::read(&secret).unwrap(), b"another file");
            assert_eq!(fs::read(&kept).unwrap(), b"old");
        }

        // The new key is gone: nothing to remove, and the old one can go back.
        fs::remove_file(&secret).unwrap();
        assert_eq!(undo(Some(&new), None), "failed");
        let why = undo(Some(&new), Some(&kept));
        assert!(why.contains("is back in place"), "{why}");
        assert_eq!(fs::read(&secret).unwrap(), b"old");
        assert_eq!(names(&d), ["k"]);
    }

    /// Issue #73: `keygen --force` neither replaces nor deletes a file that is not the one it
    /// saw at the start, and keeps the old secret key.
    #[test]
    fn a_key_file_that_changed_meanwhile_is_kept() {
        let d = Dir::new("pair-changed");
        let (secret, public) = (d.0.join("k"), d.0.join("k.pub"));
        for (file, before, what) in [
            (&secret, true, "k changed"),
            (&secret, false, "k appeared"),
            (&public, true, "k.pub changed"),
            (&public, false, "k.pub appeared"),
        ] {
            d.file("k", b"old");
            d.file("k.pub", b"old");
            if !before {
                fs::remove_file(file).unwrap();
            }
            let why = publish_pair(&d, true, || fs::write(file, b"another file").unwrap());
            assert!(why.contains(what), "{why}");
            assert_eq!(fs::read(file).unwrap(), b"another file", "{what}");
            let other = if *file == secret { &public } else { &secret };
            assert_eq!(fs::read(other).unwrap(), b"old", "{what}");
            assert_eq!(names(&d), ["k", "k.pub"], "{what}");
        }
        for (file, other, name) in [(&secret, &public, "k"), (&public, &secret, "k.pub")] {
            d.file("k", b"old");
            d.file("k.pub", b"old");
            let why = publish_pair(&d, true, || fs::remove_file(file).unwrap());
            let what = format!("{name} was moved or deleted while");
            assert!(why.contains(&what), "{why}");
            assert!(!file.exists(), "{why}");
            assert_eq!(fs::read(other).unwrap(), b"old", "{why}");
            assert_eq!(names(&d).len(), 1, "{why}");
        }
    }

    /// Issue #73: only the file seen at the start is replaced, as far as `std` can tell.
    #[test]
    fn a_destination_is_recognized_until_it_changes() {
        let d = Dir::new("recognized");
        let out = d.file("out", b"one");
        let seen = Destination::look(&out).unwrap();
        assert!(seen.refuse_changed().is_ok());
        // Another file of the same length and time, which only Unix can tell apart.
        #[cfg(unix)]
        {
            let time = fs::metadata(&out).unwrap().modified().unwrap();
            let other = d.file("other", b"two");
            let file = File::options().write(true).open(&other).unwrap();
            file.set_modified(time).unwrap();
            fs::rename(&out, d.0.join("aside")).unwrap();
            fs::rename(&other, &out).unwrap();
            assert!(seen.refuse_changed().unwrap_err().contains("out changed"));
            fs::rename(d.0.join("aside"), &out).unwrap();
            assert!(seen.refuse_changed().is_ok());
        }
        // The same length, written at another time.
        let file = File::options().write(true).open(&out).unwrap();
        let time = file.metadata().unwrap().modified().unwrap();
        file.set_modified(time + std::time::Duration::from_secs(10))
            .unwrap();
        drop(file);
        assert!(seen.refuse_changed().unwrap_err().contains("out changed"));
        d.file("out", b"longer");
        assert!(seen.refuse_changed().unwrap_err().contains("out changed"));
        fs::remove_file(&out).unwrap();
        let why = seen.refuse_changed().unwrap_err();
        assert!(why.contains("out was moved or deleted"), "{why}");

        let seen = Destination::look(&out).unwrap();
        assert!(seen.refuse_changed().is_ok());
        d.file("out", b"");
        assert!(seen.refuse_changed().unwrap_err().contains("out appeared"));
    }

    /// Issue #73: a link is compared itself, not what it leads to, and a destination that cannot
    /// be compared is not replaced.
    #[cfg(unix)]
    #[test]
    fn a_changed_link_and_an_unknown_destination_are_refused() {
        use std::os::unix::fs::symlink;
        let d = Dir::new("link-changed");
        let out = d.0.join("out");
        let targets = [d.file("a", b"a"), d.file("b", b"b")];
        symlink("a", &out).unwrap();
        let seen = Destination::look(&out).unwrap();
        // Made before the first is gone, so that it cannot get the same inode.
        symlink("b", d.0.join("other")).unwrap();
        fs::rename(d.0.join("other"), &out).unwrap();
        let staged = stage(&out, Access::Default, b"new").unwrap();
        let why = seen.publish(staged, true).unwrap_err();
        assert!(why.contains("out changed"), "{why}");
        assert_eq!(fs::read_link(&out).unwrap(), Path::new("b"));
        assert_eq!(targets.map(|t| fs::read(t).unwrap()), [b"a", b"b"]);
        assert_eq!(names(&d), ["a", "b", "out"]);

        // The directory becomes a link to itself, so nothing in it can be looked at.
        let dir = d.0.join("dir");
        fs::create_dir(&dir).unwrap();
        let below = d.file("dir/out", b"old");
        let seen = Destination::look(&below).unwrap();
        fs::rename(&dir, d.0.join("moved")).unwrap();
        symlink("dir", &dir).unwrap();
        let why = seen.refuse_changed().unwrap_err();
        assert!(why.starts_with("could not check whether"), "{why}");
        assert!(why.contains("so it is not replaced"), "{why}");
    }

    /// Issues #30 and #68: the warning about a hidden name that may remain names both files.
    /// When the library reports one is tested there.
    #[test]
    fn a_remaining_hidden_name_is_described() {
        let warning =
            second_name_warning(Path::new(".out.afterq-0123456789abcdef"), "out".as_ref());
        assert!(warning.starts_with("out is complete, but .out.afterq-0123456789abcdef, "));
        assert!(warning.contains("could not be removed"), "{warning}");
    }
}
