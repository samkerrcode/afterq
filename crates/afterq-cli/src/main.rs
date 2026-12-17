//! `afterq`: post-quantum file encryption from the command line (experimental, unaudited;
//! the `PQE1` file format's bytes are fixed, its cryptographic assurance provisional).
//!
//! A thin layer over the `afterq` library: it parses arguments, reads and writes files and
//! turns errors into messages. Every cryptographic and format decision is the library's.

mod args;
mod inspect;

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use afterq::armor::Label;
use afterq::io::{
    Access, ArmorReader, ArmorWriter, Overwrite, SealWriter, StagedFile, afterq_error,
    is_limit_exceeded, leftover_files, open_stream, open_to_path, open_to_vec, sibling_kept_path,
};
use afterq::{
    Error, KemId, KeySet, OpenPolicy, PublicKey, SealPolicy, SecretKey, SecretVec, Status, Suite,
};

use args::{Command, Keygen, Open, Seal, Usage};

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
         Nothing is decrypted.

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
      --force               replace an existing output file (never the input file)
      --provisional         stream unverified plaintext to standard output

Exit status: 0 success, 1 failure, 2 usage error.
";

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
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
        "afterq {} (experimental, unaudited; PQE1 format provisional)",
        env!("CARGO_PKG_VERSION")
    );
    println!("backend: {} ({})", info.name, info.summary);
    for c in info.components {
        println!("  {} {}: {}", c.name, c.version, c.provides);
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

fn read_bounded(path: &Path, limit: u64) -> Result<SecretVec, String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    read_key_file(file, limit).map_err(|e| format!("{}: {e}", path.display()))
}

fn load_public(path: &Path) -> Result<PublicKey, String> {
    let text = read_bounded(path, MAX_KEY_FILE)?;
    if Label::detect(text.expose_secret()) == Some(Label::SecretKey) {
        return Err(format!(
            "{}: this is a secret key; give the public key ({}.pub)",
            path.display(),
            path.display()
        ));
    }
    PublicKey::from_armor(text.expose_secret())
        .map_err(|e| format!("{}: {}", path.display(), describe(e)))
}

fn load_secret(path: &Path) -> Result<SecretKey, String> {
    #[cfg(unix)]
    if let Ok(meta) = fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "afterq: warning: {} can be read by other users; run `chmod 600 {}`",
                path.display(),
                path.display()
            );
        }
    }
    let text = read_bounded(path, MAX_KEY_FILE)?;
    SecretKey::from_armor(text.expose_secret())
        .map_err(|e| format!("{}: {}", path.display(), describe(e)))
}

fn kem_for(k: &Keygen) -> KemId {
    k.kem
        .unwrap_or_else(|| k.suite.unwrap_or(Suite::Default).spec().kem)
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn exists_message(path: &Path) -> String {
    format!("{} exists; pass --force to replace it", path.display())
}

/// Warns about hidden files next to `dest` that an interrupted `afterq` command may have
/// left (issue #13): nothing else would ever find them. A name is all it goes by, so it
/// claims nothing about what a file holds and never says to delete one: it may be in use,
/// or the only copy of a secret key, under a name from this release or from 0.1.0.
/// Never fails the command: if the directory cannot be read, it says so and goes on.
fn warn_leftovers(dest: &Path) {
    let found = match leftover_files(dest) {
        Ok(found) => found,
        // No directory, or no file name: nothing can be there, and the command itself
        // reports the bad destination.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
            ) =>
        {
            return;
        }
        Err(e) => {
            eprintln!(
                "afterq: warning: could not check for hidden files an interrupted `afterq` \
                 command may have left next to {}: {e}",
                dest.display()
            );
            return;
        }
    };
    for f in found {
        if f.kept_aside {
            eprintln!(
                "afterq: warning: {} may be an earlier secret key for {} that an \
                 interrupted `keygen --force` kept aside. It may be the only key that opens \
                 files sealed to it: keep it. To restore it, make sure no `afterq keygen` is \
                 still running, and check with `afterq inspect` that its fingerprint is the \
                 one you expect (for example, the one senders have for your public key; the \
                 public key file may no longer match it). Then move {} aside, without \
                 deleting it, and rename this file to that name. Delete neither key until \
                 you know that no file you need is sealed to it.",
                f.path.display(),
                dest.display(),
                dest.display()
            );
        } else {
            eprintln!(
                "afterq: warning: {} has the name of a hidden file staged for {}. Unless an \
                 `afterq` command is still writing it, one was interrupted. It may hold \
                 incomplete output, plaintext that was never authenticated, or a secret key \
                 (afterq 0.1.0 also kept the earlier secret key under this name during \
                 `keygen --force`). Do not trust its contents, and remove it only once you \
                 know that nothing needs it.",
                f.path.display(),
                dest.display()
            );
        }
    }
}

/// Writes `bytes` to a new staged file for `dest` and syncs it. Nothing appears at `dest`
/// until it is published.
fn stage(dest: &Path, access: Access, bytes: &[u8]) -> Result<StagedFile, String> {
    let mut staged =
        StagedFile::new(dest, access).map_err(|e| format!("{}: {e}", dest.display()))?;
    staged
        .write_all(bytes)
        .and_then(|()| staged.file().sync_all())
        .map_err(|e| format!("{}: {e}", dest.display()))?;
    Ok(staged)
}

/// `afterq keygen`. Both files are written and synced under hidden names first, so a
/// failure while writing changes nothing; only then are they published, the secret key
/// first. Without `--force` each is published only if its name is free, and the secret key
/// is taken back if the public key cannot be published. With `--force` an existing secret
/// key is first moved aside under a hidden name and put back if either file cannot be
/// published, so a failure never loses the key that opens existing files; it is deleted
/// only once the new pair is in place. If the process is killed in between, it is still
/// there, as `.FILE.afterq-old-…`, and the next `keygen` for FILE says so.
fn keygen(k: &Keygen) -> Result<(), String> {
    let kem = kem_for(k);
    let public_path = public_path_for(&k.output);
    warn_leftovers(&k.output);
    warn_leftovers(&public_path);
    for path in [&k.output, &public_path] {
        if !k.force && exists(path) {
            return Err(exists_message(path));
        }
    }
    // `--force` moves an existing secret key aside before replacing it: never a directory.
    if fs::symlink_metadata(&k.output).is_ok_and(|m| m.is_dir()) {
        return Err(format!("{} is a directory", k.output.display()));
    }
    let key = SecretKey::generate(kem).map_err(describe)?;
    let secret = key.to_armor().map_err(describe)?;
    let staged_secret = stage(&k.output, Access::OwnerOnly, secret.expose_secret())?;
    let staged_public = stage(
        &public_path,
        Access::Default,
        key.public_key().to_armor().as_bytes(),
    )?;
    if k.force {
        replace_key_pair(&k.output, staged_secret, staged_public)?;
    } else {
        publish_new(staged_secret, Overwrite::Never)?;
        if let Err(e) = publish_new(staged_public, Overwrite::Never) {
            // The secret key was published a moment ago, by this command: take it back.
            let _ = fs::remove_file(&k.output);
            return Err(e);
        }
    }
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
    println!("  secret key:  {} ({protection})", k.output.display());
    println!(
        "  public key:  {} (give this to senders)",
        public_path.display()
    );
    println!("  fingerprint: {}", key.fingerprint());
    Ok(())
}

fn publish_new(staged: StagedFile, overwrite: Overwrite) -> Result<(), String> {
    let dest = staged.dest().to_owned();
    staged.publish(overwrite).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            exists_message(&dest)
        } else {
            format!("{}: {e}", dest.display())
        }
    })
}

/// `keygen --force`: publishes a staged key pair over an existing one without ever being
/// left without the old secret key on a failure.
fn replace_key_pair(
    secret_path: &Path,
    staged_secret: StagedFile,
    staged_public: StagedFile,
) -> Result<(), String> {
    let backup = if exists(secret_path) {
        let backup = sibling_kept_path(secret_path)
            .map_err(|e| format!("{}: {e}", secret_path.display()))?;
        fs::rename(secret_path, &backup).map_err(|e| format!("{}: {e}", secret_path.display()))?;
        Some(backup)
    } else {
        None
    };
    // After a failure: puts the old secret key back over the new one, or, with no old
    // one, removes the new one if it was published.
    let undo = |why: String, published: bool| -> String {
        match &backup {
            Some(b) => match fs::rename(b, secret_path) {
                Ok(()) => format!("{why}; the existing key pair is unchanged"),
                Err(e) => format!(
                    "{why}; the previous secret key could not be put back ({e}) and is kept as {}",
                    b.display()
                ),
            },
            None => {
                if published {
                    let _ = fs::remove_file(secret_path);
                }
                why
            }
        }
    };
    publish_new(staged_secret, Overwrite::Allow).map_err(|why| undo(why, false))?;
    publish_new(staged_public, Overwrite::Allow).map_err(|why| undo(why, true))?;
    if let Some(b) = backup
        && let Err(e) = fs::remove_file(&b)
    {
        eprintln!(
            "afterq: warning: the replaced secret key could not be removed and is still at \
             {} ({e}). It may be the only copy of a key that opens your files: keep it until you \
             know that no file you need is sealed to it (`afterq inspect` shows its \
             fingerprint).",
            b.display()
        );
    }
    Ok(())
}

fn public_path_for(secret: &Path) -> PathBuf {
    let mut name = secret.as_os_str().to_owned();
    name.push(".pub");
    PathBuf::from(name)
}

/// The input file, or standard input for none or `-`.
fn input_path(input: Option<&Path>) -> Option<&Path> {
    input.filter(|p| p.as_os_str() != "-")
}

fn raw_input(input: Option<&Path>) -> Result<Box<dyn Read>, String> {
    Ok(match input_path(input) {
        None => Box::new(io::stdin()),
        Some(p) => Box::new(File::open(p).map_err(|e| format!("{}: {e}", p.display()))?),
    })
}

/// The longest prefix looked at to tell armor from a binary file: more than any `BEGIN`
/// line.
const HEAD_LEN: usize = 64;

/// Opens the input and reads its first bytes, as many as [`HEAD_LEN`] unless it is
/// shorter: a pipe can deliver fewer in one read. Returns them and a reader of the whole
/// input, those bytes included.
pub(crate) fn peek_input(input: Option<&Path>) -> Result<(Vec<u8>, Box<dyn BufRead>), String> {
    let mut raw = raw_input(input)?;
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

pub(crate) fn input_reader(input: Option<&Path>) -> Result<Box<dyn BufRead>, String> {
    Ok(Box::new(BufReader::with_capacity(
        1 << 16,
        raw_input(input)?,
    )))
}

/// Whether `output` is the input file (the same file under any name, hard links
/// included), so that publishing over it would destroy the input.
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
fn is_input(input: Option<&Path>, output: &Path) -> bool {
    let Ok(out) = fs::metadata(output) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let input_meta = match input_path(input) {
            Some(p) => fs::metadata(p),
            None => {
                use std::os::fd::AsFd;
                io::stdin()
                    .as_fd()
                    .try_clone_to_owned()
                    .map(File::from)
                    .and_then(|f| f.metadata())
            }
        };
        input_meta.is_ok_and(|m| m.dev() == out.dev() && m.ino() == out.ino())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        if same_canonical_path(input, output) {
            return true;
        }
        // Held open (read access) until the probe below has run.
        let input_file = match input_path(input) {
            Some(p) => File::open(p),
            None => {
                use std::os::windows::io::AsHandle;
                io::stdin().as_handle().try_clone_to_owned().map(File::from)
            }
        };
        let Ok(input_file) = input_file else {
            return false;
        };
        let Ok(a) = input_file.metadata() else {
            return false;
        };
        let same_record = a.is_file()
            && out.is_file()
            && a.file_size() == out.file_size()
            && a.creation_time() == out.creation_time()
            && a.last_write_time() == out.last_write_time()
            && a.file_attributes() == out.file_attributes();
        if !same_record {
            return false;
        }
        let probe = fs::OpenOptions::new().read(true).share_mode(0).open(output);
        drop(input_file);
        probe.is_err()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = out;
        same_canonical_path(input, output)
    }
}

/// Whether `input` is a path that resolves to the same canonical path as `output`.
#[cfg(not(unix))]
fn same_canonical_path(input: Option<&Path>, output: &Path) -> bool {
    input_path(input).is_some_and(|p| {
        matches!(
            (fs::canonicalize(p), fs::canonicalize(output)),
            (Ok(a), Ok(b)) if a == b
        )
    })
}

fn seal(s: &Seal) -> Result<(), String> {
    let recipients = s
        .recipients
        .iter()
        .map(|p| load_public(p).map(|k| (p, k)))
        .collect::<Result<Vec<_>, _>>()?;
    // Friendly versions of the library's policy checks; the library enforces them anyway.
    for (path, key) in &recipients {
        if !s.suite.allows_recipient(key.kem()) {
            return Err(format!(
                "suite {} does not seal to {} keys ({}); it takes {}",
                s.suite.cli_name(),
                key.kem(),
                path.display(),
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
    let input = input_reader(s.input.as_deref())?;
    match &s.output {
        Some(path) => {
            warn_leftovers(path);
            // Publishing replaces the output only once it is complete, but replacing the
            // input with its own ciphertext would still lose the plaintext.
            if is_input(s.input.as_deref(), path) {
                return Err(format!(
                    "{} is the input file; write the sealed file somewhere else",
                    path.display()
                ));
            }
            if !s.force && exists(path) {
                return Err(exists_message(path));
            }
            let staged = StagedFile::new(path, Access::Default)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let staged = seal_into(s, &keys, &policy, input, BufWriter::new(staged))
                .and_then(|w| w.into_inner().map_err(io::IntoInnerError::into_error))
                .map_err(|e| io_message("seal", &e))?;
            let overwrite = if s.force {
                Overwrite::Allow
            } else {
                Overwrite::Never
            };
            publish_new(staged, overwrite)?;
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
    let mut keys = KeySet::new();
    for path in &o.keys {
        if !keys.insert(load_secret(path)?) {
            eprintln!(
                "afterq: warning: {} is the same key as an earlier -k; ignored",
                path.display()
            );
        }
    }
    let mut policy = OpenPolicy::default();
    if let Some(suite) = o.require_suite {
        policy = policy.with_required_suite(suite);
    }
    let (head, input) = peek_input(o.input.as_deref())?;
    let input: Box<dyn Read> = if Label::detect(&head) == Some(Label::EncryptedFile) {
        Box::new(ArmorReader::new(input, Label::EncryptedFile))
    } else {
        Box::new(input)
    };
    match &o.output {
        Some(path) => {
            warn_leftovers(path);
            let overwrite = if o.force {
                Overwrite::Allow
            } else {
                Overwrite::Never
            };
            open_to_path(&keys, &o.context, &policy, input, path, overwrite).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    exists_message(path)
                } else {
                    io_message("open", &e)
                }
            })?;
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
