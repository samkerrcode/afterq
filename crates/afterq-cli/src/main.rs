//! `afterq`: post-quantum file encryption from the command line (experimental, unaudited).
//!
//! A thin layer over the `afterq` library: it parses arguments, reads and writes files and
//! turns errors into messages. Every cryptographic and format decision is the library's.

mod args;
mod inspect;

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use afterq::armor::Label;
use afterq::io::{
    ArmorReader, ArmorWriter, Overwrite, SealWriter, afterq_error, create_private, open_stream,
    open_to_path, open_to_vec, starts_with_armor,
};
use afterq::{Error, KemId, KeySet, OpenPolicy, PublicKey, SealPolicy, SecretKey, Status, Suite};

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

keygen   Writes a secret key to FILE (owner-only) and its public key to FILE.pub.
seal     Encrypts IN (default: standard input) to each recipient public key.
open     Decrypts IN with any of the secret keys. With -o, the plaintext reaches OUT only
         after the whole file has been authenticated; on standard output it is held in
         memory (up to 64 MiB) until then, unless --provisional streams it unverified.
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
      --require-suite SUITE refuse a file not sealed under SUITE
  -a, --armor               write the encrypted file as ASCII armor
  -o, --output FILE         write to FILE instead of standard output
      --force               replace an existing output file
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

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{}: too large for a key file", path.display()));
    }
    Ok(bytes)
}

fn load_public(path: &Path) -> Result<PublicKey, String> {
    let text = read_bounded(path, MAX_KEY_FILE)?;
    if Label::detect(&text) == Some(Label::SecretKey) {
        return Err(format!(
            "{}: this is a secret key; give the public key ({}.pub)",
            path.display(),
            path.display()
        ));
    }
    PublicKey::from_armor(&text).map_err(|e| format!("{}: {}", path.display(), describe(e)))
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
    let text = afterq::SecretVec::new(read_bounded(path, MAX_KEY_FILE)?);
    SecretKey::from_armor(text.expose_secret())
        .map_err(|e| format!("{}: {}", path.display(), describe(e)))
}

fn kem_for(k: &Keygen) -> KemId {
    k.kem
        .unwrap_or_else(|| k.suite.unwrap_or(Suite::Default).spec().kem)
}

fn keygen(k: &Keygen) -> Result<(), String> {
    let kem = kem_for(k);
    let key = SecretKey::generate(kem).map_err(describe)?;
    let public_path = public_path_for(&k.output);
    for path in [&k.output, &public_path] {
        if path.exists() {
            if !k.force {
                return Err(format!(
                    "{} exists; pass --force to replace it",
                    path.display()
                ));
            }
            fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    let secret = key.to_armor().map_err(describe)?;
    let mut file = create_private(&k.output).map_err(|e| format!("{}: {e}", k.output.display()))?;
    file.write_all(secret.expose_secret())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("{}: {e}", k.output.display()))?;
    fs::write(&public_path, key.public_key().to_armor())
        .map_err(|e| format!("{}: {e}", public_path.display()))?;
    let info = kem.expect_info();
    println!(
        "Generated a key pair: {} ({}, {}).",
        info.name, info.class, info.status
    );
    println!(
        "  secret key:  {} (owner-only; keep it private)",
        k.output.display()
    );
    println!(
        "  public key:  {} (give this to senders)",
        public_path.display()
    );
    println!("  fingerprint: {}", key.fingerprint());
    Ok(())
}

fn public_path_for(secret: &Path) -> PathBuf {
    let mut name = secret.as_os_str().to_owned();
    name.push(".pub");
    PathBuf::from(name)
}

fn input_reader(input: Option<&Path>) -> Result<Box<dyn BufRead>, String> {
    Ok(match input {
        None => Box::new(BufReader::with_capacity(1 << 16, io::stdin())),
        Some(p) if p.as_os_str() == "-" => Box::new(BufReader::with_capacity(1 << 16, io::stdin())),
        Some(p) => Box::new(BufReader::with_capacity(
            1 << 16,
            File::open(p).map_err(|e| format!("{}: {e}", p.display()))?,
        )),
    })
}

/// An output file that is removed if the command fails before `keep`.
struct Output {
    path: PathBuf,
    kept: bool,
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.kept {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_output(path: &Path, force: bool) -> Result<(File, Output), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let file = options.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            format!("{} exists; pass --force to replace it", path.display())
        } else {
            format!("{}: {e}", path.display())
        }
    })?;
    Ok((
        file,
        Output {
            path: path.to_owned(),
            kept: false,
        },
    ))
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
    let mut input = input_reader(s.input.as_deref())?;
    let (sink, guard): (Box<dyn Write>, Option<Output>) = match &s.output {
        Some(path) => {
            let (file, guard) = create_output(path, s.force)?;
            (Box::new(BufWriter::new(file)), Some(guard))
        }
        None => (Box::new(BufWriter::new(io::stdout().lock())), None),
    };
    let mut run = |sink: Box<dyn Write>| -> io::Result<()> {
        if s.armor {
            let armored = ArmorWriter::new(sink, Label::EncryptedFile);
            let mut w = SealWriter::new(armored, s.suite, &keys, &s.context, &policy)?;
            io::copy(&mut input, &mut w)?;
            w.finish()?.finish()?.flush()
        } else {
            let mut w = SealWriter::new(sink, s.suite, &keys, &s.context, &policy)?;
            io::copy(&mut input, &mut w)?;
            w.finish()?.flush()
        }
    };
    run(sink).map_err(|e| io_message("seal", &e))?;
    if let Some(mut guard) = guard {
        guard.kept = true;
    }
    Ok(())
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
        keys.insert(load_secret(path)?);
    }
    let mut policy = OpenPolicy::default();
    if let Some(suite) = o.require_suite {
        policy = policy.with_required_suite(suite);
    }
    let mut input = input_reader(o.input.as_deref())?;
    let armored =
        starts_with_armor(&mut input, Label::EncryptedFile).map_err(|e| format!("read: {e}"))?;
    let input: Box<dyn Read> = if armored {
        Box::new(ArmorReader::new(input, Label::EncryptedFile))
    } else {
        Box::new(input)
    };
    match &o.output {
        Some(path) => {
            let overwrite = if o.force {
                Overwrite::Allow
            } else {
                Overwrite::Never
            };
            open_to_path(&keys, &o.context, &policy, input, path, overwrite).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    format!("{} exists; pass --force to replace it", path.display())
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
                    if e.kind() == io::ErrorKind::InvalidInput {
                        "the plaintext is larger than 64 MiB; use -o FILE (verified) or \
                         --provisional (streamed, unverified)"
                            .to_owned()
                    } else {
                        io_message("open", &e)
                    }
                })?;
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(&plaintext)
                .and_then(|()| stdout.flush())
                .map_err(|e| format!("write: {e}"))?;
        }
    }
    Ok(())
}
