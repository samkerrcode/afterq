//! What an interrupted `afterq` command leaves behind, and how to see it: hidden files next to
//! an output (issue #13), and a key pair whose halves don't belong together (issue #28).
//!
//! Everything here only reports, except `afterq leftovers --delete`. A file found here may be
//! the only copy of a key that existing files need, so that command deletes unfinished output
//! only, and nothing here restores or deletes a secret key (decision R5).

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use afterq::armor::Label;
use afterq::format::SECRET_KEY_MAGIC;
use afterq::io::{LeftoverFile, leftover_files};
use afterq::{Fingerprint, PublicKey, SecretKey};

use crate::{MAX_KEY_FILE, describe, input_path, public_path_for, read_bounded, read_key_file};

/// What to say about a hidden file next to `dest`. A name is all it goes by, so it claims
/// nothing about what the file holds and never says to delete one: it may be in use, or the
/// only copy of a secret key, under a name from this release or from 0.1.0.
fn leftover_text(f: &LeftoverFile, dest: &Path) -> String {
    if f.kept_aside {
        format!(
            "{} may be an earlier secret key for {} that an \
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
        )
    } else {
        format!(
            "{} has the name of a hidden file staged for {}. Unless an \
             `afterq` command is still writing it, one was interrupted. It may hold \
             incomplete output, plaintext that was never authenticated, or a secret key \
             (afterq 0.1.0 also kept the earlier secret key under this name during \
             `keygen --force`). Do not trust its contents, and remove it only once you \
             know that nothing needs it.",
            f.path.display(),
            dest.display()
        )
    }
}

/// The most hidden files that [`warn_leftovers`] describes, besides possible secret keys.
const MAX_WARNINGS: usize = 3;

/// Warns about hidden files next to `dest` that an interrupted `afterq` command may have
/// left (issue #13): nothing else finds them unless the user runs `afterq leftovers`.
/// Never fails the command: if the directory cannot be read, it says so and goes on.
///
/// Describes every file that may be an earlier secret key, and the first [`MAX_WARNINGS`]
/// others; the rest are counted. `is_key` is whether `dest` is a secret key file as far as
/// the caller knows: next to one, a staged file's name may be a key that 0.1.0 kept aside.
pub fn warn_leftovers(dest: &Path, is_key: bool) {
    match leftover_files(dest) {
        Ok(found) => {
            let (mut shown, mut rest) = (0, 0);
            for f in found {
                if !(is_key || f.kept_aside) {
                    if shown == MAX_WARNINGS {
                        rest += 1;
                        continue;
                    }
                    shown += 1;
                }
                eprintln!("afterq: warning: {}", leftover_text(&f, dest));
            }
            if rest > 0 {
                eprintln!(
                    "afterq: warning: {rest} more hidden files have the name of one staged for \
                     {0}. `afterq leftovers {0}` lists them all.",
                    dest.display()
                );
            }
        }
        // No directory, or no file name: nothing can be there, and the command itself
        // reports the bad destination.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
            ) => {}
        Err(e) => eprintln!(
            "afterq: warning: could not check for hidden files an interrupted `afterq` \
             command may have left next to {}: {e}",
            dest.display()
        ),
    }
}

/// `afterq leftovers FILE`: the hidden files [`warn_leftovers`] would warn about, all of
/// them, without running a command that writes there. FILE.pub is included, because
/// `keygen -o FILE` writes both. Unlike the warning, this fails if the directory cannot be
/// read: the user asked, and an empty answer would be wrong.
///
/// With `delete`, deletes those that [`examine`] finds to be unfinished output, and says what
/// it kept (decision R5).
pub fn leftovers(file: &Path, delete: bool) -> Result<(), String> {
    let public = public_path_for(file);
    let scan = |dest: &Path| {
        leftover_files(dest).map_err(|e| format!("could not check next to {}: {e}", dest.display()))
    };
    // Both before anything is printed or deleted, so a failure never follows a partial list.
    let found = [(file, scan(file)?), (public.as_path(), scan(&public)?)];
    let count: usize = found.iter().map(|(_, files)| files.len()).sum();
    if count == 0 {
        println!(
            "No hidden files with the names an interrupted `afterq` command leaves for {} or {}.",
            file.display(),
            public.display()
        );
        return Ok(());
    }
    let found = found
        .iter()
        .flat_map(|(dest, files)| files.iter().map(move |f| (f, *dest)));
    if delete {
        return delete_unfinished(file, found);
    }
    println!(
        "Hidden files that an interrupted `afterq` command may have left next to {}: {}. This \
         goes by their names only; none was opened.",
        file.display(),
        count
    );
    for (f, dest) in found {
        println!("\n{}", leftover_text(f, dest));
    }
    println!(
        "\n`afterq leftovers --delete {}` reads these files and deletes unfinished output. It \
         keeps every file that holds or may hold a secret key.",
        file.display()
    );
    Ok(())
}

/// Deletes the files that are unfinished output, keeps the others, and reports both once it
/// is done. Fails, after trying every file, if one could not be examined or deleted.
fn delete_unfinished<'a>(
    file: &Path,
    found: impl Iterator<Item = (&'a LeftoverFile, &'a Path)>,
) -> Result<(), String> {
    let (mut deleted, mut kept, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    for (f, dest) in found {
        let path = f.path.display();
        let result = examine(f).and_then(|contents| {
            if contents == Contents::Unfinished {
                // Removes the name itself, never what a link points to.
                fs::remove_file(&f.path)?;
            }
            Ok(contents)
        });
        match result {
            Ok(Contents::Unfinished) => deleted.push(path.to_string()),
            Ok(Contents::KeptAside) => kept.push(leftover_text(f, dest)),
            Ok(Contents::SecretKey) => kept.push(format!(
                "{path} seems to hold a secret key: one that `keygen` had not published yet, or \
                 an earlier one for {} that afterq 0.1.0 kept aside. That may be the only key \
                 that opens files sealed to it: keep it until you know that no file you need is \
                 sealed to it. `afterq inspect` shows its fingerprint.",
                dest.display()
            )),
            Ok(Contents::NotAFile) => kept.push(format!(
                "{path} is not a regular file, so `afterq` did not make it."
            )),
            // Published or removed since the directory was read.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => failed.push(format!("{path}: {e}")),
        }
    }
    println!(
        "Deleted {} of the hidden files that an interrupted `afterq` command may have left next \
         to {}.",
        deleted.len(),
        file.display()
    );
    for path in deleted {
        println!("  {path}");
    }
    for text in kept {
        println!("\nKept: {text}");
    }
    if failed.is_empty() {
        return Ok(());
    }
    Err(format!(
        "could not examine or delete, so still there:\n  {}",
        failed.join("\n  ")
    ))
}

/// What a hidden file is, as far as deleting it goes.
#[derive(Debug, PartialEq, Eq)]
enum Contents {
    /// Kept aside by `keygen --force`, going by its name: never opened, never deleted.
    KeptAside,
    /// Shows signs of a secret key.
    SecretKey,
    /// A directory, a symbolic link or another entry that `afterq` never makes.
    NotAFile,
    /// A regular file with no sign of a secret key.
    Unfinished,
}

/// Looks into a hidden file, because its name does not say enough: 0.1.0 kept the earlier
/// secret key under a staged file's name. An error means that it is not known what it is.
fn examine(f: &LeftoverFile) -> io::Result<Contents> {
    if f.kept_aside {
        return Ok(Contents::KeptAside);
    }
    let meta = fs::symlink_metadata(&f.path)?;
    if !meta.is_file() {
        return Ok(Contents::NotAFile);
    }
    // Too large to be a key file that any command reads: not worth reading gigabytes.
    if meta.len() > MAX_KEY_FILE {
        return Ok(Contents::Unfinished);
    }
    // Fails if the file has grown past the limit since: then a command is writing it.
    let text = read_key_file(File::open(&f.path)?, MAX_KEY_FILE)?;
    Ok(if shows_secret_key(text.expose_secret()) {
        Contents::SecretKey
    } else {
        Contents::Unfinished
    })
}

/// Whether `bytes` could be a secret key file: the armor label anywhere in it, so that a
/// damaged or edited file counts too, or the start of a bare key record.
fn shows_secret_key(bytes: &[u8]) -> bool {
    let label = Label::SecretKey.as_str().as_bytes();
    bytes.starts_with(&SECRET_KEY_MAGIC) || bytes.windows(label.len()).any(|w| w == label)
}

/// Which half of a key pair a file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Half {
    Secret,
    Public,
}

/// Whether FILE and FILE.pub are the two halves of one key pair.
enum Pair {
    /// One of the files does not exist, so there is nothing to compare.
    Incomplete,
    Matches,
    /// FILE.pub is another key's public half. A `keygen --force` killed after it published
    /// the new secret key and before the new public key leaves this.
    Differs {
        secret: Fingerprint,
        public: Fingerprint,
    },
    /// Both exist but could not be compared, and why.
    Unknown(String),
}

/// Compares the secret key file `secret` with the public key file `public`.
///
/// Both are looked at before either is opened: with one half missing nothing is read.
fn check_pair(secret: &Path, public: &Path) -> Pair {
    if let Some(pair) = not_comparable(&[secret, public]) {
        return pair;
    }
    let load = || {
        Ok((
            load_half(secret, Half::Secret)?,
            load_half(public, Half::Public)?,
        ))
    };
    match load() {
        Ok((secret, public)) => compare(&secret, &public),
        Err(why) => Pair::Unknown(why),
    }
}

/// Compares `key`, the public key of the `half` that was already read, with the file `other`
/// that should hold the other half. The first file is not read again, so the answer is about
/// the key the caller has.
fn check_other_half(key: &PublicKey, half: Half, other: &Path) -> Pair {
    if let Some(pair) = not_comparable(&[other]) {
        return pair;
    }
    let result = match half {
        Half::Secret => load_half(other, Half::Public).map(|public| compare(key, &public)),
        Half::Public => load_half(other, Half::Secret).map(|secret| compare(&secret, key)),
    };
    result.unwrap_or_else(Pair::Unknown)
}

/// Why the files at `paths` cannot be compared, if they cannot: one is missing, or is not a
/// regular file. None is opened, because opening a named pipe would block.
fn not_comparable(paths: &[&Path]) -> Option<Pair> {
    let mut problem = None;
    for path in paths {
        match fs::metadata(path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => problem = Some(format!("{} is not a regular file", path.display())),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Some(Pair::Incomplete);
            }
            Err(e) => problem = Some(format!("{}: {e}", path.display())),
        }
    }
    problem.map(Pair::Unknown)
}

/// The public key in the key file `path`. A secret key is read into memory that is wiped, and
/// only its public half is kept.
fn load_half(path: &Path, half: Half) -> Result<PublicKey, String> {
    let text = read_bounded(path, MAX_KEY_FILE)?;
    let text = text.expose_secret();
    match half {
        Half::Secret => SecretKey::from_armor(text).map(|key| key.public_key().clone()),
        Half::Public => PublicKey::from_armor(text),
    }
    .map_err(|e| format!("{}: {}", path.display(), describe(e)))
}

/// Compares the public half of the secret key with the public key.
fn compare(secret: &PublicKey, public: &PublicKey) -> Pair {
    if secret == public {
        Pair::Matches
    } else {
        Pair::Differs {
            secret: *secret.fingerprint(),
            public: *public.fingerprint(),
        }
    }
}

/// The secret key file that a public key file named FILE.pub belongs to, if it is named so.
fn secret_path_for(public: &Path) -> Option<PathBuf> {
    let secret = public.with_extension("");
    (public_path_for(&secret) == public).then_some(secret)
}

/// The key file `input` and its other half, as (secret, public), if `input` has a name to
/// find the other half by.
fn pair_of(input: Option<&Path>, half: Half) -> Option<(PathBuf, PathBuf)> {
    let path = input_path(input)?;
    match half {
        Half::Secret => Some((path.to_owned(), public_path_for(path))),
        Half::Public => Some((secret_path_for(path)?, path.to_owned())),
    }
}

/// For `afterq inspect`: a line on whether the key file it describes and its other half
/// belong together, if there is another half, and the warning if they don't. `key` is the
/// public key of the `half` that was read from `input`.
pub fn describe_pair(input: Option<&Path>, key: &PublicKey, half: Half) {
    let Some((secret, public)) = pair_of(input, half) else {
        return;
    };
    let other = match half {
        Half::Secret => &public,
        Half::Public => &secret,
    };
    let pair = check_other_half(key, half, other);
    let text = match &pair {
        Pair::Incomplete => return,
        Pair::Matches => format!("matches {}", other.display()),
        Pair::Differs { .. } => format!("does NOT match {}", other.display()),
        Pair::Unknown(why) => format!("not checked ({why})"),
    };
    println!("  key pair:    {text}");
    if let Pair::Differs { .. } = pair {
        warn_pair(&secret, &public, &pair, false);
    }
}

/// For `afterq keygen`, before it touches an existing pair: says if its halves don't belong
/// together, or if that could not be found out. Never fails the command. `force` is whether
/// `keygen` goes on to replace the pair.
pub fn warn_mismatched_pair(secret: &Path, public: &Path, force: bool) {
    warn_pair(secret, public, &check_pair(secret, public), force);
}

/// `replacing`: this command is about to replace both files, which deletes the secret key in
/// `secret`, so advice to keep that key would be wrong.
fn warn_pair(secret: &Path, public: &Path, pair: &Pair, replacing: bool) {
    let (s, p) = (secret.display(), public.display());
    match pair {
        Pair::Incomplete | Pair::Matches => {}
        Pair::Differs {
            secret: secret_fingerprint,
            public: public_fingerprint,
        } => {
            let advice = if replacing {
                format!(
                    "This `keygen --force` replaces both files and, once the new pair is in \
                     place, deletes the secret key that was in {s}. It does not remove secret \
                     keys kept aside earlier: keep those until you know that no file you need \
                     is sealed to them."
                )
            } else {
                format!(
                    "Until you know which key you need, do not give out {p}, and keep every \
                     secret key."
                )
            };
            eprintln!(
                "afterq: warning: {p} is not the public key of {s}, so files sealed to {p} \
                 cannot be opened with {s}. Unless an `afterq keygen` is still running, an \
                 interrupted `keygen --force` may have left them so, and may have kept the \
                 secret key that belongs to {p} aside: `afterq leftovers {s}` lists such \
                 files. {advice} Fingerprint of {p}: {public_fingerprint}; of {s}: \
                 {secret_fingerprint}."
            );
        }
        Pair::Unknown(why) => {
            eprintln!(
                "afterq: warning: could not check whether {s} and {p} belong together: {why}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_public_key_file_names_its_secret_key_file() {
        let secret = |p: &str| secret_path_for(Path::new(p));
        assert_eq!(secret("alice.key.pub"), Some("alice.key".into()));
        assert_eq!(secret("dir.pub/alice.pub"), Some("dir.pub/alice".into()));
        for other in ["alice.key", "alice.PUB", ".pub", "dir.pub/alice", "pub", ""] {
            assert_eq!(secret(other), None, "{other}");
        }
    }

    #[test]
    fn signs_of_a_secret_key_are_found_anywhere() {
        let key = SecretKey::generate(afterq::KemId::X_WING).unwrap();
        let armor = key.to_armor().unwrap();
        let armor = armor.expose_secret();
        assert!(shows_secret_key(armor));
        assert!(shows_secret_key(key.to_record().unwrap().expose_secret()));
        assert!(shows_secret_key(&[b"# my key\r\n", armor].concat()));
        // The END line is enough, if the start is damaged.
        assert!(shows_secret_key(&armor[40..]));
        for other in [
            &b""[..],
            b"-----BEGIN AFTERQ SECRET",
            key.public_key().to_armor().as_bytes(),
            &key.public_key().to_record(),
            b"-----BEGIN AFTERQ ENCRYPTED FILE-----\n",
        ] {
            assert!(!shows_secret_key(other));
        }
    }

    #[test]
    fn standard_input_has_no_other_half() {
        for half in [Half::Secret, Half::Public] {
            assert_eq!(pair_of(None, half), None);
            assert_eq!(pair_of(Some(Path::new("-")), half), None);
        }
    }
}
