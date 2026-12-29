//! What an interrupted `afterq` command leaves behind, and how to see it: hidden files next to
//! an output (issue #13), and a key pair whose halves don't belong together (issue #28).
//!
//! Everything here reports. Nothing is changed, restored or deleted, because a file found
//! here may be the only copy of a key that existing files need.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use afterq::io::{LeftoverFile, leftover_files};
use afterq::{Fingerprint, PublicKey, SecretKey};

use crate::{MAX_KEY_FILE, describe, input_path, public_path_for, read_bounded};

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

/// Warns about hidden files next to `dest` that an interrupted `afterq` command may have
/// left (issue #13): nothing else finds them unless the user runs `afterq leftovers`.
/// Never fails the command: if the directory cannot be read, it says so and goes on.
pub fn warn_leftovers(dest: &Path) {
    match leftover_files(dest) {
        Ok(found) => {
            for f in found {
                eprintln!("afterq: warning: {}", leftover_text(&f, dest));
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

/// `afterq leftovers FILE`: the hidden files [`warn_leftovers`] would warn about, without
/// running a command that writes there. FILE.pub is included, because `keygen -o FILE` writes
/// both. Unlike the warning, this fails if the directory cannot be read: the user asked, and
/// an empty answer would be wrong.
pub fn leftovers(file: &Path) -> Result<(), String> {
    let public = public_path_for(file);
    let scan = |dest: &Path| {
        leftover_files(dest).map_err(|e| format!("could not check next to {}: {e}", dest.display()))
    };
    // Both before anything is printed, so a failure never follows a partial list.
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
    println!(
        "Hidden files that an interrupted `afterq` command may have left next to {}: {}. This \
         goes by their names only; none was opened.",
        file.display(),
        count
    );
    for (dest, files) in &found {
        for f in files {
            println!("\n{}", leftover_text(f, dest));
        }
    }
    Ok(())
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
    fn standard_input_has_no_other_half() {
        for half in [Half::Secret, Half::Public] {
            assert_eq!(pair_of(None, half), None);
            assert_eq!(pair_of(Some(Path::new("-")), half), None);
        }
    }
}
