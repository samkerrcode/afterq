//! End-to-end tests of the `afterq` binary: the U1, U2 and U3 behaviour the demos show.

use std::collections::hash_map::RandomState;
use std::ffi::{OsStr, OsString};
use std::fmt::Debug;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

/// A fresh directory for one test: created exclusively, so never one that already existed,
/// and removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        loop {
            let mut h = RandomState::new().build_hasher();
            h.write_u32(std::process::id());
            let dir = std::env::temp_dir().join(format!("afterq-cli-{name}-{:016x}", h.finish()));
            match fs::create_dir(&dir) {
                Ok(()) => return Dir(dir),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("{}: {e}", dir.display()),
            }
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// The names in the directory, sorted.
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn afterq(dir: &Path, args: &[impl AsRef<OsStr>], stdin: Option<&[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_afterq"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    if let Some(bytes) = stdin {
        input.write_all(bytes).unwrap();
    }
    drop(input);
    child.wait_with_output().unwrap()
}

fn ok(dir: &Path, args: &[impl AsRef<OsStr> + Debug]) -> Output {
    let out = afterq(dir, args, None);
    assert!(
        out.status.success(),
        "afterq {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn fails(dir: &Path, args: &[impl AsRef<OsStr> + Debug], code: i32, message: &str) {
    let out = afterq(dir, args, None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(code), "afterq {args:?}: {stderr}");
    assert!(stderr.contains(message), "afterq {args:?}: {stderr}");
}

#[test]
fn keygen_seal_open_inspect() {
    let d = Dir::new("roundtrip");
    let dir = &d.0;
    let out = ok(dir, &["keygen", "-o", "alice.key"]);
    // The output states a security guarantee: owner-only only where AfterQ enforces it.
    let stdout = String::from_utf8_lossy(&out.stdout);
    if cfg!(unix) {
        assert!(stdout.contains("owner-only"), "{stdout}");
    } else {
        assert!(!stdout.contains("owner-only"), "{stdout}");
        assert!(stdout.contains("default permissions"), "{stdout}");
    }
    ok(dir, &["keygen", "--kem", "ml-kem-1024", "-o", "bob.key"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(d.path("alice.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "secret key files are owner-only");
    }
    // Key files are never overwritten without --force.
    let before = fs::read(d.path("alice.key")).unwrap();
    fails(dir, &["keygen", "-o", "alice.key"], 1, "--force");
    assert_eq!(fs::read(d.path("alice.key")).unwrap(), before);

    let plaintext = b"quarterly numbers\n".repeat(10_000);
    fs::write(d.path("report.txt"), &plaintext).unwrap();
    // Sealing with an Experimental suite needs the opt-in (D2.1).
    fails(
        dir,
        &["seal", "-r", "alice.key.pub", "-o", "r.pqe", "report.txt"],
        1,
        "--allow-experimental",
    );
    assert!(!d.path("r.pqe").exists());
    let seal = [
        "seal",
        "-r",
        "alice.key.pub",
        "-r",
        "bob.key.pub",
        "-c",
        "reports/q4",
        "--allow-experimental",
        "-o",
        "r.pqe",
        "report.txt",
    ];
    ok(dir, &seal);
    // Each recipient opens it, to a file (verified) and to standard output.
    ok(
        dir,
        &[
            "open",
            "-k",
            "alice.key",
            "-c",
            "reports/q4",
            "-o",
            "a.txt",
            "r.pqe",
        ],
    );
    assert_eq!(fs::read(d.path("a.txt")).unwrap(), plaintext);
    let out = ok(dir, &["open", "-k", "bob.key", "-c", "reports/q4", "r.pqe"]);
    assert_eq!(out.stdout, plaintext);
    let out = ok(
        dir,
        &[
            "open",
            "-k",
            "bob.key",
            "-c",
            "reports/q4",
            "--provisional",
            "r.pqe",
        ],
    );
    assert_eq!(out.stdout, plaintext);
    // The wrong context, or a key the file is not addressed to.
    fails(
        dir,
        &["open", "-k", "bob.key", "-c", "reports/q3", "r.pqe"],
        1,
        "decryption failed",
    );
    ok(dir, &["keygen", "-o", "carol.key"]);
    fails(
        dir,
        &["open", "-k", "carol.key", "-c", "reports/q4", "r.pqe"],
        1,
        "not addressed",
    );
    // A public key is not a secret key.
    fails(dir, &["open", "-k", "bob.key.pub", "r.pqe"], 1, "malformed");

    let out = ok(dir, &["inspect", "r.pqe"]);
    let text = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "recipients:  2",
        "X-Wing (hybrid) [Experimental]",
        "ML-KEM-1024",
        "[Recommended]",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    let out = ok(dir, &["inspect", "bob.key"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("contents are not shown"));
    assert!(!text.contains("BEGIN"));
}

#[test]
fn suites_armor_and_stdin() {
    let d = Dir::new("suites");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "x.key"]);
    ok(dir, &["keygen", "-s", "cnsa2", "-o", "m.key"]);
    // Cnsa2 seals only to ML-KEM-1024 keys (D2.6).
    fails(
        dir,
        &[
            "seal",
            "-r",
            "x.key.pub",
            "-s",
            "cnsa2",
            "--allow-experimental",
            "-a",
        ],
        1,
        "does not seal to X-Wing",
    );
    let out = afterq(
        dir,
        &[
            "seal",
            "-r",
            "m.key.pub",
            "-s",
            "cnsa2",
            "--allow-experimental",
            "-a",
        ],
        Some(b"from stdin"),
    );
    assert!(out.status.success());
    assert!(
        out.stdout
            .starts_with(b"-----BEGIN AFTERQ ENCRYPTED FILE-----\n")
    );
    fs::write(d.path("m.asc"), &out.stdout).unwrap();
    let out = afterq(
        dir,
        &[
            "open",
            "-k",
            "x.key",
            "-k",
            "m.key",
            "--require-suite",
            "cnsa2",
        ],
        Some(&fs::read(d.path("m.asc")).unwrap()),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"from stdin");
    fails(
        dir,
        &["open", "-k", "m.key", "--require-suite", "default", "m.asc"],
        1,
        "policy",
    );
}

#[test]
fn tampering_leaves_no_output() {
    let d = Dir::new("tamper");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("big.bin"), vec![3u8; 300_000]).unwrap();
    ok(
        dir,
        &[
            "seal",
            "-r",
            "k.key.pub",
            "--allow-experimental",
            "-o",
            "big.pqe",
            "big.bin",
        ],
    );
    let sealed = fs::read(d.path("big.pqe")).unwrap();
    let header_len =
        usize::try_from(u32::from_be_bytes(sealed[32..36].try_into().unwrap())).unwrap();
    let mut cases = Vec::new();
    for at in [7, header_len - 1, header_len + 10, sealed.len() - 1] {
        let mut b = sealed.clone();
        b[at] ^= 0x01;
        cases.push(b);
    }
    cases.push(sealed[..sealed.len() - 1].to_vec());
    cases.push(sealed[..header_len + 65_552].to_vec());
    cases.push([&sealed[..], b"extra"].concat());
    fs::write(d.path("old.bin"), b"previous contents").unwrap();
    for (i, case) in cases.iter().enumerate() {
        fs::write(d.path("bad.pqe"), case).unwrap();
        let out = afterq(
            dir,
            &["open", "-k", "k.key", "-o", "out.bin", "bad.pqe"],
            None,
        );
        assert_eq!(out.status.code(), Some(1), "case {i}");
        assert!(
            !d.path("out.bin").exists(),
            "case {i} left plaintext behind"
        );
        // Not even --force replaces an existing output before everything is verified.
        let out = afterq(
            dir,
            &["open", "-k", "k.key", "--force", "-o", "old.bin", "bad.pqe"],
            None,
        );
        assert_eq!(out.status.code(), Some(1), "case {i}");
        assert_eq!(
            fs::read(d.path("old.bin")).unwrap(),
            b"previous contents",
            "case {i}"
        );
        let out = afterq(dir, &["open", "-k", "k.key", "bad.pqe"], None);
        assert_eq!(out.status.code(), Some(1), "case {i}");
        assert!(
            out.stdout.is_empty(),
            "case {i} printed unverified plaintext"
        );
    }
    // No temporary files are left in the directory either.
    let names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.contains(".afterq-")), "{names:?}");
}

#[test]
fn usage_errors_exit_2() {
    let d = Dir::new("usage");
    fails(&d.0, &["frobnicate"], 2, "unknown command");
    fails(&d.0, &["seal"], 2, "-r");
    fails(
        &d.0,
        &["open", "-k", "k", "--provisional", "-o", "x"],
        2,
        "--provisional",
    );
    let out = ok(&d.0, &["--version"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("experimental, unaudited"));
}

/// A different file is not mistaken for the input, even when it has the same size,
/// contents and times. On Windows this takes the check past its metadata comparison to
/// the exclusive open (issue #14).
#[test]
fn seal_force_replaces_a_different_file_that_looks_like_the_input() {
    let d = Dir::new("seal-twin");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    let plaintext = b"look-alike\n".repeat(100);
    fs::write(d.path("doc.txt"), &plaintext).unwrap();
    fs::write(d.path("twin.pqe"), &plaintext).unwrap();
    let doc = fs::metadata(d.path("doc.txt")).unwrap();
    let times = fs::FileTimes::new().set_modified(doc.modified().unwrap());
    #[cfg(windows)]
    let times = {
        use std::os::windows::fs::FileTimesExt;
        times.set_created(doc.created().unwrap())
    };
    fs::OpenOptions::new()
        .write(true)
        .open(d.path("twin.pqe"))
        .unwrap()
        .set_times(times)
        .unwrap();
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let twin = fs::metadata(d.path("twin.pqe")).unwrap();
        assert_eq!(
            (
                twin.file_size(),
                twin.creation_time(),
                twin.last_write_time(),
                twin.file_attributes()
            ),
            (
                doc.file_size(),
                doc.creation_time(),
                doc.last_write_time(),
                doc.file_attributes()
            ),
            "the look-alike must pass the metadata comparison"
        );
    }
    ok(
        dir,
        &[
            "seal",
            "-r",
            "k.key.pub",
            "--allow-experimental",
            "--force",
            "-o",
            "twin.pqe",
            "doc.txt",
        ],
    );
    assert_eq!(fs::read(d.path("doc.txt")).unwrap(), plaintext);
    assert_ne!(fs::read(d.path("twin.pqe")).unwrap(), plaintext);
}

/// Review finding (Phase 2 PR): `seal --force` opened the output with truncation before
/// reading the input, so sealing a file onto itself (or onto a hard link to it) sealed an
/// empty file and reported success, and a later failure deleted the existing output.
#[test]
fn seal_never_destroys_its_input_or_a_previous_output() {
    let d = Dir::new("seal-alias");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    let plaintext = b"irreplaceable\n".repeat(1000);
    // Linked before the contents are written, at a different length, so that the alias's
    // directory entry can hold stale size and times (as NTFS keeps them).
    fs::write(d.path("doc.txt"), b"draft").unwrap();
    fs::hard_link(d.path("doc.txt"), d.path("alias.pqe")).unwrap();
    fs::write(d.path("doc.txt"), &plaintext).unwrap();
    assert_eq!(fs::read(d.path("alias.pqe")).unwrap(), plaintext);
    // Elsewhere the input is recognized only by its canonical path, which a hard link
    // does not share.
    let outputs: &[&str] = if cfg!(any(unix, windows)) {
        &["doc.txt", "alias.pqe", "./doc.txt"]
    } else {
        &["doc.txt", "./doc.txt"]
    };
    for &out in outputs {
        fails(
            dir,
            &[
                "seal",
                "-r",
                "k.key.pub",
                "--allow-experimental",
                "--force",
                "-o",
                out,
                "doc.txt",
            ],
            1,
            "is the input file",
        );
        assert_eq!(fs::read(d.path("doc.txt")).unwrap(), plaintext);
    }
    // Through standard input too, on Unix and Windows (where the input can be identified).
    #[cfg(any(unix, windows))]
    {
        let out = Command::new(env!("CARGO_BIN_EXE_afterq"))
            .args([
                "seal",
                "-r",
                "k.key.pub",
                "--allow-experimental",
                "--force",
                "-o",
                "doc.txt",
            ])
            .current_dir(dir)
            .stdin(fs::File::open(d.path("doc.txt")).unwrap())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("is the input file"));
        assert_eq!(fs::read(d.path("doc.txt")).unwrap(), plaintext);
    }
    // A seal that fails part way leaves an existing output as it was, and nothing else.
    fs::write(d.path("old.pqe"), b"previous contents").unwrap();
    fs::create_dir(d.path("unreadable")).unwrap();
    let out = afterq(
        dir,
        &[
            "seal",
            "-r",
            "k.key.pub",
            "--allow-experimental",
            "--force",
            "-o",
            "old.pqe",
            "unreadable",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(d.path("old.pqe")).unwrap(), b"previous contents");
    assert_eq!(
        d.names(),
        [
            "alias.pqe",
            "doc.txt",
            "k.key",
            "k.key.pub",
            "old.pqe",
            "unreadable"
        ]
    );
    // Without --force an existing output is refused before any work.
    fails(
        dir,
        &[
            "seal",
            "-r",
            "k.key.pub",
            "--allow-experimental",
            "-o",
            "old.pqe",
            "doc.txt",
        ],
        1,
        "--force",
    );
    // With it, the output is replaced once the sealed file is complete.
    ok(
        dir,
        &[
            "seal",
            "-r",
            "k.key.pub",
            "--allow-experimental",
            "--force",
            "-o",
            "old.pqe",
            "doc.txt",
        ],
    );
    let out = ok(dir, &["open", "-k", "k.key", "old.pqe"]);
    assert_eq!(out.stdout, plaintext);
}

/// Issue #38: an existing output that cannot be compared with the input is refused, because
/// it may be the input. A symbolic link to itself stands in for one: it exists, and its
/// metadata cannot be read. Issue #67: nor is it replaced with input from a pipe, because it
/// cannot be compared with the key file either.
#[cfg(unix)]
#[test]
fn seal_refuses_an_output_it_cannot_compare_with_the_input() {
    let d = Dir::new("seal-unknown");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("doc.txt"), b"irreplaceable").unwrap();
    std::os::unix::fs::symlink("out.pqe", d.path("out.pqe")).unwrap();
    let seal = [
        "seal",
        "-r",
        "k.key.pub",
        "--allow-experimental",
        "--force",
        "-o",
        "out.pqe",
    ];
    let from_file = [&seal[..], &["doc.txt"]].concat();
    fails(dir, &from_file, 1, "could not check whether out.pqe is");
    assert_eq!(fs::read(d.path("doc.txt")).unwrap(), b"irreplaceable");
    assert!(
        fs::symlink_metadata(d.path("out.pqe"))
            .unwrap()
            .is_symlink()
    );
    assert_eq!(d.names(), ["doc.txt", "k.key", "k.key.pub", "out.pqe"]);
    // The same file through standard input.
    let out = Command::new(env!("CARGO_BIN_EXE_afterq"))
        .args(seal)
        .current_dir(dir)
        .stdin(fs::File::open(d.path("doc.txt")).unwrap())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    let out = afterq(dir, &seal, Some(b"piped"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("could not check whether out.pqe is"));
    assert_eq!(d.names(), ["doc.txt", "k.key", "k.key.pub", "out.pqe"]);
}

/// Every name in the directory, with where it leads if it is a symbolic link, and the bytes
/// found there.
fn contents(d: &Dir) -> Vec<(String, Option<PathBuf>, Vec<u8>)> {
    d.names()
        .into_iter()
        .map(|name| {
            let path = d.path(&name);
            let link = fs::read_link(&path).ok();
            let bytes = fs::read(&path).unwrap();
            (name, link, bytes)
        })
        .collect()
}

/// Runs a command that must refuse its destination: it fails with `message`, every file is
/// as it was, and no other file, hidden ones included, is there.
fn refuses(d: &Dir, args: &[&str], stdin: Option<&str>, message: &str) {
    let before = contents(d);
    let mut command = Command::new(env!("CARGO_BIN_EXE_afterq"));
    command.args(args).current_dir(&d.0);
    command.stdin(match stdin {
        Some(name) => fs::File::open(d.path(name)).unwrap().into(),
        None => Stdio::null(),
    });
    let out = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "afterq {args:?}: {stderr}");
    assert!(stderr.contains(message), "afterq {args:?}: {stderr}");
    assert!(contents(d) == before, "afterq {args:?} changed a file");
}

/// A hard link and, where making one needs no privilege, a symbolic link to `file`.
fn links(d: &Dir, file: &str) -> Vec<String> {
    let hard = format!("hard-{file}");
    fs::hard_link(d.path(file), d.path(&hard)).unwrap();
    #[cfg(unix)]
    {
        let soft = format!("soft-{file}");
        std::os::unix::fs::symlink(file, d.path(&soft)).unwrap();
        vec![hard, soft]
    }
    #[cfg(not(unix))]
    vec![hard]
}

const SEAL: [&str; 4] = ["seal", "--allow-experimental", "-r", "k.key.pub"];

/// Issue #67: `open --force` replaced the secret key it had just used, any other `-k` file, or
/// its own input, and reported success.
#[cfg(any(unix, windows))]
#[test]
fn open_force_never_replaces_its_input_or_a_key() {
    let d = Dir::new("open-onto");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    ok(dir, &["keygen", "-o", "unused.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    ok(dir, &[&SEAL[..], &["-o", "m.pqe", "msg"]].concat());
    ok(dir, &[&SEAL[..], &["-a", "-o", "m.asc", "msg"]].concat());
    let open = ["open", "-k", "k.key", "-k", "unused.key", "--force", "-o"];

    for input in ["m.pqe", "m.asc"] {
        let mut outputs = links(&d, input);
        outputs.extend([input.to_owned(), format!("./{input}")]);
        for output in &outputs {
            let message = format!("{output} is the input file");
            refuses(&d, &[&open[..], &[output, input]].concat(), None, &message);
            refuses(&d, &[&open[..], &[output]].concat(), Some(input), &message);
        }
    }
    for key in ["k.key", "unused.key"] {
        let mut outputs = links(&d, key);
        outputs.extend([key.to_owned(), format!("./{key}")]);
        for output in &outputs {
            let message = format!("{output} is a key file this command was given (-k {key})");
            refuses(
                &d,
                &[&open[..], &[output, "m.pqe"]].concat(),
                None,
                &message,
            );
            refuses(
                &d,
                &[&open[..], &[output]].concat(),
                Some("m.pqe"),
                &message,
            );
        }
    }
    // Without --force the answer is the same, not advice to pass it.
    let plain = ["open", "-k", "k.key", "-o", "k.key", "m.pqe"];
    refuses(&d, &plain, None, "k.key is a key file");
    // A secret key that the command was not given.
    ok(dir, &["keygen", "-o", "stray.key"]);
    let mut outputs = links(&d, "stray.key");
    outputs.push("stray.key".to_owned());
    // As a bare record too, which the library writes and the command does not.
    let stray = afterq::SecretKey::from_armor(fs::read(d.path("stray.key")).unwrap()).unwrap();
    let record = stray.to_record().unwrap();
    fs::write(d.path("stray.bin"), record.expose_secret()).unwrap();
    outputs.push("stray.bin".to_owned());
    for output in &outputs {
        let message = format!("{output} holds a secret key");
        refuses(
            &d,
            &[&open[..], &[output, "m.pqe"]].concat(),
            None,
            &message,
        );
    }

    for input in ["m.pqe", "m.asc"] {
        assert_eq!(ok(dir, &["open", "-k", "k.key", input]).stdout, b"hello");
    }
}

/// Issue #67: `seal --force` replaced a recipient's public key, or the secret key next to it.
#[cfg(any(unix, windows))]
#[test]
fn seal_force_never_replaces_a_key() {
    let d = Dir::new("seal-onto");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    ok(dir, &["keygen", "-o", "bob.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    ok(dir, &[&SEAL[..], &["-o", "m.pqe", "msg"]].concat());
    let seal = [&SEAL[..], &["-r", "bob.key.pub", "--force", "-o"]].concat();

    for key in ["k.key.pub", "bob.key.pub"] {
        let mut outputs = links(&d, key);
        outputs.extend([key.to_owned(), format!("./{key}")]);
        for output in &outputs {
            let message = format!("{output} is a key file this command was given (-r {key})");
            refuses(&d, &[&seal[..], &[output, "msg"]].concat(), None, &message);
        }
    }
    let mut outputs = links(&d, "k.key");
    outputs.extend(["k.key".to_owned(), "bob.key".to_owned()]);
    for output in &outputs {
        let message = format!("{output} holds a secret key");
        refuses(&d, &[&seal[..], &[output, "msg"]].concat(), None, &message);
        refuses(&d, &[&seal[..], &[output]].concat(), Some("msg"), &message);
    }

    assert_eq!(ok(dir, &["open", "-k", "k.key", "m.pqe"]).stdout, b"hello");
}

/// Issue #67: an existing output that cannot be read may be a secret key, so `--force` does
/// not replace it.
#[cfg(any(unix, windows))]
#[test]
fn force_never_replaces_what_it_cannot_examine() {
    let d = Dir::new("locked");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    ok(dir, &[&SEAL[..], &["-o", "m.pqe", "msg"]].concat());
    fs::write(d.path("new.pub"), b"unknown").unwrap();
    let names = d.names();
    let runs = || {
        [
            &[&SEAL[..], &["--force", "-o", "new.pub", "msg"]].concat()[..],
            &["open", "-k", "k.key", "--force", "-o", "new.pub", "m.pqe"],
            &["keygen", "--force", "-o", "new"],
        ]
        .map(|args| afterq(dir, args, None))
    };
    #[cfg(unix)]
    let outputs = {
        use std::os::unix::fs::PermissionsExt;
        let mode = |mode| {
            let mode = fs::Permissions::from_mode(mode);
            fs::set_permissions(d.path("new.pub"), mode).unwrap();
        };
        mode(0o000);
        let readable = fs::read(d.path("new.pub")).is_ok(); // as root, for example
        let outputs = (!readable).then(runs);
        mode(0o600);
        outputs
    };
    // Open here in a way that lets nobody else read it.
    #[cfg(windows)]
    let outputs = {
        use std::os::windows::fs::OpenOptionsExt;
        let mut options = fs::OpenOptions::new();
        let held = options.read(true).share_mode(0);
        let held = held.open(d.path("new.pub")).unwrap();
        let outputs = Some(runs());
        drop(held);
        outputs
    };
    for out in outputs.iter().flatten() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        let message = "could not check whether new.pub holds a secret key";
        assert!(stderr.contains(message), "{stderr}");
    }
    assert_eq!(d.names(), names);
    assert_eq!(fs::read(d.path("new.pub")).unwrap(), b"unknown");
}

/// Issue #67: `keygen --force` keeps the old FILE aside, but replaced a secret key in
/// FILE.pub with the new public key.
#[test]
fn keygen_force_never_replaces_a_secret_key_with_a_public_key() {
    let d = Dir::new("keygen-onto");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    ok(dir, &[&SEAL[..], &["-o", "m.pqe", "msg"]].concat());
    fs::rename(d.path("k.key"), d.path("a.pub")).unwrap();
    let keygen = ["keygen", "--force", "-o", "a"];
    // With no secret key in FILE, and with one, which is not moved either.
    refuses(&d, &keygen, None, "a.pub holds a secret key");
    ok(dir, &["keygen", "-o", "b"]);
    fs::rename(d.path("b"), d.path("a")).unwrap();
    refuses(&d, &keygen, None, "a.pub holds a secret key");
    refuses(&d, &["keygen", "-o", "a"], None, "a.pub holds a secret key");
    assert_eq!(ok(dir, &["open", "-k", "a.pub", "m.pqe"]).stdout, b"hello");
}

/// Issue #67: the new checks refuse nothing else. A file that only mentions a secret key, a
/// public key that was not given and an earlier output are replaced as before.
#[test]
fn force_still_replaces_an_unrelated_file() {
    let d = Dir::new("unrelated");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    ok(dir, &["keygen", "-o", "bob.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    ok(dir, &[&SEAL[..], &["-o", "m.pqe", "msg"]].concat());
    let quote = b"A key file starts with this line:\n-----BEGIN AFTERQ SECRET KEY-----\n";
    let bob = fs::read(d.path("bob.key.pub")).unwrap();
    let old = fs::read(d.path("m.pqe")).unwrap();
    for contents in [&quote[..], &bob, &old, b"notes", b""] {
        fs::write(d.path("out"), contents).unwrap();
        ok(dir, &[&SEAL[..], &["--force", "-o", "out", "msg"]].concat());
        assert_eq!(ok(dir, &["open", "-k", "k.key", "out"]).stdout, b"hello");

        fs::write(d.path("out"), contents).unwrap();
        ok(
            dir,
            &["open", "-k", "k.key", "--force", "-o", "out", "m.pqe"],
        );
        assert_eq!(fs::read(d.path("out")).unwrap(), b"hello");

        // From a pipe, which is no file that the output could be.
        fs::write(d.path("out"), contents).unwrap();
        let out = afterq(
            dir,
            &["open", "-k", "k.key", "--force", "-o", "out"],
            Some(&old),
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read(d.path("out")).unwrap(), b"hello");

        fs::write(d.path("new.pub"), contents).unwrap();
        ok(dir, &["keygen", "--force", "-o", "new"]);
        let out = ok(dir, &["inspect", "new"]);
        assert!(String::from_utf8_lossy(&out.stdout).contains("matches new.pub"));
    }
}

/// Runs a command that must not wait for anything, and fails if it does: opening a named pipe
/// would block for ever.
fn afterq_in_time(dir: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_afterq"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(30) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("afterq {args:?} did not return within 30 seconds");
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    child.wait_with_output().unwrap()
}

/// Runs `seal`, `open` and `keygen` (for FILE and for FILE.pub) onto `name.pub`, with and
/// without `--force`. Each must fail with `message`, leave the directory as it was, and not
/// suggest `--force`.
fn refused_as_output(d: &Dir, name: &str, message: &str) {
    let dir = &d.0;
    let file = format!("{name}.pub");
    let message = format!("{file} is {message}");
    let names = d.names();
    for force in [&["--force"][..], &[]] {
        for args in [
            [&SEAL[..], &["-o", &file, "msg"], force].concat(),
            [&["open", "-k", "k.key", "-o", &file, "m.pqe"], force].concat(),
            [&["keygen", "-o", &file], force].concat(),
            [&["keygen", "-o", name], force].concat(),
        ] {
            let out = afterq_in_time(dir, &args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "afterq {args:?}: {stderr}");
            assert!(stderr.contains(&message), "afterq {args:?}: {stderr}");
            assert!(!stderr.contains("--force"), "afterq {args:?}: {stderr}");
            assert_eq!(d.names(), names, "afterq {args:?}");
        }
    }
}

/// Issue #74: a directory was refused only once the whole output had been written.
#[test]
fn a_directory_is_never_replaced() {
    let d = Dir::new("onto-dir");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    fs::write(d.path("m.pqe"), b"not an encrypted file").unwrap();
    fs::create_dir(d.path("sub.pub")).unwrap();
    // `open` names the directory, not the input that it would fail on.
    refused_as_output(&d, "sub", "a directory, ");
    assert!(d.path("sub.pub").is_dir());
}

/// Issue #74: `--force` replaced the name of a named pipe, a socket or a device, or a link to
/// one or to a directory, with a regular file, and reported success. The checks must not open
/// what is there: opening a named pipe would block.
#[cfg(unix)]
#[test]
fn only_a_regular_file_is_ever_replaced() {
    use std::os::unix::fs::{FileTypeExt, symlink};
    let d = Dir::new("onto-special");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    ok(dir, &[&SEAL[..], &["-o", "m.pqe", "msg"]].concat());

    let made = Command::new("mkfifo").arg(d.path("fifo.pub")).status();
    assert!(made.unwrap().success());
    // Bound under a short name and moved: a socket's address is limited to about 100 bytes.
    let short = std::env::temp_dir().join(format!("afterq-{:x}", std::process::id()));
    let _socket = std::os::unix::net::UnixListener::bind(&short).unwrap();
    fs::rename(&short, d.path("socket.pub")).unwrap();
    fs::create_dir(d.path("dir")).unwrap();
    for (link, target) in [
        ("to-dir.pub", "dir"),
        ("to-fifo.pub", "fifo.pub"),
        ("to-socket.pub", "socket.pub"),
        ("to-device.pub", "/dev/null"),
        ("loop.pub", "loop.pub"),
    ] {
        symlink(target, d.path(link)).unwrap();
    }

    refused_as_output(&d, "fifo", "a named pipe, ");
    refused_as_output(&d, "socket", "a socket, ");
    let socket = fs::symlink_metadata(d.path("socket.pub")).unwrap();
    assert!(socket.file_type().is_socket());
    refused_as_output(&d, "to-dir", "a link to a directory, ");
    refused_as_output(&d, "to-fifo", "a link to a named pipe, ");
    refused_as_output(&d, "to-socket", "a link to a socket, ");
    refused_as_output(&d, "to-device", "a link to a device, ");
    // What it leads to cannot be found out. `seal` and `open` fail before this check, when they
    // compare it with a key file (`seal_refuses_an_output_it_cannot_compare_with_the_input`).
    for file in ["loop.pub", "loop"] {
        let message = "could not check whether loop.pub is a regular file";
        fails(dir, &["keygen", "--force", "-o", file], 1, message);
    }
    let fifo = fs::symlink_metadata(d.path("fifo.pub")).unwrap();
    assert!(fifo.file_type().is_fifo());
    for link in [
        "to-dir.pub",
        "to-fifo.pub",
        "to-socket.pub",
        "to-device.pub",
        "loop.pub",
    ] {
        assert!(d.path(link).is_symlink(), "{link}");
    }
    // Redirecting is suggested only for a pipe, and only where the command can do it. A device
    // may be a disk.
    let open = |output| ["open", "-k", "k.key", "--force", "-o", output, "m.pqe"];
    let keygen = ["keygen", "--force", "-o", "fifo.pub"];
    fails(dir, &open("fifo.pub"), 1, "redirect standard output");
    fails(dir, &open("to-device.pub"), 1, "choose another output");
    fails(dir, &keygen, 1, "choose another output");

    // Links to a file, and to nothing, are replaced as before, but only with --force; what they
    // led to is not.
    fs::write(d.path("target"), b"kept").unwrap();
    let seal = [&SEAL[..], &["--force", "-o", "out", "msg"]].concat();
    for target in ["target", "missing"] {
        for args in [
            &seal[..],
            &open("out"),
            &["keygen", "--force", "-o", "out"],
            &["keygen", "--force", "-o", "o"],
        ] {
            // `keygen -o o` writes this one as its public key.
            let link = if args.ends_with(&["o"]) {
                "o.pub"
            } else {
                "out"
            };
            symlink(target, d.path(link)).unwrap();
            let unforced: Vec<&str> = args.iter().copied().filter(|a| *a != "--force").collect();
            fails(dir, &unforced, 1, "pass --force");
            assert!(d.path(link).is_symlink(), "afterq {unforced:?}");
            ok(dir, args);
            let written = fs::symlink_metadata(d.path(link)).unwrap();
            assert!(written.is_file(), "afterq {args:?}");
            for file in ["out", "out.pub", "o", "o.pub"] {
                let _ = fs::remove_file(d.path(file));
            }
        }
    }
    assert_eq!(fs::read(d.path("target")).unwrap(), b"kept");
    assert!(!d.path("missing").exists());
}

/// Runs a command that writes `out` from standard input, and calls `meanwhile` while it waits for
/// the second half of `input`, after it has checked and staged its output.
fn afterq_interrupted(d: &Dir, args: &[&str], input: &[u8], meanwhile: impl FnOnce()) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_afterq"))
        .args(args)
        .current_dir(&d.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let (first, second) = input.split_at(input.len() / 2);
    stdin.write_all(first).unwrap();
    let staged = || d.names().iter().any(|n| n.starts_with(".out.afterq-"));
    let start = std::time::Instant::now();
    while !staged() {
        assert!(start.elapsed() < Duration::from_secs(30), "nothing staged");
        std::thread::sleep(Duration::from_millis(5));
    }
    meanwhile();
    stdin.write_all(second).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// Issue #73: `--force` replaced whatever had taken the destination's name while the command
/// ran, although only the file there at the start was checked.
#[test]
fn force_replaces_only_the_file_it_checked() {
    let d = Dir::new("recheck");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    ok(dir, &["keygen", "-o", "stray.key"]);
    let stray = fs::read(d.path("stray.key")).unwrap();
    let message = [b'm'; 1000];
    fs::write(d.path("msg"), message).unwrap();
    ok(dir, &[&SEAL[..], &["-o", "m.pqe", "msg"]].concat());
    let sealed = fs::read(d.path("m.pqe")).unwrap();
    let out = d.path("out");

    let seal = [&SEAL[..], &["--force", "-o", "out"]].concat();
    let open = vec!["open", "-k", "k.key", "--force", "-o", "out"];
    for (args, input) in [(&seal, &message[..]), (&open, &sealed[..])] {
        let old = Some(&b"old output"[..]);
        // What is there before and after `meanwhile`, and what the refusal says.
        type Case<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, &'a str);
        let cases: [Case<'_>; 4] = [
            (old, Some(&stray), "out changed while"),
            (old, Some(b"written to in place"), "out changed while"),
            (old, None, "out was moved or deleted while"),
            (None, Some(&stray), "out appeared while"),
        ];
        for (before, after, refusal) in cases {
            let _ = fs::remove_file(&out);
            if let Some(bytes) = before {
                fs::write(&out, bytes).unwrap();
            }
            let result = afterq_interrupted(&d, args, input, || match after {
                Some(bytes) if bytes == stray => {
                    fs::write(d.path("moved"), bytes).unwrap();
                    fs::rename(d.path("moved"), &out).unwrap();
                }
                Some(bytes) => fs::write(&out, bytes).unwrap(),
                None => fs::remove_file(&out).unwrap(),
            });
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert_eq!(
                result.status.code(),
                Some(1),
                "{args:?} {refusal}: {stderr}"
            );
            assert!(stderr.contains(refusal), "{args:?}: {stderr}");
            assert_eq!(fs::read(&out).ok().as_deref(), after, "{args:?} {refusal}");
            // The new output is gone, its hidden name included.
            assert!(!d.names().iter().any(|n| n.starts_with('.')), "{args:?}");
        }
        // Nothing changed: replaced, or created, as before.
        for before in [old, None] {
            let _ = fs::remove_file(&out);
            if let Some(bytes) = before {
                fs::write(&out, bytes).unwrap();
            }
            let result = afterq_interrupted(&d, args, input, || ());
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert!(result.status.success(), "{args:?}: {stderr}");
            let written = fs::read(&out).unwrap();
            if args[0] == "open" {
                assert_eq!(written, message);
            } else {
                assert_eq!(ok(dir, &["open", "-k", "k.key", "out"]).stdout, message);
            }
        }
    }
}

/// Issue #38: a pipe is never refused as "could not compare", on any platform.
#[test]
fn seal_force_from_a_pipe_replaces_an_existing_output() {
    let d = Dir::new("seal-pipe");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("out.pqe"), b"previous contents").unwrap();
    let seal = ["seal", "-r", "k.key.pub", "--allow-experimental", "--force"];
    for input in [&["-o", "out.pqe"][..], &["-o", "out.pqe", "-"][..]] {
        let out = afterq(dir, &[&seal[..], input].concat(), Some(b"piped"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let out = ok(dir, &["open", "-k", "k.key", "out.pqe"]);
        assert_eq!(out.stdout, b"piped");
    }
}

/// Issue #30: an empty file under the destination name may be what a killed command left on
/// a file system without hard links, so the refusal says so. Other files get no such hint.
#[test]
fn an_empty_existing_output_is_explained() {
    let d = Dir::new("empty-output");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    let seal = ["seal", "-r", "k.key.pub", "--allow-experimental", "-o"];
    ok(dir, &[&seal[..], &["s.pqe", "msg"]].concat());
    fs::write(d.path("empty"), b"").unwrap();
    for (dest, hint) in [("empty", true), ("msg", false)] {
        for args in [
            [&seal[..], &[dest, "s.pqe"]].concat(),
            vec!["open", "-k", "k.key", "-o", dest, "s.pqe"],
            vec!["keygen", "-o", dest],
        ] {
            let out = afterq(dir, &args, None);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "afterq {args:?}: {stderr}");
            assert!(stderr.contains("pass --force"), "afterq {args:?}: {stderr}");
            assert_eq!(
                stderr.contains("placeholder"),
                hint,
                "afterq {args:?}: {stderr}"
            );
        }
    }
    assert_eq!(fs::read(d.path("empty")).unwrap(), b"");
    ok(
        dir,
        &["open", "-k", "k.key", "--force", "-o", "empty", "s.pqe"],
    );
    assert_eq!(fs::read(d.path("empty")).unwrap(), b"hello");
}

/// Issue #30: a published file whose hidden name could not be removed is reported. An access
/// control list that lets files be added to a directory but not removed from it does this on
/// macOS; elsewhere it takes root or a second process, so only the message has a test there.
#[cfg(target_os = "macos")]
#[test]
fn a_hidden_name_left_after_publishing_is_reported() {
    use std::os::unix::fs::MetadataExt;
    let chmod = |change: &[&str], path: &Path| {
        let status = Command::new("/bin/chmod").args(change).arg(path).status();
        assert!(status.unwrap().success());
    };
    let d = Dir::new("second-name");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    fs::create_dir(d.path("sub")).unwrap();
    chmod(&["+a", "everyone deny delete_child"], &d.path("sub"));
    let outputs = [
        afterq(
            dir,
            &[
                "seal",
                "-r",
                "k.key.pub",
                "--allow-experimental",
                "-o",
                "sub/s.pqe",
                "msg",
            ],
            None,
        ),
        afterq(
            dir,
            &["open", "-k", "k.key", "-o", "sub/msg.out", "sub/s.pqe"],
            None,
        ),
        afterq(dir, &["keygen", "-o", "sub/new.key"], None),
    ];
    // A warning that cannot be written must not stop `keygen` between its two files.
    let (reader, unread) = std::io::pipe().unwrap();
    drop(reader);
    let unwarned = Command::new(env!("CARGO_BIN_EXE_afterq"))
        .args(["keygen", "-o", "sub/quiet.key"])
        .current_dir(dir)
        .stderr(unread)
        .output()
        .unwrap();
    // Before any assertion, so that the directory can be removed.
    chmod(&["-N"], &d.path("sub"));
    let published = [
        &["s.pqe"][..],
        &["msg.out"][..],
        &["new.key", "new.key.pub"][..],
    ];
    let names: Vec<String> = fs::read_dir(d.path("sub"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    for (out, dests) in outputs.iter().zip(published) {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert_eq!(stderr.lines().count(), dests.len(), "{stderr}");
        for dest in dests {
            let prefix = format!(".{dest}.afterq-");
            let hidden = names.iter().find(|n| n.starts_with(&prefix)).unwrap();
            assert!(stderr.contains(hidden.as_str()), "{hidden}: {stderr}");
            let inode = |name: &str| fs::metadata(d.path("sub").join(name)).unwrap().ino();
            assert_eq!(inode(hidden), inode(dest));
        }
    }
    assert_eq!(fs::read(d.path("sub/msg.out")).unwrap(), b"hello");
    assert!(unwarned.status.success(), "{:?}", unwarned.status);
    assert!(d.path("sub/quiet.key").exists());
    assert!(d.path("sub/quiet.key.pub").exists());
}

/// Review finding (Phase 2 PR): `keygen --force` deleted the old secret key before the new
/// pair was written, so a failure left no key for the files already sealed to it; and the
/// public key was written with a check-then-write.
#[test]
fn keygen_force_keeps_the_old_key_if_the_new_pair_fails() {
    let d = Dir::new("keygen");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    let old_secret = fs::read(d.path("k.key")).unwrap();
    fs::write(d.path("msg"), b"sealed to the old key").unwrap();
    ok(
        dir,
        &[
            "seal",
            "-r",
            "k.key.pub",
            "--allow-experimental",
            "-o",
            "msg.pqe",
            "msg",
        ],
    );
    // The public key's name cannot take a file. This is refused before anything is written
    // (issue #74); the unit tests cover a failure once the new secret key is in place.
    fs::remove_file(d.path("k.key.pub")).unwrap();
    fs::create_dir(d.path("k.key.pub")).unwrap();
    fails(
        dir,
        &["keygen", "--force", "-o", "k.key"],
        1,
        "k.key.pub is a directory",
    );
    assert_eq!(fs::read(d.path("k.key")).unwrap(), old_secret);
    let out = ok(dir, &["open", "-k", "k.key", "msg.pqe"]);
    assert_eq!(out.stdout, b"sealed to the old key");
    assert_eq!(d.names(), ["k.key", "k.key.pub", "msg", "msg.pqe"]);

    // Without --force, a public key file in the way stops it before anything is written.
    fs::remove_dir(d.path("k.key.pub")).unwrap();
    fs::write(d.path("n.key.pub"), b"someone else's").unwrap();
    fails(dir, &["keygen", "-o", "n.key"], 1, "--force");
    assert!(!d.path("n.key").exists());
    assert_eq!(fs::read(d.path("n.key.pub")).unwrap(), b"someone else's");

    // A successful --force replaces both files and leaves nothing else behind.
    ok(dir, &["keygen", "--force", "-o", "k.key"]);
    assert_ne!(fs::read(d.path("k.key")).unwrap(), old_secret);
    assert_eq!(
        d.names(),
        ["k.key", "k.key.pub", "msg", "msg.pqe", "n.key.pub"]
    );
    fails(dir, &["open", "-k", "k.key", "msg.pqe"], 1, "not addressed");
}

/// Review finding (Phase 2 PR): `inspect` told armor from binary on one read, so a pipe
/// that delivered the first bytes in two pieces was read as a binary file.
#[test]
fn inspect_reads_armor_from_a_slow_pipe() {
    let d = Dir::new("pipe");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    let text = fs::read(d.path("k.key.pub")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_afterq"))
        .arg("inspect")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(&text[..5]).unwrap();
    input.flush().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    input.write_all(&text[5..]).unwrap();
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("AfterQ public key"));
}

#[test]
fn a_repeated_key_is_reported() {
    let d = Dir::new("dupkey");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::copy(d.path("k.key"), d.path("copy.key")).unwrap();
    let out = afterq(
        dir,
        &["seal", "-r", "k.key.pub", "--allow-experimental", "-a"],
        Some(b"hi"),
    );
    fs::write(d.path("m.asc"), &out.stdout).unwrap();
    let out = ok(dir, &["open", "-k", "k.key", "-k", "copy.key", "m.asc"]);
    assert_eq!(out.stdout, b"hi");
    assert!(String::from_utf8_lossy(&out.stderr).contains("copy.key is the same key"));
}

/// Issue #13: hidden files a killed `afterq` may have left next to an output are reported
/// by the next command that writes there, and never deleted or changed. The warnings
/// claim nothing about what a file holds, and never say to delete one (PR #29 review).
#[test]
fn leftover_hidden_files_are_reported() {
    let d = Dir::new("leftover");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    // What a killed `keygen --force` can leave: the old key kept aside, under this
    // release's name and under 0.1.0's, and an unpublished public key. And what a killed
    // `open -o` leaves.
    let kept = ".k.key.afterq-old-0123456789abcdef";
    let legacy = ".k.key.afterq-89abcdef01234567";
    let public = ".k.key.pub.afterq-0011223344556677";
    let staged = ".out.afterq-fedcba9876543210";
    fs::copy(d.path("k.key"), d.path(kept)).unwrap();
    fs::copy(d.path("k.key"), d.path(legacy)).unwrap();
    fs::copy(d.path("k.key.pub"), d.path(public)).unwrap();
    fs::write(d.path(staged), b"unverified").unwrap();
    let before: Vec<Vec<u8>> = [kept, legacy, public, staged]
        .iter()
        .map(|name| fs::read(d.path(name)).unwrap())
        .collect();

    // Reported even when `keygen` then refuses to replace the existing pair.
    let out = afterq(dir, &["keygen", "-o", "k.key"], None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("--force"), "{stderr}");
    for name in [kept, legacy, public] {
        assert!(stderr.contains(name), "{name}: {stderr}");
    }

    let out = ok(dir, &["keygen", "--force", "-o", "k.key"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = |name: &str| {
        let mut lines = stderr.lines().filter(|l| l.contains(name));
        let line = lines.next().unwrap_or_else(|| panic!("{name}: {stderr}"));
        assert!(lines.next().is_none(), "{name} reported twice: {stderr}");
        line.to_owned()
    };
    // A kept-aside key: keep it, and check its fingerprint before restoring it.
    let warning = line(kept);
    for words in ["may be", "keep it", "afterq inspect", "fingerprint"] {
        assert!(warning.contains(words), "{words:?}: {warning}");
    }
    // 0.1.0 kept the old key under a staged file's name: that may be a secret key too.
    let warning = line(legacy);
    for words in ["secret key", "0.1.0", "Do not trust"] {
        assert!(warning.contains(words), "{words:?}: {warning}");
    }
    let _ = line(public);
    assert!(!stderr.contains(staged), "{stderr}");
    assert!(!stderr.to_lowercase().contains("delete it"), "{stderr}");

    fs::write(d.path("msg"), b"hello").unwrap();
    for args in [
        &[
            "seal",
            "-r",
            "k.key.pub",
            "--allow-experimental",
            "-o",
            "out",
            "msg",
        ][..],
        &["open", "-k", "k.key", "-o", "out", "s.pqe"][..],
    ] {
        let out = ok(dir, args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(staged), "afterq {args:?}: {stderr}");
        assert!(stderr.contains("plaintext"), "{stderr}");
        for name in [kept, legacy, public] {
            assert!(!stderr.contains(name), "{name}: {stderr}");
        }
        if args[0] == "seal" {
            fs::rename(d.path("out"), d.path("s.pqe")).unwrap();
        }
    }
    // Nothing was deleted or changed, and a clean destination gets no warning.
    for (name, bytes) in [kept, legacy, public, staged].iter().zip(&before) {
        assert_eq!(&fs::read(d.path(name)).unwrap(), bytes, "{name}");
    }
    let out = ok(dir, &["open", "-k", "k.key", "-o", "msg.out", "s.pqe"]);
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(d.path("msg.out")).unwrap(), b"hello");
}

/// Issue #28: the same files can be listed without a command that writes there. By name only:
/// a file that cannot be a key or an envelope is listed too, and nothing is changed.
#[test]
fn leftovers_lists_hidden_files_and_changes_nothing() {
    let d = Dir::new("leftovers");
    let dir = &d.0;
    let kept = ".k.key.afterq-old-0123456789abcdef";
    let staged = ".k.key.afterq-89abcdef01234567";
    let public = ".k.key.pub.afterq-0011223344556677";
    // Other files, and hidden files that belong to another destination.
    let others = [
        ".other.afterq-0123456789abcdef",
        ".k.key.afterq-notes",
        "k.key.bak",
    ];
    let text = |out: &Output| String::from_utf8(out.stdout.clone()).unwrap();
    for name in others {
        fs::write(d.path(name), name).unwrap();
    }
    // FILE itself need not exist.
    let out = ok(dir, &["leftovers", "k.key"]);
    assert!(text(&out).starts_with("No hidden files"), "{}", text(&out));

    for name in [kept, staged, public] {
        fs::write(d.path(name), name).unwrap();
    }
    let before = d.names();
    let out = ok(dir, &["leftovers", "k.key"]);
    assert!(out.stderr.is_empty());
    let report = text(&out);
    for name in [kept, staged, public] {
        assert_eq!(report.matches(name).count(), 1, "{name}: {report}");
    }
    for name in others {
        assert!(!report.contains(name), "{name}: {report}");
    }
    assert!(report.contains("keep it"), "{report}");
    assert!(!report.to_lowercase().contains("delete it"), "{report}");
    assert_eq!(d.names(), before);
    for name in &before {
        assert_eq!(fs::read(d.path(name)).unwrap(), name.as_bytes());
    }
    // The report says the same as the warning of a command that writes there.
    let out = afterq(dir, &["keygen", "-o", "k.key"], None);
    let warnings = String::from_utf8_lossy(&out.stderr);
    for line in report.lines().filter(|l| l.starts_with('.')) {
        assert!(warnings.contains(line), "{line}: {warnings}");
    }

    // An answer that could not be found out is a failure, not an empty list.
    fails(
        dir,
        &["leftovers", "missing/k.key"],
        1,
        "could not check next to missing/k.key",
    );
}

/// Issue #28, decision R5: `leftovers --delete` deletes unfinished output, and nothing that
/// may be a secret key, that belongs to another destination or that is not a regular file.
#[test]
fn leftovers_delete_keeps_every_possible_secret_key() {
    let d = Dir::new("delete");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    let key = fs::read(d.path("k.key")).unwrap();
    let hidden = |n: u8| format!(".k.key.afterq-{n:016x}");
    let kept_aside = ".k.key.afterq-old-0123456789abcdef";
    // Kept by name alone, whatever it holds.
    fs::write(d.path(kept_aside), b"anything").unwrap();
    // The name 0.1.0 gave an earlier key; the same, damaged; a new key cut short.
    fs::write(d.path(&hidden(1)), &key).unwrap();
    fs::write(d.path(&hidden(2)), &key[20..]).unwrap();
    fs::write(d.path(&hidden(3)), &key[..50]).unwrap();
    fs::create_dir(d.path(&hidden(4))).unwrap();
    // A key in a file larger than any key file, and a bare key record.
    let large = [&vec![b'x'; 5 << 20][..], &key].concat();
    fs::write(d.path(&hidden(8)), large).unwrap();
    fs::write(d.path(&hidden(9)), b"PQS1 and the rest of a record").unwrap();
    // Of other destinations, or not a generated name.
    for name in [
        ".other.afterq-0123456789abcdef",
        ".k.key.afterq-notes",
        ".K.KEY.afterq-00000000000000ff",
        "k.key.bak",
    ] {
        fs::write(d.path(name), b"unverified").unwrap();
    }
    let before = d.names();

    // Unfinished output, also larger than any key file, and an unpublished public key.
    let public = ".k.key.pub.afterq-0011223344556677".to_owned();
    fs::write(d.path(&hidden(5)), b"unverified plaintext").unwrap();
    fs::write(d.path(&hidden(6)), b"").unwrap();
    fs::write(d.path(&hidden(7)), vec![0; 5 << 20]).unwrap();
    fs::copy(d.path("k.key.pub"), d.path(&public)).unwrap();
    let unfinished = [hidden(5), hidden(6), hidden(7), public];

    // Without the flag nothing is deleted, and the report names the command that does.
    let all = d.names();
    let out = ok(dir, &["leftovers", "k.key"]);
    let report = String::from_utf8(out.stdout).unwrap();
    assert!(
        report.contains("afterq leftovers --delete -- FILE"),
        "{report}"
    );
    assert_eq!(d.names(), all);

    let out = ok(dir, &["leftovers", "--delete", "k.key"]);
    assert!(out.stderr.is_empty());
    let report = String::from_utf8(out.stdout).unwrap();
    assert_eq!(d.names(), before);
    assert!(report.starts_with("Deleted 4 of"), "{report}");
    for name in &unfinished {
        assert!(report.contains(&format!("\n  {name}\n")), "{report}");
    }
    let kept = |name: &str| {
        let start = format!("Kept: {name} ");
        let line = report.lines().find(|l| l.starts_with(&start));
        line.unwrap_or_else(|| panic!("{name}: {report}"))
    };
    assert!(kept(kept_aside).contains("keep it"), "{report}");
    for n in [1, 2, 3, 8, 9] {
        assert!(kept(&hidden(n)).contains("secret key"), "{report}");
    }
    assert!(kept(&hidden(4)).contains("not a regular file"), "{report}");
    assert_eq!(fs::read(d.path("k.key")).unwrap(), key);
    assert_eq!(fs::read(d.path(&hidden(1))).unwrap(), key);

    // Again: nothing left to delete, and that is no failure.
    let out = ok(dir, &["leftovers", "--delete", "k.key"]);
    let report = String::from_utf8(out.stdout).unwrap();
    assert!(report.starts_with("Deleted 0 of"), "{report}");
    assert_eq!(d.names(), before);
}

/// Decision R5: no link is followed, and a file that cannot be examined is kept and makes the
/// command fail, after it has dealt with the others.
#[cfg(unix)]
#[test]
fn leftovers_delete_keeps_what_it_cannot_examine() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let d = Dir::new("examine");
    let dir = &d.0;
    let [link, dangling, locked, plain] = [1, 2, 3, 4].map(|n| format!(".f.afterq-{n:016x}"));
    fs::write(d.path("target"), b"precious").unwrap();
    symlink("target", d.path(&link)).unwrap();
    symlink("missing", d.path(&dangling)).unwrap();
    fs::write(d.path(&locked), b"unknown").unwrap();
    fs::write(d.path(&plain), b"unverified").unwrap();
    fs::set_permissions(d.path(&locked), fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read(d.path(&locked)).is_ok(); // as root, for example

    let out = afterq(dir, &["leftovers", "--delete", "f"], None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!d.path(&plain).exists());
    assert_eq!(fs::read(d.path("target")).unwrap(), b"precious");
    for name in [&link, &dangling] {
        assert!(fs::symlink_metadata(d.path(name)).is_ok(), "{name}");
        assert!(stdout.contains(&format!("Kept: {name} is not")), "{stdout}");
    }
    if !readable {
        assert_eq!(out.status.code(), Some(1));
        assert!(d.path(&locked).exists());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("still there"), "{stderr}");
        assert!(stderr.contains(&locked), "{stderr}");
    }
}

/// Decision R5: a readable file that cannot be deleted is named and makes the command fail,
/// after it has dealt with the others.
#[cfg(any(target_os = "macos", windows))]
#[test]
fn leftovers_delete_goes_on_after_a_failure() {
    let d = Dir::new("undeletable");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    let key = fs::read(d.path("k.key")).unwrap();
    let [first, stuck, last, old] = [1, 2, 3, 4].map(|n| format!(".k.key.afterq-{n:016x}"));
    for name in [&first, &stuck, &last] {
        fs::write(d.path(name), b"unverified").unwrap();
    }
    fs::write(d.path(&old), &key).unwrap();
    #[cfg(target_os = "macos")]
    let chflags = |flag: &str| {
        let mut command = Command::new("/usr/bin/chflags");
        let status = command.arg(flag).arg(d.path(&stuck)).status();
        assert!(status.unwrap().success());
    };
    #[cfg(target_os = "macos")]
    chflags("uchg");
    // Open here in a way that lets others read it, but not delete it.
    #[cfg(windows)]
    let held = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let mut options = fs::OpenOptions::new();
        let options = options.read(true).share_mode(FILE_SHARE_READ);
        options.open(d.path(&stuck)).unwrap()
    };

    let out = afterq(dir, &["leftovers", "--delete", "k.key"], None);
    #[cfg(target_os = "macos")]
    chflags("nouchg");
    #[cfg(windows)]
    drop(held);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stdout.starts_with("Deleted 2 of"), "{stdout}");
    assert!(stderr.contains(&stuck), "{stderr}");
    for name in [&first, &last] {
        assert!(!d.path(name).exists(), "{name}");
        assert!(!stderr.contains(name.as_str()), "{stderr}");
    }
    assert_eq!(fs::read(d.path(&stuck)).unwrap(), b"unverified");
    for name in ["k.key", &old] {
        assert_eq!(fs::read(d.path(name)).unwrap(), key, "{name}");
    }
}

/// The same where nothing in the directory can be deleted, which needs no special flags.
#[cfg(unix)]
#[test]
fn leftovers_delete_reports_a_read_only_directory() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dir::new("readonly");
    let names = [1, 2].map(|n| format!(".f.afterq-{n:016x}"));
    for name in &names {
        fs::write(d.path(name), b"unverified").unwrap();
    }
    let mode = |mode| fs::set_permissions(&d.0, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    let writable = fs::write(d.path("probe"), b"").is_ok(); // as root, for example
    let out = (!writable).then(|| afterq(&d.0, &["leftovers", "--delete", "f"], None));
    mode(0o700);
    let Some(out) = out else {
        return;
    };
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.starts_with(b"Deleted 0 of"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    for name in &names {
        assert!(stderr.contains(name.as_str()), "{stderr}");
        assert_eq!(fs::read(d.path(name)).unwrap(), b"unverified");
    }
}

/// PR #66 review: `dir/` once meant `dir` for one scan and a file inside it for the other, so
/// `--delete` reached into two directories. FILE has to name a file.
#[test]
fn leftovers_refuses_a_directory() {
    let d = Dir::new("scope");
    let dir = &d.0;
    fs::create_dir(d.path("dir")).unwrap();
    let hidden = [
        ".dir.afterq-0000000000000001",
        "dir/..pub.afterq-0000000000000002",
        ".gone.afterq-0000000000000003",
    ];
    for name in hidden {
        fs::write(d.path(name), b"unverified").unwrap();
    }
    for file in ["dir/", "dir/.", "dir", "gone/", ".", ".."] {
        fails(dir, &["leftovers", "--delete", file], 1, "is a directory");
        fails(dir, &["leftovers", file], 1, "is a directory");
    }
    for name in hidden {
        assert_eq!(fs::read(d.path(name)).unwrap(), b"unverified", "{name}");
    }
}

/// Decision R5: a running command's file cannot be told from an abandoned one. Deleting it
/// before it is published makes that command fail, and leaves its destination as it was.
#[test]
fn leftovers_delete_fails_a_command_that_is_still_writing() {
    let d = Dir::new("running");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    for force in [true, false] {
        let mut args = vec!["seal", "-r", "k.key.pub", "--allow-experimental"];
        args.extend(["-o", "out"]);
        if force {
            args.push("--force");
            fs::write(d.path("out"), b"earlier output").unwrap();
        } else {
            fs::remove_file(d.path("out")).unwrap();
        }
        let before = d.names();
        let mut child = Command::new(env!("CARGO_BIN_EXE_afterq"))
            .args(&args)
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It has staged its output and waits for input.
        for _ in 0..1000 {
            if d.names() != before {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(d.names(), before, "nothing was staged");
        let out = ok(dir, &["leftovers", "--delete", "out"]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.starts_with("Deleted 1 of"), "{stdout}");

        let mut input = child.stdin.take().unwrap();
        // It may have failed already, and closed the pipe.
        let _ = input.write_all(b"new contents");
        drop(input);
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(1), "force: {force}");
        assert_eq!(d.names(), before, "force: {force}");
        if force {
            assert_eq!(fs::read(d.path("out")).unwrap(), b"earlier output");
        }
    }
}

/// Issue #28: many leftover files give a few warnings and a count, but a possible earlier
/// secret key is always named.
#[test]
fn many_leftovers_give_few_warnings() {
    let d = Dir::new("many");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    let names = |dest: &str| -> Vec<String> {
        (0..6).map(|n| format!(".{dest}.afterq-{n:016x}")).collect()
    };
    let old = [
        ".out.afterq-old-00000000000000aa",
        ".out.afterq-old-00000000000000bb",
    ];
    for name in names("out").iter().chain(&names("k.key")) {
        fs::write(d.path(name), b"x").unwrap();
    }
    for name in old {
        fs::write(d.path(name), b"x").unwrap();
    }
    let warnings = |args: &[&str]| {
        let out = afterq(dir, args, None);
        String::from_utf8(out.stderr).unwrap()
    };
    let seal = |out| {
        warnings(&[
            "seal",
            "-r",
            "k.key.pub",
            "--allow-experimental",
            "-o",
            out,
            "msg",
        ])
    };
    let stderr = seal("out");
    let staged = names("out");
    for name in staged[..3].iter().map(String::as_str).chain(old) {
        assert!(stderr.contains(name), "{name}: {stderr}");
    }
    for name in &staged[3..] {
        assert!(!stderr.contains(name.as_str()), "{name}: {stderr}");
    }
    assert!(stderr.contains("3 more hidden files"), "{stderr}");
    assert!(stderr.contains("`afterq leftovers out`"), "{stderr}");
    // The list itself is complete.
    let out = ok(dir, &["leftovers", "out"]);
    let report = String::from_utf8(out.stdout).unwrap();
    for name in &staged {
        assert!(report.contains(name.as_str()), "{name}: {report}");
    }
    // Next to a key file, each may be a key that 0.1.0 kept aside: all are named.
    for stderr in [warnings(&["keygen", "-o", "k.key"]), seal("k.key")] {
        for name in names("k.key") {
            assert!(stderr.contains(&name), "{name}: {stderr}");
        }
        assert!(!stderr.contains("more hidden files"), "{stderr}");
    }
}

/// Issue #28: a `keygen --force` killed after it published the new secret key and before the
/// new public key leaves FILE and FILE.pub from different pairs. `inspect` says so from
/// either half, and so does the next `keygen`.
#[test]
fn a_mismatched_key_pair_is_reported() {
    let d = Dir::new("mismatch");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    ok(dir, &["keygen", "-o", "new.key"]);
    let fingerprint = |file: &str| {
        let out = ok(dir, &["inspect", file]);
        let text = String::from_utf8(out.stdout).unwrap();
        let line = text.lines().find(|l| l.contains("fingerprint:")).unwrap();
        line.split_whitespace().last().unwrap().to_owned()
    };
    let inspect = |file: &str| {
        let out = ok(dir, &["inspect", file]);
        (
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };

    // A pair that belongs together, from both halves.
    for (file, other) in [("k.key", "k.key.pub"), ("k.key.pub", "k.key")] {
        let (stdout, stderr) = inspect(file);
        assert!(stdout.contains(&format!("matches {other}")), "{stdout}");
        assert_eq!(stderr, "");
    }

    // The state the killed command leaves: the old key aside, the new one in its place.
    let kept = ".k.key.afterq-old-0123456789abcdef";
    fs::rename(d.path("k.key"), d.path(kept)).unwrap();
    fs::rename(d.path("new.key"), d.path("k.key")).unwrap();
    let (old, new) = (fingerprint("k.key.pub"), fingerprint("k.key"));
    assert_ne!(old, new);
    assert_eq!(fingerprint(kept), old);
    let check = |stderr: &str| {
        for needle in [
            "k.key.pub is not the public key of k.key,",
            "afterq leftovers k.key",
            &old,
            &new,
        ] {
            assert!(stderr.contains(needle), "{needle}: {stderr}");
        }
    };
    for (file, other) in [("k.key", "k.key.pub"), ("k.key.pub", "k.key")] {
        let (stdout, stderr) = inspect(file);
        let line = format!("does NOT match {other}");
        assert!(stdout.contains(&line), "{stdout}");
        check(&stderr);
    }
    let out = afterq(dir, &["keygen", "-o", "k.key"], None);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    check(&stderr);
    assert!(stderr.contains("keep every secret key"), "{stderr}");
    // The pointer in the warning leads to the key that is still needed.
    let out = ok(dir, &["leftovers", "k.key"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains(kept));

    // A new pair replaces both halves, and the key kept aside is still there. The secret key
    // that was installed is deleted, so the warning says that instead of to keep every key.
    let out = ok(dir, &["keygen", "--force", "-o", "k.key"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    check(&stderr);
    assert!(
        stderr.contains("deletes the secret key that was in k.key."),
        "{stderr}"
    );
    assert!(!stderr.contains("keep every secret key"), "{stderr}");
    let (stdout, stderr) = inspect("k.key");
    assert!(stdout.contains("matches k.key.pub"), "{stdout}");
    assert_eq!(stderr, "");
    assert_eq!(fingerprint(kept), old);
}

/// Issue #28: a pair is compared only when there are two halves, and a comparison that
/// fails is not taken for a match or a mismatch.
#[test]
fn half_a_key_pair_is_not_a_mismatch() {
    let d = Dir::new("half");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    let armored = fs::read(d.path("k.key.pub")).unwrap();
    let pair_line = |args: &[&str], stdin: Option<&[u8]>| {
        let out = afterq(dir, args, stdin);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert_eq!(stderr, "");
        let text = String::from_utf8(out.stdout).unwrap();
        text.lines()
            .find(|l| l.contains("key pair:"))
            .map(str::to_owned)
    };
    // Through standard input there is no name to find the other half by.
    assert_eq!(pair_line(&["inspect"], Some(&armored)), None);
    // Public keys from other people: without a secret key, or not named FILE.pub.
    fs::write(d.path("bob.pub"), &armored).unwrap();
    fs::write(d.path("carol"), &armored).unwrap();
    assert_eq!(pair_line(&["inspect", "bob.pub"], None), None);
    assert_eq!(pair_line(&["inspect", "carol"], None), None);

    // The secret half is there, but is no key, or too large for one. The public key is still
    // described.
    for (contents, why) in [
        (b"not a key".to_vec(), "not checked (bob: "),
        (vec![b'A'; (4 << 20) + 1], "too large for a key file"),
    ] {
        fs::write(d.path("bob"), contents).unwrap();
        let out = ok(dir, &["inspect", "bob.pub"]);
        assert!(out.stderr.is_empty());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("fingerprint:"), "{text}");
        assert!(text.contains("not checked (bob: "), "{text}");
        assert!(text.contains(why), "{text}");
    }

    // The public half is there, but is no key, or no file.
    fs::write(d.path("k.key.pub"), b"").unwrap();
    let line = pair_line(&["inspect", "k.key"], None).unwrap();
    assert!(line.contains("not checked (k.key.pub: "), "{line}");
    fails(
        dir,
        &["keygen", "-o", "k.key"],
        1,
        "could not check whether k.key and k.key.pub belong together",
    );
    fs::remove_file(d.path("k.key.pub")).unwrap();
    assert_eq!(pair_line(&["inspect", "k.key"], None), None);
    fs::create_dir(d.path("k.key.pub")).unwrap();
    let line = pair_line(&["inspect", "k.key"], None).unwrap();
    assert!(line.contains("k.key.pub is not a regular file"), "{line}");
}

/// PR #29 review: a directory that cannot be listed is reported, so that no warning is not
/// mistaken for no leftover files, and the command still runs.
#[cfg(unix)]
#[test]
fn an_unlisted_directory_is_reported_and_not_fatal() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dir::new("unlisted");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    fs::write(d.path("msg"), b"hello").unwrap();
    let sub = d.path("sub");
    fs::create_dir(&sub).unwrap();
    // Files can be made in it, but its names cannot be read.
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o300)).unwrap();
    let listable = fs::read_dir(&sub).is_ok(); // as root, for example
    let out = (!listable).then(|| {
        afterq(
            dir,
            &[
                "seal",
                "-r",
                "k.key.pub",
                "--allow-experimental",
                "-o",
                "sub/s.pqe",
                "msg",
            ],
            None,
        )
    });
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
    let Some(out) = out else {
        return;
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("could not check"), "{stderr}");
    ok(dir, &["open", "-k", "k.key", "-o", "msg.out", "sub/s.pqe"]);
    assert_eq!(fs::read(d.path("msg.out")).unwrap(), b"hello");
}

/// `before` and `after` around something that is not valid Unicode. `which` (0 or 1) chooses
/// between two, which look the same when they are printed.
#[cfg(any(unix, windows))]
fn not_unicode(before: &str, which: u8, after: &str) -> OsString {
    #[cfg(unix)]
    let middle = <OsString as std::os::unix::ffi::OsStringExt>::from_vec(vec![0xfe + which]);
    // A surrogate without its other half.
    #[cfg(windows)]
    let middle =
        <OsString as std::os::windows::ffi::OsStringExt>::from_wide(&[0xd800 + u16::from(which)]);
    let mut s = OsString::from(before);
    s.push(middle);
    s.push(after);
    s
}

/// Issue #70: an argument that is not valid Unicode made every command panic. This holds on every
/// file system: none of these files exists.
#[cfg(any(unix, windows))]
#[test]
fn arguments_that_are_not_unicode_do_not_panic() {
    let d = Dir::new("not-unicode-args");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    let odd = not_unicode("x", 1, "");
    let s = OsStr::new;
    let (key, public) = (s("k.key"), s("k.key.pub"));

    // Text: a usage error.
    let usage: [&[&OsStr]; 7] = [
        &[&odd],
        &[s("inspect"), &not_unicode("--x", 1, "")],
        &[s("keygen"), s("--kem"), &odd],
        &[s("seal"), &not_unicode("--suite=", 1, "")],
        &[s("seal"), s("-r"), public, s("-c"), &odd],
        &[s("open"), s("-k"), key, s("--context-hex"), &odd],
        &[s("open"), s("-k"), key, s("--require-suite"), &odd],
    ];
    for args in usage {
        fails(dir, args, 2, "Run `afterq --help` for usage.");
    }
    // Files: looked for, and not found.
    let files: [&[&OsStr]; 5] = [
        &[s("inspect"), &odd],
        &[s("inspect"), s("--"), &not_unicode("-", 1, "")],
        &[s("seal"), s("-r"), &odd],
        &[s("open"), s("-k"), &odd],
        &[s("open"), &not_unicode("--key=", 1, "")],
    ];
    for args in files {
        fails(dir, args, 1, "os error");
    }
    assert_eq!(d.names(), ["k.key", "k.key.pub"]);
}

/// What a command printed, which must show `name` without loss (issue #80).
#[cfg(any(unix, windows))]
fn says(out: &Output, name: &OsStr) -> String {
    let text = [&out.stdout[..], &out.stderr[..]].concat();
    let text = String::from_utf8(text).unwrap();
    assert!(!text.contains('\u{fffd}'), "{text}");
    assert!(text.contains(&format!("{name:?}")), "{name:?}: {text}");
    text
}

/// Issue #80: messages about two files whose names are not valid Unicode differ. This holds on
/// every file system: neither file exists.
#[cfg(any(unix, windows))]
#[test]
fn messages_tell_names_that_are_not_unicode_apart() {
    let d = Dir::new("not-unicode-messages");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "k.key"]);
    let s = OsStr::new;
    let names = [0, 1].map(|which| not_unicode("alice-", which, ".key"));
    let commands: [&[&OsStr]; 5] = [
        &[s("inspect")],
        &[s("leftovers")],
        &[s("leftovers"), s("--delete")],
        &[s("open"), s("-k")],
        &[
            s("seal"),
            s("--allow-experimental"),
            s("-r"),
            s("k.key.pub"),
        ],
    ];
    for command in commands {
        let [a, b] = names
            .each_ref()
            .map(|name| says(&afterq(dir, &[command, &[name]].concat(), None), name));
        assert_ne!(a, b);
    }
}

/// Issue #70: every command works on files whose names are not valid Unicode, and only on those
/// files, not on ones whose names look the same when they are printed.
#[cfg(any(unix, windows))]
#[test]
fn files_whose_names_are_not_unicode() {
    let d = Dir::new("not-unicode-files");
    let dir = &d.0;
    let listed = || {
        let mut names: Vec<OsString> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    // Some file systems refuse such names (APFS) or change them (HFS+).
    let probe = not_unicode("probe", 0, "");
    let written = fs::write(dir.join(&probe), b"");
    let stored = written.is_ok() && listed() == [probe.clone()];
    let expected_here = cfg!(any(target_os = "linux", windows));
    assert!(stored || !expected_here, "not tested: {written:?}");
    if !stored {
        return;
    }
    fs::remove_file(dir.join(&probe)).unwrap();

    let s = OsStr::new;
    let read = |name: &OsStr| fs::read(dir.join(name)).unwrap();
    let mut expected = Vec::new();
    // A dash comes first in some, so that only `--` or the option before it makes it a name.
    for (which, message) in [(0, b"first message "), (1, b"second message")] {
        let key = not_unicode("-k", which, ".key");
        let public = not_unicode("-k", which, ".key.pub");
        let plain = not_unicode("-m", which, ".txt");
        let sealed = not_unicode("m", which, ".pqe");
        let opened = not_unicode("o", which, "");
        let inline = |option: &str, rest: &str| not_unicode(option, which, rest);
        fs::write(dir.join(&plain), message).unwrap();

        let made = ok(dir, &[s("keygen"), &inline("--output=-k", ".key")]);
        says(&made, &key);
        says(&made, &public);
        let seal = [
            s("seal"),
            s("--allow-experimental"),
            s("-r"),
            &public,
            &inline("--output=m", ".pqe"),
            s("--"),
            &plain,
        ];
        ok(dir, &seal);
        ok(dir, &[s("open"), s("-k"), &key, s("-o"), &opened, &sealed]);
        assert_eq!(read(&opened), message);
        let open = [s("open"), &inline("--key=-k", ".key"), &sealed];
        assert_eq!(ok(dir, &open).stdout, message);

        // The file itself is recognized: nothing is replaced without --force, nor the input with.
        fails(dir, &seal, 1, "exists; pass --force");
        fails(
            dir,
            &[
                s("open"),
                s("--force"),
                s("-k"),
                &key,
                s("-o"),
                &sealed,
                &sealed,
            ],
            1,
            "is the input file",
        );
        let inspected = says(&ok(dir, &[s("inspect"), s("--"), &key]), &public);
        assert!(inspected.contains("key pair:    matches"), "{inspected}");
        expected.extend([key, public, plain, sealed, opened]);
    }
    expected.sort();
    assert_eq!(listed(), expected);
    let keys = [0, 1].map(|which| read(&not_unicode("-k", which, ".key")));
    assert_ne!(keys[0], keys[1]);

    // `leftovers` finds and deletes only the files of the name it is given.
    let hidden = [0, 1].map(|which| not_unicode(".m", which, ".pqe.afterq-0123456789abcdef"));
    for name in &hidden {
        fs::write(dir.join(name), b"unfinished").unwrap();
    }
    let file = not_unicode("m", 1, ".pqe");
    let listed = says(&ok(dir, &[s("leftovers"), &file]), &hidden[1]);
    assert!(listed.contains(": 1. This goes by"), "{listed}");
    let deleted = ok(dir, &[s("leftovers"), s("--delete"), &file]);
    says(&deleted, &hidden[1]);
    assert!(dir.join(&hidden[0]).exists());
    assert!(!dir.join(&hidden[1]).exists());

    // The messages that ask the user to find a file by its name show it exactly (issue #80).
    let [key, other] = [0, 1].map(|which| not_unicode("-k", which, ".key"));
    let kept = not_unicode(".-k", 0, ".key.afterq-old-0123456789abcdef");
    fs::write(dir.join(&kept), b"an earlier key").unwrap();
    let listed = says(&ok(dir, &[s("leftovers"), s("--"), &key]), &kept);
    assert!(listed.contains("earlier secret key"), "{listed}");
    let public = not_unicode("-k", 0, ".key.pub");
    fs::copy(
        dir.join(not_unicode("-k", 1, ".key.pub")),
        dir.join(&public),
    )
    .unwrap();
    let out = ok(dir, &[s("inspect"), s("--"), &key]);
    let warning = says(&out, &public);
    assert!(warning.contains("is not the public key of"), "{warning}");
    assert!(!warning.contains(&format!("{other:?}")), "{warning}");
    let seal = [s("seal"), s("-r"), &key];
    let advice = says(&afterq(dir, &seal, None), &public);
    assert!(advice.contains("give the public key"), "{advice}");
}
