//! End-to-end tests of the `afterq` binary: the U1, U2 and U3 behaviour the demos show.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("afterq-cli-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn afterq(dir: &Path, args: &[&str], stdin: Option<&[u8]>) -> Output {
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

fn ok(dir: &Path, args: &[&str]) -> Output {
    let out = afterq(dir, args, None);
    assert!(
        out.status.success(),
        "afterq {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn fails(dir: &Path, args: &[&str], code: i32, message: &str) {
    let out = afterq(dir, args, None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(code), "afterq {args:?}: {stderr}");
    assert!(stderr.contains(message), "afterq {args:?}: {stderr}");
}

#[test]
fn keygen_seal_open_inspect() {
    let d = Dir::new("roundtrip");
    let dir = &d.0;
    ok(dir, &["keygen", "-o", "alice.key"]);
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
