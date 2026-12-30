//! `cargo xtask python`: builds the Python package (`crates/afterq-py`) and checks it as an
//! installed wheel. CI runs this for one Linux wheel; `.github/workflows/python.yml` builds and
//! tests the wheels that are published.
//!
//! The build tool comes from PyPI, at the versions and hashes in `crates/afterq-py/requirements/`.
//! The wheel itself is installed offline into an environment of its own.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{capture, cargo, has_cargo_subcommand, root, run};

/// The oldest Python that the package supports (decision D7.2-Py).
const MINIMUM: (u32, u32) = (3, 11);
/// Names to look for if `AFTERQ_PYTHON` is not set.
const CANDIDATES: &[&str] = &[
    "python3",
    "python",
    "python3.15",
    "python3.14",
    "python3.13",
    "python3.12",
    "python3.11",
];

/// A Python that can build and run the package: `AFTERQ_PYTHON`, or the first on the path.
pub fn interpreter() -> Option<String> {
    let script = "import sys; print(*sys.version_info[:2])";
    let new_enough = |name: &String| {
        capture(name, &["-c", script]).is_some_and(|version| {
            let mut parts = version.split(' ').map(|part| part.parse::<u32>().ok());
            matches!((parts.next(), parts.next()), (Some(Some(a)), Some(Some(b))) if (a, b) >= MINIMUM)
        })
    };
    match std::env::var("AFTERQ_PYTHON") {
        Ok(name) => Some(name).filter(new_enough),
        Err(_) => CANDIDATES
            .iter()
            .map(|&name| name.to_owned())
            .find(new_enough),
    }
}

/// Creates an empty virtual environment and returns its Python.
fn environment(python: &str, path: &Path) -> Result<PathBuf, String> {
    run(
        &format!("new environment {}", path.display()),
        Command::new(python)
            .args(["-m", "venv", "--clear"])
            .arg(path),
    )?;
    Ok(path.join(if cfg!(windows) {
        "Scripts/python.exe"
    } else {
        "bin/python"
    }))
}

fn pip(python: &Path) -> Command {
    let mut command = Command::new(python);
    command.args(["-m", "pip", "--quiet", "--disable-pip-version-check"]);
    command.args(["install", "--only-binary=:all:"]);
    command
}

pub fn check() -> Result<(), String> {
    let python = interpreter().ok_or(format!(
        "no Python {}.{} or later: install one, or set AFTERQ_PYTHON",
        MINIMUM.0, MINIMUM.1
    ))?;
    let package = root().join("crates/afterq-py");
    let manifest = package.join("Cargo.toml");
    let work = package.join("target/xtask");
    let wheels = work.join("wheels");

    let script = |name: &str| {
        let mut command = Command::new(&python);
        command.arg(package.join("tools").join(name));
        command
    };
    run("Python package: metadata", &mut script("release_check.py"))?;
    run(
        "Python package: licenses of the crates in a wheel",
        script("third_party_licenses.py").arg("--check"),
    )?;
    run(
        "Python package: format",
        cargo()
            .args(["fmt", "--check", "--manifest-path"])
            .arg(&manifest),
    )?;
    run(
        "Python package: clippy",
        cargo()
            .args(["clippy", "--locked", "--manifest-path"])
            .arg(&manifest)
            .args(["--", "-D", "warnings"])
            // Without looking for a Python, and as an extension module, as maturin builds it.
            .env("PYO3_NO_PYTHON", "1")
            .env("PYO3_BUILD_EXTENSION_MODULE", "1"),
    )?;
    if has_cargo_subcommand("deny") {
        run(
            "Python package: dependency policy (cargo-deny)",
            cargo()
                .args(["deny", "--config", "deny.toml", "--manifest-path"])
                .arg(&manifest)
                .arg("check"),
        )?;
    } else {
        println!("\n==> Python package: dependency policy skipped: no cargo-deny");
    }

    let build = environment(&python, &work.join("build"))?;
    run(
        "Python package: install maturin and mypy",
        pip(&build)
            .arg("--require-hashes")
            .arg("-r")
            .arg(package.join("requirements/build.txt"))
            .arg("-r")
            .arg(package.join("requirements/typecheck.txt")),
    )?;
    if wheels.exists() {
        std::fs::remove_dir_all(&wheels).map_err(|e| format!("{}: {e}", wheels.display()))?;
    }
    run(
        "Python package: build a wheel",
        Command::new(&build)
            .current_dir(&package)
            .args(["-m", "maturin", "build", "--release", "--locked"])
            // For this machine only: the published Linux wheels are built in a container.
            .args(["--compatibility", "off", "--out"])
            .arg(&wheels),
    )?;
    let wheel = std::fs::read_dir(&wheels)
        .ok()
        .and_then(|mut entries| entries.next()?.ok())
        .ok_or(format!("{}: no wheel", wheels.display()))?
        .path();

    let test = environment(&python, &work.join("test"))?;
    for python in [&test, &build] {
        run(
            "Python package: install the wheel, offline",
            pip(python).arg("--no-index").arg(&wheel),
        )?;
    }
    // From this workspace, so it may be newer than the `afterq` in the wheel: they still have to
    // read each other's files. The wheel jobs in python.yml test with the released command.
    run(
        "build the afterq CLI",
        cargo().args(["build", "--quiet", "--release", "--package", "afterq-cli"]),
    )?;
    let cli = root()
        .join("target/release")
        .join(format!("afterq{}", std::env::consts::EXE_SUFFIX));
    // `-I` and another working directory keep the source tree off the import path.
    run(
        "Python package: tests",
        Command::new(&test)
            .current_dir(&work)
            .args(["-I", "-B", "-m", "unittest", "discover", "-s"])
            .arg(package.join("tests"))
            .env("AFTERQ_CLI", &cli),
    )?;
    let examples = root().join("examples/python");
    run(
        "demo examples/python/demo.ipynb",
        Command::new(&test)
            .current_dir(&work)
            .arg("-I")
            .arg(examples.join("run_notebook.py"))
            .arg(examples.join("demo.ipynb"))
            .env("AFTERQ_CLI", &cli),
    )?;
    run(
        "Python package: type hints accept and refuse what they should",
        Command::new(&build)
            .current_dir(&work)
            .args(["-I", "-m", "mypy", "--strict"])
            .arg(package.join("tests/typing_check.py")),
    )?;
    run(
        "Python package: type hints match the compiled module",
        Command::new(&build)
            .current_dir(&work)
            .args(["-I", "-m", "mypy.stubtest", "afterq"]),
    )
}
