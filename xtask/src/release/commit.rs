//! Whether a release is exactly what its commit holds
//! ([#94](https://github.com/samkerrcode/afterq/issues/94)).
//!
//! Cargo refuses to package uncommitted changes and leaves out ignored files, but only in a
//! repository it can open. This one uses Git's SHA-256 object format, which Cargo does not
//! support yet (<https://github.com/rust-lang/cargo/issues/14942>): it goes on as if there were
//! no repository, without a warning. So `release check` makes both checks itself:
//!
//! - [`uncommitted`], before packaging: nothing in the working tree differs from the commit.
//! - [`Commit::check_package`], after it: every packaged file has the commit's content. This
//!   also finds what `git status` does not show, such as an ignored file in a crate's directory.
//!
//! Both fail if git is missing or gives an error: "could not tell" is not "clean".

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// The files in a package that Cargo writes itself. `Cargo.toml` is the normalized manifest;
/// the crate's own is packaged as [`ORIGINAL_MANIFEST`] and is compared. Cargo writes the last
/// one only in a repository it can open.
const GENERATED: &[&str] = &["Cargo.toml", "Cargo.lock", ".cargo_vcs_info.json"];
const ORIGINAL_MANIFEST: &str = "Cargo.toml.orig";

/// Runs git on `repository`, whatever repository the caller's environment names.
fn git(repository: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let mut command = Command::new("git");
    command.current_dir(repository).args(args);
    for variable in repository_variables()? {
        command.env_remove(variable);
    }
    output(&mut command, args)
}

/// The variables that tie git to one repository, such as `GIT_DIR`. Git sets some of them for
/// hooks, and they take precedence over the working directory: the commands here, and the
/// commits that the tests make, would go to that repository. The list is git's own.
fn repository_variables() -> Result<&'static [String], String> {
    static VARIABLES: OnceLock<Result<Vec<String>, String>> = OnceLock::new();
    VARIABLES
        .get_or_init(|| {
            let args = ["rev-parse", "--local-env-vars"];
            let names = output(Command::new("git").args(args), &args)?;
            let names = String::from_utf8_lossy(&names);
            Ok(names.lines().map(str::to_owned).collect())
        })
        .as_deref()
        .map_err(Clone::clone)
}

fn output(command: &mut Command, args: &[&str]) -> Result<Vec<u8>, String> {
    let failed = |reason: String| format!("git {}: {reason}", args.join(" "));
    let output = command.output().map_err(|e| failed(e.to_string()))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(failed(stderr.trim().to_owned()))
    }
}

/// The NUL-separated entries of a `-z` output.
fn entries(output: &[u8]) -> impl Iterator<Item = String> + '_ {
    output
        .split(|b| *b == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8_lossy(entry).into_owned())
}

/// The files that differ from the last commit, and the untracked ones, each with its
/// `git status` code. Ignored files are not listed.
pub fn uncommitted(repository: &Path) -> Result<Vec<String>, String> {
    // Sources unpacked inside another repository would be compared with that one.
    let prefix = git(repository, &["rev-parse", "--show-prefix"])?;
    if !prefix.trim_ascii().is_empty() {
        return Err(format!(
            "{} is not the top of a git repository",
            repository.display()
        ));
    }
    let status = git(
        repository,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=all",
        ],
    )?;
    Ok(entries(&status).collect())
}

/// The commit that is checked out, and the files it holds.
pub struct Commit {
    repository: PathBuf,
    pub id: String,
    files: BTreeSet<String>,
}

impl Commit {
    pub fn head(repository: &Path) -> Result<Self, String> {
        let id = git(repository, &["rev-parse", "--verify", "HEAD^{commit}"])?;
        let id = String::from_utf8_lossy(&id).trim().to_owned();
        let files = git(
            repository,
            &["ls-tree", "-r", "-z", "--name-only", "--full-tree", &id],
        )?;
        Ok(Self {
            repository: canonical(repository)?,
            files: entries(&files).collect(),
            id,
        })
    }

    /// `file` as the commit names it: relative to the repository, with `/`.
    fn name_of(&self, file: &Path) -> Result<String, String> {
        let file = canonical(file)?;
        let relative = file
            .strip_prefix(&self.repository)
            .map_err(|_| format!("{} is outside the repository", file.display()))?;
        let parts: Vec<_> = relative.iter().map(|part| part.to_string_lossy()).collect();
        Ok(parts.join("/"))
    }

    /// Compares every file of a package, unpacked in `unpacked`, with the commit. The crate is
    /// in `manifest_dir`, and its readme may come from outside it.
    pub fn check_package(
        &self,
        name: &str,
        manifest_dir: &Path,
        readme: Option<&Path>,
        unpacked: &Path,
    ) -> Result<Vec<String>, String> {
        let crate_dir = self.name_of(manifest_dir)?;
        let mut problems = Vec::new();
        for packaged in files_in(unpacked)? {
            if GENERATED.contains(&packaged.as_str()) {
                continue;
            }
            let source = match (packaged.as_str(), readme) {
                ("README.md", Some(readme)) => self.name_of(readme)?,
                (ORIGINAL_MANIFEST, _) => format!("{crate_dir}/Cargo.toml"),
                _ => format!("{crate_dir}/{packaged}"),
            };
            if !self.files.contains(&source) {
                problems.push(format!(
                    "{name}: {packaged} is packaged, but {source} is not in the commit \
                     (`git status --ignored` shows ignored files)"
                ));
                continue;
            }
            let object = format!("{}:{source}", self.id);
            let committed = git(&self.repository, &["cat-file", "blob", &object])?;
            let path = unpacked.join(&packaged);
            let content = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if content != committed {
                problems.push(format!(
                    "{name}: the packaged {packaged} differs from {source} in the commit"
                ));
            }
        }
        Ok(problems)
    }
}

fn canonical(path: &Path) -> Result<PathBuf, String> {
    path.canonicalize()
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Every file under `dir`, relative to it, with `/`, in order. An empty directory is an error:
/// it would pass any comparison.
fn files_in(dir: &Path) -> Result<Vec<String>, String> {
    fn walk(dir: &Path, prefix: &str, files: &mut Vec<String>) -> Result<(), String> {
        let failed = |e: std::io::Error| format!("{}: {e}", dir.display());
        for entry in std::fs::read_dir(dir).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if entry.file_type().map_err(failed)?.is_dir() {
                walk(&entry.path(), &format!("{name}/"), files)?;
            } else {
                files.push(name);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(dir, "", &mut files)?;
    if files.is_empty() {
        return Err(format!("{}: no packaged files", dir.display()));
    }
    files.sort_unstable();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A repository in the SHA-256 format with one committed crate whose readme is outside it,
    /// and next to it the files of its package. Removed when dropped.
    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("afterq-xtask-commit-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let fixture = Self(dir);
            fixture.write("repo/.gitignore", "*.bak\n");
            fixture.write("repo/README.md", "readme\n");
            fixture.write("repo/crates/a/Cargo.toml", "manifest\n");
            fixture.write("repo/crates/a/src/lib.rs", "code\n");
            let repo = fixture.repo();
            for args in [
                &["init", "--quiet", "--object-format=sha256"][..],
                &["config", "core.autocrlf", "false"],
                &["add", "."],
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=none",
                    "commit",
                    "--quiet",
                    "--message=test",
                ],
            ] {
                git(&repo, args).unwrap();
            }
            fixture.write("package/Cargo.toml", "normalized\n");
            fixture.write("package/Cargo.toml.orig", "manifest\n");
            fixture.write("package/Cargo.lock", "generated\n");
            fixture.write("package/README.md", "readme\n");
            fixture.write("package/src/lib.rs", "code\n");
            fixture
        }

        fn repo(&self) -> PathBuf {
            self.0.join("repo")
        }

        fn write(&self, file: &str, text: &str) {
            let path = self.0.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn package_problems(&self) -> Vec<String> {
            let manifest_dir = self.repo().join("crates/a");
            let readme = manifest_dir.join("../../README.md");
            Commit::head(&self.repo())
                .unwrap()
                .check_package("a", &manifest_dir, Some(&readme), &self.0.join("package"))
                .unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_committed_tree_and_its_package_pass() {
        let f = Fixture::new("clean");
        assert_eq!(uncommitted(&f.repo()).unwrap(), Vec::<String>::new());
        assert_eq!(f.package_problems(), Vec::<String>::new());
        assert_eq!(Commit::head(&f.repo()).unwrap().id.len(), 64, "SHA-256");
    }

    #[test]
    fn uncommitted_and_untracked_files_are_found() {
        let f = Fixture::new("dirty");
        f.write("repo/crates/a/src/lib.rs", "changed\n");
        f.write("repo/crates/a/src/new/file.rs", "untracked\n");
        f.write("repo/staged.txt", "staged\n");
        git(&f.repo(), &["add", "staged.txt"]).unwrap();
        fs::remove_file(f.repo().join("README.md")).unwrap();
        // A setting of the user's must not hide untracked files.
        git(&f.repo(), &["config", "status.showUntrackedFiles", "no"]).unwrap();
        let mut found = uncommitted(&f.repo()).unwrap();
        found.sort_unstable();
        assert_eq!(
            found,
            [
                " D README.md",
                " M crates/a/src/lib.rs",
                "?? crates/a/src/new/file.rs",
                "A  staged.txt",
            ]
        );
    }

    #[test]
    fn packaged_files_that_are_not_the_commits_are_found() {
        let f = Fixture::new("package");
        // Ignored, so `git status` is silent; Cargo packages it all the same.
        f.write("repo/crates/a/src/keys.bak", "secret\n");
        f.write("package/src/keys.bak", "secret\n");
        assert_eq!(uncommitted(&f.repo()).unwrap(), Vec::<String>::new());
        // Hidden from `git status` by an index flag.
        let hide = ["update-index", "--skip-worktree", "crates/a/src/lib.rs"];
        git(&f.repo(), &hide).unwrap();
        f.write("repo/crates/a/src/lib.rs", "changed\n");
        f.write("package/src/lib.rs", "changed\n");
        assert_eq!(uncommitted(&f.repo()).unwrap(), Vec::<String>::new());
        f.write("package/README.md", "other\n");
        f.write("package/Cargo.toml.orig", "other\n");

        let problems = f.package_problems();
        let expected = [
            "Cargo.toml.orig differs from crates/a/Cargo.toml",
            "README.md differs from README.md",
            "src/keys.bak is packaged, but crates/a/src/keys.bak is not in the commit",
            "src/lib.rs differs from crates/a/src/lib.rs",
        ];
        assert_eq!(problems.len(), expected.len(), "{problems:#?}");
        for (problem, part) in problems.iter().zip(expected) {
            assert!(problem.contains(part), "{problem}");
        }
    }

    /// Runs another test as a git hook would, with variables that name a different repository.
    #[test]
    fn the_callers_repository_is_left_alone() {
        let f = Fixture::new("caller");
        let config = f.repo().join(".git/config");
        let before = (
            Commit::head(&f.repo()).unwrap().id,
            fs::read(&config).unwrap(),
        );
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--format=pretty", "--color=never"])
            .arg("release::commit::tests::uncommitted_and_untracked_files_are_found")
            .env("GIT_DIR", f.repo().join(".git"))
            .env("GIT_WORK_TREE", f.repo())
            .env("GIT_INDEX_FILE", f.repo().join(".git/index"))
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{stdout}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        let after = (
            Commit::head(&f.repo()).unwrap().id,
            fs::read(&config).unwrap(),
        );
        assert_eq!(before, after);
        assert_eq!(uncommitted(&f.repo()).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn what_cannot_be_checked_is_an_error() {
        let f = Fixture::new("error");
        // Below the top of a repository.
        let error = uncommitted(&f.repo().join("crates/a")).unwrap_err();
        assert!(error.contains("not the top"), "{error}");
        // A broken repository.
        fs::remove_file(f.repo().join(".git/HEAD")).unwrap();
        fs::write(f.repo().join(".git/HEAD"), "broken").unwrap();
        assert!(uncommitted(&f.repo()).is_err());
        assert!(Commit::head(&f.repo()).is_err());
        // An empty package, and none.
        fs::create_dir_all(f.0.join("empty")).unwrap();
        assert!(files_in(&f.0.join("empty")).is_err());
        assert!(files_in(&f.0.join("missing")).is_err());
    }
}
