//! Tests of the release metadata transformations, on a fixture that has the layout of the
//! repository at 0.1.0 (trimmed), and of the checks on their output.

use super::*;

const REPO: &str = "https://github.com/samkerrcode/afterq";

const MANIFEST_0_1_0: &str = r#"[workspace]
resolver = "3"
members = ["crates/*", "examples", "xtask"]

[workspace.package]
# Released together at one version.
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
license = "MIT OR Apache-2.0"
repository = "https://github.com/samkerrcode/afterq"

[workspace.dependencies]
afterq-core = { path = "crates/afterq-core", version = "=0.1.0", default-features = false }
afterq-backend-rustcrypto = { path = "crates/afterq-backend-rustcrypto", version = "=0.1.0", default-features = false }
afterq = { path = "crates/afterq", version = "=0.1.0" }

# Exact pins; x-wing happens to be at the next patch version.
ml-kem = { version = "=0.3.7", default-features = false, features = ["zeroize", "hazmat"] }
x-wing = { version = "=0.1.1", default-features = false, features = ["zeroize", "hazmat"] }
zeroize = { version = "=1.9.2", default-features = false }

[profile.dev.package."*"]
opt-level = 2
"#;

const MANIFEST_0_1_1: &str = r#"[workspace]
resolver = "3"
members = ["crates/*", "examples", "xtask"]

[workspace.package]
# Released together at one version.
version = "0.1.1"
edition = "2024"
rust-version = "1.88"
license = "MIT OR Apache-2.0"
repository = "https://github.com/samkerrcode/afterq"

[workspace.dependencies]
afterq-core = { path = "crates/afterq-core", version = "=0.1.1", default-features = false }
afterq-backend-rustcrypto = { path = "crates/afterq-backend-rustcrypto", version = "=0.1.1", default-features = false }
afterq = { path = "crates/afterq", version = "=0.1.1" }

# Exact pins; x-wing happens to be at the next patch version.
ml-kem = { version = "=0.3.7", default-features = false, features = ["zeroize", "hazmat"] }
x-wing = { version = "=0.1.1", default-features = false, features = ["zeroize", "hazmat"] }
zeroize = { version = "=1.9.2", default-features = false }

[profile.dev.package."*"]
opt-level = 2
"#;

const CHANGELOG_0_1_0: &str = "# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

### Added

- `afterq open -o` warns about leftover hidden files
  ([#13](https://github.com/samkerrcode/afterq/issues/13)).

### Changed

- The `afterq` feature `test-support` now does nothing; it will be removed in 0.2.0.


## [0.1.0] - 2026-12-12

The first release on crates.io. Breaking API changes come only in minor releases, under
**Breaking**.

### Added

- Release metadata.

- **Breaking:** `seal` takes a `&SealPolicy` (a change made before 0.1.0).

[Unreleased]: https://github.com/samkerrcode/afterq/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/samkerrcode/afterq/releases/tag/v0.1.0
";

const CHANGELOG_0_1_1: &str = "# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

## [0.1.1] - 2026-12-20

### Added

- `afterq open -o` warns about leftover hidden files
  ([#13](https://github.com/samkerrcode/afterq/issues/13)).

### Changed

- The `afterq` feature `test-support` now does nothing; it will be removed in 0.2.0.

## [0.1.0] - 2026-12-12

The first release on crates.io. Breaking API changes come only in minor releases, under
**Breaking**.

### Added

- Release metadata.

- **Breaking:** `seal` takes a `&SealPolicy` (a change made before 0.1.0).

[Unreleased]: https://github.com/samkerrcode/afterq/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/samkerrcode/afterq/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/samkerrcode/afterq/releases/tag/v0.1.0
";

const README_0_1_0: &str = "# AfterQ

```sh
curl -fsSL https://github.com/samkerrcode/afterq/archive/refs/tags/v0.1.0.tar.gz | tar xz
cd afterq-0.1.0
demos/tamper.sh
```

| **MVP** | ✅ Done (0.1.0) | **`afterq` 0.1 on crates.io** |
";

const README_0_1_1: &str = "# AfterQ

```sh
curl -fsSL https://github.com/samkerrcode/afterq/archive/refs/tags/v0.1.1.tar.gz | tar xz
cd afterq-0.1.1
demos/tamper.sh
```

| **MVP** | ✅ Done (0.1.0) | **`afterq` 0.1 on crates.io** |
";

fn v(text: &str) -> Version {
    Version::parse(text).unwrap()
}

fn d(text: &str) -> Date {
    Date::parse(text).unwrap()
}

/// `prepare`'s plan for `target` on the given files, as (manifest, changelog, readme).
fn prepared(
    manifest: &str,
    changelog: &str,
    readme: &str,
    target: &str,
) -> Result<(String, String, String), String> {
    match plan(manifest, changelog, readme, v(target), d("2026-12-20"))? {
        Plan::Write {
            manifest,
            changelog,
            readme,
            ..
        } => Ok((manifest, changelog, readme)),
        Plan::AlreadyPrepared => Err("already prepared".into()),
    }
}

fn prepare_fixture(target: &str) -> Result<(String, String, String), String> {
    prepared(MANIFEST_0_1_0, CHANGELOG_0_1_0, README_0_1_0, target)
}

fn changelog_problems(text: &str, target: &str) -> Vec<String> {
    check_changelog(&Changelog::parse(text).unwrap(), REPO, v(target))
}

#[test]
fn patch_release_from_the_0_1_0_layout() {
    let (manifest, changelog, readme) = prepare_fixture("0.1.1").unwrap();
    assert_eq!(manifest, MANIFEST_0_1_1);
    assert_eq!(changelog, CHANGELOG_0_1_1);
    assert_eq!(readme, README_0_1_1);
    // The result passes the checks `release check` makes on these files.
    assert_eq!(
        changelog_problems(&changelog, "0.1.1"),
        Vec::<String>::new()
    );
    assert_eq!(
        check_readme(&readme, REPO, v("0.1.1")),
        Vec::<String>::new()
    );
    assert_eq!(Manifest::parse(&manifest).unwrap().version, v("0.1.1"));
}

#[test]
fn historical_versions_and_entries_are_kept() {
    let (manifest, changelog, readme) = prepare_fixture("0.1.1").unwrap();
    assert!(manifest.contains(r#"x-wing = { version = "=0.1.1""#));
    assert!(readme.contains("✅ Done (0.1.0)"));
    let old_section = &CHANGELOG_0_1_0[CHANGELOG_0_1_0.find("## [0.1.0]").unwrap()..];
    assert!(changelog.contains(&old_section[..old_section.find("[Unreleased]:").unwrap()]));
    assert!(
        changelog.ends_with("[0.1.0]: https://github.com/samkerrcode/afterq/releases/tag/v0.1.0\n")
    );
}

#[test]
fn minor_release_may_declare_breaking_changes() {
    let changelog = CHANGELOG_0_1_0.replace(
        "- The `afterq` feature",
        "- **Breaking:** the `afterq` feature",
    );
    let (manifest, changelog, readme) =
        prepared(MANIFEST_0_1_0, &changelog, README_0_1_0, "0.2.0").unwrap();
    assert!(manifest.contains("version = \"0.2.0\""));
    assert_eq!(manifest.matches("version = \"=0.2.0\"").count(), 3);
    assert!(changelog.contains("\n## [Unreleased]\n\n## [0.2.0] - 2026-12-20\n\n### Added\n"));
    assert!(
        changelog
            .contains("[0.2.0]: https://github.com/samkerrcode/afterq/compare/v0.1.0...v0.2.0\n")
    );
    assert!(readme.contains("/v0.2.0.tar.gz") && readme.contains("cd afterq-0.2.0"));
    assert_eq!(
        changelog_problems(&changelog, "0.2.0"),
        Vec::<String>::new()
    );
    // The same CHANGELOG as a patch release is refused by the check too.
    let as_patch = changelog
        .replace("[0.2.0]", "[0.1.1]")
        .replace("v0.2.0", "v0.1.1");
    let problems = changelog_problems(&as_patch, "0.1.1");
    assert!(
        problems.iter().any(|p| p.contains("**Breaking:**")),
        "{problems:?}"
    );
}

#[test]
fn patch_release_with_a_declared_breaking_change_is_refused() {
    for bullet in [
        "- **Breaking:** the",
        "* **Breaking:** the",
        "  - **Breaking:** the",
    ] {
        let changelog = CHANGELOG_0_1_0.replace("- The `afterq` feature", bullet);
        let error = prepared(MANIFEST_0_1_0, &changelog, README_0_1_0, "0.1.1").unwrap_err();
        assert!(error.contains("must be a minor one (0.2.0)"), "{error}");
    }
    // Mentioning **Breaking** in prose, or a Breaking bullet in an older release, is not a
    // declaration for this one.
    let changelog = CHANGELOG_0_1_0.replace("now does nothing", "is not **Breaking**");
    assert!(prepared(MANIFEST_0_1_0, &changelog, README_0_1_0, "0.1.1").is_ok());
}

#[test]
fn only_the_next_patch_minor_or_major_version_is_accepted() {
    for target in ["0.1.0", "0.0.9", "0.1.2", "0.1.10", "0.2.1", "2.0.0"] {
        let error = prepare_fixture(target).unwrap_err();
        assert!(
            error.contains("expected 0.1.1 (patch), 0.2.0 (minor) or 1.0.0 (major)"),
            "{target}: {error}"
        );
    }
    assert!(prepare_fixture("1.0.0").is_ok());
}

#[test]
fn preparing_again_changes_nothing() {
    let (manifest, changelog, readme) = prepare_fixture("0.1.1").unwrap();
    assert!(matches!(
        plan(&manifest, &changelog, &readme, v("0.1.1"), d("2026-12-21")),
        Ok(Plan::AlreadyPrepared)
    ));
    // The next release needs notes of its own: no empty or duplicate section.
    let error = prepared(&manifest, &changelog, &readme, "0.1.2").unwrap_err();
    assert!(error.contains("[Unreleased] has no notes"), "{error}");
}

#[test]
fn bad_input_is_refused_before_anything_is_written() {
    // `plan` is pure and computes every output before `prepare` writes; each of these must
    // fail in it.
    let cases: Vec<(&str, String, String, String)> = vec![
        (
            "partly prepared",
            MANIFEST_0_1_1.into(),
            CHANGELOG_0_1_0.into(),
            README_0_1_0.into(),
        ),
        (
            "pin out of step",
            MANIFEST_0_1_0.replacen("\"=0.1.0\"", "\"=0.0.9\"", 1),
            CHANGELOG_0_1_0.into(),
            README_0_1_0.into(),
        ),
        (
            "pin missing",
            MANIFEST_0_1_0.replace(", version = \"=0.1.0\" }", " }"),
            CHANGELOG_0_1_0.into(),
            README_0_1_0.into(),
        ),
        (
            "unpublished path dependency",
            MANIFEST_0_1_0.replace("afterq = { path", "afterq-kat = { path"),
            CHANGELOG_0_1_0.into(),
            README_0_1_0.into(),
        ),
        (
            "no notes",
            MANIFEST_0_1_0.into(),
            // Subheadings alone are no notes.
            CHANGELOG_0_1_0.replace(
                &CHANGELOG_0_1_0[CHANGELOG_0_1_0.find("### Added").unwrap()
                    ..CHANGELOG_0_1_0.find("## [0.1.0]").unwrap()],
                "### Added\n\n### Fixed\n\n",
            ),
            README_0_1_0.into(),
        ),
        (
            "unexpected heading",
            MANIFEST_0_1_0.into(),
            CHANGELOG_0_1_0.replace("## [0.1.0] - 2026-12-12", "## 0.1.0 (2026-12-12)"),
            README_0_1_0.into(),
        ),
        (
            "invalid date",
            MANIFEST_0_1_0.into(),
            CHANGELOG_0_1_0.replace("2026-12-12", "2026-02-30"),
            README_0_1_0.into(),
        ),
        (
            "sections out of order",
            MANIFEST_0_1_0.into(),
            CHANGELOG_0_1_0.replace(
                "## [0.1.0] - 2026-12-12",
                "## [0.0.1] - 2026-12-01\n\n## [0.1.0] - 2026-12-12",
            ),
            README_0_1_0.into(),
        ),
        (
            "unexpected Unreleased link",
            MANIFEST_0_1_0.into(),
            CHANGELOG_0_1_0.replace("compare/v0.1.0...HEAD", "compare/v0.0.9...HEAD"),
            README_0_1_0.into(),
        ),
        (
            "no links",
            MANIFEST_0_1_0.into(),
            CHANGELOG_0_1_0[..CHANGELOG_0_1_0.find("[Unreleased]:").unwrap()].into(),
            README_0_1_0.into(),
        ),
        (
            "CRLF",
            MANIFEST_0_1_0.into(),
            CHANGELOG_0_1_0.replace('\n', "\r\n"),
            README_0_1_0.into(),
        ),
        (
            "README demo moved",
            MANIFEST_0_1_0.into(),
            CHANGELOG_0_1_0.into(),
            README_0_1_0.replace("cd afterq-0.1.0\n", ""),
        ),
        (
            "README demo not the last release",
            MANIFEST_0_1_0.into(),
            CHANGELOG_0_1_0.into(),
            README_0_1_0.replace("v0.1.0.tar.gz", "v0.0.9.tar.gz"),
        ),
    ];
    for (case, manifest, changelog, readme) in cases {
        let result = plan(&manifest, &changelog, &readme, v("0.1.1"), d("2026-12-20"));
        assert!(result.is_err(), "{case}: accepted");
    }
    let early = plan(
        MANIFEST_0_1_0,
        CHANGELOG_0_1_0,
        README_0_1_0,
        v("0.1.1"),
        d("2026-12-11"),
    );
    assert!(early.unwrap_err().contains("before the 0.1.0 release"));
}

#[test]
fn the_check_finds_each_changelog_problem() {
    let cases = [
        (
            "not prepared",
            CHANGELOG_0_1_0.to_owned(),
            "the newest section is [0.1.0]",
        ),
        (
            "notes left in Unreleased",
            CHANGELOG_0_1_1.replace("## [Unreleased]\n", "## [Unreleased]\n\n- Late fix.\n"),
            "would ship in 0.1.1",
        ),
        (
            "empty section",
            CHANGELOG_0_1_1.replace(
                &CHANGELOG_0_1_1[CHANGELOG_0_1_1.find("### Added").unwrap()
                    ..CHANGELOG_0_1_1.find("## [0.1.0]").unwrap()],
                "",
            ),
            "[0.1.1] has no notes",
        ),
        (
            "dated before the previous release",
            CHANGELOG_0_1_1.replace("2026-12-20", "2026-12-01"),
            "before [0.1.0]",
        ),
        (
            "stale Unreleased link",
            CHANGELOG_0_1_1.replace("v0.1.1...HEAD", "v0.1.0...HEAD"),
            "[Unreleased]: https://github.com/samkerrcode/afterq/compare/v0.1.1...HEAD",
        ),
        (
            "no comparison link",
            CHANGELOG_0_1_1.replace(
                "[0.1.1]: https://github.com/samkerrcode/afterq/compare/v0.1.0...v0.1.1\n",
                "",
            ),
            "[0.1.1]: https://github.com/samkerrcode/afterq/compare/v0.1.0...v0.1.1",
        ),
        (
            "skipped version",
            CHANGELOG_0_1_1
                .replace("[0.1.1]", "[0.1.3]")
                .replace("v0.1.1", "v0.1.3"),
            "not the next patch",
        ),
    ];
    for (case, text, expected) in cases {
        let target = if case == "skipped version" {
            "0.1.3"
        } else {
            "0.1.1"
        };
        let problems = changelog_problems(&text, target);
        assert!(
            problems.iter().any(|p| p.contains(expected)),
            "{case}: {problems:?}"
        );
    }
}

#[test]
fn duplicate_sections_and_links_are_refused() {
    let duplicate = CHANGELOG_0_1_1.replace(
        "## [0.1.0] - 2026-12-12",
        "## [0.1.1] - 2026-12-20\n\n- Again.\n\n## [0.1.0] - 2026-12-12",
    );
    assert!(
        Changelog::parse(&duplicate)
            .unwrap_err()
            .contains("each version once")
    );
    let link = CHANGELOG_0_1_1.replace("[0.1.0]: ", "[0.1.1]: https://example.invalid\n[0.1.0]: ");
    assert!(
        Changelog::parse(&link)
            .unwrap_err()
            .contains("defined twice")
    );
    let unreleased = CHANGELOG_0_1_1.replace("## [0.1.0]", "## [Unreleased]\n\n## [0.1.0]");
    assert!(Changelog::parse(&unreleased).is_err());
}

#[test]
fn readme_check() {
    assert!(check_readme(README_0_1_0, REPO, v("0.1.1"))[0].contains("names 0.1.0"));
    let mixed = README_0_1_1.replace("cd afterq-0.1.1", "cd afterq-0.1.0");
    assert!(check_readme(&mixed, REPO, v("0.1.1"))[0].contains("afterq-0.1.0"));
    let twice = format!("{README_0_1_1}\n{README_0_1_1}");
    assert!(check_readme(&twice, REPO, v("0.1.1"))[0].contains("found 2"));
}

const LOCK_HEADER: &str = "# This file is automatically @generated by Cargo.\n\
     # It is not intended for manual editing.\nversion = 4";

fn lock(core: &str, cli: &str, zeroize: &str) -> String {
    format!(
        "{LOCK_HEADER}\n\n[[package]]\nname = \"afterq-cli\"\nversion = \"{cli}\"\n\
         dependencies = [\n \"afterq-core\",\n]\n\n[[package]]\nname = \"afterq-core\"\n\
         version = \"{core}\"\ndependencies = [\n \"zeroize\",\n]\n\n[[package]]\n\
         name = \"zeroize\"\nversion = \"{zeroize}\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
         checksum = \"b97154e67e32c85465826e8bcc1c59429aaaf107c1e4a9e53c8d8ccd5eff88d0\"\n"
    )
}

#[test]
fn lock_refresh_changes_only_workspace_versions() {
    let before = lock("0.1.0", "0.1.0", "1.9.2");
    assert_eq!(
        verify_lock_refresh(&before, &lock("0.1.1", "0.1.1", "1.9.2"), v("0.1.1")),
        Ok(())
    );
    let upgraded = verify_lock_refresh(&before, &lock("0.1.1", "0.1.1", "1.9.3"), v("0.1.1"));
    assert!(upgraded.unwrap_err().contains("zeroize 1.9.3"));
    let stale = verify_lock_refresh(&before, &lock("0.1.1", "0.1.0", "1.9.2"), v("0.1.1"));
    assert!(stale.unwrap_err().contains("afterq-cli is at 0.1.0"));

    let members = ["afterq-cli".to_owned(), "afterq-core".to_owned()];
    let current = lock("0.1.1", "0.1.1", "1.9.2");
    assert!(check_lock(&current, Some(&members), v("0.1.1")).is_empty());
    assert!(!check_lock(&current, Some(&members[..1]), v("0.1.1")).is_empty());
    assert!(!check_lock(&before, Some(&members), v("0.1.1")).is_empty());
}

#[test]
fn versions() {
    assert!(v("0.1.0") < v("0.1.1") && v("0.1.9") < v("0.1.10") && v("0.9.0") < v("1.0.0"));
    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.02.3",
        "1.2.3-rc.1",
        "1.2.3+b",
        "v1.2.3",
        "1..3",
        " 1.2.3",
    ] {
        assert!(Version::parse(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        v("0.1.0").successors(),
        [v("0.1.1"), v("0.2.0"), v("1.0.0")]
    );
    assert!(!v("0.1.0").allows_breaking(v("0.1.1")));
    assert!(v("0.1.3").allows_breaking(v("0.2.0")));
    assert!(v("0.0.1").allows_breaking(v("0.0.2")));
    assert!(!v("1.2.3").allows_breaking(v("1.3.0")));
    assert!(v("1.2.3").allows_breaking(v("2.0.0")));
}

#[test]
fn dates() {
    assert_eq!(Date::from_days(0), d("1970-01-01"));
    assert_eq!(Date::from_days(11_016), d("2000-02-29"));
    assert_eq!(Date::from_days(20_801), d("2026-12-14"));
    assert_eq!(Date::from_days(47_540), d("2100-02-28"));
    assert_eq!(Date::from_days(47_541), d("2100-03-01"));
    assert!(Date::today() >= d("2026-12-17"));
    for bad in [
        "2026-1-01",
        "2026-13-01",
        "2026-00-10",
        "2026-04-31",
        "2100-02-29",
        "26-12-01",
        "2026/12/01",
    ] {
        assert!(Date::parse(bad).is_err(), "{bad}");
    }
    assert!(Date::parse("2024-02-29").is_ok());
}

#[test]
fn arguments() {
    let args = |list: &[&str]| -> Vec<String> { list.iter().map(|s| (*s).to_owned()).collect() };
    for bad in [
        &[][..],
        &["prepare"],
        &["prepare", "0.1"],
        &["prepare", "0.1.1", "--date"],
        &["prepare", "0.1.1", "--date", "today"],
        &["prepare", "0.1.1", "--push"],
        &["check", "0.1.1", "--dry-run"],
        &["publish", "0.1.1"],
    ] {
        assert!(main(&args(bad)).is_err(), "{bad:?}");
    }
}

/// The repository's non-Markdown release files are in step: the root `Cargo.toml` has the
/// layout `prepare` edits, `Cargo.lock` matches its version, and the release workflow
/// publishes [`PUBLISHED`]. CHANGELOG.md and README.md are left to `prepare` and the release
/// preflight, so that `cargo test` keeps reading no Markdown other than docs/SPEC.md: CI skips
/// it for docs-only changes (.github/workflows/ci.yml, `changes`).
#[test]
fn the_repository_is_in_step() {
    let file = |name: &str| std::fs::read_to_string(root().join(name)).unwrap();
    let manifest = Manifest::parse(&file("Cargo.toml")).unwrap();
    assert_eq!(workflow_crates(&file(RELEASE_WORKFLOW)).unwrap(), PUBLISHED);
    assert_eq!(
        check_lock(&file("Cargo.lock"), None, manifest.version),
        Vec::<String>::new()
    );
}
