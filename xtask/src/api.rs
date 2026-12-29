//! The public API is compared with the last release (decision R4, docs/RELEASING.md ›
//! Compatibility checks in CI), with `cargo-semver-checks`.
//!
//! The tool always checks as for a patch release, and every finding fails until
//! `compat/api-findings.json` has a record for it. The tool has no machine-readable output, so
//! its text is parsed, strictly: output that doesn't add up is an error, never a pass.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use crate::json::Json;
use crate::release::{Changelog, FILE_CHANGELOG, Version, read, workspace_version};
use crate::{git, root};

/// The pinned tool version: also `SEMVER_CHECKS` in .github/workflows/ci.yml (a test compares
/// them).
pub const TOOL_VERSION: &str = "0.52.0";
const FILE_FINDINGS: &str = "compat/api-findings.json";
/// The first release after which an item only `afterq-core` exports is internal (decision R3).
const INTERNAL_AFTER: &str = "0.2.0";

/// Crate and extra arguments of each run. `--default-features` everywhere: left to itself, the
/// tool turns on nearly every feature, and `afterq` does not build with two backends.
const RUNS: &[(&str, &[&str])] = &[
    ("afterq", &["--default-features"]),
    ("afterq", &["--default-features", "--features", "std"]),
    ("afterq-core", &["--default-features"]),
];

// ---------------------------------------------------------------------------------------------
// The baseline

/// What the checked commit is compared with.
#[derive(Debug, PartialEq)]
struct Baseline {
    release: Version,
    /// The version being released, if this is its release PR or its tag. Otherwise the next
    /// version isn't known yet.
    releasing: Option<Version>,
}

/// `version` is the workspace version, `releases` those in CHANGELOG.md, newest first, and
/// `tag` the state of the tag `v{version}`: `None` if it does not exist, otherwise whether it
/// is the commit being checked. A release is never compared with itself.
fn baseline(version: Version, releases: &[Version], tag: Option<bool>) -> Result<Baseline, String> {
    if releases.first() != Some(&version) {
        return Err(format!(
            "{FILE_CHANGELOG}: the newest section is not the workspace version, {version}"
        ));
    }
    if tag == Some(false) {
        return Ok(Baseline {
            release: version,
            releasing: None,
        });
    }
    let previous = releases
        .get(1)
        .ok_or(format!("{FILE_CHANGELOG}: no release before {version}"))?;
    Ok(Baseline {
        release: *previous,
        releasing: Some(version),
    })
}

// ---------------------------------------------------------------------------------------------
// The tool's output

/// Crate, lint and item. The item is the tool's own description of it, without the line number
/// and with the path relative to the repository.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Finding {
    package: String,
    lint: String,
    item: String,
}

/// `line` with every `/…/crates/x/src/y.rs:12` shortened to `crates/x/src/y.rs`: the directories
/// differ between machines, and line numbers move with unrelated changes.
fn without_locations(line: &str) -> String {
    let shorten = |word: &str| -> String {
        let (path, comma) = match word.strip_suffix(',') {
            Some(path) => (path, ","),
            None => (word, ""),
        };
        let path = match path.rsplit_once(':') {
            Some((path, number))
                if path.contains(['/', '\\'])
                    && !number.is_empty()
                    && number.bytes().all(|b| b.is_ascii_digit()) =>
            {
                path
            }
            _ => return word.to_owned(),
        };
        let start = path.rfind("/crates/").map_or(0, |i| i + 1);
        format!("{}{comma}", &path[start..])
    };
    let words: Vec<String> = line.split_whitespace().map(shorten).collect();
    words.join(" ")
}

/// The findings in one run's output. `success` is whether the tool exited with 0.
fn parse_findings(
    package: &str,
    success: bool,
    stdout: &str,
    stderr: &str,
) -> Result<Vec<Finding>, String> {
    let unexpected = |what: &str| format!("cargo-semver-checks ({package}): {what}");
    let checking = format!("Checking {package} v");
    if !stderr.lines().any(|l| l.trim().starts_with(&checking)) {
        return Err(unexpected("the crate was not checked"));
    }
    let summary = stderr
        .lines()
        .find_map(|l| l.trim().strip_prefix("Checked ["))
        .ok_or_else(|| unexpected("no 'Checked' summary"))?;
    // `[   0.031s] 235 checks: 230 pass, 5 fail, 0 warn, 44 skip`; without findings, `fail` and
    // `warn` are left out.
    let count = |what: &str| {
        summary
            .split([',', ':'])
            .find_map(|part| part.trim().strip_suffix(what)?.trim().parse::<usize>().ok())
    };
    if count("pass").is_none() {
        return Err(unexpected("the 'Checked' summary has no counts"));
    }
    let failed = count("fail").unwrap_or(0);
    let triggered = failed + count("warn").unwrap_or(0);

    let mut lints: Vec<&str> = Vec::new();
    let mut raw: Vec<(&str, &str)> = Vec::new();
    let mut in_items = false;
    for line in stdout.lines() {
        let heading = line
            .strip_prefix("--- failure ")
            .or_else(|| line.strip_prefix("--- warning "));
        if let Some(heading) = heading {
            let (lint, _) = heading
                .split_once(": ")
                .ok_or_else(|| unexpected(&format!("unexpected heading '{line}'")))?;
            lints.push(lint);
            in_items = false;
        } else if line == "Failed in:" {
            in_items = true;
        } else if in_items && !line.trim().is_empty() {
            let (Some(lint), Some(item)) = (lints.last(), line.strip_prefix("  ")) else {
                return Err(unexpected(&format!("unexpected line '{line}'")));
            };
            // An item that can be imported at two paths is printed twice.
            if !raw.contains(&(*lint, item)) {
                raw.push((*lint, item));
            }
        }
    }
    let empty = lints.iter().any(|l| !raw.iter().any(|(lint, _)| lint == l));
    if lints.len() != triggered || empty || success != (failed == 0) {
        return Err(unexpected(&format!(
            "the summary ({triggered} lints with findings) does not match the {} listed, or the \
             exit status",
            lints.len()
        )));
    }

    raw.sort_unstable();
    let mut findings: Vec<Finding> = Vec::new();
    for (lint, line) in raw {
        let item = without_locations(line);
        let same = |f: &&Finding| {
            f.lint == lint && (f.item == item || f.item.starts_with(&format!("{item} (another")))
        };
        // Two places that read the same without their line numbers stay two findings.
        let item = match findings.iter().filter(same).count() {
            0 => item,
            n => format!("{item} (another, {})", n + 1),
        };
        findings.push(Finding {
            package: package.to_owned(),
            lint: lint.to_owned(),
            item,
        });
    }
    Ok(findings)
}

// ---------------------------------------------------------------------------------------------
// The committed list

#[derive(Debug, PartialEq)]
enum Reason {
    /// The text of its **Breaking** entry in the CHANGELOG, or a distinctive part of it.
    Breaking(String),
    /// Why an `afterq-core` item is internal.
    Internal(String),
}

#[derive(Debug, PartialEq)]
struct Record {
    baseline: Version,
    release: Version,
    finding: Finding,
    reason: Reason,
}

fn parse_records(text: &str) -> Result<Vec<Record>, String> {
    let error = |what: &str| format!("{FILE_FINDINGS}: {what}");
    let json = Json::parse(text).map_err(|e| error(&e))?;
    match &json {
        Json::Object(members)
            if members.len() == 2 && members[0].0 == "about" && members[1].0 == "findings" => {}
        _ => return Err(error("expected an object with 'about' and 'findings'")),
    }
    let items = json
        .get("findings")
        .and_then(Json::as_array)
        .ok_or_else(|| error("'findings' is not an array"))?;
    let mut records: Vec<Record> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let error = |what: &str| error(&format!("record {}: {what}", i + 1));
        let field = |key: &str| {
            item.get(key)
                .and_then(Json::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        let required = |key: &str| field(key).ok_or_else(|| error(&format!("no '{key}'")));
        let version = |key: &str| Version::parse(&required(key)?).map_err(|e| error(&e));
        let reason = match (field("breaking"), field("internal")) {
            (Some(entry), None) => Reason::Breaking(entry),
            (None, Some(why)) => Reason::Internal(why),
            _ => return Err(error("expected either 'breaking' or 'internal'")),
        };
        if !matches!(item, Json::Object(members) if members.len() == 6) {
            return Err(error(
                "expected exactly baseline, release, crate, lint, item, and breaking or internal",
            ));
        }
        let record = Record {
            baseline: version("baseline")?,
            release: version("release")?,
            finding: Finding {
                package: required("crate")?,
                lint: required("lint")?,
                item: required("item")?,
            },
            reason,
        };
        if !RUNS.iter().any(|(p, _)| *p == record.finding.package) {
            return Err(error("the crate is not checked"));
        }
        if matches!(record.reason, Reason::Internal(_)) && record.finding.package != "afterq-core" {
            return Err(error(
                "only an afterq-core finding can be internal: what afterq exports is public",
            ));
        }
        if records
            .iter()
            .any(|r| r.baseline == record.baseline && r.finding == record.finding)
        {
            return Err(error("the finding is listed twice for this baseline"));
        }
        records.push(record);
    }
    Ok(records)
}

/// Problems with a record for the current baseline, whether or not it matches a finding.
/// `breaking` holds the **Breaking** entries of the CHANGELOG section for the coming release.
fn check_record(record: &Record, baseline: &Baseline, breaking: &[String]) -> Option<String> {
    let release = record.release;
    match baseline.releasing {
        Some(version) if version != release => {
            return Some(format!(
                "is for {release}, but this is the release {version}"
            ));
        }
        None if !baseline.release.successors().contains(&release) => {
            return Some(format!(
                "is for {release}, which can't follow {}",
                baseline.release
            ));
        }
        _ => {}
    }
    match &record.reason {
        Reason::Breaking(entry) => {
            if !baseline.release.allows_breaking(release) {
                return Some(format!(
                    "accepts a break in {release}, a patch after {}",
                    baseline.release
                ));
            }
            let words: Vec<&str> = entry.split_whitespace().collect();
            let entry = words.join(" ");
            (!breaking.iter().any(|b| b.contains(&entry))).then(|| {
                format!(
                    "names a CHANGELOG entry that is not there: no `**Breaking:**` bullet in \
                     [{}] contains '{entry}'",
                    baseline
                        .releasing
                        .map_or("Unreleased".to_owned(), |v| v.to_string())
                )
            })
        }
        Reason::Internal(_) => {
            let after = Version::parse(INTERNAL_AFTER).expect("a version");
            (release <= after).then(|| {
                format!(
                    "is internal, but up to and including {after} every afterq-core item is \
                     public (docs/RELEASING.md › Compatibility rules)"
                )
            })
        }
    }
}

/// Problems with the findings and the list: a finding without a record, a record for this
/// baseline without a finding, or an invalid one. Records for other baselines have no effect.
fn judge(
    findings: &[Finding],
    records: &[Record],
    baseline: &Baseline,
    breaking: &[String],
) -> Vec<String> {
    let mut problems = Vec::new();
    let active: Vec<&Record> = records
        .iter()
        .filter(|r| r.baseline == baseline.release)
        .collect();
    for finding in findings {
        if !active.iter().any(|r| r.finding == *finding) {
            problems.push(format!(
                "not listed: {} {}: {}",
                finding.package, finding.lint, finding.item
            ));
        }
    }
    for record in active {
        let Finding {
            package,
            lint,
            item,
        } = &record.finding;
        let what = if findings.contains(&record.finding) {
            check_record(record, baseline, breaking)
        } else {
            Some("is stale: it matches no finding; remove it".to_owned())
        };
        if let Some(what) = what {
            problems.push(format!(
                "{FILE_FINDINGS}: the record '{package} {lint}: {item}' {what}"
            ));
        }
    }
    problems
}

/// The record to add for `finding`, for the output. A person fills in the last two fields.
fn suggested_record(finding: &Finding, baseline: &Baseline) -> String {
    let quote = |text: &str| format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""));
    let release = baseline
        .releasing
        .map_or("X.Y.Z".to_owned(), |v| v.to_string());
    format!(
        "    {{\n      \"baseline\": \"{}\",\n      \"release\": \"{release}\",\n      \
         \"crate\": {},\n      \"lint\": {},\n      \"item\": {},\n      \
         \"breaking\": \"part of its **Breaking:** entry in CHANGELOG.md\"\n    }}",
        baseline.release,
        quote(&finding.package),
        quote(&finding.lint),
        quote(&finding.item)
    )
}

// ---------------------------------------------------------------------------------------------
// The command

/// Whether the pinned version of the tool is installed.
pub fn installed() -> bool {
    Command::new("cargo")
        .args(["semver-checks", "--version"])
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).trim()
                    == format!("cargo-semver-checks {TOOL_VERSION}")
        })
}

/// One run against `commit`, in a target directory of its own so that the runs can overlap.
/// Returns what to print, and the findings.
fn check_crate(
    index: usize,
    package: &str,
    args: &[&str],
    commit: &str,
) -> (String, Result<Vec<Finding>, String>) {
    let output = Command::new("cargo")
        .current_dir(root())
        .args(["semver-checks", "--color", "never"])
        .args(["--release-type", "patch", "--baseline-rev", commit])
        .args(["--package", package])
        .args(args)
        .env(
            "CARGO_TARGET_DIR",
            root().join(format!("target/api/{index}")),
        )
        .output();
    match output {
        Err(e) => (String::new(), Err(format!("cargo semver-checks: {e}"))),
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let findings = parse_findings(package, output.status.success(), &stdout, &stderr);
            (format!("{stderr}{stdout}"), findings)
        }
    }
}

/// A lint setting in a manifest would hide findings from the check, past the committed list.
fn check_no_overrides(root: &Path) -> Result<(), String> {
    let packages = RUNS.iter().map(|(p, _)| format!("crates/{p}/Cargo.toml"));
    for file in packages.chain(["Cargo.toml".to_owned()]) {
        if read(&root.join(&file))?.contains("cargo-semver-checks") {
            return Err(format!(
                "{file} configures cargo-semver-checks; accept findings in {FILE_FINDINGS} instead"
            ));
        }
    }
    Ok(())
}

pub fn check() -> Result<(), String> {
    println!("\n==> public API against the last release");
    if !installed() {
        return Err(format!(
            "cargo-semver-checks {TOOL_VERSION} is not installed: \
             `cargo install cargo-semver-checks --version {TOOL_VERSION} --locked`"
        ));
    }
    let root = root();
    check_no_overrides(&root)?;
    let version = workspace_version(&read(&root.join("Cargo.toml"))?)?;
    let changelog_text = read(&root.join(FILE_CHANGELOG))?;
    let changelog = Changelog::parse(&changelog_text)?;
    let commit = |revision: &str| git(&["rev-parse", "--verify", "--quiet", revision]);
    let head = commit("HEAD^{commit}").ok_or("no git commit to check")?;
    let tag = commit(&version.tag_commit()).map(|tag| tag == head);
    let baseline = baseline(version, &changelog.versions(), tag)?;
    let release = baseline.release;
    let baseline_commit = commit(&release.tag_commit()).ok_or(format!(
        "the tag v{release} is missing: run `git fetch --tags`"
    ))?;
    match baseline.releasing {
        None => println!("baseline: v{release}, the last release"),
        Some(version) => println!(
            "baseline: v{release}, the release before {version}, because {} (if {version} is \
             released, run `git fetch --tags`)",
            if tag.is_some() {
                format!("this commit is v{version}")
            } else {
                format!("there is no tag v{version}")
            }
        ),
    }
    let records = parse_records(&read(&root.join(FILE_FINDINGS))?)?;

    let results = std::thread::scope(|scope| {
        let threads: Vec<_> = RUNS
            .iter()
            .enumerate()
            .map(|(i, (package, args))| {
                let commit = &baseline_commit;
                scope.spawn(move || check_crate(i, package, args, commit))
            })
            .collect();
        let join = |t: std::thread::ScopedJoinHandle<'_, _>| t.join().expect("a run panicked");
        threads.into_iter().map(join).collect::<Vec<_>>()
    });
    // The same finding in both `afterq` runs is one finding.
    let mut findings: BTreeMap<Finding, ()> = BTreeMap::new();
    let mut errors = Vec::new();
    for ((package, args), (output, result)) in RUNS.iter().zip(results) {
        println!("\n--> {package} {}\n{output}", args.join(" "));
        match result {
            Ok(found) => findings.extend(found.into_iter().map(|f| (f, ()))),
            Err(e) => errors.push(e),
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    let findings: Vec<Finding> = findings.into_keys().collect();
    let breaking = changelog.breaking_entries(baseline.releasing);
    let problems = judge(&findings, &records, &baseline, &breaking);
    if problems.is_empty() {
        println!("ok: {} findings, all listed", findings.len());
        return Ok(());
    }
    for problem in &problems {
        println!("  - {problem}");
    }
    let unlisted: Vec<String> = findings
        .iter()
        .filter(|f| {
            !records
                .iter()
                .any(|r| r.baseline == release && r.finding == **f)
        })
        .map(|f| suggested_record(f, &baseline))
        .collect();
    if !unlisted.is_empty() {
        println!(
            "\nUndo each unlisted change, or accept it in {FILE_FINDINGS} (docs/RELEASING.md › \
             Compatibility checks in CI). For an internal afterq-core change, replace \"breaking\" \
             with \"internal\" and the reason:\n{}",
            unlisted.join(",\n")
        );
    }
    Err(format!("public API: {} problem(s)", problems.len()))
}

#[cfg(test)]
mod tests;
