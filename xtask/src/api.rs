//! The public API is compared with the last release (decision R4, docs/RELEASING.md ›
//! Compatibility checks in CI), with `cargo-semver-checks`.
//!
//! The tool always checks as for a patch release, and every finding fails until
//! `compat/api-findings.json` has a record for it. The tool has no machine-readable output, so
//! its text is parsed, strictly: output that doesn't add up is an error, never a pass.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use crate::history::{self, History};
use crate::json::{Json, quote};
use crate::release::{Changelog, FILE_CHANGELOG, Version, read};
use crate::{git, root};

/// The pinned tool version: also `SEMVER_CHECKS` in .github/workflows/ci.yml (a test compares
/// them).
pub const TOOL_VERSION: &str = "0.52.0";
const FILE_FINDINGS: &str = "compat/api-findings.json";
/// The first release after which an item only `afterq-core` exports is internal (decision R3).
const INTERNAL_AFTER: &str = "0.2.0";

/// The tool's exit codes (its `src/main.rs`): no failure, and lint failures. An error is 101.
const EXIT_CLEAN: i32 = 0;
const EXIT_FAILURES: i32 = 100;

/// One supported configuration of a crate. Each is an API of its own: a finding is recorded
/// with the configurations it affects.
struct Run {
    package: &'static str,
    configuration: &'static str,
    features: &'static [&'static str],
}

/// Every run adds `--default-features`: left to itself, the tool turns on nearly every feature,
/// and `afterq` does not build with two backends.
const RUNS: &[Run] = &[
    Run {
        package: "afterq",
        configuration: "default",
        features: &[],
    },
    Run {
        package: "afterq",
        configuration: "std",
        features: &["--features", "std"],
    },
    Run {
        package: "afterq-core",
        configuration: "default",
        features: &[],
    },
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

/// A release is never compared with itself.
fn baseline(history: &History) -> Result<Baseline, String> {
    let releasing = history.releasing();
    let release = history
        .tagged
        .iter()
        .find(|v| Some(**v) != releasing)
        .ok_or(format!("no release before {}", history.version))?;
    Ok(Baseline {
        release: *release,
        releasing,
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

/// Where a source location starts and ends in `text`, if it has one: an absolute path (Unix, or
/// Windows with a drive or `\\`) up to and including its line number. The path may have spaces.
fn location(text: &str) -> Option<(usize, usize)> {
    let absolute = |rest: &str| {
        let b = rest.as_bytes();
        rest.starts_with('/')
            || rest.starts_with("\\\\")
            || (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && b"/\\".contains(&b[2]))
    };
    let start = (0..text.len()).find(|&i| {
        (i == 0 || text.as_bytes()[i - 1] == b' ') && text.get(i..).is_some_and(absolute)
    })?;
    // The first `:digits` that ends the text or is followed by a comma or a space.
    let end = text[start..].match_indices(':').find_map(|(i, _)| {
        let number = start + i + 1;
        let digits = text[number..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        let end = number + digits;
        let ends = matches!(text.as_bytes().get(end), None | Some(b',' | b' '));
        (digits > 0 && ends).then_some(end)
    })?;
    Some((start, end))
}

/// `line` with every location `/…/crates/x/src/y.rs:12` shortened to `crates/x/src/y.rs`: the
/// directories differ between machines, and line numbers move with unrelated changes.
fn without_locations(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some((start, end)) = location(rest) {
        let path = rest[start..end].replace('\\', "/");
        let path = path.rsplit_once(':').map_or("", |(path, _)| path);
        let relative = path.rfind("/crates/").map_or(0, |i| i + 1);
        out.push_str(&rest[..start]);
        out.push_str(&path[relative..]);
        rest = &rest[end..];
    }
    out.push_str(rest);
    let words: Vec<&str> = out.split_whitespace().collect();
    words.join(" ")
}

/// The numbers of lints that failed and warned, from the `Checked` line: either
/// `[   0.037s] 235 checks: 235 pass, 44 skip`, or, with findings,
/// `[   0.031s] 235 checks: 230 pass, 4 fail, 1 warn, 44 skip`. `None` for any other layout, no
/// executed check, or numbers that don't add up.
fn parse_summary(line: &str) -> Option<(usize, usize)> {
    let (_, counts) = line.strip_prefix("Checked [")?.split_once("s] ")?;
    let (total, counts) = counts.split_once(" checks: ")?;
    let total: usize = total.parse().ok()?;
    let counts: Vec<(usize, &str)> = counts
        .split(", ")
        .map(|part| {
            let (number, what) = part.split_once(' ')?;
            Some((number.parse().ok()?, what))
        })
        .collect::<Option<_>>()?;
    let (passed, failed, warned) = match counts.as_slice() {
        [(passed, "pass"), (_, "skip")] => (*passed, 0, 0),
        [
            (passed, "pass"),
            (failed, "fail"),
            (warned, "warn"),
            (_, "skip"),
        ] if failed + warned > 0 => (*passed, *failed, *warned),
        _ => return None,
    };
    (total > 0 && total == passed + failed + warned).then_some((failed, warned))
}

/// The findings in one run's output. `exit` is the exit code, `None` if a signal ended the tool.
fn parse_findings(
    package: &str,
    exit: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Result<Vec<Finding>, String> {
    let unexpected =
        |what: &str| format!("cargo-semver-checks ({package}): {what}; see its output above");
    let lines = |prefix: &str| -> Vec<&str> {
        let lines = stderr.lines().map(str::trim);
        lines.filter(|l| l.starts_with(prefix)).collect()
    };
    match lines("Checking ").as_slice() {
        [line] if line.starts_with(&format!("Checking {package} v")) => {}
        _ => return Err(unexpected("it did not check exactly this crate")),
    }
    let summary = match lines("Checked ").as_slice() {
        [line] => parse_summary(line),
        _ => None,
    };
    let (failed, warned) =
        summary.ok_or_else(|| unexpected("no single 'Checked' summary that adds up"))?;
    let expected = if failed > 0 {
        EXIT_FAILURES
    } else {
        EXIT_CLEAN
    };
    if exit != Some(expected) {
        return Err(unexpected(&format!(
            "{failed} lints failed, but the exit code is {exit:?}, not {expected}"
        )));
    }

    let mut lints: Vec<&str> = Vec::new();
    let mut raw: Vec<(&str, &str)> = Vec::new();
    let (mut failures, mut warnings) = (0, 0);
    let mut in_items = false;
    for line in stdout.lines() {
        let failure = line.strip_prefix("--- failure ");
        let warning = line.strip_prefix("--- warning ");
        failures += usize::from(failure.is_some());
        warnings += usize::from(warning.is_some());
        if let Some(heading) = failure.or(warning) {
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
    if (failures, warnings) != (failed, warned) || empty {
        return Err(unexpected(&format!(
            "the summary has {failed} failures and {warned} warnings, but {failures} and \
             {warnings} are listed, or one has no items"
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
    /// The affected configurations of the crate, in the order of [`RUNS`].
    configurations: Vec<String>,
    reason: Reason,
}

/// Each finding with the configurations it affects, in the order of [`RUNS`].
type Findings = BTreeMap<Finding, Vec<String>>;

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
        if !matches!(item, Json::Object(members) if members.len() == 7) {
            return Err(error(
                "expected exactly baseline, release, crate, configurations, lint, item, and \
                 breaking or internal",
            ));
        }
        let package = required("crate")?;
        let configurations: Vec<String> = item
            .get("configurations")
            .and_then(Json::as_array)
            .and_then(|names| {
                names
                    .iter()
                    .map(|n| n.as_str().map(str::to_owned))
                    .collect()
            })
            .ok_or_else(|| error("'configurations' is not a list of names"))?;
        let mut known = RUNS.iter().filter(|r| r.package == package);
        // In order: `all` advances `known` past each match, so no name can repeat either.
        let valid = |name: &String| known.any(|r| r.configuration == name);
        if configurations.is_empty() || !configurations.iter().all(valid) {
            return Err(error(
                "'crate' and 'configurations' must name checked ones, each once and in the order \
                 of docs/RELEASING.md",
            ));
        }
        let record = Record {
            baseline: version("baseline")?,
            release: version("release")?,
            finding: Finding {
                package,
                lint: required("lint")?,
                item: required("item")?,
            },
            configurations,
            reason,
        };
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

/// Problems with a record for the current baseline that matches a finding.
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
            // One entry may explain many findings, but a record must say which entry.
            let matches = breaking.iter().filter(|b| b.contains(&entry)).count();
            (matches != 1).then(|| {
                format!(
                    "must quote exactly one CHANGELOG entry, but {matches} `**Breaking:**` bullets \
                     in [{}] contain '{entry}'",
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
/// baseline without a finding or with other configurations, or an invalid one. Records for other baselines have no effect.
fn judge(
    findings: &Findings,
    records: &[Record],
    baseline: &Baseline,
    breaking: &[String],
) -> Vec<String> {
    let mut problems = Vec::new();
    let active: Vec<&Record> = records
        .iter()
        .filter(|r| r.baseline == baseline.release)
        .collect();
    for (finding, configurations) in findings {
        if !active.iter().any(|r| r.finding == *finding) {
            problems.push(format!(
                "not listed: {} ({}) {}: {}",
                finding.package,
                configurations.join(", "),
                finding.lint,
                finding.item
            ));
        }
    }
    for record in active {
        let Finding {
            package,
            lint,
            item,
        } = &record.finding;
        let what = match findings.get(&record.finding) {
            None => Some("is stale: it matches no finding; remove it".to_owned()),
            Some(found) if *found != record.configurations => Some(format!(
                "is for the configurations {}, but the finding affects {}; review it again",
                record.configurations.join(", "),
                found.join(", ")
            )),
            Some(_) => check_record(record, baseline, breaking),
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
fn suggested_record(finding: &Finding, configurations: &[String], baseline: &Baseline) -> String {
    let configurations: Vec<String> = configurations.iter().map(|c| quote(c)).collect();
    let release = baseline
        .releasing
        .map_or("X.Y.Z".to_owned(), |v| v.to_string());
    format!(
        "    {{\n      \"baseline\": \"{}\",\n      \"release\": \"{release}\",\n      \
         \"crate\": {},\n      \"configurations\": [{}],\n      \"lint\": {},\n      \"item\": {},\n      \
         \"breaking\": \"part of its **Breaking:** entry in CHANGELOG.md\"\n    }}",
        baseline.release,
        quote(&finding.package),
        configurations.join(", "),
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
    Run {
        package,
        configuration,
        features,
    }: &Run,
    commit: &str,
) -> (String, Result<Vec<Finding>, String>) {
    let output = Command::new("cargo")
        .current_dir(root())
        .args(["semver-checks", "--color", "never"])
        .args(["--release-type", "patch", "--baseline-rev", commit])
        .args(["--package", package, "--default-features"])
        .args(*features)
        .env(
            "CARGO_TARGET_DIR",
            root().join(format!("target/api/{package}-{configuration}")),
        )
        .output();
    match output {
        Err(e) => (String::new(), Err(format!("cargo semver-checks: {e}"))),
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let findings = parse_findings(package, output.status.code(), &stdout, &stderr);
            (format!("{stderr}{stdout}"), findings)
        }
    }
}

/// A lint setting in a manifest would hide findings from the check, past the committed list.
fn check_no_overrides(root: &Path) -> Result<(), String> {
    let packages = RUNS
        .iter()
        .map(|run| format!("crates/{}/Cargo.toml", run.package));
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
    let history = history::load()?;
    let baseline = baseline(&history)?;
    let release = baseline.release;
    let baseline_commit = git(&["rev-parse", "--verify", "--quiet", &release.tag_commit()])
        .ok_or(format!("the tag v{release} is not a commit"))?;
    match baseline.releasing {
        None => println!("baseline: v{release}, the last release"),
        Some(version) => println!("baseline: v{release}, the release before {version}"),
    }
    let records = parse_records(&read(&root.join(FILE_FINDINGS))?)?;

    let results = std::thread::scope(|scope| {
        let threads: Vec<_> = RUNS
            .iter()
            .map(|run| scope.spawn(|| check_crate(run, &baseline_commit)))
            .collect();
        let join = |t: std::thread::ScopedJoinHandle<'_, _>| t.join().expect("a run panicked");
        threads.into_iter().map(join).collect::<Vec<_>>()
    });
    // The same finding in two configurations is one finding, with both.
    let mut findings = Findings::new();
    let mut errors = Vec::new();
    for (run, (output, result)) in RUNS.iter().zip(results) {
        println!("\n--> {} ({})\n{output}", run.package, run.configuration);
        match result {
            Ok(found) => {
                for finding in found {
                    let configurations = findings.entry(finding).or_default();
                    configurations.push(run.configuration.to_owned());
                }
            }
            Err(e) => errors.push(e),
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    let changelog_text = read(&root.join(FILE_CHANGELOG))?;
    let changelog = Changelog::parse(&changelog_text)?;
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
        .filter(|(f, _)| {
            !records
                .iter()
                .any(|r| r.baseline == release && r.finding == **f)
        })
        .map(|(f, configurations)| suggested_record(f, configurations, &baseline))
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
