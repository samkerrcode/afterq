//! Release preparation and preflight ([#51](https://github.com/samkerrcode/afterq/issues/51)).
//!
//! - `release prepare X.Y.Z [--dry-run] [--date YYYY-MM-DD]` edits the release metadata of a
//!   release PR and nothing else: the workspace version and the exact `=` pins of the
//!   internal crates in the root `Cargo.toml`, the workspace entries of `Cargo.lock` (through
//!   `cargo update --workspace`), the `CHANGELOG.md` section and comparison links, the
//!   README's demo download, and the baseline of released golden vectors
//!   (`compat/released-artifacts.txt`), which gets the entries this release ships first.
//!   `--dry-run` validates and reports without writing anything.
//! - `release check X.Y.Z` verifies the same things read-only, and that everything is committed,
//!   then runs a locked publish dry run of the published crates and checks that what was packaged
//!   is what the commit holds (`release/commit.rs`). CI runs it on `release/X.Y.Z` pull requests,
//!   and the release workflow on the pushed tag.
//!
//! Neither commits, pushes, tags or publishes. Every transformation checks the layout it
//! expects and stops with a message on anything else, rather than guessing. Checks enforce
//! *declared* breaking changes only (CHANGELOG bullets that start with `**Breaking:**`); they
//! do not replace reviewing the API. The procedure is in docs/RELEASING.md.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::artifacts::{self, FILE_BASELINE, FILE_VECTORS};
use crate::json::Json;
use crate::{cargo, git, root, run};

mod commit;

/// The published crates, in publish order: each depends only on those before it. The
/// release workflow's `CRATES` must list the same, in the same order.
const PUBLISHED: &[&str] = &[
    "afterq-core",
    "afterq-backend-rustcrypto",
    "afterq",
    "afterq-cli",
];
/// License files every published package carries as copies of the repository's own.
const LICENSES: &[&str] = &["LICENSE-APACHE", "LICENSE-MIT"];
/// The only files `prepare` changes.
const RELEASE_FILES: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "CHANGELOG.md",
    "README.md",
    FILE_BASELINE,
];
const RELEASE_WORKFLOW: &str = ".github/workflows/release.yml";
const USAGE: &str =
    "usage: cargo xtask release <prepare X.Y.Z [--dry-run] [--date YYYY-MM-DD] | check X.Y.Z>";

pub fn main(args: &[String]) -> Result<(), String> {
    let (command, rest) = args.split_first().ok_or(USAGE)?;
    let (version, flags) = rest.split_first().ok_or(USAGE)?;
    let target = Version::parse(version)?;
    match command.as_str() {
        "prepare" => {
            let mut dry_run = false;
            let mut date = None;
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                match flag.as_str() {
                    "--dry-run" => dry_run = true,
                    "--date" => {
                        let value = flags.next().ok_or("--date needs a value (YYYY-MM-DD)")?;
                        date = Some(Date::parse(value)?);
                    }
                    other => return Err(format!("unknown argument '{other}'\n{USAGE}")),
                }
            }
            prepare(target, date.unwrap_or_else(Date::today), dry_run)
        }
        "check" if flags.is_empty() => check(target),
        _ => Err(USAGE.into()),
    }
}

// ---------------------------------------------------------------------------------------------
// Versions and dates

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
}

impl Version {
    /// `X.Y.Z` with decimal components and no leading zeros: the release tag pattern, without
    /// pre-release or build suffixes.
    pub fn parse(text: &str) -> Result<Self, String> {
        let invalid =
            || format!("'{text}' is not a release version (X.Y.Z: digits, no leading zeros)");
        let number = |part: &str| {
            let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
            let leading_zero = part.len() > 1 && part.starts_with('0');
            if digits && !leading_zero {
                part.parse::<u64>().ok()
            } else {
                None
            }
        };
        let parts: Vec<&str> = text.split('.').collect();
        let [major, minor, patch] = parts.as_slice() else {
            return Err(invalid());
        };
        Ok(Version {
            major: number(major).ok_or_else(invalid)?,
            minor: number(minor).ok_or_else(invalid)?,
            patch: number(patch).ok_or_else(invalid)?,
        })
    }

    /// The next patch, minor and major versions: the only versions a release may follow
    /// `self` with, so that a typo (`0.1.11`, `0.2.1`) is caught.
    pub fn successors(self) -> [Version; 3] {
        let Version {
            major,
            minor,
            patch,
        } = self;
        [
            Version {
                major,
                minor,
                patch: patch + 1,
            },
            Version {
                major,
                minor: minor + 1,
                patch: 0,
            },
            Version {
                major: major + 1,
                minor: 0,
                patch: 0,
            },
        ]
    }

    /// Whether going from `self` to `newer` may break callers, by Cargo's rule: the leftmost
    /// non-zero component acts as the major version, so 0.1.x → 0.2.0 may break and
    /// 0.1.0 → 0.1.1 may not (docs/RELEASING.md › Compatibility rules).
    pub fn allows_breaking(self, newer: Version) -> bool {
        if self.major > 0 {
            newer.major != self.major
        } else if self.minor > 0 {
            newer.major != 0 || newer.minor != self.minor
        } else {
            newer != self
        }
    }

    /// The commit this version's tag points to, as a git revision. The full reference name:
    /// a branch of the same name can't take its place.
    pub fn tag_commit(self) -> String {
        format!("refs/tags/v{self}^{{commit}}")
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Date {
    year: u32,
    month: u32,
    day: u32,
}

impl Date {
    fn parse(text: &str) -> Result<Self, String> {
        let invalid = || format!("'{text}' is not a date (YYYY-MM-DD)");
        let b = text.as_bytes();
        let shape = b.len() == 10
            && b[4] == b'-'
            && b[7] == b'-'
            && b.iter()
                .enumerate()
                .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit());
        if !shape {
            return Err(invalid());
        }
        let field =
            |range: std::ops::Range<usize>| text[range].parse::<u32>().map_err(|_| invalid());
        let date = Date {
            year: field(0..4)?,
            month: field(5..7)?,
            day: field(8..10)?,
        };
        if !(1..=12).contains(&date.month)
            || date.day == 0
            || date.day > days_in_month(date.year, date.month)
        {
            return Err(invalid());
        }
        Ok(date)
    }

    /// Today in UTC.
    fn today() -> Self {
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self::from_days(seconds / 86_400)
    }

    /// The civil date `days` after 1970-01-01 (H. Hinnant, "chrono-Compatible Low-Level Date
    /// Algorithms", `civil_from_days`, restricted to dates from 1970 on).
    fn from_days(days: u64) -> Self {
        let z = days + 719_468;
        let era = z / 146_097;
        let doe = z % 146_097;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + u64::from(month <= 2);
        let small = |n: u64| u32::try_from(n).expect("a date before the year 4 billion");
        Date {
            year: small(year),
            month: small(month),
            day: small(day),
        }
    }
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

// ---------------------------------------------------------------------------------------------
// Text helpers. Release files use LF line endings; anything else is refused, not converted.

fn lines_of<'a>(file: &str, text: &'a str) -> Result<Vec<&'a str>, String> {
    if text.contains('\r') {
        return Err(format!(
            "{file}: has CR line endings; expected LF, as .gitattributes sets (check it out again)"
        ));
    }
    Ok(text.split('\n').collect())
}

/// `line` with the one occurrence of `from` replaced by `to`; an error unless there is
/// exactly one.
fn replace_once(file: &str, text: &str, from: &str, to: &str) -> Result<String, String> {
    match text.matches(from).count() {
        1 => Ok(text.replacen(from, to, 1)),
        n => Err(format!(
            "{file}: expected '{from}' exactly once, found it {n} times"
        )),
    }
}

/// The workspace version in the root `Cargo.toml`.
pub fn workspace_version(manifest: &str) -> Result<Version, String> {
    Manifest::parse(manifest).map(|m| m.version)
}

/// The value of `key = value` on `line`, if the line sets that key.
fn key_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.trim_start().strip_prefix(key)?.trim_start();
    Some(rest.strip_prefix('=')?.trim())
}

fn quoted(value: &str) -> Option<&str> {
    value.strip_prefix('"')?.strip_suffix('"')
}

// ---------------------------------------------------------------------------------------------
// The root Cargo.toml

/// The release fields of the root `Cargo.toml`: `[workspace.package] version` and
/// `repository`, and the exact `version = "=X.Y.Z"` pin on every internal crate in
/// `[workspace.dependencies]` (an entry with a `path`). Nothing else in the file is touched:
/// other crates are pinned too (`x-wing = "=0.1.1"`), so a global replace would be wrong.
#[derive(Debug)]
struct Manifest {
    version: Version,
    version_line: usize,
    repository: String,
    /// Internal crate name and the line of its pin.
    pins: Vec<(String, usize)>,
}

const PIN: &str = "version = \"=";

impl Manifest {
    fn parse(text: &str) -> Result<Self, String> {
        const FILE: &str = "Cargo.toml";
        let mut table = String::new();
        let mut version = None;
        let mut repository = None;
        let mut pins = Vec::new();
        for (i, line) in lines_of(FILE, text)?.into_iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') {
                table = trimmed
                    .trim_matches(|c| c == '[' || c == ']')
                    .trim()
                    .to_owned();
                continue;
            }
            match table.as_str() {
                "workspace.package" => {
                    if let Some(value) = key_value(line, "version") {
                        let value = quoted(value).ok_or_else(|| {
                            format!("{FILE} line {}: version is not a string", i + 1)
                        })?;
                        if version.replace((Version::parse(value)?, i)).is_some() {
                            return Err(format!("{FILE}: [workspace.package] sets version twice"));
                        }
                    } else if let Some(value) = key_value(line, "repository") {
                        repository = quoted(value).map(str::to_owned);
                    }
                }
                "workspace.dependencies" if line.contains("path = \"") => {
                    let name = line.split('=').next().unwrap_or("").trim().to_owned();
                    if !PUBLISHED.contains(&name.as_str()) {
                        return Err(format!(
                            "{FILE} line {}: '{name}' is a path dependency that is not published",
                            i + 1
                        ));
                    }
                    pins.push((name, i));
                }
                _ => {}
            }
        }
        let (version, version_line) =
            version.ok_or(format!("{FILE}: no version in [workspace.package]"))?;
        let repository =
            repository.ok_or(format!("{FILE}: no repository in [workspace.package]"))?;
        if pins.is_empty() {
            return Err(format!(
                "{FILE}: no internal crate (with a path) in [workspace.dependencies]"
            ));
        }
        let manifest = Manifest {
            version,
            version_line,
            repository,
            pins,
        };
        let lines: Vec<&str> = text.split('\n').collect();
        for (name, line) in &manifest.pins {
            let pin = pin_of(lines[*line]).ok_or_else(|| {
                format!(
                    "{FILE} line {}: {name} has no single exact pin ({PIN}X.Y.Z\")",
                    line + 1
                )
            })?;
            if pin != version {
                return Err(format!(
                    "{FILE}: {name} is pinned to ={pin}, but the workspace version is {version}"
                ));
            }
        }
        Ok(manifest)
    }

    fn pin_names(&self) -> String {
        let names: Vec<&str> = self.pins.iter().map(|(n, _)| n.as_str()).collect();
        names.join(", ")
    }

    /// `text` (the file this was parsed from) with the version and pins set to `target`.
    fn bump(&self, text: &str, target: Version) -> Result<String, String> {
        let mut lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
        let current = self.version;
        lines[self.version_line] = replace_once(
            "Cargo.toml",
            &lines[self.version_line],
            &format!("\"{current}\""),
            &format!("\"{target}\""),
        )?;
        for (_, line) in &self.pins {
            lines[*line] = replace_once(
                "Cargo.toml",
                &lines[*line],
                &format!("{PIN}{current}\""),
                &format!("{PIN}{target}\""),
            )?;
        }
        Ok(lines.join("\n"))
    }
}

fn pin_of(line: &str) -> Option<Version> {
    if line.matches(PIN).count() != 1 {
        return None;
    }
    let rest = &line[line.find(PIN)? + PIN.len()..];
    Version::parse(&rest[..rest.find('"')?]).ok()
}

// ---------------------------------------------------------------------------------------------
// CHANGELOG.md (Keep a Changelog 1.1.0)

#[derive(Debug)]
struct Release {
    version: Version,
    date: Date,
    line: usize,
}

/// The parts of `CHANGELOG.md` a release touches. Every `## ` heading must be
/// `## [Unreleased]` (first) or `## [X.Y.Z] - YYYY-MM-DD`, release versions must be in
/// strictly descending order, and the file must end with its link definitions.
#[derive(Debug)]
pub struct Changelog<'a> {
    lines: Vec<&'a str>,
    unreleased: usize,
    releases: Vec<Release>,
    /// The link definitions at the end: label, URL. They span `links_start..links_end`.
    links: Vec<(&'a str, &'a str)>,
    links_start: usize,
    links_end: usize,
}

pub const FILE_CHANGELOG: &str = "CHANGELOG.md";

fn link_definition(line: &str) -> Option<(&str, &str)> {
    let (label, url) = line.strip_prefix('[')?.split_once("]: ")?;
    let valid = !label.is_empty() && !url.is_empty() && !url.contains(char::is_whitespace);
    valid.then_some((label, url))
}

impl<'a> Changelog<'a> {
    pub fn parse(text: &'a str) -> Result<Self, String> {
        let lines = lines_of(FILE_CHANGELOG, text)?;
        let mut links_end = lines.len();
        while links_end > 0 && lines[links_end - 1].trim().is_empty() {
            links_end -= 1;
        }
        let mut links_start = links_end;
        while links_start > 0 && link_definition(lines[links_start - 1]).is_some() {
            links_start -= 1;
        }
        if links_start == links_end {
            return Err(format!(
                "{FILE_CHANGELOG}: expected link definitions ([X.Y.Z]: URL) at the end"
            ));
        }
        let links: Vec<(&str, &str)> = lines[links_start..links_end]
            .iter()
            .filter_map(|line| link_definition(line))
            .collect();
        for (i, (label, _)) in links.iter().enumerate() {
            if links[..i].iter().any(|(other, _)| other == label) {
                return Err(format!(
                    "{FILE_CHANGELOG}: the link [{label}] is defined twice"
                ));
            }
        }

        let mut unreleased = None;
        let mut releases: Vec<Release> = Vec::new();
        for (i, line) in lines[..links_start].iter().enumerate() {
            let Some(heading) = line.strip_prefix("## ") else {
                continue;
            };
            let unexpected = || {
                format!(
                    "{FILE_CHANGELOG} line {}: unexpected heading '{line}'",
                    i + 1
                )
            };
            if heading == "[Unreleased]" {
                if unreleased.is_some() || !releases.is_empty() {
                    return Err(format!(
                        "{FILE_CHANGELOG} line {}: [Unreleased] must be the first section, once",
                        i + 1
                    ));
                }
                unreleased = Some(i);
                continue;
            }
            let (version, date) = heading
                .strip_prefix('[')
                .and_then(|h| h.split_once("] - "))
                .ok_or_else(unexpected)?;
            let release = Release {
                version: Version::parse(version).map_err(|e| format!("{}: {e}", unexpected()))?,
                date: Date::parse(date).map_err(|e| format!("{}: {e}", unexpected()))?,
                line: i,
            };
            if let Some(previous) = releases.last()
                && previous.version <= release.version
            {
                return Err(format!(
                    "{FILE_CHANGELOG} line {}: [{}] follows [{}]; sections must be newest first, \
                     each version once",
                    i + 1,
                    release.version,
                    previous.version
                ));
            }
            releases.push(release);
        }
        let unreleased =
            unreleased.ok_or(format!("{FILE_CHANGELOG}: no '## [Unreleased]' section"))?;
        Ok(Changelog {
            lines,
            unreleased,
            releases,
            links,
            links_start,
            links_end,
        })
    }

    /// The lines of the section whose heading is on line `heading`, without the heading and
    /// without leading and trailing blank lines.
    fn body(&self, heading: usize) -> &[&'a str] {
        let end = self
            .releases
            .iter()
            .map(|r| r.line)
            .find(|&line| line > heading)
            .unwrap_or(self.links_start);
        let mut body = &self.lines[heading + 1..end];
        while let [first, rest @ ..] = body
            && first.trim().is_empty()
        {
            body = rest;
        }
        while let [rest @ .., last] = body
            && last.trim().is_empty()
        {
            body = rest;
        }
        body
    }

    /// Every released version, newest first.
    pub fn versions(&self) -> Vec<Version> {
        self.releases.iter().map(|r| r.version).collect()
    }

    /// The `**Breaking:**` bullets of a release's section, or of `[Unreleased]`, each on one
    /// line without the marker.
    pub fn breaking_entries(&self, release: Option<Version>) -> Vec<String> {
        let heading = match release {
            None => Some(self.unreleased),
            Some(version) => self
                .releases
                .iter()
                .find(|r| r.version == version)
                .map(|r| r.line),
        };
        let mut entries: Vec<String> = Vec::new();
        let mut in_entry = false;
        for line in heading.map_or(&[][..], |heading| self.body(heading)) {
            let text = line.trim_start();
            let bullet = text.strip_prefix("- ").or_else(|| text.strip_prefix("* "));
            if let Some(bullet) = bullet {
                let entry = bullet.strip_prefix(BREAKING);
                in_entry = entry.is_some();
                entries.extend(entry.map(|e| e.trim().to_owned()));
            } else if text.is_empty() || text.starts_with('#') {
                in_entry = false;
            } else if in_entry && let Some(entry) = entries.last_mut() {
                entry.push(' ');
                entry.push_str(text.trim_end());
            }
        }
        entries
    }

    fn link(&self, label: &str) -> Option<&'a str> {
        self.links
            .iter()
            .find(|(l, _)| *l == label)
            .map(|(_, url)| *url)
    }
}

/// How a CHANGELOG bullet declares a breaking change (docs/RELEASING.md › Compatibility rules).
const BREAKING: &str = "**Breaking:**";

/// Whether a section has notes: a line that is not blank and not a `###` heading.
fn has_notes(body: &[&str]) -> bool {
    body.iter()
        .any(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
}

/// Whether a section declares a breaking change: a bullet that starts with `**Breaking:**`
/// (docs/RELEASING.md › Compatibility rules).
fn declares_breaking(body: &[&str]) -> bool {
    body.iter().any(|line| {
        let line = line.trim_start();
        line.starts_with("- **Breaking:**") || line.starts_with("* **Breaking:**")
    })
}

/// Bullets that look like a breaking-change declaration but are not in the documented form
/// (`**Breaking**:`, `**BREAKING:**`, `Breaking:` …). Refused rather than guessed at, so that a
/// near miss cannot slip into a patch release.
fn breaking_near_misses<'a>(body: &[&'a str]) -> Vec<&'a str> {
    body.iter()
        .copied()
        .filter(|line| {
            let Some(text) = line
                .trim_start()
                .strip_prefix("- ")
                .or_else(|| line.trim_start().strip_prefix("* "))
            else {
                return false;
            };
            let markup = |c: char| c == '*' || c == '_' || c.is_whitespace();
            let lower = text.to_lowercase();
            let looks_like = lower
                .trim_start_matches(markup)
                .strip_prefix("breaking")
                .is_some_and(|rest| rest.trim_start_matches(markup).starts_with(':'));
            looks_like && !text.starts_with("**Breaking:**")
        })
        .collect()
}

fn near_miss_problem(section: &str, near_misses: &[&str]) -> Option<String> {
    (!near_misses.is_empty()).then(|| {
        format!(
            "{FILE_CHANGELOG}: [{section}] has bullets that look like breaking-change declarations \
             but are not written `**Breaking:**` (docs/RELEASING.md › Compatibility rules): {}",
            near_misses
                .iter()
                .map(|line| format!("'{}'", line.trim()))
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

fn compare_url(repository: &str, from: &str, to: &str) -> String {
    format!("{repository}/compare/{from}...{to}")
}

/// Moves the `[Unreleased]` notes, verbatim, under `## [target] - date`, leaves an empty
/// `[Unreleased]`, points its link at `vtarget...HEAD` and adds the `[target]` comparison link.
/// The previous release must be the newest section.
fn finalize_changelog(
    changelog: &Changelog<'_>,
    repository: &str,
    target: Version,
    date: Date,
) -> Result<String, String> {
    let newest = changelog.releases.first().ok_or(format!(
        "{FILE_CHANGELOG}: no earlier release; prepare the first release by hand"
    ))?;
    let previous = newest.version;
    let notes = changelog.body(changelog.unreleased);
    if !has_notes(notes) {
        return Err(format!(
            "{FILE_CHANGELOG}: [Unreleased] has no notes to release as {target}"
        ));
    }
    let old_link = compare_url(repository, &format!("v{previous}"), "HEAD");
    if changelog.link("Unreleased") != Some(old_link.as_str()) {
        return Err(format!(
            "{FILE_CHANGELOG}: expected the link '[Unreleased]: {old_link}', found {:?}",
            changelog.link("Unreleased")
        ));
    }
    if changelog.link(&target.to_string()).is_some() {
        return Err(format!(
            "{FILE_CHANGELOG}: a [{target}] link exists already"
        ));
    }

    let heading = format!("## [{target}] - {date}");
    let unreleased_link = format!(
        "[Unreleased]: {}",
        compare_url(repository, &format!("v{target}"), "HEAD")
    );
    let release_link = format!(
        "[{target}]: {}",
        compare_url(repository, &format!("v{previous}"), &format!("v{target}"))
    );
    let lines = &changelog.lines;
    let mut out: Vec<&str> = Vec::with_capacity(lines.len() + 4);
    out.extend_from_slice(&lines[..=changelog.unreleased]);
    out.extend(["", &heading, ""]);
    out.extend_from_slice(notes);
    out.push("");
    out.extend_from_slice(&lines[newest.line..changelog.links_start]);
    for line in &lines[changelog.links_start..changelog.links_end] {
        if line.starts_with("[Unreleased]: ") {
            out.extend([unreleased_link.as_str(), release_link.as_str()]);
        } else {
            out.push(line);
        }
    }
    out.extend_from_slice(&lines[changelog.links_end..]);
    Ok(out.join("\n"))
}

/// Problems with the CHANGELOG for releasing `target`.
fn check_changelog(changelog: &Changelog<'_>, repository: &str, target: Version) -> Vec<String> {
    let mut problems = Vec::new();
    let Some(release) = changelog.releases.first() else {
        return vec![format!("{FILE_CHANGELOG}: no release section")];
    };
    if release.version != target {
        return vec![format!(
            "{FILE_CHANGELOG}: the newest section is [{}], not [{target}] \
             (run `cargo --locked xtask release prepare {target}`)",
            release.version
        )];
    }
    if has_notes(changelog.body(changelog.unreleased)) {
        problems.push(format!(
            "{FILE_CHANGELOG}: [Unreleased] has notes, but they would ship in {target}: \
             move them into [{target}] or release them later"
        ));
    }
    let body = changelog.body(release.line);
    if !has_notes(body) {
        problems.push(format!("{FILE_CHANGELOG}: [{target}] has no notes"));
    }
    problems.extend(near_miss_problem(
        &target.to_string(),
        &breaking_near_misses(body),
    ));
    let expected_unreleased = compare_url(repository, &format!("v{target}"), "HEAD");
    let mut expected_links = vec![("Unreleased".to_owned(), expected_unreleased)];
    match changelog.releases.get(1) {
        Some(previous) => {
            if !previous.version.successors().contains(&target) {
                problems.push(format!(
                    "{FILE_CHANGELOG}: {target} is not the next patch, minor or major version after \
                     the previous release, {}",
                    previous.version
                ));
            }
            if release.date < previous.date {
                problems.push(format!(
                    "{FILE_CHANGELOG}: [{target}] is dated {}, before [{}] ({})",
                    release.date, previous.version, previous.date
                ));
            }
            if declares_breaking(body) && !previous.version.allows_breaking(target) {
                problems.push(format!(
                    "{FILE_CHANGELOG}: [{target}] declares a **Breaking:** change, which needs a \
                     minor release, not a patch after {} (docs/RELEASING.md › Compatibility rules)",
                    previous.version
                ));
            }
            expected_links.push((
                target.to_string(),
                compare_url(
                    repository,
                    &format!("v{}", previous.version),
                    &format!("v{target}"),
                ),
            ));
            if changelog.link(&previous.version.to_string()).is_none() {
                problems.push(format!(
                    "{FILE_CHANGELOG}: no link for [{}]",
                    previous.version
                ));
            }
        }
        None => expected_links.push((
            target.to_string(),
            format!("{repository}/releases/tag/v{target}"),
        )),
    }
    for (label, url) in expected_links {
        if changelog.link(&label) != Some(url.as_str()) {
            problems.push(format!(
                "{FILE_CHANGELOG}: expected the link '[{label}]: {url}', found {:?}",
                changelog.link(&label)
            ));
        }
    }
    problems
}

// ---------------------------------------------------------------------------------------------
// README.md: the demo scripts are downloaded from the tag that matches the crates.io CLI.

const FILE_README: &str = "README.md";
const DEMO_DIRECTORY: &str = "cd afterq-";

fn tarball_prefix(repository: &str) -> String {
    format!("{repository}/archive/refs/tags/v")
}

/// The versions in the README's demo download: the tag of the source archive and the
/// directory it unpacks to. Each must appear exactly once.
fn readme_demo_versions(text: &str, repository: &str) -> Result<(Version, Version), String> {
    let prefix = tarball_prefix(repository);
    let tarballs: Vec<&str> = text
        .match_indices(&prefix)
        .map(|(i, _)| &text[i + prefix.len()..])
        .collect();
    let [tarball] = tarballs.as_slice() else {
        return Err(format!(
            "{FILE_README}: expected one demo download ({prefix}X.Y.Z.tar.gz), found {}",
            tarballs.len()
        ));
    };
    let tarball = tarball
        .split_once(".tar.gz")
        .map(|(version, _)| version)
        .ok_or(format!("{FILE_README}: the demo download is not a .tar.gz"))?;
    let directories: Vec<&str> = text
        .split('\n')
        .filter_map(|line| line.trim_start().strip_prefix(DEMO_DIRECTORY))
        .collect();
    let [directory] = directories.as_slice() else {
        return Err(format!(
            "{FILE_README}: expected one '{DEMO_DIRECTORY}X.Y.Z' line, found {}",
            directories.len()
        ));
    };
    let directory = directory
        .split(|c: char| c.is_whitespace() || c == '/')
        .next()
        .unwrap_or("");
    let context = |e: String| format!("{FILE_README} demo download: {e}");
    Ok((
        Version::parse(tarball).map_err(context)?,
        Version::parse(directory).map_err(context)?,
    ))
}

fn update_readme(
    text: &str,
    repository: &str,
    previous: Version,
    target: Version,
) -> Result<String, String> {
    let (tarball, directory) = readme_demo_versions(text, repository)?;
    if tarball != previous || directory != previous {
        return Err(format!(
            "{FILE_README}: the demo download names {tarball} and afterq-{directory}; \
             expected the last release, {previous}"
        ));
    }
    let prefix = tarball_prefix(repository);
    let text = replace_once(
        FILE_README,
        text,
        &format!("{prefix}{previous}.tar.gz"),
        &format!("{prefix}{target}.tar.gz"),
    )?;
    replace_once(
        FILE_README,
        &text,
        &format!("{DEMO_DIRECTORY}{previous}"),
        &format!("{DEMO_DIRECTORY}{target}"),
    )
}

fn check_readme(text: &str, repository: &str, target: Version) -> Vec<String> {
    match readme_demo_versions(text, repository) {
        Ok((tarball, directory)) if tarball == target && directory == target => Vec::new(),
        Ok((tarball, directory)) => vec![format!(
            "{FILE_README}: the demo download names {tarball} and afterq-{directory}, not {target}"
        )],
        Err(e) => vec![e],
    }
}

// ---------------------------------------------------------------------------------------------
// Cargo.lock

#[derive(Debug, PartialEq)]
struct LockPackage<'a> {
    name: &'a str,
    version: &'a str,
    /// `None` for a workspace package.
    source: Option<&'a str>,
    text: String,
}

/// The `[[package]]` entries of a `Cargo.lock`, and the text before the first one.
fn parse_lock(text: &str) -> Result<(&str, Vec<LockPackage<'_>>), String> {
    let mut blocks = text.split(LOCK_PACKAGE);
    let header = blocks.next().unwrap_or("");
    let mut packages = Vec::new();
    for block in blocks {
        let field = |key: &str| {
            block
                .split('\n')
                .find_map(|line| key_value(line, key).and_then(quoted))
        };
        packages.push(LockPackage {
            name: field("name").ok_or("Cargo.lock: a package without a name")?,
            version: field("version").ok_or("Cargo.lock: a package without a version")?,
            source: field("source"),
            text: block.trim_end().to_owned(),
        });
    }
    Ok((header, packages))
}

fn workspace_entries<'p, 'a>(packages: &'p [LockPackage<'a>]) -> Vec<&'p LockPackage<'a>> {
    packages.iter().filter(|p| p.source.is_none()).collect()
}

const LOCK_PACKAGE: &str = "\n[[package]]\n";

/// `Cargo.lock` with the version of every workspace entry set from `current` to `target`
/// and every other byte unchanged: exactly what `cargo update --workspace` must produce
/// after the version bump. An error if a workspace entry is not at `current` (a stale
/// lockfile) or the layout is unexpected.
fn bump_lock(text: &str, current: Version, target: Version) -> Result<String, String> {
    let (_, packages) = parse_lock(text)?;
    if workspace_entries(&packages).is_empty() {
        return Err("Cargo.lock: no workspace packages".into());
    }
    let stale: Vec<String> = workspace_entries(&packages)
        .iter()
        .filter(|p| p.version != current.to_string())
        .map(|p| format!("{} {}", p.name, p.version))
        .collect();
    if !stale.is_empty() {
        return Err(format!(
            "Cargo.lock: workspace entries are not at {current} ({}): it is out of date. Run \
             xtask through `cargo --locked xtask`, restore Cargo.lock and try again",
            stale.join(", ")
        ));
    }
    let blocks: Vec<String> = text
        .split(LOCK_PACKAGE)
        .enumerate()
        .map(|(i, block)| {
            let workspace = i > 0 && !block.split('\n').any(|l| key_value(l, "source").is_some());
            if workspace {
                replace_once(
                    "Cargo.lock",
                    block,
                    &format!("\nversion = \"{current}\"\n"),
                    &format!("\nversion = \"{target}\"\n"),
                )
            } else {
                Ok(block.to_owned())
            }
        })
        .collect::<Result<_, String>>()?;
    Ok(blocks.join(LOCK_PACKAGE))
}

/// After `cargo update --workspace`: `after` must equal the planned lockfile byte for byte.
/// Otherwise, says which entries differ.
fn verify_lock_refresh(expected: &str, after: &str) -> Result<(), String> {
    if expected == after {
        return Ok(());
    }
    let (header_expected, expected) = parse_lock(expected)?;
    let (header_after, after) = parse_lock(after)?;
    let mut differences = Vec::new();
    if header_expected != header_after {
        differences.push("the header".to_owned());
    }
    let same = |a: &LockPackage<'_>, b: &LockPackage<'_>| {
        a.name == b.name && a.version == b.version && a.source == b.source
    };
    for package in &after {
        match expected.iter().find(|p| same(p, package)) {
            None => differences.push(format!("{} {} added", package.name, package.version)),
            Some(p) if p.text != package.text => {
                differences.push(format!("{} {} changed", package.name, package.version));
            }
            Some(_) => {}
        }
    }
    for package in &expected {
        if !after.iter().any(|p| same(p, package)) {
            differences.push(format!("{} {} removed", package.name, package.version));
        }
    }
    if differences.is_empty() {
        differences.push("spacing or line endings".to_owned());
    }
    Err(format!(
        "Cargo.lock: `cargo update --workspace` changed more than the workspace versions: {}",
        differences.join(", ")
    ))
}

/// Every workspace entry of `Cargo.lock` is at `target` and, if given, the entries are
/// exactly `members`.
fn check_lock(text: &str, members: Option<&[String]>, target: Version) -> Vec<String> {
    let packages = match parse_lock(text) {
        Ok((_, packages)) => packages,
        Err(e) => return vec![e],
    };
    let entries = workspace_entries(&packages);
    let mut problems: Vec<String> = entries
        .iter()
        .filter(|p| p.version != target.to_string())
        .map(|p| {
            format!(
                "Cargo.lock: {} is at {}, not {target} (refresh it: `cargo update --workspace`)",
                p.name, p.version
            )
        })
        .collect();
    if let Some(members) = members {
        let mut names: Vec<&str> = entries.iter().map(|p| p.name).collect();
        let mut expected: Vec<&str> = members.iter().map(String::as_str).collect();
        names.sort_unstable();
        expected.sort_unstable();
        if names != expected {
            problems.push(format!(
                "Cargo.lock: workspace entries {names:?} do not match the workspace members \
                 {expected:?}"
            ));
        }
    }
    if entries.is_empty() {
        problems.push("Cargo.lock: no workspace packages".into());
    }
    problems
}

// ---------------------------------------------------------------------------------------------
// The release workflow

/// The crate list in the release workflow's `CRATES:` line.
fn workflow_crates(text: &str) -> Result<Vec<&str>, String> {
    let lines: Vec<&str> = text
        .split('\n')
        .filter_map(|line| line.trim_start().strip_prefix("CRATES:"))
        .collect();
    match lines.as_slice() {
        [line] => Ok(line.split_whitespace().collect()),
        _ => Err(format!(
            "{RELEASE_WORKFLOW}: expected one 'CRATES:' line, found {}",
            lines.len()
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// prepare

/// What `prepare` would write, or that there is nothing to do.
#[derive(Debug)]
enum Plan {
    AlreadyPrepared,
    Write {
        previous: Version,
        manifest: String,
        changelog: String,
        readme: String,
        /// What `cargo update --workspace` must turn `Cargo.lock` into.
        lock: String,
        baseline: String,
        summary: Vec<String>,
    },
}

/// The release files, as read.
struct Files<'a> {
    manifest: &'a str,
    changelog: &'a str,
    readme: &'a str,
    lock: &'a str,
    baseline: &'a str,
    /// Read only: the entries that `baseline` must record.
    vectors: &'a str,
}

/// Validates the inputs and computes every release file's new text, including the exact
/// `Cargo.lock` that `cargo update --workspace` must produce. Pure: an error here means
/// nothing has been written. `prepare` only transforms; `release check` is what validates a
/// release, so `AlreadyPrepared` says nothing about readiness.
fn plan(files: &Files<'_>, target: Version, date: Date) -> Result<Plan, String> {
    let Files {
        manifest: manifest_text,
        changelog: changelog_text,
        readme: readme_text,
        lock: lock_text,
        baseline,
        vectors,
    } = *files;
    let manifest = Manifest::parse(manifest_text)?;
    let changelog = Changelog::parse(changelog_text)?;
    let current = manifest.version;
    let newest = changelog.releases.first().ok_or(format!(
        "{FILE_CHANGELOG}: no earlier release; prepare the first release by hand"
    ))?;

    if current == target
        && newest.version == target
        && !has_notes(changelog.body(changelog.unreleased))
    {
        return Ok(Plan::AlreadyPrepared);
    }
    let successors = current.successors();
    let [patch, minor, major] = successors;
    if current == target && newest.version == target {
        return Err(format!(
            "{target} is already the workspace version and the newest CHANGELOG.md section, \
             and [Unreleased] has notes. If {target} is released, prepare the next version \
             instead: {patch} (patch), {minor} (minor) or {major} (major). If it is prepared \
             but not tagged, the notes landed since: move them into [{target}] by hand if they \
             belong to this release, or tag a commit from before they landed; then run \
             `cargo --locked xtask release check {target}`"
        ));
    }
    if newest.version != current {
        return Err(format!(
            "Cargo.toml is at {current} but the newest CHANGELOG.md section is [{}]: the files \
             are partly prepared or out of step. Restore them (`git checkout -- {}`) and run \
             this again",
            newest.version,
            RELEASE_FILES.join(" ")
        ));
    }
    if !successors.contains(&target) {
        return Err(format!(
            "{target} is not the next release after {current}: expected {patch} (patch), \
             {minor} (minor) or {major} (major)"
        ));
    }
    if date < newest.date {
        return Err(format!(
            "the release date {date} is before the {current} release ({})",
            newest.date
        ));
    }
    let notes = changelog.body(changelog.unreleased);
    if declares_breaking(notes) && !current.allows_breaking(target) {
        return Err(format!(
            "{FILE_CHANGELOG}: [Unreleased] declares a **Breaking:** change, so the release after \
             {current} must be a minor one ({}), not {target} \
             (docs/RELEASING.md › Compatibility rules)",
            successors[1]
        ));
    }
    if let Some(problem) = near_miss_problem("Unreleased", &breaking_near_misses(notes)) {
        return Err(problem);
    }

    let repository = &manifest.repository;
    let new_manifest = manifest.bump(manifest_text, target)?;
    let new_changelog = finalize_changelog(&changelog, repository, target, date)?;
    let new_readme = update_readme(readme_text, repository, current, target)?;
    let new_lock = bump_lock(lock_text, current, target)?;
    let (new_baseline, recorded) = artifacts::record_release(baseline, vectors, target)?;
    let summary = vec![
        format!(
            "Cargo.toml: workspace version {current} -> {target}; pins on {} ={current} -> \
             ={target}",
            manifest.pin_names()
        ),
        format!(
            "Cargo.lock: {} workspace packages {current} -> {target} (cargo update --workspace, \
             checked byte for byte)",
            parse_lock(lock_text).map_or(0, |(_, p)| workspace_entries(&p).len())
        ),
        format!(
            "CHANGELOG.md: [Unreleased] ({} lines) -> ## [{target}] - {date}; links \
             [Unreleased] and [{target}]",
            notes.len()
        ),
        format!("README.md: demo download v{current} -> v{target}"),
        format!("{FILE_BASELINE}: {recorded} new golden vector entries recorded for {target}"),
    ];
    Ok(Plan::Write {
        previous: current,
        manifest: new_manifest,
        changelog: new_changelog,
        readme: new_readme,
        lock: new_lock,
        baseline: new_baseline,
        summary,
    })
}

pub fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn prepare(target: Version, date: Date, dry_run: bool) -> Result<(), String> {
    let root = root();
    let path = |file: &str| root.join(file);
    let originals: Vec<(PathBuf, String)> = RELEASE_FILES
        .iter()
        .map(|file| Ok((path(file), read(&path(file))?)))
        .collect::<Result<_, String>>()?;
    let original = |file: &str| {
        let i = RELEASE_FILES
            .iter()
            .position(|f| *f == file)
            .expect("a release file");
        originals[i].1.as_str()
    };

    let files = Files {
        manifest: original("Cargo.toml"),
        changelog: original(FILE_CHANGELOG),
        readme: original(FILE_README),
        lock: original("Cargo.lock"),
        baseline: original(FILE_BASELINE),
        vectors: &read(&path(FILE_VECTORS))?,
    };
    let Plan::Write {
        previous,
        manifest,
        changelog,
        readme,
        lock,
        baseline,
        summary,
    } = plan(&files, target, date)?
    else {
        println!(
            "Already prepared for {target}: nothing changed. This does not check the release; \
             `cargo --locked xtask release check {target}` does."
        );
        return Ok(());
    };

    match git(&["--version"]) {
        None => println!("notice: git not found; skipping the tag and clean-tree checks"),
        Some(_) => {
            if git(&["tag", "--list", &format!("v{target}")]).is_some_and(|t| !t.is_empty()) {
                return Err(format!(
                    "the tag v{target} exists already: {target} is released"
                ));
            }
            let mut status = vec!["status", "--porcelain", "--untracked-files=no", "--"];
            status.extend(RELEASE_FILES);
            match git(&status) {
                Some(changes) if changes.is_empty() => {}
                Some(changes) => {
                    return Err(format!(
                        "uncommitted changes to release files; commit or stash them first:\n{changes}"
                    ));
                }
                None => return Err("`git status` failed".into()),
            }
            let branch = git(&["branch", "--show-current"]).unwrap_or_default();
            if branch != format!("release/{target}") {
                println!(
                    "notice: on branch '{branch}'; docs/RELEASING.md prepares on release/{target}"
                );
            }
        }
    }

    println!("Release {previous} -> {target} ({date}):");
    for line in &summary {
        println!("  {line}");
    }
    if dry_run {
        println!("Dry run: no file was changed.");
        return Ok(());
    }

    let restore = |error: String| -> String {
        let failed: Vec<String> = originals
            .iter()
            .filter_map(|(path, text)| write(path, text).err())
            .collect();
        if failed.is_empty() {
            format!("{error}\nThe release files were restored.")
        } else {
            format!(
                "{error}\nRestoring the release files failed: {}",
                failed.join("; ")
            )
        }
    };
    let apply = || -> Result<(), String> {
        write(&path("Cargo.toml"), &manifest)?;
        write(&path(FILE_CHANGELOG), &changelog)?;
        write(&path(FILE_README), &readme)?;
        write(&path(FILE_BASELINE), &baseline)?;
        // `--workspace` updates only the workspace packages: what Cargo's documentation
        // recommends after changing their versions. Checked below.
        run(
            "refresh the workspace entries of Cargo.lock",
            cargo().args(["update", "--workspace"]),
        )?;
        verify_lock_refresh(&lock, &read(&path("Cargo.lock"))?)
    };
    apply().map_err(restore)?;

    println!(
        "\nPrepared {target}. Review, commit and check it (docs/RELEASING.md › Steps):\n  \
         git diff\n  git commit\n  cargo xtask ci --strict\n  \
         cargo --locked xtask release check {target}\n\
         Nothing was committed, pushed or tagged."
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// check

/// A published package, from `cargo metadata`.
struct Package {
    name: String,
    manifest_dir: PathBuf,
    readme: Option<PathBuf>,
}

fn metadata() -> Result<Json, String> {
    let output = cargo()
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
        .output()
        .map_err(|e| format!("cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata --locked failed (is Cargo.lock current?):\n{}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Json::parse(&String::from_utf8_lossy(&output.stdout))
}

/// Checks the workspace packages from `cargo metadata`: all at `target`, exactly the
/// [`PUBLISHED`] crates publishable, and each published crate's internal dependencies pinned
/// to `=target` and published before it. Returns the published packages in publish order.
fn check_packages(
    metadata: &Json,
    target: Version,
    problems: &mut Vec<String>,
) -> Result<(Vec<String>, Vec<Package>), String> {
    let invalid = || "cargo metadata: unexpected output".to_owned();
    let packages = metadata
        .get("packages")
        .and_then(Json::as_array)
        .ok_or_else(invalid)?;
    let mut members = Vec::new();
    let mut published = Vec::new();
    for package in packages {
        let field = |key: &str| package.get(key).and_then(Json::as_str).ok_or_else(invalid);
        let name = field("name")?;
        members.push(name.to_owned());
        if field("version")? != target.to_string() {
            problems.push(format!(
                "{name} is at version {}, not {target}",
                field("version")?
            ));
        }
        let publishable = match package.get("publish") {
            Some(Json::Null) => true,
            Some(Json::Array(registries)) => !registries.is_empty(),
            _ => return Err(invalid()),
        };
        if !publishable {
            continue;
        }
        let manifest_dir = Path::new(field("manifest_path")?)
            .parent()
            .ok_or_else(invalid)?
            .to_owned();
        let readme = package
            .get("readme")
            .and_then(Json::as_str)
            .map(|readme| manifest_dir.join(readme));
        let position = PUBLISHED.iter().position(|p| *p == name);
        for dependency in package
            .get("dependencies")
            .and_then(Json::as_array)
            .ok_or_else(invalid)?
        {
            let internal = matches!(dependency.get("path"), Some(Json::String(_)));
            let dev = dependency.get("kind").and_then(Json::as_str) == Some("dev");
            if !internal || dev {
                continue;
            }
            let dep = dependency
                .get("name")
                .and_then(Json::as_str)
                .ok_or_else(invalid)?;
            let req = dependency
                .get("req")
                .and_then(Json::as_str)
                .ok_or_else(invalid)?;
            if req != format!("={target}") {
                problems.push(format!(
                    "{name} depends on {dep} {req}; internal dependencies must be pinned to ={target}"
                ));
            }
            let dep_position = PUBLISHED.iter().position(|p| *p == dep);
            if dep_position.is_none() || dep_position >= position {
                problems.push(format!(
                    "{name} depends on {dep}, which is not published before it ({})",
                    PUBLISHED.join(", ")
                ));
            }
        }
        published.push(Package {
            name: name.to_owned(),
            manifest_dir,
            readme,
        });
    }
    let mut names: Vec<&str> = published.iter().map(|p| p.name.as_str()).collect();
    names.sort_unstable();
    let mut expected = PUBLISHED.to_vec();
    expected.sort_unstable();
    if names != expected {
        problems.push(format!(
            "the publishable packages are {names:?}; expected exactly {expected:?} \
             (every other package sets publish = false)"
        ));
    }
    published.sort_by_key(|p| PUBLISHED.iter().position(|n| *n == p.name));
    Ok((members, published))
}

fn same_file(a: &Path, b: &Path) -> Result<bool, String> {
    let a = std::fs::read(a).map_err(|e| format!("{}: {e}", a.display()))?;
    let b = std::fs::read(b).map_err(|e| format!("{}: {e}", b.display()))?;
    Ok(a == b)
}

/// The packaged README and license files of `package`, unpacked by `cargo package` into
/// `unpacked`: present, and the licenses identical to the repository's.
fn check_package_files(package: &Package, unpacked: &Path, problems: &mut Vec<String>) {
    let name = &package.name;
    for license in LICENSES {
        let packaged = unpacked.join(license);
        match same_file(&packaged, &root().join(license)) {
            Ok(true) => {}
            Ok(false) => problems.push(format!(
                "{name}: the packaged {license} differs from the repository's (copy it to {})",
                package.manifest_dir.display()
            )),
            Err(e) => problems.push(format!("{name}: {license} is not packaged ({e})")),
        }
    }
    let Some(readme) = &package.readme else {
        problems.push(format!("{name}: no readme in Cargo.toml"));
        return;
    };
    match same_file(&unpacked.join("README.md"), readme) {
        Ok(true) => {}
        Ok(false) => problems.push(format!(
            "{name}: the packaged README.md differs from {}",
            readme.display()
        )),
        Err(e) => problems.push(format!("{name}: README.md is not packaged ({e})")),
    }
}

fn report(stage: &str, problems: &[String]) -> Result<(), String> {
    if problems.is_empty() {
        println!("ok: {stage}");
        return Ok(());
    }
    println!("FAILED: {stage}");
    for problem in problems {
        println!("  - {problem}");
    }
    Err(format!(
        "release check: {} problem(s) with {stage}",
        problems.len()
    ))
}

fn check(target: Version) -> Result<(), String> {
    let root = root();
    println!("==> release check {target}");
    // Before anything else, so that one commit is checked even if `HEAD` moves meanwhile.
    let commit = commit::Commit::head(&root)?;
    let uncommitted: Vec<String> = commit::uncommitted(&root)
        .map_err(|e| format!("could not tell whether everything is committed: {e}"))?
        .iter()
        .map(|file| format!("{file}: not committed (commit, move or remove it)"))
        .collect();
    let committed = report("clean working tree", &uncommitted);
    let mut problems = Vec::new();

    let repository = match Manifest::parse(&read(&root.join("Cargo.toml"))?) {
        Ok(manifest) if manifest.version == target => manifest.repository,
        Ok(manifest) => {
            return report(
                "Cargo.toml",
                &[format!(
                    "the workspace version is {}, not {target}: prepare the release first \
                     (`cargo --locked xtask release prepare {target}`)",
                    manifest.version
                )],
            );
        }
        Err(e) => return report("Cargo.toml", &[e]),
    };
    let metadata = metadata()?;
    let (members, published) = check_packages(&metadata, target, &mut problems)?;
    problems.extend(check_lock(
        &read(&root.join("Cargo.lock"))?,
        Some(&members),
        target,
    ));
    for package in &published {
        for license in LICENSES {
            match same_file(&package.manifest_dir.join(license), &root.join(license)) {
                Ok(true) => {}
                Ok(false) => problems.push(format!(
                    "{}: {license} differs from the repository's",
                    package.name
                )),
                Err(e) => problems.push(format!("{}: {e}", package.name)),
            }
        }
    }
    match workflow_crates(&read(&root.join(RELEASE_WORKFLOW))?) {
        Ok(crates) if crates == PUBLISHED => {}
        Ok(crates) => problems.push(format!(
            "{RELEASE_WORKFLOW}: CRATES is {crates:?}; expected {PUBLISHED:?}, in publish order"
        )),
        Err(e) => problems.push(e),
    }
    let packages = report("versions, pins, Cargo.lock and license copies", &problems);

    let changelog_text = read(&root.join(FILE_CHANGELOG))?;
    let mut problems = match Changelog::parse(&changelog_text) {
        Ok(changelog) => check_changelog(&changelog, &repository, target),
        Err(e) => vec![e],
    };
    problems.extend(check_readme(
        &read(&root.join(FILE_README))?,
        &repository,
        target,
    ));
    // Every report is printed before a failure stops the check.
    let documents = report("CHANGELOG.md and README.md", &problems);
    let artifacts = report(
        "released golden vectors",
        &artifacts::check_release(
            &read(&root.join(FILE_BASELINE))?,
            &read(&root.join(FILE_VECTORS))?,
            target,
        ),
    );
    committed.and(packages).and(documents).and(artifacts)?;

    // The dry run packages each crate and unpacks it into target/package to build it, as
    // crates.io will; those unpacked copies are what is checked below. Remove stale ones first.
    let target_dir = metadata
        .get("target_directory")
        .and_then(Json::as_str)
        .map(PathBuf::from)
        .ok_or("cargo metadata: no target_directory")?;
    let unpacked = |name: &str| target_dir.join("package").join(format!("{name}-{target}"));
    for package in &published {
        match std::fs::remove_dir_all(unpacked(&package.name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", unpacked(&package.name).display())),
        }
    }
    let mut dry_run = cargo();
    dry_run.args(["publish", "--dry-run", "--locked"]);
    for package in &published {
        dry_run.args(["--package", &package.name]);
    }
    run(
        "locked publish dry run of the published crates",
        &mut dry_run,
    )?;
    let mut problems = Vec::new();
    for package in &published {
        check_package_files(package, &unpacked(&package.name), &mut problems);
    }
    let documents = report("packaged README and license files", &problems);
    let mut problems = Vec::new();
    for package in &published {
        problems.extend(commit.check_package(
            &package.name,
            &package.manifest_dir,
            package.readme.as_deref(),
            &unpacked(&package.name),
        )?);
    }
    let sources = report("packaged files, compared with the commit", &problems);
    documents.and(sources)?;

    println!(
        "\nrelease check {target}: passed ({}) at commit {}. Nothing was committed, pushed, \
         tagged or published.",
        PUBLISHED.join(", "),
        commit.id
    );
    Ok(())
}

#[cfg(test)]
mod tests;
