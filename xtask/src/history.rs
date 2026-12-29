//! The releases that the checked commit follows, for both compatibility checks (docs/RELEASING.md ›
//! Compatibility checks in CI).
//!
//! The release tags say what was released, not CHANGELOG.md: that file is part of the change
//! being checked, and a section missing from it would silently move the comparison to an older
//! release. So both have to agree.

use std::collections::BTreeMap;

use crate::release::{Changelog, FILE_CHANGELOG, Version, read, workspace_version};
use crate::{git, root};

/// A release tag, as seen from the commit being checked.
#[derive(Clone, Copy, Debug, Default)]
struct Tag {
    /// It is an ancestor of the commit, or the commit itself.
    merged: bool,
    /// It is the commit itself.
    head: bool,
}

#[derive(Debug, PartialEq)]
pub struct History {
    /// The workspace version.
    pub version: Version,
    /// The releases with a tag, newest first. `version` is the first if it has one.
    pub tagged: Vec<Version>,
    /// Whether the commit being checked is the tag of `version`.
    pub at_tag: bool,
}

impl History {
    /// The version being released: on its release PR (no tag yet) and on its tag.
    pub fn releasing(&self) -> Option<Version> {
        (self.at_tag || self.untagged().is_some()).then_some(self.version)
    }

    /// The workspace version, if it has no tag yet.
    pub fn untagged(&self) -> Option<Version> {
        (self.tagged.first() != Some(&self.version)).then_some(self.version)
    }
}

#[derive(Debug, PartialEq)]
pub enum Error {
    /// This checkout lacks tags or history. A local `ci` run may skip the check.
    Incomplete(String),
    /// CHANGELOG.md, the workspace version and the tags disagree.
    Wrong(String),
}

impl From<Error> for String {
    fn from(error: Error) -> Self {
        match error {
            Error::Incomplete(text) | Error::Wrong(text) => text,
        }
    }
}

/// `changelog` holds the versions in CHANGELOG.md, newest first.
///
/// Every tag up to `version`, and every tag the commit contains, must have a section. A tag
/// that is neither belongs to another line: `main`'s next minor seen from a hotfix branch, or a
/// hotfix that is not back on `main` yet. Every section but the newest must have a tag.
fn resolve(
    version: Version,
    changelog: &[Version],
    tags: &BTreeMap<Version, Tag>,
) -> Result<History, Error> {
    if changelog.first() != Some(&version) {
        return Err(Error::Wrong(format!(
            "{FILE_CHANGELOG}: the newest section is not the workspace version, {version}"
        )));
    }
    let names = |versions: Vec<&Version>| {
        let names: Vec<String> = versions.iter().map(|v| format!("v{v}")).collect();
        names.join(", ")
    };
    let unlisted: Vec<&Version> = tags
        .iter()
        .filter(|(v, tag)| (**v <= version || tag.merged) && !changelog.contains(v))
        .map(|(v, _)| v)
        .collect();
    if !unlisted.is_empty() {
        return Err(Error::Wrong(format!(
            "{FILE_CHANGELOG}: no section for the released {}; restore it, or bring the release \
             back to this branch first (docs/RELEASING.md › Hotfix releases)",
            names(unlisted)
        )));
    }
    let (tagged, untagged): (Vec<Version>, Vec<Version>) =
        changelog.iter().partition(|v| tags.contains_key(v));
    let missing: Vec<&Version> = untagged.iter().filter(|v| **v != version).collect();
    if !missing.is_empty() || tagged.is_empty() {
        return Err(Error::Incomplete(format!(
            "release tags are missing ({}): run `git fetch --tags`",
            names(missing)
        )));
    }
    Ok(History {
        version,
        tagged,
        at_tag: tags.get(&version).is_some_and(|tag| tag.head),
    })
}

fn tags() -> Result<BTreeMap<Version, Tag>, Error> {
    let incomplete = |what: &str| Error::Incomplete(what.to_owned());
    // In a shallow checkout, git can't tell which tags the commit contains.
    match git(&["rev-parse", "--is-shallow-repository"]).as_deref() {
        Some("false") => {}
        Some(_) => {
            return Err(incomplete(
                "this checkout is shallow: run `git fetch --unshallow --tags`",
            ));
        }
        None => {
            return Err(incomplete(
                "no git repository to read the release tags from",
            ));
        }
    }
    let list = |filter: &str| -> Result<Vec<Version>, Error> {
        let mut args = vec!["for-each-ref", "--format=%(refname:strip=2)"];
        args.extend((!filter.is_empty()).then_some(filter));
        args.push("refs/tags/v*");
        let names = git(&args).ok_or_else(|| incomplete("`git for-each-ref` failed"))?;
        // Only vX.Y.Z releases the crates.
        let version = |name: &str| Version::parse(name.strip_prefix('v')?).ok();
        Ok(names.lines().filter_map(version).collect())
    };
    let mut tags: BTreeMap<Version, Tag> = BTreeMap::new();
    for version in list("")? {
        tags.insert(version, Tag::default());
    }
    for version in list("--merged=HEAD")? {
        tags.entry(version).or_default().merged = true;
    }
    for version in list("--points-at=HEAD")? {
        tags.entry(version).or_default().head = true;
    }
    Ok(tags)
}

pub fn load() -> Result<History, Error> {
    let file = |name: &str| read(&root().join(name)).map_err(Error::Wrong);
    let version = workspace_version(&file("Cargo.toml")?).map_err(Error::Wrong)?;
    let changelog = file(FILE_CHANGELOG)?;
    let changelog = Changelog::parse(&changelog).map_err(Error::Wrong)?;
    let history = resolve(version, &changelog.versions(), &tags()?)?;
    if let Some(version) = history.untagged() {
        println!(
            "notice: there is no tag v{version}, so {version} is taken as not released yet. If it \
             is released, run `git fetch --tags`"
        );
    }
    Ok(history)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    /// `tags` are versions, with `*` for one the commit contains and `@` for the commit itself.
    pub fn at(version: &str, changelog: &[&str], tags: &[&str]) -> Result<History, Error> {
        let changelog: Vec<Version> = changelog.iter().map(|c| v(c)).collect();
        let tags = tags.iter().map(|t| {
            let tag = Tag {
                merged: t.ends_with(['*', '@']),
                head: t.ends_with('@'),
            };
            (v(t.trim_end_matches(['*', '@'])), tag)
        });
        resolve(v(version), &changelog, &tags.collect())
    }

    fn wrong(result: Result<History, Error>, expected: &str) {
        match result {
            Err(Error::Wrong(text)) => assert!(text.contains(expected), "{text}"),
            other => panic!("{expected}: {other:?}"),
        }
    }

    #[test]
    fn ordinary_prepared_tagged_and_hotfix_histories() {
        let released = ["0.1.1", "0.1.0"];
        let prepared = ["0.2.0", "0.1.1", "0.1.0"];
        let hotfix = ["0.1.2", "0.1.1", "0.1.0"];
        for (case, version, changelog, tags, releasing, tagged) in [
            (
                "main",
                "0.1.1",
                &released[..],
                &["0.1.0*", "0.1.1*"][..],
                None,
                2,
            ),
            (
                "release PR",
                "0.2.0",
                &prepared,
                &["0.1.0*", "0.1.1*"],
                Some("0.2.0"),
                2,
            ),
            (
                "tag run",
                "0.2.0",
                &prepared,
                &["0.1.0*", "0.1.1*", "0.2.0@"],
                Some("0.2.0"),
                3,
            ),
            // `main` before a shipped hotfix is brought back: other work goes on.
            (
                "hotfix shipped",
                "0.1.1",
                &released,
                &["0.1.0*", "0.1.1*", "0.1.2"],
                None,
                2,
            ),
            // Brought back by a squash merge: the tag is not an ancestor.
            (
                "brought back",
                "0.1.2",
                &hotfix,
                &["0.1.0*", "0.1.1*", "0.1.2"],
                None,
                3,
            ),
            // A hotfix branch does not need the later releases of `main`.
            (
                "hotfix branch",
                "0.1.1",
                &released,
                &["0.1.0*", "0.1.1*", "0.2.0"],
                None,
                2,
            ),
            (
                "hotfix PR",
                "0.1.2",
                &hotfix,
                &["0.1.0*", "0.1.1*", "0.2.0"],
                Some("0.1.2"),
                2,
            ),
        ] {
            let history = at(version, changelog, tags).unwrap_or_else(|e| panic!("{case}: {e:?}"));
            assert_eq!(history.releasing(), releasing.map(v), "{case}");
            assert_eq!(history.tagged.len(), tagged, "{case}");
        }
    }

    #[test]
    fn a_release_missing_from_the_changelog_fails() {
        let tags = ["0.1.0*", "0.1.1*"];
        // The dropped section would have made 0.1.0 the baseline.
        wrong(at("0.2.0", &["0.2.0", "0.1.0"], &tags), "released v0.1.1");
        wrong(at("0.1.1", &["0.1.1"], &tags), "released v0.1.0");
        // A hotfix shipped, and the next minor is prepared without it.
        let tags = ["0.1.0*", "0.1.1*", "0.1.2"];
        wrong(
            at("0.2.0", &["0.2.0", "0.1.1", "0.1.0"], &tags),
            "released v0.1.2",
        );
        // The version and the CHANGELOG went back together, but the commit contains the release.
        let tags = ["0.1.0*", "0.1.1*", "0.2.0*"];
        wrong(at("0.1.1", &["0.1.1", "0.1.0"], &tags), "released v0.2.0");
        wrong(
            at("0.2.0", &["0.1.1", "0.1.0"], &["0.1.0*", "0.1.1*"]),
            "newest section",
        );
    }

    #[test]
    fn a_missing_tag_is_reported_as_such() {
        for (changelog, tags, name) in [
            (&["0.1.1", "0.1.0"][..], &["0.1.1*"][..], "v0.1.0"),
            (&["0.2.0", "0.1.1", "0.1.0"], &["0.1.0*"], "v0.1.1"),
            (&["0.1.0"], &[], "git fetch --tags"),
        ] {
            match at(changelog[0], changelog, tags) {
                Err(Error::Incomplete(text)) => assert!(text.contains(name), "{text}"),
                other => panic!("{name}: {other:?}"),
            }
        }
    }
}
