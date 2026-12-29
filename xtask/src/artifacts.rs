//! Released artifacts stay unchanged (decision R4, docs/RELEASING.md › Compatibility checks in
//! CI): every released entry of the golden vectors is compared with a committed baseline.
//!
//! `cargo xtask vectors --check` shows that the vectors match the generator, but the same
//! generator can rewrite them. This check therefore shares no code with it: it finds each
//! entry's bytes in the file and hashes them with its own SHA-256.
//!
//! An entry and its recorded hash could still be changed together, so `--tags` also compares
//! the baseline with the vector file at each release tag.

use std::collections::BTreeMap;

use crate::json::{self, Json};
use crate::release::{Changelog, FILE_CHANGELOG, Version, read};
use crate::{git, git_bytes, root, sha256};

pub const FILE_BASELINE: &str = "compat/released-artifacts.txt";
pub const FILE_VECTORS: &str = "tests/vectors/pqe1/vectors.json";
const FORMAT: &str = "PQE1";
/// The arrays of entries. Any other top-level member must be one of [`DESCRIPTIVE`].
const COLLECTIONS: &[&str] = &["keys", "key_rejects", "vectors"];
/// Members that describe the file and may be corrected.
const DESCRIPTIVE: &[&str] = &["spec", "status", "status_note", "source", "fields"];

/// Collection and name; the format is always [`FORMAT`].
type Id = (String, String);

/// The entries of a vector file, in file order, with the SHA-256 of each one's exact bytes.
fn entries(file: &str, text: &str) -> Result<Vec<(Id, String)>, String> {
    let members = json::members(text).map_err(|e| format!("{file}: {e}"))?;
    let mut found: Vec<(Id, String)> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for member in &members {
        let name = member.name.as_str();
        if seen.contains(&name) {
            return Err(format!("{file}: '{name}' is set twice"));
        }
        seen.push(name);
        if name == "format" {
            if member.value.as_str() != Some(FORMAT) {
                return Err(format!(
                    "{file}: format is {:?}, not {FORMAT}; a new format gets a file of its own",
                    member.value
                ));
            }
        } else if COLLECTIONS.contains(&name) {
            let items = member
                .value
                .as_array()
                .ok_or(format!("{file}: '{name}' is not an array"))?;
            for (item, span) in items.iter().zip(&member.items) {
                let entry = item
                    .get("name")
                    .and_then(Json::as_str)
                    .filter(|n| !n.is_empty() && !n.contains(char::is_whitespace))
                    .ok_or(format!(
                        "{file}: an entry of '{name}' has no name, or one with a space"
                    ))?;
                let id = (name.to_owned(), entry.to_owned());
                if found.iter().any(|(other, _)| *other == id) {
                    return Err(format!("{file}: {name} has two entries named '{entry}'"));
                }
                found.push((id, sha256::hex_digest(&text.as_bytes()[span.clone()])));
            }
        } else if !DESCRIPTIVE.contains(&name) {
            return Err(format!(
                "{file}: unknown member '{name}'; add it to xtask/src/artifacts.rs, so that its \
                 entries are checked if it has any"
            ));
        }
    }
    for required in ["format"].iter().chain(COLLECTIONS) {
        if !seen.contains(required) {
            return Err(format!("{file}: no '{required}'"));
        }
    }
    Ok(found)
}

/// A line of the baseline: the first release that shipped the entry, and its hash.
#[derive(Clone, Debug, PartialEq)]
struct Record {
    release: Version,
    hash: String,
}

fn parse_baseline(text: &str) -> Result<BTreeMap<Id, Record>, String> {
    let mut records = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |what: &str| format!("{FILE_BASELINE} line {}: {what}", i + 1);
        let fields: Vec<&str> = line.split(' ').collect();
        let [release, format, collection, name, hash] = fields.as_slice() else {
            return Err(at("expected 'release format collection name sha256'"));
        };
        let release = Version::parse(release).map_err(|e| at(&e))?;
        if *format != FORMAT || !COLLECTIONS.contains(collection) {
            return Err(at("unknown format or collection"));
        }
        let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if name.is_empty() || hash.len() != 64 || !hash.bytes().all(hex) {
            return Err(at("expected a name and a SHA-256 in lowercase hex"));
        }
        let id = ((*collection).to_owned(), (*name).to_owned());
        let hash = (*hash).to_owned();
        if records.insert(id, Record { release, hash }).is_some() {
            return Err(at(&format!("{collection} '{name}' is recorded twice")));
        }
    }
    if records.is_empty() {
        return Err(format!("{FILE_BASELINE}: no records"));
    }
    Ok(records)
}

/// Compares the vector file with the baseline. Returns the problems, and the entries that no
/// release has shipped yet.
fn compare(
    records: &BTreeMap<Id, Record>,
    entries: &[(Id, String)],
) -> (Vec<String>, Vec<(Id, String)>) {
    let current: BTreeMap<&Id, &String> = entries.iter().map(|(id, hash)| (id, hash)).collect();
    let mut problems = Vec::new();
    for (id, record) in records {
        let (collection, name) = id;
        let what = match current.get(id) {
            Some(hash) if **hash == record.hash => continue,
            Some(_) => "changed",
            None => "is missing",
        };
        problems.push(format!(
            "{FILE_VECTORS}: {collection} '{name}' {what}, but {} released it; released bytes \
             never change (docs/RELEASING.md › Compatibility rules)",
            record.release
        ));
    }
    let new = entries
        .iter()
        .filter(|(id, _)| !records.contains_key(id))
        .cloned()
        .collect();
    (problems, new)
}

/// Compares the baseline with what the releases shipped. `releases` holds the vector file's
/// entries at each release tag. Together they determine every record: its hash, and the lowest
/// release that has the entry. Only `unreleased`, the version being released, may have records
/// that no tag confirms yet.
fn compare_with_releases(
    records: &BTreeMap<Id, Record>,
    releases: &BTreeMap<Version, Vec<(Id, String)>>,
    unreleased: Option<Version>,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut shipped: BTreeMap<&Id, Record> = BTreeMap::new();
    for (&release, entries) in releases {
        for (id, hash) in entries {
            let record = shipped.entry(id).or_insert_with(|| Record {
                release,
                hash: hash.clone(),
            });
            if record.hash != *hash {
                problems.push(format!(
                    "{} '{}' differs between the tags v{} and v{release}",
                    id.0, id.1, record.release
                ));
            }
        }
    }
    for (id, expected) in &shipped {
        let what = match records.get(*id) {
            Some(record) if record == expected => continue,
            Some(record) if record.hash != expected.hash => "has another hash than".to_owned(),
            Some(record) => format!("is recorded for {}, but first shipped in", record.release),
            None => "is not recorded, but is in".to_owned(),
        };
        problems.push(format!(
            "{FILE_BASELINE}: {} '{}' {what} the tag v{}",
            id.0, id.1, expected.release
        ));
    }
    for (id, record) in records {
        if !shipped.contains_key(id) && Some(record.release) != unreleased {
            problems.push(format!(
                "{FILE_BASELINE}: {} '{}' is recorded for {}, but no release tag has it; \
                 `cargo xtask release prepare` adds new entries",
                id.0, id.1, record.release
            ));
        }
    }
    problems
}

/// The baseline with every entry that no release has shipped yet recorded for `target`, and how
/// many those are. An error if a released entry changed.
pub fn record_release(
    baseline: &str,
    vectors: &str,
    target: Version,
) -> Result<(String, usize), String> {
    let (problems, new) = compare(&parse_baseline(baseline)?, &entries(FILE_VECTORS, vectors)?);
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    let mut out = baseline.to_owned();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    for ((collection, name), hash) in &new {
        out.push_str(&format!("{target} {FORMAT} {collection} {name} {hash}\n"));
    }
    parse_baseline(&out)?;
    Ok((out, new.len()))
}

/// For `release check`: nothing released changed, and everything that is about to ship is
/// recorded.
pub fn check_release(baseline: &str, vectors: &str, target: Version) -> Vec<String> {
    let result = parse_baseline(baseline).and_then(|records| {
        let (mut problems, new) = compare(&records, &entries(FILE_VECTORS, vectors)?);
        problems.extend(new.iter().map(|((collection, name), _)| {
            format!(
                "{FILE_BASELINE}: {collection} '{name}' would ship in {target} unrecorded. If it \
                 landed after preparing, restore the release files from main and run \
                 `cargo --locked xtask release prepare {target}` again"
            )
        }));
        Ok(problems)
    });
    result.unwrap_or_else(|e| vec![e])
}

/// The tag of every release in CHANGELOG.md: those that exist here, the versions whose tag is
/// missing, and the version being released, which has none yet.
struct Tags {
    present: Vec<Version>,
    missing: Vec<Version>,
    unreleased: Option<Version>,
}

fn release_tags() -> Result<Tags, String> {
    let root = root();
    let version = crate::release::workspace_version(&read(&root.join("Cargo.toml"))?)?;
    let changelog = read(&root.join(FILE_CHANGELOG))?;
    let releases = Changelog::parse(&changelog)?.versions();
    if releases.first() != Some(&version) {
        return Err(format!(
            "{FILE_CHANGELOG}: the newest section is not the workspace version, {version}"
        ));
    }
    let (present, mut missing): (Vec<_>, Vec<_>) = releases
        .into_iter()
        .partition(|v| git(&["rev-parse", "--verify", "--quiet", &v.tag_commit()]).is_some());
    // Only the newest may lack a tag: a release PR, or the commit that is about to be tagged.
    let unreleased = (missing.first() == Some(&version)).then(|| missing.remove(0));
    Ok(Tags {
        present,
        missing,
        unreleased,
    })
}

/// Whether every release tag is here, so that `ci` can skip the comparison otherwise.
pub fn has_release_tags() -> bool {
    release_tags().is_ok_and(|tags| tags.missing.is_empty() && !tags.present.is_empty())
}

pub fn main(args: &[String]) -> Result<(), String> {
    match args {
        [] => check(false),
        [flag] if flag == "--tags" => check(true),
        _ => Err("usage: cargo xtask artifacts [--tags]".into()),
    }
}

pub fn check(tags: bool) -> Result<(), String> {
    let root = root();
    println!("\n==> released artifacts are unchanged");
    let records = parse_baseline(&read(&root.join(FILE_BASELINE))?)?;
    let (mut problems, new) = compare(
        &records,
        &entries(FILE_VECTORS, &read(&root.join(FILE_VECTORS))?)?,
    );
    println!(
        "{FILE_VECTORS}: {} released entries recorded, {} not released yet",
        records.len(),
        new.len()
    );
    if tags {
        let tags = release_tags()?;
        if !tags.missing.is_empty() || tags.present.is_empty() {
            let names: Vec<String> = tags.missing.iter().map(|v| format!("v{v}")).collect();
            return Err(format!(
                "release tags are missing ({}): run `git fetch --tags`",
                names.join(", ")
            ));
        }
        let mut releases = BTreeMap::new();
        for release in tags.present {
            let file = format!("v{release}:{FILE_VECTORS}");
            let bytes = git_bytes(&["show", &file]).ok_or(format!("git show {file} failed"))?;
            let text = String::from_utf8(bytes).map_err(|_| format!("{file}: not UTF-8"))?;
            let found = entries(&file, &text)?;
            println!("{file}: {} entries", found.len());
            releases.insert(release, found);
        }
        problems.extend(compare_with_releases(&records, &releases, tags.unreleased));
    }
    if problems.is_empty() {
        println!("ok");
        return Ok(());
    }
    for problem in &problems {
        println!("  - {problem}");
    }
    Err(format!("released artifacts: {} problem(s)", problems.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"{
  "format": "PQE1",
  "status_note": "A note.",
  "keys": [
    {
      "name": "k1",
      "seed": "00"
    }
  ],
  "key_rejects": [],
  "vectors": [
    {
      "name": "a/attached",
      "envelope": "01"
    },
    {
      "name": "a/detached",
      "envelope": "02"
    }
  ]
}
"#;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn baseline(text: &str, release: &str) -> String {
        entries("test", text)
            .unwrap()
            .iter()
            .map(|((c, n), hash)| format!("{release} PQE1 {c} {n} {hash}\n"))
            .collect()
    }

    /// The problems with `text` against the baseline of [`FILE`] at 0.1.0.
    fn problems(text: &str) -> Vec<String> {
        let records = parse_baseline(&baseline(FILE, "0.1.0")).unwrap();
        match entries("test", text) {
            Ok(found) => compare(&records, &found).0,
            Err(e) => vec![e],
        }
    }

    fn with_new_entry() -> String {
        FILE.replace(
            "  \"vectors\": [\n",
            "  \"vectors\": [\n    {\n      \"name\": \"new\"\n    },\n",
        )
    }

    #[test]
    fn additions_and_descriptive_corrections_are_allowed() {
        assert_eq!(problems(FILE), Vec::<String>::new());
        assert_eq!(
            problems(&FILE.replace("A note.", "A better note.")),
            Vec::<String>::new()
        );
        // The entry after the new one moves and the last one gains a comma: neither is a change.
        assert_eq!(problems(&with_new_entry()), Vec::<String>::new());
        let last = FILE.replace(
            "\"02\"\n    }\n",
            "\"02\"\n    },\n    {\n      \"name\": \"z\"\n    }\n",
        );
        assert_eq!(problems(&last), Vec::<String>::new());
    }

    #[test]
    fn changed_missing_and_duplicate_entries_fail() {
        for (case, text, expected) in [
            (
                "changed",
                FILE.replace("\"01\"", "\"03\""),
                "'a/attached' changed",
            ),
            (
                "reformatted",
                FILE.replace("\"seed\": \"00\"", "\"seed\":  \"00\""),
                "'k1' changed",
            ),
            (
                "renamed",
                FILE.replace("a/detached", "a/other"),
                "'a/detached' is missing",
            ),
            (
                "moved to another collection",
                FILE.replace("\"keys\"", "\"x\"")
                    .replace("\"key_rejects\"", "\"keys\"")
                    .replace("\"x\"", "\"key_rejects\""),
                "keys 'k1' is missing",
            ),
            (
                "duplicate",
                FILE.replace("a/detached", "a/attached"),
                "two entries named 'a/attached'",
            ),
            (
                "duplicate collection",
                FILE.replace("\"key_rejects\"", "\"keys\""),
                "'keys' is set twice",
            ),
            ("format", FILE.replace("PQE1", "PQE2"), "format is"),
            (
                "no format",
                FILE.replace("  \"format\": \"PQE1\",\n", ""),
                "no 'format'",
            ),
            (
                "unknown member",
                FILE.replace("status_note", "stanzas"),
                "unknown member 'stanzas'",
            ),
            ("not JSON", FILE.replace("],", "]"), "invalid JSON"),
        ] {
            let found = problems(&text);
            assert!(
                found.len() == 1 && found[0].contains(expected),
                "{case}: {found:?}"
            );
        }
    }

    #[test]
    fn malformed_baselines_are_refused() {
        let good = baseline(FILE, "0.1.0");
        assert_eq!(parse_baseline(&good).unwrap().len(), 3);
        let line = good.lines().next().unwrap();
        for bad in [
            String::new(),
            "# only a comment\n".into(),
            format!("{good}{line}\n"),
            good.replace("PQE1", "PQE2"),
            good.replace("keys", "stanzas"),
            good.replace("0.1.0", "0.1"),
            good.replace(" k1 ", "  "),
            good[..good.len() - 2].into(),
            good.to_uppercase(),
        ] {
            assert!(parse_baseline(&bad).is_err(), "accepted:\n{bad}");
        }
    }

    #[test]
    fn the_baseline_must_match_the_release_tags() {
        let old = entries("v0.1.0", FILE).unwrap();
        let new = entries("v0.1.1", &with_new_entry()).unwrap();
        let releases = BTreeMap::from([(v("0.1.0"), old), (v("0.1.1"), new)]);
        let good = baseline(FILE, "0.1.0");
        let (good, added) = record_release(&good, &with_new_entry(), v("0.1.1")).unwrap();
        assert_eq!(added, 1);
        let found = |baseline: &str, unreleased: Option<&str>| {
            compare_with_releases(
                &parse_baseline(baseline).unwrap(),
                &releases,
                unreleased.map(v),
            )
        };
        assert_eq!(found(&good, None), Vec::<String>::new());

        // An entry and its hash changed together: the baseline alone can't see it.
        let changed = with_new_entry().replace("\"01\"", "\"03\"");
        let forged: String = baseline(&changed, "0.1.0")
            .replace("0.1.0 PQE1 vectors new ", "0.1.1 PQE1 vectors new ");
        let records = parse_baseline(&forged).unwrap();
        assert!(
            compare(&records, &entries("test", &changed).unwrap())
                .0
                .is_empty()
        );
        let problems = found(&forged, None);
        assert!(
            problems.len() == 1 && problems[0].contains("'a/attached' has another hash than"),
            "{problems:?}"
        );

        // Removed together, or recorded for the wrong release.
        let removed: String = good
            .lines()
            .filter(|l| !l.contains(" k1 "))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(found(&removed, None)[0].contains("keys 'k1' is not recorded"));
        let relabelled = good.replacen("0.1.0", "0.1.1", 1);
        assert!(found(&relabelled, None)[0].contains("recorded for 0.1.1, but first shipped in"));

        // A record no tag confirms is allowed only for the version being released.
        let (next, _) = record_release(
            &good,
            &with_new_entry().replace(
                "\"key_rejects\": []",
                "\"key_rejects\": [{\"name\": \"r\"}]",
            ),
            v("0.2.0"),
        )
        .unwrap();
        assert_eq!(found(&next, Some("0.2.0")), Vec::<String>::new());
        assert!(found(&next, None)[0].contains("no release tag has it"));
        assert!(found(&next, Some("0.1.2"))[0].contains("no release tag has it"));
    }

    #[test]
    fn preparing_a_release_records_its_new_entries() {
        let old = baseline(FILE, "0.1.0");
        assert_eq!(
            record_release(&old, FILE, v("0.1.1")).unwrap(),
            (old.clone(), 0)
        );
        assert!(check_release(&old, FILE, v("0.1.1")).is_empty());

        let text = with_new_entry();
        assert!(check_release(&old, &text, v("0.1.1"))[0].contains("'new' would ship in 0.1.1"));
        let (new, added) = record_release(&old, &text, v("0.1.1")).unwrap();
        assert_eq!(added, 1);
        // Existing records are kept byte for byte.
        let line = new.strip_prefix(&old).unwrap();
        assert!(line.starts_with("0.1.1 PQE1 vectors new "), "{line}");
        assert!(check_release(&new, &text, v("0.1.1")).is_empty());

        let changed = text.replace("\"01\"", "\"03\"");
        assert!(record_release(&old, &changed, v("0.1.1")).is_err());
        assert!(!check_release(&new, &changed, v("0.1.1")).is_empty());
    }

    /// The check itself, on the committed files. It needs no tags, so it runs everywhere.
    #[test]
    fn released_entries_are_unchanged() {
        let file = |name: &str| read(&root().join(name)).unwrap();
        let records = parse_baseline(&file(FILE_BASELINE)).unwrap();
        let first = records.values().filter(|r| r.release == v("0.1.0"));
        assert_eq!(first.count(), 95, "0.1.0 shipped 95 entries");
        let found = entries(FILE_VECTORS, &file(FILE_VECTORS)).unwrap();
        assert_eq!(compare(&records, &found).0, Vec::<String>::new());
    }
}
