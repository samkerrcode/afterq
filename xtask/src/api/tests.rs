//! Tests of the API check on recorded output of cargo-semver-checks 0.52.0 (paths shortened),
//! and of the baseline and list rules.

use super::*;

const STDERR_CLEAN: &str = "    Checking afterq v0.1.1 -> v0.1.1 (assume patch change)
     Checked [   0.037s] 235 checks: 235 pass, 44 skip
     Summary no semver update required
    Finished [  29.832s] afterq
";
const STDERR_FINDINGS: &str = "    Checking afterq v0.1.1 -> v0.1.1 (assume patch change)
     Checked [   0.031s] 235 checks: 233 pass, 2 fail, 0 warn, 44 skip

     Summary semver requires new major version: 2 major and 0 minor checks failed
    Finished [  20.246s] afterq
";
const STDOUT_FINDINGS: &str = "
--- failure feature_missing: package feature removed or renamed ---

Description:
A feature has been removed from this package's Cargo.toml.
        ref: https://doc.rust-lang.org/cargo/reference/semver.html#cargo-feature-remove
       impl: https://github.com/obi1kenobi/cargo-semver-checks/tree/v0.52.0/src/lints/feature_missing.ron

Failed in:
  feature test-support in the package's Cargo.toml

--- failure function_missing: pub fn removed or renamed ---

Description:
A publicly-visible function cannot be imported by its prior path.
        ref: https://doc.rust-lang.org/cargo/reference/semver.html#item-remove
       impl: https://github.com/obi1kenobi/cargo-semver-checks/tree/v0.52.0/src/lints/function_missing.ron

Failed in:
  function afterq::hpke::open_base, previously in file /r/target/api/0/semver-checks/git-c243/47af/crates/afterq/src/hpke.rs:146
  function afterq::open_detached, previously in file /r/target/api/0/semver-checks/git-c243/47af/crates/afterq/src/envelope.rs:592
";

fn v(text: &str) -> Version {
    Version::parse(text).unwrap()
}

fn finding(package: &str, lint: &str, item: &str) -> Finding {
    Finding {
        package: package.into(),
        lint: lint.into(),
        item: item.into(),
    }
}

fn open_base() -> Finding {
    finding(
        "afterq",
        "function_missing",
        "function afterq::hpke::open_base, previously in file crates/afterq/src/hpke.rs",
    )
}

#[test]
fn findings_are_read_from_the_output() {
    assert_eq!(
        parse_findings("afterq", true, "", STDERR_CLEAN),
        Ok(Vec::new())
    );
    assert_eq!(
        parse_findings("afterq", false, STDOUT_FINDINGS, STDERR_FINDINGS).unwrap(),
        [
            finding(
                "afterq",
                "feature_missing",
                "feature test-support in the package's Cargo.toml"
            ),
            open_base(),
            finding(
                "afterq",
                "function_missing",
                "function afterq::open_detached, previously in file crates/afterq/src/envelope.rs"
            ),
        ]
    );
}

#[test]
fn warnings_are_findings_and_repeats_are_not() {
    let stderr = "Checking afterq-core v0.1.1 -> v0.1.1 (assume patch change)
     Checked [   0.097s] 235 checks: 234 pass, 0 fail, 1 warn, 44 skip\n";
    let stdout = "--- warning enum_variant_added: enum variant added on exhaustive enum ---\n
Failed in:
  variant Status:Retired in /r/crates/afterq-core/src/registry.rs:80
  variant Status:Retired in /r/crates/afterq-core/src/registry.rs:80
  variant Status:Retired in /r/crates/afterq-core/src/registry.rs:95\n";
    let found = parse_findings("afterq-core", true, stdout, stderr).unwrap();
    let items: Vec<&str> = found.iter().map(|f| f.item.as_str()).collect();
    // Printed twice for one place: once. Another place: a finding of its own.
    assert_eq!(
        items,
        [
            "variant Status:Retired in crates/afterq-core/src/registry.rs",
            "variant Status:Retired in crates/afterq-core/src/registry.rs (another, 2)",
        ]
    );
}

#[test]
fn output_that_does_not_add_up_is_an_error() {
    let cases = [
        ("no output", true, "", ""),
        (
            "another crate",
            true,
            "",
            "Checking afterq-core v0.1.1\nChecked [ 1s] 2 checks: 2 pass",
        ),
        ("no summary", true, "", "Checking afterq v0.1.1 -> v0.1.1\n"),
        (
            "no counts",
            true,
            "",
            "Checking afterq v0.1.1\nChecked [ 1s] fine\n",
        ),
        ("failed without findings", false, "", STDERR_CLEAN),
        (
            "passed with findings",
            true,
            STDOUT_FINDINGS,
            STDERR_FINDINGS,
        ),
        ("findings not printed", false, "", STDERR_FINDINGS),
        ("findings not counted", false, STDOUT_FINDINGS, STDERR_CLEAN),
    ];
    for (case, success, stdout, stderr) in cases {
        let result = parse_findings("afterq", success, stdout, stderr);
        assert!(result.is_err(), "{case}: {result:?}");
    }
    // An item in a layout this parser doesn't know, and a lint without items.
    let odd = STDOUT_FINDINGS.replace("  feature test-support", "{ \"name\": 1 }");
    assert!(parse_findings("afterq", false, &odd, STDERR_FINDINGS).is_err());
    let empty = STDOUT_FINDINGS.replace("  feature test-support in the package's Cargo.toml", "");
    assert!(parse_findings("afterq", false, &empty, STDERR_FINDINGS).is_err());
}

#[test]
fn locations_are_shortened() {
    for (line, expected) in [
        (
            "  a::b in /x/crates/c/src/d.rs:12",
            "a::b in crates/c/src/d.rs",
        ),
        (
            "m in /x/crates/a/src/b.rs:1, /y/crates/c/src/d.rs:2",
            "m in crates/a/src/b.rs, crates/c/src/d.rs",
        ),
        ("variant A::B:3 changed", "variant A::B:3 changed"),
        ("f in /elsewhere/x.rs:9", "f in /elsewhere/x.rs"),
    ] {
        assert_eq!(without_locations(line), expected);
    }
}

/// The table in docs/RELEASING.md › Which release is the baseline.
#[test]
fn the_baseline_release() {
    let at = |version: &str, releases: &[&str], tag| {
        let releases: Vec<Version> = releases.iter().map(|r| v(r)).collect();
        baseline(v(version), &releases, tag)
    };
    let expect = |release: &str, releasing: Option<&str>| {
        Ok(Baseline {
            release: v(release),
            releasing: releasing.map(v),
        })
    };
    let released = ["0.1.1", "0.1.0"];
    // A normal PR, or main.
    assert_eq!(at("0.1.1", &released, Some(false)), expect("0.1.1", None));
    // A release PR: prepared, not tagged.
    let prepared = ["0.2.0", "0.1.1", "0.1.0"];
    assert_eq!(at("0.2.0", &prepared, None), expect("0.1.1", Some("0.2.0")));
    // The tag run.
    assert_eq!(
        at("0.2.0", &prepared, Some(true)),
        expect("0.1.1", Some("0.2.0"))
    );
    // A hotfix branch from v0.1.1, before and after preparing 0.1.2, and its tag. Later
    // releases on main play no part.
    let hotfix = ["0.1.2", "0.1.1", "0.1.0"];
    assert_eq!(at("0.1.1", &released, Some(false)), expect("0.1.1", None));
    assert_eq!(at("0.1.2", &hotfix, None), expect("0.1.1", Some("0.1.2")));
    assert_eq!(
        at("0.1.2", &hotfix, Some(true)),
        expect("0.1.1", Some("0.1.2"))
    );
    // Partly prepared, or the first release.
    assert!(at("0.2.0", &released, None).is_err());
    assert!(at("0.1.0", &["0.1.0"], None).is_err());
}

fn list(records: &[&str]) -> String {
    format!(
        "{{\"about\": \"x\", \"findings\": [{}]}}",
        records.join(",")
    )
}

const BREAK: &str = r#"{"baseline": "0.1.1", "release": "0.2.0", "crate": "afterq",
    "lint": "function_missing",
    "item": "function afterq::hpke::open_base, previously in file crates/afterq/src/hpke.rs",
    "breaking": "`afterq::hpke` is private"}"#;
const INTERNAL: &str = r#"{"baseline": "0.2.0", "release": "0.2.1", "crate": "afterq-core",
    "lint": "trait_method_added", "item": "trait X", "internal": "a backend trait"}"#;

#[test]
fn every_finding_needs_an_exact_record() {
    let next = Baseline {
        release: v("0.1.1"),
        releasing: None,
    };
    let breaking = ["`afterq::hpke` is private. Use `seal`.".to_owned()];
    let problems = |records: &str, baseline: &Baseline, breaking: &[String]| {
        judge(
            &[open_base()],
            &parse_records(records).unwrap(),
            baseline,
            breaking,
        )
    };
    let one = |problems: Vec<String>, expected: &str| {
        assert!(
            problems.len() == 1 && problems[0].contains(expected),
            "{expected}: {problems:?}"
        );
    };
    one(problems(&list(&[]), &next, &breaking), "not listed");
    assert!(problems(&list(&[BREAK]), &next, &breaking).is_empty());
    // Another lint or item is another finding: the record is stale and the finding unlisted.
    for other in [
        BREAK.replace("function_missing", "function_now_doc_hidden"),
        BREAK.replace("open_base", "seal_base"),
        BREAK.replace("\"afterq\"", "\"afterq-core\""),
    ] {
        let found = problems(&list(&[&other]), &next, &breaking);
        assert!(
            found.len() == 2 && found[1].contains("stale"),
            "{other}: {found:?}"
        );
    }
    // No Breaking entry, or not a breaking release.
    one(problems(&list(&[BREAK]), &next, &[]), "CHANGELOG entry");
    let patch = BREAK.replace("0.2.0", "0.1.2");
    one(
        problems(&list(&[&patch]), &next, &breaking),
        "a patch after",
    );
    let skipped = BREAK.replace("0.2.0", "0.3.0");
    one(
        problems(&list(&[&skipped]), &next, &breaking),
        "can't follow",
    );
    // On a release PR the record must be for that release.
    let releasing = |version| Baseline {
        release: v("0.1.1"),
        releasing: Some(v(version)),
    };
    assert!(problems(&list(&[BREAK]), &releasing("0.2.0"), &breaking).is_empty());
    one(
        problems(&list(&[BREAK]), &releasing("0.1.2"), &breaking),
        "this is the release 0.1.2",
    );
}

#[test]
fn records_for_other_baselines_have_no_effect() {
    let baseline = Baseline {
        release: v("0.2.0"),
        releasing: None,
    };
    let records = parse_records(&list(&[BREAK])).unwrap();
    assert!(judge(&[], &records, &baseline, &[]).is_empty());
    // Nor do they accept anything.
    assert_eq!(judge(&[open_base()], &records, &baseline, &[]).len(), 1);
}

#[test]
fn internal_changes_are_for_afterq_core_after_0_2_0() {
    let trait_x = finding("afterq-core", "trait_method_added", "trait X");
    let judge_at = |release: &str, text: &str| {
        let baseline = Baseline {
            release: v(release),
            releasing: None,
        };
        let records = parse_records(&list(&[text])).unwrap();
        judge(std::slice::from_ref(&trait_x), &records, &baseline, &[])
    };
    assert_eq!(judge_at("0.2.0", INTERNAL), Vec::<String>::new());
    let early = INTERNAL.replace("0.2.0", "0.1.1").replace("0.2.1", "0.2.0");
    assert!(judge_at("0.1.1", &early)[0].contains("every afterq-core item is public"));
    let public = INTERNAL.replace("afterq-core", "afterq");
    assert!(parse_records(&list(&[&public])).is_err());
}

#[test]
fn malformed_lists_are_refused() {
    assert_eq!(parse_records(&list(&[BREAK, INTERNAL])).unwrap().len(), 2);
    for bad in [
        String::new(),
        "[]".into(),
        "{\"findings\": []}".into(),
        "{\"about\": \"x\", \"findings\": {}}".into(),
        list(&["1"]),
        list(&[BREAK, BREAK]),
        list(&[&BREAK.replace("0.1.1", "0.1")]),
        list(&[&BREAK.replace("\"lint\"", "\"lnt\"")]),
        list(&[&BREAK.replace("`afterq::hpke` is private", " ")]),
        list(&[&BREAK.replace("\"breaking\"", "\"internal\": \"x\", \"breaking\"")]),
        list(&[&BREAK.replace("\"breaking\"", "\"note\": \"x\", \"breaking\"")]),
        list(&[&BREAK.replace("\"crate\": \"afterq\"", "\"crate\": \"afterq-cli\"")]),
    ] {
        assert!(parse_records(&bad).is_err(), "accepted {bad}");
    }
}

#[test]
fn suggested_records_are_valid() {
    let baseline = Baseline {
        release: v("0.1.1"),
        releasing: Some(v("0.2.0")),
    };
    let text = list(&[&suggested_record(&open_base(), &baseline)]);
    assert_eq!(parse_records(&text).unwrap()[0].finding, open_base());
}

/// The committed list parses, no manifest overrides the lints, and CI installs the pinned tool.
#[test]
fn the_repository_is_in_step() {
    let file = |name: &str| read(&root().join(name)).unwrap();
    parse_records(&file(FILE_FINDINGS)).unwrap();
    check_no_overrides(&root()).unwrap();
    let pin = format!("SEMVER_CHECKS: \"{TOOL_VERSION}\"");
    assert_eq!(file(".github/workflows/ci.yml").matches(&pin).count(), 1);
}
