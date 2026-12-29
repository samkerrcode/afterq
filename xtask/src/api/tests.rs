//! Tests of the API check on recorded output of cargo-semver-checks 0.52.0 (`fixtures/` is
//! complete, with only the checkout's directory replaced; the rest is shortened), and of the
//! baseline and list rules.

use super::*;
use crate::history::tests::at;

/// `afterq-core` with `Status` reordered and a variant added, in a directory with a space: two
/// lints fail and one warns.
const MIXED_STDOUT: &str = include_str!("fixtures/mixed.stdout.txt");
const MIXED_STDERR: &str = include_str!("fixtures/mixed.stderr.txt");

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
        parse_findings("afterq", Some(0), "", STDERR_CLEAN),
        Ok(Vec::new())
    );
    assert_eq!(
        parse_findings("afterq", Some(100), STDOUT_FINDINGS, STDERR_FINDINGS).unwrap(),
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
    let found = parse_findings("afterq-core", Some(0), stdout, stderr).unwrap();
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
fn mixed_failures_and_warnings_are_all_read() {
    let found = parse_findings("afterq-core", Some(100), MIXED_STDOUT, MIXED_STDERR).unwrap();
    let found: Vec<(&str, &str)> = found
        .iter()
        .map(|f| (f.lint.as_str(), f.item.as_str()))
        .collect();
    let file = "crates/afterq-core/src/registry.rs";
    let reordered = "partial_ord_enum_variants_reordered";
    let discriminant = "enum_no_repr_variant_discriminant_changed";
    let expected = [
        (
            discriminant,
            format!("variant Status::Deprecated 2 -> 3 in {file}"),
        ),
        (
            discriminant,
            format!("variant Status::Forbidden 3 -> 2 in {file}"),
        ),
        (
            "enum_variant_added",
            format!("variant Status:Retired in {file}"),
        ),
        (
            reordered,
            format!("Status::Deprecated moved from position 3 to 4, in {file}"),
        ),
        (
            reordered,
            format!("Status::Forbidden moved from position 4 to 3, in {file}"),
        ),
    ];
    let expected: Vec<(&str, &str)> = expected.iter().map(|(l, i)| (*l, i.as_str())).collect();
    assert_eq!(found, expected);
}

#[test]
fn output_that_does_not_add_up_is_an_error() {
    let clean = |summary: &str| STDERR_CLEAN.replace("235 checks: 235 pass, 44 skip", summary);
    let mixed = |from: &str, to: &str| {
        assert!(MIXED_STDERR.contains(from), "{from}");
        MIXED_STDERR.replace(from, to)
    };
    let (ok, failed) = (Some(0), Some(100));
    for (case, exit, stderr) in [
        ("no output", ok, String::new()),
        (
            "another crate",
            ok,
            STDERR_CLEAN.replace("afterq v", "afterq-core v"),
        ),
        ("two crates", ok, format!("{STDERR_CLEAN}{STDERR_CLEAN}")),
        ("no summary", ok, STDERR_CLEAN.replace("Checked", "Checkd")),
        ("no counts", ok, clean("fine")),
        ("no check ran", ok, clean("0 checks: 0 pass, 279 skip")),
        ("wrong total", ok, clean("235 checks: 234 pass, 44 skip")),
        ("not a number", ok, clean("235 checks: many pass, 44 skip")),
        (
            "unknown count",
            ok,
            clean("235 checks: 235 pass, 1 error, 44 skip"),
        ),
        ("no skip count", ok, clean("235 checks: 235 pass")),
        ("failed without findings", failed, STDERR_CLEAN.into()),
        ("tool error", Some(101), STDERR_CLEAN.into()),
        ("ended by a signal", None, STDERR_CLEAN.into()),
        ("findings not printed", failed, STDERR_FINDINGS.into()),
    ] {
        let result = parse_findings("afterq", exit, "", &stderr);
        assert!(result.is_err(), "{case}: {result:?}");
    }
    for (case, exit, stderr) in [
        ("passed with failures", ok, MIXED_STDERR.to_owned()),
        ("tool error", Some(101), MIXED_STDERR.to_owned()),
        ("ended by a signal", None, MIXED_STDERR.to_owned()),
        // As many lints in all, but not of each kind.
        (
            "warning as failure",
            failed,
            mixed("2 fail, 1 warn", "3 fail, 0 warn"),
        ),
        (
            "failure as warning",
            failed,
            mixed("2 fail, 1 warn", "1 fail, 2 warn"),
        ),
        (
            "one too few",
            failed,
            mixed("232 pass, 2 fail", "233 pass, 1 fail"),
        ),
        ("wrong total", failed, mixed("232 pass", "233 pass")),
        (
            "no warnings counted",
            failed,
            mixed("2 fail, 1 warn", "3 fail"),
        ),
        (
            "findings not counted",
            ok,
            mixed("232 pass, 2 fail, 1 warn", "235 pass"),
        ),
    ] {
        let result = parse_findings("afterq-core", exit, MIXED_STDOUT, &stderr);
        assert!(result.is_err(), "{case}: {result:?}");
    }
    // An item in a layout this parser doesn't know, and a lint without items.
    let odd = STDOUT_FINDINGS.replace("  feature test-support", "{ \"name\": 1 }");
    assert!(parse_findings("afterq", failed, &odd, STDERR_FINDINGS).is_err());
    let empty = STDOUT_FINDINGS.replace("  feature test-support in the package's Cargo.toml", "");
    assert!(parse_findings("afterq", failed, &empty, STDERR_FINDINGS).is_err());
}

#[test]
fn locations_are_shortened() {
    // The same finding from different checkouts.
    for root in [
        "/x",
        "/home/me/my projects/after q",
        "/crates/afterq",
        r"C:\src\afterq",
        r"D:\My Code\afterq",
        r"\\server\share\afterq",
    ] {
        let separator = if root.starts_with('/') { "/" } else { r"\" };
        let path = ["crates", "a", "src", "b.rs"].join(separator);
        let line = format!("  fn a::b in file {root}{separator}{path}:12");
        assert_eq!(
            without_locations(&line),
            "fn a::b in file crates/a/src/b.rs"
        );
        let two = format!("m in {root}{separator}{path}:1, {root}{separator}{path}:20");
        assert_eq!(
            without_locations(&two),
            "m in crates/a/src/b.rs, crates/a/src/b.rs"
        );
    }
    for (line, expected) in [
        (
            "a in /x/crates/c/d.rs:12 now  b",
            "a in crates/c/d.rs now b",
        ),
        ("variant A::B:3 changed", "variant A::B:3 changed"),
        ("f in /elsewhere/x.rs:9", "f in /elsewhere/x.rs"),
        ("é takes /, not a path", "é takes /, not a path"),
        ("", ""),
    ] {
        assert_eq!(without_locations(line), expected);
    }
}

/// The table in docs/RELEASING.md › Which release is the baseline; `history` has the rest.
#[test]
fn the_baseline_release() {
    for (case, version, changelog, tags, release, releasing) in [
        (
            "main",
            "0.1.1",
            &["0.1.1", "0.1.0"][..],
            &["0.1.0*", "0.1.1*"][..],
            "0.1.1",
            None,
        ),
        (
            "release PR",
            "0.2.0",
            &["0.2.0", "0.1.1", "0.1.0"],
            &["0.1.0*", "0.1.1*"],
            "0.1.1",
            Some("0.2.0"),
        ),
        (
            "tag run",
            "0.2.0",
            &["0.2.0", "0.1.1", "0.1.0"],
            &["0.1.0*", "0.1.1*", "0.2.0@"],
            "0.1.1",
            Some("0.2.0"),
        ),
        (
            "after the release",
            "0.2.0",
            &["0.2.0", "0.1.1", "0.1.0"],
            &["0.1.0*", "0.1.1*", "0.2.0*"],
            "0.2.0",
            None,
        ),
        (
            "hotfix PR",
            "0.1.2",
            &["0.1.2", "0.1.1", "0.1.0"],
            &["0.1.0*", "0.1.1*", "0.2.0"],
            "0.1.1",
            Some("0.1.2"),
        ),
        (
            "hotfix back on main",
            "0.1.2",
            &["0.1.2", "0.1.1", "0.1.0"],
            &["0.1.0*", "0.1.1*", "0.1.2"],
            "0.1.2",
            None,
        ),
    ] {
        let history = at(version, changelog, tags).unwrap();
        let expected = Baseline {
            release: v(release),
            releasing: releasing.map(v),
        };
        assert_eq!(baseline(&history), Ok(expected), "{case}");
    }
    // The first release has nothing to be compared with.
    assert!(baseline(&at("0.1.0", &["0.1.0"], &["0.1.0@"]).unwrap()).is_err());
}

/// `finding` in the given configurations, as the runs report it.
fn found(finding: Finding, configurations: &[&str]) -> Findings {
    let configurations = configurations.iter().map(|c| (*c).to_owned()).collect();
    Findings::from([(finding, configurations)])
}

fn list(records: &[&str]) -> String {
    format!(
        "{{\"about\": \"x\", \"findings\": [{}]}}",
        records.join(",")
    )
}

const BREAK: &str = r#"{"baseline": "0.1.1", "release": "0.2.0", "crate": "afterq",
    "configurations": ["default", "std"], "lint": "function_missing",
    "item": "function afterq::hpke::open_base, previously in file crates/afterq/src/hpke.rs",
    "breaking": "`afterq::hpke` is private"}"#;
const INTERNAL: &str = r#"{"baseline": "0.2.0", "release": "0.2.1", "crate": "afterq-core",
    "configurations": ["default"], "lint": "trait_method_added", "item": "trait X", "internal": "a backend trait"}"#;

#[test]
fn every_finding_needs_an_exact_record() {
    let next = Baseline {
        release: v("0.1.1"),
        releasing: None,
    };
    let breaking = ["`afterq::hpke` is private. Use `seal`.".to_owned()];
    let problems = |records: &str, baseline: &Baseline, breaking: &[String]| {
        judge(
            &found(open_base(), &["default", "std"]),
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
        BREAK
            .replace("\"afterq\"", "\"afterq-core\"")
            .replace(", \"std\"", ""),
    ] {
        let two = problems(&list(&[&other]), &next, &breaking);
        assert!(
            two.len() == 2 && two[1].contains("stale"),
            "{other}: {two:?}"
        );
    }
    // It must quote exactly one Breaking entry, and be for a breaking release.
    one(
        problems(&list(&[BREAK]), &next, &[]),
        "but 0 `**Breaking:**`",
    );
    let two = [breaking[0].clone(), breaking[0].clone()];
    one(
        problems(&list(&[BREAK]), &next, &two),
        "but 2 `**Breaking:**`",
    );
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
    assert!(judge(&Findings::new(), &records, &baseline, &[]).is_empty());
    // Nor do they accept anything.
    let open_base = found(open_base(), &["default", "std"]);
    assert_eq!(judge(&open_base, &records, &baseline, &[]).len(), 1);
    // Also after a hotfix: the break has to be accepted again, against 0.1.2.
    let hotfix = Baseline {
        release: v("0.1.2"),
        releasing: None,
    };
    let breaking = ["`afterq::hpke` is private.".to_owned()];
    let problems = judge(&open_base, &records, &hotfix, &breaking);
    assert!(
        problems.len() == 1 && problems[0].contains("not listed"),
        "{problems:?}"
    );
    let renewed = BREAK.replace("0.1.1", "0.1.2");
    let records = parse_records(&list(&[BREAK, &renewed])).unwrap();
    assert!(judge(&open_base, &records, &hotfix, &breaking).is_empty());
}

/// For example, a function that became `std`-only, and was later removed.
#[test]
fn a_finding_that_affects_other_configurations_is_reviewed_again() {
    let next = Baseline {
        release: v("0.1.1"),
        releasing: None,
    };
    let breaking = ["`afterq::hpke` is private".to_owned()];
    let default_only = BREAK.replace(", \"std\"", "");
    for (record, configurations, accepted) in [
        (BREAK, &["default", "std"][..], true),
        (&default_only, &["default"], true),
        (&default_only, &["default", "std"], false),
        (BREAK, &["default"], false),
    ] {
        let records = parse_records(&list(&[record])).unwrap();
        let findings = found(open_base(), configurations);
        let problems = judge(&findings, &records, &next, &breaking);
        assert_eq!(problems.is_empty(), accepted, "{configurations:?}");
        assert!(accepted || (problems.len() == 1 && problems[0].contains("review it again")));
    }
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
        judge(
            &found(trait_x.clone(), &["default"]),
            &records,
            &baseline,
            &[],
        )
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
        list(&[&BREAK.replace("\"crate\": \"afterq\"", "\"crate\": \"afterq-core\"")]),
        list(&[&BREAK.replace("[\"default\", \"std\"]", "[]")]),
        list(&[&BREAK.replace("[\"default\", \"std\"]", "\"std\"")]),
        list(&[&BREAK.replace("[\"default\", \"std\"]", "[\"std\", \"default\"]")]),
        list(&[&BREAK.replace("[\"default\", \"std\"]", "[\"std\", \"std\"]")]),
        list(&[&BREAK.replace("[\"default\", \"std\"]", "[\"std\", 1]")]),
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
    for (finding, configurations) in [
        (open_base(), vec!["default".to_owned(), "std".to_owned()]),
        (
            finding("afterq", "lint", "a \"quoted\" \\ item\twith a tab"),
            vec!["std".to_owned()],
        ),
    ] {
        let text = list(&[&suggested_record(&finding, &configurations, &baseline)]);
        let record = parse_records(&text).unwrap().remove(0);
        assert_eq!(record.finding, finding);
        assert_eq!(record.configurations, configurations);
    }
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

/// The docs-only rule of the `changes` job, run from the workflow file itself: a change to a
/// Markdown file that a check reads must run the checks.
#[cfg(unix)]
#[test]
fn ci_runs_the_checks_for_markdown_they_read() {
    let workflow = read(&root().join(".github/workflows/ci.yml")).unwrap();
    let start = workflow.find("          docs_only() {").unwrap();
    let end = start + workflow[start..].find("\n          }\n").unwrap();
    let function = format!("{}\n}}\n", &workflow[start..end]);
    for (files, expected) in [
        (&["README.md"][..], "true"),
        (&["docs/DESIGN.md", "docs/RELEASING.md"], "true"),
        (&["CHANGELOG.md"], "false"),
        (&["README.md", "CHANGELOG.md"], "false"),
        (&["docs/SPEC.md"], "false"),
        (&["README.md", "Cargo.toml"], "false"),
        (&["compat/api-findings.json"], "false"),
        (&[], "false"),
    ] {
        let output = Command::new("bash")
            .args([
                "-c",
                &format!("{function}printf '%s\\0' \"$@\" | docs_only"),
                "ci",
            ])
            .args(files)
            .output()
            .unwrap();
        // Without arguments, `printf` still prints one empty name: not Markdown either.
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            expected,
            "{files:?}"
        );
    }
}
