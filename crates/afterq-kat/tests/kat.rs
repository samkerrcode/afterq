//! Runs the complete known-answer suite as part of `cargo test`.

use afterq_kat::{NOT_SERVED, backend_under_test, run, vectors_dir};

#[test]
fn known_answer_tests_pass() {
    let report = run(backend_under_test(), &vectors_dir()).expect("manifest loads");
    let mut text = String::new();
    report.write(&mut text, true).unwrap();
    assert_eq!(report.failed(), 0, "known-answer failures:\n{text}");
    for file in &report.files {
        // Every file must exercise the backend: a file that silently skips everything
        // would hide a broken mapping.
        assert!(
            file.tally.passed > 0,
            "{} ran no checks:\n{text}",
            file.file
        );
        // The rustcrypto backend serves every algorithm in the registry.
        assert!(
            !file
                .tally
                .skips
                .keys()
                .any(|reason| reason.contains(NOT_SERVED)),
            "{} has algorithms the backend does not serve:\n{text}",
            file.file
        );
    }
}
