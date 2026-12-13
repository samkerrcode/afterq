//! `BackendInfo` must report the library versions actually compiled in, and every
//! identifier it lists must be served.

use afterq_core::Backend;
use afterq_core::hazmat::DerandBackend;

const MANIFEST_DIR: &str = env!("CARGO_MANIFEST_DIR");

/// Whether this crate is being built inside the AfterQ repository, where the workspace
/// `Cargo.lock` is two directories up. False for the published package unpacked on its own
/// (for example by a distribution packager running `cargo test`).
fn in_repository() -> bool {
    let here = std::path::Path::new(MANIFEST_DIR).canonicalize();
    let in_repo = std::path::Path::new(MANIFEST_DIR)
        .join("../../crates/afterq-backend-rustcrypto")
        .canonicalize();
    matches!((here, in_repo), (Ok(a), Ok(b)) if a == b)
}

/// Versions of `name` recorded in the workspace `Cargo.lock`.
fn locked_versions(name: &str) -> Vec<String> {
    let lock = std::fs::read_to_string(format!("{MANIFEST_DIR}/../../Cargo.lock"))
        .expect("Cargo.lock is committed at the workspace root");
    let mut versions = Vec::new();
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line == format!("name = \"{name}\"")
            && let Some(version) = lines.next().and_then(|l| l.strip_prefix("version = "))
        {
            versions.push(version.trim_matches('"').to_owned());
        }
    }
    versions
}

#[test]
fn component_versions_match_cargo_lock() {
    if !in_repository() {
        eprintln!("not in the AfterQ repository: no workspace Cargo.lock to compare with");
        return;
    }
    let info = afterq_backend_rustcrypto::backend().info();
    for component in info.components {
        let locked = locked_versions(component.name);
        assert_eq!(
            locked,
            vec![component.version.to_owned()],
            "BackendInfo says {} {}, Cargo.lock has {:?}",
            component.name,
            component.version,
            locked
        );
    }
}

#[test]
fn listed_algorithms_are_served() {
    let backend = afterq_backend_rustcrypto::backend();
    let info = backend.info();
    assert_eq!(info.name, "rustcrypto");
    for &id in info.kems {
        assert_eq!(backend.kem(id).unwrap().info().id, id);
    }
    for &id in info.deterministic_kems {
        assert_eq!(backend.kem_derand(id).unwrap().info().id, id);
    }
    for &id in info.aeads {
        assert_eq!(backend.aead(id).unwrap().info().id, id);
    }
    for &id in info.kdfs {
        assert_eq!(backend.kdf(id).unwrap().info().id, id);
    }
    for &id in info.macs {
        assert_eq!(backend.mac(id).unwrap().info().id, id);
    }
    for &id in info.hashes {
        assert_eq!(backend.hash(id).unwrap().info().id, id);
    }
    assert!(info.sigs.is_empty());
}
