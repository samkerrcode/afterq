//! The public API as another crate sees it (DESIGN.md › Public API surface).
//!
//! `cargo xtask api` compares the API with the last release, but `cargo-semver-checks` does not
//! see everything (docs/RELEASING.md › Compatibility checks in CI). This file covers
//! the main gaps: the re-exports at the crate root, the types of constants and fields, and the
//! signatures of the main functions. Most of it is checked by compiling.
//!
//! If a change here is needed to make it compile, that change breaks callers too: it needs a
//! **Breaking** entry in CHANGELOG.md.

// Every type re-exported at the crate root, by name, so that dropping one fails here. The
// functions and constants are used below.
use afterq::armor::Label;
use afterq::{
    AeadId, BackendInfo, Class, Component, Detached, Error, ExtensionType, FINGERPRINT_LEN,
    Fingerprint, HashId, KdfId, KemId, KeyEncoding, KeySet, Keys, MAX_CONTEXT_LEN, MAX_RECIPIENTS,
    MacId, OpenPolicy, Opener, ProfileId, PublicKey, Result, SealPolicy, Sealer, SecretKey,
    SecretVec, SigId, StanzaType, Status, Suite, ValidatedModule,
};

/// Compiles if `T` names one type: that is the whole check.
fn named<T>() {}

/// Names that `afterq` must not export: the backend interface, the primitives and HPKE.
///
/// The test below imports everything from both this module and `afterq`. If `afterq` exported
/// one of these names too, using it would be ambiguous and would not compile. Unlike a
/// `compile_fail` doctest, this can't pass because of an unrelated error.
mod not_exported {
    pub mod hpke {
        pub const ABSENT: () = ();
    }
    pub mod primitives {
        pub const ABSENT: () = ();
    }
    pub mod secret {
        pub const ABSENT: () = ();
    }
    pub struct Backend;
    pub struct BackendFacts;
    pub struct SharedSecret;
    pub fn backend() {}
    pub fn ct_eq() {}
}

#[test]
fn internal_items_are_not_exported() {
    #[allow(unused_imports)]
    use afterq::*;
    use not_exported::*;

    let () = hpke::ABSENT;
    let () = primitives::ABSENT;
    let () = secret::ABSENT;
    // As types: a trait or a struct with fields would not clash with a value of its name.
    named::<Backend>();
    named::<BackendFacts>();
    named::<SharedSecret>();
    backend();
    ct_eq();
}

#[test]
fn constants_have_their_types() {
    let version: &'static str = afterq::VERSION;
    assert_eq!(version, env!("CARGO_PKG_VERSION"));

    // Behind another reference, so that a reference to an array does not coerce to a slice.
    let suites: &&'static [Suite] = &Suite::ALL;
    assert!(suites.contains(&Suite::Default));
    let labels: &&'static [Label] = &Label::ALL;
    assert!(labels.contains(&Label::EncryptedFile));

    let _: [usize; 3] = [FINGERPRINT_LEN, MAX_CONTEXT_LEN, MAX_RECIPIENTS];
}

#[test]
fn backend_info_has_its_fields() {
    let info: &'static BackendInfo = afterq::backend_info();
    let _: [&'static str; 4] = [info.name, info.summary, info.build, info.rng];
    let _: (&'static [KemId], &'static [KemId]) = (info.kems, info.deterministic_kems);
    let _: (&'static [AeadId], &'static [KdfId]) = (info.aeads, info.kdfs);
    let _: (&'static [MacId], &'static [HashId]) = (info.macs, info.hashes);
    let _: &'static [SigId] = info.sigs;

    let components: &'static [Component] = info.components;
    assert!(!components.is_empty());
    for c in components {
        let _: [&'static str; 3] = [c.name, c.version, c.provides];
    }
    let module: Option<ValidatedModule> = info.module;
    if let Some(m) = module {
        let _: [&'static str; 3] = [m.name, m.version, m.configuration];
    }
}

#[test]
fn identifiers_lead_to_the_registry() {
    let kem: &afterq::registry::KemInfo = KemId::X_WING.info().expect("registered");
    let (class, status): (Class, Status) = (kem.class, kem.status);
    assert!(class.counts_as_post_quantum());
    assert_eq!(status, Status::Experimental);

    // The other identifier types.
    named::<ExtensionType>();
    named::<KeyEncoding>();
    named::<ProfileId>();
    named::<StanzaType>();
}

/// Issue #69: a stream can be sealed or opened partly on one thread and partly on another.
#[test]
fn streams_and_keys_can_cross_threads() {
    fn send<T: Send>() {}
    fn send_sync<T: Send + Sync>() {}

    send::<Sealer>();
    send::<Opener<'_>>();
    send_sync::<SecretKey>();
    send_sync::<KeySet>();
    // The bound that `Opener` relies on.
    send::<&dyn Keys>();
    #[cfg(feature = "std")]
    open_reader_is_send::<std::io::Empty>();
}

/// For every `Send` reader, `Sync` or not: the body must compile for any such `R`.
#[cfg(feature = "std")]
fn open_reader_is_send<R: std::io::Read + Send>() {
    fn send<T: Send>() {}
    send::<afterq::io::OpenReader<'_, R>>();
}

/// Issue #68: publishing a file reports a hidden name that may remain.
#[cfg(feature = "std")]
#[test]
fn publishing_keeps_its_signatures() {
    use afterq::io::{OpenFileOutcome, Overwrite, PublishOutcome, StagedFile, open_to_path};
    use std::io::{self, Empty};
    use std::path::{Path, PathBuf};

    type Publish = fn(StagedFile, Overwrite) -> io::Result<PublishOutcome>;
    type OpenToPath =
        fn(&dyn Keys, &[u8], &OpenPolicy, Empty, &Path, Overwrite) -> io::Result<OpenFileOutcome>;
    let _: Publish = StagedFile::publish;
    type Checked = fn(StagedFile, Overwrite, fn() -> io::Result<()>) -> io::Result<PublishOutcome>;
    let _: Checked = StagedFile::publish_checked;
    let _: OpenToPath = open_to_path;
    let _ = |outcome: OpenFileOutcome| -> (u64, Option<PathBuf>) {
        (outcome.bytes_written, outcome.publication.leftover)
    };
}

type NewSealer = fn(Suite, &[&PublicKey], &[u8], &SealPolicy) -> Result<Sealer>;
type NewOpener<'k> = fn(&'k dyn Keys, &[u8], &OpenPolicy) -> Result<Opener<'k>>;
type SealFn<T> = fn(Suite, &[&PublicKey], &[u8], &SealPolicy, &[u8]) -> Result<T>;
type OpenFn = fn(&dyn Keys, &[u8], &OpenPolicy, &[u8]) -> Result<Vec<u8>>;
type OpenDetachedFn = fn(&dyn Keys, &[u8], &OpenPolicy, &[u8], &[u8]) -> Result<Vec<u8>>;

#[test]
fn sealing_and_opening_keep_their_signatures() {
    let seal: SealFn<Vec<u8>> = afterq::seal;
    let seal_detached: SealFn<Detached> = afterq::seal_detached;
    let open: OpenFn = afterq::open;
    let open_detached: OpenDetachedFn = afterq::open_detached;
    let _: [NewSealer; 2] = [Sealer::new, Sealer::new_detached];
    let _: NewOpener<'_> = Opener::new;

    let key = SecretKey::generate_for(Suite::Default).unwrap();
    let to: &[&PublicKey] = &[key.public_key()];
    let allow = SealPolicy::allow_experimental();
    let policy = OpenPolicy::default();

    let envelope = seal(Suite::Default, to, b"ctx", &allow, b"data").unwrap();
    assert_eq!(open(&key, b"ctx", &policy, &envelope).unwrap(), b"data");
    let wrong: Result<Vec<u8>> = open(&key, b"other", &policy, &envelope);
    assert_eq!(wrong, Err(Error::Crypto));

    let Detached { header, payload } =
        seal_detached(Suite::Default, to, b"ctx", &allow, b"data").unwrap();
    assert_eq!(
        open_detached(&key, b"ctx", &policy, &header, &payload).unwrap(),
        b"data"
    );

    // Exported secrets are `SecretVec`, and a `KeySet` is a key source like one key.
    let seed: SecretVec = key.to_seed().unwrap();
    let copy = SecretKey::from_seed(key.kem(), seed.expose_secret()).unwrap();
    let fingerprint: &Fingerprint = copy.fingerprint();
    assert_eq!(fingerprint, key.fingerprint());
    let keys: KeySet = [copy].into_iter().collect();
    assert_eq!(open(&keys, b"ctx", &policy, &envelope).unwrap(), b"data");
}
