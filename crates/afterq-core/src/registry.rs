//! The algorithm registry: the single table of every algorithm, payload profile and suite.
//!
//! Everything else looks algorithms up here. Sizes, the post-quantum flag, the status and
//! the source document all come from this table, never from constants elsewhere
//! (DESIGN.md › Crypto agility). Adding an algorithm means adding an entry here,
//! implementing it in a backend and adding vectors; no wire-format parser changes.
//!
//! # Identifiers
//!
//! Each kind of primitive has its own 16-bit identifier space with the same layout
//! (decision D0.7, see [`ranges`]):
//!
//! * The **wire ID** is what AfterQ writes into files and stored keys. Where IANA has a
//!   final HPKE codepoint for the algorithm, the wire ID equals it.
//! * Algorithms whose specification, or whose HPKE binding, is still a draft get a wire
//!   ID from the [private-use range](ranges::PRIVATE_USE) and `Experimental` status.
//!   When the standard is final the algorithm gets its official ID as a **new** entry and
//!   the draft entry becomes decrypt-only. Files are never silently reinterpreted.
//! * The **HPKE ID** is a separate field. HPKE feeds its codepoints into its key schedule,
//!   so HPKE computations always use the IANA codepoint of the pinned document, even when
//!   the wire ID is a private-use value.
//! * [GREASE values](ranges::is_grease) are never assigned. Tests put them into headers
//!   so parsers keep skipping unknown identifiers correctly.
//!
//! The registry also holds the identifiers of the `PQE1` wire format that are not
//! algorithms: [recipient stanza types](StanzaType) and [header extension
//! types](ExtensionType), with the same GREASE rule.
//!
//! Every assignment here shipped in 0.1.0 and is fixed for `PQE1`: a released wire ID is
//! never reassigned or reused. Draft algorithms keep their private-use IDs until their
//! standards are final. Sources, codepoints and dates checked
//! are recorded in `docs/STANDARDS.md`; the wire format is in `docs/SPEC.md`.
//!
//! # Use and stability
//!
//! `afterq` exports this module as `afterq::registry`, for naming and describing the
//! algorithms in an envelope or a key, as `afterq inspect` does, and for listing what is
//! registered. To seal, choose a [`Suite`], not entries from here.
//!
//! What `afterq` exports is covered by semver. The contents follow the standards, so they
//! grow more often than the rest of the API: any release may add entries. A status change that
//! makes a build refuse what it used to accept waits for a minor release. The entry types and
//! the enums here are `#[non_exhaustive]`, so match with a wildcard arm.

use core::fmt;

/// Ranges shared by every 16-bit identifier space in the registry.
pub mod ranges {
    use core::ops::RangeInclusive;

    /// `0x0000` is never a valid identifier, so zeroed memory is never read as an algorithm.
    pub const RESERVED_ZERO: u16 = 0x0000;

    /// Project-assigned identifiers for algorithms that have no final IANA codepoint:
    /// drafts, and draft bindings of final algorithms. An identifier in this range is
    /// assigned once and never reused.
    pub const PRIVATE_USE: RangeInclusive<u16> = 0xFE00..=0xFEFF;

    /// The sixteen GREASE values, following the `0x?A?A` pattern of RFC 8701. They are
    /// never assigned to an algorithm.
    pub const GREASE: [u16; 16] = [
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA,
        0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
    ];

    /// Whether `value` is one of the [`GREASE`] values.
    pub const fn is_grease(value: u16) -> bool {
        (value & 0x0F0F) == 0x0A0A && (value >> 12) == ((value >> 4) & 0x0F)
    }

    /// Whether `value` is in the [`PRIVATE_USE`] range.
    pub const fn is_private_use(value: u16) -> bool {
        value >= 0xFE00 && value <= 0xFEFF
    }
}

/// The lifecycle status of an algorithm, payload profile or suite (DESIGN.md › Algorithm
/// status). Ordered from most to least acceptable, so `max` gives the worse of two.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Status {
    /// Default choices. Seal and open.
    Recommended,
    /// A draft algorithm or draft codepoint; may be removed before 1.0. Sealing needs an
    /// explicit opt-in (enforced from Phase 2).
    Experimental,
    /// Migrate away. Opening only, unless the caller opts in.
    Deprecated,
    /// Broken. Neither seal nor open, unless the caller asks for explicit legacy access.
    Forbidden,
}

impl Status {
    /// The worse (less acceptable) of two statuses.
    pub const fn worst(self, other: Status) -> Status {
        if (self as u8) >= (other as u8) {
            self
        } else {
            other
        }
    }

    /// The status name as written in the documentation.
    pub const fn name(self) -> &'static str {
        match self {
            Status::Recommended => "Recommended",
            Status::Experimental => "Experimental",
            Status::Deprecated => "Deprecated",
            Status::Forbidden => "Forbidden",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What the security of a key-establishment algorithm rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Class {
    /// Post-quantum only (for example ML-KEM).
    PostQuantum,
    /// A combination of a post-quantum and a classical component (for example X-Wing).
    Hybrid,
    /// Classical only. Rejected next to any post-quantum recipient.
    Classical,
}

impl Class {
    /// Whether the algorithm counts as post-quantum for the PQ-recipient rule
    /// (DESIGN.md › Sealing, step 4). Hybrids count; classical-only algorithms don't.
    pub const fn counts_as_post_quantum(self) -> bool {
        // Exhaustive on purpose: whoever adds a class has to decide this for it.
        match self {
            Class::PostQuantum | Class::Hybrid => true,
            Class::Classical => false,
        }
    }

    /// A short name.
    pub const fn name(self) -> &'static str {
        match self {
            Class::PostQuantum => "post-quantum",
            Class::Hybrid => "hybrid",
            Class::Classical => "classical",
        }
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A document an algorithm entry is taken from. URLs, codepoints and the date each was
/// last checked are in `docs/STANDARDS.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Source {
    /// The document's name, such as `FIPS 203` or `draft-connolly-cfrg-xwing-kem`.
    pub document: &'static str,
    /// The version or revision relied on.
    pub revision: &'static str,
}

/// How a key-derivation function is shaped (DESIGN.md › Extension points, item 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KdfShape {
    /// Extract, then expand (HKDF). `prk_len` is the length of the pseudorandom key.
    TwoStage {
        /// Length in bytes of the pseudorandom key produced by extract.
        prk_len: usize,
    },
    /// A single derive step, as in the SHAKE-based KDFs of the HPKE revisions.
    OneStage,
}

macro_rules! registry_id {
    ($(#[$doc:meta])* $Id:ident, $Info:ident, $TABLE:ident, $kind:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $Id(u16);

        impl $Id {
            /// Wraps an identifier read from the wire. Any value is accepted; use
            /// [`Self::info`] to find out whether it is registered.
            pub const fn from_u16(value: u16) -> Self {
                Self(value)
            }

            /// The identifier as written on the wire.
            pub const fn to_u16(self) -> u16 {
                self.0
            }

            /// The registry entry, or `None` if the identifier is not registered.
            pub const fn info(self) -> Option<&'static $Info> {
                let table: &'static [$Info] = $TABLE;
                let mut i = 0;
                while i < table.len() {
                    if table[i].id.0 == self.0 {
                        return Some(&table[i]);
                    }
                    i += 1;
                }
                None
            }

            /// The registry entry of an identifier that must be registered.
            ///
            /// # Panics
            /// If the identifier is not registered. In a `const` context, such as an
            /// associated constant of a typed trait, that is a compile-time error.
            pub const fn expect_info(self) -> &'static $Info {
                match self.info() {
                    Some(info) => info,
                    None => panic!(concat!($kind, " identifier is not registered")),
                }
            }

            /// Whether the identifier is in the registry.
            pub const fn is_registered(self) -> bool {
                self.info().is_some()
            }

            /// Whether the identifier is a GREASE value.
            pub const fn is_grease(self) -> bool {
                ranges::is_grease(self.0)
            }

            /// Every registered entry of this kind.
            pub fn registered() -> core::slice::Iter<'static, $Info> {
                $TABLE.iter()
            }
        }

        impl fmt::Debug for $Id {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.info() {
                    Some(info) => write!(f, "{}(0x{:04X} {})", stringify!($Id), self.0, info.name),
                    None => write!(f, "{}(0x{:04X})", stringify!($Id), self.0),
                }
            }
        }

        impl fmt::Display for $Id {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.info() {
                    Some(info) => f.write_str(info.name),
                    None if self.is_grease() => write!(f, "GREASE {} 0x{:04X}", $kind, self.0),
                    None => write!(f, "unregistered {} 0x{:04X}", $kind, self.0),
                }
            }
        }
    };
}

registry_id!(
    /// Identifies a key-encapsulation mechanism (including hybrids such as X-Wing).
    KemId,
    KemInfo,
    KEMS,
    "KEM"
);
registry_id!(
    /// Identifies an AEAD.
    AeadId,
    AeadInfo,
    AEADS,
    "AEAD"
);
registry_id!(
    /// Identifies a key-derivation function.
    KdfId,
    KdfInfo,
    KDFS,
    "KDF"
);
registry_id!(
    /// Identifies a message-authentication code.
    MacId,
    MacInfo,
    MACS,
    "MAC"
);
registry_id!(
    /// Identifies a hash function.
    HashId,
    HashInfo,
    HASHES,
    "hash"
);
registry_id!(
    /// Identifies a signature algorithm. None is registered before Phase 4.
    SigId,
    SigInfo,
    SIGS,
    "signature"
);
registry_id!(
    /// Identifies a payload profile: the KDF, payload AEAD and header MAC of an object.
    ProfileId,
    PayloadProfile,
    PROFILES,
    "payload profile"
);
registry_id!(
    /// Identifies a recipient stanza type in a `PQE1` header (docs/SPEC.md). A reader skips
    /// stanza types it does not know.
    StanzaType,
    StanzaTypeInfo,
    STANZA_TYPES,
    "stanza type"
);
registry_id!(
    /// Identifies a header extension type in a `PQE1` header (docs/SPEC.md). The top bit is
    /// the critical bit: a reader rejects a file with an unknown critical extension and
    /// skips an unknown non-critical one.
    ExtensionType,
    ExtensionTypeInfo,
    EXTENSION_TYPES,
    "extension type"
);

/// A registered KEM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KemInfo {
    /// Wire identifier.
    pub id: KemId,
    /// Human-readable name.
    pub name: &'static str,
    /// HPKE KEM identifier of the pinned document, if HPKE defines one.
    pub hpke_id: Option<u16>,
    /// Post-quantum, hybrid or classical.
    pub class: Class,
    /// Lifecycle status.
    pub status: Status,
    /// The documents this entry follows: the algorithm, then its HPKE binding.
    pub sources: &'static [Source],
    /// Encapsulation (public) key length in bytes.
    pub encapsulation_key_len: usize,
    /// Ciphertext (encapsulated key) length in bytes.
    pub ciphertext_len: usize,
    /// Shared-secret length in bytes.
    pub shared_secret_len: usize,
    /// Seed (preferred decapsulation-key encoding) length, if the algorithm has seeds.
    pub seed_len: Option<usize>,
    /// Expanded decapsulation-key length, if an expanded encoding may be imported.
    pub expanded_decapsulation_key_len: Option<usize>,
    /// Randomness consumed by one encapsulation (used by deterministic KATs).
    pub encapsulation_randomness_len: usize,
    /// The identifier hashed into a standalone key's fingerprint and `key_id`
    /// (docs/SPEC.md › Recipient keys, decision D2.2). It is the entry's own wire ID, except
    /// for an entry registered for the final codepoint of an algorithm whose keys are
    /// byte-identical to an earlier (draft) entry's: that entry carries the draft's family,
    /// so a key keeps its fingerprint and `key_id` across the codepoint change.
    pub key_family: u16,
}

impl KemInfo {
    /// The length of a decapsulation key in the given encoding, if the encoding exists
    /// for this algorithm.
    pub const fn decapsulation_key_len(&self, encoding: crate::KeyEncoding) -> Option<usize> {
        match encoding {
            crate::KeyEncoding::Seed => self.seed_len,
            crate::KeyEncoding::Expanded => self.expanded_decapsulation_key_len,
        }
    }
}

/// A registered AEAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AeadInfo {
    /// Wire identifier.
    pub id: AeadId,
    /// Human-readable name.
    pub name: &'static str,
    /// HPKE AEAD identifier, if HPKE defines one.
    pub hpke_id: Option<u16>,
    /// Lifecycle status.
    pub status: Status,
    /// The documents this entry follows.
    pub sources: &'static [Source],
    /// Key length in bytes.
    pub key_len: usize,
    /// Nonce length in bytes.
    pub nonce_len: usize,
    /// Tag length in bytes.
    pub tag_len: usize,
    /// The most plaintext, in bytes, that may be encrypted under one key, from the AEAD's
    /// published single-key confidentiality limit; `None` if the AEAD has no such limit
    /// beyond the format's own (docs/SPEC.md › Limits). Every chunk of a `PQE1` payload
    /// is encrypted under one per-object key, so this caps the payload of one object.
    pub usage_limit_bytes: Option<u64>,
}

/// A registered key-derivation function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KdfInfo {
    /// Wire identifier.
    pub id: KdfId,
    /// Human-readable name.
    pub name: &'static str,
    /// HPKE KDF identifier, if HPKE defines one.
    pub hpke_id: Option<u16>,
    /// Lifecycle status.
    pub status: Status,
    /// The documents this entry follows.
    pub sources: &'static [Source],
    /// Two-stage (extract and expand) or one-stage.
    pub shape: KdfShape,
    /// The longest output one expand or derive call may produce, in bytes.
    pub max_output_len: usize,
}

/// A registered message-authentication code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacInfo {
    /// Wire identifier.
    pub id: MacId,
    /// Human-readable name.
    pub name: &'static str,
    /// Lifecycle status.
    pub status: Status,
    /// The documents this entry follows.
    pub sources: &'static [Source],
    /// The key length AfterQ uses with this MAC, in bytes.
    pub key_len: usize,
    /// Tag length in bytes. Only full-length tags are produced or accepted.
    pub tag_len: usize,
}

/// A registered hash function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HashInfo {
    /// Wire identifier.
    pub id: HashId,
    /// Human-readable name.
    pub name: &'static str,
    /// Lifecycle status.
    pub status: Status,
    /// The documents this entry follows.
    pub sources: &'static [Source],
    /// Digest length in bytes.
    pub output_len: usize,
}

/// A registered signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SigInfo {
    /// Wire identifier.
    pub id: SigId,
    /// Human-readable name.
    pub name: &'static str,
    /// Post-quantum, hybrid or classical.
    pub class: Class,
    /// Lifecycle status.
    pub status: Status,
    /// The documents this entry follows.
    pub sources: &'static [Source],
    /// Verifying (public) key length in bytes.
    pub verifying_key_len: usize,
    /// Maximum signature length in bytes.
    pub max_signature_len: usize,
    /// Seed length, if signing keys are stored as seeds.
    pub seed_len: Option<usize>,
}

/// A payload profile: what processes the payload of an object for its whole life
/// (DESIGN.md › Suites). Its identifier is in the fixed header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PayloadProfile {
    /// Wire identifier.
    pub id: ProfileId,
    /// Name, such as `aes256gcm-sha256`.
    pub name: &'static str,
    /// Key-derivation function for payload subkeys.
    pub kdf: KdfId,
    /// AEAD for payload chunks.
    pub aead: AeadId,
    /// MAC for `header_mac`. Named explicitly, never derived from the KDF.
    pub mac: MacId,
}

/// A registered recipient stanza type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StanzaTypeInfo {
    /// Wire identifier.
    pub id: StanzaType,
    /// Name.
    pub name: &'static str,
}

/// A registered header extension type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtensionTypeInfo {
    /// Wire identifier; its top bit is the critical bit.
    pub id: ExtensionType,
    /// Name.
    pub name: &'static str,
}

impl ExtensionType {
    /// The critical bit of an extension type.
    pub const CRITICAL_BIT: u16 = 0x8000;

    /// Whether the critical bit is set: a reader that does not know this type must reject
    /// the file.
    pub const fn is_critical(self) -> bool {
        self.0 & Self::CRITICAL_BIT != 0
    }
}

impl PayloadProfile {
    /// The worst status of the profile's algorithms.
    pub const fn status(&self) -> Status {
        self.kdf
            .expect_info()
            .status
            .worst(self.aead.expect_info().status)
            .worst(self.mac.expect_info().status)
    }
}

/// A suite: a payload profile plus writer defaults for wrapping the DEK. Callers choose a
/// suite, never individual primitives (DESIGN.md › Suites). Suites are not written to
/// the wire; their names are part of the stable API from 0.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Suite {
    /// AES-256-GCM payload, X-Wing recipients.
    Default,
    /// XChaCha20-Poly1305 payload, X-Wing recipients. For targets without AES hardware.
    DefaultXChaCha,
    /// AES-256-GCM with SHA-384, ML-KEM-1024 recipients.
    Cnsa2,
    /// ChaCha20-Poly1305 payload, ML-KEM-768 recipients, for `no_std` targets.
    Embedded,
}

/// The contents of a suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SuiteSpec {
    /// The suite.
    pub suite: Suite,
    /// Its identifier. Suites are not written into `PQE1` files (each file names its
    /// payload profile, and each stanza its own algorithms); the identifier is reserved for
    /// key files and tools (decision D2.2) and follows the same rules as the other spaces.
    pub id: u16,
    /// Its name.
    pub name: &'static str,
    /// Payload profile (fixed for the life of an object).
    pub profile: ProfileId,
    /// Default recipient KEM.
    pub kem: KemId,
    /// HPKE KDF used to wrap the DEK.
    pub hpke_kdf: KdfId,
    /// HPKE AEAD used to wrap the DEK.
    pub hpke_aead: AeadId,
    /// The recipient KEMs this suite seals to (decision D2.6). `None`: any registered
    /// post-quantum or hybrid KEM. Sealing to any other KEM is refused by policy.
    pub recipient_kems: Option<&'static [KemId]>,
}

impl Suite {
    /// Every suite. A slice, so that a new suite does not change its type.
    pub const ALL: &'static [Suite] = &[
        Suite::Default,
        Suite::DefaultXChaCha,
        Suite::Cnsa2,
        Suite::Embedded,
    ];

    /// The suite's contents.
    pub const fn spec(self) -> &'static SuiteSpec {
        match self {
            Suite::Default => &SUITES[0],
            Suite::DefaultXChaCha => &SUITES[1],
            Suite::Cnsa2 => &SUITES[2],
            Suite::Embedded => &SUITES[3],
        }
    }

    /// The suite's name.
    pub const fn name(self) -> &'static str {
        self.spec().name
    }

    /// The suite's identifier (see [`SuiteSpec::id`]).
    pub const fn id(self) -> u16 {
        self.spec().id
    }

    /// Whether the suite seals to a recipient key of this KEM (decision D2.6): one the suite
    /// lists, or, for a suite that lists none, any registered post-quantum or hybrid KEM.
    pub fn allows_recipient(self, kem: KemId) -> bool {
        match self.spec().recipient_kems {
            Some(kems) => kems.contains(&kem),
            None => kem
                .info()
                .is_some_and(|info| info.class.counts_as_post_quantum()),
        }
    }

    /// The suite's name in lower case with hyphens, as the command-line tool writes it:
    /// `default`, `default-xchacha`, `cnsa2`, `embedded`.
    pub const fn cli_name(self) -> &'static str {
        match self {
            Suite::Default => "default",
            Suite::DefaultXChaCha => "default-xchacha",
            Suite::Cnsa2 => "cnsa2",
            Suite::Embedded => "embedded",
        }
    }

    /// The worst status of everything the suite uses.
    pub const fn status(self) -> Status {
        let spec = self.spec();
        spec.profile
            .expect_info()
            .status()
            .worst(spec.kem.expect_info().status)
            .worst(spec.hpke_kdf.expect_info().status)
            .worst(spec.hpke_aead.expect_info().status)
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

// ---------------------------------------------------------------------------------------
// Sources. docs/STANDARDS.md has the URL, codepoints and date checked for each.

const FIPS_203: Source = Source {
    document: "FIPS 203 (ML-KEM)",
    revision: "final, 2024-08-13",
};
const HPKE_PQ: Source = Source {
    document: "draft-ietf-hpke-pq",
    revision: "05",
};
const XWING: Source = Source {
    document: "draft-connolly-cfrg-xwing-kem",
    revision: "11",
};
const RFC_9180: Source = Source {
    document: "RFC 9180 (HPKE)",
    revision: "final",
};
const RFC_5869: Source = Source {
    document: "RFC 5869 (HKDF)",
    revision: "final",
};
const SP_800_38D: Source = Source {
    document: "NIST SP 800-38D (GCM)",
    revision: "final",
};
const RFC_8439: Source = Source {
    document: "RFC 8439 (ChaCha20-Poly1305)",
    revision: "final",
};
const XCHACHA: Source = Source {
    document: "draft-irtf-cfrg-xchacha",
    revision: "03 (expired)",
};
const RFC_2104: Source = Source {
    document: "RFC 2104 (HMAC)",
    revision: "final",
};
const FIPS_180_4: Source = Source {
    document: "FIPS 180-4 (SHA-2)",
    revision: "final",
};

/// The single-key AES-GCM confidentiality limit used for payload profiles: 2^38 bytes of
/// plaintext per key. draft-irtf-cfrg-aead-limits-13 §6.2.1 gives
/// `q + s <= p^(1/2) * 2^(129/2) - 1` (blocks); with at most 2^38 bytes (2^34 blocks), at
/// most 2^28 chunks (the smallest chunk is 1 KiB) and two AAD blocks per chunk,
/// `q + s < 2^34.1`, so the confidentiality advantage stays below 2^-60, the target TLS 1.3
/// uses (RFC 8446 §5.5). Recorded in docs/SPEC.md › Limits.
const AES_GCM_USAGE_LIMIT_BYTES: u64 = 1 << 38;

// ---------------------------------------------------------------------------------------
// The tables.

impl KemId {
    /// ML-KEM-768 (FIPS 203) with the HPKE binding of draft-ietf-hpke-pq-05.
    /// Private-use wire ID while the HPKE binding is a draft.
    pub const ML_KEM_768: KemId = KemId(0xFE41);
    /// ML-KEM-1024 (FIPS 203) with the HPKE binding of draft-ietf-hpke-pq-05.
    /// Private-use wire ID while the HPKE binding is a draft.
    pub const ML_KEM_1024: KemId = KemId(0xFE42);
    /// X-Wing (X25519 + ML-KEM-768), draft-connolly-cfrg-xwing-kem revision 11.
    /// Private-use wire ID while the specification is a draft.
    pub const X_WING: KemId = KemId(0xFE7A);
}

/// Every registered KEM.
pub const KEMS: &[KemInfo] = &[
    KemInfo {
        id: KemId::ML_KEM_768,
        name: "ML-KEM-768",
        hpke_id: Some(0x0041),
        class: Class::PostQuantum,
        status: Status::Experimental,
        sources: &[FIPS_203, HPKE_PQ],
        encapsulation_key_len: 1184,
        ciphertext_len: 1088,
        shared_secret_len: 32,
        seed_len: Some(64),
        expanded_decapsulation_key_len: Some(2400),
        encapsulation_randomness_len: 32,
        key_family: KemId::ML_KEM_768.0,
    },
    KemInfo {
        id: KemId::ML_KEM_1024,
        name: "ML-KEM-1024",
        hpke_id: Some(0x0042),
        class: Class::PostQuantum,
        status: Status::Experimental,
        sources: &[FIPS_203, HPKE_PQ],
        encapsulation_key_len: 1568,
        ciphertext_len: 1568,
        shared_secret_len: 32,
        seed_len: Some(64),
        expanded_decapsulation_key_len: Some(3168),
        encapsulation_randomness_len: 32,
        key_family: KemId::ML_KEM_1024.0,
    },
    KemInfo {
        id: KemId::X_WING,
        name: "X-Wing",
        hpke_id: Some(0x647A),
        class: Class::Hybrid,
        status: Status::Experimental,
        sources: &[XWING],
        encapsulation_key_len: 1216,
        ciphertext_len: 1120,
        shared_secret_len: 32,
        seed_len: Some(32),
        // The draft forbids moving expanded X-Wing keys between implementations (§5.5.1).
        expanded_decapsulation_key_len: None,
        encapsulation_randomness_len: 64,
        key_family: KemId::X_WING.0,
    },
];

impl AeadId {
    /// AES-256-GCM with a 96-bit nonce and 128-bit tag. Wire ID = HPKE AEAD ID.
    pub const AES_256_GCM: AeadId = AeadId(0x0002);
    /// ChaCha20-Poly1305 (RFC 8439). Wire ID = HPKE AEAD ID.
    pub const CHACHA20_POLY1305: AeadId = AeadId(0x0003);
    /// XChaCha20-Poly1305. No IANA codepoint and only an expired draft, so a private-use ID.
    pub const XCHACHA20_POLY1305: AeadId = AeadId(0xFE01);
}

/// Every registered AEAD.
pub const AEADS: &[AeadInfo] = &[
    AeadInfo {
        id: AeadId::AES_256_GCM,
        name: "AES-256-GCM",
        hpke_id: Some(0x0002),
        status: Status::Recommended,
        sources: &[SP_800_38D, RFC_9180],
        key_len: 32,
        nonce_len: 12,
        tag_len: 16,
        usage_limit_bytes: Some(AES_GCM_USAGE_LIMIT_BYTES),
    },
    AeadInfo {
        id: AeadId::CHACHA20_POLY1305,
        name: "ChaCha20-Poly1305",
        hpke_id: Some(0x0003),
        status: Status::Recommended,
        sources: &[RFC_8439, RFC_9180],
        key_len: 32,
        nonce_len: 12,
        tag_len: 16,
        // draft-irtf-cfrg-aead-limits-13 §6.3.1: no confidentiality limit beyond the PRF
        // security of ChaCha20.
        usage_limit_bytes: None,
    },
    AeadInfo {
        id: AeadId::XCHACHA20_POLY1305,
        name: "XChaCha20-Poly1305",
        hpke_id: None,
        status: Status::Experimental,
        sources: &[XCHACHA],
        key_len: 32,
        nonce_len: 24,
        tag_len: 16,
        // As ChaCha20-Poly1305: XChaCha20 derives a ChaCha20 key per nonce.
        usage_limit_bytes: None,
    },
];

impl KdfId {
    /// HKDF-SHA256. Wire ID = HPKE KDF ID.
    pub const HKDF_SHA256: KdfId = KdfId(0x0001);
    /// HKDF-SHA384. Wire ID = HPKE KDF ID.
    pub const HKDF_SHA384: KdfId = KdfId(0x0002);
}

/// Every registered KDF.
pub const KDFS: &[KdfInfo] = &[
    KdfInfo {
        id: KdfId::HKDF_SHA256,
        name: "HKDF-SHA256",
        hpke_id: Some(0x0001),
        status: Status::Recommended,
        sources: &[RFC_5869, RFC_9180],
        shape: KdfShape::TwoStage { prk_len: 32 },
        max_output_len: 255 * 32,
    },
    KdfInfo {
        id: KdfId::HKDF_SHA384,
        name: "HKDF-SHA384",
        hpke_id: Some(0x0002),
        status: Status::Recommended,
        sources: &[RFC_5869, RFC_9180],
        shape: KdfShape::TwoStage { prk_len: 48 },
        max_output_len: 255 * 48,
    },
];

impl MacId {
    /// HMAC-SHA256 with a full 32-byte tag. Project-assigned ID (HPKE has no MAC registry).
    pub const HMAC_SHA256: MacId = MacId(0x0001);
    /// HMAC-SHA384 with a full 48-byte tag. Project-assigned ID (HPKE has no MAC registry).
    pub const HMAC_SHA384: MacId = MacId(0x0002);
}

/// Every registered MAC.
pub const MACS: &[MacInfo] = &[
    MacInfo {
        id: MacId::HMAC_SHA256,
        name: "HMAC-SHA256",
        status: Status::Recommended,
        sources: &[RFC_2104, FIPS_180_4],
        key_len: 32,
        tag_len: 32,
    },
    MacInfo {
        id: MacId::HMAC_SHA384,
        name: "HMAC-SHA384",
        status: Status::Recommended,
        sources: &[RFC_2104, FIPS_180_4],
        key_len: 48,
        tag_len: 48,
    },
];

impl HashId {
    /// SHA-256. Project-assigned ID.
    pub const SHA_256: HashId = HashId(0x0001);
    /// SHA-384. Project-assigned ID.
    pub const SHA_384: HashId = HashId(0x0002);
}

/// Every registered hash function.
pub const HASHES: &[HashInfo] = &[
    HashInfo {
        id: HashId::SHA_256,
        name: "SHA-256",
        status: Status::Recommended,
        sources: &[FIPS_180_4],
        output_len: 32,
    },
    HashInfo {
        id: HashId::SHA_384,
        name: "SHA-384",
        status: Status::Recommended,
        sources: &[FIPS_180_4],
        output_len: 48,
    },
];

/// Every registered signature algorithm. Empty until ML-DSA arrives (Phase 4).
pub const SIGS: &[SigInfo] = &[];

impl ProfileId {
    /// HKDF-SHA256, AES-256-GCM, HMAC-SHA256.
    pub const AES256GCM_SHA256: ProfileId = ProfileId(0x0001);
    /// HKDF-SHA256, XChaCha20-Poly1305, HMAC-SHA256.
    pub const XCHACHA20_SHA256: ProfileId = ProfileId(0x0002);
    /// HKDF-SHA384, AES-256-GCM, HMAC-SHA384.
    pub const AES256GCM_SHA384: ProfileId = ProfileId(0x0003);
    /// HKDF-SHA256, ChaCha20-Poly1305, HMAC-SHA256.
    pub const CHACHA20_SHA256: ProfileId = ProfileId(0x0004);
}

/// Every registered payload profile.
pub const PROFILES: &[PayloadProfile] = &[
    PayloadProfile {
        id: ProfileId::AES256GCM_SHA256,
        name: "aes256gcm-sha256",
        kdf: KdfId::HKDF_SHA256,
        aead: AeadId::AES_256_GCM,
        mac: MacId::HMAC_SHA256,
    },
    PayloadProfile {
        id: ProfileId::XCHACHA20_SHA256,
        name: "xchacha20-sha256",
        kdf: KdfId::HKDF_SHA256,
        aead: AeadId::XCHACHA20_POLY1305,
        mac: MacId::HMAC_SHA256,
    },
    PayloadProfile {
        id: ProfileId::AES256GCM_SHA384,
        name: "aes256gcm-sha384",
        kdf: KdfId::HKDF_SHA384,
        aead: AeadId::AES_256_GCM,
        mac: MacId::HMAC_SHA384,
    },
    PayloadProfile {
        id: ProfileId::CHACHA20_SHA256,
        name: "chacha20-sha256",
        kdf: KdfId::HKDF_SHA256,
        aead: AeadId::CHACHA20_POLY1305,
        mac: MacId::HMAC_SHA256,
    },
];

impl StanzaType {
    /// HPKE base mode (RFC 9180) wrapping the DEK for one recipient key.
    pub const HPKE: StanzaType = StanzaType(0x0001);
}

/// Every registered recipient stanza type.
pub const STANZA_TYPES: &[StanzaTypeInfo] = &[StanzaTypeInfo {
    id: StanzaType::HPKE,
    name: "hpke",
}];

impl ExtensionType {
    /// Padding: a body of zero bytes, so a rewritten header can keep its length. Not
    /// critical.
    pub const PADDING: ExtensionType = ExtensionType(0x0001);
    /// Declares a trailer after the last chunk: its type and exact length. Critical, and
    /// present exactly when the `TRAILER` flag is set. `PQE1` v0 registers no trailer type.
    pub const TRAILER: ExtensionType = ExtensionType(0x8002);
}

/// Every registered header extension type. The low 15 bits are unique across entries, so
/// a value and the same value with the critical bit flipped never both mean something.
pub const EXTENSION_TYPES: &[ExtensionTypeInfo] = &[
    ExtensionTypeInfo {
        id: ExtensionType::PADDING,
        name: "padding",
    },
    ExtensionTypeInfo {
        id: ExtensionType::TRAILER,
        name: "trailer",
    },
];

/// Every suite, in the order of [`Suite::ALL`].
///
/// The `Fips` suite of DESIGN.md is not listed: whether it exists at all is decision D3.4
/// (Phase 3), and it needs the `aws-lc-rs` backend.
pub const SUITES: &[SuiteSpec] = &[
    SuiteSpec {
        suite: Suite::Default,
        id: 0x0001,
        name: "Default",
        profile: ProfileId::AES256GCM_SHA256,
        kem: KemId::X_WING,
        hpke_kdf: KdfId::HKDF_SHA256,
        hpke_aead: AeadId::AES_256_GCM,
        recipient_kems: None,
    },
    SuiteSpec {
        suite: Suite::DefaultXChaCha,
        id: 0x0002,
        name: "DefaultXChaCha",
        profile: ProfileId::XCHACHA20_SHA256,
        kem: KemId::X_WING,
        hpke_kdf: KdfId::HKDF_SHA256,
        // HPKE has no XChaCha20 AEAD, so the DEK wrap uses ChaCha20-Poly1305.
        hpke_aead: AeadId::CHACHA20_POLY1305,
        recipient_kems: None,
    },
    SuiteSpec {
        suite: Suite::Cnsa2,
        id: 0x0003,
        name: "Cnsa2",
        profile: ProfileId::AES256GCM_SHA384,
        kem: KemId::ML_KEM_1024,
        hpke_kdf: KdfId::HKDF_SHA384,
        hpke_aead: AeadId::AES_256_GCM,
        // CNSA 2.0 names ML-KEM-1024 as its key-establishment algorithm.
        recipient_kems: Some(&[KemId::ML_KEM_1024]),
    },
    SuiteSpec {
        suite: Suite::Embedded,
        id: 0x0004,
        name: "Embedded",
        profile: ProfileId::CHACHA20_SHA256,
        kem: KemId::ML_KEM_768,
        hpke_kdf: KdfId::HKDF_SHA256,
        hpke_aead: AeadId::CHACHA20_POLY1305,
        recipient_kems: None,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::SharedSecret;

    /// Checks the rules every identifier space follows.
    fn check_ids(kind: &str, ids: &[(u16, &str)]) {
        for (i, &(id, name)) in ids.iter().enumerate() {
            assert_ne!(
                id,
                ranges::RESERVED_ZERO,
                "{kind} {name}: 0x0000 is reserved"
            );
            assert!(
                !ranges::is_grease(id),
                "{kind} {name}: GREASE values are never assigned"
            );
            for &(other, other_name) in &ids[i + 1..] {
                assert_ne!(
                    id, other,
                    "{kind}: duplicate ID for {name} and {other_name}"
                );
                assert_ne!(name, other_name, "{kind}: duplicate name {name}");
            }
        }
    }

    #[test]
    fn identifier_spaces_follow_the_rules() {
        let kems: [(u16, &str); 3] = core::array::from_fn(|i| (KEMS[i].id.0, KEMS[i].name));
        check_ids("KEM", &kems);
        let aeads: [(u16, &str); 3] = core::array::from_fn(|i| (AEADS[i].id.0, AEADS[i].name));
        check_ids("AEAD", &aeads);
        let kdfs: [(u16, &str); 2] = core::array::from_fn(|i| (KDFS[i].id.0, KDFS[i].name));
        check_ids("KDF", &kdfs);
        let macs: [(u16, &str); 2] = core::array::from_fn(|i| (MACS[i].id.0, MACS[i].name));
        check_ids("MAC", &macs);
        let hashes: [(u16, &str); 2] = core::array::from_fn(|i| (HASHES[i].id.0, HASHES[i].name));
        check_ids("hash", &hashes);
        let profiles: [(u16, &str); 4] =
            core::array::from_fn(|i| (PROFILES[i].id.0, PROFILES[i].name));
        check_ids("profile", &profiles);
        let stanzas: [(u16, &str); 1] =
            core::array::from_fn(|i| (STANZA_TYPES[i].id.0, STANZA_TYPES[i].name));
        check_ids("stanza type", &stanzas);
        let extensions: [(u16, &str); 2] =
            core::array::from_fn(|i| (EXTENSION_TYPES[i].id.0, EXTENSION_TYPES[i].name));
        check_ids("extension type", &extensions);
        let suites: [(u16, &str); 4] = core::array::from_fn(|i| (SUITES[i].id, SUITES[i].name));
        check_ids("suite", &suites);
    }

    #[test]
    fn extension_types_are_unique_ignoring_the_critical_bit() {
        for (i, a) in EXTENSION_TYPES.iter().enumerate() {
            for b in &EXTENSION_TYPES[i + 1..] {
                assert_ne!(
                    a.id.0 & 0x7FFF,
                    b.id.0 & 0x7FFF,
                    "{} and {}",
                    a.name,
                    b.name
                );
            }
        }
        assert!(!ExtensionType::PADDING.is_critical());
        assert!(ExtensionType::TRAILER.is_critical());
        // GREASE extension types come in both kinds, so tests can use either.
        assert!(ExtensionType::from_u16(0x8A8A).is_critical());
        assert!(!ExtensionType::from_u16(0x0A0A).is_critical());
    }

    #[test]
    fn aead_usage_limits() {
        assert_eq!(
            AeadId::AES_256_GCM.expect_info().usage_limit_bytes,
            Some(1 << 38)
        );
        assert_eq!(
            AeadId::CHACHA20_POLY1305.expect_info().usage_limit_bytes,
            None
        );
    }

    #[test]
    fn draft_entries_use_private_use_ids_and_experimental_status() {
        for kem in KEMS {
            // Every KEM registered so far depends on a draft (X-Wing, or the HPKE-PQ binding).
            assert!(ranges::is_private_use(kem.id.0), "{}", kem.name);
            assert_eq!(kem.status, Status::Experimental, "{}", kem.name);
        }
        let x = AeadId::XCHACHA20_POLY1305.expect_info();
        assert!(ranges::is_private_use(x.id.0));
        assert_eq!(x.status, Status::Experimental);
        assert!(x.hpke_id.is_none());
    }

    #[test]
    fn official_wire_ids_equal_hpke_ids() {
        for aead in AEADS {
            if !ranges::is_private_use(aead.id.0) {
                assert_eq!(aead.hpke_id, Some(aead.id.0), "{}", aead.name);
            }
        }
        for kdf in KDFS {
            assert_eq!(kdf.hpke_id, Some(kdf.id.0), "{}", kdf.name);
        }
    }

    #[test]
    fn hpke_ids_are_unique_per_kind() {
        for (i, a) in KEMS.iter().enumerate() {
            for b in &KEMS[i + 1..] {
                assert!(a.hpke_id.is_none() || a.hpke_id != b.hpke_id);
            }
        }
        for (i, a) in AEADS.iter().enumerate() {
            for b in &AEADS[i + 1..] {
                assert!(a.hpke_id.is_none() || a.hpke_id != b.hpke_id);
            }
        }
    }

    #[test]
    fn grease_values() {
        let mut count = 0;
        for v in 0..=u16::MAX {
            if ranges::is_grease(v) {
                count += 1;
                assert!(ranges::GREASE.contains(&v));
                assert!(!ranges::is_private_use(v));
                assert!(!KemId::from_u16(v).is_registered());
            }
        }
        assert_eq!(count, 16);
    }

    #[test]
    fn kem_sizes_fit_shared_secret_capacity_and_have_seeds() {
        for kem in KEMS {
            assert!(
                kem.shared_secret_len <= SharedSecret::CAPACITY,
                "{}",
                kem.name
            );
            assert!(
                kem.seed_len.is_some(),
                "{}: keys are stored as seeds",
                kem.name
            );
            assert!(kem.class.counts_as_post_quantum());
        }
    }

    #[test]
    fn kdf_output_limits() {
        for kdf in KDFS {
            match kdf.shape {
                KdfShape::TwoStage { prk_len } => assert_eq!(kdf.max_output_len, 255 * prk_len),
                KdfShape::OneStage => {}
            }
        }
    }

    #[test]
    fn profiles_and_suites_refer_to_registered_algorithms() {
        for p in PROFILES {
            assert!(p.kdf.is_registered() && p.aead.is_registered() && p.mac.is_registered());
            let _ = p.status();
        }
        for (i, s) in Suite::ALL.iter().enumerate() {
            let spec = s.spec();
            assert_eq!(spec.suite, *s);
            assert_eq!(SUITES[i].suite, *s);
            assert!(spec.profile.is_registered() && spec.kem.is_registered());
            // The DEK wrap is HPKE, so its KDF and AEAD need HPKE codepoints.
            assert!(
                spec.hpke_kdf.expect_info().hpke_id.is_some(),
                "{}",
                spec.name
            );
            assert!(
                spec.hpke_aead.expect_info().hpke_id.is_some(),
                "{}",
                spec.name
            );
            assert!(spec.kem.expect_info().hpke_id.is_some(), "{}", spec.name);
        }
    }

    #[test]
    fn key_families_are_wire_ids_until_a_final_codepoint_arrives() {
        // D2.2: no KEM registered so far succeeds a draft entry, so each is its own family
        // and every standalone key_id stays SHA-256(u16(wire ID) ‖ public key)[..16].
        for kem in KEMS {
            assert_eq!(kem.key_family, kem.id.0, "{}", kem.name);
        }
    }

    #[test]
    fn suites_constrain_recipient_kems() {
        // D2.6: Cnsa2 seals only to ML-KEM-1024; the others to any PQ or hybrid KEM.
        assert!(Suite::Cnsa2.allows_recipient(KemId::ML_KEM_1024));
        assert!(!Suite::Cnsa2.allows_recipient(KemId::X_WING));
        assert!(!Suite::Cnsa2.allows_recipient(KemId::ML_KEM_768));
        for suite in [Suite::Default, Suite::DefaultXChaCha, Suite::Embedded] {
            for kem in KEMS {
                assert!(suite.allows_recipient(kem.id), "{suite} {}", kem.name);
            }
            assert!(!suite.allows_recipient(KemId::from_u16(0x1A1A)));
        }
        for &suite in Suite::ALL {
            // A suite always allows its own default KEM.
            assert!(suite.allows_recipient(suite.spec().kem), "{suite}");
            if let Some(kems) = suite.spec().recipient_kems {
                assert!(kems.iter().all(|k| k.is_registered()));
            }
        }
        let names: std::vec::Vec<&str> = Suite::ALL.iter().map(|s| s.cli_name()).collect();
        assert_eq!(names, ["default", "default-xchacha", "cnsa2", "embedded"]);
    }

    #[test]
    fn statuses_as_of_phase_0() {
        // Every suite uses at least one draft (X-Wing or the HPKE-PQ binding of ML-KEM),
        // so every suite is Experimental. D2.1 decides what that means for `Default`.
        for &s in Suite::ALL {
            assert_eq!(s.status(), Status::Experimental, "{s}");
        }
        assert_eq!(
            ProfileId::AES256GCM_SHA256.expect_info().status(),
            Status::Recommended
        );
        assert_eq!(
            ProfileId::XCHACHA20_SHA256.expect_info().status(),
            Status::Experimental
        );
    }

    #[test]
    fn display_and_debug() {
        use std::format;
        assert_eq!(format!("{}", KemId::X_WING), "X-Wing");
        assert_eq!(
            format!("{:?}", KemId::ML_KEM_768),
            "KemId(0xFE41 ML-KEM-768)"
        );
        assert_eq!(format!("{}", KemId::from_u16(0x1A1A)), "GREASE KEM 0x1A1A");
        assert_eq!(
            format!("{}", AeadId::from_u16(0x0001)),
            "unregistered AEAD 0x0001"
        );
        assert!(Status::Experimental.worst(Status::Recommended) == Status::Experimental);
        assert!(Status::Recommended < Status::Forbidden);
    }
}
