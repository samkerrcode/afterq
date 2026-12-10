//! The [`Backend`] implementation: maps registry identifiers to the typed implementations
//! through the `dyn` adapters of `afterq-core`.

use afterq_core::backend::{Backend, BackendInfo, Component, not_served};
use afterq_core::dynamic::{
    AeadAdapter, DynAead, DynHash, DynKdf, DynKem, DynMac, DynSig, HashAdapter, KdfAdapter,
    KemAdapter, MacAdapter,
};
use afterq_core::hazmat::{DerandBackend, DynKemDerand};
use afterq_core::traits::Rng;
use afterq_core::{AeadId, HashId, KdfId, KemId, MacId, Result, SigId};

use crate::{
    Aes256Gcm, ChaCha20Poly1305, HkdfSha256, HkdfSha384, HmacSha256, HmacSha384, MlKem768,
    MlKem1024, Sha256, Sha384, SystemRng, XChaCha20Poly1305, XWing,
};

/// The `rustcrypto` backend. Use [`backend()`] to get the instance.
#[derive(Debug)]
pub struct RustCryptoBackend {
    _private: (),
}

/// The backend instance.
pub static BACKEND: RustCryptoBackend = RustCryptoBackend { _private: () };

/// The backend instance.
pub fn backend() -> &'static RustCryptoBackend {
    &BACKEND
}

static RNG: SystemRng = SystemRng;
static ML_KEM_768: KemAdapter<MlKem768> = KemAdapter::new();
static ML_KEM_1024: KemAdapter<MlKem1024> = KemAdapter::new();
static X_WING: KemAdapter<XWing> = KemAdapter::new();
static AES_256_GCM: AeadAdapter<Aes256Gcm> = AeadAdapter::new();
static CHACHA20_POLY1305: AeadAdapter<ChaCha20Poly1305> = AeadAdapter::new();
static XCHACHA20_POLY1305: AeadAdapter<XChaCha20Poly1305> = AeadAdapter::new();
static HKDF_SHA256: KdfAdapter<HkdfSha256> = KdfAdapter::new();
static HKDF_SHA384: KdfAdapter<HkdfSha384> = KdfAdapter::new();
static HMAC_SHA256: MacAdapter<HmacSha256> = MacAdapter::new();
static HMAC_SHA384: MacAdapter<HmacSha384> = MacAdapter::new();
static SHA_256: HashAdapter<Sha256> = HashAdapter::new();
static SHA_384: HashAdapter<Sha384> = HashAdapter::new();

const KEMS: &[KemId] = &[KemId::ML_KEM_768, KemId::ML_KEM_1024, KemId::X_WING];

/// What this backend reports through [`Backend::info`]. The component versions must equal
/// the versions in `Cargo.lock`; a test checks this.
pub static INFO: BackendInfo = BackendInfo {
    name: "rustcrypto",
    summary: "pure-Rust RustCrypto crates",
    components: &[
        Component {
            name: "ml-kem",
            version: "0.3.7",
            provides: "ML-KEM-768, ML-KEM-1024",
        },
        Component {
            name: "x-wing",
            version: "0.1.1",
            provides: "X-Wing (revision-11 vectors)",
        },
        Component {
            name: "aes-gcm",
            version: "0.11.1",
            provides: "AES-256-GCM",
        },
        Component {
            name: "chacha20poly1305",
            version: "0.11.0",
            provides: "ChaCha20-Poly1305, XChaCha20-Poly1305",
        },
        Component {
            name: "hkdf",
            version: "0.13.0",
            provides: "HKDF",
        },
        Component {
            name: "hmac",
            version: "0.13.0",
            provides: "HMAC",
        },
        Component {
            name: "sha2",
            version: "0.11.3",
            provides: "SHA-256, SHA-384",
        },
        Component {
            name: "getrandom",
            version: "0.4.3",
            provides: "randomness",
        },
    ],
    module: None,
    build: "pure Rust, no_std + alloc; CPU acceleration chosen at run time by the crates",
    rng: "getrandom: the operating system's generator, or a custom source on no_std",
    kems: KEMS,
    aeads: &[
        AeadId::AES_256_GCM,
        AeadId::CHACHA20_POLY1305,
        AeadId::XCHACHA20_POLY1305,
    ],
    kdfs: &[KdfId::HKDF_SHA256, KdfId::HKDF_SHA384],
    macs: &[MacId::HMAC_SHA256, MacId::HMAC_SHA384],
    hashes: &[HashId::SHA_256, HashId::SHA_384],
    sigs: &[],
    deterministic_kems: KEMS,
};

impl Backend for RustCryptoBackend {
    fn info(&self) -> &'static BackendInfo {
        &INFO
    }

    fn rng(&self) -> &dyn Rng {
        &RNG
    }

    fn kem(&self, id: KemId) -> Result<&dyn DynKem> {
        match id {
            KemId::ML_KEM_768 => Ok(&ML_KEM_768),
            KemId::ML_KEM_1024 => Ok(&ML_KEM_1024),
            KemId::X_WING => Ok(&X_WING),
            _ => Err(not_served(id.is_registered())),
        }
    }

    fn aead(&self, id: AeadId) -> Result<&dyn DynAead> {
        match id {
            AeadId::AES_256_GCM => Ok(&AES_256_GCM),
            AeadId::CHACHA20_POLY1305 => Ok(&CHACHA20_POLY1305),
            AeadId::XCHACHA20_POLY1305 => Ok(&XCHACHA20_POLY1305),
            _ => Err(not_served(id.is_registered())),
        }
    }

    fn kdf(&self, id: KdfId) -> Result<&dyn DynKdf> {
        match id {
            KdfId::HKDF_SHA256 => Ok(&HKDF_SHA256),
            KdfId::HKDF_SHA384 => Ok(&HKDF_SHA384),
            _ => Err(not_served(id.is_registered())),
        }
    }

    fn mac(&self, id: MacId) -> Result<&dyn DynMac> {
        match id {
            MacId::HMAC_SHA256 => Ok(&HMAC_SHA256),
            MacId::HMAC_SHA384 => Ok(&HMAC_SHA384),
            _ => Err(not_served(id.is_registered())),
        }
    }

    fn hash(&self, id: HashId) -> Result<&dyn DynHash> {
        match id {
            HashId::SHA_256 => Ok(&SHA_256),
            HashId::SHA_384 => Ok(&SHA_384),
            _ => Err(not_served(id.is_registered())),
        }
    }

    fn sig(&self, id: SigId) -> Result<&dyn DynSig> {
        Err(not_served(id.is_registered()))
    }
}

impl DerandBackend for RustCryptoBackend {
    fn kem_derand(&self, id: KemId) -> Result<&dyn DynKemDerand> {
        match id {
            KemId::ML_KEM_768 => Ok(&ML_KEM_768),
            KemId::ML_KEM_1024 => Ok(&ML_KEM_1024),
            KemId::X_WING => Ok(&X_WING),
            _ => Err(not_served(id.is_registered())),
        }
    }
}
