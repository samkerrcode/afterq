//! ML-KEM (`ml-kem` crate) and X-Wing (`x-wing` crate).
//!
//! Randomized operations draw their randomness from the backend's generator and then call
//! the derandomized algorithm, exactly as the specifications define them: FIPS 203
//! `ML-KEM.KeyGen` is `ML-KEM.KeyGen_internal(d, z)` and `ML-KEM.Encaps` is
//! `ML-KEM.Encaps_internal(ek, m)` with fresh random `d`, `z` and `m` (§7.1, §7.2); X-Wing's
//! `GenerateKeyPair` is `GenerateKeyPairDerand(random(32))` and `Encapsulate` is
//! `EncapsulateDerand(pk, random(64))` (draft-connolly-cfrg-xwing-kem-11 §5.2, §5.4). That
//! keeps RNG failures reportable as errors instead of panics.

use afterq_core::hazmat::KemDerand;
use afterq_core::traits::{Kem, KeyEncoding};
use afterq_core::{Error, KemId, Result, SharedSecret, check_len};
use ml_kem::array::{Array, ArrayN};
use ml_kem::{Decapsulate, KeyExport};
use x_wing::Decapsulator;
use zeroize::{Zeroize, Zeroizing};

use crate::rng::fill;

/// Copies a shared key into a [`SharedSecret`] and wipes the library's copy.
fn take_shared<U: ml_kem::ArraySize>(mut key: Array<u8, U>) -> Result<SharedSecret> {
    let shared = SharedSecret::from_slice(key.as_slice());
    key.as_mut_slice().zeroize();
    shared
}

macro_rules! ml_kem {
    ($Name:ident, $id:expr, $module:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $Name;

        impl $Name {
            fn encapsulate_with(
                key: &ml_kem::$module::EncapsulationKey,
                m: &[u8; 32],
                ciphertext: &mut [u8],
            ) -> Result<SharedSecret> {
                check_len(ciphertext.len(), Self::INFO.ciphertext_len)?;
                let m = Zeroizing::new(ml_kem::B32::from(*m));
                let (c, k) = key.encapsulate_deterministic(&m);
                ciphertext.copy_from_slice(c.as_slice());
                take_shared(k)
            }
        }

        impl Kem for $Name {
            const ID: KemId = $id;
            type EncapsulationKey = ml_kem::$module::EncapsulationKey;
            type DecapsulationKey = ml_kem::$module::DecapsulationKey;

            fn generate() -> Result<Self::DecapsulationKey> {
                let mut seed = Zeroizing::new([0u8; 64]);
                fill(&mut seed[..])?;
                Ok(Self::DecapsulationKey::from_seed(ml_kem::Seed::from(*seed)))
            }

            fn import_decapsulation_key(
                encoding: KeyEncoding,
                bytes: &[u8],
            ) -> Result<Self::DecapsulationKey> {
                match encoding {
                    KeyEncoding::Seed => {
                        let seed = Zeroizing::new(
                            ml_kem::Seed::try_from(bytes).map_err(|_| Error::InvalidLength)?,
                        );
                        Ok(Self::DecapsulationKey::from_seed((*seed).clone()))
                    }
                    KeyEncoding::Expanded => {
                        // The FIPS 203 expanded key. `ml-kem` deprecates the format in favour
                        // of seeds; it is used here for known-answer tests and for keys from
                        // backends that cannot export seeds (decision D3.1, Phase 3).
                        #[allow(deprecated)]
                        {
                            use ml_kem::ExpandedKeyEncoding;
                            let mut expanded =
                                Array::try_from(bytes).map_err(|_| Error::InvalidLength)?;
                            let key = Self::DecapsulationKey::from_expanded_bytes(&expanded)
                                .map_err(|_| Error::Crypto);
                            expanded.as_mut_slice().zeroize();
                            key
                        }
                    }
                    _ => Err(Error::Unsupported),
                }
            }

            fn export_decapsulation_key(
                key: &Self::DecapsulationKey,
                encoding: KeyEncoding,
                out: &mut [u8],
            ) -> Result<()> {
                match encoding {
                    KeyEncoding::Seed => {
                        check_len(out.len(), 64)?;
                        // `None` if the key was imported in expanded form.
                        let mut seed = key.to_seed().ok_or(Error::Unsupported)?;
                        out.copy_from_slice(seed.as_slice());
                        seed.as_mut_slice().zeroize();
                        Ok(())
                    }
                    KeyEncoding::Expanded => {
                        #[allow(deprecated)]
                        {
                            use ml_kem::ExpandedKeyEncoding;
                            let mut expanded = key.to_expanded_bytes();
                            let result = check_len(out.len(), expanded.len());
                            if result.is_ok() {
                                out.copy_from_slice(expanded.as_slice());
                            }
                            expanded.as_mut_slice().zeroize();
                            result
                        }
                    }
                    _ => Err(Error::Unsupported),
                }
            }

            fn encapsulation_key(key: &Self::DecapsulationKey) -> Result<Self::EncapsulationKey> {
                Ok(key.encapsulation_key().clone())
            }

            fn parse_encapsulation_key(bytes: &[u8]) -> Result<Self::EncapsulationKey> {
                let encoded = Array::try_from(bytes).map_err(|_| Error::InvalidLength)?;
                // Runs the FIPS 203 §7.2 encapsulation-key (modulus) check.
                Self::EncapsulationKey::new(&encoded).map_err(|_| Error::InvalidPublicKey)
            }

            fn write_encapsulation_key(key: &Self::EncapsulationKey, out: &mut [u8]) -> Result<()> {
                let encoded = key.to_bytes();
                check_len(out.len(), encoded.len())?;
                out.copy_from_slice(encoded.as_slice());
                Ok(())
            }

            fn encapsulate(
                key: &Self::EncapsulationKey,
                ciphertext: &mut [u8],
            ) -> Result<SharedSecret> {
                let mut m = Zeroizing::new([0u8; 32]);
                fill(&mut m[..])?;
                Self::encapsulate_with(key, &m, ciphertext)
            }

            fn decapsulate(
                key: &Self::DecapsulationKey,
                ciphertext: &[u8],
            ) -> Result<SharedSecret> {
                let c = ml_kem::$module::Ciphertext::try_from(ciphertext)
                    .map_err(|_| Error::InvalidLength)?;
                // Implicit rejection: a tampered ciphertext yields J(z || c), not an error.
                take_shared(key.decapsulate(&c))
            }
        }

        impl KemDerand for $Name {
            fn encapsulate_derand(
                key: &Self::EncapsulationKey,
                randomness: &[u8],
                ciphertext: &mut [u8],
            ) -> Result<SharedSecret> {
                let m = Zeroizing::new(
                    <[u8; 32]>::try_from(randomness).map_err(|_| Error::InvalidLength)?,
                );
                Self::encapsulate_with(key, &m, ciphertext)
            }
        }
    };
}

ml_kem!(
    MlKem768,
    KemId::ML_KEM_768,
    ml_kem_768,
    "ML-KEM-768 (FIPS 203), from the `ml-kem` crate."
);
ml_kem!(
    MlKem1024,
    KemId::ML_KEM_1024,
    ml_kem_1024,
    "ML-KEM-1024 (FIPS 203), from the `ml-kem` crate."
);

/// X-Wing, from the `x-wing` crate.
///
/// The crate describes itself as implementing draft 06; the construction and test vectors
/// of drafts 06 and 11 are identical, and the KATs run the revision-11 vectors
/// (decision D0.5). Decapsulation accepts an all-zero X25519 output, as revision 11
/// specifies no check; `docs/STANDARDS.md` tracks the pending CFRG decision.
#[derive(Clone, Copy, Debug, Default)]
pub struct XWing;

impl XWing {
    fn encapsulate_with(
        key: &x_wing::EncapsulationKey,
        randomness: &[u8; 64],
        ciphertext: &mut [u8],
    ) -> Result<SharedSecret> {
        check_len(ciphertext.len(), Self::INFO.ciphertext_len)?;
        let randomness = Zeroizing::new(ArrayN::<u8, 64>::from(*randomness));
        let (c, k) = key.encapsulate_deterministic(&randomness);
        ciphertext.copy_from_slice(c.as_slice());
        take_shared(k)
    }
}

impl Kem for XWing {
    const ID: KemId = KemId::X_WING;
    type EncapsulationKey = x_wing::EncapsulationKey;
    type DecapsulationKey = x_wing::DecapsulationKey;

    fn generate() -> Result<Self::DecapsulationKey> {
        let mut seed = Zeroizing::new([0u8; 32]);
        fill(&mut seed[..])?;
        Ok(x_wing::DecapsulationKey::from(*seed))
    }

    fn import_decapsulation_key(
        encoding: KeyEncoding,
        bytes: &[u8],
    ) -> Result<Self::DecapsulationKey> {
        match encoding {
            KeyEncoding::Seed => {
                let seed =
                    Zeroizing::new(<[u8; 32]>::try_from(bytes).map_err(|_| Error::InvalidLength)?);
                Ok(x_wing::DecapsulationKey::from(*seed))
            }
            // Expanded X-Wing keys must not move between implementations (draft §5.5.1).
            _ => Err(Error::Unsupported),
        }
    }

    fn export_decapsulation_key(
        key: &Self::DecapsulationKey,
        encoding: KeyEncoding,
        out: &mut [u8],
    ) -> Result<()> {
        match encoding {
            KeyEncoding::Seed => {
                check_len(out.len(), 32)?;
                out.copy_from_slice(key.as_bytes());
                Ok(())
            }
            _ => Err(Error::Unsupported),
        }
    }

    fn encapsulation_key(key: &Self::DecapsulationKey) -> Result<Self::EncapsulationKey> {
        Ok(key.encapsulation_key().clone())
    }

    fn parse_encapsulation_key(bytes: &[u8]) -> Result<Self::EncapsulationKey> {
        check_len(bytes.len(), Self::INFO.encapsulation_key_len)?;
        // Runs the ML-KEM-768 encapsulation-key check on the first 1184 bytes; any 32
        // bytes are a valid X25519 public key.
        x_wing::EncapsulationKey::try_from(bytes).map_err(|_| Error::InvalidPublicKey)
    }

    fn write_encapsulation_key(key: &Self::EncapsulationKey, out: &mut [u8]) -> Result<()> {
        let encoded = key.to_bytes();
        check_len(out.len(), encoded.len())?;
        out.copy_from_slice(encoded.as_slice());
        Ok(())
    }

    fn encapsulate(key: &Self::EncapsulationKey, ciphertext: &mut [u8]) -> Result<SharedSecret> {
        let mut randomness = Zeroizing::new([0u8; 64]);
        fill(&mut randomness[..])?;
        Self::encapsulate_with(key, &randomness, ciphertext)
    }

    fn decapsulate(key: &Self::DecapsulationKey, ciphertext: &[u8]) -> Result<SharedSecret> {
        let c = x_wing::Ciphertext::try_from(ciphertext).map_err(|_| Error::InvalidLength)?;
        take_shared(key.decapsulate(&c))
    }
}

impl KemDerand for XWing {
    fn encapsulate_derand(
        key: &Self::EncapsulationKey,
        randomness: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<SharedSecret> {
        let randomness =
            Zeroizing::new(<[u8; 64]>::try_from(randomness).map_err(|_| Error::InvalidLength)?);
        Self::encapsulate_with(key, &randomness, ciphertext)
    }
}
