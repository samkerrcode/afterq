//! One-shot `seal` and `open` (DESIGN.md › Sealing and › Opening; SPEC.md).
//!
//! Every function takes the backend explicitly; the public functions pass the one compiled
//! into the build. Randomness enters through [`Entropy`], so the golden-vector generator
//! (test code only) can seal deterministically without any deterministic operation being
//! reachable from the public API.

use alloc::vec::Vec;
use core::fmt;

use afterq_core::backend::Backend;
use afterq_core::registry::{KdfShape, PayloadProfile};
use afterq_core::secret::SecretVec;
use afterq_core::{Error, KdfId, Result, SharedSecret, StanzaType, Status, Suite};

use crate::format::{
    self, CHUNK_LOG2_DEFAULT, DEK_LEN, FIXED_HEADER_LEN, FixedHeader, Header, HpkeStanza,
    MAX_CONTEXT_LEN, MAX_HEADER_LEN, NONCE_SUFFIX_LEN, PAYLOAD_NONCE_LEN, RawExtension, RawStanza,
};
use crate::hpke;
use crate::keys::{PublicKey, SecretKey};
use crate::schedule::{self, Subkeys};
use crate::stream::{self, ChunkCounter, ChunkParams};

/// What the caller allows when opening. Supplied by the caller, never read from the file.
///
/// Non-exhaustive, so fields can be added (an expected signer, more work budgets, legacy
/// access) without breaking callers: start from [`OpenPolicy::default`] and change what
/// you need (decision D1.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenPolicy {
    /// The least acceptable algorithm status. A file whose payload profile, or whose
    /// recipient stanza, uses an algorithm with a worse status is refused with
    /// [`Error::Policy`]. Default: [`Status::Deprecated`], so only `Forbidden` algorithms
    /// are refused (DESIGN.md › Algorithm status).
    pub minimum_status: Status,
    /// The most stanzas addressed to the caller's key that will be tried. A header naming
    /// the key more often is refused with [`Error::Policy`] before any unwrap. Default 16.
    pub max_unwrap_attempts: usize,
}

impl OpenPolicy {
    /// The default policy.
    pub const fn new() -> Self {
        Self {
            minimum_status: Status::Deprecated,
            max_unwrap_attempts: 16,
        }
    }

    /// With a different least acceptable status.
    #[must_use]
    pub const fn with_minimum_status(mut self, status: Status) -> Self {
        self.minimum_status = status;
        self
    }

    /// With a different unwrap budget.
    #[must_use]
    pub const fn with_max_unwrap_attempts(mut self, attempts: usize) -> Self {
        self.max_unwrap_attempts = attempts;
        self
    }
}

impl Default for OpenPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// A sealed object as two byte strings, for storing the header apart from the payload.
/// `header ‖ payload` is exactly the attached form.
#[derive(Clone, PartialEq, Eq)]
pub struct Detached {
    /// The header (`header_len` bytes).
    pub header: Vec<u8>,
    /// The payload.
    pub payload: Vec<u8>,
}

impl fmt::Debug for Detached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Detached {{ header: {} bytes, payload: {} bytes }}",
            self.header.len(),
            self.payload.len()
        )
    }
}

/// Where sealing gets its randomness: the DEK, the payload nonce and each encapsulation.
pub(crate) trait Entropy {
    fn fill(&self, out: &mut [u8]) -> Result<()>;
    fn encapsulate(&self, recipient: &PublicKey) -> Result<(Vec<u8>, SharedSecret)>;
}

/// The backend's generator and randomized encapsulation: the only `Entropy` outside tests.
struct SystemEntropy<'b>(&'b dyn Backend);

impl Entropy for SystemEntropy<'_> {
    fn fill(&self, out: &mut [u8]) -> Result<()> {
        self.0.rng().fill(out)
    }

    fn encapsulate(&self, recipient: &PublicKey) -> Result<(Vec<u8>, SharedSecret)> {
        recipient.handle().encapsulate()
    }
}

fn check_context(context: &[u8]) -> Result<()> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// The chunk parameters of an object.
pub(crate) fn chunk_params(profile: &PayloadProfile, chunk_log2: u8) -> Result<ChunkParams> {
    let aead = profile.aead.info().ok_or(Error::UnknownAlgorithm)?;
    let chunk_size = 1usize
        .checked_shl(u32::from(chunk_log2))
        .ok_or(Error::InvalidLength)?;
    Ok(ChunkParams {
        chunk_size,
        tag_len: aead.tag_len,
        nonce_len: aead.nonce_len,
        usage_limit_bytes: aead.usage_limit_bytes,
    })
}

/// R18, backend part: the profile's KDF, AEAD and MAC are all served, and SPEC.md v0
/// defines a key schedule for them: a two-stage KDF, and an AEAD nonce long enough for a
/// prefix before the 5-byte counter and flag. Checked on public data, so nothing after the
/// first unwrap can fail for a reason that is not secret.
fn check_profile_served(backend: &dyn Backend, profile: &PayloadProfile) -> Result<()> {
    let kdf = profile.kdf.info().ok_or(Error::UnknownAlgorithm)?;
    let aead = profile.aead.info().ok_or(Error::UnknownAlgorithm)?;
    profile.mac.info().ok_or(Error::UnknownAlgorithm)?;
    if !matches!(kdf.shape, KdfShape::TwoStage { .. }) || aead.nonce_len <= NONCE_SUFFIX_LEN {
        return Err(Error::Unsupported);
    }
    backend.kdf(profile.kdf)?;
    backend.aead(profile.aead)?;
    backend.mac(profile.mac)?;
    Ok(())
}

fn mac_len(profile: &PayloadProfile) -> Result<usize> {
    Ok(profile.mac.info().ok_or(Error::UnknownAlgorithm)?.tag_len)
}

// ---- Sealing ---------------------------------------------------------------------------

/// Wraps the DEK for one recipient with HPKE base mode and returns the stanza.
pub(crate) fn wrap_dek(
    backend: &dyn Backend,
    entropy: &dyn Entropy,
    fixed: &[u8; FIXED_HEADER_LEN],
    recipient: &PublicKey,
    kdf: KdfId,
    aead: afterq_core::AeadId,
    dek: &[u8],
) -> Result<RawStanza> {
    let suite = hpke::Suite {
        kem: recipient.kem(),
        kdf,
        aead,
    };
    let (enc, shared_secret) = entropy.encapsulate(recipient)?;
    let metadata = format::hpke_metadata(recipient.kem(), kdf, aead, recipient.key_id());
    let info = schedule::dek_wrap_info(fixed);
    let mut context = hpke::setup_sender_with(backend, suite, &shared_secret, &info)?;
    let wrapped_dek = context.seal(&metadata, dek)?;
    Ok(RawStanza {
        stanza_type: StanzaType::HPKE.to_u16(),
        body: format::encode_hpke_body(&metadata, &enc, &wrapped_dek)?,
    })
}

/// Writes the header (with its MAC) and the payload. The payload goes to `payload_out`, or
/// after the header in `out` if there is none, in which case `out` is allocated once at
/// its final size. Returns `header_len`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_object(
    backend: &dyn Backend,
    profile: &PayloadProfile,
    fixed: &[u8; FIXED_HEADER_LEN],
    stanzas: &[RawStanza],
    extensions: &[RawExtension],
    subkeys: &Subkeys,
    plaintext: &[u8],
    out: &mut Vec<u8>,
    payload_out: Option<&mut Vec<u8>>,
) -> Result<usize> {
    let mac_len = mac_len(profile)?;
    let params = chunk_params(profile, fixed[6])?;
    let payload_len = stream::sealed_len(plaintext.len(), &params)?;
    let header_len = format::header_len(stanzas, extensions, mac_len);
    if payload_out.is_some() {
        out.reserve(header_len);
    } else {
        out.reserve(header_len + payload_len);
    }
    let range = format::write_header(out, fixed, stanzas, extensions, mac_len)?;
    let mac_at = range.end - mac_len;
    let (input, tag) = out[range.start..range.end].split_at_mut(mac_at - range.start);
    schedule::compute_header_mac(
        backend,
        profile,
        subkeys.mac_key.expose_secret(),
        input,
        tag,
    )?;
    let aead_key = backend
        .aead(profile.aead)?
        .new_key(subkeys.payload_key.expose_secret())?;
    let target = match payload_out {
        Some(p) => {
            p.reserve(payload_len);
            p
        }
        None => out,
    };
    stream::seal_payload(
        &*aead_key,
        subkeys.nonce_prefix.expose_secret(),
        fixed,
        &params,
        ChunkCounter::new(&params),
        plaintext,
        target,
    )?;
    Ok(header_len)
}

/// Seals to the recipients (exactly one in Phase 1).
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_into(
    backend: &dyn Backend,
    entropy: &dyn Entropy,
    suite: Suite,
    recipients: &[&PublicKey],
    context: &[u8],
    plaintext: &[u8],
    out: &mut Vec<u8>,
    payload_out: Option<&mut Vec<u8>>,
) -> Result<usize> {
    check_context(context)?;
    let recipient = match recipients {
        [] => return Err(Error::InvalidLength),
        [one] => *one,
        // Several recipients, and the PQ-recipient rule that comes with them, are Phase 2.
        _ => return Err(Error::Unsupported),
    };
    let spec = suite.spec();
    let profile = spec.profile.info().ok_or(Error::UnknownAlgorithm)?;
    check_profile_served(backend, profile)?;

    // A fresh DEK and payload nonce for exactly this object (DESIGN.md › Sealing, step 1).
    let mut dek = SecretVec::zeroed(DEK_LEN);
    entropy.fill(dek.expose_secret_mut())?;
    let mut payload_nonce = [0; PAYLOAD_NONCE_LEN];
    entropy.fill(&mut payload_nonce)?;
    let fixed = FixedHeader::new(spec.profile, CHUNK_LOG2_DEFAULT, payload_nonce).to_bytes();

    let subkeys = schedule::derive(backend, profile, dek.expose_secret(), &fixed, context)?;
    let stanza = wrap_dek(
        backend,
        entropy,
        &fixed,
        recipient,
        spec.hpke_kdf,
        spec.hpke_aead,
        dek.expose_secret(),
    )?;
    let stanzas = [stanza];
    if format::header_len(&stanzas, &[], mac_len(profile)?) > MAX_HEADER_LEN {
        return Err(Error::InvalidLength);
    }
    write_object(
        backend,
        profile,
        &fixed,
        &stanzas,
        &[],
        &subkeys,
        plaintext,
        out,
        payload_out,
    )
}

/// Seals `plaintext` to one recipient under `suite`, bound to `context`, and returns the
/// attached envelope (`header ‖ payload`).
///
/// * `recipients` must hold exactly one key in this release (several arrive in Phase 2):
///   none is [`Error::InvalidLength`], more than one [`Error::Unsupported`]. The stanza
///   uses the recipient key's own KEM and the suite's HPKE KDF and AEAD; the payload uses
///   the suite's profile. **A suite does not constrain the recipient's KEM in this
///   release:** sealing under [`Suite::Cnsa2`] to an X-Wing key succeeds, so the object has
///   the CNSA 2.0 profile but not an ML-KEM-1024 wrap. Whether a suite restricts its
///   recipients is decision D2.6 (Phase 2).
/// * `context` is application data the opener must supply byte for byte, such as a tenant,
///   an object ID and a purpose, at most [`MAX_CONTEXT_LEN`](crate::format::MAX_CONTEXT_LEN)
///   bytes. It is not stored in the envelope. The empty context is a value of its own.
///
/// Every suite is `Experimental` today; the opt-in that sealing with one will need is
/// decision D2.1 (Phase 2).
///
/// ```
/// use afterq::{OpenPolicy, SecretKey, Suite};
///
/// let recipient = SecretKey::generate_for(Suite::Default)?;
/// let envelope = afterq::seal(
///     Suite::Default,
///     &[recipient.public_key()],
///     b"tenant-7/invoice-42",
///     b"hello",
/// )?;
/// let opened = afterq::open(&recipient, b"tenant-7/invoice-42", &OpenPolicy::default(), &envelope)?;
/// assert_eq!(opened, b"hello");
/// // Another context fails, before any plaintext is produced.
/// assert!(afterq::open(&recipient, b"tenant-7/invoice-43", &OpenPolicy::default(), &envelope).is_err());
/// # Ok::<(), afterq::Error>(())
/// ```
pub fn seal(
    suite: Suite,
    recipients: &[&PublicKey],
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let backend = crate::backend();
    let mut out = Vec::new();
    seal_into(
        backend,
        &SystemEntropy(backend),
        suite,
        recipients,
        context,
        plaintext,
        &mut out,
        None,
    )?;
    Ok(out)
}

/// As [`seal`], but returns the header and the payload separately, for storing the header
/// apart (the form header-only rewrap needs). The bytes are those of the attached form.
pub fn seal_detached(
    suite: Suite,
    recipients: &[&PublicKey],
    context: &[u8],
    plaintext: &[u8],
) -> Result<Detached> {
    let backend = crate::backend();
    let mut header = Vec::new();
    let mut payload = Vec::new();
    seal_into(
        backend,
        &SystemEntropy(backend),
        suite,
        recipients,
        context,
        plaintext,
        &mut header,
        Some(&mut payload),
    )?;
    Ok(Detached { header, payload })
}

// ---- Opening ---------------------------------------------------------------------------

/// Opens an attached envelope with `key`, the `context` it was sealed with and the
/// caller's `policy`.
///
/// Returns the plaintext only after `header_mac` and every chunk have verified (the
/// "object authenticated" level of DESIGN.md › Opening). The checks run in the order of
/// SPEC.md › Opening, and the error says which class failed:
///
/// * [`Error::Malformed`], [`Error::UnknownAlgorithm`], [`Error::Unsupported`],
///   [`Error::Policy`] and [`Error::NoRecipient`] are decided on public header bytes, the
///   key's public half and the policy, before any secret operation;
/// * [`Error::Crypto`] is every failure after an unwrap was attempted: wrong key, wrong
///   context, a tampered header or payload, truncation. It carries no detail.
pub fn open(
    key: &SecretKey,
    context: &[u8],
    policy: &OpenPolicy,
    envelope: &[u8],
) -> Result<Vec<u8>> {
    open_attached_with(crate::backend(), key, context, policy, envelope)
}

/// As [`open`], for a header and payload stored apart. The header must be exactly
/// `header_len` bytes.
pub fn open_detached(
    key: &SecretKey,
    context: &[u8],
    policy: &OpenPolicy,
    header: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    open_detached_with(crate::backend(), key, context, policy, header, payload)
}

pub(crate) fn open_attached_with(
    backend: &dyn Backend,
    key: &SecretKey,
    context: &[u8],
    policy: &OpenPolicy,
    envelope: &[u8],
) -> Result<Vec<u8>> {
    check_context(context)?;
    let (header, payload) = Header::parse(envelope)?;
    open_parsed(backend, key, context, policy, &header, payload)
}

pub(crate) fn open_detached_with(
    backend: &dyn Backend,
    key: &SecretKey,
    context: &[u8],
    policy: &OpenPolicy,
    header: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    check_context(context)?;
    let header = Header::parse_detached(header)?;
    open_parsed(backend, key, context, policy, &header, payload)
}

/// R20: the public checks on a stanza addressed to the caller's key. Returns the HPKE
/// suite to unwrap with.
fn candidate_suite(
    backend: &dyn Backend,
    stanza: &HpkeStanza<'_>,
    policy: &OpenPolicy,
) -> Result<hpke::Suite> {
    let kem = stanza.kem.info().ok_or(Error::UnknownAlgorithm)?;
    if stanza.enc.len() != kem.ciphertext_len {
        return Err(Error::Malformed);
    }
    let kdf = stanza.kdf.info().ok_or(Error::UnknownAlgorithm)?;
    let aead = stanza.aead.info().ok_or(Error::UnknownAlgorithm)?;
    if kdf.hpke_id.is_none() || aead.hpke_id.is_none() {
        return Err(Error::UnknownAlgorithm);
    }
    if stanza.wrapped_dek.len() != DEK_LEN + aead.tag_len {
        return Err(Error::Malformed);
    }
    if !matches!(kdf.shape, KdfShape::TwoStage { .. }) {
        return Err(Error::Unsupported);
    }
    backend.kem(stanza.kem)?;
    backend.kdf(stanza.kdf)?;
    backend.aead(stanza.aead)?;
    if [kem.status, kdf.status, aead.status]
        .iter()
        .any(|&s| s > policy.minimum_status)
    {
        return Err(Error::Policy);
    }
    Ok(hpke::Suite {
        kem: stanza.kem,
        kdf: stanza.kdf,
        aead: stanza.aead,
    })
}

/// DESIGN.md › Opening, steps 2–5, on a header that passed R1–R16.
///
/// The order is that of SPEC.md › Opening: R17, R18, then R19 and R21 over all the
/// stanzas that name the key, then R20 and R22 for each candidate in stanza order.
fn open_parsed(
    backend: &dyn Backend,
    key: &SecretKey,
    context: &[u8],
    policy: &OpenPolicy,
    header: &Header<'_>,
    payload: &[u8],
) -> Result<Vec<u8>> {
    // R17: v0 registers no trailer type, so it cannot account for a trailer.
    if header.trailer().is_some() {
        return Err(Error::UnknownAlgorithm);
    }
    // R18: the backend serves the profile, v0 has a key schedule for it, and policy allows
    // it. Everything the payload step needs from the profile is settled here, in public.
    let profile = header.profile();
    check_profile_served(backend, profile)?;
    if profile.status() > policy.minimum_status {
        return Err(Error::Policy);
    }
    let params = chunk_params(profile, header.fixed().chunk_log2)?;
    // R19: stanzas addressed to this key, by the public key ID and KEM.
    let mut candidates = header
        .stanzas()
        .iter()
        .filter_map(|s| s.hpke)
        .filter(|s| s.kem == key.kem() && &s.key_id == key.key_id())
        .peekable();
    if candidates.peek().is_none() {
        return Err(Error::NoRecipient);
    }
    // R21: the work a header may ask for is bounded before any is done, so it is checked
    // over every candidate before R20 looks at any one of them.
    if candidates.clone().count() > policy.max_unwrap_attempts {
        return Err(Error::Policy);
    }

    let fixed = header.fixed_bytes();
    let info = schedule::dek_wrap_info(fixed);
    let mut public_error = None;
    let mut attempted = false;
    for stanza in candidates {
        // R20: public checks on the stanza; a failure skips it.
        let suite = match candidate_suite(backend, &stanza, policy) {
            Ok(suite) => suite,
            Err(e) => {
                public_error.get_or_insert(e);
                continue;
            }
        };
        attempted = true;
        // R22: a failure here moves on to the next candidate and is never reported on
        // its own.
        let Some(subkeys) = unwrap_and_verify(backend, key, context, header, suite, &stanza, &info)
        else {
            continue;
        };
        // Only now is any payload byte decrypted (R23–R25). Every failure is `Crypto`.
        let aead_key = backend
            .aead(profile.aead)
            .and_then(|aead| aead.new_key(subkeys.payload_key.expose_secret()))
            .map_err(|_| Error::Crypto)?;
        return stream::open_payload(
            &*aead_key,
            subkeys.nonce_prefix.expose_secret(),
            fixed,
            &params,
            ChunkCounter::new(&params),
            payload,
        )
        .map_err(|_| Error::Crypto);
    }
    if attempted {
        Err(Error::Crypto)
    } else {
        Err(public_error.unwrap_or(Error::Crypto))
    }
}

/// R22 for one candidate: unwrap the DEK, derive the subkeys, verify `header_mac`. Returns
/// the subkeys, or `None` on any failure: no error from a step that has touched the secret
/// key can reach the caller with its own value.
fn unwrap_and_verify(
    backend: &dyn Backend,
    key: &SecretKey,
    context: &[u8],
    header: &Header<'_>,
    suite: hpke::Suite,
    stanza: &HpkeStanza<'_>,
    info: &[u8],
) -> Option<Subkeys> {
    let dek = hpke::open_base(
        backend,
        suite,
        key.handle(),
        stanza.enc,
        info,
        stanza.metadata,
        stanza.wrapped_dek,
    )
    .ok()?;
    let dek = SecretVec::new(dek);
    if dek.len() != DEK_LEN {
        return None;
    }
    let profile = header.profile();
    let subkeys = schedule::derive(
        backend,
        profile,
        dek.expose_secret(),
        header.fixed_bytes(),
        context,
    )
    .ok()?;
    schedule::verify_header_mac(
        backend,
        profile,
        subkeys.mac_key.expose_secret(),
        header.mac_input(),
        header.mac(),
    )
    .ok()?;
    Some(subkeys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use afterq_core::KemId;
    use alloc::vec;

    fn key(kem: KemId) -> SecretKey {
        SecretKey::generate(kem).unwrap()
    }

    #[test]
    fn every_suite_round_trips_attached_and_detached() {
        let policy = OpenPolicy::default();
        for suite in Suite::ALL {
            let sk = SecretKey::generate_for(suite).unwrap();
            for len in [0, 1, 255, 65536, 65537, 200_000] {
                let pt: Vec<u8> = (0..len).map(|i: usize| (i * 7).to_le_bytes()[0]).collect();
                let env = seal(suite, &[sk.public_key()], b"ctx", &pt).unwrap();
                assert_eq!(
                    open(&sk, b"ctx", &policy, &env).unwrap(),
                    pt,
                    "{suite} {len}"
                );
                let d = seal_detached(suite, &[sk.public_key()], b"ctx", &pt).unwrap();
                let (h, _) = Header::parse(&env).unwrap();
                assert_eq!(d.header.len(), h.len());
                assert_eq!(env.len(), d.header.len() + d.payload.len());
                assert_eq!(
                    open_detached(&sk, b"ctx", &policy, &d.header, &d.payload).unwrap(),
                    pt
                );
                // Attached is the concatenation of detached.
                let mut joined = d.header.clone();
                joined.extend_from_slice(&d.payload);
                assert_eq!(open(&sk, b"ctx", &policy, &joined).unwrap(), pt);
            }
        }
    }

    #[test]
    fn mixed_kem_and_suite() {
        // The stanza uses the recipient's KEM; the suite supplies the profile and the wrap.
        let sk = key(KemId::ML_KEM_1024);
        let env = seal(Suite::Default, &[sk.public_key()], b"", b"x").unwrap();
        let (h, _) = Header::parse(&env).unwrap();
        let s = h.stanzas()[0].hpke.unwrap();
        assert_eq!(s.kem, KemId::ML_KEM_1024);
        assert_eq!(h.fixed().profile, Suite::Default.spec().profile);
        assert_eq!(open(&sk, b"", &OpenPolicy::default(), &env).unwrap(), b"x");
    }

    #[test]
    fn wrong_context_key_and_swapped_objects_fail() {
        let policy = OpenPolicy::default();
        let sk = key(KemId::X_WING);
        let a = seal(Suite::Default, &[sk.public_key()], b"obj-A", b"aaaa").unwrap();
        let b = seal(Suite::Default, &[sk.public_key()], b"obj-B", b"bbbb").unwrap();
        // Two complete objects swapped under one key: each fails under the other's identity.
        assert_eq!(open(&sk, b"obj-A", &policy, &b).unwrap_err(), Error::Crypto);
        assert_eq!(open(&sk, b"obj-B", &policy, &a).unwrap_err(), Error::Crypto);
        assert_eq!(open(&sk, b"", &policy, &a).unwrap_err(), Error::Crypto);
        // Another key of the same KEM is not named by the header.
        let other = key(KemId::X_WING);
        assert_eq!(
            open(&other, b"obj-A", &policy, &a).unwrap_err(),
            Error::NoRecipient
        );
    }

    #[test]
    fn every_single_byte_change_is_rejected() {
        let policy = OpenPolicy::default();
        let sk = key(KemId::ML_KEM_768);
        let env = seal(Suite::Embedded, &[sk.public_key()], b"c", &[3; 100]).unwrap();
        for i in 0..env.len() {
            let mut bad = env.clone();
            bad[i] ^= 0x01;
            assert!(open(&sk, b"c", &policy, &bad).is_err(), "byte {i}");
        }
        let mut longer = env.clone();
        longer.push(0);
        assert_eq!(
            open(&sk, b"c", &policy, &longer).unwrap_err(),
            Error::Crypto
        );
        for cut in 0..env.len() {
            assert!(open(&sk, b"c", &policy, &env[..cut]).is_err(), "cut {cut}");
        }
    }

    #[test]
    fn arguments_are_checked() {
        let sk = key(KemId::X_WING);
        let pk = sk.public_key();
        let long = vec![0; MAX_CONTEXT_LEN + 1];
        assert_eq!(
            seal(Suite::Default, &[pk], &long, b"").unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            seal(Suite::Default, &[], b"", b"").unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            seal(Suite::Default, &[pk, pk], b"", b"").unwrap_err(),
            Error::Unsupported
        );
        let env = seal(Suite::Default, &[pk], b"", b"").unwrap();
        assert_eq!(
            open(&sk, &long, &OpenPolicy::default(), &env).unwrap_err(),
            Error::InvalidLength
        );
    }

    #[test]
    fn policy_is_applied_before_any_unwrap() {
        let sk = key(KemId::X_WING);
        let env = seal(Suite::Default, &[sk.public_key()], b"", b"x").unwrap();
        // Every KEM is Experimental today, so a policy that wants Recommended refuses it.
        let strict = OpenPolicy::default().with_minimum_status(Status::Recommended);
        assert_eq!(open(&sk, b"", &strict, &env).unwrap_err(), Error::Policy);
        let no_budget = OpenPolicy::default().with_max_unwrap_attempts(0);
        assert_eq!(open(&sk, b"", &no_budget, &env).unwrap_err(), Error::Policy);
    }
}
