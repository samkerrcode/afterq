//! One-shot `seal` and `open` (DESIGN.md › Sealing and › Opening; SPEC.md), and the
//! header work the streaming [`Sealer`](crate::Sealer) and [`Opener`](crate::Opener) share
//! with them.
//!
//! Every function takes the backend explicitly; the public functions pass the one compiled
//! into the build. Randomness enters through [`Entropy`], so the golden-vector generator
//! (test code only) can seal deterministically without any deterministic operation being
//! reachable from the public API.

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use afterq_core::backend::Backend;
use afterq_core::registry::{KdfShape, PayloadProfile};
use afterq_core::secret::SecretVec;
use afterq_core::{Class, Error, KdfId, Result, SharedSecret, StanzaType, Status, Suite};

use crate::format::{
    self, CHUNK_LOG2_DEFAULT, DEK_LEN, FIXED_HEADER_LEN, FixedHeader, Header, HpkeStanza,
    MAX_CONTEXT_LEN, MAX_HEADER_LEN, MAX_RECIPIENTS, NONCE_SUFFIX_LEN, PAYLOAD_NONCE_LEN,
    RawExtension, RawStanza,
};
use crate::hpke;
use crate::keys::{Keys, PublicKey, SecretKey, find_key};
use crate::schedule::{self, Subkeys};
use crate::stream::{self, ChunkCounter, ChunkOpener, ChunkParams, ChunkSealer};

/// What the caller allows when sealing (decision D2.1). Supplied by the caller.
///
/// Sealing checks the status of everything the object will use (the payload profile, the
/// HPKE KDF and AEAD that wrap the DEK, and every recipient's KEM) against
/// `minimum_status`. The default is [`Status::Recommended`], so sealing with an
/// `Experimental` algorithm (today: every suite, because every post-quantum KEM is still
/// `Experimental`) needs [`SealPolicy::allow_experimental`]. `Forbidden` algorithms never
/// seal, whatever the policy says.
///
/// Non-exhaustive, so fields can be added without breaking callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SealPolicy {
    /// The least acceptable algorithm status. Default: [`Status::Recommended`].
    pub minimum_status: Status,
}

impl SealPolicy {
    /// The default policy: only `Recommended` algorithms.
    pub const fn new() -> Self {
        Self {
            minimum_status: Status::Recommended,
        }
    }

    /// Also allows `Experimental` algorithms: the explicit opt-in every suite needs today.
    pub const fn allow_experimental() -> Self {
        Self::new().with_minimum_status(Status::Experimental)
    }

    /// With a different least acceptable status. [`Status::Forbidden`] still refuses
    /// `Forbidden` algorithms.
    #[must_use]
    pub const fn with_minimum_status(mut self, status: Status) -> Self {
        self.minimum_status = status;
        self
    }
}

impl Default for SealPolicy {
    fn default() -> Self {
        Self::new()
    }
}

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
    /// The most stanzas addressed to the caller's keys that will be tried. A header naming
    /// them more often is refused with [`Error::Policy`] before any unwrap. Default 16.
    pub max_unwrap_attempts: usize,
    /// A suite the object must have been sealed under (decision D2.6): its payload profile
    /// must be the suite's, and the stanza that is opened must use a recipient KEM the
    /// suite allows and the suite's HPKE KDF and AEAD. Anything else is refused with
    /// [`Error::Policy`] before any unwrap. Default: none, so any suite is accepted.
    pub required_suite: Option<Suite>,
}

impl OpenPolicy {
    /// The default policy.
    pub const fn new() -> Self {
        Self {
            minimum_status: Status::Deprecated,
            max_unwrap_attempts: 16,
            required_suite: None,
        }
    }

    /// Requiring a suite.
    #[must_use]
    pub const fn with_required_suite(mut self, suite: Suite) -> Self {
        self.required_suite = Some(suite);
        self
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
pub(crate) struct SystemEntropy<'b>(pub(crate) &'b dyn Backend);

impl Entropy for SystemEntropy<'_> {
    fn fill(&self, out: &mut [u8]) -> Result<()> {
        self.0.rng().fill(out)
    }

    fn encapsulate(&self, recipient: &PublicKey) -> Result<(Vec<u8>, SharedSecret)> {
        recipient.handle().encapsulate()
    }
}

pub(crate) fn check_context(context: &[u8]) -> Result<()> {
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

/// The post-quantum recipient rule (DESIGN.md › Sealing, step 4): if any recipient's KEM is
/// post-quantum or hybrid, no recipient may be classical-only, because a classical stanza
/// would let a future quantum attacker unwrap the DEK that the others protect. Checked over
/// the complete recipient set, on seal and (from Phase 4) on rewrap.
pub(crate) fn pq_recipient_rule(classes: impl Iterator<Item = Class> + Clone) -> Result<()> {
    let any_pq = classes.clone().any(Class::counts_as_post_quantum);
    let any_classical = classes.into_iter().any(|c| !c.counts_as_post_quantum());
    if any_pq && any_classical {
        return Err(Error::Policy);
    }
    Ok(())
}

/// The recipients, without repeats (the first of identical keys is kept), after the public
/// checks of sealing: their number, the suite's recipient KEMs (D2.6), the post-quantum
/// recipient rule, and the status of every algorithm the object will use (D2.1).
fn checked_recipients<'r>(
    suite: Suite,
    recipients: &[&'r PublicKey],
    policy: &SealPolicy,
) -> Result<Vec<&'r PublicKey>> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(Error::InvalidLength);
    }
    let mut unique: Vec<&PublicKey> = Vec::with_capacity(recipients.len());
    for &r in recipients {
        if !unique.iter().any(|u| u.key_id() == r.key_id() && *u == r) {
            unique.push(r);
        }
    }
    if unique.iter().any(|r| !suite.allows_recipient(r.kem())) {
        return Err(Error::Policy);
    }
    let infos = unique
        .iter()
        .map(|r| r.kem().info().ok_or(Error::UnknownAlgorithm))
        .collect::<Result<Vec<_>>>()?;
    pq_recipient_rule(infos.iter().map(|k| k.class))?;
    // `Forbidden` never seals, whatever the policy.
    let least = policy.minimum_status.min(Status::Deprecated);
    let spec = suite.spec();
    let profile = spec.profile.info().ok_or(Error::UnknownAlgorithm)?;
    let kdf = spec.hpke_kdf.info().ok_or(Error::UnknownAlgorithm)?;
    let aead = spec.hpke_aead.info().ok_or(Error::UnknownAlgorithm)?;
    let statuses = [profile.status(), kdf.status, aead.status]
        .into_iter()
        .chain(infos.iter().map(|k| k.status));
    if statuses.into_iter().any(|s| s > least) {
        return Err(Error::Policy);
    }
    Ok(unique)
}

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

/// Appends the header, with its MAC, to `out` and returns where it is.
fn write_header_with_mac(
    backend: &dyn Backend,
    profile: &PayloadProfile,
    fixed: &[u8; FIXED_HEADER_LEN],
    stanzas: &[RawStanza],
    extensions: &[RawExtension],
    subkeys: &Subkeys,
    out: &mut Vec<u8>,
) -> Result<Range<usize>> {
    let mac_len = mac_len(profile)?;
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
    Ok(range)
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
    let params = chunk_params(profile, fixed[6])?;
    let payload_len = stream::sealed_len(plaintext.len(), &params)?;
    let header_len = format::header_len(stanzas, extensions, mac_len(profile)?);
    if payload_out.is_some() {
        out.reserve(header_len);
    } else {
        out.reserve(header_len + payload_len);
    }
    write_header_with_mac(backend, profile, fixed, stanzas, extensions, subkeys, out)?;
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

/// Everything sealing decides before the first payload byte: the fixed header, one stanza
/// per recipient and the subkeys.
pub(crate) struct Prepared {
    pub(crate) profile: &'static PayloadProfile,
    pub(crate) fixed: [u8; FIXED_HEADER_LEN],
    pub(crate) stanzas: Vec<RawStanza>,
    pub(crate) subkeys: Subkeys,
}

/// DESIGN.md › Sealing, steps 1–4: checks the arguments and the policy, draws the DEK and
/// the payload nonce, derives the subkeys and wraps the DEK for every recipient.
pub(crate) fn prepare(
    backend: &dyn Backend,
    entropy: &dyn Entropy,
    suite: Suite,
    recipients: &[&PublicKey],
    context: &[u8],
    policy: &SealPolicy,
) -> Result<Prepared> {
    check_context(context)?;
    let spec = suite.spec();
    let profile = spec.profile.info().ok_or(Error::UnknownAlgorithm)?;
    check_profile_served(backend, profile)?;
    let recipients = checked_recipients(suite, recipients, policy)?;

    // A fresh DEK and payload nonce for exactly this object (DESIGN.md › Sealing, step 1).
    let mut dek = SecretVec::zeroed(DEK_LEN);
    entropy.fill(dek.expose_secret_mut())?;
    let mut payload_nonce = [0; PAYLOAD_NONCE_LEN];
    entropy.fill(&mut payload_nonce)?;
    let fixed = FixedHeader::new(spec.profile, CHUNK_LOG2_DEFAULT, payload_nonce).to_bytes();

    let subkeys = schedule::derive(backend, profile, dek.expose_secret(), &fixed, context)?;
    let stanzas = recipients
        .iter()
        .map(|r| {
            wrap_dek(
                backend,
                entropy,
                &fixed,
                r,
                spec.hpke_kdf,
                spec.hpke_aead,
                dek.expose_secret(),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    if format::header_len(&stanzas, &[], mac_len(profile)?) > MAX_HEADER_LEN {
        return Err(Error::InvalidLength);
    }
    Ok(Prepared {
        profile,
        fixed,
        stanzas,
        subkeys,
    })
}

/// Seals in one call.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_into(
    backend: &dyn Backend,
    entropy: &dyn Entropy,
    suite: Suite,
    recipients: &[&PublicKey],
    context: &[u8],
    policy: &SealPolicy,
    plaintext: &[u8],
    out: &mut Vec<u8>,
    payload_out: Option<&mut Vec<u8>>,
) -> Result<usize> {
    let p = prepare(backend, entropy, suite, recipients, context, policy)?;
    write_object(
        backend,
        p.profile,
        &p.fixed,
        &p.stanzas,
        &[],
        &p.subkeys,
        plaintext,
        out,
        payload_out,
    )
}

/// The header and a payload sealer for the streaming [`Sealer`](crate::Sealer).
pub(crate) fn start_stream(
    backend: &dyn Backend,
    entropy: &dyn Entropy,
    suite: Suite,
    recipients: &[&PublicKey],
    context: &[u8],
    policy: &SealPolicy,
) -> Result<(Vec<u8>, ChunkSealer)> {
    let p = prepare(backend, entropy, suite, recipients, context, policy)?;
    let mut header = Vec::new();
    write_header_with_mac(
        backend,
        p.profile,
        &p.fixed,
        &p.stanzas,
        &[],
        &p.subkeys,
        &mut header,
    )?;
    let params = chunk_params(p.profile, p.fixed[6])?;
    let aead_key = backend
        .aead(p.profile.aead)?
        .new_key(p.subkeys.payload_key.expose_secret())?;
    let sealer = ChunkSealer::new(aead_key, p.subkeys.nonce_prefix, p.fixed, params)?;
    Ok((header, sealer))
}

/// Seals `plaintext` to `recipients` under `suite`, bound to `context`, and returns the
/// attached envelope (`header ‖ payload`). Returns only when the whole envelope is built;
/// for data that does not fit in memory, use the streaming [`Sealer`](crate::Sealer).
///
/// * `recipients`: 1 to 256 public keys, each of which can open the envelope. Identical
///   keys are sealed to once. Each stanza uses its recipient's own KEM and the suite's HPKE
///   KDF and AEAD; the payload uses the suite's profile. A suite names the recipient KEMs
///   it seals to ([`Suite::allows_recipient`]): [`Suite::Cnsa2`] seals only to ML-KEM-1024
///   keys, the other suites to any post-quantum or hybrid key. A recipient the suite does
///   not allow is [`Error::Policy`]; none, or more than 256, is [`Error::InvalidLength`].
/// * `context` is application data the opener must supply byte for byte, such as a tenant,
///   an object ID and a purpose, at most [`MAX_CONTEXT_LEN`](crate::format::MAX_CONTEXT_LEN)
///   bytes. It is not stored in the envelope. The empty context is a value of its own.
///   Encode several fields unambiguously, for example each with a length prefix.
/// * `policy` sets the least algorithm status the caller accepts. Every suite is
///   `Experimental` today, so sealing needs [`SealPolicy::allow_experimental`]; with the
///   default policy it fails with [`Error::Policy`].
///
/// ```
/// use afterq::{OpenPolicy, SealPolicy, SecretKey, Suite};
///
/// let recipient = SecretKey::generate_for(Suite::Default)?;
/// let envelope = afterq::seal(
///     Suite::Default,
///     &[recipient.public_key()],
///     b"tenant-7/invoice-42",
///     &SealPolicy::allow_experimental(),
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
    policy: &SealPolicy,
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
        policy,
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
    policy: &SealPolicy,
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
        policy,
        plaintext,
        &mut header,
        Some(&mut payload),
    )?;
    Ok(Detached { header, payload })
}

// ---- Opening ---------------------------------------------------------------------------

/// Opens an attached envelope with `keys` (one [`SecretKey`] or a
/// [`KeySet`](crate::KeySet)), the `context` it was sealed with and the caller's `policy`.
///
/// Returns the plaintext only after `header_mac` and every chunk have verified (the
/// "object authenticated" level of DESIGN.md › Opening). The checks run in the order of
/// SPEC.md › Opening, and the error says which class failed:
///
/// * [`Error::Malformed`], [`Error::UnknownAlgorithm`], [`Error::Unsupported`],
///   [`Error::Policy`] and [`Error::NoRecipient`] are decided on public header bytes, the
///   keys' public halves and the policy, before any secret operation;
/// * [`Error::Crypto`] is every failure after an unwrap was attempted: wrong key, wrong
///   context, a tampered header or payload, truncation. It carries no detail.
///
/// For input that does not fit in memory, use the streaming [`Opener`](crate::Opener).
pub fn open(
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    envelope: &[u8],
) -> Result<Vec<u8>> {
    open_attached_with(crate::backend(), keys, context, policy, envelope)
}

/// As [`open`], for a header and payload stored apart. The header must be exactly
/// `header_len` bytes.
pub fn open_detached(
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    header: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    open_detached_with(crate::backend(), keys, context, policy, header, payload)
}

pub(crate) fn open_attached_with(
    backend: &dyn Backend,
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    envelope: &[u8],
) -> Result<Vec<u8>> {
    check_context(context)?;
    let (header, payload) = Header::parse(envelope)?;
    open_parsed(backend, keys, context, policy, &header, payload)
}

pub(crate) fn open_detached_with(
    backend: &dyn Backend,
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    header: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    check_context(context)?;
    let header = Header::parse_detached(header)?;
    open_parsed(backend, keys, context, policy, &header, payload)
}

/// R20: the public checks on a stanza addressed to one of the caller's keys. Returns the
/// HPKE suite to unwrap with.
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
    if let Some(suite) = policy.required_suite {
        let spec = suite.spec();
        if !suite.allows_recipient(stanza.kem)
            || stanza.kdf != spec.hpke_kdf
            || stanza.aead != spec.hpke_aead
        {
            return Err(Error::Policy);
        }
    }
    Ok(hpke::Suite {
        kem: stanza.kem,
        kdf: stanza.kdf,
        aead: stanza.aead,
    })
}

/// A header that has been verified: `header_mac` checked under the DEK one of the caller's
/// keys unwrapped. What the payload step needs.
pub(crate) struct Verified {
    profile: &'static PayloadProfile,
    params: ChunkParams,
    subkeys: Subkeys,
}

impl Verified {
    /// The payload opener for this object, for the streaming reader. A failure is
    /// [`Error::Crypto`]: it comes after the unwrap.
    pub(crate) fn chunk_opener(
        self,
        backend: &dyn Backend,
        fixed: &[u8; FIXED_HEADER_LEN],
    ) -> Result<ChunkOpener> {
        let aead_key = backend
            .aead(self.profile.aead)
            .and_then(|aead| aead.new_key(self.subkeys.payload_key.expose_secret()))
            .map_err(|_| Error::Crypto)?;
        ChunkOpener::new(aead_key, self.subkeys.nonce_prefix, *fixed, self.params, 0)
            .map_err(|_| Error::Crypto)
    }
}

/// DESIGN.md › Opening, steps 2–4, on a header that passed R1–R16: everything up to and
/// including `header_mac`. No payload byte has been read when it returns.
///
/// The order is that of SPEC.md › Opening: R17, R18, then R19 and R21 over all the
/// stanzas that name one of the keys, then R20 and R22 for each candidate in stanza order.
pub(crate) fn verify_header(
    backend: &dyn Backend,
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    header: &Header<'_>,
) -> Result<Verified> {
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
    if policy
        .required_suite
        .is_some_and(|suite| suite.spec().profile != header.fixed().profile)
    {
        return Err(Error::Policy);
    }
    let params = chunk_params(profile, header.fixed().chunk_log2)?;
    // R19: stanzas addressed to one of the keys, found by an indexed lookup on the public
    // KEM and key ID.
    let mut candidates = header
        .stanzas()
        .iter()
        .filter_map(|s| s.hpke)
        .filter_map(|s| find_key(keys, s.kem, &s.key_id).map(|key| (s, key)))
        .peekable();
    if candidates.peek().is_none() {
        return Err(Error::NoRecipient);
    }
    // R21: the work a header may ask for is bounded before any is done, so it is checked
    // over every candidate before R20 looks at any one of them.
    if candidates.clone().count() > policy.max_unwrap_attempts {
        return Err(Error::Policy);
    }

    let info = schedule::dek_wrap_info(header.fixed_bytes());
    let mut public_error = None;
    let mut attempted = false;
    for (stanza, key) in candidates {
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
        if let Some(subkeys) =
            unwrap_and_verify(backend, key, context, header, suite, &stanza, &info)
        {
            return Ok(Verified {
                profile,
                params,
                subkeys,
            });
        }
    }
    if attempted {
        Err(Error::Crypto)
    } else {
        Err(public_error.unwrap_or(Error::Crypto))
    }
}

/// DESIGN.md › Opening, steps 2–5, for the whole payload in memory.
fn open_parsed(
    backend: &dyn Backend,
    keys: &dyn Keys,
    context: &[u8],
    policy: &OpenPolicy,
    header: &Header<'_>,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let verified = verify_header(backend, keys, context, policy, header)?;
    // Only now is any payload byte decrypted (R23–R25). Every failure is `Crypto`.
    let aead_key = backend
        .aead(verified.profile.aead)
        .and_then(|aead| aead.new_key(verified.subkeys.payload_key.expose_secret()))
        .map_err(|_| Error::Crypto)?;
    stream::open_payload(
        &*aead_key,
        verified.subkeys.nonce_prefix.expose_secret(),
        header.fixed_bytes(),
        &verified.params,
        ChunkCounter::new(&verified.params),
        payload,
    )
    .map_err(|_| Error::Crypto)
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
    use crate::keys::KeySet;
    use afterq_core::KemId;
    use alloc::vec;

    const ALLOW: SealPolicy = SealPolicy::allow_experimental();

    fn key(kem: KemId) -> SecretKey {
        SecretKey::generate(kem).unwrap()
    }

    #[test]
    fn every_suite_round_trips_attached_and_detached() {
        let policy = OpenPolicy::default();
        for &suite in Suite::ALL {
            let sk = SecretKey::generate_for(suite).unwrap();
            for len in [0, 1, 255, 65536, 65537, 200_000] {
                let pt: Vec<u8> = (0..len).map(|i: usize| (i * 7).to_le_bytes()[0]).collect();
                let env = seal(suite, &[sk.public_key()], b"ctx", &ALLOW, &pt).unwrap();
                assert_eq!(
                    open(&sk, b"ctx", &policy, &env).unwrap(),
                    pt,
                    "{suite} {len}"
                );
                let d = seal_detached(suite, &[sk.public_key()], b"ctx", &ALLOW, &pt).unwrap();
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

    /// D2.1: sealing checks the status of everything the object uses.
    #[test]
    fn sealing_needs_an_opt_in_for_experimental_algorithms() {
        let sk = key(KemId::X_WING);
        for &suite in Suite::ALL {
            let pk = SecretKey::generate_for(suite).unwrap();
            assert_eq!(
                seal(suite, &[pk.public_key()], b"", &SealPolicy::default(), b"x").unwrap_err(),
                Error::Policy,
                "{suite}"
            );
        }
        let deprecated = SealPolicy::new().with_minimum_status(Status::Deprecated);
        assert!(seal(Suite::Default, &[sk.public_key()], b"", &deprecated, b"x").is_ok());
        let forbidden = SealPolicy::new().with_minimum_status(Status::Forbidden);
        assert!(seal(Suite::Default, &[sk.public_key()], b"", &forbidden, b"x").is_ok());
    }

    #[test]
    fn several_recipients_each_open() {
        let policy = OpenPolicy::default();
        let keys = [
            key(KemId::X_WING),
            key(KemId::ML_KEM_768),
            key(KemId::ML_KEM_1024),
            key(KemId::X_WING),
        ];
        let publics: Vec<&PublicKey> = keys.iter().map(SecretKey::public_key).collect();
        let env = seal(Suite::Default, &publics, b"team", &ALLOW, b"shared").unwrap();
        let (h, _) = Header::parse(&env).unwrap();
        assert_eq!(h.stanzas().len(), 4);
        for (i, sk) in keys.iter().enumerate() {
            assert_eq!(open(sk, b"team", &policy, &env).unwrap(), b"shared", "{i}");
            assert_eq!(h.stanzas()[i].hpke.unwrap().key_id, *sk.key_id());
        }
        // A key set finds its key by index, whichever key it is.
        let outsider = key(KemId::X_WING);
        let seed = keys[2].to_seed().unwrap();
        let copy = SecretKey::from_seed(KemId::ML_KEM_1024, seed.expose_secret()).unwrap();
        let set: KeySet = [outsider, copy].into_iter().collect();
        assert_eq!(open(&set, b"team", &policy, &env).unwrap(), b"shared");
        assert_eq!(
            open(&key(KemId::X_WING), b"team", &policy, &env).unwrap_err(),
            Error::NoRecipient
        );
        // Identical keys are sealed to once.
        let env = seal(
            Suite::Default,
            &[publics[0], publics[1], publics[0]],
            b"",
            &ALLOW,
            b"",
        )
        .unwrap();
        assert_eq!(Header::parse(&env).unwrap().0.stanzas().len(), 2);
    }

    #[test]
    fn recipient_counts_are_bounded() {
        let sk = key(KemId::ML_KEM_768);
        let pk = sk.public_key();
        assert_eq!(
            seal(Suite::Default, &[], b"", &ALLOW, b"").unwrap_err(),
            Error::InvalidLength
        );
        let too_many = vec![pk; MAX_RECIPIENTS + 1];
        assert_eq!(
            seal(Suite::Default, &too_many, b"", &ALLOW, b"").unwrap_err(),
            Error::InvalidLength
        );
        // 256 distinct recipients fit in one header.
        let keys: Vec<SecretKey> = (0..MAX_RECIPIENTS)
            .map(|_| key(KemId::ML_KEM_768))
            .collect();
        let publics: Vec<&PublicKey> = keys.iter().map(SecretKey::public_key).collect();
        let env = seal(Suite::Embedded, &publics, b"", &ALLOW, b"all").unwrap();
        assert_eq!(
            Header::parse(&env).unwrap().0.stanzas().len(),
            MAX_RECIPIENTS
        );
        assert_eq!(
            open(&keys[255], b"", &OpenPolicy::default(), &env).unwrap(),
            b"all"
        );
    }

    /// D2.6: a suite names the recipient KEMs it seals to.
    #[test]
    fn suites_constrain_recipients() {
        let xwing = key(KemId::X_WING);
        let mlkem1024 = key(KemId::ML_KEM_1024);
        assert_eq!(
            seal(Suite::Cnsa2, &[xwing.public_key()], b"", &ALLOW, b"x").unwrap_err(),
            Error::Policy
        );
        assert_eq!(
            seal(
                Suite::Cnsa2,
                &[mlkem1024.public_key(), xwing.public_key()],
                b"",
                &ALLOW,
                b"x"
            )
            .unwrap_err(),
            Error::Policy
        );
        assert!(seal(Suite::Cnsa2, &[mlkem1024.public_key()], b"", &ALLOW, b"x").is_ok());
        // The other suites take any post-quantum or hybrid KEM.
        let env = seal(Suite::Default, &[mlkem1024.public_key()], b"", &ALLOW, b"x").unwrap();
        let (h, _) = Header::parse(&env).unwrap();
        assert_eq!(h.stanzas()[0].hpke.unwrap().kem, KemId::ML_KEM_1024);
        assert_eq!(h.fixed().profile, Suite::Default.spec().profile);
        assert_eq!(
            open(&mlkem1024, b"", &OpenPolicy::default(), &env).unwrap(),
            b"x"
        );
    }

    #[test]
    fn the_pq_recipient_rule() {
        use Class::{Classical, Hybrid, PostQuantum};
        let ok: [&[Class]; 5] = [
            &[PostQuantum],
            &[Hybrid, PostQuantum],
            &[Classical],
            &[Classical, Classical],
            &[],
        ];
        for classes in ok {
            assert!(
                pq_recipient_rule(classes.iter().copied()).is_ok(),
                "{classes:?}"
            );
        }
        let refused: [&[Class]; 3] = [
            &[PostQuantum, Classical],
            &[Classical, Hybrid],
            &[Hybrid, PostQuantum, Classical],
        ];
        for classes in refused {
            assert_eq!(
                pq_recipient_rule(classes.iter().copied()).unwrap_err(),
                Error::Policy,
                "{classes:?}"
            );
        }
    }

    /// D2.6: an opener can require a suite, profile and stanza both.
    #[test]
    fn opening_can_require_a_suite() {
        let mlkem1024 = key(KemId::ML_KEM_1024);
        let cnsa = seal(Suite::Cnsa2, &[mlkem1024.public_key()], b"", &ALLOW, b"x").unwrap();
        let default = seal(Suite::Default, &[mlkem1024.public_key()], b"", &ALLOW, b"x").unwrap();
        let require = OpenPolicy::default().with_required_suite(Suite::Cnsa2);
        assert_eq!(open(&mlkem1024, b"", &require, &cnsa).unwrap(), b"x");
        assert_eq!(
            open(&mlkem1024, b"", &require, &default).unwrap_err(),
            Error::Policy
        );
        let require = OpenPolicy::default().with_required_suite(Suite::Default);
        assert_eq!(open(&mlkem1024, b"", &require, &default).unwrap(), b"x");
        assert_eq!(
            open(&mlkem1024, b"", &require, &cnsa).unwrap_err(),
            Error::Policy
        );
    }

    #[test]
    fn wrong_context_key_and_swapped_objects_fail() {
        let policy = OpenPolicy::default();
        let sk = key(KemId::X_WING);
        let a = seal(
            Suite::Default,
            &[sk.public_key()],
            b"obj-A",
            &ALLOW,
            b"aaaa",
        )
        .unwrap();
        let b = seal(
            Suite::Default,
            &[sk.public_key()],
            b"obj-B",
            &ALLOW,
            b"bbbb",
        )
        .unwrap();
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
        let env = seal(Suite::Embedded, &[sk.public_key()], b"c", &ALLOW, &[3; 100]).unwrap();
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
            seal(Suite::Default, &[pk], &long, &ALLOW, b"").unwrap_err(),
            Error::InvalidLength
        );
        let env = seal(Suite::Default, &[pk], b"", &ALLOW, b"").unwrap();
        assert_eq!(
            open(&sk, &long, &OpenPolicy::default(), &env).unwrap_err(),
            Error::InvalidLength
        );
    }

    #[test]
    fn policy_is_applied_before_any_unwrap() {
        let sk = key(KemId::X_WING);
        let env = seal(Suite::Default, &[sk.public_key()], b"", &ALLOW, b"x").unwrap();
        // Every KEM is Experimental today, so a policy that wants Recommended refuses it.
        let strict = OpenPolicy::default().with_minimum_status(Status::Recommended);
        assert_eq!(open(&sk, b"", &strict, &env).unwrap_err(), Error::Policy);
        let no_budget = OpenPolicy::default().with_max_unwrap_attempts(0);
        assert_eq!(open(&sk, b"", &no_budget, &env).unwrap_err(), Error::Policy);
    }

    /// The unwrap budget counts the stanzas addressed to any of the caller's keys.
    #[test]
    fn the_budget_counts_every_key_in_a_set() {
        let a = key(KemId::X_WING);
        let b = key(KemId::ML_KEM_768);
        let env = seal(
            Suite::Default,
            &[a.public_key(), b.public_key()],
            b"",
            &ALLOW,
            b"x",
        )
        .unwrap();
        let set: KeySet = [a, b].into_iter().collect();
        let one = OpenPolicy::default().with_max_unwrap_attempts(1);
        assert_eq!(open(&set, b"", &one, &env).unwrap_err(), Error::Policy);
        let two = OpenPolicy::default().with_max_unwrap_attempts(2);
        assert_eq!(open(&set, b"", &two, &env).unwrap(), b"x");
    }
}
