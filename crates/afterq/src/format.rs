//! The `PQE1` wire format: constants, the strict header parser and the header serializer.
//!
//! `docs/SPEC.md` is authoritative; the rule numbers in comments (`R1`…) are the numbered
//! must-reject rules there. The parser checks every length against a limit from the spec
//! before it allocates, never reads outside the header, and contains no cryptography. It
//! keeps stanzas and extensions as borrowed slices, so a stanza type or algorithm it does
//! not know is carried and skipped, never interpreted: adding an algorithm or a stanza type
//! does not change this module.
//!
//! [`Header::parse`] applies the structural rules R1–R16. The rules that need keys, the
//! backend or the caller's policy (R17–R25) are applied by [`open`](crate::open).
//!
//! # Use and stability
//!
//! For looking at an envelope without opening it, as `afterq inspect` does: its payload
//! profile, its recipients' KEMs and key IDs, its extensions. Nothing [`Header::parse`]
//! returns has been authenticated: `header_mac` is checked only when the object is opened.
//!
//! Covered by semver, like everything `afterq` exports. The module follows `PQE1`, whose bytes
//! are fixed, but it grows with new stanza types, extensions and formats. The structs are
//! `#[non_exhaustive]` for that reason.

use alloc::vec::Vec;
use core::fmt;

use afterq_core::registry::{ExtensionType, PayloadProfile, StanzaType};
use afterq_core::{AeadId, Error, HashId, KdfId, KemId, ProfileId, Result};

/// The magic bytes, and the format's only version indicator (SPEC.md › Fixed header).
pub const MAGIC: [u8; 4] = *b"PQE1";
/// Length of the fixed header: magic, profile, `chunk_log2`, flags and payload nonce.
pub const FIXED_HEADER_LEN: usize = 32;
/// Length of the payload nonce in the fixed header.
pub const PAYLOAD_NONCE_LEN: usize = 24;
/// Length of the fixed header plus the `header_len` field: the bytes a reader needs before
/// it knows how long the header is.
pub const PREAMBLE_LEN: usize = FIXED_HEADER_LEN + 4;
/// Smallest allowed `chunk_log2` (1 KiB chunks).
pub const CHUNK_LOG2_MIN: u8 = 10;
/// Largest allowed `chunk_log2` (1 MiB chunks). Bounds the reader's chunk buffer.
pub const CHUNK_LOG2_MAX: u8 = 20;
/// The `chunk_log2` writers use unless told otherwise (64 KiB chunks).
pub const CHUNK_LOG2_DEFAULT: u8 = 16;
/// Largest allowed `header_len`, in bytes (1 MiB).
pub const MAX_HEADER_LEN: usize = 1 << 20;
/// Largest number of recipient stanzas in one header. A header has at least one.
pub const MAX_STANZAS: usize = 256;
/// Largest number of extensions in one header.
pub const MAX_EXTENSIONS: usize = 64;
/// Largest caller context, in bytes. The context is not stored in the file.
pub const MAX_CONTEXT_LEN: usize = 4096;
/// Largest trailer a `trailer` extension may declare, in bytes.
pub const MAX_TRAILER_LEN: u32 = 1 << 16;
/// Length of a stanza's `key_id`.
pub const KEY_ID_LEN: usize = 16;
/// Length of the data-encryption key (DEK).
pub const DEK_LEN: usize = 32;
/// Length of an HPKE stanza's metadata (`kem_id ‖ kdf_id ‖ aead_id ‖ key_id`), which is
/// also the HPKE `aad` of the DEK wrap.
pub const HPKE_METADATA_LEN: usize = 6 + KEY_ID_LEN;
/// Flag bit: a trailer follows the last chunk (its length is in the `trailer` extension).
pub const FLAG_TRAILER: u8 = 0x01;
/// Flag bits that must be zero in `PQE1` v0.
pub const RESERVED_FLAGS: u8 = !FLAG_TRAILER;
/// Bytes of each chunk nonce after the prefix: a 32-bit counter and a last-chunk byte.
pub const NONCE_SUFFIX_LEN: usize = 5;
/// The structural ceiling on chunks in one payload: the 32-bit counter (SPEC.md › Limits).
pub const MAX_CHUNKS: u64 = 1 << 32;
/// The hash of a key fingerprint, `SHA-256(u16(key family) ‖ public key)`, whose first 16
/// bytes are a standalone `key_id` (SPEC.md › Recipient keys).
pub const KEY_ID_HASH: HashId = HashId::SHA_256;
/// The magic of a public key record (SPEC.md › Key records).
pub const PUBLIC_KEY_MAGIC: [u8; 4] = *b"PQP1";
/// The magic of a secret key record (SPEC.md › Key records).
pub const SECRET_KEY_MAGIC: [u8; 4] = *b"PQS1";
/// Key-encoding tag in a secret key record: the seed (what AfterQ writes).
pub const KEY_ENCODING_SEED: u8 = 0x01;
/// Key-encoding tag in a secret key record: the algorithm's expanded private key, for
/// backends that cannot import seeds (decision D3.1, Phase 3).
pub const KEY_ENCODING_EXPANDED: u8 = 0x02;
/// The longest armored key a reader accepts, in bytes (4 MiB): room for KEMs whose public
/// keys are about a megabyte.
pub const MAX_KEY_ARMOR_LEN: usize = 4 << 20;
/// Largest number of recipients a writer seals to: one stanza each, up to [`MAX_STANZAS`].
pub const MAX_RECIPIENTS: usize = MAX_STANZAS;

/// The fixed header: the 32 bytes every chunk authenticates and every subkey depends on.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FixedHeader {
    /// The payload profile.
    pub profile: ProfileId,
    /// Chunk size: `2^chunk_log2` plaintext bytes per chunk.
    pub chunk_log2: u8,
    /// Flags; only [`FLAG_TRAILER`] is defined.
    pub flags: u8,
    /// The random payload nonce (the key-schedule salt).
    pub payload_nonce: [u8; PAYLOAD_NONCE_LEN],
}

impl FixedHeader {
    /// A fixed header with no flags set. `chunk_log2` is not checked here (test code builds
    /// out-of-range headers on purpose); [`Header::parse`] enforces R4.
    pub const fn new(
        profile: ProfileId,
        chunk_log2: u8,
        payload_nonce: [u8; PAYLOAD_NONCE_LEN],
    ) -> Self {
        Self {
            profile,
            chunk_log2,
            flags: 0,
            payload_nonce,
        }
    }

    /// The encoded fixed header.
    pub fn to_bytes(&self) -> [u8; FIXED_HEADER_LEN] {
        let mut out = [0; FIXED_HEADER_LEN];
        out[..4].copy_from_slice(&MAGIC);
        out[4..6].copy_from_slice(&self.profile.to_u16().to_be_bytes());
        out[6] = self.chunk_log2;
        out[7] = self.flags;
        out[8..].copy_from_slice(&self.payload_nonce);
        out
    }

    /// The chunk size in plaintext bytes, or `None` if `chunk_log2` is outside the range
    /// SPEC.md allows (R4: 10 ..= 20).
    pub const fn chunk_size(&self) -> Option<usize> {
        if self.chunk_log2 < CHUNK_LOG2_MIN || self.chunk_log2 > CHUNK_LOG2_MAX {
            return None;
        }
        Some(1 << self.chunk_log2)
    }
}

impl fmt::Debug for FixedHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedHeader")
            .field("profile", &self.profile)
            .field("chunk_log2", &self.chunk_log2)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

/// A recipient stanza, borrowed from the header bytes.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Stanza<'a> {
    /// The stanza type.
    pub stanza_type: StanzaType,
    /// The stanza body.
    pub body: &'a [u8],
    /// The parsed body, if the type is [`StanzaType::HPKE`].
    pub hpke: Option<HpkeStanza<'a>>,
}

/// An HPKE stanza: the DEK wrapped for one recipient key with HPKE base mode.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct HpkeStanza<'a> {
    /// The recipient's KEM (wire ID).
    pub kem: KemId,
    /// The HPKE KDF (wire ID).
    pub kdf: KdfId,
    /// The HPKE AEAD (wire ID).
    pub aead: AeadId,
    /// The lookup hint for the recipient key. Unauthenticated until `header_mac` verifies.
    pub key_id: [u8; KEY_ID_LEN],
    /// The KEM ciphertext (HPKE `enc`).
    pub enc: &'a [u8],
    /// The HPKE ciphertext of the DEK.
    pub wrapped_dek: &'a [u8],
    /// `kem_id ‖ kdf_id ‖ aead_id ‖ key_id`: the HPKE `aad`.
    pub metadata: &'a [u8],
}

/// A header extension, borrowed from the header bytes.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Extension<'a> {
    /// The extension type; its top bit is the critical bit.
    pub extension_type: ExtensionType,
    /// The extension body.
    pub body: &'a [u8],
}

/// What a `trailer` extension declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TrailerDeclaration {
    /// The trailer type. `PQE1` v0 registers none.
    pub trailer_type: u16,
    /// The exact trailer length in bytes, at most [`MAX_TRAILER_LEN`].
    pub trailer_len: u32,
}

/// A parsed header that satisfies the structural rules R1–R16 of SPEC.md.
///
/// Nothing in it is authenticated until `header_mac` has been verified with the DEK, which
/// [`open`](crate::open) does. Use it to inspect a file, never to decide whether to trust it.
#[derive(Clone, Debug)]
pub struct Header<'a> {
    bytes: &'a [u8],
    fixed: FixedHeader,
    profile: &'static PayloadProfile,
    mac_len: usize,
    stanzas: Vec<Stanza<'a>>,
    extensions: Vec<Extension<'a>>,
    trailer: Option<TrailerDeclaration>,
}

impl<'a> Header<'a> {
    /// Parses the header at the start of an attached envelope and returns it with the
    /// bytes that follow it (the payload, and any trailer).
    pub fn parse(envelope: &'a [u8]) -> Result<(Header<'a>, &'a [u8])> {
        parse(envelope, false)
    }

    /// Parses a detached header: `header_len` must equal the length of `header`.
    pub fn parse_detached(header: &'a [u8]) -> Result<Header<'a>> {
        parse(header, true).map(|(h, _)| h)
    }

    /// The complete header bytes (`header_len` of them).
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// `header_len`: the length of the header in bytes, `header_mac` included.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Always false: a header is never empty. Present for API symmetry with [`Self::len`].
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The fixed header.
    pub fn fixed(&self) -> &FixedHeader {
        &self.fixed
    }

    /// The encoded fixed header: the chunk AAD and a key-schedule input.
    pub fn fixed_bytes(&self) -> &'a [u8; FIXED_HEADER_LEN] {
        self.bytes[..FIXED_HEADER_LEN]
            .try_into()
            .expect("a parsed header is longer than its fixed header")
    }

    /// The payload profile named by the fixed header.
    pub fn profile(&self) -> &'static PayloadProfile {
        self.profile
    }

    /// The recipient stanzas, in file order.
    pub fn stanzas(&self) -> &[Stanza<'a>] {
        &self.stanzas
    }

    /// The extensions, in file order (strictly increasing type).
    pub fn extensions(&self) -> &[Extension<'a>] {
        &self.extensions
    }

    /// The trailer declaration, if the `TRAILER` flag is set.
    pub fn trailer(&self) -> Option<TrailerDeclaration> {
        self.trailer
    }

    /// Every header byte before `header_mac`: the MAC input.
    pub fn mac_input(&self) -> &'a [u8] {
        &self.bytes[..self.bytes.len() - self.mac_len]
    }

    /// `header_mac`.
    pub fn mac(&self) -> &'a [u8] {
        &self.bytes[self.bytes.len() - self.mac_len..]
    }
}

/// A bounds-checked reader over the stanza-and-extension area. Every overrun is
/// [`Error::Malformed`].
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or(Error::Malformed)?;
        let out = self.buf.get(self.pos..end).ok_or(Error::Malformed)?;
        self.pos = end;
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }
}

/// Applies R1–R6 to the first bytes of an object and returns `header_len`: everything a
/// reader that cannot seek needs to check before it buffers the header. `input` may be
/// longer than the preamble; only its first [`PREAMBLE_LEN`] bytes are read.
pub fn header_len_from_preamble(input: &[u8]) -> Result<usize> {
    preamble(input).map(|p| p.header_len)
}

struct Preamble {
    profile_id: ProfileId,
    profile: &'static PayloadProfile,
    chunk_log2: u8,
    flags: u8,
    mac_len: usize,
    header_len: usize,
}

/// R1–R6, in numbered order.
fn preamble(input: &[u8]) -> Result<Preamble> {
    // R1: the fixed header and `header_len` must be present.
    if input.len() < PREAMBLE_LEN {
        return Err(Error::Malformed);
    }
    // R2: the magic is the only version indicator.
    if input[..4] != MAGIC {
        return Err(if input[..3] == MAGIC[..3] {
            Error::UnknownAlgorithm
        } else {
            Error::Malformed
        });
    }
    let profile_id = ProfileId::from_u16(u16::from_be_bytes([input[4], input[5]]));
    let chunk_log2 = input[6];
    let flags = input[7];
    // R3: undefined flag bits must be zero.
    if flags & RESERVED_FLAGS != 0 {
        return Err(Error::UnknownAlgorithm);
    }
    // R4: the chunk size bounds the reader's buffer.
    if !(CHUNK_LOG2_MIN..=CHUNK_LOG2_MAX).contains(&chunk_log2) {
        return Err(Error::Malformed);
    }
    // R5: the profile names the KDF, AEAD and MAC, and so the length of `header_mac`.
    let profile = profile_id.info().ok_or(Error::UnknownAlgorithm)?;
    let mac_len = profile.mac.info().ok_or(Error::UnknownAlgorithm)?.tag_len;
    let header_len = u32::from_be_bytes([input[32], input[33], input[34], input[35]]);
    let header_len = usize::try_from(header_len).map_err(|_| Error::Malformed)?;
    // R6: bounded before anything else is read or allocated.
    if header_len < PREAMBLE_LEN + 4 + mac_len || header_len > MAX_HEADER_LEN {
        return Err(Error::Malformed);
    }
    Ok(Preamble {
        profile_id,
        profile,
        chunk_log2,
        flags,
        mac_len,
        header_len,
    })
}

fn parse(input: &[u8], detached: bool) -> Result<(Header<'_>, &[u8])> {
    let Preamble {
        profile_id,
        profile,
        chunk_log2,
        flags,
        mac_len,
        header_len,
    } = preamble(input)?;
    // R7: the header must be present in full (attached) or be exactly the input (detached).
    if (detached && header_len != input.len()) || header_len > input.len() {
        return Err(Error::Malformed);
    }
    let (bytes, rest) = input.split_at(header_len);
    let mut payload_nonce = [0; PAYLOAD_NONCE_LEN];
    payload_nonce.copy_from_slice(&bytes[8..FIXED_HEADER_LEN]);
    let fixed = FixedHeader {
        profile: profile_id,
        chunk_log2,
        flags,
        payload_nonce,
    };

    let mut r = Reader::new(&bytes[PREAMBLE_LEN..header_len - mac_len]);
    // R8: at least one stanza, at most MAX_STANZAS; the count is checked before allocating.
    let stanza_count = usize::from(r.u16()?);
    if stanza_count == 0 || stanza_count > MAX_STANZAS {
        return Err(Error::Malformed);
    }
    let mut stanzas = Vec::with_capacity(stanza_count);
    for _ in 0..stanza_count {
        // R9: every stanza lies inside the area.
        let stanza_type = StanzaType::from_u16(r.u16()?);
        let len = usize::try_from(r.u32()?).map_err(|_| Error::Malformed)?;
        let body = r.bytes(len)?;
        let hpke = if stanza_type == StanzaType::HPKE {
            Some(parse_hpke(body)?)
        } else {
            // Unknown stanza types are carried as opaque bytes and skipped.
            None
        };
        stanzas.push(Stanza {
            stanza_type,
            body,
            hpke,
        });
    }

    // R11: bounded extension count.
    let extension_count = usize::from(r.u16()?);
    if extension_count > MAX_EXTENSIONS {
        return Err(Error::Malformed);
    }
    let mut extensions = Vec::with_capacity(extension_count);
    let mut trailer = None;
    let mut previous: Option<u16> = None;
    for _ in 0..extension_count {
        let raw = r.u16()?;
        let len = usize::try_from(r.u32()?).map_err(|_| Error::Malformed)?;
        let body = r.bytes(len)?;
        // R12: strictly increasing types, which also rules out duplicates.
        if previous.is_some_and(|p| raw <= p) {
            return Err(Error::Malformed);
        }
        previous = Some(raw);
        let extension_type = ExtensionType::from_u16(raw);
        match extension_type {
            // R14: registered extensions must have valid bodies.
            ExtensionType::PADDING => {
                if body.iter().any(|&b| b != 0) {
                    return Err(Error::Malformed);
                }
            }
            ExtensionType::TRAILER => trailer = Some(parse_trailer(body)?),
            // R13: an unknown critical extension means a feature this reader lacks.
            t if !t.is_registered() && t.is_critical() => return Err(Error::UnknownAlgorithm),
            // Unknown non-critical extensions are skipped.
            _ => {}
        }
        extensions.push(Extension {
            extension_type,
            body,
        });
    }
    // R15: the stanzas and extensions fill the area exactly.
    if !r.is_empty() {
        return Err(Error::Malformed);
    }
    // R16: the flag and the extension agree.
    if (flags & FLAG_TRAILER != 0) != trailer.is_some() {
        return Err(Error::Malformed);
    }

    Ok((
        Header {
            bytes,
            fixed,
            profile,
            mac_len,
            stanzas,
            extensions,
            trailer,
        },
        rest,
    ))
}

/// R10: an HPKE stanza body parses exactly, with nothing left over.
fn parse_hpke(body: &[u8]) -> Result<HpkeStanza<'_>> {
    let mut r = Reader::new(body);
    let metadata = r.bytes(HPKE_METADATA_LEN)?;
    let mut m = Reader::new(metadata);
    let kem = KemId::from_u16(m.u16()?);
    let kdf = KdfId::from_u16(m.u16()?);
    let aead = AeadId::from_u16(m.u16()?);
    let mut key_id = [0; KEY_ID_LEN];
    key_id.copy_from_slice(m.bytes(KEY_ID_LEN)?);
    let enc_len = usize::from(r.u16()?);
    let enc = r.bytes(enc_len)?;
    let wrapped_len = usize::from(r.u16()?);
    let wrapped_dek = r.bytes(wrapped_len)?;
    if !r.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(HpkeStanza {
        kem,
        kdf,
        aead,
        key_id,
        enc,
        wrapped_dek,
        metadata,
    })
}

/// R14: a `trailer` body is `trailer_type u16 ‖ trailer_len u32`, with a length in range.
fn parse_trailer(body: &[u8]) -> Result<TrailerDeclaration> {
    let mut r = Reader::new(body);
    let trailer_type = r.u16()?;
    let trailer_len = r.u32()?;
    if !r.is_empty() || trailer_len == 0 || trailer_len > MAX_TRAILER_LEN {
        return Err(Error::Malformed);
    }
    Ok(TrailerDeclaration {
        trailer_type,
        trailer_len,
    })
}

// ---- Serializer -----------------------------------------------------------------------

/// A stanza to be written: a type and an encoded body. The golden-vector generator builds
/// invalid ones on purpose, so nothing here is validated.
#[derive(Clone, Debug)]
pub(crate) struct RawStanza {
    pub(crate) stanza_type: u16,
    pub(crate) body: Vec<u8>,
}

/// An extension to be written.
#[derive(Clone, Debug)]
pub(crate) struct RawExtension {
    pub(crate) extension_type: u16,
    pub(crate) body: Vec<u8>,
}

/// Encodes an HPKE stanza body. Fails with [`Error::InvalidLength`] if `enc` or
/// `wrapped_dek` does not fit its 16-bit length field.
pub(crate) fn encode_hpke_body(
    metadata: &[u8; HPKE_METADATA_LEN],
    enc: &[u8],
    wrapped_dek: &[u8],
) -> Result<Vec<u8>> {
    let enc_len = u16::try_from(enc.len()).map_err(|_| Error::InvalidLength)?;
    let wrapped_len = u16::try_from(wrapped_dek.len()).map_err(|_| Error::InvalidLength)?;
    let mut body = Vec::with_capacity(HPKE_METADATA_LEN + 4 + enc.len() + wrapped_dek.len());
    body.extend_from_slice(metadata);
    body.extend_from_slice(&enc_len.to_be_bytes());
    body.extend_from_slice(enc);
    body.extend_from_slice(&wrapped_len.to_be_bytes());
    body.extend_from_slice(wrapped_dek);
    Ok(body)
}

/// The HPKE stanza metadata `kem_id ‖ kdf_id ‖ aead_id ‖ key_id`.
pub(crate) fn hpke_metadata(
    kem: KemId,
    kdf: KdfId,
    aead: AeadId,
    key_id: &[u8; KEY_ID_LEN],
) -> [u8; HPKE_METADATA_LEN] {
    let mut out = [0; HPKE_METADATA_LEN];
    out[0..2].copy_from_slice(&kem.to_u16().to_be_bytes());
    out[2..4].copy_from_slice(&kdf.to_u16().to_be_bytes());
    out[4..6].copy_from_slice(&aead.to_u16().to_be_bytes());
    out[6..].copy_from_slice(key_id);
    out
}

/// The `header_len` a header with these parts will have.
pub(crate) fn header_len(
    stanzas: &[RawStanza],
    extensions: &[RawExtension],
    mac_len: usize,
) -> usize {
    PREAMBLE_LEN
        + 2
        + stanzas.iter().map(|s| 6 + s.body.len()).sum::<usize>()
        + 2
        + extensions.iter().map(|e| 6 + e.body.len()).sum::<usize>()
        + mac_len
}

/// Appends a header with a zeroed `header_mac` to `out` and returns the range of the header
/// within `out`. The caller computes the MAC over all but the last `mac_len` bytes of that
/// range and writes it there. Counts and lengths are written as given (the generator needs
/// out-of-range values); they fail only if they do not fit their fields.
pub(crate) fn write_header(
    out: &mut Vec<u8>,
    fixed: &[u8; FIXED_HEADER_LEN],
    stanzas: &[RawStanza],
    extensions: &[RawExtension],
    mac_len: usize,
) -> Result<core::ops::Range<usize>> {
    let len = header_len(stanzas, extensions, mac_len);
    let len32 = u32::try_from(len).map_err(|_| Error::InvalidLength)?;
    let start = out.len();
    out.reserve(len);
    out.extend_from_slice(fixed);
    out.extend_from_slice(&len32.to_be_bytes());
    let count = u16::try_from(stanzas.len()).map_err(|_| Error::InvalidLength)?;
    out.extend_from_slice(&count.to_be_bytes());
    for s in stanzas {
        let body_len = u32::try_from(s.body.len()).map_err(|_| Error::InvalidLength)?;
        out.extend_from_slice(&s.stanza_type.to_be_bytes());
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&s.body);
    }
    let count = u16::try_from(extensions.len()).map_err(|_| Error::InvalidLength)?;
    out.extend_from_slice(&count.to_be_bytes());
    for e in extensions {
        let body_len = u32::try_from(e.body.len()).map_err(|_| Error::InvalidLength)?;
        out.extend_from_slice(&e.extension_type.to_be_bytes());
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&e.body);
    }
    out.resize(start + len, 0);
    Ok(start..start + len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const MAC_LEN: usize = 32;

    fn fixed(profile: u16, chunk_log2: u8, flags: u8) -> [u8; FIXED_HEADER_LEN] {
        let mut f = FixedHeader::new(ProfileId::from_u16(profile), chunk_log2, [7; 24]);
        f.flags = flags;
        f.to_bytes()
    }

    fn hpke_stanza() -> RawStanza {
        let metadata = hpke_metadata(
            KemId::X_WING,
            KdfId::HKDF_SHA256,
            AeadId::AES_256_GCM,
            &[0xAB; 16],
        );
        RawStanza {
            stanza_type: 1,
            body: encode_hpke_body(&metadata, &[1; 1120], &[2; 48]).unwrap(),
        }
    }

    fn header(fixed: &[u8; 32], stanzas: &[RawStanza], extensions: &[RawExtension]) -> Vec<u8> {
        let mut out = Vec::new();
        write_header(&mut out, fixed, stanzas, extensions, MAC_LEN).unwrap();
        out
    }

    fn valid() -> Vec<u8> {
        header(&fixed(1, 16, 0), &[hpke_stanza()], &[])
    }

    #[test]
    fn round_trip() {
        let bytes = valid();
        let mut envelope = bytes.clone();
        envelope.extend_from_slice(b"payload");
        let (h, rest) = Header::parse(&envelope).unwrap();
        assert_eq!(rest, b"payload");
        assert_eq!(h.len(), bytes.len());
        assert_eq!(h.fixed().chunk_log2, 16);
        assert_eq!(h.stanzas().len(), 1);
        let s = h.stanzas()[0].hpke.unwrap();
        assert_eq!(s.kem, KemId::X_WING);
        assert_eq!(s.enc.len(), 1120);
        assert_eq!(s.wrapped_dek.len(), 48);
        assert_eq!(s.key_id, [0xAB; 16]);
        assert_eq!(h.mac().len(), MAC_LEN);
        assert_eq!(h.mac_input().len(), bytes.len() - MAC_LEN);
        assert!(Header::parse_detached(&bytes).is_ok());
        assert_eq!(
            Header::parse_detached(&envelope).unwrap_err(),
            Error::Malformed
        );
    }

    fn u32_of(n: usize) -> u32 {
        u32::try_from(n).unwrap()
    }

    #[test]
    fn preamble_rules() {
        let good = valid();
        assert_eq!(Header::parse(&good[..35]).unwrap_err(), Error::Malformed); // R1
        let mut b = good;
        b[3] = b'2';
        assert_eq!(Header::parse(&b).unwrap_err(), Error::UnknownAlgorithm); // R2
        b[0] = b'X';
        assert_eq!(Header::parse(&b).unwrap_err(), Error::Malformed); // R2
        for flag in 1..8 {
            let b = header(&fixed(1, 16, 1 << flag), &[hpke_stanza()], &[]);
            assert_eq!(Header::parse(&b).unwrap_err(), Error::UnknownAlgorithm); // R3
        }
        for c in [0, 9, 21, 255] {
            let b = header(&fixed(1, c, 0), &[hpke_stanza()], &[]);
            assert_eq!(Header::parse(&b).unwrap_err(), Error::Malformed); // R4
        }
        for c in [10, 20] {
            assert!(Header::parse(&header(&fixed(1, c, 0), &[hpke_stanza()], &[])).is_ok());
        }
        for p in [0x0000, 0x2A2A, 0x00FF] {
            let b = header(&fixed(p, 16, 0), &[hpke_stanza()], &[]);
            assert_eq!(Header::parse(&b).unwrap_err(), Error::UnknownAlgorithm); // R5
        }
    }

    #[test]
    fn header_len_rules() {
        let good = valid();
        let set_len = |len: u32| {
            let mut b = good.clone();
            b[32..36].copy_from_slice(&len.to_be_bytes());
            b
        };
        // R6
        for len in [
            0,
            u32_of(39 + MAC_LEN),
            u32_of(MAX_HEADER_LEN + 1),
            u32::MAX,
        ] {
            assert_eq!(
                Header::parse(&set_len(len)).unwrap_err(),
                Error::Malformed,
                "{len}"
            );
        }
        // R7: longer than the input.
        let too_long = set_len(u32_of(good.len() + 1));
        assert_eq!(Header::parse(&too_long).unwrap_err(), Error::Malformed);
        // A header_len that is shorter than the real header leaves the stanza area
        // inconsistent (R9 or R15).
        assert_eq!(
            Header::parse(&set_len(u32_of(good.len() - 1))).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn stanza_rules() {
        let f = fixed(1, 16, 0);
        assert_eq!(
            Header::parse(&header(&f, &[], &[])).unwrap_err(),
            Error::Malformed
        ); // R8
        let many = vec![hpke_stanza(); MAX_STANZAS + 1];
        assert_eq!(
            Header::parse(&header(&f, &many, &[])).unwrap_err(),
            Error::Malformed
        ); // R8
        let max = vec![
            RawStanza {
                stanza_type: 0x1A1A,
                body: vec![]
            };
            MAX_STANZAS
        ];
        assert!(Header::parse(&header(&f, &max, &[])).is_ok());
        // R10: trailing byte, and a short body.
        let mut s = hpke_stanza();
        s.body.push(0);
        assert_eq!(
            Header::parse(&header(&f, &[s], &[])).unwrap_err(),
            Error::Malformed
        );
        let mut s = hpke_stanza();
        s.body.truncate(30);
        assert_eq!(
            Header::parse(&header(&f, &[s], &[])).unwrap_err(),
            Error::Malformed
        );
        // Unknown stanza types are kept, not interpreted.
        let unknown = RawStanza {
            stanza_type: 0x2A2A,
            body: vec![9; 5],
        };
        let b = header(&f, &[unknown, hpke_stanza()], &[]);
        let (h, _) = Header::parse(&b).unwrap();
        assert!(h.stanzas()[0].hpke.is_none());
        assert_eq!(h.stanzas()[0].body, &[9; 5]);
        assert!(h.stanzas()[1].hpke.is_some());
    }

    #[test]
    fn extension_rules() {
        let f = fixed(1, 16, 0);
        let ext = |t: u16, body: &[u8]| RawExtension {
            extension_type: t,
            body: body.to_vec(),
        };
        let parse =
            |exts: &[RawExtension]| Header::parse(&header(&f, &[hpke_stanza()], exts)).map(|_| ());
        assert!(parse(&[ext(0x0001, &[0; 9]), ext(0x0A0A, b"x")]).is_ok());
        let many: Vec<_> = (1..=u16::try_from(MAX_EXTENSIONS + 1).unwrap())
            .map(|i| ext(0x0100 + i, b""))
            .collect();
        assert_eq!(parse(&many).unwrap_err(), Error::Malformed); // R11
        assert_eq!(
            parse(&[ext(0x0A0A, b""), ext(0x0001, b"")]).unwrap_err(),
            Error::Malformed
        ); // R12
        assert_eq!(
            parse(&[ext(0x0A0A, b""), ext(0x0A0A, b"")]).unwrap_err(),
            Error::Malformed
        ); // R12
        assert_eq!(
            parse(&[ext(0x8A8A, b"")]).unwrap_err(),
            Error::UnknownAlgorithm
        ); // R13
        assert_eq!(
            parse(&[ext(0x0001, &[0, 1])]).unwrap_err(),
            Error::Malformed
        ); // R14
        // R16 (trailer extension without the flag), R14 (bad trailer body).
        let trailer = |len: u32| {
            let mut body = vec![0, 0];
            body.extend_from_slice(&len.to_be_bytes());
            ext(0x8002, &body)
        };
        assert_eq!(parse(&[trailer(64)]).unwrap_err(), Error::Malformed);
        let tf = fixed(1, 16, FLAG_TRAILER);
        // Returns the declared trailer length.
        let with_flag = |exts: &[RawExtension]| {
            Header::parse(&header(&tf, &[hpke_stanza()], exts))
                .map(|(h, _)| h.trailer().map(|t| t.trailer_len))
        };
        assert_eq!(with_flag(&[]).unwrap_err(), Error::Malformed); // R16
        assert_eq!(with_flag(&[trailer(0)]).unwrap_err(), Error::Malformed); // R14
        assert_eq!(
            with_flag(&[trailer(MAX_TRAILER_LEN + 1)]).unwrap_err(),
            Error::Malformed
        ); // R14
        assert_eq!(with_flag(&[trailer(64)]).unwrap(), Some(64));
    }

    #[test]
    fn leftover_bytes_rule() {
        // R15: one byte between the last extension and the MAC.
        let mut b = valid();
        let len = u32_of(b.len() + 1);
        b[32..36].copy_from_slice(&len.to_be_bytes());
        b.insert(b.len() - MAC_LEN, 0);
        assert_eq!(Header::parse(&b).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn every_truncation_is_rejected_without_panic() {
        let good = valid();
        for cut in 0..good.len() {
            assert!(Header::parse_detached(&good[..cut]).is_err(), "{cut}");
            assert!(Header::parse(&good[..cut]).is_err(), "{cut}");
        }
    }

    #[test]
    fn chunk_size_is_checked() {
        let f = |log2| FixedHeader::new(ProfileId::from_u16(1), log2, [0; 24]).chunk_size();
        assert_eq!(f(10), Some(1024));
        assert_eq!(f(20), Some(1 << 20));
        for bad in [0, 9, 21, 64, 255] {
            assert_eq!(f(bad), None, "{bad}");
        }
    }
}
