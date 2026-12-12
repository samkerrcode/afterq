//! The chunked payload: STREAM over the profile's AEAD (SPEC.md › Payload).
//!
//! The construction follows STREAM (Hoang, Reyhanitabar, Rogaway and Vizár, CRYPTO 2015)
//! with the nonce layout of Tink's AES-GCM-HKDF streaming AEAD: chunk `i` is sealed under
//! `nonce_prefix ‖ u32_be(i) ‖ last` with the 32-byte fixed header as AAD. Every chunk but
//! the last holds exactly `2^chunk_log2` plaintext bytes; the last holds 1 to
//! `2^chunk_log2`, and 0 only when it is the only chunk, so every plaintext has exactly one
//! encoding.
//!
//! Chunks are processed in place in the output buffer: one allocation per call, of a size
//! known in advance, and none per chunk. The counter state can be injected in tests, so the
//! limits are tested without large inputs.

use alloc::vec::Vec;

use afterq_core::dynamic::DynAeadKey;
use afterq_core::{Error, Result};
use zeroize::Zeroize;

use crate::format::{FIXED_HEADER_LEN, MAX_CHUNKS, NONCE_SUFFIX_LEN};

/// What chunking needs to know about the object: the chunk size and the AEAD's sizes and
/// usage limit, all from the fixed header and the registry.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChunkParams {
    pub(crate) chunk_size: usize,
    pub(crate) tag_len: usize,
    pub(crate) nonce_len: usize,
    pub(crate) usage_limit_bytes: Option<u64>,
}

impl ChunkParams {
    /// Ciphertext bytes of a full chunk.
    pub(crate) fn chunk_ct_len(&self) -> usize {
        self.chunk_size + self.tag_len
    }
}

/// Counts chunks and plaintext bytes under one key and refuses to pass the limits:
/// the 2^32 chunks the counter can number, and the AEAD's usage limit (R25).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChunkCounter {
    next: u64,
    bytes: u64,
    limit: Option<u64>,
}

impl ChunkCounter {
    pub(crate) fn new(params: &ChunkParams) -> Self {
        Self {
            next: 0,
            bytes: 0,
            limit: params.usage_limit_bytes,
        }
    }

    /// A counter that has already numbered `next` chunks holding `bytes` plaintext bytes.
    #[cfg(test)]
    pub(crate) fn starting_at(params: &ChunkParams, next: u64, bytes: u64) -> Self {
        Self {
            next,
            bytes,
            limit: params.usage_limit_bytes,
        }
    }

    /// Whether `chunks` more chunks holding `bytes` plaintext bytes in all stay within the
    /// limits. The one-shot opener asks this of the whole payload before it reserves memory.
    fn fits(&self, chunks: usize, bytes: usize) -> bool {
        let (Ok(chunks), Ok(bytes)) = (u64::try_from(chunks), u64::try_from(bytes)) else {
            return false;
        };
        let chunks_ok = self
            .next
            .checked_add(chunks)
            .is_some_and(|end| end <= MAX_CHUNKS);
        let bytes_ok = self
            .bytes
            .checked_add(bytes)
            .is_some_and(|total| self.limit.is_none_or(|limit| total <= limit));
        chunks_ok && bytes_ok
    }

    /// Accounts for one more chunk of `len` plaintext bytes and returns its counter value,
    /// or `None` if that would pass a limit.
    fn take(&mut self, len: usize) -> Option<u32> {
        let counter = u32::try_from(self.next).ok()?;
        let bytes = self.bytes.checked_add(u64::try_from(len).ok()?)?;
        if self.limit.is_some_and(|limit| bytes > limit) {
            return None;
        }
        self.next += 1;
        self.bytes = bytes;
        Some(counter)
    }
}

/// `nonce_prefix ‖ u32_be(counter) ‖ last`.
pub(crate) fn chunk_nonce(prefix: &[u8], counter: u32, last: bool, out: &mut [u8]) {
    let (head, tail) = out.split_at_mut(prefix.len());
    head.copy_from_slice(prefix);
    tail[..4].copy_from_slice(&counter.to_be_bytes());
    tail[4] = u8::from(last);
}

/// The number of chunks a plaintext of `len` bytes is split into.
fn chunk_count(len: usize, chunk_size: usize) -> usize {
    len.div_ceil(chunk_size).max(1)
}

/// The sealed payload length for a plaintext of `len` bytes. Fails with
/// [`Error::InvalidLength`] if it passes a limit.
pub(crate) fn sealed_len(len: usize, params: &ChunkParams) -> Result<usize> {
    let chunks = chunk_count(len, params.chunk_size);
    let len64 = u64::try_from(len).map_err(|_| Error::InvalidLength)?;
    let chunks64 = u64::try_from(chunks).map_err(|_| Error::InvalidLength)?;
    if chunks64 > MAX_CHUNKS || params.usage_limit_bytes.is_some_and(|limit| len64 > limit) {
        return Err(Error::InvalidLength);
    }
    chunks
        .checked_mul(params.tag_len)
        .and_then(|tags| tags.checked_add(len))
        .ok_or(Error::InvalidLength)
}

/// Seals `plaintext` and appends the payload to `out`. A limit is a public property of the
/// input, so passing one is [`Error::InvalidLength`], before anything is written.
pub(crate) fn seal_payload(
    key: &dyn DynAeadKey,
    prefix: &[u8],
    fixed: &[u8; FIXED_HEADER_LEN],
    params: &ChunkParams,
    mut counter: ChunkCounter,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let total = sealed_len(plaintext.len(), params)?;
    let chunks = chunk_count(plaintext.len(), params.chunk_size);
    let start = out.len();
    out.reserve(total);
    let mut nonce = alloc::vec![0; params.nonce_len];
    debug_assert_eq!(prefix.len() + NONCE_SUFFIX_LEN, params.nonce_len);
    let mut chunk_iter = plaintext.chunks(params.chunk_size);
    for index in 0..chunks {
        let chunk = chunk_iter.next().unwrap_or(&[]);
        let last = index + 1 == chunks;
        let Some(counter) = counter.take(chunk.len()) else {
            out.truncate(start);
            return Err(Error::InvalidLength);
        };
        chunk_nonce(prefix, counter, last, &mut nonce);
        let body_start = out.len();
        out.extend_from_slice(chunk);
        out.resize(body_start + chunk.len() + params.tag_len, 0);
        let (body, tag) = out[body_start..].split_at_mut(chunk.len());
        if let Err(e) = key.seal_in_place(&nonce, fixed, body, tag) {
            out[start..].zeroize();
            out.truncate(start);
            return Err(e);
        }
    }
    debug_assert_eq!(out.len() - start, total);
    Ok(())
}

/// How a payload of a given length splits into chunks (R23), for a reader that knows the
/// whole length. [`Framer`] reaches the same split one byte at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) chunks: usize,
    pub(crate) last_ct_len: usize,
}

/// Splits a payload of `len` bytes, or fails with [`Error::Crypto`] (R23).
pub(crate) fn layout(len: usize, params: &ChunkParams) -> Result<Layout> {
    let full = params.chunk_ct_len();
    if len < params.tag_len {
        return Err(Error::Crypto);
    }
    if len <= full {
        // One chunk, possibly empty: the only chunk may hold zero plaintext bytes.
        return Ok(Layout {
            chunks: 1,
            last_ct_len: len,
        });
    }
    let chunks = len.div_ceil(full);
    let last_ct_len = len - (chunks - 1) * full;
    // After at least one full chunk the last must hold at least one plaintext byte.
    if last_ct_len <= params.tag_len {
        return Err(Error::Crypto);
    }
    Ok(Layout {
        chunks,
        last_ct_len,
    })
}

/// The checks the one-shot opener makes on the payload length alone, before it reserves
/// any memory: the split (R23) and both limits of R25 for the whole payload. Returns the
/// layout and the plaintext length, which is never more than the payload length.
pub(crate) fn open_plan(
    len: usize,
    params: &ChunkParams,
    counter: &ChunkCounter,
) -> Result<(Layout, usize)> {
    let layout = layout(len, params)?;
    let plaintext_len = layout
        .chunks
        .checked_mul(params.tag_len)
        .and_then(|tags| len.checked_sub(tags))
        .ok_or(Error::Crypto)?;
    if !counter.fits(layout.chunks, plaintext_len) {
        return Err(Error::Crypto);
    }
    Ok((layout, plaintext_len))
}

/// Opens a complete payload. Every failure is [`Error::Crypto`] and leaves no plaintext
/// behind (R23–R25).
///
/// The payload is a slice the caller already holds, so the one allocation (the plaintext)
/// is smaller than the input. It is made only after [`open_plan`] has checked the length
/// against R23 and R25, and fallibly: a failed reservation is [`Error::Crypto`], not an
/// abort, which matters on `no_std` targets.
pub(crate) fn open_payload(
    key: &dyn DynAeadKey,
    prefix: &[u8],
    fixed: &[u8; FIXED_HEADER_LEN],
    params: &ChunkParams,
    mut counter: ChunkCounter,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let (layout, plaintext_len) = open_plan(payload.len(), params, &counter)?;
    let full = params.chunk_ct_len();
    let mut out = Vec::new();
    out.try_reserve_exact(plaintext_len)
        .map_err(|_| Error::Crypto)?;
    let mut nonce = alloc::vec![0; params.nonce_len];
    for index in 0..layout.chunks {
        let last = index + 1 == layout.chunks;
        let start = index * full;
        let ct_len = if last { layout.last_ct_len } else { full };
        let (body, tag) = payload[start..start + ct_len].split_at(ct_len - params.tag_len);
        let result = match counter.take(body.len()) {
            Some(counter) => {
                chunk_nonce(prefix, counter, last, &mut nonce);
                let body_start = out.len();
                out.extend_from_slice(body);
                key.open_in_place(&nonce, fixed, &mut out[body_start..], tag)
            }
            None => Err(Error::Crypto),
        };
        if result.is_err() {
            out.zeroize();
            return Err(Error::Crypto);
        }
    }
    Ok(out)
}

/// The reader of SPEC.md › Final-chunk framing for input that arrives in pieces and cannot
/// be seeked: it holds back one full chunk plus the declared trailer length plus one byte,
/// so it knows a chunk is not the last before it decrypts it, and finds the trailer at end
/// of input. In Phase 1 it demonstrates the framing decision (D1.5) in tests.
///
/// **A test prototype: it does not keep the memory bound of SPEC.md § 4.2.** `push` copies
/// all of its input, copies the remaining tail once per chunk it splits off (quadratic in
/// the chunk count for one large push) and returns every frame at once. Phase 2 replaces it
/// with an incremental reader with bounded lookahead before the streaming `Opener` is built
/// on it (ROADMAP › Phase 2, G1a finding 2). The split it computes is the normative one.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct Framer {
    chunk_ct_len: usize,
    tag_len: usize,
    trailer_len: usize,
    buffer: Vec<u8>,
    chunks: u64,
}

/// A piece the [`Framer`] has separated.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    /// A chunk known not to be the last: `(counter, ciphertext)`.
    Chunk(u64, Vec<u8>),
}

#[cfg_attr(not(test), allow(dead_code))]
impl Framer {
    pub(crate) fn new(params: &ChunkParams, trailer_len: usize) -> Self {
        Self {
            chunk_ct_len: params.chunk_ct_len(),
            tag_len: params.tag_len,
            trailer_len,
            buffer: Vec::new(),
            chunks: 0,
        }
    }

    /// Accepts more input and returns the chunks that are now known not to be the last.
    pub(crate) fn push(&mut self, data: &[u8]) -> Vec<Frame> {
        self.buffer.extend_from_slice(data);
        let mut frames = Vec::new();
        while self.buffer.len() > self.chunk_ct_len + self.trailer_len {
            let rest = self.buffer.split_off(self.chunk_ct_len);
            let chunk = core::mem::replace(&mut self.buffer, rest);
            frames.push(Frame::Chunk(self.chunks, chunk));
            self.chunks += 1;
        }
        frames
    }

    /// At end of input: returns `(counter, last chunk, trailer)`, or [`Error::Crypto`] if
    /// what is left cannot be a last chunk and a trailer (R23).
    pub(crate) fn finish(mut self) -> Result<(u64, Vec<u8>, Vec<u8>)> {
        let held = self.buffer.len();
        let last_len = held
            .checked_sub(self.trailer_len)
            .filter(|&n| n >= self.tag_len)
            .ok_or(Error::Crypto)?;
        if last_len == self.tag_len && self.chunks > 0 {
            return Err(Error::Crypto);
        }
        let trailer = self.buffer.split_off(last_len);
        Ok((self.chunks, self.buffer, trailer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend;
    use afterq_core::AeadId;
    use alloc::vec;

    const FIXED: [u8; 32] = [0x11; 32];

    fn params(chunk_log2: u8, aead: AeadId) -> ChunkParams {
        let info = aead.expect_info();
        ChunkParams {
            chunk_size: 1 << chunk_log2,
            tag_len: info.tag_len,
            nonce_len: info.nonce_len,
            usage_limit_bytes: info.usage_limit_bytes,
        }
    }

    fn key(aead: AeadId) -> alloc::boxed::Box<dyn DynAeadKey> {
        backend().aead(aead).unwrap().new_key(&[0x42; 32]).unwrap()
    }

    fn seal(p: &ChunkParams, k: &dyn DynAeadKey, plaintext: &[u8]) -> Vec<u8> {
        let prefix = vec![9; p.nonce_len - 5];
        let mut out = Vec::new();
        seal_payload(
            k,
            &prefix,
            &FIXED,
            p,
            ChunkCounter::new(p),
            plaintext,
            &mut out,
        )
        .unwrap();
        out
    }

    fn open(p: &ChunkParams, k: &dyn DynAeadKey, payload: &[u8]) -> Result<Vec<u8>> {
        let prefix = vec![9; p.nonce_len - 5];
        open_payload(k, &prefix, &FIXED, p, ChunkCounter::new(p), payload)
    }

    #[test]
    fn nonce_layout() {
        let mut n = [0; 12];
        chunk_nonce(&[0xAA; 7], 0x0102_0304, true, &mut n);
        assert_eq!(n, [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 1, 2, 3, 4, 1]);
        chunk_nonce(&[0xAA; 7], 0, false, &mut n);
        assert_eq!(&n[7..], &[0, 0, 0, 0, 0]);
    }

    /// The byte examples of SPEC.md › Final-chunk framing, at `chunk_log2 = 10`.
    #[test]
    fn final_chunk_byte_examples() {
        let p = params(10, AeadId::AES_256_GCM);
        let k = key(AeadId::AES_256_GCM);
        // (plaintext length, chunks, payload length)
        for (len, chunks, payload_len) in [
            (0, 1, 16),
            (100, 1, 116),
            (1024, 1, 1040),
            (1025, 2, 1040 + 17),
            (2048, 2, 2080),
        ] {
            let pt: Vec<u8> = (0..len)
                .map(|i: usize| (i % 251).to_le_bytes()[0])
                .collect();
            let payload = seal(&p, &*k, &pt);
            assert_eq!(payload.len(), payload_len, "{len}");
            assert_eq!(layout(payload_len, &p).unwrap().chunks, chunks, "{len}");
            assert_eq!(open(&p, &*k, &payload).unwrap(), pt, "{len}");
        }
    }

    #[test]
    fn framing_must_reject_cases() {
        let p = params(10, AeadId::AES_256_GCM);
        let k = key(AeadId::AES_256_GCM);
        let pt = vec![5u8; 2500]; // three chunks: 1024, 1024, 452
        let payload = seal(&p, &*k, &pt);
        assert_eq!(payload.len(), 1040 * 2 + 468);
        // Truncation at every chunk boundary, and inside the last chunk.
        for cut in [0, 15, 16, 1040, 1041, 1056, 2080, 2096, payload.len() - 1] {
            assert_eq!(
                open(&p, &*k, &payload[..cut]).unwrap_err(),
                Error::Crypto,
                "{cut}"
            );
        }
        // Trailing bytes.
        for extra in [1, 16, 17, 1040] {
            let mut longer = payload.clone();
            longer.extend(core::iter::repeat_n(0, extra));
            assert_eq!(
                open(&p, &*k, &longer).unwrap_err(),
                Error::Crypto,
                "{extra}"
            );
        }
        // Swapped chunks.
        let mut swapped = payload.clone();
        let (a, b) = swapped.split_at_mut(1040);
        a.swap_with_slice(&mut b[..1040]);
        assert_eq!(open(&p, &*k, &swapped).unwrap_err(), Error::Crypto);
        // A flipped byte anywhere.
        for i in [0, 1039, 1040, 2500] {
            let mut bad = payload.clone();
            bad[i] ^= 0x80;
            assert_eq!(open(&p, &*k, &bad).unwrap_err(), Error::Crypto);
        }
    }

    /// A validly encrypted empty last chunk after a full chunk must still be rejected: the
    /// writer never produces it, and accepting it would give 1024-byte plaintexts two
    /// encodings.
    #[test]
    fn empty_final_chunk_after_full_chunk_is_rejected() {
        let p = params(10, AeadId::AES_256_GCM);
        let k = key(AeadId::AES_256_GCM);
        let prefix = [9u8; 7];
        let mut payload = Vec::new();
        let mut nonce = [0; 12];
        let mut first = vec![1u8; 1024];
        let mut tag = [0; 16];
        chunk_nonce(&prefix, 0, false, &mut nonce);
        k.seal_in_place(&nonce, &FIXED, &mut first, &mut tag)
            .unwrap();
        payload.extend_from_slice(&first);
        payload.extend_from_slice(&tag);
        chunk_nonce(&prefix, 1, true, &mut nonce);
        k.seal_in_place(&nonce, &FIXED, &mut [], &mut tag).unwrap();
        payload.extend_from_slice(&tag);
        assert_eq!(payload.len(), 1056);
        assert_eq!(open(&p, &*k, &payload).unwrap_err(), Error::Crypto);
    }

    #[test]
    fn chunk_counter_limit_is_enforced() {
        let p = params(10, AeadId::CHACHA20_POLY1305);
        let k = key(AeadId::CHACHA20_POLY1305);
        let prefix = [9u8; 7];
        // The last counter value seals; the next one does not exist.
        let mut out = Vec::new();
        let at_last = ChunkCounter::starting_at(&p, MAX_CHUNKS - 1, 0);
        seal_payload(&*k, &prefix, &FIXED, &p, at_last, &[1; 1024], &mut out).unwrap();
        let mut out2 = Vec::new();
        let err = seal_payload(&*k, &prefix, &FIXED, &p, at_last, &[1; 1025], &mut out2);
        assert_eq!(err.unwrap_err(), Error::InvalidLength);
        assert!(out2.is_empty());
        // The opener stops at the same place.
        assert_eq!(
            open_payload(&*k, &prefix, &FIXED, &p, at_last, &out).unwrap(),
            vec![1; 1024]
        );
        let past = ChunkCounter::starting_at(&p, MAX_CHUNKS, 0);
        assert_eq!(
            open_payload(&*k, &prefix, &FIXED, &p, past, &out).unwrap_err(),
            Error::Crypto
        );
    }

    #[test]
    fn aes_gcm_byte_limit_is_enforced() {
        let p = params(10, AeadId::AES_256_GCM);
        let k = key(AeadId::AES_256_GCM);
        let prefix = [9u8; 7];
        let limit = p.usage_limit_bytes.unwrap();
        let near = ChunkCounter::starting_at(&p, 1000, limit - 10);
        let mut out = Vec::new();
        seal_payload(&*k, &prefix, &FIXED, &p, near, &[1; 10], &mut out).unwrap();
        assert_eq!(
            seal_payload(&*k, &prefix, &FIXED, &p, near, &[1; 11], &mut Vec::new()).unwrap_err(),
            Error::InvalidLength
        );
        // A real plaintext over the limit is refused before any work, from its length alone.
        assert_eq!(
            sealed_len(usize::try_from(limit + 1).unwrap(), &p).unwrap_err(),
            Error::InvalidLength
        );
        let over = ChunkCounter::starting_at(&p, 1000, limit - 9);
        assert_eq!(
            open_payload(&*k, &prefix, &FIXED, &p, over, &out).unwrap_err(),
            Error::Crypto
        );
    }

    /// The one-shot opener checks R25 for the whole payload from its length alone, before
    /// it reserves memory. Synthetic lengths: nothing of this size is allocated.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn open_plan_checks_limits_before_allocating() {
        let usize_of = |n: u64| usize::try_from(n).unwrap();
        // AES-256-GCM, 1 KiB chunks: the byte limit.
        let p = params(10, AeadId::AES_256_GCM);
        let fresh = ChunkCounter::new(&p);
        let limit = usize_of(p.usage_limit_bytes.unwrap());
        let at_limit = limit.div_ceil(1024) * 16 + limit;
        let (layout, pt_len) = open_plan(at_limit, &p, &fresh).unwrap();
        assert_eq!(pt_len, limit);
        assert_eq!(layout.chunks, limit / 1024);
        let over = at_limit + 1024 + 16;
        assert_eq!(open_plan(over, &p, &fresh).unwrap_err(), Error::Crypto);
        // A counter that has already used part of the budget leaves less for the rest.
        let used = ChunkCounter::starting_at(&p, 0, 1);
        assert_eq!(open_plan(at_limit, &p, &used).unwrap_err(), Error::Crypto);

        // ChaCha20-Poly1305, 1 KiB chunks: only the 2^32 chunk counter.
        let p = params(10, AeadId::CHACHA20_POLY1305);
        let fresh = ChunkCounter::new(&p);
        let max = usize_of(MAX_CHUNKS) * p.chunk_ct_len();
        assert_eq!(
            open_plan(max, &p, &fresh).unwrap().0.chunks,
            usize_of(MAX_CHUNKS)
        );
        assert_eq!(open_plan(max + 17, &p, &fresh).unwrap_err(), Error::Crypto);
        let late = ChunkCounter::starting_at(&p, MAX_CHUNKS - 1, 0);
        assert_eq!(open_plan(2 * 1040, &p, &late).unwrap_err(), Error::Crypto);
        assert!(open_plan(1040, &p, &late).is_ok());
        // The plaintext is never longer than the payload.
        for len in [16, 17, 1040, 1057, 5000] {
            let (_, pt_len) = open_plan(len, &p, &fresh).unwrap();
            assert!(pt_len < len);
        }
    }

    /// The non-seeking reader reaches the same split as the length-based one, with and
    /// without a trailer, fed one byte at a time (SPEC.md › Final-chunk framing).
    #[test]
    fn framer_matches_layout_with_and_without_trailer() {
        let p = params(10, AeadId::AES_256_GCM);
        let k = key(AeadId::AES_256_GCM);
        for trailer_len in [0usize, 1, 48, 3309] {
            for len in [0usize, 100, 1024, 1025, 2048, 2500] {
                let pt = vec![7u8; len];
                let payload = seal(&p, &*k, &pt);
                let trailer: Vec<u8> = (0..trailer_len)
                    .map(|i: usize| i.to_le_bytes()[0])
                    .collect();
                let mut input = payload.clone();
                input.extend_from_slice(&trailer);
                let mut framer = Framer::new(&p, trailer_len);
                let mut chunks = Vec::new();
                for byte in &input {
                    chunks.extend(framer.push(core::slice::from_ref(byte)));
                }
                let (counter, last, got_trailer) = framer.finish().unwrap();
                let layout = layout(payload.len(), &p).unwrap();
                assert_eq!(chunks.len(), layout.chunks - 1, "{len}/{trailer_len}");
                assert_eq!(usize::try_from(counter).unwrap(), layout.chunks - 1);
                assert_eq!(last.len(), layout.last_ct_len);
                assert_eq!(got_trailer, trailer);
                for (i, Frame::Chunk(c, bytes)) in chunks.iter().enumerate() {
                    assert_eq!(usize::try_from(*c).unwrap(), i);
                    assert_eq!(bytes.len(), p.chunk_ct_len());
                }
            }
        }
        // Too little left for a last chunk and the trailer.
        let mut framer = Framer::new(&p, 48);
        framer.push(&[0; 63]);
        assert_eq!(framer.finish().unwrap_err(), Error::Crypto);
        // An empty last chunk after a full one.
        let mut framer = Framer::new(&p, 48);
        assert_eq!(framer.push(&[0; 1040 + 16 + 48]).len(), 1);
        assert_eq!(framer.finish().unwrap_err(), Error::Crypto);
    }
}
