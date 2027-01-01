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

use alloc::boxed::Box;
use alloc::vec::Vec;

use afterq_core::dynamic::DynAeadKey;
use afterq_core::secret::SecretVec;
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
/// whole length. [`Framer`] reaches the same split from input in pieces.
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

/// Wipes a byte vector's contents and spare capacity, then empties it. `Vec::zeroize` wipes
/// the contents one volatile byte at a time; wiping the slice is one vectorized fill behind
/// an optimization barrier, which matters at one chunk per call.
pub(crate) fn wipe_vec(v: &mut Vec<u8>) {
    v.as_mut_slice().zeroize();
    v.spare_capacity_mut().zeroize();
    v.clear();
}

/// Seals a payload that arrives in pieces (the streaming [`Sealer`](crate::Sealer)).
///
/// It holds back at most one chunk of plaintext: a full chunk is sealed as a non-last chunk
/// only once more plaintext arrives, so [`ChunkSealer::finish`] always has the last chunk
/// in hand. A whole chunk that arrives with more plaintext after it is sealed straight
/// from the input; only what may be the last chunk is held, and wiped once it is sealed.
/// Plaintext is copied into the output and encrypted there in place.
pub(crate) struct ChunkSealer {
    key: Box<dyn DynAeadKey>,
    prefix: SecretVec,
    fixed: [u8; FIXED_HEADER_LEN],
    params: ChunkParams,
    counter: ChunkCounter,
    pending: Vec<u8>,
    nonce: Vec<u8>,
}

impl ChunkSealer {
    pub(crate) fn new(
        key: Box<dyn DynAeadKey>,
        prefix: SecretVec,
        fixed: [u8; FIXED_HEADER_LEN],
        params: ChunkParams,
    ) -> Result<Self> {
        let mut pending = Vec::new();
        pending
            .try_reserve_exact(params.chunk_size)
            .map_err(|_| Error::InvalidLength)?;
        Ok(Self {
            key,
            nonce: alloc::vec![0; params.nonce_len],
            prefix,
            fixed,
            counter: ChunkCounter::new(&params),
            params,
            pending,
        })
    }

    /// A sealer whose counter has already numbered `next` chunks holding `bytes` bytes.
    #[cfg(test)]
    pub(crate) fn with_counter(mut self, counter: ChunkCounter) -> Self {
        self.counter = counter;
        self
    }

    /// As [`ChunkSealer::with_counter`], for a caller that does not know the parameters.
    #[cfg(test)]
    pub(crate) fn starting_at(self, next: u64, bytes: u64) -> Self {
        let counter = ChunkCounter::starting_at(&self.params, next, bytes);
        self.with_counter(counter)
    }

    /// Takes more plaintext and appends every chunk now known not to be the last to `out`.
    /// Passing a limit of SPEC.md § 9 is [`Error::InvalidLength`].
    pub(crate) fn update(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let size = self.params.chunk_size;
        while !data.is_empty() {
            if self.pending.len() == size {
                // More plaintext follows, so the chunk held back is not the last.
                self.seal_pending(false, out)?;
            }
            if self.pending.is_empty() && data.len() > size {
                // A whole chunk with more after it: not the last, so it need not be held.
                self.seal_chunk(&data[..size], false, out)?;
                data = &data[size..];
                continue;
            }
            let take = (size - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(())
    }

    /// Appends the last chunk: what is held back, empty only if no plaintext came at all.
    pub(crate) fn finish(mut self, out: &mut Vec<u8>) -> Result<()> {
        self.seal_pending(true, out)
    }

    /// Seals the chunk held back, then wipes it.
    fn seal_pending(&mut self, last: bool, out: &mut Vec<u8>) -> Result<()> {
        let mut pending = core::mem::take(&mut self.pending);
        let result = self.seal_chunk(&pending, last, out);
        pending.as_mut_slice().zeroize();
        pending.clear();
        self.pending = pending;
        result
    }

    /// Appends one sealed chunk to `out`. On failure `out` is as it was.
    fn seal_chunk(&mut self, plaintext: &[u8], last: bool, out: &mut Vec<u8>) -> Result<()> {
        let len = plaintext.len();
        let counter = self.counter.take(len).ok_or(Error::InvalidLength)?;
        chunk_nonce(self.prefix.expose_secret(), counter, last, &mut self.nonce);
        let start = out.len();
        out.extend_from_slice(plaintext);
        out.resize(start + len + self.params.tag_len, 0);
        let (body, tag) = out[start..].split_at_mut(len);
        if let Err(e) = self.key.seal_in_place(&self.nonce, &self.fixed, body, tag) {
            out[start..].zeroize();
            out.truncate(start);
            return Err(e);
        }
        Ok(())
    }
}

impl Drop for ChunkSealer {
    fn drop(&mut self) {
        wipe_vec(&mut self.pending);
    }
}

/// The reader of SPEC.md § 4.2 for input that arrives in pieces and cannot be seeked
/// (decision D1.5). It holds at most `F + T + 1` bytes (`F` a full chunk on the wire, `T`
/// the declared trailer length) in one buffer allocated up front: once it holds more than
/// `F + T` bytes, the first `F` are a chunk that is not the last, which it hands to a
/// callback and drops. At end of input the last `T` bytes held are the trailer and the rest
/// is the last chunk. Work is linear in the input: each chunk costs one move of at most
/// `T + 1` bytes.
///
/// It only ever holds ciphertext: the callbacks decrypt into the caller's output, never in
/// the framer's buffer. The buffer is still wiped on drop.
///
/// This replaces the Phase 1 test prototype, which copied its input and did not keep the
/// bound (G1a finding 2).
pub(crate) struct Framer {
    buf: Vec<u8>,
    chunk_ct_len: usize,
    tag_len: usize,
    trailer_len: usize,
    chunks: u64,
}

impl Framer {
    /// A framer for chunks of `params` and a trailer of `trailer_len` bytes. The buffer is
    /// reserved now, fallibly: a failure is [`Error::Crypto`], because a framer is made
    /// after the header has been verified (every later failure is `Crypto`).
    pub(crate) fn new(params: &ChunkParams, trailer_len: usize) -> Result<Self> {
        let capacity = params
            .chunk_ct_len()
            .checked_add(trailer_len)
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::Crypto)?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(capacity).map_err(|_| Error::Crypto)?;
        Ok(Self {
            buf,
            chunk_ct_len: params.chunk_ct_len(),
            tag_len: params.tag_len,
            trailer_len,
            chunks: 0,
        })
    }

    /// The most bytes the framer ever holds: `F + T + 1`.
    pub(crate) fn bound(&self) -> usize {
        self.chunk_ct_len + self.trailer_len + 1
    }

    /// How many bytes it holds now.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.buf.len()
    }

    /// The buffer's capacity, which never grows past [`Framer::bound`].
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// Takes more input. Calls `on_chunk` with each full chunk now known not to be the
    /// last, in order. Stops at the callback's first error.
    pub(crate) fn push(
        &mut self,
        mut data: &[u8],
        mut on_chunk: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let hold = self.chunk_ct_len + self.trailer_len;
        while !data.is_empty() {
            let take = (hold + 1 - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() > hold {
                on_chunk(&self.buf[..self.chunk_ct_len])?;
                self.chunks += 1;
                // Moves the `T + 1` bytes after the chunk to the front; within capacity.
                self.buf.drain(..self.chunk_ct_len);
            }
        }
        Ok(())
    }

    /// At end of input: calls `on_last` with the last chunk and the trailer, or fails with
    /// [`Error::Crypto`] if what is held cannot be a last chunk and a trailer (R23): fewer
    /// than `Nt + T` bytes, or an empty last chunk after a full one.
    pub(crate) fn finish<T>(self, on_last: impl FnOnce(&[u8], &[u8]) -> Result<T>) -> Result<T> {
        let held = self.buf.len();
        let last_len = held
            .checked_sub(self.trailer_len)
            .filter(|&n| n >= self.tag_len)
            .ok_or(Error::Crypto)?;
        if last_len == self.tag_len && self.chunks > 0 {
            return Err(Error::Crypto);
        }
        let (last, trailer) = self.buf.split_at(last_len);
        on_last(last, trailer)
    }
}

impl Drop for Framer {
    fn drop(&mut self) {
        wipe_vec(&mut self.buf);
    }
}

/// Opens a payload that arrives in pieces (the streaming [`Opener`](crate::Opener)),
/// through a [`Framer`]: each chunk's ciphertext is appended to the caller's output and
/// opened there in place, so plaintext exists only in the output. Every failure is
/// [`Error::Crypto`] (R23–R25).
pub(crate) struct ChunkOpener {
    key: Box<dyn DynAeadKey>,
    prefix: SecretVec,
    fixed: [u8; FIXED_HEADER_LEN],
    params: ChunkParams,
    counter: ChunkCounter,
    framer: Framer,
    nonce: Vec<u8>,
}

impl ChunkOpener {
    pub(crate) fn new(
        key: Box<dyn DynAeadKey>,
        prefix: SecretVec,
        fixed: [u8; FIXED_HEADER_LEN],
        params: ChunkParams,
        trailer_len: usize,
    ) -> Result<Self> {
        Ok(Self {
            key,
            nonce: alloc::vec![0; params.nonce_len],
            prefix,
            fixed,
            counter: ChunkCounter::new(&params),
            framer: Framer::new(&params, trailer_len)?,
            params,
        })
    }

    /// The most payload bytes held at once.
    pub(crate) fn bound(&self) -> usize {
        self.framer.bound()
    }

    /// Takes more payload and appends the plaintext of every chunk now authenticated and
    /// known not to be the last.
    pub(crate) fn update(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let Self {
            key,
            prefix,
            fixed,
            params,
            counter,
            framer,
            nonce,
        } = self;
        framer.push(input, |chunk| {
            open_chunk(
                &**key, prefix, fixed, params, counter, nonce, chunk, false, out,
            )
        })
    }

    /// At end of input: opens the last chunk, appends its plaintext, and returns the
    /// trailer bytes (none in `PQE1` v0).
    pub(crate) fn finish(self, out: &mut Vec<u8>) -> Result<Vec<u8>> {
        let Self {
            key,
            prefix,
            fixed,
            params,
            mut counter,
            framer,
            mut nonce,
        } = self;
        framer.finish(|last, trailer| {
            open_chunk(
                &*key,
                &prefix,
                &fixed,
                &params,
                &mut counter,
                &mut nonce,
                last,
                true,
                out,
            )?;
            Ok(trailer.to_vec())
        })
    }
}

/// Appends one chunk's ciphertext body to `out` and opens it there in place. On failure
/// what was appended is wiped and removed, so `out` is as it was.
#[allow(clippy::too_many_arguments)]
fn open_chunk(
    key: &dyn DynAeadKey,
    prefix: &SecretVec,
    fixed: &[u8; FIXED_HEADER_LEN],
    params: &ChunkParams,
    counter: &mut ChunkCounter,
    nonce: &mut [u8],
    chunk: &[u8],
    last: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    let (body, tag) = chunk.split_at(chunk.len() - params.tag_len);
    let index = counter.take(body.len()).ok_or(Error::Crypto)?;
    chunk_nonce(prefix.expose_secret(), index, last, nonce);
    let start = out.len();
    out.extend_from_slice(body);
    if key
        .open_in_place(nonce, fixed, &mut out[start..], tag)
        .is_err()
    {
        // A backend may have decrypted before it checked the tag.
        out[start..].zeroize();
        out.truncate(start);
        return Err(Error::Crypto);
    }
    Ok(())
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

    fn key(aead: AeadId) -> Box<dyn DynAeadKey> {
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
        // Only on 64-bit: no 32-bit `usize` holds a length over this limit (256 GiB).
        #[cfg(target_pointer_width = "64")]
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

    /// The longest length there is can't be sealed: on 64-bit it passes the chunk limit, and
    /// on 32-bit, where no length does, the sealed length would not fit a `usize`.
    #[test]
    fn sealed_len_refuses_the_longest_length() {
        for aead in [AeadId::AES_256_GCM, AeadId::CHACHA20_POLY1305] {
            assert_eq!(
                sealed_len(usize::MAX, &params(10, aead)).unwrap_err(),
                Error::InvalidLength
            );
        }
    }

    /// The one-shot opener checks R25 for the whole payload from its length alone, before
    /// it reserves memory. Synthetic lengths: nothing of this size is allocated. Only on
    /// 64-bit: no 32-bit `usize` holds the lengths at these limits.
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

    /// The chunks a framer handed out, its last chunk and its trailer.
    type Framed = (Vec<Vec<u8>>, Vec<u8>, Vec<u8>);

    /// Feeds `input` to a framer in the pieces `split` gives, collecting the chunks it
    /// hands out and the peak number of bytes it held.
    fn frame(
        p: &ChunkParams,
        trailer_len: usize,
        input: &[u8],
        split: &mut dyn FnMut(usize) -> usize,
    ) -> (Result<Framed>, usize) {
        let mut framer = Framer::new(p, trailer_len).unwrap();
        let capacity = framer.capacity();
        assert_eq!(capacity, framer.bound());
        let mut chunks = Vec::new();
        let mut peak = 0;
        let mut rest = input;
        while !rest.is_empty() {
            let n = split(rest.len()).clamp(1, rest.len());
            let (piece, tail) = rest.split_at(n);
            let pushed = framer.push(piece, |c| {
                chunks.push(c.to_vec());
                Ok(())
            });
            peak = peak.max(framer.held());
            assert_eq!(framer.capacity(), capacity, "the buffer never grows");
            if let Err(e) = pushed {
                return (Err(e), peak);
            }
            rest = tail;
        }
        let result = framer.finish(|last, trailer| Ok((last.to_vec(), trailer.to_vec())));
        (result.map(|(l, t)| (chunks, l, t)), peak)
    }

    /// The non-seeking reader reaches the same split as the length-based one, with and
    /// without a trailer, whether the input comes byte by byte, in irregular pieces or as
    /// one slice, and never holds more than `F + T + 1` bytes (SPEC.md › Final-chunk
    /// framing; G1a finding 2).
    #[test]
    fn framer_matches_layout_in_any_pieces_within_its_bound() {
        let p = params(10, AeadId::AES_256_GCM);
        let k = key(AeadId::AES_256_GCM);
        for trailer_len in [0usize, 1, 48, 3309] {
            for len in [0usize, 100, 1024, 1025, 2048, 2500, 5000] {
                let pt: Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0]).collect();
                let payload = seal(&p, &*k, &pt);
                let trailer: Vec<u8> = (0..trailer_len).map(|i| i.to_le_bytes()[1]).collect();
                let mut input = payload.clone();
                input.extend_from_slice(&trailer);
                let layout = layout(payload.len(), &p).unwrap();
                let mut seed = 0x9E37_79B9_7F4A_7C15u64;
                let mut irregular = |_: usize| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    usize::try_from(seed % 3000).unwrap()
                };
                let splits: [&mut dyn FnMut(usize) -> usize; 3] =
                    [&mut |_| 1, &mut irregular, &mut |n| n];
                for split in splits {
                    let (result, peak) = frame(&p, trailer_len, &input, split);
                    let (chunks, last, got_trailer) = result.unwrap();
                    assert!(peak <= p.chunk_ct_len() + trailer_len + 1);
                    assert_eq!(chunks.len(), layout.chunks - 1, "{len}/{trailer_len}");
                    assert_eq!(last.len(), layout.last_ct_len);
                    assert_eq!(got_trailer, trailer);
                    let mut joined: Vec<u8> = chunks.concat();
                    joined.extend_from_slice(&last);
                    assert_eq!(joined, payload);
                }
            }
        }
        // Too little left for a last chunk and the trailer.
        let (result, _) = frame(&p, 48, &[0; 63], &mut |n| n);
        assert_eq!(result.unwrap_err(), Error::Crypto);
        // An empty last chunk after a full one.
        let (result, _) = frame(&p, 48, &[0; 1040 + 16 + 48], &mut |n| n);
        assert_eq!(result.unwrap_err(), Error::Crypto);
        // A callback's error stops the framer.
        let mut framer = Framer::new(&p, 0).unwrap();
        let err = framer.push(&[0; 1040 * 3], |_| Err(Error::Crypto));
        assert_eq!(err.unwrap_err(), Error::Crypto);
    }

    fn chunk_sealer(p: &ChunkParams, aead: AeadId) -> ChunkSealer {
        let prefix = SecretVec::new(vec![9; p.nonce_len - 5]);
        ChunkSealer::new(key(aead), prefix, FIXED, *p).unwrap()
    }

    fn chunk_opener(p: &ChunkParams, aead: AeadId, trailer_len: usize) -> ChunkOpener {
        let prefix = SecretVec::new(vec![9; p.nonce_len - 5]);
        ChunkOpener::new(key(aead), prefix, FIXED, *p, trailer_len).unwrap()
    }

    /// Streaming seal and open give the same bytes as the one-shot functions, whatever
    /// the pieces.
    #[test]
    fn streaming_matches_one_shot() {
        for aead in [AeadId::AES_256_GCM, AeadId::CHACHA20_POLY1305] {
            let p = params(10, aead);
            let k = key(aead);
            for len in [0usize, 1, 1023, 1024, 1025, 4096, 4097, 10_000] {
                let pt: Vec<u8> = (0..len).map(|i| (i % 251).to_le_bytes()[0]).collect();
                let expected = seal(&p, &*k, &pt);
                // Whole pieces of more than a chunk are sealed straight from the input;
                // the rest goes through the held-back chunk.
                for piece in [1usize, 7, 1024, 2049, 3000, 5000, len.max(1)] {
                    let mut sealer = chunk_sealer(&p, aead);
                    let mut out = Vec::new();
                    for part in pt.chunks(piece) {
                        sealer.update(part, &mut out).unwrap();
                        // At most one chunk of plaintext is held back.
                        assert!(out.len() + 1040 >= sealed_len(part.len(), &p).unwrap());
                    }
                    sealer.finish(&mut out).unwrap();
                    assert_eq!(out, expected, "{aead} {len} {piece}");

                    let mut opener = chunk_opener(&p, aead, 0);
                    let mut opened = Vec::new();
                    for part in expected.chunks(piece) {
                        opener.update(part, &mut opened).unwrap();
                    }
                    assert!(opener.finish(&mut opened).unwrap().is_empty());
                    assert_eq!(opened, pt);
                }
            }
        }
    }

    #[test]
    fn streaming_open_rejects_like_one_shot() {
        let aead = AeadId::AES_256_GCM;
        let p = params(10, aead);
        let k = key(aead);
        let payload = seal(&p, &*k, &[5; 3000]);
        let run = |input: &[u8]| {
            let mut opener = chunk_opener(&p, aead, 0);
            let mut out = Vec::new();
            opener
                .update(input, &mut out)
                .and_then(|()| opener.finish(&mut out))
                .map(|_| out)
        };
        assert_eq!(run(&payload).unwrap(), vec![5; 3000]);
        let mut cases = vec![
            payload[..payload.len() - 1].to_vec(),
            payload[..1040].to_vec(),
            payload[..2080].to_vec(),
            [&payload[..], &[0]].concat(),
            [&payload[1040..2080], &payload[..1040], &payload[2080..]].concat(),
        ];
        for i in [0, 1039, 1040, 2500, payload.len() - 1] {
            let mut b = payload.clone();
            b[i] ^= 1;
            cases.push(b);
        }
        for case in cases {
            assert_eq!(run(&case).unwrap_err(), Error::Crypto);
            assert_eq!(open(&p, &*k, &case).unwrap_err(), Error::Crypto);
        }
        // A chunk that fails leaves nothing of itself in the output: only the plaintext of
        // the chunks authenticated before it.
        let mut tampered = payload;
        tampered[1040 + 5] ^= 1;
        let mut opener = chunk_opener(&p, aead, 0);
        let mut out = vec![0xEE];
        assert_eq!(
            opener.update(&tampered, &mut out).unwrap_err(),
            Error::Crypto
        );
        assert_eq!(out, [&[0xEE][..], &[5; 1024]].concat());
    }

    /// The streaming sealer refuses to pass the AES-GCM usage limit, as the one-shot
    /// writer does.
    #[test]
    fn streaming_seal_keeps_the_usage_limit() {
        let aead = AeadId::AES_256_GCM;
        let p = params(10, aead);
        let limit = aead.expect_info().usage_limit_bytes.unwrap();
        let mut sealer =
            chunk_sealer(&p, aead).with_counter(ChunkCounter::starting_at(&p, 7, limit - 1024));
        let mut out = Vec::new();
        // The first chunk reaches the limit exactly; the byte after it is held back, and
        // sealing it as the last chunk would pass the limit.
        sealer.update(&[0; 1024], &mut out).unwrap();
        sealer.update(&[0; 1], &mut out).unwrap();
        assert_eq!(out.len(), 1024 + 16);
        assert_eq!(sealer.finish(&mut out).unwrap_err(), Error::InvalidLength);
        assert_eq!(out.len(), 1024 + 16, "a refused chunk leaves no output");
    }
}
