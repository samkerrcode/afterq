//! Streaming `Sealer` and `Opener` (DESIGN.md › Opening, decision D2.3): the same objects
//! as one-shot [`seal`](crate::seal) and [`open`](crate::open), byte for byte, in constant
//! memory.
//!
//! **Plaintext from an [`Opener`] is provisional until [`Opener::finish`] returns `Ok`.**
//! Each piece it hands out belongs to a chunk that has been authenticated, under a header
//! whose `header_mac` has been verified, but the object as a whole is authenticated only
//! when the last chunk is: a truncated object, or one with chunks cut from its end, yields
//! a prefix of the plaintext before `finish` fails. Do not act on provisional plaintext
//! (execute it, parse it into decisions, show it as final) before `finish` succeeds;
//! where a consumer cannot hold back like that, use a verified path instead: one-shot
//! [`open`](crate::open), or, with the `std` feature,
//! `io::open_to_path`, which writes to a temporary file and
//! renames it only after `finish`.

use alloc::vec::Vec;
use core::fmt;

use afterq_core::backend::Backend;
use afterq_core::{Error, Result, Suite};

use crate::envelope::{self, Entropy, OpenPolicy, SealPolicy, SystemEntropy};
use crate::format::{self, FIXED_HEADER_LEN, Header, PREAMBLE_LEN};
use crate::keys::{Keys, PublicKey};
use crate::stream::{ChunkOpener, ChunkSealer};

/// Seals a payload that arrives in pieces.
///
/// The header is complete when the sealer is created: [`Sealer::header`] returns it. In
/// the attached form ([`Sealer::new`]) the first output of [`update`](Sealer::update) or
/// [`finish`](Sealer::finish) starts with it; in the detached form
/// ([`Sealer::new_detached`]) the output is the payload alone and the caller stores the
/// header. The sealer holds back at most one chunk (64 KiB) of plaintext, wiped when it is
/// sealed or the sealer is dropped. The object is complete only after
/// [`finish`](Sealer::finish): an object whose writer stopped early fails to open. Once a
/// call fails, every later call fails with the same error: the object is incomplete and
/// must be discarded.
///
/// ```
/// use afterq::{OpenPolicy, Opener, SealPolicy, Sealer, SecretKey, Suite};
///
/// let key = SecretKey::generate_for(Suite::Default)?;
/// let mut sealer = Sealer::new(
///     Suite::Default,
///     &[key.public_key()],
///     b"backups/2026-12",
///     &SealPolicy::allow_experimental(),
/// )?;
/// let mut envelope = Vec::new();
/// for piece in [&b"hello, "[..], b"world"] {
///     sealer.update(piece, &mut envelope)?;
/// }
/// sealer.finish(&mut envelope)?;
///
/// let mut opener = Opener::new(&key, b"backups/2026-12", &OpenPolicy::default())?;
/// let mut plaintext = Vec::new();
/// for piece in envelope.chunks(100) {
///     opener.update(piece, &mut plaintext)?; // provisional ...
/// }
/// opener.finish(&mut plaintext)?; // ... until this returns Ok
/// assert_eq!(plaintext, b"hello, world");
/// # Ok::<(), afterq::Error>(())
/// ```
pub struct Sealer {
    header: Vec<u8>,
    header_pending: bool,
    chunks: ChunkSealer,
    failed: Option<Error>,
}

impl Sealer {
    /// Starts an attached object: as [`seal`](crate::seal), whose arguments it takes (but
    /// the plaintext).
    pub fn new(
        suite: Suite,
        recipients: &[&PublicKey],
        context: &[u8],
        policy: &SealPolicy,
    ) -> Result<Self> {
        let backend = crate::backend();
        Self::start(
            backend,
            &SystemEntropy(backend),
            suite,
            recipients,
            context,
            policy,
            true,
        )
    }

    /// Starts a detached object: the output is the payload alone; store
    /// [`Sealer::header`] apart.
    pub fn new_detached(
        suite: Suite,
        recipients: &[&PublicKey],
        context: &[u8],
        policy: &SealPolicy,
    ) -> Result<Self> {
        let backend = crate::backend();
        Self::start(
            backend,
            &SystemEntropy(backend),
            suite,
            recipients,
            context,
            policy,
            false,
        )
    }

    pub(crate) fn start(
        backend: &dyn Backend,
        entropy: &dyn Entropy,
        suite: Suite,
        recipients: &[&PublicKey],
        context: &[u8],
        policy: &SealPolicy,
        attached: bool,
    ) -> Result<Self> {
        let (header, chunks) =
            envelope::start_stream(backend, entropy, suite, recipients, context, policy)?;
        Ok(Self {
            header,
            header_pending: attached,
            chunks,
            failed: None,
        })
    }

    /// The header, `header_len` bytes.
    pub fn header(&self) -> &[u8] {
        &self.header
    }

    fn emit_header(&mut self, out: &mut Vec<u8>) {
        if self.header_pending {
            out.extend_from_slice(&self.header);
            self.header_pending = false;
        }
    }

    /// Takes more plaintext and appends to `out` every byte of the object now final.
    /// Passing a limit of SPEC.md § 9 (2³² chunks; 2³⁸ bytes under AES-256-GCM) is
    /// [`Error::InvalidLength`].
    pub fn update(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        self.emit_header(out);
        let result = self.chunks.update(plaintext, out);
        if let Err(e) = result {
            self.failed = Some(e);
        }
        result
    }

    /// Appends the rest of the object: the last chunk. Without this call the object is
    /// incomplete and fails to open.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<()> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        self.emit_header(out);
        self.chunks.finish(out)
    }
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sealer {{ header: {} bytes, .. }}", self.header.len())
    }
}

enum State {
    /// Reading the first [`PREAMBLE_LEN`] bytes of an attached object.
    Preamble(Vec<u8>),
    /// Reading the rest of the header, whose length is known.
    Header { buf: Vec<u8>, len: usize },
    /// The header is verified; reading the payload.
    Payload(ChunkOpener),
    /// An earlier call failed with this error.
    Failed(Error),
}

/// Opens an object that arrives in pieces, in constant memory: at most the header (up to
/// 1 MiB, released once verified) and one chunk on the wire plus one byte.
///
/// **Its output is provisional until [`Opener::finish`] returns `Ok`** (decision D2.3,
/// DESIGN.md › Opening). Each piece it hands out belongs to a chunk that has been
/// authenticated, under a header whose `header_mac` has been verified, but the object as a
/// whole is authenticated only when the last chunk is: a truncated object, or one with
/// chunks cut from its end, yields a prefix of the plaintext before `finish` fails. Do not
/// act on provisional plaintext (execute it, parse it into decisions, show it as final)
/// before `finish` succeeds; where a consumer cannot hold back like that, use a verified
/// path instead: one-shot [`open`](crate::open), or, with the `std` feature,
/// `io::open_to_path`, which writes to a temporary file and renames it only after
/// `finish`.
///
/// Errors are those of [`open`](crate::open), in the same order; once a call fails, every
/// later call fails with the same error.
///
/// It is `Send`, like [`Sealer`], so a stream can be continued on another thread. It borrows
/// its keys, so they must outlive it there too.
pub struct Opener<'k> {
    backend: &'static dyn Backend,
    keys: &'k dyn Keys,
    context: Vec<u8>,
    policy: OpenPolicy,
    state: State,
}

impl<'k> Opener<'k> {
    /// An opener for an attached object (`header ‖ payload`), with the arguments of
    /// [`open`](crate::open). Nothing is checked but the context until input arrives.
    pub fn new(keys: &'k dyn Keys, context: &[u8], policy: &OpenPolicy) -> Result<Self> {
        envelope::check_context(context)?;
        Ok(Self {
            backend: crate::backend(),
            keys,
            context: context.to_vec(),
            policy: *policy,
            state: State::Preamble(Vec::with_capacity(PREAMBLE_LEN)),
        })
    }

    /// An opener for the payload of a detached object. The header is parsed and verified
    /// now, so every header error is returned here; [`update`](Opener::update) then takes
    /// the payload alone.
    pub fn new_detached(
        keys: &'k dyn Keys,
        context: &[u8],
        policy: &OpenPolicy,
        header: &[u8],
    ) -> Result<Self> {
        let mut opener = Self::new(keys, context, policy)?;
        let parsed = Header::parse_detached(header)?;
        opener.state = State::Payload(opener.verify(&parsed)?);
        Ok(opener)
    }

    fn verify(&self, header: &Header<'_>) -> Result<ChunkOpener> {
        let verified =
            envelope::verify_header(self.backend, self.keys, &self.context, &self.policy, header)?;
        let fixed: &[u8; FIXED_HEADER_LEN] = header.fixed_bytes();
        verified.chunk_opener(self.backend, fixed)
    }

    /// Whether the header has been verified: `header_mac` checked under a DEK that one of
    /// the keys unwrapped. Payload bytes after this point are authenticated chunk by chunk.
    pub fn header_verified(&self) -> bool {
        matches!(self.state, State::Payload(_))
    }

    /// Takes more input and appends the plaintext of every chunk now authenticated and
    /// known not to be the last. **Provisional until [`finish`](Opener::finish).**
    pub fn update(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let result = self.step(input, out);
        if let Err(e) = result {
            self.state = State::Failed(e);
        }
        result
    }

    fn step(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<()> {
        loop {
            match &mut self.state {
                State::Failed(e) => return Err(*e),
                State::Payload(chunks) => return chunks.update(input, out),
                State::Preamble(buf) => {
                    let take = (PREAMBLE_LEN - buf.len()).min(input.len());
                    buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if buf.len() < PREAMBLE_LEN {
                        return Ok(());
                    }
                    // R1–R6 on the preamble alone: `header_len` is bounded before the
                    // header is buffered.
                    let len = format::header_len_from_preamble(buf)?;
                    let mut header = Vec::new();
                    header
                        .try_reserve_exact(len)
                        .map_err(|_| Error::InvalidLength)?;
                    header.extend_from_slice(buf);
                    self.state = State::Header { buf: header, len };
                }
                State::Header { buf, len } => {
                    let take = (*len - buf.len()).min(input.len());
                    buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if buf.len() < *len {
                        return Ok(());
                    }
                    let header = core::mem::take(buf);
                    let parsed = Header::parse_detached(&header)?;
                    self.state = State::Payload(self.verify(&parsed)?);
                }
            }
        }
    }

    /// At end of input: authenticates the last chunk and appends its plaintext. Only when
    /// this returns `Ok` is the object authenticated as a whole (the plaintext complete and
    /// in order). Input that ends inside the header is [`Error::Malformed`]; every payload
    /// failure is [`Error::Crypto`].
    pub fn finish(self, out: &mut Vec<u8>) -> Result<()> {
        match self.state {
            State::Failed(e) => Err(e),
            State::Preamble(_) | State::Header { .. } => Err(Error::Malformed),
            State::Payload(chunks) => {
                // `PQE1` v0 has no trailer (R17), so the trailer is always empty.
                chunks.finish(out).map(|_| ())
            }
        }
    }

    /// The most payload bytes the opener holds at once, once the header is verified.
    pub fn payload_buffer_bound(&self) -> Option<usize> {
        match &self.state {
            State::Payload(chunks) => Some(chunks.bound()),
            _ => None,
        }
    }
}

impl fmt::Debug for Opener<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match &self.state {
            State::Preamble(_) => "reading preamble",
            State::Header { .. } => "reading header",
            State::Payload(_) => "reading payload",
            State::Failed(_) => "failed",
        };
        write!(f, "Opener {{ {state} }}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{KeySet, SecretKey};
    use crate::{open, seal};
    use afterq_core::KemId;
    use alloc::vec;

    const ALLOW: SealPolicy = SealPolicy::allow_experimental();

    fn sealed_in_pieces(
        suite: Suite,
        recipients: &[&PublicKey],
        pt: &[u8],
        piece: usize,
    ) -> Vec<u8> {
        let mut s = Sealer::new(suite, recipients, b"ctx", &ALLOW).unwrap();
        let mut out = Vec::new();
        for p in pt.chunks(piece.max(1)) {
            s.update(p, &mut out).unwrap();
        }
        s.finish(&mut out).unwrap();
        out
    }

    /// Once a call fails the sealer stays failed, so a caller that goes on cannot finish
    /// an object with a chunk missing.
    #[test]
    fn a_failed_sealer_stays_failed() {
        let key = SecretKey::generate(KemId::ML_KEM_768).unwrap();
        let mut sealer = Sealer::new(Suite::Default, &[key.public_key()], b"ctx", &ALLOW).unwrap();
        // One chunk number left: the second full chunk passes the 2^32-chunk limit.
        sealer.chunks = core::mem::replace(
            &mut sealer.chunks,
            Sealer::new(Suite::Default, &[key.public_key()], b"ctx", &ALLOW)
                .unwrap()
                .chunks,
        )
        .starting_at(format::MAX_CHUNKS - 1, 0);
        let chunk = 1 << format::CHUNK_LOG2_DEFAULT;
        let mut out = Vec::new();
        let err = sealer.update(&vec![1; 2 * chunk + 1], &mut out);
        assert_eq!(err.unwrap_err(), Error::InvalidLength);
        for more in [&b""[..], b"x"] {
            assert_eq!(sealer.update(more, &mut out), Err(Error::InvalidLength));
        }
        assert_eq!(sealer.finish(&mut out), Err(Error::InvalidLength));
    }

    fn opened_in_pieces(keys: &dyn Keys, env: &[u8], piece: usize) -> Result<Vec<u8>> {
        let mut o = Opener::new(keys, b"ctx", &OpenPolicy::default())?;
        let mut out = Vec::new();
        for p in env.chunks(piece.max(1)) {
            o.update(p, &mut out)?;
        }
        o.finish(&mut out)?;
        Ok(out)
    }

    #[test]
    fn streaming_and_one_shot_interoperate() {
        for &suite in Suite::ALL {
            let sk = SecretKey::generate_for(suite).unwrap();
            for len in [0usize, 1, 65535, 65536, 65537, 200_000] {
                let pt: Vec<u8> = (0..len).map(|i| (i % 253).to_le_bytes()[0]).collect();
                for piece in [1usize, 4093, 65536, len] {
                    if piece == 1 && len > 70_000 {
                        continue; // byte by byte is slow and covered by smaller sizes
                    }
                    let streamed = sealed_in_pieces(suite, &[sk.public_key()], &pt, piece);
                    assert_eq!(
                        open(&sk, b"ctx", &OpenPolicy::default(), &streamed).unwrap(),
                        pt
                    );
                    let one_shot = seal(suite, &[sk.public_key()], b"ctx", &ALLOW, &pt).unwrap();
                    assert_eq!(opened_in_pieces(&sk, &one_shot, piece).unwrap(), pt);
                    assert_eq!(streamed.len(), one_shot.len());
                }
            }
        }
    }

    #[test]
    fn detached_streaming() {
        let sk = SecretKey::generate(KemId::ML_KEM_768).unwrap();
        let mut s =
            Sealer::new_detached(Suite::Embedded, &[sk.public_key()], b"d", &ALLOW).unwrap();
        let mut payload = Vec::new();
        s.update(&[1; 100_000], &mut payload).unwrap();
        let header = s.header().to_vec();
        s.finish(&mut payload).unwrap();
        let policy = OpenPolicy::default();
        assert_eq!(
            crate::open_detached(&sk, b"d", &policy, &header, &payload).unwrap(),
            vec![1; 100_000]
        );
        let mut o = Opener::new_detached(&sk, b"d", &policy, &header).unwrap();
        assert!(o.header_verified());
        let mut out = Vec::new();
        o.update(&payload, &mut out).unwrap();
        o.finish(&mut out).unwrap();
        assert_eq!(out, vec![1; 100_000]);
        // Header errors come from the constructor.
        assert_eq!(
            Opener::new_detached(&sk, b"x", &policy, &header).unwrap_err(),
            Error::Crypto
        );
        assert_eq!(
            Opener::new_detached(&sk, b"d", &policy, &header[..40]).unwrap_err(),
            Error::Malformed
        );
    }

    /// The streaming opener reports what one-shot `open` reports, for every truncation and
    /// every single-bit change, and fails before releasing plaintext for header errors.
    #[test]
    fn streaming_open_rejects_like_one_shot() {
        let sk = SecretKey::generate(KemId::ML_KEM_768).unwrap();
        let pt = vec![9u8; 70_000];
        let env = seal(Suite::Embedded, &[sk.public_key()], b"ctx", &ALLOW, &pt).unwrap();
        let (header, _) = Header::parse(&env).unwrap();
        let header_len = header.len();
        let policy = OpenPolicy::default();
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for cut in [
            0,
            1,
            35,
            36,
            37,
            header_len - 1,
            header_len,
            header_len + 1,
            env.len() - 1,
        ] {
            cases.push(env[..cut].to_vec());
        }
        for i in [
            0,
            3,
            6,
            7,
            33,
            40,
            header_len - 1,
            header_len,
            header_len + 65_550,
            env.len() - 1,
        ] {
            let mut b = env.clone();
            b[i] ^= 1;
            cases.push(b);
        }
        cases.push([&env[..], &[0]].concat());
        for case in &cases {
            let expected = open(&sk, b"ctx", &policy, case).unwrap_err();
            for piece in [1usize, 1000, case.len()] {
                let mut o = Opener::new(&sk, b"ctx", &policy).unwrap();
                let mut out = Vec::new();
                let mut err = None;
                for p in case.chunks(piece.max(1)) {
                    if let Err(e) = o.update(p, &mut out) {
                        err = Some(e);
                        break;
                    }
                }
                let err = match err {
                    Some(e) => {
                        // Failed openers stay failed.
                        assert_eq!(o.update(b"", &mut out).unwrap_err(), e);
                        e
                    }
                    None => o.finish(&mut out).unwrap_err(),
                };
                assert_eq!(
                    err,
                    expected,
                    "case of {} bytes, pieces of {piece}",
                    case.len()
                );
                // No plaintext comes out before the header verifies, and what comes out
                // is always a prefix of the real plaintext.
                assert!(pt.starts_with(&out));
            }
        }
    }

    #[test]
    fn openers_hold_a_bounded_amount() {
        let a = SecretKey::generate(KemId::X_WING).unwrap();
        let b = SecretKey::generate(KemId::ML_KEM_1024).unwrap();
        let env = seal(
            Suite::Default,
            &[a.public_key(), b.public_key()],
            b"ctx",
            &ALLOW,
            &[0; 300_000],
        )
        .unwrap();
        let set: KeySet = [b].into_iter().collect();
        let mut o = Opener::new(&set, b"ctx", &OpenPolicy::default()).unwrap();
        assert_eq!(o.payload_buffer_bound(), None);
        let mut out = Vec::new();
        o.update(&env[..10_000], &mut out).unwrap();
        assert_eq!(o.payload_buffer_bound(), Some(65_536 + 16 + 1));
        o.update(&env[10_000..], &mut out).unwrap();
        o.finish(&mut out).unwrap();
        assert_eq!(out.len(), 300_000);
    }
}
