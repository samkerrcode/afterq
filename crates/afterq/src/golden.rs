//! Golden vectors for `PQE1` (ROADMAP Phase 1, tasks 17 and 20). Test code only: nothing
//! here is reachable from the public API.
//!
//! Every vector is sealed through the same functions as [`crate::seal`] (`wrap_dek` and
//! `write_object`), with randomness from a fixed HKDF-SHA-256 stream and deterministic
//! encapsulation from `afterq_core::hazmat`. Each positive vector records the random
//! values it used and the derived intermediates, so an independent implementation can
//! reproduce its bytes without this stream. Must-reject vectors start from a valid object
//! and break exactly one rule of SPEC.md; where the rule is checked after `header_mac` could
//! be computed, the MAC is correct, so the rule is the only defect.
//!
//! Before any vector is kept, the generator opens it and checks the declared outcome.
//!
//! * `golden_files_are_current` (runs with every `cargo test`) regenerates in memory and
//!   compares with `tests/vectors/pqe1/vectors.json` and the generated block of
//!   `docs/SPEC.md`. If the vectors file is absent, the SPEC.md block must say so.
//! * `write_golden_files` (ignored; `cargo xtask vectors` runs it with
//!   `AFTERQ_GOLDEN=write`) rewrites both.

use core::cell::{Cell, RefCell};
use core::fmt::Write as _;
use std::string::String;
use std::vec::Vec;
use std::{eprintln, format, vec};

use afterq_core::hazmat::DerandBackend;
use afterq_core::registry::PayloadProfile;
use afterq_core::{AeadId, Error, KdfId, KemId, Result, SharedSecret, Status, Suite};

use crate::envelope::{self, Entropy, OpenPolicy};
use crate::format::{
    DEK_LEN, FIXED_HEADER_LEN, FLAG_TRAILER, FixedHeader, HPKE_METADATA_LEN, Header,
    PAYLOAD_NONCE_LEN, RawExtension, RawStanza, encode_hpke_body,
};
use crate::hpke;
use crate::keys::{PublicKey, SecretKey};
use crate::schedule;

const VECTORS_PATH: &str = "tests/vectors/pqe1/vectors.json";
const SPEC_PATH: &str = "docs/SPEC.md";
const BLOCK_BEGIN: &str = "<!-- BEGIN GENERATED BLOCK (cargo xtask vectors): pqe1-hexdump -->";
const BLOCK_END: &str = "<!-- END GENERATED BLOCK: pqe1-hexdump -->";
/// What the SPEC.md block says while no vectors are committed.
const BLOCK_PLACEHOLDER: &str = "*Not generated: no `PQE1` golden vectors are committed yet \
     (ROADMAP Phase 1, gate G1). `cargo xtask vectors` writes the vectors and this block.*";

/// The salt of the randomness stream.
const STREAM_SALT: &[u8] = b"afterq PQE1 golden vectors v0";

// ---- Deterministic randomness ----------------------------------------------------------

/// `draw_i = HKDF-Expand(HKDF-Extract(STREAM_SALT, label), u64_be(i), len)`.
struct Stream {
    prk: [u8; 32],
    next: Cell<u64>,
}

impl Stream {
    fn new(label: &str) -> Self {
        let kdf = crate::backend().kdf(KdfId::HKDF_SHA256).unwrap();
        let mut prk = [0; 32];
        kdf.extract(STREAM_SALT, &[label.as_bytes()], &mut prk)
            .unwrap();
        Self {
            prk,
            next: Cell::new(0),
        }
    }

    fn draw(&self, len: usize) -> Vec<u8> {
        let i = self.next.get();
        self.next.set(i + 1);
        let mut out = vec![0; len];
        crate::backend()
            .kdf(KdfId::HKDF_SHA256)
            .unwrap()
            .expand(&self.prk, &[&i.to_be_bytes()], &mut out)
            .unwrap();
        out
    }
}

/// One deterministic encapsulation, as recorded.
#[derive(Clone)]
struct Encapsulation {
    key_id: [u8; 16],
    randomness: Vec<u8>,
    shared_secret: Vec<u8>,
    /// The stanza was changed after wrapping on purpose and must not unwrap.
    stanza_tampered: bool,
    /// The stanza wraps this DEK instead of the object's: it unwraps, and `header_mac`
    /// then fails under the subkeys derived from it.
    decoy_dek: Option<Vec<u8>>,
}

/// An [`Entropy`] that draws from a [`Stream`] and records every encapsulation.
struct Recorder {
    stream: Stream,
    encapsulations: RefCell<Vec<Encapsulation>>,
}

impl Recorder {
    fn new(label: &str) -> Self {
        Self {
            stream: Stream::new(label),
            encapsulations: RefCell::new(Vec::new()),
        }
    }
}

impl Entropy for Recorder {
    fn fill(&self, out: &mut [u8]) -> Result<()> {
        out.copy_from_slice(&self.stream.draw(out.len()));
        Ok(())
    }

    fn encapsulate(&self, recipient: &PublicKey) -> Result<(Vec<u8>, SharedSecret)> {
        let info = recipient.kem().info().ok_or(Error::UnknownAlgorithm)?;
        let randomness = self.stream.draw(info.encapsulation_randomness_len);
        let (enc, shared_secret) = afterq_backend_rustcrypto::backend()
            .kem_derand(recipient.kem())?
            .encapsulate_derand(recipient.as_bytes(), &randomness)?;
        self.encapsulations.borrow_mut().push(Encapsulation {
            key_id: *recipient.key_id(),
            randomness,
            shared_secret: shared_secret.expose_secret().to_vec(),
            stanza_tampered: false,
            decoy_dek: None,
        });
        Ok((enc, shared_secret))
    }
}

// ---- Keys --------------------------------------------------------------------------------

struct NamedKey {
    name: &'static str,
    seed: Vec<u8>,
    key: SecretKey,
}

fn keys() -> Vec<NamedKey> {
    [
        ("x-wing-1", KemId::X_WING),
        ("x-wing-2", KemId::X_WING),
        ("ml-kem-768-1", KemId::ML_KEM_768),
        ("ml-kem-1024-1", KemId::ML_KEM_1024),
    ]
    .into_iter()
    .map(|(name, kem)| {
        let seed_len = kem.info().unwrap().seed_len.unwrap();
        let seed = Stream::new(&format!("key {name}")).draw(seed_len);
        let key = SecretKey::from_seed(kem, &seed).unwrap();
        NamedKey { name, seed, key }
    })
    .collect()
}

fn key<'k>(keys: &'k [NamedKey], name: &str) -> &'k SecretKey {
    &keys.iter().find(|k| k.name == name).unwrap().key
}

// ---- Building objects ----------------------------------------------------------------------

/// An HPKE stanza body taken apart, for tampering.
struct StanzaParts {
    metadata: [u8; HPKE_METADATA_LEN],
    enc: Vec<u8>,
    wrapped_dek: Vec<u8>,
    trailing: Vec<u8>,
}

impl StanzaParts {
    fn split(body: &[u8]) -> Self {
        let (metadata, rest) = body.split_at(HPKE_METADATA_LEN);
        let enc_len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        let (enc, rest) = rest[2..].split_at(enc_len);
        let wrapped_len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        assert_eq!(rest.len(), 2 + wrapped_len);
        Self {
            metadata: metadata.try_into().unwrap(),
            enc: enc.to_vec(),
            wrapped_dek: rest[2..].to_vec(),
            trailing: Vec::new(),
        }
    }

    fn join(&self) -> Vec<u8> {
        let mut body = encode_hpke_body(&self.metadata, &self.enc, &self.wrapped_dek).unwrap();
        body.extend_from_slice(&self.trailing);
        body
    }
}

type Tamper = fn(&mut StanzaParts);

/// What to seal. `Opts::new` gives a valid single-recipient object.
#[derive(Clone)]
struct Opts<'a> {
    suite: Suite,
    chunk_log2: u8,
    flags: u8,
    leading_stanzas: Vec<RawStanza>,
    recipients: Vec<(&'a PublicKey, Option<Tamper>)>,
    /// The index in `recipients` of a stanza that wraps a different DEK.
    decoy_dek_for: Option<usize>,
    extensions: Vec<RawExtension>,
    context: Vec<u8>,
    plaintext: Vec<u8>,
    trailer: Vec<u8>,
}

impl<'a> Opts<'a> {
    fn new(suite: Suite, recipient: &'a PublicKey, context: &[u8], plaintext: &[u8]) -> Self {
        Self {
            suite,
            chunk_log2: crate::format::CHUNK_LOG2_DEFAULT,
            flags: 0,
            leading_stanzas: Vec::new(),
            recipients: vec![(recipient, None)],
            decoy_dek_for: None,
            extensions: Vec::new(),
            context: context.to_vec(),
            plaintext: plaintext.to_vec(),
            trailer: Vec::new(),
        }
    }
}

/// A sealed object with its inputs and intermediates.
#[derive(Clone)]
struct Built {
    suite: Suite,
    chunk_log2: u8,
    context: Vec<u8>,
    plaintext: Vec<u8>,
    dek: Vec<u8>,
    payload_nonce: Vec<u8>,
    encapsulations: Vec<Encapsulation>,
    prk: Vec<u8>,
    payload_key: Vec<u8>,
    nonce_prefix: Vec<u8>,
    mac_key: Vec<u8>,
    header: Vec<u8>,
    payload: Vec<u8>,
}

impl Built {
    fn profile(&self) -> &'static PayloadProfile {
        self.suite.spec().profile.info().unwrap()
    }

    fn attached(&self) -> Vec<u8> {
        let mut out = self.header.clone();
        out.extend_from_slice(&self.payload);
        out
    }

    fn mac_len(&self) -> usize {
        self.profile().mac.info().unwrap().tag_len
    }

    /// Recomputes `header_mac` of a changed header with this object's DEK and context.
    fn remac(&self, header: &mut [u8]) {
        let fixed: [u8; FIXED_HEADER_LEN] = header[..FIXED_HEADER_LEN].try_into().unwrap();
        let backend = crate::backend();
        let subkeys =
            schedule::derive(backend, self.profile(), &self.dek, &fixed, &self.context).unwrap();
        let at = header.len() - self.mac_len();
        let (input, tag) = header.split_at_mut(at);
        schedule::compute_header_mac(
            backend,
            self.profile(),
            subkeys.mac_key.expose_secret(),
            input,
            tag,
        )
        .unwrap();
    }
}

fn build(label: &str, o: &Opts<'_>) -> Built {
    let backend = crate::backend();
    let entropy = Recorder::new(label);
    let spec = o.suite.spec();
    let profile = spec.profile.info().unwrap();
    // The draw order of `envelope::seal_into`: DEK, payload nonce, encapsulations.
    let mut dek = vec![0; DEK_LEN];
    entropy.fill(&mut dek).unwrap();
    let mut payload_nonce = [0; PAYLOAD_NONCE_LEN];
    entropy.fill(&mut payload_nonce).unwrap();
    let mut fixed = FixedHeader::new(spec.profile, o.chunk_log2, payload_nonce);
    fixed.flags = o.flags;
    let fixed = fixed.to_bytes();
    let subkeys = schedule::derive(backend, profile, &dek, &fixed, &o.context).unwrap();
    let mut stanzas = o.leading_stanzas.clone();
    for (i, (recipient, tamper)) in o.recipients.iter().enumerate() {
        // A decoy DEK comes from its own stream, so the object's draws are unchanged.
        let decoy = (o.decoy_dek_for == Some(i))
            .then(|| Stream::new(&format!("{label} decoy dek {i}")).draw(DEK_LEN));
        let mut stanza = envelope::wrap_dek(
            backend,
            &entropy,
            &fixed,
            recipient,
            spec.hpke_kdf,
            spec.hpke_aead,
            decoy.as_deref().unwrap_or(&dek),
        )
        .unwrap();
        if decoy.is_some() {
            entropy
                .encapsulations
                .borrow_mut()
                .last_mut()
                .unwrap()
                .decoy_dek = decoy;
        }
        if let Some(tamper) = tamper {
            let mut parts = StanzaParts::split(&stanza.body);
            tamper(&mut parts);
            stanza.body = parts.join();
            if let Some(e) = entropy.encapsulations.borrow_mut().last_mut() {
                e.stanza_tampered = true;
            }
        }
        stanzas.push(stanza);
    }
    let mut header = Vec::new();
    let mut payload = Vec::new();
    envelope::write_object(
        backend,
        profile,
        &fixed,
        &stanzas,
        &o.extensions,
        &subkeys,
        &o.plaintext,
        &mut header,
        Some(&mut payload),
    )
    .unwrap();
    payload.extend_from_slice(&o.trailer);

    let afterq_core::registry::KdfShape::TwoStage { prk_len } = profile.kdf.info().unwrap().shape
    else {
        unreachable!("SPEC.md v0 profiles use two-stage KDFs")
    };
    let mut prk = vec![0; prk_len];
    backend
        .kdf(profile.kdf)
        .unwrap()
        .extract(&payload_nonce, &[&dek], &mut prk)
        .unwrap();
    Built {
        suite: o.suite,
        chunk_log2: o.chunk_log2,
        context: o.context.clone(),
        plaintext: o.plaintext.clone(),
        dek,
        payload_nonce: payload_nonce.to_vec(),
        encapsulations: entropy.encapsulations.into_inner(),
        prk,
        payload_key: subkeys.payload_key.expose_secret().to_vec(),
        nonce_prefix: subkeys.nonce_prefix.expose_secret().to_vec(),
        mac_key: subkeys.mac_key.expose_secret().to_vec(),
        header,
        payload,
    }
}

// ---- Vectors -------------------------------------------------------------------------------

#[derive(Clone)]
enum Placement {
    Attached(Vec<u8>),
    Detached { header: Vec<u8>, payload: Vec<u8> },
}

struct Vector {
    name: String,
    rule: Option<&'static str>,
    description: String,
    key: &'static str,
    context: Vec<u8>,
    policy: OpenPolicy,
    placement: Placement,
    expected: core::result::Result<Vec<u8>, Error>,
    sealed: Option<Built>,
}

fn positive(name: &str, description: &str, key: &'static str, b: &Built, detached: bool) -> Vector {
    Vector {
        name: name.into(),
        rule: None,
        description: description.into(),
        key,
        context: b.context.clone(),
        policy: OpenPolicy::default(),
        placement: if detached {
            Placement::Detached {
                header: b.header.clone(),
                payload: b.payload.clone(),
            }
        } else {
            Placement::Attached(b.attached())
        },
        expected: Ok(b.plaintext.clone()),
        sealed: Some(b.clone()),
    }
}

fn reject(
    name: &str,
    rule: &'static str,
    error: Error,
    description: &str,
    key: &'static str,
    context: &[u8],
    placement: Placement,
) -> Vector {
    Vector {
        name: name.into(),
        rule: Some(rule),
        description: description.into(),
        key,
        context: context.to_vec(),
        policy: OpenPolicy::default(),
        placement,
        expected: Err(error),
        sealed: None,
    }
}

fn changed(bytes: &[u8], f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = bytes.to_vec();
    f(&mut b);
    b
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

fn ext(extension_type: u16, body: &[u8]) -> RawExtension {
    RawExtension {
        extension_type,
        body: body.to_vec(),
    }
}

fn trailer_ext(trailer_type: u16, len: u32) -> RawExtension {
    let mut body = trailer_type.to_be_bytes().to_vec();
    body.extend_from_slice(&len.to_be_bytes());
    ext(0x8002, &body)
}

const CONTEXT: &[u8] = b"tenant-7/invoice-42";
const PLAINTEXT: &[u8] = b"hello, post-quantum world";
const XW1: &str = "x-wing-1";
const XW2: &str = "x-wing-2";
const MK768: &str = "ml-kem-768-1";
const MK1024: &str = "ml-kem-1024-1";

#[allow(clippy::too_many_lines)]
fn vectors(keys: &[NamedKey]) -> Vec<Vector> {
    use Error::{Crypto, Malformed, NoRecipient, Policy, UnknownAlgorithm};
    let pk = |name| key(keys, name).public_key();
    let mut v = Vec::new();

    // -- Positive: every suite, attached and detached.
    let base = build(
        "default",
        &Opts::new(Suite::Default, pk(XW1), CONTEXT, PLAINTEXT),
    );
    v.push(positive(
        "default/attached",
        "Suite Default to an X-Wing key; the object annotated in SPEC.md",
        XW1,
        &base,
        false,
    ));
    v.push(positive(
        "default/detached",
        "The same object, header and payload stored apart",
        XW1,
        &base,
        true,
    ));
    for (suite, name, recipient) in [
        (Suite::DefaultXChaCha, "default-xchacha", XW1),
        (Suite::Cnsa2, "cnsa2", MK1024),
        (Suite::Embedded, "embedded", MK768),
    ] {
        let b = build(name, &Opts::new(suite, pk(recipient), CONTEXT, PLAINTEXT));
        let what = format!("Suite {suite} to its default recipient KEM");
        v.push(positive(
            &format!("{name}/attached"),
            &what,
            recipient,
            &b,
            false,
        ));
        v.push(positive(
            &format!("{name}/detached"),
            &what,
            recipient,
            &b,
            true,
        ));
    }
    let b = build("empty", &Opts::new(Suite::Default, pk(XW1), b"", b""));
    v.push(positive(
        "empty-plaintext-empty-context",
        "No plaintext (one final chunk of only a tag) and the empty context",
        XW1,
        &b,
        false,
    ));

    // -- Positive: the chunk-layout examples of SPEC.md (chunk_log2 = 10).
    let chunked = |len: usize| {
        let mut o = Opts::new(Suite::Default, pk(XW1), b"chunk examples", &pattern(len));
        o.chunk_log2 = 10;
        build(&format!("chunks {len}"), &o)
    };
    let mut chunk_objects = Vec::new();
    for len in [0, 100, 1024, 1025, 2048] {
        let b = chunked(len);
        v.push(positive(
            &format!("chunks-1024/plaintext-{len}"),
            &format!(
                "1 KiB chunks, {len}-byte plaintext: {} payload bytes",
                b.payload.len()
            ),
            XW1,
            &b,
            false,
        ));
        chunk_objects.push(b);
    }

    // -- Positive: agility and opener behaviour.
    let mut o = Opts::new(Suite::Default, pk(XW1), CONTEXT, PLAINTEXT);
    o.leading_stanzas.push(RawStanza {
        stanza_type: 0x0A0A,
        body: b"GREASE stanza: unknown type, skipped".to_vec(),
    });
    o.extensions = vec![ext(0x0001, &[0; 16]), ext(0x1A1A, b"GREASE extension")];
    let grease = build("grease", &o);
    v.push(positive(
        "grease",
        "An unknown stanza type (0x0A0A) before the HPKE stanza, padding, and an unknown \
         non-critical extension (0x1A1A): all skipped, all covered by header_mac",
        XW1,
        &grease,
        false,
    ));
    let mut o = Opts::new(Suite::Default, pk(XW2), CONTEXT, PLAINTEXT);
    o.recipients.push((pk(XW1), None));
    let two = build("two recipients", &o);
    v.push(positive(
        "two-recipients/first",
        "Two HPKE stanzas; opened with the key of the first",
        XW2,
        &two,
        false,
    ));
    v.push(positive(
        "two-recipients/second",
        "Two HPKE stanzas; opened with the key of the second",
        XW1,
        &two,
        false,
    ));
    let b = build(
        "mixed",
        &Opts::new(Suite::Default, pk(MK1024), CONTEXT, PLAINTEXT),
    );
    let b_mixed_attached = b.attached();
    v.push(positive(
        "mixed-kem",
        "Suite Default with an ML-KEM-1024 recipient: the stanza uses the key's KEM",
        MK1024,
        &b,
        false,
    ));
    let mut o = Opts::new(Suite::Default, pk(XW1), CONTEXT, PLAINTEXT);
    o.recipients
        .extend([(pk(MK768), None), (pk(MK1024), None), (pk(XW2), None)]);
    let four = build("four recipients", &o);
    v.push(positive(
        "four-recipients-mixed",
        "Suite Default to four recipients of three KEMs (X-Wing, ML-KEM-768, ML-KEM-1024, \
         X-Wing); opened with the key of the third",
        MK1024,
        &four,
        false,
    ));
    let mut o = Opts::new(Suite::Default, pk(XW1), CONTEXT, PLAINTEXT);
    o.recipients = vec![(pk(XW1), Some(|p| p.wrapped_dek[0] ^= 1)), (pk(XW1), None)];
    let b = build("decoy", &o);
    v.push(positive(
        "decoy-stanza-first",
        "Two stanzas name the key; the first does not unwrap, the second does",
        XW1,
        &b,
        false,
    ));
    let mut o = Opts::new(Suite::Default, pk(XW1), CONTEXT, PLAINTEXT);
    o.recipients.push((pk(XW1), None));
    o.decoy_dek_for = Some(0);
    let b = build("decoy dek", &o);
    v.push(positive(
        "decoy-dek-first",
        "Two stanzas name the key; the first wraps a different DEK, so it unwraps but \
         header_mac fails under its subkeys, and the opener moves on to the second (R22)",
        XW1,
        &b,
        false,
    ));

    // -- Must reject. `env` is the default object, attached.
    let env = base.attached();
    let hl = base.header.len();
    let mac_len = base.mac_len();
    let att = Placement::Attached;
    let built = |label: &str, f: &dyn Fn(&mut Opts<'_>)| {
        let mut o = Opts::new(Suite::Default, pk(XW1), CONTEXT, PLAINTEXT);
        f(&mut o);
        build(label, &o).attached()
    };

    v.push(reject(
        "r01-short",
        "R1",
        Malformed,
        "35 bytes: shorter than the preamble",
        XW1,
        CONTEXT,
        att(env[..35].to_vec()),
    ));
    v.push(reject(
        "r02-other-version",
        "R2",
        UnknownAlgorithm,
        "Magic PQE2: another version of this format",
        XW1,
        CONTEXT,
        att(changed(&env, |b| b[3] = b'2')),
    ));
    v.push(reject(
        "r02-not-pqe",
        "R2",
        Malformed,
        "Magic of zero bytes: not this format",
        XW1,
        CONTEXT,
        att(changed(&env, |b| b[..4].fill(0))),
    ));
    v.push(reject(
        "r03-reserved-flag",
        "R3",
        UnknownAlgorithm,
        "Flag bit 1 set (reserved); otherwise valid",
        XW1,
        CONTEXT,
        att(built("r03", &|o| o.flags = 0x02)),
    ));
    v.push(reject(
        "r04-chunk-log2-9",
        "R4",
        Malformed,
        "chunk_log2 = 9; otherwise valid",
        XW1,
        CONTEXT,
        att(built("r04a", &|o| o.chunk_log2 = 9)),
    ));
    v.push(reject(
        "r04-chunk-log2-21",
        "R4",
        Malformed,
        "chunk_log2 = 21; otherwise valid",
        XW1,
        CONTEXT,
        att(built("r04b", &|o| o.chunk_log2 = 21)),
    ));
    v.push(reject(
        "r05-unknown-profile",
        "R5",
        UnknownAlgorithm,
        "Profile 0x0A0A: not registered",
        XW1,
        CONTEXT,
        att(changed(&env, |b| b[4..6].copy_from_slice(&[0x0A, 0x0A]))),
    ));
    let set_header_len = |b: &mut Vec<u8>, len: usize| {
        b[32..36].copy_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
    };
    v.push(reject(
        "r06-header-len-small",
        "R6",
        Malformed,
        "header_len below the smallest possible header",
        XW1,
        CONTEXT,
        att(changed(&env, |b| set_header_len(b, 39 + mac_len))),
    ));
    v.push(reject(
        "r06-header-len-large",
        "R6",
        Malformed,
        "header_len above 1 MiB",
        XW1,
        CONTEXT,
        att(changed(&env, |b| set_header_len(b, (1 << 20) + 1))),
    ));
    v.push(reject(
        "r07-attached-truncated",
        "R7",
        Malformed,
        "Attached input shorter than header_len",
        XW1,
        CONTEXT,
        att(env[..hl - 1].to_vec()),
    ));
    v.push(reject(
        "r07-detached-extra-byte",
        "R7",
        Malformed,
        "Detached header one byte longer than header_len",
        XW1,
        CONTEXT,
        Placement::Detached {
            header: changed(&base.header, |b| b.push(0)),
            payload: base.payload.clone(),
        },
    ));
    v.push(reject(
        "r08-no-stanzas",
        "R8",
        Malformed,
        "stanza_count = 0; MAC valid",
        XW1,
        CONTEXT,
        att(built("r08", &|o| o.recipients.clear())),
    ));
    v.push(reject(
        "r09-stanza-overrun",
        "R9",
        Malformed,
        "Stanza length 0xFFFFFFFF",
        XW1,
        CONTEXT,
        att(changed(&env, |b| b[40..44].fill(0xFF))),
    ));
    v.push(reject(
        "r09-extension-overrun",
        "R9",
        Malformed,
        "ext_count = 1 with no extension bytes before the MAC",
        XW1,
        CONTEXT,
        att(changed(&env, |b| {
            b[hl - mac_len - 2..hl - mac_len].copy_from_slice(&[0, 1]);
        })),
    ));
    v.push(reject(
        "r10-hpke-body-trailing-byte",
        "R10",
        Malformed,
        "HPKE stanza body one byte longer than its fields; MAC valid",
        XW1,
        CONTEXT,
        att(built("r10", &|o| {
            o.recipients = vec![(o.recipients[0].0, Some(|p| p.trailing.push(0)))];
        })),
    ));
    v.push(reject(
        "r11-too-many-extensions",
        "R11",
        Malformed,
        "65 extensions; MAC valid",
        XW1,
        CONTEXT,
        att(built("r11", &|o| {
            o.extensions = (0x0100..=0x0140).map(|t| ext(t, b"")).collect();
        })),
    ));
    v.push(reject(
        "r12-extension-order",
        "R12",
        Malformed,
        "Extensions 0x1A1A then 0x0001; MAC valid",
        XW1,
        CONTEXT,
        att(built("r12a", &|o| {
            o.extensions = vec![ext(0x1A1A, b""), ext(0x0001, b"")];
        })),
    ));
    v.push(reject(
        "r12-duplicate-extension",
        "R12",
        Malformed,
        "Padding twice; MAC valid",
        XW1,
        CONTEXT,
        att(built("r12b", &|o| {
            o.extensions = vec![ext(0x0001, b""), ext(0x0001, b"")];
        })),
    ));
    v.push(reject(
        "r13-unknown-critical-extension",
        "R13",
        UnknownAlgorithm,
        "Extension 0x8A8A: unknown and critical; MAC valid",
        XW1,
        CONTEXT,
        att(built("r13", &|o| o.extensions = vec![ext(0x8A8A, b"")])),
    ));
    v.push(reject(
        "r14-padding-not-zero",
        "R14",
        Malformed,
        "Padding with a non-zero byte; MAC valid",
        XW1,
        CONTEXT,
        att(built("r14a", &|o| {
            o.extensions = vec![ext(0x0001, &[0, 0, 1, 0])];
        })),
    ));
    v.push(reject(
        "r14-trailer-body",
        "R14",
        Malformed,
        "TRAILER flag with a 5-byte trailer extension body; MAC valid",
        XW1,
        CONTEXT,
        att(built("r14b", &|o| {
            o.flags = FLAG_TRAILER;
            o.extensions = vec![ext(0x8002, &[0, 1, 0, 0, 64])];
        })),
    ));
    let mut leftover = base.header.clone();
    leftover.insert(hl - mac_len, 0);
    set_header_len(&mut leftover, hl + 1);
    base.remac(&mut leftover);
    leftover.extend_from_slice(&base.payload);
    v.push(reject(
        "r15-leftover-byte",
        "R15",
        Malformed,
        "One byte between the extensions and the MAC; MAC valid",
        XW1,
        CONTEXT,
        att(leftover),
    ));
    v.push(reject(
        "r16-flag-without-extension",
        "R16",
        Malformed,
        "TRAILER flag without a trailer extension; MAC valid",
        XW1,
        CONTEXT,
        att(built("r16a", &|o| o.flags = FLAG_TRAILER)),
    ));
    v.push(reject(
        "r16-extension-without-flag",
        "R16",
        Malformed,
        "Trailer extension without the TRAILER flag; MAC valid",
        XW1,
        CONTEXT,
        att(built("r16b", &|o| o.extensions = vec![trailer_ext(1, 64)])),
    ));
    // Two failures in one header: the parser checks each item as it reads it, in one pass,
    // and the first failure wins (SPEC.md › Opening).
    v.push(reject(
        "r13-before-later-r12",
        "R13",
        UnknownAlgorithm,
        "An unknown critical extension (0x8A8A), then one out of order (0x0001): the first \
         item read fails first",
        XW1,
        CONTEXT,
        att(built("r13-r12", &|o| {
            o.extensions = vec![ext(0x8A8A, b""), ext(0x0001, &[0; 4])];
        })),
    ));
    v.push(reject(
        "r14-before-later-r13",
        "R14",
        Malformed,
        "Padding with a non-zero byte, then an unknown critical extension (0x8A8A): the \
         first item read fails first",
        XW1,
        CONTEXT,
        att(built("r14-r13", &|o| {
            o.extensions = vec![ext(0x0001, &[0, 1]), ext(0x8A8A, b"")];
        })),
    ));
    v.push(reject(
        "r17-trailer",
        "R17",
        UnknownAlgorithm,
        "A well-formed 64-byte trailer of type 1: v0 registers no trailer type; MAC valid",
        XW1,
        CONTEXT,
        att(built("r17", &|o| {
            o.flags = FLAG_TRAILER;
            o.extensions = vec![trailer_ext(1, 64)];
            o.trailer = vec![0; 64];
        })),
    ));
    let mut r = reject(
        "r18-profile-status",
        "R18",
        Policy,
        "Profile xchacha20-sha256 is Experimental; the policy wants Recommended",
        XW1,
        CONTEXT,
        att(build(
            "r18",
            &Opts::new(Suite::DefaultXChaCha, pk(XW1), CONTEXT, PLAINTEXT),
        )
        .attached()),
    );
    r.policy = OpenPolicy::default().with_minimum_status(Status::Recommended);
    v.push(r);
    let mut r = reject(
        "r18-required-suite",
        "R18",
        Policy,
        "A Default object (profile aes256gcm-sha256); the policy requires suite Cnsa2",
        MK1024,
        CONTEXT,
        att(b_mixed_attached),
    );
    r.policy = OpenPolicy::default().with_required_suite(Suite::Cnsa2);
    v.push(r);
    v.push(reject(
        "r19-no-recipient",
        "R19",
        NoRecipient,
        "Opened with another X-Wing key",
        XW2,
        CONTEXT,
        att(env.clone()),
    ));
    let with_tamper = |label: &str, t: Tamper| {
        built(label, &|o| {
            o.recipients = vec![(o.recipients[0].0, Some(t))];
        })
    };
    v.push(reject(
        "r20-enc-length",
        "R20",
        Malformed,
        "enc one byte short of the KEM ciphertext length; MAC valid",
        XW1,
        CONTEXT,
        att(with_tamper("r20a", |p| {
            p.enc.pop();
        })),
    ));
    v.push(reject(
        "r20-wrapped-length",
        "R20",
        Malformed,
        "wrapped_dek one byte short; MAC valid",
        XW1,
        CONTEXT,
        att(with_tamper("r20b", |p| {
            p.wrapped_dek.pop();
        })),
    ));
    v.push(reject(
        "r20-unknown-kdf",
        "R20",
        UnknownAlgorithm,
        "Stanza KDF 0x0A0A: not registered; MAC valid",
        XW1,
        CONTEXT,
        att(with_tamper("r20c", |p| {
            p.metadata[2..4].copy_from_slice(&[0x0A, 0x0A]);
        })),
    ));
    v.push(reject(
        "r20-aead-without-hpke-id",
        "R20",
        UnknownAlgorithm,
        "Stanza AEAD XChaCha20-Poly1305: no HPKE codepoint; MAC valid",
        XW1,
        CONTEXT,
        att(with_tamper("r20d", |p| {
            p.metadata[4..6].copy_from_slice(&AeadId::XCHACHA20_POLY1305.to_u16().to_be_bytes());
        })),
    ));
    let mut r = reject(
        "r20-kem-status",
        "R20",
        Policy,
        "X-Wing is Experimental; the policy wants Recommended (the profile passes R18)",
        XW1,
        CONTEXT,
        att(env.clone()),
    );
    r.policy = OpenPolicy::default().with_minimum_status(Status::Recommended);
    v.push(r);
    let mut r = reject(
        "r20-required-suite",
        "R20",
        Policy,
        "The Cnsa2 profile with an X-Wing stanza (which seal refuses to write); the policy \
         requires suite Cnsa2, whose only recipient KEM is ML-KEM-1024",
        XW1,
        CONTEXT,
        att(build(
            "r20 suite",
            &Opts::new(Suite::Cnsa2, pk(XW1), CONTEXT, PLAINTEXT),
        )
        .attached()),
    );
    r.policy = OpenPolicy::default().with_required_suite(Suite::Cnsa2);
    v.push(r);
    let mut r = reject(
        "r21-unwrap-budget",
        "R21",
        Policy,
        "Two stanzas name the key; the policy allows one unwrap",
        XW1,
        CONTEXT,
        att(built("r21", &|o| {
            o.recipients.push((o.recipients[0].0, None));
        })),
    );
    r.policy = OpenPolicy::default().with_max_unwrap_attempts(1);
    v.push(r);
    let mut r = reject(
        "r21-before-r20",
        "R21",
        Policy,
        "Two stanzas name the key and the first has a short enc (R20); the budget of one \
         is checked over all candidates first",
        XW1,
        CONTEXT,
        att(built("r21-r20", &|o| {
            let k = o.recipients[0].0;
            o.recipients = vec![
                (
                    k,
                    Some(|p| {
                        p.enc.pop();
                    }),
                ),
                (k, None),
            ];
        })),
    );
    r.policy = OpenPolicy::default().with_max_unwrap_attempts(1);
    v.push(r);
    v.push(reject(
        "r22-wrong-context",
        "R22",
        Crypto,
        "Opened with another context",
        XW1,
        b"tenant-7/invoice-43",
        att(env.clone()),
    ));
    v.push(reject(
        "r22-header-mac",
        "R22",
        Crypto,
        "Last bit of header_mac flipped",
        XW1,
        CONTEXT,
        att(changed(&env, |b| b[hl - 1] ^= 1)),
    ));
    v.push(reject(
        "r22-payload-nonce",
        "R22",
        Crypto,
        "A payload_nonce bit flipped",
        XW1,
        CONTEXT,
        att(changed(&env, |b| b[8] ^= 1)),
    ));
    v.push(reject(
        "r22-wrapped-dek",
        "R22",
        Crypto,
        "A wrapped_dek bit flipped; MAC computed over the changed header",
        XW1,
        CONTEXT,
        att(with_tamper("r22", |p| p.wrapped_dek[0] ^= 1)),
    ));
    let g = grease.attached();
    v.push(reject(
        "r22-grease-stanza-body",
        "R22",
        Crypto,
        "A bit flipped in the body of the unknown stanza of the grease vector",
        XW1,
        CONTEXT,
        att(changed(&g, |b| b[44] ^= 1)),
    ));
    v.push(reject(
        "r23-payload-short",
        "R23",
        Crypto,
        "Payload of 15 bytes: shorter than a tag",
        XW1,
        CONTEXT,
        att(env[..hl + 15].to_vec()),
    ));
    v.push(reject(
        "r23-empty-chunk-after-full",
        "R23",
        Crypto,
        "16 bytes after a full final chunk (a final chunk is empty only in an empty payload)",
        XW1,
        b"chunk examples",
        att(changed(&chunk_objects[2].attached(), |b| {
            b.extend_from_slice(&[0; 16]);
        })),
    ));
    v.push(reject(
        "r24-payload-bit",
        "R24",
        Crypto,
        "A payload bit flipped",
        XW1,
        CONTEXT,
        att(changed(&env, |b| b[hl] ^= 1)),
    ));
    v.push(reject(
        "r24-trailing-byte",
        "R24",
        Crypto,
        "One byte appended to the payload",
        XW1,
        CONTEXT,
        att(changed(&env, |b| b.push(0))),
    ));
    let two_chunks = &chunk_objects[4];
    v.push(reject(
        "r24-last-chunk-dropped",
        "R24",
        Crypto,
        "Final chunk of the 2048-byte example removed (truncation at a chunk boundary)",
        XW1,
        b"chunk examples",
        att(changed(&two_chunks.attached(), |b| {
            b.truncate(b.len() - 1040);
        })),
    ));
    let mut o = Opts::new(Suite::Default, pk(XW1), b"chunk examples", &pattern(3000));
    o.chunk_log2 = 10;
    let three = build("three chunks", &o);
    let mut swapped = three.payload.clone();
    swapped[..2080].rotate_left(1040);
    v.push(reject(
        "r24-chunks-swapped",
        "R24",
        Crypto,
        "Chunks 0 and 1 of a three-chunk object swapped",
        XW1,
        b"chunk examples",
        Placement::Detached {
            header: three.header,
            payload: swapped,
        },
    ));
    let other = build(
        "other object",
        &Opts::new(Suite::Default, pk(XW1), CONTEXT, PLAINTEXT),
    );
    v.push(reject(
        "r24-payload-of-other-object",
        "R24",
        Crypto,
        "The header of one object with the payload of another, same key and context",
        XW1,
        CONTEXT,
        Placement::Detached {
            header: base.header.clone(),
            payload: other.payload,
        },
    ));
    v
}

// ---- Key records and armor ------------------------------------------------------------

/// The lines of an armored text, without their LFs.
fn lines(text: &str) -> J {
    J::A(text.lines().map(s).collect())
}

struct KeyReject {
    name: &'static str,
    rule: &'static str,
    expected: Error,
    description: &'static str,
    secret: bool,
    armored: bool,
    input: Vec<u8>,
}

/// Must-reject key records and armored texts (SPEC.md › Key records, rules K1–K4 and
/// A2–A4; A1, the length limit, would need a 4 MiB vector and is a unit test). Every one is
/// checked as it is generated.
#[allow(clippy::too_many_lines)]
fn key_record_rejects(keys: &[NamedKey]) -> Vec<KeyReject> {
    use Error::{InvalidPublicKey, Malformed, UnknownAlgorithm};
    let mk = key(keys, MK768);
    let xw = key(keys, XW1);
    let public = mk.public_key().to_record();
    let secret = mk.to_record().unwrap().expose_secret().to_vec();
    let xw_secret = xw.to_record().unwrap().expose_secret().to_vec();
    let armor = mk.public_key().to_armor();
    let r = |name, rule, expected, description, secret, input: Vec<u8>| KeyReject {
        name,
        rule,
        expected,
        description,
        secret,
        armored: false,
        input,
    };
    let a = |name, rule, description, input: String| KeyReject {
        name,
        rule,
        expected: Malformed,
        description,
        secret: false,
        armored: true,
        input: input.into_bytes(),
    };
    let reencoded =
        |record: &[u8]| crate::armor::encode(crate::armor::Label::PublicKey, record).unwrap();
    let first_line_end = armor.find('\n').unwrap() + 1;
    let out = vec![
        r(
            "k1-short",
            "K1",
            Malformed,
            "Five bytes: shorter than magic and KEM ID",
            false,
            public[..5].to_vec(),
        ),
        r(
            "k1-other-kind",
            "K1",
            Malformed,
            "A secret key record read as a public key",
            false,
            secret.clone(),
        ),
        r(
            "k1-other-version",
            "K1",
            UnknownAlgorithm,
            "Magic PQP2: another version of the record",
            false,
            changed(&public, |b| b[3] = b'2'),
        ),
        r(
            "k2-unknown-kem",
            "K2",
            UnknownAlgorithm,
            "KEM 0x0A0A: not registered",
            false,
            changed(&public, |b| b[4..6].copy_from_slice(&[0x0A, 0x0A])),
        ),
        r(
            "k2-unknown-encoding",
            "K2",
            UnknownAlgorithm,
            "Secret key encoding 0x09: not defined",
            true,
            changed(&secret, |b| b[6] = 0x09),
        ),
        r(
            "k2-no-expanded-x-wing",
            "K2",
            UnknownAlgorithm,
            "X-Wing defines no expanded encoding",
            true,
            changed(&xw_secret, |b| b[6] = 0x02),
        ),
        r(
            "k3-long-public",
            "K3",
            Malformed,
            "One byte more than an ML-KEM-768 public key",
            false,
            changed(&public, |b| b.push(0)),
        ),
        r(
            "k3-short-secret",
            "K3",
            Malformed,
            "One byte less than an ML-KEM-768 seed",
            true,
            secret[..secret.len() - 1].to_vec(),
        ),
        r(
            "k4-invalid-public-key",
            "K4",
            InvalidPublicKey,
            "A coefficient of 0xFFF fails the FIPS 203 modulus check",
            false,
            changed(&public, |b| {
                b[6] = 0xFF;
                b[7] |= 0x0F;
            }),
        ),
        a(
            "a2-other-label",
            "A2",
            "A secret key's BEGIN and END lines",
            armor.replace("PUBLIC", "SECRET"),
        ),
        a(
            "a2-crlf",
            "A2",
            "CRLF line endings",
            armor.replace('\n', "\r\n"),
        ),
        a(
            "a2-leading-text",
            "A2",
            "A comment line before BEGIN",
            format!("comment\n{armor}"),
        ),
        a(
            "a2-trailing-text",
            "A2",
            "An empty line after END",
            format!("{armor}\n"),
        ),
        a(
            "a2-no-final-lf",
            "A2",
            "No LF after END",
            armor.trim_end_matches('\n').into(),
        ),
        a(
            "a2-header-line",
            "A2",
            "An RFC 1421-style header after BEGIN",
            format!(
                "{}Version: 1\n\n{}",
                &armor[..first_line_end],
                &armor[first_line_end..]
            ),
        ),
        a(
            "a3-short-line",
            "A3",
            "A 60-character line before the last",
            {
                let body: String = armor
                    .lines()
                    .skip(1)
                    .take_while(|l| !l.starts_with('-'))
                    .collect();
                let mut text = String::from(&armor[..first_line_end]);
                for line in body.as_bytes().chunks(60) {
                    text.push_str(core::str::from_utf8(line).unwrap());
                    text.push('\n');
                }
                text.push_str("-----END AFTERQ PUBLIC KEY-----\n");
                text
            },
        ),
        a(
            "a3-no-data",
            "A3",
            "BEGIN followed by END",
            format!(
                "{}-----END AFTERQ PUBLIC KEY-----\n",
                &armor[..first_line_end]
            ),
        ),
        a(
            "a4-url-safe",
            "A4",
            "The URL-safe alphabet (- and _)",
            reencoded(&[0xFB, 0xFF, 0xBF]).replace("+/+/", "-_-_"),
        ),
        a(
            "a4-nonzero-pad-bits",
            "A4",
            "Zg== decodes to f, but Zh== sets unused bits",
            reencoded(b"f").replace("Zg==", "Zh=="),
        ),
        a(
            "a4-missing-padding",
            "A4",
            "Zg without padding",
            reencoded(b"f").replace("Zg==", "Zg"),
        ),
    ];
    for k in &out {
        let got = match (k.secret, k.armored) {
            (false, false) => PublicKey::from_record(&k.input).map(drop),
            (true, false) => SecretKey::from_record(&k.input).map(drop),
            (false, true) => PublicKey::from_armor(&k.input).map(drop),
            (true, true) => SecretKey::from_armor(&k.input).map(drop),
        };
        assert_eq!(got, Err(k.expected), "key reject {}", k.name);
    }
    out
}

// ---- Checking --------------------------------------------------------------------------

fn open_vector(keys: &[NamedKey], v: &Vector) -> core::result::Result<Vec<u8>, Error> {
    let backend = crate::backend();
    let k = key(keys, v.key);
    match &v.placement {
        Placement::Attached(env) => {
            envelope::open_attached_with(backend, k, &v.context, &v.policy, env)
        }
        Placement::Detached { header, payload } => {
            envelope::open_detached_with(backend, k, &v.context, &v.policy, header, payload)
        }
    }
}

// ---- Output ----------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

/// A JSON value, written with fixed key order and layout so output is byte-stable.
enum J {
    B(bool),
    S(String),
    N(u64),
    A(Vec<J>),
    O(Vec<(&'static str, J)>),
}

fn s(v: impl Into<String>) -> J {
    J::S(v.into())
}

fn h(bytes: &[u8]) -> J {
    J::S(hex(bytes))
}

fn n(v: usize) -> J {
    J::N(u64::try_from(v).unwrap())
}

impl J {
    fn render(&self, indent: usize, out: &mut String) {
        let pad = |out: &mut String, n: usize| out.extend(core::iter::repeat_n(' ', n));
        match self {
            J::S(v) => {
                out.push('"');
                for c in v.chars() {
                    assert!(
                        c == ' ' || c.is_ascii_graphic(),
                        "non-ASCII text in a vector"
                    );
                    if c == '"' || c == '\\' {
                        out.push('\\');
                    }
                    out.push(c);
                }
                out.push('"');
            }
            J::N(v) => write!(out, "{v}").unwrap(),
            J::B(v) => write!(out, "{v}").unwrap(),
            J::A(items) if items.is_empty() => out.push_str("[]"),
            J::A(items) => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    pad(out, indent + 2);
                    item.render(indent + 2, out);
                    out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
                }
                pad(out, indent);
                out.push(']');
            }
            J::O(fields) => {
                out.push_str("{\n");
                for (i, (k, val)) in fields.iter().enumerate() {
                    pad(out, indent + 2);
                    write!(out, "\"{k}\": ").unwrap();
                    val.render(indent + 2, out);
                    out.push_str(if i + 1 < fields.len() { ",\n" } else { "\n" });
                }
                pad(out, indent);
                out.push('}');
            }
        }
    }
}

fn kem_hex(kem: KemId) -> String {
    format!("0x{:04X}", kem.to_u16())
}

fn vectors_json(keys: &[NamedKey], vectors: &[Vector]) -> String {
    let keys_json = keys
        .iter()
        .map(|k| {
            J::O(vec![
                ("name", s(k.name)),
                ("kem", s(kem_hex(k.key.kem()))),
                ("kem_name", s(k.key.kem().info().unwrap().name)),
                ("seed", h(&k.seed)),
                ("public_key", h(k.key.public_key().as_bytes())),
                ("fingerprint", h(k.key.fingerprint().as_bytes())),
                ("key_id", h(k.key.key_id())),
                ("public_key_armor", lines(&k.key.public_key().to_armor())),
                (
                    "secret_key_armor",
                    lines(core::str::from_utf8(k.key.to_armor().unwrap().expose_secret()).unwrap()),
                ),
            ])
        })
        .collect();
    let key_rejects = key_record_rejects(keys)
        .into_iter()
        .map(|r| {
            J::O(vec![
                ("name", s(r.name)),
                ("rule", s(r.rule)),
                ("expected", s(format!("{:?}", r.expected))),
                ("description", s(r.description)),
                ("kind", s(if r.secret { "secret" } else { "public" })),
                ("form", s(if r.armored { "armor" } else { "record" })),
                ("input", h(&r.input)),
            ])
        })
        .collect();
    let vectors_json = vectors
        .iter()
        .map(|v| {
            let mut f = vec![
                ("name", s(v.name.clone())),
                (
                    "kind",
                    s(if v.expected.is_ok() { "open" } else { "reject" }),
                ),
            ];
            if let Some(rule) = v.rule {
                f.push(("rule", s(rule)));
            }
            f.push((
                "expected",
                s(match &v.expected {
                    Ok(_) => String::from("ok"),
                    Err(e) => format!("{e:?}"),
                }),
            ));
            f.push(("description", s(v.description.clone())));
            f.push(("key", s(v.key)));
            f.push(("context", h(&v.context)));
            let mut policy = vec![
                ("minimum_status", s(v.policy.minimum_status.name())),
                ("max_unwrap_attempts", n(v.policy.max_unwrap_attempts)),
            ];
            if let Some(suite) = v.policy.required_suite {
                policy.push(("required_suite", s(suite.name())));
            }
            f.push(("policy", J::O(policy)));
            match &v.placement {
                Placement::Attached(env) => {
                    f.push(("placement", s("attached")));
                    f.push(("envelope", h(env)));
                }
                Placement::Detached { header, payload } => {
                    f.push(("placement", s("detached")));
                    f.push(("header", h(header)));
                    f.push(("payload", h(payload)));
                }
            }
            if let Ok(plaintext) = &v.expected {
                f.push(("plaintext", h(plaintext)));
            }
            if let Some(b) = &v.sealed {
                f.push(("seal", seal_json(b)));
            }
            J::O(f)
        })
        .collect();
    let doc = J::O(vec![
        ("format", s("PQE1")),
        ("spec", s("docs/SPEC.md")),
        ("status", s("provisional")),
        (
            "status_note",
            s(
                "Released and frozen since 0.1.0 (ROADMAP D2.5): entries may be added, never \
               changed or removed. PQE1's cryptographic assurance is provisional until the \
               external expert review closes (ROADMAP G1b); if that review calls for a \
               change, it is made in a new format, PQE2, and these vectors stay as they are.",
            ),
        ),
        (
            "source",
            s(
                "Generated by crates/afterq/src/golden.rs in this repository \
               (cargo xtask vectors). The git history of this file records when.",
            ),
        ),
        (
            "fields",
            s(
                "expected is ok or the afterq::Error variant the opener returns; rule cites \
               SPEC.md > Must-reject rules. key names an entry of keys (import it from \
               seed). context, envelope, header, payload, plaintext and seal values are \
               hex. seal records the random inputs (dek, payload_nonce, encapsulation \
               randomness) and intermediates, so sealing can be reproduced byte for byte; \
               its encapsulations are in the order of the HPKE stanzas, \
               stanza_tampered marks a stanza changed on purpose after wrapping, and \
               decoy_dek, where present, is the different DEK a stanza wraps on purpose. \
               Each key's public_key_armor and secret_key_armor list the lines of its \
               armored key record (SPEC.md > Key records), each line ending in LF. \
               key_rejects are key records (form record) and armored texts (form armor) \
               that must be rejected with the named error; input is hex.",
            ),
        ),
        ("keys", J::A(keys_json)),
        ("key_rejects", J::A(key_rejects)),
        ("vectors", J::A(vectors_json)),
    ]);
    let mut out = String::new();
    doc.render(0, &mut out);
    out.push('\n');
    out
}

fn seal_json(b: &Built) -> J {
    let spec = b.suite.spec();
    J::O(vec![
        ("suite", s(spec.name)),
        ("suite_id", n(usize::from(spec.id))),
        ("chunk_log2", n(usize::from(b.chunk_log2))),
        ("dek", h(&b.dek)),
        ("payload_nonce", h(&b.payload_nonce)),
        (
            "encapsulations",
            J::A(
                b.encapsulations
                    .iter()
                    .map(|e| {
                        J::O(
                            vec![
                                ("key_id", h(&e.key_id)),
                                ("randomness", h(&e.randomness)),
                                ("shared_secret", h(&e.shared_secret)),
                                ("stanza_tampered", J::B(e.stanza_tampered)),
                            ]
                            .into_iter()
                            .chain(e.decoy_dek.as_deref().map(|d| ("decoy_dek", h(d))))
                            .collect(),
                        )
                    })
                    .collect(),
            ),
        ),
        ("prk", h(&b.prk)),
        ("payload_key", h(&b.payload_key)),
        ("nonce_prefix", h(&b.nonce_prefix)),
        ("mac_key", h(&b.mac_key)),
    ])
}

/// Hexdump lines: offset, up to 16 bytes, label. Fields over 64 bytes show 16.
struct Dump {
    out: String,
    offset: usize,
}

impl Dump {
    fn field(&mut self, bytes: &[u8], label: &str) {
        let long = bytes.len() > 64;
        let shown = if long { &bytes[..16] } else { bytes };
        for (i, line) in shown.chunks(16).enumerate() {
            let cells: Vec<String> = line.iter().map(|b| format!("{b:02x}")).collect();
            let text = format!(
                "{:06x}  {:<47}  {}",
                self.offset + i * 16,
                cells.join(" "),
                if i == 0 { label } else { "" }
            );
            self.out.push_str(text.trim_end());
            self.out.push('\n');
        }
        if long {
            writeln!(self.out, "        ... {} more bytes", bytes.len() - 16).unwrap();
        }
        self.offset += bytes.len();
    }

    fn u16_at(bytes: &[u8]) -> u16 {
        u16::from_be_bytes([bytes[0], bytes[1]])
    }
}

fn values(out: &mut String, rows: &[(&str, &[u8])]) {
    for (name, bytes) in rows {
        let hexed = hex(bytes);
        let mut lines = hexed.as_bytes().chunks(64);
        let first = core::str::from_utf8(lines.next().unwrap_or_default()).unwrap();
        writeln!(out, "{name:<26}{first}").unwrap();
        for line in lines {
            writeln!(out, "{:<26}{}", "", core::str::from_utf8(line).unwrap()).unwrap();
        }
    }
}

fn spec_block(keys: &[NamedKey], b: &Built) -> String {
    let backend = crate::backend();
    let header = Header::parse_detached(&b.header).unwrap();
    let profile = b.profile();
    let mut d = Dump {
        out: String::new(),
        offset: 0,
    };
    let hb = &b.header;
    d.field(&hb[0..4], "magic \"PQE1\"");
    d.field(
        &hb[4..6],
        &format!("profile 0x{:04X} {}", profile.id.to_u16(), profile.name),
    );
    d.field(
        &hb[6..7],
        &format!("chunk_log2 {} ({}-byte chunks)", hb[6], 1u32 << hb[6]),
    );
    d.field(&hb[7..8], "flags");
    d.field(&hb[8..32], "payload_nonce");
    d.field(&hb[32..36], &format!("header_len = {}", hb.len()));
    d.field(
        &hb[36..38],
        &format!("stanza_count = {}", header.stanzas().len()),
    );
    for stanza in header.stanzas() {
        let at = d.offset;
        let st = Dump::u16_at(&hb[at..]);
        d.field(&hb[at..at + 2], &format!("stanza_type 0x{st:04X}"));
        d.field(
            &hb[at + 2..at + 6],
            &format!("stanza_len = {}", stanza.body.len()),
        );
        if let Some(p) = stanza.hpke {
            let kem = p.kem.info().unwrap().name;
            let kdf = p.kdf.info().unwrap().name;
            let aead = p.aead.info().unwrap().name;
            let at = d.offset;
            d.field(&hb[at..at + 2], &format!("  kem {kem}"));
            d.field(&hb[at + 2..at + 4], &format!("  kdf {kdf}"));
            d.field(&hb[at + 4..at + 6], &format!("  aead {aead}"));
            d.field(&hb[at + 6..at + 22], "  key_id");
            d.field(
                &hb[at + 22..at + 24],
                &format!("  enc_len = {}", p.enc.len()),
            );
            d.field(p.enc, "  enc (KEM ciphertext)");
            let at = d.offset;
            d.field(
                &hb[at..at + 2],
                &format!("  wrapped_len = {}", p.wrapped_dek.len()),
            );
            d.field(p.wrapped_dek, "  wrapped_dek (DEK + HPKE tag)");
        } else {
            d.field(stanza.body, "  body");
        }
    }
    let at = d.offset;
    d.field(
        &hb[at..at + 2],
        &format!("ext_count = {}", header.extensions().len()),
    );
    for e in header.extensions() {
        let at = d.offset;
        d.field(
            &hb[at..at + 2],
            &format!("extension_type 0x{:04X}", e.extension_type.to_u16()),
        );
        d.field(
            &hb[at + 2..at + 6],
            &format!("extension_len = {}", e.body.len()),
        );
        d.field(e.body, "  body");
    }
    d.field(
        header.mac(),
        &format!("header_mac ({})", profile.mac.info().unwrap().name),
    );
    let tag_len = profile.aead.info().unwrap().tag_len;
    assert!(
        b.payload.len() <= (1 << b.chunk_log2) + tag_len,
        "one chunk"
    );
    let (ct, tag) = b.payload.split_at(b.payload.len() - tag_len);
    d.field(ct, "chunk 0 (final): ciphertext");
    d.field(tag, "chunk 0 (final): tag");

    // Inputs and intermediates.
    let fixed = header.fixed_bytes();
    let info = |label: &[u8]| {
        let mut out = vec![u8::try_from(label.len()).unwrap()];
        out.extend_from_slice(label);
        out.extend_from_slice(fixed);
        out.extend_from_slice(&u16::try_from(b.context.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&b.context);
        out
    };
    let stanza = header.stanzas()[0].hpke.unwrap();
    let wrap_info = schedule::dek_wrap_info(fixed);
    let e = &b.encapsulations[0];
    let suite = hpke::Suite {
        kem: stanza.kem,
        kdf: stanza.kdf,
        aead: stanza.aead,
    };
    // The derivation step only: the AEAD key and base nonce are read before any context
    // exists, and dropped (zeroized) with `ks`.
    let ks = hpke::derive_key_schedule(
        backend,
        hpke::kem_hpke_id(suite.kem).unwrap(),
        suite.kdf,
        suite.aead,
        &e.shared_secret,
        &wrap_info,
    )
    .unwrap();
    let mut nonce0 = b.nonce_prefix.clone();
    nonce0.extend_from_slice(&[0, 0, 0, 0, 1]);
    let recipient = keys.iter().find(|k| k.key.key_id() == &e.key_id).unwrap();
    let mut v = String::new();
    values(
        &mut v,
        &[
            ("context", &b.context),
            ("dek", &b.dek),
            ("payload_nonce", &b.payload_nonce),
            ("prk", &b.prk),
            ("info(payload key)", &info(schedule::LABEL_PAYLOAD_KEY)),
            ("payload_key", &b.payload_key),
            ("info(nonce prefix)", &info(schedule::LABEL_NONCE_PREFIX)),
            ("nonce_prefix", &b.nonce_prefix),
            (
                "info(header mac key)",
                &info(schedule::LABEL_HEADER_MAC_KEY),
            ),
            ("mac_key", &b.mac_key),
            ("chunk 0 nonce", &nonce0),
            ("hpke info", &wrap_info),
            ("hpke aad", stanza.metadata),
            ("encapsulation randomness", &e.randomness),
            ("shared_secret", &e.shared_secret),
            ("hpke key", ks.key.expose_secret()),
            ("hpke base_nonce", ks.base_nonce.expose_secret()),
        ],
    );

    let mut out = String::new();
    writeln!(
        out,
        "The `default/attached` vector of `{VECTORS_PATH}`: suite `{}`, recipient `{}` \
         (an {} key, imported from its seed in the same file), context \
         `{}`, plaintext `{}` ({} bytes). Fields over 64 bytes are cut after 16 bytes; the \
         JSON file has every byte. This block is generated by `cargo xtask vectors` and \
         checked by `cargo test`: don't edit it by hand.\n",
        b.suite,
        recipient.name,
        recipient.key.kem().info().unwrap().name,
        core::str::from_utf8(&b.context).unwrap(),
        core::str::from_utf8(&b.plaintext).unwrap(),
        b.plaintext.len(),
    )
    .unwrap();
    writeln!(out, "```text\n{}```\n", d.out).unwrap();
    writeln!(
        out,
        "Its inputs and intermediate values (§ Transcript defines each), in hex:\n"
    )
    .unwrap();
    write!(out, "```text\n{v}```\n").unwrap();
    out
}

struct Generated {
    vectors_json: String,
    spec_block: String,
}

fn generate() -> Generated {
    let keys = keys();
    let vectors = vectors(&keys);
    let mut names = std::collections::BTreeSet::new();
    for v in &vectors {
        assert!(
            names.insert(v.name.clone()),
            "duplicate vector name {}",
            v.name
        );
        let got = open_vector(&keys, v);
        assert_eq!(
            got, v.expected,
            "vector {} does not behave as declared",
            v.name
        );
    }
    let base = vectors[0].sealed.as_ref().unwrap();
    Generated {
        vectors_json: vectors_json(&keys, &vectors),
        spec_block: spec_block(&keys, base),
    }
}

// ---- Files -------------------------------------------------------------------------------

fn repo_path(relative: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

/// Whether this crate is being built inside the AfterQ repository, where `docs/SPEC.md`
/// and `tests/vectors/` exist. False for the published package unpacked on its own (for
/// example by a distribution packager running `cargo test`), which ships neither.
fn in_repository() -> bool {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).canonicalize();
    let in_repo = repo_path("crates/afterq").canonicalize();
    matches!((here, in_repo), (Ok(a), Ok(b)) if a == b)
}

/// The text between the markers of the generated SPEC.md block, and its byte range.
fn find_block(spec: &str) -> (usize, usize) {
    let begin = spec
        .find(BLOCK_BEGIN)
        .unwrap_or_else(|| panic!("{SPEC_PATH} has no line {BLOCK_BEGIN}"))
        + BLOCK_BEGIN.len();
    let end = spec[begin..]
        .find(BLOCK_END)
        .unwrap_or_else(|| panic!("{SPEC_PATH} has no line {BLOCK_END}"))
        + begin;
    (begin, end)
}

fn block_text(inner: &str) -> String {
    format!("\n{inner}\n")
}

#[test]
fn golden_files_are_current() {
    if !in_repository() {
        eprintln!("not in the AfterQ repository: {SPEC_PATH} and {VECTORS_PATH} not compared");
        return;
    }
    let spec = std::fs::read_to_string(repo_path(SPEC_PATH))
        .expect("read docs/SPEC.md")
        .replace("\r\n", "\n");
    let (begin, end) = find_block(&spec);
    let block = &spec[begin..end];
    let Ok(committed) = std::fs::read(repo_path(VECTORS_PATH)) else {
        assert_eq!(
            block,
            block_text(BLOCK_PLACEHOLDER),
            "{VECTORS_PATH} is absent, so the SPEC.md block must hold the placeholder"
        );
        eprintln!("no PQE1 golden vectors committed; generated output not compared");
        return;
    };
    let generated = generate();
    let stale = "out of date: run `cargo xtask vectors` and review the diff";
    assert!(
        committed == generated.vectors_json.as_bytes(),
        "{VECTORS_PATH} {stale}"
    );
    assert!(
        block == block_text(&generated.spec_block),
        "the generated block of {SPEC_PATH} {stale}"
    );
}

#[test]
#[ignore = "writes files; run by `cargo xtask vectors`"]
fn write_golden_files() {
    if std::env::var("AFTERQ_GOLDEN").as_deref() != Ok("write") {
        eprintln!("set AFTERQ_GOLDEN=write (cargo xtask vectors does) to write golden files");
        return;
    }
    let generated = generate();
    let path = repo_path(VECTORS_PATH);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, &generated.vectors_json).unwrap();
    let spec_path = repo_path(SPEC_PATH);
    let spec = std::fs::read_to_string(&spec_path)
        .unwrap()
        .replace("\r\n", "\n");
    let (begin, end) = find_block(&spec);
    let updated = format!(
        "{}{}{}",
        &spec[..begin],
        block_text(&generated.spec_block),
        &spec[end..]
    );
    std::fs::write(&spec_path, updated).unwrap();
}

#[test]
fn generated_vectors_behave_as_declared() {
    // `generate` opens every vector and checks its declared outcome.
    let generated = generate();
    assert!(generated.vectors_json.len() > 1000);
    assert!(generated.spec_block.contains("header_mac"));
}

#[test]
fn generator_seals_like_seal() {
    // The generator's builder and `seal` produce the same bytes from the same randomness.
    let keys = keys();
    let k = key(&keys, XW1);
    let built = build(
        "x",
        &Opts::new(Suite::Default, k.public_key(), CONTEXT, PLAINTEXT),
    );
    let policy = envelope::SealPolicy::allow_experimental();
    let mut out = Vec::new();
    envelope::seal_into(
        crate::backend(),
        &Recorder::new("x"),
        Suite::Default,
        &[k.public_key()],
        CONTEXT,
        &policy,
        PLAINTEXT,
        &mut out,
        None,
    )
    .unwrap();
    assert_eq!(out, built.attached());
    // So does the streaming sealer, whatever the pieces.
    let mut sealer = crate::Sealer::start(
        crate::backend(),
        &Recorder::new("x"),
        Suite::Default,
        &[k.public_key()],
        CONTEXT,
        &policy,
        true,
    )
    .unwrap();
    let mut streamed = Vec::new();
    for piece in PLAINTEXT.chunks(3) {
        sealer.update(piece, &mut streamed).unwrap();
    }
    sealer.finish(&mut streamed).unwrap();
    assert_eq!(streamed, built.attached());
    // And with four recipients.
    let four: Vec<&PublicKey> = [XW1, MK768, MK1024, XW2]
        .iter()
        .map(|n| key(&keys, n).public_key())
        .collect();
    let mut o = Opts::new(Suite::Default, four[0], CONTEXT, PLAINTEXT);
    o.recipients = four.iter().map(|&k| (k, None)).collect();
    let built = build("y", &o);
    let mut out = Vec::new();
    envelope::seal_into(
        crate::backend(),
        &Recorder::new("y"),
        Suite::Default,
        &four,
        CONTEXT,
        &policy,
        PLAINTEXT,
        &mut out,
        None,
    )
    .unwrap();
    assert_eq!(out, built.attached());
}

#[test]
fn every_rule_has_a_vector_or_a_reason() {
    // R18 (profile not served), R20 (one-stage KDF) and R25 (counter and byte limits)
    // have no vector: the first two can't be built with the backends and registry of this
    // release, and the third needs objects too large to commit. Unit tests cover R25.
    let keys = keys();
    let rules: std::collections::BTreeSet<&str> =
        vectors(&keys).iter().filter_map(|v| v.rule).collect();
    for i in 1..=24 {
        let rule = format!("R{i}");
        assert!(rules.contains(rule.as_str()), "no vector for {rule}");
    }
}
