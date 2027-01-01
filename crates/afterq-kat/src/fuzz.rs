//! A std-only mutation fuzzer for the `PQE1` header parser, `open`, the streaming
//! `Opener`, key records and armor (ROADMAP Phase 1 task 18, extended in Phase 2).
//!
//! It is **not coverage-guided**: it mutates valid and must-reject objects (the golden
//! vectors when they are committed, plus objects sealed at start-up for every suite) with
//! bit flips, interesting values in the length and type fields of the format, insertions,
//! deletions, truncations and splices, and runs each result through
//! [`Header::parse`], [`Header::parse_detached`], [`afterq::open`] and
//! [`afterq::open_detached`]. A coverage-guided fuzzer (`cargo-fuzz`) needs a new
//! dependency and is awaiting a decision (ROADMAP task 18).
//!
//! Properties checked on every input:
//!
//! * **No panic** in any target.
//! * **No forgery:** `open` succeeds only on the exact bytes of a known valid object (a seed
//!   that opens) for the same key and context, and returns that object's plaintext. Every
//!   header byte is covered by `header_mac` and every payload byte by a chunk tag, so any
//!   other input must fail. (A mutation can turn a must-reject seed back into the valid
//!   object it was made from; that is not a forgery.)
//! * **Streaming agrees with one-shot:** the streaming `Opener`, fed the input in pieces of
//!   random sizes, returns exactly what `open` returns (the same plaintext or the same
//!   error), and any provisional plaintext it releases before failing is a prefix of the
//!   plaintext of a known object with the same header.
//! * **One encoding:** a key record or armored text that parses re-encodes to exactly the
//!   input bytes.
//! * **The `std` adapters agree too** (added after the Phase 2 PR review, which found
//!   their failure paths untested): `io::OpenReader` over a reader that returns short
//!   pieces and fails now and then with `Interrupted` or a transient error, read into
//!   buffers of random sizes and retried after each transient error, returns what `open`
//!   returns, also through `io::ArmorReader` over the armored input; once it reports an
//!   AfterQ error it repeats it. `io::ArmorReader` agrees with `armor::decode` on every
//!   armor seed. `io::SealWriter` over a sink that takes short writes and may fail once
//!   either produces an object that opens to the input, or, after the failure, refuses
//!   every later call.

use std::collections::BTreeMap;
use std::io::{self, BufReader, Read, Write};
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::time::{Duration, Instant};

use afterq::armor::{self, Label};
use afterq::format::{Header, PREAMBLE_LEN};
use afterq::io::{ArmorReader, OpenReader, SealWriter, afterq_error};
use afterq::{KemId, OpenPolicy, Opener, PublicKey, SealPolicy, SecretKey, Status, Suite};

use crate::hex;
use crate::json::Json;

/// What a seed is, and so which targets it is fed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedKind {
    /// A `PQE1` object, attached.
    Envelope,
    /// A public key record (`PQP1`).
    PublicRecord,
    /// A secret key record (`PQS1`).
    SecretRecord,
    /// Armored text with this label.
    Armor(Label),
}

/// A starting point for mutation: an object with the key, context and policy that open it
/// (or that it must be refused under), or a key record or armored text.
#[derive(Clone)]
pub struct Seed {
    /// Where the seed came from.
    pub name: String,
    /// What it is.
    pub kind: SeedKind,
    /// Index into [`Corpus::keys`].
    pub key: usize,
    /// The context it was sealed with.
    pub context: Vec<u8>,
    /// The policy to open with.
    pub policy: OpenPolicy,
    /// The attached form.
    pub envelope: Vec<u8>,
    /// The plaintext, if the unchanged seed is a genuinely sealed object for this key and
    /// context. It may still be refused by [`Seed::policy`]: a must-reject vector that only
    /// a policy refuses (R18, R20, R21) is a real object, and a mutation that combines it
    /// with another seed's policy can open it legitimately.
    pub plaintext: Option<Vec<u8>>,
    /// Offsets of the length, count and identifier fields, for targeted mutation.
    fields: Vec<(usize, usize)>,
}

/// The keys and seeds a run mutates.
pub struct Corpus {
    /// Recipient keys, with the seed each was imported from.
    pub keys: Vec<(Vec<u8>, SecretKey)>,
    /// Seeds.
    pub seeds: Vec<Seed>,
}

/// Run parameters.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The mutation stream's seed; a run is reproducible from it and the corpus.
    pub seed: u64,
    /// Stop after this many inputs.
    pub iterations: Option<u64>,
    /// Stop after this long.
    pub duration: Option<Duration>,
    /// Longest input tried.
    pub max_len: usize,
}

/// What a run saw.
#[derive(Debug, Default, Clone)]
pub struct Stats {
    /// Inputs tried.
    pub iterations: u64,
    /// How often `open` returned each result, by name.
    pub outcomes: BTreeMap<String, u64>,
    /// Inputs the header parser accepted.
    pub parsed: u64,
}

/// A property violation, with the input that caused it.
#[derive(Debug, Clone)]
pub struct Finding {
    /// What went wrong.
    pub message: String,
    /// The seed the input was mutated from.
    pub seed: String,
    /// The input.
    pub input: Vec<u8>,
}

impl Finding {
    /// A report that reproduces the finding: the message, the seed and the input in hex.
    pub fn report(&self, corpus: &Corpus) -> String {
        let seed = corpus.seeds.iter().find(|s| s.name == self.seed);
        let mut out = format!("finding: {}\nseed: {}\n", self.message, self.seed);
        if let Some(s) = seed {
            let (key_seed, key) = &corpus.keys[s.key];
            out.push_str(&format!(
                "key: {} seed {}\ncontext: {}\npolicy: {:?}\n",
                key.kem(),
                hex::encode(key_seed),
                hex::encode(&s.context),
                s.policy
            ));
        }
        out.push_str(&format!("input: {}\n", hex::encode(&self.input)));
        out
    }
}

/// `SplitMix64` (Steele, Lea and Flood, 2014): a small, fast, seedable stream.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-enough in `0..n`; `n` must be positive.
    fn below(&mut self, n: usize) -> usize {
        let n64 = u64::try_from(n).expect("usize fits u64");
        usize::try_from(self.next() % n64).expect("below n")
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

/// Offsets and widths of the structural fields of a header, walked by the layout of
/// SPEC.md. Walking stops at the first field that does not fit.
fn structural_fields(envelope: &[u8]) -> Vec<(usize, usize)> {
    let mut fields = vec![(4, 2), (6, 1), (7, 1), (32, 4), (36, 2)];
    let u16_at = |o: usize| {
        envelope
            .get(o..o + 2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    };
    let u32_at = |o: usize| {
        envelope
            .get(o..o + 4)
            .and_then(|b| usize::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])).ok())
    };
    // The end of an entry at `o` whose body has `len` bytes. The length is hostile in some
    // golden vectors: near `u32::MAX`, which overflows a 32-bit `usize` when added to.
    let entry_end = |o: usize, len: usize| {
        o.checked_add(6)?
            .checked_add(len)
            .filter(|&end| end <= envelope.len())
    };
    let Some(stanzas) = u16_at(36) else {
        return fields;
    };
    let mut o = 38;
    for _ in 0..stanzas {
        let (Some(t), Some(len)) = (u16_at(o), u32_at(o + 2)) else {
            return fields;
        };
        fields.extend([(o, 2), (o + 2, 4)]);
        if t == 1 {
            // kem, kdf, aead, then enc_len after the 16-byte key_id, then wrapped_len.
            fields.extend([(o + 6, 2), (o + 8, 2), (o + 10, 2), (o + 28, 2)]);
            if let Some(enc_len) = u16_at(o + 28) {
                fields.push((o + 30 + enc_len, 2));
            }
        }
        let Some(end) = entry_end(o, len) else {
            return fields;
        };
        o = end;
    }
    let Some(exts) = u16_at(o) else {
        return fields;
    };
    fields.push((o, 2));
    o += 2;
    for _ in 0..exts {
        let Some(len) = u32_at(o + 2) else {
            return fields;
        };
        fields.extend([(o, 2), (o + 2, 4)]);
        let Some(end) = entry_end(o, len) else {
            break;
        };
        o = end;
    }
    fields.retain(|&(at, width)| at + width <= envelope.len());
    fields
}

impl Corpus {
    /// Seeds from the golden vectors in `vectors_dir/pqe1/vectors.json`, if present, plus
    /// objects sealed now for every suite. Keys for the latter come from fixed seeds.
    pub fn load(vectors_dir: &Path) -> Result<Corpus, String> {
        let mut corpus = Corpus {
            keys: Vec::new(),
            seeds: Vec::new(),
        };
        let golden = vectors_dir.join("pqe1/vectors.json");
        if let Ok(text) = std::fs::read_to_string(&golden) {
            corpus.add_golden(&Json::parse(&text)?)?;
        }
        let mut rng = Rng(0xAF7E_5EED);
        let allow = SealPolicy::allow_experimental();
        for &suite in Suite::ALL {
            let kem = suite.spec().kem;
            let len = kem
                .info()
                .and_then(|i| i.seed_len)
                .ok_or("KEM without seed")?;
            let key_seed: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            let key = SecretKey::from_seed(kem, &key_seed).map_err(|e| e.to_string())?;
            corpus.keys.push((key_seed, key));
            let index = corpus.keys.len() - 1;
            for (size, context) in [(0, &b""[..]), (37, b"fuzz"), (1000, b"fuzz/large")] {
                let plaintext: Vec<u8> = (0..size).map(|_| rng.byte()).collect();
                let envelope = afterq::seal(
                    suite,
                    &[corpus.keys[index].1.public_key()],
                    context,
                    &allow,
                    &plaintext,
                )
                .map_err(|e| e.to_string())?;
                corpus.push(Seed {
                    name: format!("sealed {suite} {size}"),
                    kind: SeedKind::Envelope,
                    key: index,
                    context: context.to_vec(),
                    policy: OpenPolicy::default(),
                    envelope,
                    plaintext: Some(plaintext),
                    fields: Vec::new(),
                });
            }
        }
        // Four recipients of three KEMs, opened with the last key; 1 KiB chunks would need
        // the generator, so the payload spans two 64 KiB chunks instead.
        let first = corpus.keys.len() - Suite::ALL.len();
        let recipients: Vec<&PublicKey> = corpus.keys[first..]
            .iter()
            .map(|(_, k)| k.public_key())
            .collect();
        let plaintext: Vec<u8> = (0..70_000).map(|_| rng.byte()).collect();
        let envelope = afterq::seal(Suite::Default, &recipients, b"four", &allow, &plaintext)
            .map_err(|e| e.to_string())?;
        corpus.push(Seed {
            name: "sealed four recipients".into(),
            kind: SeedKind::Envelope,
            key: corpus.keys.len() - 1,
            context: b"four".to_vec(),
            policy: OpenPolicy::default(),
            envelope,
            plaintext: Some(plaintext),
            fields: Vec::new(),
        });
        // Key records and armor for every key, and an armored envelope.
        let mut extra = Vec::new();
        for (index, (_, key)) in corpus.keys.iter().enumerate() {
            let public = key.public_key().to_record();
            let secret = key.to_record().map_err(|e| e.to_string())?;
            let secret_armor = key.to_armor().map_err(|e| e.to_string())?;
            for (kind, bytes) in [
                (SeedKind::PublicRecord, public),
                (SeedKind::SecretRecord, secret.expose_secret().to_vec()),
                (
                    SeedKind::Armor(Label::PublicKey),
                    key.public_key().to_armor().into_bytes(),
                ),
                (
                    SeedKind::Armor(Label::SecretKey),
                    secret_armor.expose_secret().to_vec(),
                ),
            ] {
                extra.push(Seed {
                    name: format!("{kind:?} {} #{index}", key.kem()),
                    kind,
                    key: index,
                    context: Vec::new(),
                    policy: OpenPolicy::default(),
                    envelope: bytes,
                    plaintext: None,
                    fields: Vec::new(),
                });
            }
        }
        let small = corpus
            .seeds
            .iter()
            .find(|s| s.name.starts_with("sealed") && s.envelope.len() < 4000)
            .ok_or("no small sealed seed")?;
        extra.push(Seed {
            name: "armored envelope".into(),
            kind: SeedKind::Armor(Label::EncryptedFile),
            envelope: armor::encode(Label::EncryptedFile, &small.envelope)
                .map_err(|e| e.to_string())?
                .into_bytes(),
            plaintext: None,
            ..small.clone()
        });
        for seed in extra {
            corpus.push(seed);
        }
        Ok(corpus)
    }

    fn push(&mut self, mut seed: Seed) {
        if seed.kind == SeedKind::Envelope {
            seed.fields = structural_fields(&seed.envelope);
        }
        self.seeds.push(seed);
    }

    fn add_golden(&mut self, json: &Json) -> Result<(), String> {
        let mut names = Vec::new();
        for k in json.array_field("keys")? {
            let kem = k.str_field("kem")?;
            let raw = u16::from_str_radix(kem.trim_start_matches("0x"), 16)
                .map_err(|_| format!("bad kem {kem}"))?;
            let seed = k.hex_field("seed")?;
            let key =
                SecretKey::from_seed(KemId::from_u16(raw), &seed).map_err(|e| e.to_string())?;
            self.keys.push((seed, key));
            names.push(k.str_field("name")?.to_owned());
        }
        for v in json.array_field("vectors")? {
            let key_name = v.str_field("key")?;
            let key = names
                .iter()
                .position(|n| n == key_name)
                .ok_or("unknown key")?;
            let envelope = match v.str_field("placement")? {
                "attached" => v.hex_field("envelope")?,
                _ => {
                    let mut e = v.hex_field("header")?;
                    e.extend_from_slice(&v.hex_field("payload")?);
                    e
                }
            };
            let p = v.field("policy")?;
            let status = match p.str_field("minimum_status")? {
                "Recommended" => Status::Recommended,
                "Experimental" => Status::Experimental,
                "Forbidden" => Status::Forbidden,
                _ => Status::Deprecated,
            };
            let budget =
                usize::try_from(p.u64_field("max_unwrap_attempts")?).map_err(|e| e.to_string())?;
            // A detached vector's header and payload, concatenated, are its attached form.
            let expected = v.str_field("expected")?;
            let plaintext = if expected == "ok" {
                Some(v.hex_field("plaintext")?)
            } else if expected == "Policy" {
                // Refused only by its policy: if it opens under a policy that allows the lowest
                // status, any budget and any suite, it is a real object (the KAT harness
                // checks every golden vector independently of this).
                let anything = OpenPolicy::default()
                    .with_minimum_status(Status::Forbidden)
                    .with_max_unwrap_attempts(afterq::MAX_RECIPIENTS);
                afterq::open(
                    &self.keys[key].1,
                    &v.hex_field("context")?,
                    &anything,
                    &envelope,
                )
                .ok()
            } else {
                None
            };
            self.push(Seed {
                name: format!("golden {}", v.str_field("name")?),
                kind: SeedKind::Envelope,
                key,
                context: v.hex_field("context")?,
                policy: {
                    let policy = OpenPolicy::default()
                        .with_minimum_status(status)
                        .with_max_unwrap_attempts(budget);
                    match p.get("required_suite").and_then(Json::as_str) {
                        Some(name) => policy.with_required_suite(crate::pqe1::parse_suite(name)?),
                        None => policy,
                    }
                },
                envelope,
                plaintext,
                fields: Vec::new(),
            });
        }
        Ok(())
    }
}

const INTERESTING_U8: [u8; 9] = [0x00, 0x01, 0x09, 0x0A, 0x15, 0x7F, 0x80, 0x8A, 0xFF];
const INTERESTING_U16: [u16; 10] = [
    0, 1, 2, 0x0A0A, 0x00FF, 0x0100, 0x7FFF, 0x8000, 0x8A8A, 0xFFFF,
];

fn mutate(rng: &mut Rng, input: &mut Vec<u8>, seed: &Seed, other: &Seed, max_len: usize) {
    let rounds = 1 + rng.below(3);
    for _ in 0..rounds {
        if input.is_empty() {
            input.push(rng.byte());
            continue;
        }
        let at = rng.below(input.len());
        match rng.below(12) {
            0 => input[at] ^= 1 << rng.below(8),
            1 => input[at] = rng.pick(&INTERESTING_U8),
            2 => input[at] = rng.byte(),
            3..=5 if !seed.fields.is_empty() => {
                // A structural field: a small change, an interesting value, or a length
                // near the real one.
                let (field, width) = rng.pick(&seed.fields);
                if field + width > input.len() {
                    continue;
                }
                let slot = &mut input[field..field + width];
                let mut value = slot.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
                match rng.below(4) {
                    0 => value = value.wrapping_add(1),
                    1 => value = value.wrapping_sub(1),
                    2 => value = u64::from(rng.pick(&INTERESTING_U16)),
                    _ => value = rng.next(),
                }
                for (i, b) in slot.iter_mut().rev().enumerate() {
                    *b = value.to_le_bytes()[i];
                }
            }
            6 => input.truncate(at),
            7 => {
                let end = (at + 1 + rng.below(64)).min(input.len());
                input.drain(at..end);
            }
            8 => {
                let n = 1 + rng.below(64);
                let bytes: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
                input.splice(at..at, bytes);
            }
            9 => {
                let end = (at + 1 + rng.below(256)).min(input.len());
                let copy = input[at..end].to_vec();
                let to = rng.below(input.len());
                input.splice(to..to, copy);
            }
            10 if !other.envelope.is_empty() => {
                let from = rng.below(other.envelope.len());
                input.truncate(at);
                input.extend_from_slice(&other.envelope[from..]);
            }
            _ => {
                // The preamble: magic, profile, chunk_log2, flags and header_len.
                let i = rng.below(PREAMBLE_LEN.min(input.len()));
                input[i] = rng.pick(&INTERESTING_U8);
            }
        }
    }
    input.truncate(max_len);
}

/// What one target saw: `Ok(Some(plaintext))` if `open` succeeded.
type Outcome = Result<Option<Vec<u8>>, afterq::Error>;

fn caught<T>(what: &str, f: &mut dyn FnMut() -> T) -> Result<T, String> {
    panic::catch_unwind(AssertUnwindSafe(f)).map_err(|payload| {
        let message = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic".into());
        format!("{what} panicked: {message}")
    })
}

/// Opens `input` with the streaming `Opener` in pieces whose sizes come from `split`, and
/// returns the outcome and the plaintext released before it.
fn open_streaming(key: &SecretKey, seed: &Seed, input: &[u8], split: usize) -> (Outcome, Vec<u8>) {
    let mut out = Vec::new();
    let mut opener = match Opener::new(key, &seed.context, &seed.policy) {
        Ok(o) => o,
        Err(e) => return (Err(e), out),
    };
    let mut rest = input;
    let mut piece = split.max(1);
    while !rest.is_empty() {
        let n = piece.min(rest.len());
        if let Err(e) = opener.update(&rest[..n], &mut out) {
            return (Err(e), out);
        }
        rest = &rest[n..];
        piece = 1 + (piece * 7 + 13) % 70_001;
    }
    let result = opener.finish(&mut out);
    (result.map(|()| Some(out.clone())), out)
}

/// Key-record and armor targets: no panic, and anything accepted re-encodes to the input.
fn key_targets(seed: &Seed, input: &[u8], split: usize) -> Result<Vec<(String, Outcome)>, String> {
    let canonical = |what: &str, ok: bool| {
        if ok {
            Ok(())
        } else {
            Err(format!("{what} accepted a non-canonical encoding"))
        }
    };
    let outcome = match seed.kind {
        SeedKind::Envelope => unreachable!("envelopes go to the envelope targets"),
        SeedKind::PublicRecord => caught("PublicKey::from_record", &mut || {
            PublicKey::from_record(input).map(|k| k.to_record())
        })?,
        SeedKind::SecretRecord => caught("SecretKey::from_record", &mut || {
            SecretKey::from_record(input)
                .and_then(|k| k.to_record())
                .map(|r| r.expose_secret().to_vec())
        })?,
        SeedKind::Armor(Label::PublicKey) => caught("PublicKey::from_armor", &mut || {
            PublicKey::from_armor(input).map(|k| k.to_armor().into_bytes())
        })?,
        SeedKind::Armor(Label::SecretKey) => caught("SecretKey::from_armor", &mut || {
            SecretKey::from_armor(input)
                .and_then(|k| k.to_armor())
                .map(|t| t.expose_secret().to_vec())
        })?,
        SeedKind::Armor(label) => caught("armor::decode", &mut || {
            armor::decode(label, input)
                .and_then(|d| armor::encode(label, &d).map(String::into_bytes))
        })?,
    };
    if let Ok(encoded) = &outcome {
        canonical(&format!("{:?}", seed.kind), encoded == input)?;
    }
    let mut outcomes = vec![(format!("{:?}", seed.kind), outcome.map(|_| None))];
    if let SeedKind::Armor(label) = seed.kind {
        let streamed = caught("ArmorReader", &mut || armor_reader(label, input, split))??;
        let whole = armor::decode(label, input).map(Some);
        if streamed != whole {
            return Err(format!(
                "ArmorReader returned {:?} where armor::decode returned {:?}",
                streamed.as_ref().map(|_| "data"),
                whole.as_ref().map(|_| "data")
            ));
        }
        outcomes.push(("ArmorReader".into(), streamed.map(|_| None)));
    }
    Ok(outcomes)
}

/// The error a [`Flaky`] reader or [`FlakySink`] injects, after which the caller retries.
const TRANSIENT: &str = "afterq-fuzz: transient error";

fn is_transient(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Other && e.to_string() == TRANSIENT
}

/// A reader that returns its data in short pieces and fails now and then with
/// `Interrupted` or a transient error, as a pipe or socket can.
struct Flaky<'a> {
    data: &'a [u8],
    rng: Rng,
}

impl Read for Flaky<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.rng.below(6) {
            0 => Err(io::ErrorKind::Interrupted.into()),
            1 => Err(io::Error::other(TRANSIENT)),
            _ => {
                let n = (1 + self.rng.below(9000))
                    .min(buf.len())
                    .min(self.data.len());
                buf[..n].copy_from_slice(&self.data[..n]);
                self.data = &self.data[n..];
                Ok(n)
            }
        }
    }
}

/// Reads `reader` to the end in buffers of random sizes (empty ones included), retrying
/// after each transient error. Returns what was read, and the AfterQ error that stopped
/// it, if any. Any other error is a finding, and so is a reader that does not repeat its
/// AfterQ error.
fn read_retrying(
    reader: &mut dyn Read,
    rng: &mut Rng,
) -> Result<(Vec<u8>, Option<afterq::Error>), String> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 9000];
    loop {
        let size = rng.below(buf.len() + 1);
        match reader.read(&mut buf[..size]) {
            Ok(0) if size > 0 => return Ok((out, None)),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if is_transient(&e) => {}
            Err(e) => {
                let Some(error) = afterq_error(&e) else {
                    return Err(format!(
                        "a reader returned an error that is not AfterQ's: {e}"
                    ));
                };
                let again = reader.read(&mut buf[..1]);
                if again.as_ref().err().and_then(afterq_error) != Some(error) {
                    return Err(format!(
                        "a reader did not repeat its error {error:?}: then {again:?}"
                    ));
                }
                return Ok((out, Some(error)));
            }
        }
    }
}

/// Decodes armored `input` through `ArmorReader` over a flaky reader.
fn armor_reader(label: Label, input: &[u8], split: usize) -> Result<Outcome, String> {
    let mut rng = Rng(split as u64 ^ 0xA2_0A2);
    let flaky = Flaky {
        data: input,
        rng: Rng(rng.next()),
    };
    let lines = BufReader::with_capacity(1 + rng.below(200), flaky);
    let mut reader = ArmorReader::new(lines, label);
    let (data, error) = read_retrying(&mut reader, &mut rng)?;
    Ok(match error {
        None => Ok(Some(data)),
        Some(e) => Err(e),
    })
}

/// Opens `input` with `OpenReader` over a flaky reader, through armor if `armored`.
/// Returns the outcome and the plaintext released before it.
fn open_reader(
    key: &SecretKey,
    seed: &Seed,
    input: &[u8],
    split: usize,
    armored: bool,
) -> Result<(Outcome, Vec<u8>), String> {
    let mut rng = Rng(split as u64 ^ u64::from(armored) << 40);
    let text;
    let source: Box<dyn Read> = if armored {
        text = armor::encode(Label::EncryptedFile, input).map_err(|e| e.to_string())?;
        let flaky = Flaky {
            data: text.as_bytes(),
            rng: Rng(rng.next()),
        };
        let lines = BufReader::with_capacity(1 + rng.below(200), flaky);
        Box::new(ArmorReader::new(lines, Label::EncryptedFile))
    } else {
        Box::new(Flaky {
            data: input,
            rng: Rng(rng.next()),
        })
    };
    let mut reader = match OpenReader::new(source, key, &seed.context, &seed.policy) {
        Ok(r) => r,
        Err(e) => {
            let error = afterq_error(&e).ok_or("OpenReader::new failed outside AfterQ")?;
            return Ok((Err(error), Vec::new()));
        }
    };
    let (plaintext, error) = read_retrying(&mut reader, &mut rng)?;
    Ok(match error {
        None => (Ok(Some(plaintext.clone())), plaintext),
        Some(e) => (Err(e), plaintext),
    })
}

/// A sink that takes short writes and, if `fail_after` is set, fails once after that many
/// writes, then works again.
struct FlakySink {
    got: Vec<u8>,
    rng: Rng,
    fail_after: Option<usize>,
    failed: bool,
}

impl Write for FlakySink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(n) = self.fail_after.as_mut() {
            if *n == 0 {
                self.fail_after = None;
                self.failed = true;
                return Err(io::Error::other(TRANSIENT));
            }
            *n -= 1;
        }
        let n = (1 + self.rng.below(20_000)).min(buf.len());
        self.got.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Seals `input` as plaintext through `SealWriter` over a flaky sink. A complete object
/// must open to `input`; after an injected failure every later call must fail. Returns
/// the target's name for the statistics.
fn seal_writer(key: &SecretKey, seed: &Seed, input: &[u8], split: usize) -> Result<String, String> {
    let mut rng = Rng(split as u64 ^ 0x5EA1);
    let sink = FlakySink {
        got: Vec::new(),
        rng: Rng(rng.next()),
        fail_after: (rng.below(3) == 0).then(|| rng.below(3)),
        failed: false,
    };
    let recipients = [key.public_key()];
    let allow = SealPolicy::allow_experimental();
    let mut writer = match SealWriter::new(sink, Suite::Default, &recipients, &seed.context, &allow)
    {
        Ok(w) => w,
        Err(e) => {
            let one_shot = afterq::seal(Suite::Default, &recipients, &seed.context, &allow, input);
            if one_shot.err() != afterq_error(&e) {
                return Err(format!("SealWriter::new failed ({e}) where seal did not"));
            }
            return Ok("SealWriter (refused)".into());
        }
    };
    let mut rest = input;
    while !rest.is_empty() {
        let n = (1 + rng.below(100_000)).min(rest.len());
        match writer.write(&rest[..n]) {
            Ok(0) => return Err("SealWriter accepted nothing".into()),
            Ok(m) => rest = &rest[m..],
            Err(e) if is_transient(&e) => {
                if writer.write(b"x").is_ok() || writer.finish().is_ok() {
                    return Err("SealWriter went on after its sink failed".into());
                }
                return Ok("SealWriter (sink failed)".into());
            }
            Err(e) => return Err(format!("SealWriter failed: {e}")),
        }
    }
    let sink = match writer.finish() {
        Ok(sink) => sink,
        Err(e) if is_transient(&e) => return Ok("SealWriter (sink failed)".into()),
        Err(e) => return Err(format!("SealWriter::finish failed: {e}")),
    };
    debug_assert!(!sink.failed);
    match afterq::open(key, &seed.context, &OpenPolicy::default(), &sink.got) {
        Ok(plaintext) if plaintext == input => Ok("SealWriter".into()),
        other => Err(format!(
            "an object from SealWriter did not open to its input: {:?}",
            other.map(|_| "other plaintext")
        )),
    }
}

/// Runs the parser, `open` and streaming targets on one envelope, or the key-record and
/// armor targets on one of those.
fn default_targets(
    corpus: &Corpus,
    seed: &Seed,
    input: &[u8],
    split: usize,
    stats: &mut Stats,
) -> Result<Vec<(String, Outcome)>, String> {
    if seed.kind != SeedKind::Envelope {
        return key_targets(seed, input, split);
    }
    let key = &corpus.keys[seed.key].1;
    let parsed: Outcome = caught("Header::parse", &mut || Header::parse(input).map(|_| None))?;
    if parsed.is_ok() {
        stats.parsed += 1;
    }
    // Only a panic matters here; the result is not used.
    let _: Outcome = caught("Header::parse_detached", &mut || {
        Header::parse_detached(&input[..split]).map(|_| None)
    })?;
    let attached: Outcome = caught("open", &mut || {
        afterq::open(key, &seed.context, &seed.policy, input).map(Some)
    })?;
    let detached: Outcome = caught("open_detached", &mut || {
        afterq::open_detached(
            key,
            &seed.context,
            &seed.policy,
            &input[..split],
            &input[split..],
        )
        .map(Some)
    })?;
    let (streamed, provisional) =
        caught("Opener", &mut || open_streaming(key, seed, input, split))?;
    if streamed != attached {
        return Err(format!(
            "the streaming Opener returned {:?} where open returned {:?}",
            streamed.as_ref().map(|_| "plaintext"),
            attached.as_ref().map(|_| "plaintext")
        ));
    }
    // Plaintext that came out before a failure means the header verified: it must be a
    // known object's header, and the plaintext a prefix of that object's.
    let check_provisional = |what: &str, provisional: &[u8]| {
        if provisional.is_empty() {
            return Ok(());
        }
        let header = Header::parse(input).map(|(h, _)| h.as_bytes().to_vec());
        let known = corpus.seeds.iter().any(|s| {
            s.key == seed.key
                && s.context == seed.context
                && header.as_ref().is_ok_and(|h| s.envelope.starts_with(h))
                && s.plaintext
                    .as_ref()
                    .is_some_and(|p| p.starts_with(provisional))
        });
        if known {
            Ok(())
        } else {
            Err(format!("{what} released plaintext of no known object"))
        }
    };
    check_provisional("the streaming Opener", &provisional)?;
    let mut outcomes = vec![
        ("open".into(), attached.clone()),
        ("open_detached".into(), detached),
        ("Opener".into(), streamed),
    ];
    // The `std` adapters, over a flaky reader, directly and through armor.
    let armorable = !input.is_empty();
    for (name, armored) in [("OpenReader", false), ("ArmorReader+OpenReader", true)] {
        if armored && !armorable {
            continue;
        }
        let (outcome, provisional) =
            caught(name, &mut || open_reader(key, seed, input, split, armored))??;
        if outcome != attached {
            return Err(format!(
                "{name} returned {:?} where open returned {:?}",
                outcome.as_ref().map(|_| "plaintext"),
                attached.as_ref().map(|_| "plaintext")
            ));
        }
        check_provisional(name, &provisional)?;
        outcomes.push((name.into(), outcome));
    }
    let sealed = caught("SealWriter", &mut || seal_writer(key, seed, input, split))??;
    outcomes.push((sealed, Ok(None)));
    Ok(outcomes)
}

/// Fuzzes with the parser and `open` targets.
pub fn run(corpus: &Corpus, config: &Config) -> Result<Stats, Finding> {
    run_with(corpus, config, &default_targets)
}

type Targets<'a> =
    dyn Fn(&Corpus, &Seed, &[u8], usize, &mut Stats) -> Result<Vec<(String, Outcome)>, String> + 'a;

fn run_with(corpus: &Corpus, config: &Config, targets: &Targets<'_>) -> Result<Stats, Finding> {
    assert!(!corpus.seeds.is_empty(), "empty corpus");
    let mut rng = Rng(config.seed);
    let mut stats = Stats::default();
    let start = Instant::now();
    // Panics are caught and reported as findings; silence the default message meanwhile.
    let previous_hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let result = loop {
        if config.iterations.is_some_and(|n| stats.iterations >= n)
            || config.duration.is_some_and(|d| start.elapsed() >= d)
        {
            break Ok(());
        }
        let seed = &corpus.seeds[rng.below(corpus.seeds.len())];
        let other = &corpus.seeds[rng.below(corpus.seeds.len())];
        let mut input = seed.envelope.clone();
        // One input in sixteen is the unchanged seed, so the positive path stays exercised.
        if rng.below(16) != 0 {
            mutate(&mut rng, &mut input, seed, other, config.max_len);
        }
        let header_len = Header::parse(&seed.envelope).map_or(0, |(h, _)| h.len());
        let split = if rng.below(2) == 0 && header_len <= input.len() {
            header_len
        } else {
            rng.below(input.len() + 1)
        };
        stats.iterations += 1;
        let outcomes = match targets(corpus, seed, &input, split, &mut stats) {
            Ok(outcomes) => outcomes,
            Err(message) => {
                break Err(Finding {
                    message,
                    seed: seed.name.clone(),
                    input,
                });
            }
        };
        // The valid object these exact bytes are, for this key and context, if any.
        let known = corpus.seeds.iter().find(|s| {
            s.plaintext.is_some()
                && s.key == seed.key
                && s.context == seed.context
                && s.envelope == input
        });
        let mut forged = None;
        for (target, outcome) in outcomes {
            let name = match &outcome {
                Ok(_) => "Ok".to_owned(),
                Err(e) => format!("{e:?}"),
            };
            *stats
                .outcomes
                .entry(format!("{target}: {name}"))
                .or_default() += 1;
            if let Ok(Some(plaintext)) = outcome {
                let allowed = known.is_some_and(|k| {
                    let split_ok = target != "open_detached"
                        || Header::parse(&k.envelope).is_ok_and(|(h, _)| h.len() == split);
                    split_ok && k.plaintext.as_ref() == Some(&plaintext)
                });
                if !allowed {
                    forged = Some(format!("{target} accepted an input it must refuse"));
                }
            }
        }
        if let Some(message) = forged {
            break Err(Finding {
                message,
                seed: seed.name.clone(),
                input,
            });
        }
    };
    panic::set_hook(previous_hook);
    result.map(|()| stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus() -> Corpus {
        Corpus::load(&crate::vectors_dir()).unwrap()
    }

    #[test]
    fn short_run_finds_nothing() {
        let corpus = corpus();
        let config = Config {
            seed: 1,
            iterations: Some(300),
            duration: None,
            max_len: 1 << 16,
        };
        let stats = run(&corpus, &config)
            .map_err(|f| f.report(&corpus))
            .unwrap();
        assert_eq!(stats.iterations, 300);
        // Both accepting and refusing paths were reached.
        assert!(stats.outcomes.keys().any(|k| k.ends_with(": Ok")));
        assert!(stats.outcomes.keys().any(|k| k.ends_with(": Crypto")));
        assert!(stats.outcomes.keys().any(|k| k.ends_with(": Malformed")));
    }

    /// A CI finding (run 48935962988): a mutation of the `r21-unwrap-budget` seed became the
    /// `r20-required-suite` object, cut short. That object is real; only a policy that
    /// requires `Cnsa2` refuses it, so under r21's policy the streaming `Opener` rightly
    /// released a prefix of its plaintext. The oracle must count it as a known object.
    #[test]
    fn a_policy_reject_is_still_a_known_object() {
        let corpus = corpus();
        let seed = |name: &str| {
            corpus
                .seeds
                .iter()
                .find(|s| s.name == format!("golden {name}"))
                .unwrap()
        };
        let (r21, r20) = (seed("r21-unwrap-budget"), seed("r20-required-suite"));
        assert!(
            r20.plaintext.is_some(),
            "a real object, refused only by policy"
        );
        let split = Header::parse(&r20.envelope).unwrap().0.len();
        for input in [&r20.envelope[..], &r20.envelope[..r20.envelope.len() - 1]] {
            let mut stats = Stats::default();
            default_targets(&corpus, r21, input, split, &mut stats).unwrap();
        }
    }

    #[test]
    fn panics_and_forgeries_are_reported() {
        let corpus = corpus();
        let config = Config {
            seed: 2,
            iterations: Some(50),
            duration: None,
            max_len: 1 << 16,
        };
        let panicking = |_: &Corpus, _: &Seed, input: &[u8], _: usize, _: &mut Stats| {
            assert!(input.len() > 1_000_000, "planted");
            Ok(Vec::new())
        };
        let wrapped = |c: &Corpus, s: &Seed, i: &[u8], split: usize, st: &mut Stats| {
            panic::catch_unwind(AssertUnwindSafe(|| panicking(c, s, i, split, st)))
                .unwrap_or_else(|_| Err("target panicked".into()))
        };
        let finding = run_with(&corpus, &config, &wrapped).unwrap_err();
        assert!(finding.message.contains("panicked"));
        let accepting = |_: &Corpus, _: &Seed, _: &[u8], _: usize, _: &mut Stats| {
            Ok(vec![("open".to_owned(), Ok(Some(b"forged".to_vec())))])
        };
        let finding = run_with(&corpus, &config, &accepting).unwrap_err();
        assert!(finding.message.contains("accepted"));
    }

    #[test]
    fn structural_fields_follow_the_layout() {
        let corpus = corpus();
        let seed = corpus
            .seeds
            .iter()
            .find(|s| s.name.starts_with("sealed"))
            .unwrap();
        let (header, _) = Header::parse(&seed.envelope).unwrap();
        // Preamble, one HPKE stanza (type, len, 3 IDs, enc_len, wrapped_len), ext_count.
        assert_eq!(seed.fields.len(), 5 + 2 + 4 + 1 + 1);
        assert!(seed.fields.iter().all(|&(at, w)| at + w <= header.len()));
    }
}
