//! A std-only mutation fuzzer for the `PQE1` header parser and for `open` (ROADMAP Phase 1,
//! task 18).
//!
//! It is **not coverage-guided**: it mutates valid and must-reject objects (the golden
//! vectors when they are committed, plus objects sealed at start-up for every suite) with
//! bit flips, interesting values in the length and type fields of the format, insertions,
//! deletions, truncations and splices, and runs each result through
//! [`Header::parse`], [`Header::parse_detached`], [`afterq::open`] and
//! [`afterq::open_detached`]. A coverage-guided fuzzer (`cargo-fuzz`) needs a new
//! dependency and is awaiting a decision (ROADMAP task 18).
//!
//! Two properties are checked on every input:
//!
//! * **No panic** in any target.
//! * **No forgery:** `open` succeeds only on the exact bytes of a known valid object (a seed
//!   that opens) for the same key and context, and returns that object's plaintext. Every
//!   header byte is covered by `header_mac` and every payload byte by a chunk tag, so any
//!   other input must fail. (A mutation can turn a must-reject seed back into the valid
//!   object it was made from; that is not a forgery.)

use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::time::{Duration, Instant};

use afterq::format::{Header, PREAMBLE_LEN};
use afterq::{KemId, OpenPolicy, SecretKey, Status, Suite};

use crate::hex;
use crate::json::Json;

/// A starting point for mutation: an object with the key, context and policy that open it
/// (or that it must be refused under).
#[derive(Clone)]
pub struct Seed {
    /// Where the seed came from.
    pub name: String,
    /// Index into [`Corpus::keys`].
    pub key: usize,
    /// The context it was sealed with.
    pub context: Vec<u8>,
    /// The policy to open with.
    pub policy: OpenPolicy,
    /// The attached form.
    pub envelope: Vec<u8>,
    /// The plaintext, if the unchanged seed opens.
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
        o += 6 + len;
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
        o += 6 + len;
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
        for suite in Suite::ALL {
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
                    &plaintext,
                )
                .map_err(|e| e.to_string())?;
                corpus.push(Seed {
                    name: format!("sealed {suite} {size}"),
                    key: index,
                    context: context.to_vec(),
                    policy: OpenPolicy::default(),
                    envelope,
                    plaintext: Some(plaintext),
                    fields: Vec::new(),
                });
            }
        }
        Ok(corpus)
    }

    fn push(&mut self, mut seed: Seed) {
        seed.fields = structural_fields(&seed.envelope);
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
            let opens = v.str_field("expected")? == "ok";
            self.push(Seed {
                name: format!("golden {}", v.str_field("name")?),
                key,
                context: v.hex_field("context")?,
                policy: OpenPolicy::default()
                    .with_minimum_status(status)
                    .with_max_unwrap_attempts(budget),
                envelope,
                plaintext: if opens {
                    Some(v.hex_field("plaintext")?)
                } else {
                    None
                },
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

/// Runs the parser and `open` targets on one input.
fn default_targets(
    corpus: &Corpus,
    seed: &Seed,
    input: &[u8],
    split: usize,
    stats: &mut Stats,
) -> Result<Vec<(String, Outcome)>, String> {
    let key = &corpus.keys[seed.key].1;
    let caught = |what: &str, f: &mut dyn FnMut() -> Outcome| -> Result<Outcome, String> {
        panic::catch_unwind(AssertUnwindSafe(f)).map_err(|payload| {
            let message = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "non-string panic".into());
            format!("{what} panicked: {message}")
        })
    };
    let parsed = caught("Header::parse", &mut || Header::parse(input).map(|_| None))?;
    if parsed.is_ok() {
        stats.parsed += 1;
    }
    // Only a panic matters here; the result is not used.
    let _ = caught("Header::parse_detached", &mut || {
        Header::parse_detached(&input[..split]).map(|_| None)
    })?;
    let attached = caught("open", &mut || {
        afterq::open(key, &seed.context, &seed.policy, input).map(Some)
    })?;
    let detached = caught("open_detached", &mut || {
        afterq::open_detached(
            key,
            &seed.context,
            &seed.policy,
            &input[..split],
            &input[split..],
        )
        .map(Some)
    })?;
    Ok(vec![
        ("open".into(), attached),
        ("open_detached".into(), detached),
    ])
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
