//! The published HPKE-PQ vectors, opened through this crate's compiled receiver
//! ([`setup_base_receiver`], the code that [`open`](crate::open) runs). Test code only.
//!
//! The known-answer harness (`afterq-kat`) checks the same file from the vectors' shared
//! secrets, with its own private build of `hpke/rfc9180.rs`. It cannot reach this module, so
//! the check that the compiled library agrees is here (decision R2, issue #25). `cargo xtask
//! kat` runs both. The harness also compares the file with the SHA-256 in
//! `tests/vectors/manifest.json`, which these tests do not repeat.

use std::string::{String, ToString};
use std::vec::Vec;
use std::{eprintln, format, println};

use afterq_core::{AeadId, Backend, KdfId, KemId, KeyEncoding};

use super::{Suite, setup_base_receiver};
use crate::backend;
use crate::repository::{in_repository, repo_path};

/// draft-ietf-hpke-pq-05; its source is recorded in `tests/vectors/manifest.json`.
const VECTORS_PATH: &str = "tests/vectors/hpke-pq/test-vectors.json";

/// Set by `cargo xtask kat`: a test that cannot find the vectors then fails instead of
/// skipping, so a mistake in [`in_repository`] cannot pass as a successful check.
const REQUIRE_VECTORS: &str = "AFTERQ_REQUIRE_VECTORS";

/// HPKE `(kem_id, kdf_id, aead_id)` of vectors that must be among the opened ones, so that a
/// broken selection cannot pass by opening fewer: ML-KEM-1024 and X-Wing.
const REQUIRED: [(u64, u64, u64); 2] = [(0x0042, 2, 2), (0x647A, 1, 3)];

// ---- The vector file ---------------------------------------------------------------------

/// The JSON that the vector file uses: no escapes, fractions, `true`, `false` or `null`.
/// Anything else panics, which is right for a committed file.
#[derive(Clone, Debug)]
enum Json {
    Number(u64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

struct Parser<'a>(&'a str);

impl Parser<'_> {
    /// Skips white space, then `c` if it is next.
    fn take(&mut self, c: char) -> bool {
        self.0 = self.0.trim_start();
        let rest = self.0.strip_prefix(c);
        self.0 = rest.unwrap_or(self.0);
        rest.is_some()
    }

    fn expect(&mut self, c: char) {
        if !self.take(c) {
            let next: String = self.0.chars().take(20).collect();
            panic!("expected '{c}' at '{next}'");
        }
    }

    /// The rest of a string whose opening quote was read.
    fn string(&mut self) -> String {
        let (text, rest) = self.0.split_once('"').expect("an unterminated string");
        assert!(!text.contains('\\'), "escapes are not supported: {text}");
        self.0 = rest;
        text.to_string()
    }

    /// Items up to `end`, separated by commas.
    fn list<T>(&mut self, end: char, mut item: impl FnMut(&mut Self) -> T) -> Vec<T> {
        let mut items = Vec::new();
        if self.take(end) {
            return items;
        }
        loop {
            items.push(item(self));
            if !self.take(',') {
                self.expect(end);
                return items;
            }
        }
    }

    fn value(&mut self) -> Json {
        if self.take('[') {
            Json::Array(self.list(']', Self::value))
        } else if self.take('{') {
            Json::Object(self.list('}', |p| {
                p.expect('"');
                let key = p.string();
                p.expect(':');
                (key, p.value())
            }))
        } else if self.take('"') {
            Json::String(self.string())
        } else {
            let digits = self.0.bytes().take_while(u8::is_ascii_digit).count();
            let (number, rest) = self.0.split_at(digits);
            self.0 = rest;
            Json::Number(number.parse().expect("a number"))
        }
    }
}

impl Json {
    fn field(&self, key: &str) -> &Json {
        let Json::Object(fields) = self else {
            panic!("not an object")
        };
        let field = fields.iter().find(|(k, _)| k == key);
        &field.unwrap_or_else(|| panic!("no field '{key}'")).1
    }

    fn number(&self, key: &str) -> u64 {
        match self.field(key) {
            Json::Number(n) => *n,
            other => panic!("'{key}' is not a number: {other:?}"),
        }
    }

    fn array(&self, key: &str) -> &[Json] {
        match self.field(key) {
            Json::Array(items) => items,
            other => panic!("'{key}' is not an array: {other:?}"),
        }
    }

    fn hex(&self, key: &str) -> Vec<u8> {
        let Json::String(text) = self.field(key) else {
            panic!("'{key}' is not a string")
        };
        assert!(text.len().is_multiple_of(2), "'{key}' has an odd length");
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digits"))
            .collect()
    }

    /// A copy with the hex string at `path` (object keys and array indices) changed in its
    /// last digit.
    fn corrupt(&self, path: &[&str]) -> Json {
        let mut out = self.clone();
        let mut at = &mut out;
        for step in path {
            at = match at {
                Json::Object(fields) => &mut fields.iter_mut().find(|(k, _)| k == step).unwrap().1,
                Json::Array(items) => &mut items[step.parse::<usize>().unwrap()],
                other => panic!("cannot descend into {other:?}"),
            };
        }
        let Json::String(hex) = at else {
            panic!("not a string")
        };
        let last = hex.pop().unwrap();
        hex.push(if last == '0' { '1' } else { '0' });
        out
    }
}

// ---- The check ---------------------------------------------------------------------------

/// A vector that this build can open, with its algorithms as registry identifiers.
struct Served {
    label: String,
    hpke_ids: (u64, u64, u64),
    suite: Suite,
    vector: Json,
}

/// Every base-mode vector whose KEM, KDF and AEAD are registered and served by the compiled
/// backend. `None` outside the repository, which alone has the file, unless
/// [`REQUIRE_VECTORS`] is set.
fn served_vectors() -> Option<Vec<Served>> {
    if !in_repository() {
        assert!(
            std::env::var_os(REQUIRE_VECTORS).is_none(),
            "{REQUIRE_VECTORS} is set, but this is not the AfterQ repository"
        );
        eprintln!("not in the AfterQ repository: {VECTORS_PATH} not checked");
        return None;
    }
    let text = std::fs::read_to_string(repo_path(VECTORS_PATH)).expect("read the HPKE-PQ vectors");
    let mut parser = Parser(&text);
    let Json::Array(vectors) = parser.value() else {
        panic!("{VECTORS_PATH} is not an array")
    };
    assert_eq!(parser.0.trim(), "", "trailing data in {VECTORS_PATH}");

    let info = backend().info();
    let served = vectors.into_iter().enumerate().filter_map(|(i, vector)| {
        let ids = ["kem_id", "kdf_id", "aead_id"].map(|key| vector.number(key));
        let [kem_id, kdf_id, aead_id] = ids;
        // Registry entries without an HPKE codepoint are never selected.
        let is = |hpke_id: Option<u16>, wanted: u64| hpke_id.map(u64::from) == Some(wanted);
        let kem = KemId::registered().find(|k| is(k.hpke_id, kem_id))?.id;
        let kdf = KdfId::registered().find(|k| is(k.hpke_id, kdf_id))?.id;
        let aead = AeadId::registered().find(|a| is(a.hpke_id, aead_id))?.id;
        let served = vector.number("mode") == 0
            && info.kems.contains(&kem)
            && info.kdfs.contains(&kdf)
            && info.aeads.contains(&aead);
        served.then(|| Served {
            label: format!("vector {i} ({kem}, {kdf}, {aead})"),
            hpke_ids: (kem_id, kdf_id, aead_id),
            suite: Suite { kem, kdf, aead },
            vector,
        })
    });
    Some(served.collect())
}

fn eq(what: &str, got: &[u8], want: &[u8]) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what} differs"))
    }
}

/// Decapsulates `enc` with the imported key, opens every encryption in sequence and checks
/// every export. The error starts with what failed.
fn check(suite: Suite, v: &Json) -> Result<(), String> {
    let b: &dyn Backend = backend();
    let op = |what: &'static str| move |e: crate::Error| format!("{what}: {e}");
    let key = b
        .kem(suite.kem)
        .and_then(|kem| kem.import_decapsulation_key(KeyEncoding::Seed, &v.hex("skRm")))
        .map_err(op("seed import"))?;
    let mut receiver = setup_base_receiver(b, suite, &*key, &v.hex("enc"), &v.hex("info"))
        .map_err(op("setup_base_receiver"))?;
    for (seq, e) in v.array("encryptions").iter().enumerate() {
        let opened = receiver
            .open(&e.hex("aad"), &e.hex("ct"))
            .map_err(op("open"))?;
        eq(&format!("pt of encryption {seq}"), &opened, &e.hex("pt"))?;
    }
    for (i, x) in v.array("exports").iter().enumerate() {
        let len = usize::try_from(x.number("L")).expect("a small length");
        let got = receiver
            .export(&x.hex("exporter_context"), len)
            .map_err(op("export"))?;
        eq(
            &format!("export {i}"),
            got.expose_secret(),
            &x.hex("exported_value"),
        )?;
    }
    Ok(())
}

/// `cargo xtask kat` runs this test and the next by name.
#[test]
fn every_served_vector_opens() {
    let Some(served) = served_vectors() else {
        return;
    };
    for s in &served {
        check(s.suite, &s.vector).unwrap_or_else(|e| panic!("{}: {e}", s.label));
        let (encryptions, exports) = (s.vector.array("encryptions"), s.vector.array("exports"));
        assert!(
            !encryptions.is_empty() && !exports.is_empty(),
            "{}",
            s.label
        );
        println!(
            "{}: {} encryptions and {} exports match",
            s.label,
            encryptions.len(),
            exports.len()
        );
    }
    for ids in REQUIRED {
        assert!(
            served.iter().any(|s| s.hpke_ids == ids),
            "the vector with HPKE identifiers {ids:04X?} was not opened"
        );
    }
}

/// The check must catch a wrong ciphertext, plaintext, export or encapsulated key.
#[test]
fn wrong_values_are_detected() {
    let Some(served) = served_vectors() else {
        return;
    };
    assert!(!served.is_empty());
    for s in &served {
        for (path, what) in [
            (&["encryptions", "3", "ct"][..], "open"),
            (&["encryptions", "0", "pt"], "pt of encryption 0"),
            (&["exports", "1", "exported_value"], "export 1"),
            (&["enc"], "open"),
        ] {
            let err = check(s.suite, &s.vector.corrupt(path)).expect_err(what);
            assert!(err.starts_with(what), "{}, {what}: {err}", s.label);
        }
    }
}
