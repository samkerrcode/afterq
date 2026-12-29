//! Armor: a text form for key records and envelopes (SPEC.md § 5.5, decision D2.2).
//!
//! The encoding is the "strict" textual encoding of RFC 7468 (§ 3) narrowed to exactly one
//! form, the same choice age makes for its armor: a `BEGIN` line, the base64 of the data
//! (RFC 4648 § 4, standard alphabet, with padding) in lines of exactly 64 characters except
//! the last, which has 4 to 64, then an `END` line. Every line ends with a single LF. No
//! other text, no headers, no CR, no spaces, no characters before `BEGIN` or after `END`,
//! and the unused bits of the last base64 group are zero. A decoder rejects anything else
//! with [`Error::Malformed`], so every byte string has exactly one armored form and a
//! decoded input re-encodes to the identical text.
//!
//! [`encode`] and [`decode`] work on whole values (key files, small envelopes).
//! [`Encoder`] and [`Decoder`] work a line at a time, so an armored envelope can be
//! streamed in constant memory (the `std` adapters in `afterq::io` use them).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use afterq_core::{Error, Result};
use zeroize::Zeroize;

/// Characters per full base64 line.
pub const LINE_LEN: usize = 64;
/// Bytes per full base64 line.
const LINE_BYTES: usize = LINE_LEN / 4 * 3;
/// The longest line a decoder accepts, its LF included: a full data line. A line reader
/// can stop reading a line past this length.
pub const MAX_LINE_LEN: usize = LINE_LEN + 1;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// What an armored text holds. The label is part of the text, so a public key can never be
/// read as a secret key or an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Label {
    /// A public key record (SPEC.md § 5.3).
    PublicKey,
    /// A secret key record (SPEC.md § 5.3).
    SecretKey,
    /// An attached `PQE1` object.
    EncryptedFile,
}

impl Label {
    /// Every label. A slice, so that a new label does not change its type.
    pub const ALL: &'static [Label] = &[Label::PublicKey, Label::SecretKey, Label::EncryptedFile];

    /// The label text between `BEGIN ` and the closing dashes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Label::PublicKey => "AFTERQ PUBLIC KEY",
            Label::SecretKey => "AFTERQ SECRET KEY",
            Label::EncryptedFile => "AFTERQ ENCRYPTED FILE",
        }
    }

    fn line(self, kind: &str) -> String {
        let mut line = String::with_capacity(32);
        line.push_str("-----");
        line.push_str(kind);
        line.push(' ');
        line.push_str(self.as_str());
        line.push_str("-----\n");
        line
    }

    /// The `BEGIN` line, with its LF.
    pub fn begin_line(self) -> String {
        self.line("BEGIN")
    }

    /// The `END` line, with its LF.
    pub fn end_line(self) -> String {
        self.line("END")
    }

    /// The label whose `BEGIN` line `text` starts with, if any. Only a hint for choosing a
    /// decoder: the decoder still checks everything.
    pub fn detect(text: &[u8]) -> Option<Label> {
        Label::ALL
            .iter()
            .copied()
            .find(|label| text.starts_with(label.begin_line().as_bytes()))
    }
}

/// The length of the armored form of `len` bytes.
pub fn encoded_len(label: Label, len: usize) -> usize {
    let chars = len.div_ceil(3) * 4;
    let lines = chars.div_ceil(LINE_LEN);
    label.begin_line().len() + chars + lines + label.end_line().len()
}

/// Encodes one group of 1 to 3 bytes as 4 characters, padded with `=`.
fn encode_group(input: &[u8], out: &mut String) {
    let b0 = input[0];
    let b1 = input.get(1).copied().unwrap_or(0);
    let b2 = input.get(2).copied().unwrap_or(0);
    let sextets = [
        b0 >> 2,
        ((b0 & 0x03) << 4) | (b1 >> 4),
        ((b1 & 0x0F) << 2) | (b2 >> 6),
        b2 & 0x3F,
    ];
    for (i, sextet) in sextets.into_iter().enumerate() {
        if i <= input.len() {
            out.push(char::from(ALPHABET[usize::from(sextet)]));
        } else {
            out.push('=');
        }
    }
}

/// Encodes data a line at a time: [`Encoder::update`] emits every complete 64-character
/// line, [`Encoder::finish`] the last line and the `END` line.
///
/// It holds back up to one line's worth of the data, which may be secret (a secret key
/// record): that scratch is wiped as each line is written and when the encoder is dropped,
/// and `Debug` shows only the label. The text it appends to the caller's `String` is the
/// caller's to wipe.
pub struct Encoder {
    label: Label,
    pending: Vec<u8>,
    started: bool,
}

impl Encoder {
    /// An encoder for `label`.
    pub fn new(label: Label) -> Self {
        Self {
            label,
            pending: Vec::with_capacity(LINE_BYTES),
            started: false,
        }
    }

    fn begin(&mut self, out: &mut String) {
        if !self.started {
            out.push_str(&self.label.begin_line());
            self.started = true;
        }
    }

    fn line(bytes: &[u8], out: &mut String) {
        for group in bytes.chunks(3) {
            encode_group(group, out);
        }
        out.push('\n');
    }

    /// Appends the text for `data` to `out`, holding back at most one line's worth.
    pub fn update(&mut self, mut data: &[u8], out: &mut String) {
        self.begin(out);
        while !data.is_empty() {
            let take = (LINE_BYTES - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            // A full line is written only once more data follows, so that `finish` always
            // has a non-empty last line to write.
            if self.pending.len() == LINE_BYTES && !data.is_empty() {
                Self::line(&self.pending, out);
                self.pending.as_mut_slice().zeroize();
                self.pending.clear();
            }
        }
    }

    /// Appends the last line and the `END` line. Fails with [`Error::InvalidLength`] if no
    /// data was given: an armored text always holds at least one byte.
    pub fn finish(mut self, out: &mut String) -> Result<()> {
        if self.pending.is_empty() {
            return Err(Error::InvalidLength);
        }
        self.begin(out);
        Self::line(&self.pending, out);
        out.push_str(&self.label.end_line());
        Ok(())
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        // The capacity is exactly one line, never reallocated: this wipes every copy.
        self.pending.as_mut_slice().zeroize();
        self.pending.spare_capacity_mut().zeroize();
    }
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the held-back bytes: they can be part of a secret key record.
        f.debug_struct("Encoder")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

/// The armored form of `data`. Fails with [`Error::InvalidLength`] if `data` is empty.
pub fn encode(label: Label, data: &[u8]) -> Result<String> {
    let mut out = String::with_capacity(encoded_len(label, data.len()));
    let mut encoder = Encoder::new(label);
    encoder.update(data, &mut out);
    encoder.finish(&mut out)?;
    Ok(out)
}

fn value(c: u8) -> Option<u32> {
    let v = match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Expecting the `BEGIN` line.
    Begin,
    /// Expecting a data line; `seen` is whether one has been read.
    Body { seen: bool },
    /// After a short or padded line: only the `END` line may follow.
    End,
    /// After the `END` line: nothing may follow.
    Done,
}

/// Decodes armored text a line at a time, strictly (SPEC.md § 5.5). Feed every line,
/// including its LF, to [`Decoder::line`]; at end of input, [`Decoder::finish`] checks that
/// the `END` line was the last thing read. Any departure from the one canonical form is
/// [`Error::Malformed`], and the decoder stays failed.
#[derive(Debug)]
pub struct Decoder {
    label: Label,
    state: State,
    failed: bool,
}

impl Decoder {
    /// A decoder for `label`.
    pub fn new(label: Label) -> Self {
        Self {
            label,
            state: State::Begin,
            failed: false,
        }
    }

    /// Whether the `END` line has been read.
    pub fn is_done(&self) -> bool {
        self.state == State::Done && !self.failed
    }

    /// Takes one line, its LF included, and appends any decoded bytes to `out`.
    pub fn line(&mut self, line: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let result = self.step(line, out);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn step(&mut self, line: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if self.failed {
            return Err(Error::Malformed);
        }
        let text = line.strip_suffix(b"\n").ok_or(Error::Malformed)?;
        match self.state {
            State::Begin => {
                if line != self.label.begin_line().as_bytes() {
                    return Err(Error::Malformed);
                }
                self.state = State::Body { seen: false };
            }
            State::Body { seen } if text.first() == Some(&b'-') => {
                if !seen || line != self.label.end_line().as_bytes() {
                    return Err(Error::Malformed);
                }
                self.state = State::Done;
            }
            State::Body { .. } => {
                let last = decode_line(text, out)?;
                self.state = if last {
                    State::End
                } else {
                    State::Body { seen: true }
                };
            }
            State::End => {
                if line != self.label.end_line().as_bytes() {
                    return Err(Error::Malformed);
                }
                self.state = State::Done;
            }
            State::Done => return Err(Error::Malformed),
        }
        Ok(())
    }

    /// At end of input: succeeds only if the `END` line was the last line read.
    pub fn finish(self) -> Result<()> {
        if self.is_done() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// Decodes one data line (without its LF) and says whether it must be the last: shorter
/// than a full line, or padded.
fn decode_line(text: &[u8], out: &mut Vec<u8>) -> Result<bool> {
    if text.is_empty() || text.len() > LINE_LEN || !text.len().is_multiple_of(4) {
        return Err(Error::Malformed);
    }
    let groups = text.len() / 4;
    let mut padded = false;
    for (g, group) in text.chunks(4).enumerate() {
        let pad = group.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && g + 1 != groups) {
            return Err(Error::Malformed);
        }
        let mut n = 0u32;
        for &c in &group[..4 - pad] {
            n = (n << 6) | value(c).ok_or(Error::Malformed)?;
        }
        n <<= 6 * pad;
        let bytes = n.to_be_bytes();
        match pad {
            0 => out.extend_from_slice(&bytes[1..4]),
            // The unused low bits must be zero: one encoding per value.
            1 if n & 0xFF == 0 => out.extend_from_slice(&bytes[1..3]),
            2 if n & 0xFFFF == 0 => out.push(bytes[1]),
            _ => return Err(Error::Malformed),
        }
        padded = pad > 0;
    }
    Ok(padded || text.len() < LINE_LEN)
}

/// Decodes a complete armored text. `text` must be exactly the canonical form: one `BEGIN`
/// line for `label`, the data lines and one `END` line, each ending in LF, and nothing
/// else. The caller bounds the length of `text`.
///
/// The output is reserved once, at its largest possible size, and wiped if decoding fails,
/// so a rejected secret key leaves no decoded copy behind.
pub fn decode(label: Label, text: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let result = decode_into(label, text, &mut out);
    if result.is_err() {
        out.as_mut_slice().zeroize();
        out.clear();
    }
    result.map(|()| out)
}

fn decode_into(label: Label, text: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut decoder = Decoder::new(label);
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|&b| b == b'\n')
            .ok_or(Error::Malformed)?;
        let (line, tail) = rest.split_at(end + 1);
        decoder.line(line, out)?;
        rest = tail;
    }
    decoder.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use std::format;

    fn data(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i * 37 % 256).unwrap())
            .collect()
    }

    #[test]
    fn rfc4648_test_vectors() {
        // RFC 4648 § 10, in armor.
        for (input, expected) in [
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            let text = encode(Label::PublicKey, input.as_bytes()).unwrap();
            assert_eq!(
                text,
                format!(
                    "-----BEGIN AFTERQ PUBLIC KEY-----\n{expected}\n-----END AFTERQ PUBLIC KEY-----\n"
                )
            );
            assert_eq!(
                decode(Label::PublicKey, text.as_bytes()).unwrap(),
                input.as_bytes()
            );
        }
    }

    #[test]
    fn round_trips_and_line_layout() {
        for len in [1, 2, 3, 47, 48, 49, 95, 96, 97, 1000, 1216] {
            let d = data(len);
            let text = encode(Label::EncryptedFile, &d).unwrap();
            assert_eq!(text.len(), encoded_len(Label::EncryptedFile, len), "{len}");
            let lines: Vec<&str> = text.lines().collect();
            for body in &lines[1..lines.len() - 2] {
                assert_eq!(body.len(), 64, "{len}");
            }
            let last = lines[lines.len() - 2];
            assert!((4..=64).contains(&last.len()), "{len}");
            assert_eq!(decode(Label::EncryptedFile, text.as_bytes()).unwrap(), d);
            // Streaming in pieces gives the same text.
            let mut streamed = String::new();
            let mut e = Encoder::new(Label::EncryptedFile);
            for piece in d.chunks(7) {
                e.update(piece, &mut streamed);
            }
            e.finish(&mut streamed).unwrap();
            assert_eq!(streamed, text);
        }
        assert_eq!(
            encode(Label::SecretKey, b"").unwrap_err(),
            Error::InvalidLength
        );
    }

    #[test]
    fn only_the_canonical_form_is_accepted() {
        let good = encode(Label::SecretKey, &data(100)).unwrap();
        let reject = |text: &str| {
            assert_eq!(
                decode(Label::SecretKey, text.as_bytes()).unwrap_err(),
                Error::Malformed,
                "{text:?}"
            );
        };
        // Another label, or a public key read as a secret key.
        reject(&good.replace("SECRET", "PUBLIC"));
        reject(&encode(Label::PublicKey, &data(100)).unwrap());
        // CR, spaces, text before or after, missing final LF, an extra blank line.
        reject(&good.replace('\n', "\r\n"));
        reject(&format!(" {good}"));
        reject(&format!("comment\n{good}"));
        reject(&format!("{good}\n"));
        reject(&format!("{good}x"));
        reject(good.strip_suffix('\n').unwrap());
        reject(&good.replacen("-----\n", "-----\n\n", 1));
        // A data line of another length: rewrap the body at 76 columns.
        let lines: Vec<&str> = good.lines().collect();
        let body: String = lines[1..lines.len() - 1].concat();
        let wrapped: Vec<String> = body
            .as_bytes()
            .chunks(76)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect();
        reject(&format!(
            "{}\n{}\n{}\n",
            lines[0],
            wrapped.join("\n"),
            lines[lines.len() - 1]
        ));
        // A short line followed by more data.
        reject(&format!(
            "{}\nZm8=\nZm9v\n{}\n",
            lines[0],
            lines[lines.len() - 1]
        ));
        // Non-zero padding bits ("Zh==" decodes to "f" with stray bits), bad characters,
        // padding in the middle, missing padding, an empty body.
        for body in [
            "Zh==",
            "Zm9=",
            "Zm8-",
            "Zm9v Zg==",
            "Zg==Zg==",
            "Zg",
            "Zm9vY",
        ] {
            reject(&format!(
                "{}\n{body}\n{}\n",
                lines[0],
                lines[lines.len() - 1]
            ));
        }
        reject(&format!("{}\n{}\n", lines[0], lines[lines.len() - 1]));
        // URL-safe alphabet.
        let dashes = encode(Label::SecretKey, &[0xFB, 0xFF]).unwrap();
        assert!(dashes.contains("+/8="));
        reject(&dashes.replace("+/8=", "-_8="));
    }

    /// Review finding (Phase 2 PR): `Encoder` derived `Debug` over its held-back bytes, so
    /// formatting one fed part of a secret key record printed key material.
    #[test]
    fn encoder_debug_shows_no_data() {
        let secret = b"\xA5 TOP-SECRET-KEY-BYTES \x5A";
        let mut e = Encoder::new(Label::SecretKey);
        let mut out = String::new();
        e.update(secret, &mut out);
        let shown = format!("{e:?}");
        assert_eq!(shown, "Encoder { label: SecretKey, .. }");
        assert!(!shown.contains("TOP-SECRET"));
        // Nor any byte of it in decimal, as a derived Vec<u8> Debug would print.
        assert!(!shown.contains("165") && !shown.contains("90"), "{shown}");
    }

    #[test]
    fn decoder_fails_stays_failed_and_detects_labels() {
        let text = encode(Label::PublicKey, &[1, 2, 3]).unwrap();
        assert_eq!(Label::detect(text.as_bytes()), Some(Label::PublicKey));
        assert_eq!(Label::detect(b"PQE1"), None);
        let mut d = Decoder::new(Label::PublicKey);
        let mut out = vec![];
        assert!(d.line(b"garbage\n", &mut out).is_err());
        assert!(
            d.line(text.lines().next().unwrap().as_bytes(), &mut out)
                .is_err()
        );
        assert!(d.finish().is_err());
        // Every BEGIN and END line fits the line limit.
        for &label in Label::ALL {
            assert!(label.begin_line().len() <= MAX_LINE_LEN);
            assert!(label.end_line().len() <= MAX_LINE_LEN);
        }
    }
}
