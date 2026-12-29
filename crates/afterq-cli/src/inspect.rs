//! `afterq inspect`: describes an encrypted file or a key file without decrypting anything,
//! with the status of every algorithm it names (ROADMAP Phase 2). For one half of a key pair it
//! also says whether the other half belongs to it (issue #28).

use std::fmt::Write as _;
use std::io::{self, BufRead, Read};
use std::path::Path;

use afterq::armor::Label;
use afterq::format::{Header, PREAMBLE_LEN, header_len_from_preamble};
use afterq::io::ArmorReader;
use afterq::registry::KemInfo;
use afterq::{PublicKey, SecretKey, Status, Suite};

use crate::recovery::{Half, describe_pair};
use crate::{MAX_KEY_FILE, describe, peek_input, raw_input, read_key_file};

fn status(s: Status) -> String {
    format!("[{s}]")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn run(input: Option<&Path>) -> Result<(), String> {
    // The first bytes in full, even from a pipe that delivers them a few at a time.
    let (head, reader) = peek_input(raw_input(input)?)?;
    match Label::detect(&head) {
        Some(Label::PublicKey) => {
            let text = read_key_text(reader)?;
            let key = PublicKey::from_armor(text.expose_secret()).map_err(describe)?;
            println!("AfterQ public key");
            key_lines(
                key.kem().expect_info(),
                &key.fingerprint().to_string(),
                key.key_id(),
            );
            describe_pair(input, &key, Half::Public);
            Ok(())
        }
        Some(Label::SecretKey) => {
            let text = read_key_text(reader)?;
            let key = SecretKey::from_armor(text.expose_secret()).map_err(describe)?;
            println!("AfterQ secret key (its contents are not shown)");
            key_lines(
                key.kem().expect_info(),
                &key.fingerprint().to_string(),
                key.key_id(),
            );
            describe_pair(input, key.public_key(), Half::Secret);
            Ok(())
        }
        Some(Label::EncryptedFile) => envelope(
            Box::new(ArmorReader::new(reader, Label::EncryptedFile)),
            true,
        ),
        _ => envelope(Box::new(reader), false),
    }
}

fn read_key_text(reader: Box<dyn BufRead>) -> Result<afterq::SecretVec, String> {
    read_key_file(reader, MAX_KEY_FILE).map_err(|e| format!("read: {e}"))
}

fn key_lines(kem: &KemInfo, fingerprint: &str, key_id: &[u8]) {
    println!(
        "  KEM:         {} (0x{:04X}, {}) {}",
        kem.name,
        kem.id.to_u16(),
        kem.class,
        status(kem.status)
    );
    let suites: Vec<&str> = Suite::ALL
        .iter()
        .copied()
        .filter(|s| s.allows_recipient(kem.id))
        .map(Suite::cli_name)
        .collect();
    println!("  sealable by: {}", suites.join(", "));
    println!("  fingerprint: {fingerprint}");
    println!("  key ID:      {}", hex(key_id));
}

fn read_error(e: &io::Error) -> String {
    match afterq::io::afterq_error(e) {
        Some(inner) => describe(inner),
        None if e.kind() == io::ErrorKind::UnexpectedEof => {
            "not a valid AfterQ file (it ends inside the header)".into()
        }
        None => format!("read: {e}"),
    }
}

fn envelope(mut reader: Box<dyn Read>, armored: bool) -> Result<(), String> {
    let mut header = vec![0u8; PREAMBLE_LEN];
    reader.read_exact(&mut header).map_err(|e| read_error(&e))?;
    let len = header_len_from_preamble(&header).map_err(describe)?;
    header.resize(len, 0);
    reader
        .read_exact(&mut header[PREAMBLE_LEN..])
        .map_err(|e| read_error(&e))?;
    let parsed = Header::parse_detached(&header).map_err(describe)?;
    let payload_len = io::copy(&mut reader, &mut io::sink()).map_err(|e| read_error(&e))?;

    let fixed = parsed.fixed();
    let profile = parsed.profile();
    let aead = profile.aead.expect_info();
    let chunk = 1u64 << fixed.chunk_log2;
    let chunk_ct = chunk + aead.tag_len as u64;
    let chunks = payload_len.div_ceil(chunk_ct).max(1);
    println!(
        "AfterQ encrypted file{} (format PQE1, provisional)",
        if armored { ", armored" } else { "" }
    );
    println!(
        "  header:      {} bytes, authenticated by header_mac (not checked: that needs a key)",
        parsed.len()
    );
    println!("  payload:     {payload_len} bytes, about {chunks} chunk(s) of up to {chunk} bytes");
    let suites: Vec<&str> = Suite::ALL
        .iter()
        .copied()
        .filter(|s| s.spec().profile == profile.id)
        .map(Suite::cli_name)
        .collect();
    println!(
        "  profile:     {} (0x{:04X}) {}{}",
        profile.name,
        profile.id.to_u16(),
        status(profile.status()),
        if suites.is_empty() {
            String::new()
        } else {
            format!(", the profile of suite {}", suites.join(", "))
        }
    );
    let kdf = profile.kdf.expect_info();
    let mac = profile.mac.expect_info();
    println!(
        "               KDF {} {}, AEAD {} {}, MAC {} {}",
        kdf.name,
        status(kdf.status),
        aead.name,
        status(aead.status),
        mac.name,
        status(mac.status)
    );
    println!("  recipients:  {}", parsed.stanzas().len());
    for (i, stanza) in parsed.stanzas().iter().enumerate() {
        match &stanza.hpke {
            Some(s) => {
                let kem = match s.kem.info() {
                    Some(k) => format!("{} ({}) {}", k.name, k.class, status(k.status)),
                    None => format!("{} [unknown]", s.kem),
                };
                let alg = |name: String, st: Option<Status>| match st {
                    Some(st) => format!("{name} {}", status(st)),
                    None => format!("{name} [unknown]"),
                };
                println!("    {}. HPKE  KEM {kem}", i + 1);
                println!(
                    "             wrap {}, {}",
                    alg(s.kdf.to_string(), s.kdf.info().map(|k| k.status)),
                    alg(s.aead.to_string(), s.aead.info().map(|a| a.status))
                );
                println!("             key ID {}", hex(&s.key_id));
            }
            None => println!(
                "    {}. {} ({} bytes; skipped by this version)",
                i + 1,
                stanza.stanza_type,
                stanza.body.len()
            ),
        }
    }
    if parsed.extensions().is_empty() {
        println!("  extensions:  none");
    } else {
        println!("  extensions:");
        for e in parsed.extensions() {
            println!(
                "    {} ({} bytes{})",
                e.extension_type,
                e.body.len(),
                if e.extension_type.is_critical() {
                    ", critical"
                } else {
                    ""
                }
            );
        }
    }
    println!("Nothing was decrypted. The header is unauthenticated until a key opens it.");
    Ok(())
}
