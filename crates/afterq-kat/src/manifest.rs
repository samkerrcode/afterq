//! `tests/vectors/manifest.json`: which files exist, their digests and provenance, and how
//! the algorithm names inside them map to registry identifiers.

use std::path::Path;

use afterq_core::{AeadId, HashId, KdfId, KemId, MacId};

use crate::json::Json;

/// Where a set of vector files came from.
#[derive(Debug, Clone)]
pub struct Source {
    /// Short name used by entries.
    pub key: String,
    /// Upstream repository or document.
    pub url: String,
    /// Commit, revision or publication the files were taken from.
    pub revision: String,
    /// Date the files were retrieved.
    pub retrieved: String,
}

/// A registry identifier named by the manifest, as `kind:0xNNNN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// A KEM.
    Kem(KemId),
    /// An AEAD.
    Aead(AeadId),
    /// A KDF.
    Kdf(KdfId),
    /// A MAC.
    Mac(MacId),
    /// A hash function.
    Hash(HashId),
}

impl Target {
    /// Parses `kem:0xFE41` and the like. The identifier must be registered.
    pub fn parse(text: &str) -> Result<Target, String> {
        let (kind, value) = text
            .split_once(':')
            .ok_or_else(|| format!("bad target {text:?}"))?;
        let digits = value
            .strip_prefix("0x")
            .ok_or_else(|| format!("bad target {text:?}"))?;
        let raw = u16::from_str_radix(digits, 16).map_err(|_| format!("bad target {text:?}"))?;
        let (target, registered) = match kind {
            "kem" => (
                Target::Kem(KemId::from_u16(raw)),
                KemId::from_u16(raw).is_registered(),
            ),
            "aead" => (
                Target::Aead(AeadId::from_u16(raw)),
                AeadId::from_u16(raw).is_registered(),
            ),
            "kdf" => (
                Target::Kdf(KdfId::from_u16(raw)),
                KdfId::from_u16(raw).is_registered(),
            ),
            "mac" => (
                Target::Mac(MacId::from_u16(raw)),
                MacId::from_u16(raw).is_registered(),
            ),
            "hash" => (
                Target::Hash(HashId::from_u16(raw)),
                HashId::from_u16(raw).is_registered(),
            ),
            _ => return Err(format!("unknown target kind in {text:?}")),
        };
        if registered {
            Ok(target)
        } else {
            Err(format!("{text} is not in the registry"))
        }
    }

    /// The registry name, such as `ML-KEM-768`.
    pub fn name(self) -> &'static str {
        match self {
            Target::Kem(id) => id.expect_info().name,
            Target::Aead(id) => id.expect_info().name,
            Target::Kdf(id) => id.expect_info().name,
            Target::Mac(id) => id.expect_info().name,
            Target::Hash(id) => id.expect_info().name,
        }
    }
}

/// One vector file.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Path relative to the vectors directory.
    pub path: String,
    /// Expected SHA-256 of the file, hex.
    pub sha256: String,
    /// Key of its [`Source`].
    pub source: String,
    /// Upstream URL of this exact file.
    pub url: String,
    /// The file format, which selects the runner.
    pub schema: String,
    /// Algorithm or parameter-set names used in the file, and their registry identifiers.
    pub map: Vec<(String, Target)>,
}

impl Entry {
    /// The target for a name used in the file, if the manifest maps it.
    pub fn target(&self, name: &str) -> Option<Target> {
        self.map.iter().find(|(n, _)| n == name).map(|(_, t)| *t)
    }

    /// The only target, for files that hold a single algorithm.
    pub fn single(&self) -> Result<(&str, Target), String> {
        match self.map.as_slice() {
            [(name, target)] => Ok((name, *target)),
            _ => Err(format!(
                "schema `{}` needs exactly one map entry",
                self.schema
            )),
        }
    }
}

/// The parsed manifest.
#[derive(Debug, Clone)]
pub struct Manifest {
    /// Sources by key.
    pub sources: Vec<Source>,
    /// Files, in run order.
    pub files: Vec<Entry>,
}

impl Manifest {
    /// Reads and checks `manifest.json` in `dir`.
    pub fn load(dir: &Path) -> Result<Manifest, String> {
        let path = dir.join("manifest.json");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let json = Json::parse(&text)?;
        if json.u64_field("manifest_version")? != 1 {
            return Err("unsupported manifest_version".into());
        }
        let mut sources = Vec::new();
        for (key, value) in json
            .field("sources")?
            .as_object()
            .ok_or("`sources` is not an object")?
        {
            sources.push(Source {
                key: key.clone(),
                url: value.str_field("url")?.to_owned(),
                revision: value.str_field("revision")?.to_owned(),
                retrieved: value.str_field("retrieved")?.to_owned(),
            });
        }
        let mut files = Vec::new();
        for item in json.array_field("files")? {
            let mut map = Vec::new();
            for (name, target) in item
                .field("map")?
                .as_object()
                .ok_or("`map` is not an object")?
            {
                let target = target.as_str().ok_or("map values are strings")?;
                map.push((name.clone(), Target::parse(target)?));
            }
            let entry = Entry {
                path: item.str_field("path")?.to_owned(),
                sha256: item.str_field("sha256")?.to_owned(),
                source: item.str_field("source")?.to_owned(),
                url: item.str_field("url")?.to_owned(),
                schema: item.str_field("schema")?.to_owned(),
                map,
            };
            if !sources.iter().any(|s| s.key == entry.source) {
                return Err(format!("{}: unknown source `{}`", entry.path, entry.source));
            }
            if entry.path.contains("..") || entry.path.starts_with('/') {
                return Err(format!(
                    "{}: path must stay inside the vectors directory",
                    entry.path
                ));
            }
            files.push(entry);
        }
        Ok(Manifest { sources, files })
    }
}
