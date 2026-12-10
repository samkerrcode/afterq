//! Reader for NIST CAVP `.rsp` files and the RFC transcriptions in the same format.
//!
//! Lines are `Name = value`; a blank line ends a record; `[Name = value]` sets a header
//! that applies to the records after it; `#` starts a comment. CRLF line endings are
//! accepted, as the NIST files use them.

/// One record and the header in force where it appears.
#[derive(Debug, Clone, Default)]
pub struct Record {
    /// `[Name = value]` headers in force.
    pub header: Vec<(String, String)>,
    /// The record's fields, in order.
    pub fields: Vec<(String, String)>,
}

impl Record {
    /// The value of field `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// A required field.
    pub fn field(&self, name: &str) -> Result<&str, String> {
        self.get(name)
            .ok_or_else(|| format!("missing field `{name}`"))
    }

    /// A required hex field, decoded.
    pub fn hex(&self, name: &str) -> Result<Vec<u8>, String> {
        crate::hex::decode(self.field(name)?).map_err(|e| format!("field `{name}`: {e}"))
    }

    /// The value of header `name`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.header
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Parses a file into records.
pub fn parse(text: &str) -> Result<Vec<Record>, String> {
    let mut records = Vec::new();
    let mut header: Vec<(String, String)> = Vec::new();
    let mut current = Record::default();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r').trim();
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !current.fields.is_empty() {
                records.push(std::mem::take(&mut current));
            }
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let (k, v) = split(inner).ok_or_else(|| format!("line {}: bad header", n + 1))?;
            header.retain(|(name, _)| name != &k);
            header.push((k, v));
            continue;
        }
        let (k, v) =
            split(line).ok_or_else(|| format!("line {}: expected `Name = value`", n + 1))?;
        if current.fields.is_empty() {
            current.header = header.clone();
        }
        current.fields.push((k, v));
    }
    if !current.fields.is_empty() {
        records.push(current);
    }
    Ok(records)
}

fn split(line: &str) -> Option<(String, String)> {
    let (k, v) = line.split_once('=')?;
    Some((k.trim().to_owned(), v.trim().to_owned()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_records_and_headers() {
        let text = "# comment\r\n[L = 32]\r\n\r\nLen = 0\r\nMsg = 00\r\nMD = ab\r\n\r\nLen = 8\nMsg = d3\nMD = cd\n";
        let records = super::parse(text).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].header("L"), Some("32"));
        assert_eq!(records[1].get("Msg"), Some("d3"));
        assert_eq!(records[1].hex("MD").unwrap(), vec![0xCD]);
    }
}
