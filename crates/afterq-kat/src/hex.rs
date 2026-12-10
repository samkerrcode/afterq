//! Hex encoding for test vectors.

/// Decodes a hex string (either case). Fails on odd length or non-hex characters.
pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string ({} digits)", bytes.len()));
    }
    let nibble = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(format!("non-hex character {:?}", c as char)),
        }
    };
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs
        .iter()
        .map(|&[high, low]| Ok((nibble(high)? << 4) | nibble(low)?))
        .collect()
}

/// Encodes bytes as lowercase hex.
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0x0F)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn round_trip() {
        assert_eq!(super::decode("00ffA0").unwrap(), vec![0x00, 0xFF, 0xA0]);
        assert_eq!(super::encode(&[0x00, 0xFF, 0xA0]), "00ffa0");
        assert!(super::decode("abc").is_err());
        assert!(super::decode("zz").is_err());
    }
}
