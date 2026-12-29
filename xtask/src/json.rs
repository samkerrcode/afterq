//! A small JSON reader for the output of `cargo metadata` and for the golden vectors, so that
//! xtask stays std-only. It accepts RFC 8259 JSON; numbers are kept as their source text.

use std::ops::Range;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn parse(text: &str) -> Result<Json, String> {
        let mut parser = Parser {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let value = parser.value(0)?;
        parser.whitespace();
        if parser.pos != parser.bytes.len() {
            return Err(parser.error("trailing characters"));
        }
        Ok(value)
    }

    /// The member `key` of an object, or `None`.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }
}

/// `text` as a JSON string, with quotes.
pub fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A member of a top-level object: its name, its value and, for an array, the byte range of
/// each item in the source text.
pub struct Member {
    pub name: String,
    pub value: Json,
    pub items: Vec<Range<usize>>,
}

/// The members of `text`, which must be one JSON object, in order. Duplicates are kept.
pub fn members(text: &str) -> Result<Vec<Member>, String> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    parser.whitespace();
    if parser.bytes.get(parser.pos) != Some(&b'{') {
        return Err(parser.error("expected an object"));
    }
    let mut members = Vec::new();
    parser.members(|parser, name| {
        parser.whitespace();
        let mut items = Vec::new();
        let value = if parser.bytes.get(parser.pos) == Some(&b'[') {
            Json::Array(parser.items(1, &mut items)?)
        } else {
            parser.value(1)?
        };
        members.push(Member { name, value, items });
        Ok(())
    })?;
    parser.whitespace();
    if parser.pos != parser.bytes.len() {
        return Err(parser.error("trailing characters"));
    }
    Ok(members)
}

/// Deeper nesting than `cargo metadata` ever produces is refused rather than overflowing the
/// stack.
const MAX_DEPTH: usize = 128;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn error(&self, what: &str) -> String {
        format!("invalid JSON at byte {}: {what}", self.pos)
    }

    fn whitespace(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.bytes.get(self.pos) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, literal: &str) -> bool {
        if self.bytes[self.pos..].starts_with(literal.as_bytes()) {
            self.pos += literal.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_DEPTH {
            return Err(self.error("nested too deeply"));
        }
        self.whitespace();
        match self.bytes.get(self.pos) {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Json::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ if self.eat("null") => Ok(Json::Null),
            _ if self.eat("true") => Ok(Json::Bool(true)),
            _ if self.eat("false") => Ok(Json::Bool(false)),
            _ => Err(self.error("expected a value")),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, String> {
        let mut members = Vec::new();
        self.members(|parser, name| {
            members.push((name, parser.value(depth + 1)?));
            Ok(())
        })?;
        Ok(Json::Object(members))
    }

    /// The object at `pos`; `member` reads each value, given its name.
    fn members(
        &mut self,
        mut member: impl FnMut(&mut Self, String) -> Result<(), String>,
    ) -> Result<(), String> {
        self.pos += 1;
        self.whitespace();
        if self.eat("}") {
            return Ok(());
        }
        loop {
            self.whitespace();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(self.error("expected a member name"));
            }
            let name = self.string()?;
            self.whitespace();
            if !self.eat(":") {
                return Err(self.error("expected ':'"));
            }
            member(self, name)?;
            self.whitespace();
            if self.eat("}") {
                return Ok(());
            }
            if !self.eat(",") {
                return Err(self.error("expected ',' or '}'"));
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, String> {
        self.items(depth, &mut Vec::new()).map(Json::Array)
    }

    /// The items of the array at `pos`; `spans` gets the byte range of each.
    fn items(&mut self, depth: usize, spans: &mut Vec<Range<usize>>) -> Result<Vec<Json>, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.whitespace();
        if self.eat("]") {
            return Ok(items);
        }
        loop {
            self.whitespace();
            let start = self.pos;
            items.push(self.value(depth + 1)?);
            spans.push(start..self.pos);
            self.whitespace();
            if self.eat("]") {
                return Ok(items);
            }
            if !self.eat(",") {
                return Err(self.error("expected ',' or ']'"));
            }
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        let digits = |p: &mut Self| {
            let from = p.pos;
            while p.bytes.get(p.pos).is_some_and(u8::is_ascii_digit) {
                p.pos += 1;
            }
            p.pos > from
        };
        self.eat("-");
        if !self.eat("0") && !digits(self) {
            return Err(self.error("expected digits"));
        }
        if self.eat(".") && !digits(self) {
            return Err(self.error("expected digits after '.'"));
        }
        if self.eat("e") || self.eat("E") {
            let _ = self.eat("+") || self.eat("-");
            if !digits(self) {
                return Err(self.error("expected an exponent"));
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ASCII");
        Ok(Json::Number(text.to_owned()))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let hex = self
            .bytes
            .get(self.pos..self.pos + 4)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .ok_or_else(|| self.error("expected four hex digits"))?;
        self.pos += 4;
        Ok(hex)
    }

    fn string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let Some(&byte) = self.bytes.get(self.pos) else {
                return Err(self.error("unterminated string"));
            };
            self.pos += 1;
            match byte {
                b'"' => break,
                b'\\' => {
                    let Some(&escape) = self.bytes.get(self.pos) else {
                        return Err(self.error("unterminated escape"));
                    };
                    self.pos += 1;
                    let c = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let high = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&high) {
                                if !self.eat("\\u") {
                                    return Err(self.error("unpaired surrogate"));
                                }
                                let low = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return Err(self.error("unpaired surrogate"));
                                }
                                0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
                            } else {
                                high
                            };
                            char::from_u32(code).ok_or_else(|| self.error("invalid code point"))?
                        }
                        _ => return Err(self.error("unknown escape")),
                    };
                    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                }
                0x00..=0x1F => return Err(self.error("control character in a string")),
                _ => out.push(byte),
            }
        }
        String::from_utf8(out).map_err(|_| self.error("invalid UTF-8"))
    }
}

#[cfg(test)]
mod tests {
    use super::{Json, members, quote};

    #[test]
    fn parses_cargo_metadata_shapes() {
        let json = Json::parse(
            r#" {"packages":[{"name":"a\u00e9\ud83d\ude00","publish":[],"n":-1.5e+3,"x":null,"t":true}],"v":1} "#,
        )
        .unwrap();
        let package = &json.get("packages").unwrap().as_array().unwrap()[0];
        assert_eq!(package.get("name").unwrap().as_str(), Some("aé😀"));
        assert_eq!(package.get("publish"), Some(&Json::Array(vec![])));
        assert_eq!(package.get("n"), Some(&Json::Number("-1.5e+3".into())));
        assert_eq!(package.get("x"), Some(&Json::Null));
        assert_eq!(package.get("t"), Some(&Json::Bool(true)));
        assert_eq!(json.get("missing"), None);
    }

    #[test]
    fn members_give_the_exact_bytes_of_array_items() {
        let text = " {\"a\": [ {\"n\": [1, 2]} ,\n\"x\" ], \"b\": {\"c\": []}, \"a\": []}\n";
        let members = members(text).unwrap();
        let names: Vec<&str> = members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "a"]);
        let items: Vec<&str> = members[0].items.iter().map(|i| &text[i.clone()]).collect();
        assert_eq!(items, ["{\"n\": [1, 2]}", "\"x\""]);
        assert!(members[1].items.is_empty());
        for bad in ["", "[]", "{\"a\": [1,]}", "{} {}", "{\"a\"}"] {
            assert!(super::members(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn quoted_strings_read_back() {
        for text in ["", "a b", "C:\\x \"y\"", "tab\t line\n bell\u{7}", "é😀"] {
            assert_eq!(Json::parse(&quote(text)), Ok(Json::String(text.into())));
        }
    }

    #[test]
    fn rejects_malformed_input() {
        for bad in [
            "",
            "{",
            "[1,]",
            "{\"a\" 1}",
            "\"\\ud800\"",
            "\"a\nb\"",
            "01x",
            "[1] 2",
            "tru",
            &"[".repeat(1000),
        ] {
            assert!(Json::parse(bad).is_err(), "accepted {bad:?}");
        }
    }
}
