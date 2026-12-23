//! Zero-dependency JSON parser, shared by `wisp session` input lines and OCI
//! image metadata. Image manifests and configs are untrusted, so nesting depth
//! is bounded and every error is returned rather than panicking.
use std::collections::BTreeMap;

/// Deepest array/object nesting accepted. OCI documents need fewer than 10.
const MAX_DEPTH: usize = 64;

#[derive(Debug, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        match self {
            JsonVal::Obj(map) => map.get(key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Arr(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonVal::Int(n) => Some(*n),
            _ => None,
        }
    }
}

/// Parse one complete JSON document; trailing non-space data is an error.
pub fn parse(text: &str) -> Result<JsonVal, String> {
    let mut parser = JsonParser::new(text);
    let value = parser.parse_value()?;
    if parser.peek().is_some() {
        return Err("trailing data after JSON value".into());
    }
    Ok(value)
}

pub struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    pub fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    pub fn parse_value(&mut self) -> Result<JsonVal, String> {
        match self.peek() {
            Some(b'{') => self.nested(Self::parse_object),
            Some(b'[') => self.nested(Self::parse_array),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true").map(|()| JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false").map(|()| JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null").map(|()| JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err("invalid JSON value".into()),
        }
    }

    fn nested(&mut self, parse: fn(&mut Self) -> Result<JsonVal, String>) -> Result<JsonVal, String> {
        if self.depth >= MAX_DEPTH {
            return Err(format!("JSON nesting deeper than {MAX_DEPTH}"));
        }
        self.depth += 1;
        let result = parse(self);
        self.depth -= 1;
        result
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal".into())
        }
    }

    fn digits(&mut self) {
        while self.bytes.get(self.pos).is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let start = self.pos;
        let mut is_float = false;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        self.digits();
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_float = true;
            self.pos += 1;
            self.digits();
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            self.digits();
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid JSON number")?;
        if is_float {
            s.parse::<f64>()
                .map(JsonVal::Float)
                .map_err(|_| "invalid JSON float".into())
        } else {
            s.parse::<i64>()
                .map(JsonVal::Int)
                .map_err(|_| "invalid JSON integer".into())
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let hex = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated \\u escape")?;
        let hex = std::str::from_utf8(hex).map_err(|_| "invalid \\u escape")?;
        let code = u32::from_str_radix(hex, 16).map_err(|_| "invalid \\u escape")?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("expected JSON string".into());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or("unterminated JSON escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let mut code = self.hex4()?;
                        if (0xd800..0xdc00).contains(&code) {
                            // A high surrogate must be followed by \u and a low one.
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("unpaired surrogate in \\u escape".into());
                            }
                            self.pos += 2;
                            let low = self.hex4()?;
                            if !(0xdc00..0xe000).contains(&low) {
                                return Err("unpaired surrogate in \\u escape".into());
                            }
                            code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                        }
                        let ch = char::from_u32(code).ok_or("invalid Unicode scalar in \\u")?;
                        out.push(ch);
                    }
                    _ => return Err("unknown JSON escape sequence".into()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character in JSON string".into());
            } else {
                // Copy a whole UTF-8 character from the input (already valid
                // UTF-8, since the input is a &str).
                self.pos -= 1;
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string")?;
                let ch = rest.chars().next().ok_or("unterminated JSON string")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        self.pos += 1; // '['
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".into()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            let key = self.parse_string()?;
            if self.peek() != Some(b':') {
                return Err("expected ':' in JSON object".into());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_documents_and_rejects_bad_ones() {
        let v = parse(r#"{"a":[1,-2.5e3,"x\u00e9\ud83d\ude00",true,null],"b":{}}"#).unwrap();
        let items = v.get("a").and_then(JsonVal::as_array).unwrap();
        assert_eq!(items[0].as_i64(), Some(1));
        assert_eq!(items[1], JsonVal::Float(-2500.0));
        assert_eq!(items[2].as_str(), Some("x\u{e9}\u{1f600}"));
        assert_eq!(v.get("b"), Some(&JsonVal::Obj(BTreeMap::new())));
        for bad in ["", "{", "[1,]", r#"{"a" 1}"#, r#""\ud83d""#, r#""\ude00""#, "1 2", "\"a\nb\""] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn bounds_nesting_depth() {
        let ok = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(parse(&ok).is_ok());
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert!(parse(&deep).unwrap_err().contains("nesting"));
        // Far deeper input fails cleanly instead of overflowing the stack.
        assert!(parse(&"[".repeat(1_000_000)).is_err());
    }
}
