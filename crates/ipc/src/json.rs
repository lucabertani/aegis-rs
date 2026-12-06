//! A small, strict JSON reader and writer, limited to what the protocol needs.
//!
//! Written here instead of taking a dependency (the only JSON crate in the tree is a compile-time
//! dependency of Slint's macros). What it accepts is deliberately narrow:
//!
//! - the top level is an object; nesting is at most [`MAX_DEPTH`] levels;
//! - numbers are non-negative integers up to [`MAX_SAFE_INTEGER`] (the largest integer a
//!   JavaScript number holds exactly): no sign, fraction or exponent;
//! - duplicate keys in an object are rejected (two readers could otherwise pick different ones);
//! - strings must be valid UTF-8, with the JSON escapes; lone surrogates are rejected.
//!
//! Every string is wiped when its [`Value`] is dropped, because some are passwords. The writer
//! computes the exact output length first, so the output buffer is never reallocated (a
//! reallocation would leave an unwiped copy behind).

use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::mem;

use zeroize::{Zeroize, Zeroizing};

/// Owned JSON object key stored in the duplicate-check `HashSet` and wiped on drop.
#[derive(Eq)]
struct WipedKey(String);

impl PartialEq for WipedKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Hash for WipedKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl Drop for WipedKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Deepest nesting accepted (the top-level object counts as one).
pub const MAX_DEPTH: usize = 8;

/// Most keys accepted in a single JSON object (protocol messages carry at most ~15).
pub const MAX_OBJECT_KEYS: usize = 256;

/// Switch from linear duplicate checks to a `HashSet` above this key count.
const HASH_SET_THRESHOLD: usize = 16;

/// Largest integer accepted, `2^53 - 1`.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// A JSON value. Objects keep their keys in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `null`
    Null,
    /// `true` / `false`
    Bool(bool),
    /// A non-negative integer up to [`MAX_SAFE_INTEGER`].
    Int(u64),
    /// A string.
    Str(String),
    /// An array.
    Array(Vec<Value>),
    /// An object, keys in order, no duplicates.
    Object(Vec<(String, Value)>),
}

impl Drop for Value {
    fn drop(&mut self) {
        match self {
            Value::Str(s) => s.zeroize(),
            Value::Object(fields) => {
                for (key, _) in fields.iter_mut() {
                    key.zeroize();
                }
            }
            _ => {}
        }
    }
}

/// Why a text is not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Not valid UTF-8.
    Utf8,
    /// Syntax error, unsupported number, lone surrogate or trailing data.
    Syntax,
    /// Nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// The same key twice in an object.
    DuplicateKey,
    /// More than [`MAX_OBJECT_KEYS`] keys in a single object.
    TooManyKeys,
    /// The top level is not an object.
    NotAnObject,
}

impl Value {
    /// Builds an object from `(key, value)` pairs.
    pub fn object<const N: usize>(fields: [(&str, Value); N]) -> Self {
        Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    /// A string value (copied).
    pub fn str(s: &str) -> Self {
        Value::Str(s.to_owned())
    }

    /// The value of `key` when this is an object that has it.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Mutable access to the value of `key`.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        match self {
            Value::Object(fields) => fields.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The string, when this is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Moves the string out (leaving an empty one), when this is one.
    pub fn take_str(&mut self) -> Option<String> {
        match self {
            Value::Str(s) => Some(mem::take(s)),
            _ => None,
        }
    }

    /// The integer, when this is one.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// The boolean, when this is one.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The elements, when this is an array.
    pub fn as_array_mut(&mut self) -> Option<&mut Vec<Value>> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The elements, when this is an array.
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Reads a JSON text whose top level is an object.
    pub fn parse(input: &[u8]) -> Result<Value, ParseError> {
        let text = std::str::from_utf8(input).map_err(|_| ParseError::Utf8)?;
        let mut parser = Parser {
            bytes: text.as_bytes(),
            pos: 0,
        };
        parser.skip_ws();
        if parser.peek() != Some(b'{') {
            return Err(ParseError::NotAnObject);
        }
        let value = parser.value(1)?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(ParseError::Syntax);
        }
        Ok(value)
    }

    /// Writes the value as compact JSON, into a buffer that is wiped when dropped.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.encoded_len()));
        self.write(&mut out);
        debug_assert_eq!(out.len(), out.capacity());
        out
    }

    /// Exact length of [`Value::to_bytes`].
    pub fn encoded_len(&self) -> usize {
        match self {
            Value::Null => 4,
            Value::Bool(true) => 4,
            Value::Bool(false) => 5,
            Value::Int(n) => decimal_len(*n),
            Value::Str(s) => string_len(s),
            Value::Array(items) => {
                2 + items.iter().map(Value::encoded_len).sum::<usize>()
                    + items.len().saturating_sub(1)
            }
            Value::Object(fields) => {
                2 + fields
                    .iter()
                    .map(|(k, v)| string_len(k) + 1 + v.encoded_len())
                    .sum::<usize>()
                    + fields.len().saturating_sub(1)
            }
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Value::Null => out.extend_from_slice(b"null"),
            Value::Bool(true) => out.extend_from_slice(b"true"),
            Value::Bool(false) => out.extend_from_slice(b"false"),
            Value::Int(n) => write_decimal(*n, out),
            Value::Str(s) => write_string(s, out),
            Value::Array(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    item.write(out);
                }
                out.push(b']');
            }
            Value::Object(fields) => {
                out.push(b'{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_string(k, out);
                    out.push(b':');
                    v.write(out);
                }
                out.push(b'}');
            }
        }
    }
}

fn decimal_len(mut n: u64) -> usize {
    let mut len = 1;
    while n >= 10 {
        n /= 10;
        len += 1;
    }
    len
}

fn write_decimal(n: u64, out: &mut Vec<u8>) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    let mut n = n;
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[i..]);
}

/// Bytes of the escaped form of one character (without the quotes).
fn escaped_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

fn string_len(s: &str) -> usize {
    2 + s.chars().map(escaped_len).sum::<usize>()
}

fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            c if (c as u32) < 0x20 => {
                const DIGITS: &[u8; 16] = b"0123456789abcdef";
                let n = c as usize;
                out.extend_from_slice(b"\\u00");
                out.push(DIGITS[n >> 4]);
                out.push(DIGITS[n & 15]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect_word(&mut self, word: &[u8]) -> Result<(), ParseError> {
        if self.bytes[self.pos..].starts_with(word) {
            self.pos += word.len();
            Ok(())
        } else {
            Err(ParseError::Syntax)
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError::TooDeep);
        }
        self.skip_ws();
        match self.peek().ok_or(ParseError::Syntax)? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => Ok(Value::Str(self.string()?)),
            b't' => self.expect_word(b"true").map(|()| Value::Bool(true)),
            b'f' => self.expect_word(b"false").map(|()| Value::Bool(false)),
            b'n' => self.expect_word(b"null").map(|()| Value::Null),
            b'0'..=b'9' => self.number(),
            _ => Err(ParseError::Syntax),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.pos += 1; // '{'
        // On error the fields read so far are dropped inside a Value, so they are wiped too.
        let mut guard = Value::Object(Vec::new());
        let mut seen: Option<HashSet<WipedKey>> = None;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(guard);
        }
        loop {
            let Value::Object(slot) = &guard else {
                unreachable!()
            };
            if slot.len() >= MAX_OBJECT_KEYS {
                return Err(ParseError::TooManyKeys);
            }
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ParseError::Syntax);
            }
            // Wrapped in `Zeroizing` so every early-return path (missing `:`, value parse error,
            // duplicate key) wipes the decoded key before freeing it.
            let mut key = Zeroizing::new(self.string()?);
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(ParseError::Syntax);
            }
            let value = self.value(depth + 1)?;
            let Value::Object(slot) = &mut guard else {
                unreachable!()
            };
            let duplicate = if let Some(set) = seen.as_mut() {
                !set.insert(WipedKey(key.as_str().to_owned()))
            } else if slot.len() >= HASH_SET_THRESHOLD {
                let mut set = HashSet::with_capacity(slot.len() + 1);
                for (existing, _) in slot.iter() {
                    set.insert(WipedKey(existing.clone()));
                }
                let is_dup = !set.insert(WipedKey(key.as_str().to_owned()));
                seen = Some(set);
                is_dup
            } else {
                slot.iter().any(|(k, _)| k.as_str() == key.as_str())
            };
            if duplicate {
                return Err(ParseError::DuplicateKey);
            }
            slot.push((mem::take(&mut *key), value));
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(ParseError::Syntax),
            }
        }
        Ok(guard)
    }

    fn array(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.pos += 1; // '['
        let mut guard = Value::Array(Vec::new());
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(guard);
        }
        loop {
            let item = self.value(depth + 1)?;
            if let Value::Array(items) = &mut guard {
                items.push(item);
            }
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => return Err(ParseError::Syntax),
            }
        }
        Ok(guard)
    }

    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let digits = &self.bytes[start..self.pos];
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(ParseError::Syntax);
        }
        if digits.len() > 1 && digits[0] == b'0' {
            return Err(ParseError::Syntax);
        }
        if digits.len() > 16 {
            return Err(ParseError::Syntax);
        }
        let n = digits
            .iter()
            .fold(0u64, |n, d| n * 10 + u64::from(d - b'0'));
        if n > MAX_SAFE_INTEGER {
            return Err(ParseError::Syntax);
        }
        Ok(Value::Int(n))
    }

    /// Length in bytes of the raw string token starting after the opening quote, an upper bound
    /// for its decoded length.
    fn raw_string_len(&self) -> usize {
        let mut i = self.pos;
        while let Some(&b) = self.bytes.get(i) {
            match b {
                b'"' => break,
                b'\\' => i += 2,
                _ => i += 1,
            }
        }
        i.min(self.bytes.len()) - self.pos
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let mut n = 0u32;
        for _ in 0..4 {
            let b = self.next().ok_or(ParseError::Syntax)?;
            let d = (b as char).to_digit(16).ok_or(ParseError::Syntax)?;
            n = (n << 4) | d;
        }
        Ok(n)
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.pos += 1; // '"'
        // Allocated once with an upper bound, so the decoded text is never reallocated.
        let mut out = String::with_capacity(self.raw_string_len());
        let result = self.string_into(&mut out);
        match result {
            Ok(()) => Ok(out),
            Err(e) => {
                out.zeroize();
                Err(e)
            }
        }
    }

    fn string_into(&mut self, out: &mut String) -> Result<(), ParseError> {
        loop {
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            // The input is valid UTF-8 and the stop bytes are ASCII, so this slice is too.
            let chunk =
                std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ParseError::Utf8)?;
            out.push_str(chunk);
            match self.next() {
                Some(b'"') => return Ok(()),
                Some(b'\\') => {}
                _ => return Err(ParseError::Syntax),
            }
            let c = match self.next().ok_or(ParseError::Syntax)? {
                b'"' => '"',
                b'\\' => '\\',
                b'/' => '/',
                b'b' => '\u{8}',
                b'f' => '\u{c}',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => {
                    let hi = self.hex4()?;
                    let code = if (0xD800..0xDC00).contains(&hi) {
                        if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                            return Err(ParseError::Syntax);
                        }
                        let lo = self.hex4()?;
                        if !(0xDC00..0xE000).contains(&lo) {
                            return Err(ParseError::Syntax);
                        }
                        0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                    } else {
                        hi
                    };
                    char::from_u32(code).ok_or(ParseError::Syntax)?
                }
                _ => return Err(ParseError::Syntax),
            };
            out.push(c);
        }
    }
}
