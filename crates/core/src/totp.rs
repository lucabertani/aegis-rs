//! Time-based one-time passwords (RFC 6238, built on the RFC 4226 HOTP truncation).
//!
//! The module is pure: the time is always passed in as Unix seconds (the only clock access is the
//! thin [`TotpConfig::code_now`] convenience) and nothing here knows about the vault.
//!
//! A [`TotpConfig`] is read from, and written back as, the `otpauth://totp/...` URI that
//! KeePassXC keeps in the entry field named `otp`. Parsing is tolerant (see [`TotpConfig::parse`]);
//! a URI that is parsed and not modified is returned byte for byte by [`TotpConfig::to_uri`].
//!
//! KeePassXC's Steam variant (`encoder=steam`) is supported. The legacy `TOTP Seed` and
//! `TOTP Settings` fields are not handled here.
//!
//! The decoded key, the secret text and the original URI are wiped on drop, `Debug` never prints
//! them, and no intermediate buffer that held them is left behind unwiped. Generated codes are
//! short-lived and are returned as plain strings.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

/// Period in seconds when a URI does not give one.
pub const DEFAULT_PERIOD: u32 = 30;
/// Number of digits when a URI does not give one.
pub const DEFAULT_DIGITS: u8 = 6;
/// Number of characters in a Steam code when the URI does not say.
const STEAM_DIGITS: u8 = 5;
/// Longest Steam code accepted (KeePassXC accepts any length; beyond 10 the characters are padding).
const STEAM_MAX_DIGITS: u8 = 10;
/// The alphabet Steam Guard (and KeePassXC's `encoder=steam`) draws code characters from.
const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The HMAC hash function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC-SHA-1, the default.
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl Algorithm {
    /// The name used in the `algorithm` URI parameter.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// How the truncated HMAC value is turned into a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoder {
    /// Decimal digits, as in RFC 4226.
    Decimal,
    /// Steam Guard: characters (five by default) from a 26-letter alphabet (`encoder=steam`).
    Steam,
}

/// Reasons a TOTP configuration cannot be parsed or changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input is a URI whose scheme is not `otpauth`.
    NotOtpauth,
    /// The URI is `otpauth://hotp/...`; counter-based codes are not supported.
    UnsupportedHotp,
    /// The URI type is neither `totp` nor `hotp`.
    UnsupportedType(String),
    /// The secret is absent or empty.
    MissingSecret,
    /// The secret is not valid base32 (the offending characters are not reported).
    InvalidSecret,
    /// `digits` is outside the supported range: 6 to 8, or 1 to 10 for Steam codes.
    DigitsOutOfRange(u32),
    /// The period is zero.
    ZeroPeriod,
    /// A numeric parameter is not a non-negative integer.
    InvalidNumber(&'static str),
    /// The `algorithm` parameter is not SHA1, SHA256 or SHA512.
    UnknownAlgorithm(String),
    /// The `encoder` parameter names an encoder other than `steam`.
    UnsupportedEncoder(String),
    /// A percent-escape is malformed or the decoded text is not UTF-8.
    InvalidEncoding,
    /// The system clock is before the Unix epoch.
    Clock,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotOtpauth => f.write_str("not an otpauth URI"),
            Self::UnsupportedHotp => f.write_str("counter-based (HOTP) codes are not supported"),
            Self::UnsupportedType(t) => write!(f, "unsupported otpauth type \"{t}\""),
            Self::MissingSecret => f.write_str("the TOTP secret is missing"),
            Self::InvalidSecret => f.write_str("the TOTP secret is not valid base32"),
            Self::DigitsOutOfRange(n) => write!(f, "{n} digits is outside the supported range"),
            Self::ZeroPeriod => f.write_str("the TOTP period must be at least 1 second"),
            Self::InvalidNumber(name) => write!(f, "the \"{name}\" parameter is not a number"),
            Self::UnknownAlgorithm(a) => write!(f, "unknown TOTP algorithm \"{a}\""),
            Self::UnsupportedEncoder(e) => write!(f, "unsupported TOTP encoder \"{e}\""),
            Self::InvalidEncoding => f.write_str("the otpauth URI has an invalid percent-encoding"),
            Self::Clock => f.write_str("the system clock is before the Unix epoch"),
        }
    }
}

impl std::error::Error for Error {}

/// A validated TOTP configuration: key, algorithm, digits, period and the label metadata.
///
/// Fields are private so that every value is valid; the setters drop the remembered original
/// URI, after which [`to_uri`](Self::to_uri) regenerates it.
#[derive(Clone)]
pub struct TotpConfig {
    key: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u8,
    period: u32,
    encoder: Encoder,
    issuer: Option<String>,
    account: Option<String>,
    /// Query parameters this module does not know, as raw `(name, value)` text, in order.
    extra: Vec<(String, Option<String>)>,
    /// The exact text this value was parsed from, while nothing has been modified.
    original: Option<Zeroizing<String>>,
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("encoder", &self.encoder)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl TotpConfig {
    /// A configuration with the default algorithm (SHA-1), 6 digits and a 30 second period.
    ///
    /// # Errors
    ///
    /// [`Error::MissingSecret`] if `key` is empty.
    pub fn from_key(key: &[u8]) -> Result<Self, Error> {
        if key.is_empty() {
            return Err(Error::MissingSecret);
        }
        Ok(Self {
            key: Zeroizing::new(key.to_vec()),
            algorithm: Algorithm::Sha1,
            digits: DEFAULT_DIGITS,
            period: DEFAULT_PERIOD,
            encoder: Encoder::Decimal,
            issuer: None,
            account: None,
            extra: Vec::new(),
            original: None,
        })
    }

    /// A configuration from a bare base32 secret with every other setting at its default.
    ///
    /// # Errors
    ///
    /// [`Error::MissingSecret`] or [`Error::InvalidSecret`], see [`parse`](Self::parse).
    pub fn from_base32(secret: &str) -> Result<Self, Error> {
        Self::from_key(&decode_base32(secret.as_bytes())?)
    }

    /// Parses an `otpauth://totp/...` URI as KeePassXC stores it, or a bare base32 secret.
    ///
    /// Tolerated: surrounding whitespace; any case in the scheme, type, parameter names and
    /// algorithm; label and issuer absent; percent-encoding in the label and in parameters;
    /// parameters in any order; a base32 secret in either case, with or without `=` padding and
    /// with spaces or dashes in it; absent `period` (30), `digits` (6) and `algorithm` (SHA1).
    /// The issuer is the `issuer` parameter, else the label prefix before the first `:`. When a
    /// parameter is repeated the first occurrence wins. Unknown parameters are kept.
    ///
    /// Input without `://` is read as a bare secret. KeePassXC's `encoder=steam` selects Steam
    /// codes, whose length is the `digits` parameter (1 to 10, default 5).
    ///
    /// # Errors
    ///
    /// [`Error::NotOtpauth`] for another scheme, [`Error::UnsupportedHotp`] for `hotp`,
    /// [`Error::UnsupportedType`] for any other type, [`Error::MissingSecret`],
    /// [`Error::InvalidSecret`], [`Error::DigitsOutOfRange`], [`Error::ZeroPeriod`],
    /// [`Error::InvalidNumber`], [`Error::UnknownAlgorithm`], [`Error::UnsupportedEncoder`] and
    /// [`Error::InvalidEncoding`].
    pub fn parse(input: &str) -> Result<Self, Error> {
        let text = input.trim();
        let Some((scheme, rest)) = text.split_once("://") else {
            if has_prefix_ignore_case(text, "otpauth:") {
                return Err(Error::NotOtpauth);
            }
            return Self::from_base32(text);
        };
        if !scheme.eq_ignore_ascii_case("otpauth") {
            return Err(Error::NotOtpauth);
        }
        // A fragment is not part of the URI's meaning.
        let rest = rest.split('#').next().unwrap_or(rest);
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (kind, label) = path.split_once('/').unwrap_or((path, ""));
        if kind.eq_ignore_ascii_case("hotp") {
            return Err(Error::UnsupportedHotp);
        }
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(Error::UnsupportedType(kind.to_owned()));
        }

        let mut secret: Option<Zeroizing<Vec<u8>>> = None;
        let mut algorithm = None;
        let mut digits = None;
        let mut period = None;
        let mut encoder = None;
        let mut issuer_param = None;
        let mut extra = Vec::new();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (raw_name, raw_value) = match pair.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (pair, None),
            };
            let name = decode_text(raw_name)?.to_ascii_lowercase();
            let value = raw_value.unwrap_or("");
            match name.as_str() {
                "secret" if secret.is_none() => secret = Some(percent_decode(value)?),
                "algorithm" if algorithm.is_none() => algorithm = Some(parse_algorithm(value)?),
                "digits" if digits.is_none() => digits = Some(parse_number("digits", value)?),
                "period" if period.is_none() => period = Some(parse_number("period", value)?),
                "encoder" if encoder.is_none() => encoder = Some(parse_encoder(value)?),
                "issuer" if issuer_param.is_none() => issuer_param = Some(decode_text(value)?),
                "secret" | "algorithm" | "digits" | "period" | "encoder" | "issuer" => {}
                _ => extra.push((raw_name.to_owned(), raw_value.map(str::to_owned))),
            }
        }

        let secret = secret.ok_or(Error::MissingSecret)?;
        let key = decode_base32(&secret)?;
        drop(secret);

        let encoder = encoder.unwrap_or(Encoder::Decimal);
        let digits = match digits {
            None if encoder == Encoder::Steam => STEAM_DIGITS,
            None => DEFAULT_DIGITS,
            Some(n) => check_digits(encoder, n)?,
        };
        let period = match period {
            None => DEFAULT_PERIOD,
            Some(0) => return Err(Error::ZeroPeriod),
            Some(p) => p,
        };

        let label = decode_text(label)?;
        let (label_issuer, account) = match label.split_once(':') {
            Some((i, a)) => (Some(i.trim()), a.trim_start()),
            None => (None, label.trim()),
        };
        let issuer = issuer_param
            .filter(|i| !i.is_empty())
            .or_else(|| label_issuer.map(str::to_owned))
            .filter(|i| !i.is_empty());
        let account = Some(account.to_owned()).filter(|a| !a.is_empty());

        Ok(Self {
            key,
            algorithm: algorithm.unwrap_or(Algorithm::Sha1),
            digits,
            period,
            encoder,
            issuer,
            account,
            extra,
            original: Some(Zeroizing::new(input.to_owned())),
        })
    }

    /// The `otpauth://` URI for this configuration.
    ///
    /// If the value was parsed from a URI and not modified since, that URI is returned exactly as
    /// it was given. Otherwise the URI has KeePassXC's shape,
    /// `otpauth://totp/Issuer:account?secret=...&period=...&digits=...&issuer=...&algorithm=...`
    /// (`&encoder=steam` for Steam), followed by any unknown parameters that were parsed.
    pub fn to_uri(&self) -> Zeroizing<String> {
        if let Some(original) = &self.original {
            return original.clone();
        }
        let mut uri = Zeroizing::new(String::from("otpauth://totp/"));
        match (&self.issuer, &self.account) {
            (Some(issuer), Some(account)) => {
                push_encoded(&mut uri, issuer, false);
                uri.push(':');
                push_encoded(&mut uri, account, true);
            }
            (Some(issuer), None) => {
                push_encoded(&mut uri, issuer, false);
                uri.push(':');
            }
            (None, Some(account)) => push_encoded(&mut uri, account, true),
            (None, None) => {}
        }
        uri.push_str("?secret=");
        uri.push_str(&encode_base32(&self.key));
        uri.push_str(&format!("&period={}&digits={}", self.period, self.digits));
        if let Some(issuer) = &self.issuer {
            uri.push_str("&issuer=");
            push_encoded(&mut uri, issuer, false);
        }
        uri.push_str("&algorithm=");
        uri.push_str(self.algorithm.name());
        if self.encoder == Encoder::Steam {
            uri.push_str("&encoder=steam");
        }
        for (name, value) in &self.extra {
            uri.push('&');
            uri.push_str(name);
            if let Some(value) = value {
                uri.push('=');
                uri.push_str(value);
            }
        }
        uri
    }

    /// The secret as unpadded upper-case base32.
    pub fn secret_base32(&self) -> Zeroizing<String> {
        encode_base32(&self.key)
    }

    /// The HMAC hash function.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The number of code characters (6 to 8; 1 to 10 for Steam).
    pub fn digits(&self) -> u8 {
        self.digits
    }

    /// The period in seconds (at least 1).
    pub fn period(&self) -> u32 {
        self.period
    }

    /// How codes are rendered.
    pub fn encoder(&self) -> Encoder {
        self.encoder
    }

    /// The issuer, if any.
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// The account name from the label, if any.
    pub fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    /// Sets the hash function.
    pub fn set_algorithm(&mut self, algorithm: Algorithm) {
        self.algorithm = algorithm;
        self.original = None;
    }

    /// Sets the number of digits.
    ///
    /// # Errors
    ///
    /// [`Error::DigitsOutOfRange`] unless `digits` is 6 to 8 (1 to 10 for Steam).
    pub fn set_digits(&mut self, digits: u8) -> Result<(), Error> {
        self.digits = check_digits(self.encoder, u32::from(digits))?;
        self.original = None;
        Ok(())
    }

    /// Sets the period in seconds.
    ///
    /// # Errors
    ///
    /// [`Error::ZeroPeriod`] if `period` is 0.
    pub fn set_period(&mut self, period: u32) -> Result<(), Error> {
        if period == 0 {
            return Err(Error::ZeroPeriod);
        }
        self.period = period;
        self.original = None;
        Ok(())
    }

    /// Switches between decimal and Steam codes; the digits reset to 5 (Steam) or 6 (decimal).
    pub fn set_encoder(&mut self, encoder: Encoder) {
        if self.encoder != encoder {
            self.digits = match encoder {
                Encoder::Steam => STEAM_DIGITS,
                Encoder::Decimal => DEFAULT_DIGITS,
            };
        }
        self.encoder = encoder;
        self.original = None;
    }

    /// Sets or clears the issuer.
    pub fn set_issuer(&mut self, issuer: Option<&str>) {
        self.issuer = issuer.filter(|i| !i.is_empty()).map(str::to_owned);
        self.original = None;
    }

    /// Sets or clears the account name.
    pub fn set_account(&mut self, account: Option<&str>) {
        self.account = account.filter(|a| !a.is_empty()).map(str::to_owned);
        self.original = None;
    }

    /// The code for the period that contains `unix_time` (seconds since the Unix epoch).
    pub fn code_at(&self, unix_time: u64) -> String {
        let counter = unix_time / u64::from(self.period);
        let value = hotp(self.algorithm, &self.key, counter);
        match self.encoder {
            Encoder::Decimal => format_decimal(value, self.digits),
            Encoder::Steam => format_steam(value, self.digits),
        }
    }

    /// The code for the period after the one that contains `unix_time`.
    pub fn next_code_at(&self, unix_time: u64) -> String {
        let next = unix_time.saturating_add(u64::from(self.seconds_remaining(unix_time)));
        self.code_at(next)
    }

    /// Seconds until the code for `unix_time` expires, from 1 to the period. Exactly on a period
    /// boundary a new code has just started, so the result is the whole period.
    pub fn seconds_remaining(&self, unix_time: u64) -> u32 {
        let period = u64::from(self.period);
        // The difference is at most `period`, which fits in u32.
        (period - unix_time % period) as u32
    }

    /// The code for the current time, read from the system clock.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`] if the clock is before the Unix epoch.
    pub fn code_now(&self) -> Result<String, Error> {
        Ok(self.code_at(unix_now()?))
    }
}

/// The current time as Unix seconds.
///
/// # Errors
///
/// [`Error::Clock`] if the system clock is before the Unix epoch.
pub fn unix_now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Clock)
}

fn check_digits(encoder: Encoder, n: u32) -> Result<u8, Error> {
    let range = match encoder {
        Encoder::Decimal => 6..=8,
        Encoder::Steam => 1..=STEAM_MAX_DIGITS,
    };
    match u8::try_from(n) {
        Ok(d) if range.contains(&d) => Ok(d),
        _ => Err(Error::DigitsOutOfRange(n)),
    }
}

fn parse_number(name: &'static str, raw: &str) -> Result<u32, Error> {
    let text = decode_text(raw)?;
    text.trim().parse().map_err(|_| Error::InvalidNumber(name))
}

fn parse_algorithm(raw: &str) -> Result<Algorithm, Error> {
    let text = decode_text(raw)?;
    match text.trim().to_ascii_uppercase().replace('-', "").as_str() {
        "SHA1" => Ok(Algorithm::Sha1),
        "SHA256" => Ok(Algorithm::Sha256),
        "SHA512" => Ok(Algorithm::Sha512),
        _ => Err(Error::UnknownAlgorithm(text)),
    }
}

fn parse_encoder(raw: &str) -> Result<Encoder, Error> {
    let text = decode_text(raw)?;
    match text.trim().to_ascii_lowercase().as_str() {
        "" => Ok(Encoder::Decimal),
        "steam" => Ok(Encoder::Steam),
        _ => Err(Error::UnsupportedEncoder(text)),
    }
}

fn has_prefix_ignore_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

// ---------------------------------------------------------------------------------------------
// HOTP / TOTP core
// ---------------------------------------------------------------------------------------------

fn hmac_digest<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    // HMAC accepts keys of any length, so construction cannot fail.
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// RFC 4226 HOTP with dynamic truncation: the 31-bit value, before the reduction modulo 10^digits.
fn hotp(algorithm: Algorithm, key: &[u8], counter: u64) -> u32 {
    let message = counter.to_be_bytes();
    let mac = match algorithm {
        Algorithm::Sha1 => hmac_digest::<Hmac<Sha1>>(key, &message),
        Algorithm::Sha256 => hmac_digest::<Hmac<Sha256>>(key, &message),
        Algorithm::Sha512 => hmac_digest::<Hmac<Sha512>>(key, &message),
    };
    let offset = usize::from(mac[mac.len() - 1] & 0x0f);
    u32::from_be_bytes([mac[offset], mac[offset + 1], mac[offset + 2], mac[offset + 3]]) & 0x7fff_ffff
}

fn format_decimal(value: u32, digits: u8) -> String {
    let modulus = 10u32.pow(u32::from(digits));
    format!("{:0width$}", value % modulus, width = usize::from(digits))
}

/// Steam encoding: `digits` characters, least significant base-26 digit first.
fn format_steam(mut value: u32, digits: u8) -> String {
    let base = STEAM_ALPHABET.len() as u32;
    let mut code = String::with_capacity(usize::from(digits));
    for _ in 0..digits {
        code.push(char::from(STEAM_ALPHABET[(value % base) as usize]));
        value /= base;
    }
    code
}

// ---------------------------------------------------------------------------------------------
// Base32 (RFC 4648) and percent-encoding
// ---------------------------------------------------------------------------------------------

/// Decodes base32 leniently: either case, trailing `=` padding optional, ASCII whitespace and
/// `-` ignored anywhere. The output buffer is allocated once at its final size, so no earlier
/// copy of the key is left in freed memory.
fn decode_base32(text: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut end = text.len();
    while end > 0 && (text[end - 1] == b'=' || is_separator(text[end - 1])) {
        end -= 1;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(end * 5 / 8 + 1));
    let (mut buffer, mut bits, mut chars) = (0u32, 0u32, 0usize);
    for &c in &text[..end] {
        if is_separator(c) {
            continue;
        }
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(Error::InvalidSecret),
        };
        chars += 1;
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    // 1, 3 and 6 characters (mod 8) cannot come from a whole number of bytes.
    if matches!(chars % 8, 1 | 3 | 6) {
        return Err(Error::InvalidSecret);
    }
    if out.is_empty() {
        return Err(if chars == 0 { Error::MissingSecret } else { Error::InvalidSecret });
    }
    Ok(out)
}

fn is_separator(c: u8) -> bool {
    c == b'-' || c.is_ascii_whitespace()
}

/// Unpadded upper-case base32.
fn encode_base32(data: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity((data.len() * 8).div_ceil(5)));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32_ALPHABET[((buffer >> bits) & 0x1f) as usize]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize]));
    }
    out
}

/// Percent-decodes `text` into bytes. A `+` stays a `+`.
fn percent_decode(text: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let bytes = text.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3).ok_or(Error::InvalidEncoding)?;
            let hi = hex_value(hex[0]).ok_or(Error::InvalidEncoding)?;
            let lo = hex_value(hex[1]).ok_or(Error::InvalidEncoding)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn decode_text(text: &str) -> Result<String, Error> {
    let bytes = percent_decode(text)?;
    std::str::from_utf8(&bytes)
        .map(str::to_owned)
        .map_err(|_| Error::InvalidEncoding)
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Appends `text` percent-encoded, keeping unreserved characters (and `@` when `keep_at`).
fn push_encoded(out: &mut String, text: &str, keep_at: bool) {
    for &b in text.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') || (keep_at && b == b'@') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_SHA1: &[u8] = b"12345678901234567890";
    const KEY_SHA256: &[u8] = b"12345678901234567890123456789012";
    const KEY_SHA512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";
    const RFC_TIMES: [u64; 6] = [59, 1_111_111_109, 1_111_111_111, 1_234_567_890, 2_000_000_000, 20_000_000_000];

    fn config(key: &[u8], algorithm: Algorithm, digits: u8, period: u32) -> TotpConfig {
        let mut c = TotpConfig::from_key(key).unwrap();
        c.set_algorithm(algorithm);
        c.set_digits(digits).unwrap();
        c.set_period(period).unwrap();
        c
    }

    // --- RFC 4226 / 6238 ------------------------------------------------------------------

    #[test]
    fn rfc4226_appendix_d_hotp_values() {
        let truncated = [
            1_284_755_224u32,
            1_094_287_082,
            137_359_152,
            1_726_969_429,
            1_640_338_314,
            868_254_676,
            1_918_287_922,
            82_162_583,
            673_399_871,
            645_520_489,
        ];
        let codes = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
        for (counter, (t, code)) in truncated.iter().zip(codes).enumerate() {
            let value = hotp(Algorithm::Sha1, KEY_SHA1, counter as u64);
            assert_eq!(value, *t, "counter {counter}");
            assert_eq!(format_decimal(value, 6), code, "counter {counter}");
        }
    }

    #[test]
    fn rfc6238_appendix_b_vectors() {
        let cases: [(&[u8], Algorithm, [&str; 6]); 3] = [
            (KEY_SHA1, Algorithm::Sha1, ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]),
            (KEY_SHA256, Algorithm::Sha256, ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]),
            (KEY_SHA512, Algorithm::Sha512, ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]),
        ];
        for (key, algorithm, expected) in cases {
            let c8 = config(key, algorithm, 8, 30);
            let c7 = config(key, algorithm, 7, 30);
            let c6 = config(key, algorithm, 6, 30);
            for (time, code) in RFC_TIMES.iter().zip(expected) {
                assert_eq!(c8.code_at(*time), code, "{algorithm:?} 8 digits t={time}");
                assert_eq!(c7.code_at(*time), code[1..], "{algorithm:?} 7 digits t={time}");
                assert_eq!(c6.code_at(*time), code[2..], "{algorithm:?} 6 digits t={time}");
            }
        }
    }

    #[test]
    fn leading_zeros_are_kept() {
        // RFC 6238, SHA-1, t=1111111109 is 07081804.
        assert_eq!(config(KEY_SHA1, Algorithm::Sha1, 8, 30).code_at(1_111_111_109), "07081804");
        assert_eq!(config(KEY_SHA1, Algorithm::Sha1, 8, 30).code_at(1_111_111_109).len(), 8);
    }

    #[test]
    fn other_period() {
        // Period 60: counter = t / 60, so t=119 and t=60 share a code with HOTP counter 1.
        let c = config(KEY_SHA1, Algorithm::Sha1, 6, 60);
        assert_eq!(c.code_at(60), "287082");
        assert_eq!(c.code_at(119), "287082");
        assert_eq!(c.code_at(120), "359152");
        // Period 1: every second is its own counter.
        let c = config(KEY_SHA1, Algorithm::Sha1, 6, 1);
        assert_eq!(c.code_at(0), "755224");
        assert_eq!(c.code_at(9), "520489");
        // A period longer than 30 changes which counter RFC time 59 falls into.
        assert_eq!(config(KEY_SHA1, Algorithm::Sha1, 8, 90).code_at(59), "84755224");
    }

    #[test]
    fn boundary_times() {
        let c = config(KEY_SHA1, Algorithm::Sha1, 6, 30);
        assert_eq!(c.code_at(0), "755224");
        assert_eq!(c.code_at(29), "755224");
        assert_eq!(c.code_at(30), "287082");
        assert_eq!(c.code_at(59), "287082");
        assert_eq!(c.seconds_remaining(0), 30);
        assert_eq!(c.seconds_remaining(1), 29);
        assert_eq!(c.seconds_remaining(29), 1);
        assert_eq!(c.seconds_remaining(30), 30);
        assert_eq!(c.seconds_remaining(59), 1);
    }

    #[test]
    fn next_code_is_the_following_period() {
        let c = config(KEY_SHA1, Algorithm::Sha1, 6, 30);
        assert_eq!(c.next_code_at(0), c.code_at(30));
        assert_eq!(c.next_code_at(29), c.code_at(30));
        assert_eq!(c.next_code_at(30), c.code_at(60));
        assert_ne!(c.next_code_at(0), c.code_at(0));
    }

    #[test]
    fn extreme_times_do_not_panic() {
        let c = config(KEY_SHA1, Algorithm::Sha1, 6, u32::MAX);
        assert_eq!(c.seconds_remaining(u64::MAX), (u64::from(u32::MAX) - u64::MAX % u64::from(u32::MAX)) as u32);
        let _ = c.next_code_at(u64::MAX);
        let _ = c.code_at(u64::MAX);
    }

    #[test]
    fn code_now_works() {
        let c = TotpConfig::from_key(KEY_SHA1).unwrap();
        assert_eq!(c.code_now().unwrap().len(), 6);
    }

    // --- Steam ----------------------------------------------------------------------------

    #[test]
    fn steam_codes() {
        let mut c = TotpConfig::from_key(KEY_SHA1).unwrap();
        c.set_encoder(Encoder::Steam);
        assert_eq!(c.digits(), 5);
        // 1284755224 is the RFC 4226 truncated value for counter 0; the expansion is hand-checkable.
        assert_eq!(format_steam(1_284_755_224, 5), "GG5F5");
        assert_eq!(format_steam(1_284_755_224, 3), "GG5");
        for time in RFC_TIMES {
            let code = c.code_at(time);
            assert_eq!(code.len(), 5);
            assert!(code.bytes().all(|b| STEAM_ALPHABET.contains(&b)));
        }
    }

    /// Codes produced by `keepassxc-cli show -t` (KeePassXC 2.8.0) for `otp` fields set to these
    /// URIs, at the Unix time printed by `date +%s` right next to the call (2026-11-10).
    #[test]
    fn matches_keepassxc_2_8_0() {
        let cases = [
            ("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&period=30&digits=6&algorithm=SHA1", 1_794_432_647u64, "877850"),
            ("otpauth://totp/Acme:bob?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme&period=60&digits=8&algorithm=SHA256", 1_794_432_669, "71799604"),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=45&digits=7&algorithm=SHA512", 1_794_432_670, "8872212"),
            ("otpauth://totp/Steam:me?secret=JBSWY3DPEHPK3PXP&issuer=Steam&period=30&digits=5&encoder=steam", 1_794_432_669, "B7DF4"),
            ("otpauth://totp/Steam:me?secret=JBSWY3DPEHPK3PXP&issuer=Steam&encoder=steam&digits=6", 1_794_432_671, "B7DF4N"),
            ("jbsw y3dp-ehpk3pxp", 1_794_432_743, "689135"),
        ];
        for (uri, time, code) in cases {
            assert_eq!(TotpConfig::parse(uri).unwrap().code_at(time), code, "{uri}");
        }
    }

    // --- base32 ---------------------------------------------------------------------------

    #[test]
    fn base32_rfc4648_vectors() {
        let cases = [
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ];
        for (plain, encoded) in cases {
            assert_eq!(encode_base32(plain.as_bytes()).as_str(), encoded);
            assert_eq!(decode_base32(encoded.as_bytes()).unwrap().as_slice(), plain.as_bytes());
            let padded = format!("{encoded}{}", "=".repeat((8 - encoded.len() % 8) % 8));
            assert_eq!(decode_base32(padded.as_bytes()).unwrap().as_slice(), plain.as_bytes());
            assert_eq!(decode_base32(encoded.to_lowercase().as_bytes()).unwrap().as_slice(), plain.as_bytes());
        }
    }

    #[test]
    fn base32_tolerates_spaces_dashes_and_case() {
        let want = b"foobar".as_slice();
        for text in ["mzxw 6ytb oi", "MZXW-6YTB-OI", "MzXw6yTbOi", " MZXW6YTBOI\n", "MZXW 6YTB OI== "] {
            assert_eq!(decode_base32(text.as_bytes()).unwrap().as_slice(), want, "{text:?}");
        }
    }

    #[test]
    fn base32_rejects_bad_input() {
        for text in ["MZXW6YTB1", "MZXW6YT0", "MZ=XW6YTB", "MZXW6YT!", "MZXW6YTBO", "M", "MZX", "MZXW6Y"] {
            assert_eq!(decode_base32(text.as_bytes()).unwrap_err(), Error::InvalidSecret, "{text:?}");
        }
        for text in ["", "   ", "====", "- -"] {
            assert_eq!(decode_base32(text.as_bytes()).unwrap_err(), Error::MissingSecret, "{text:?}");
        }
    }

    #[test]
    fn base32_round_trips_every_length() {
        for len in 1..=40usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let text = encode_base32(&data);
            assert_eq!(decode_base32(text.as_bytes()).unwrap().as_slice(), data.as_slice(), "len {len}");
        }
    }

    // --- URI parsing ----------------------------------------------------------------------

    const KEEPASSXC_URI: &str =
        "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&digits=6&issuer=Example&algorithm=SHA1";

    #[test]
    fn parses_keepassxc_shape() {
        let c = TotpConfig::parse(KEEPASSXC_URI).unwrap();
        assert_eq!(c.algorithm(), Algorithm::Sha1);
        assert_eq!((c.digits(), c.period()), (6, 30));
        assert_eq!(c.issuer(), Some("Example"));
        assert_eq!(c.account(), Some("alice@example.com"));
        assert_eq!(c.code_at(59), config(KEY_SHA1, Algorithm::Sha1, 6, 30).code_at(59));
        assert_eq!(c.secret_base32().as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn defaults_when_parameters_are_absent() {
        let c = TotpConfig::parse("otpauth://totp/x?secret=MZXW6YTB").unwrap();
        assert_eq!(c.algorithm(), Algorithm::Sha1);
        assert_eq!((c.digits(), c.period()), (6, 30));
        assert_eq!(c.encoder(), Encoder::Decimal);
        assert_eq!((c.issuer(), c.account()), (None, Some("x")));
    }

    #[test]
    fn label_and_issuer_are_optional() {
        for uri in ["otpauth://totp/?secret=MZXW6YTB", "otpauth://totp?secret=MZXW6YTB", "otpauth://totp/?secret=MZXW6YTB&issuer="] {
            let c = TotpConfig::parse(uri).unwrap();
            assert_eq!((c.issuer(), c.account()), (None, None), "{uri}");
        }
    }

    #[test]
    fn issuer_sources() {
        let c = TotpConfig::parse("otpauth://totp/Acme:bob?secret=MZXW6YTB").unwrap();
        assert_eq!((c.issuer(), c.account()), (Some("Acme"), Some("bob")));
        let c = TotpConfig::parse("otpauth://totp/Acme:bob?secret=MZXW6YTB&issuer=Other").unwrap();
        assert_eq!((c.issuer(), c.account()), (Some("Other"), Some("bob")));
        let c = TotpConfig::parse("otpauth://totp/Acme%3A%20bob?secret=MZXW6YTB").unwrap();
        assert_eq!((c.issuer(), c.account()), (Some("Acme"), Some("bob")));
        let c = TotpConfig::parse("otpauth://totp/bob?secret=MZXW6YTB&issuer=Acme").unwrap();
        assert_eq!((c.issuer(), c.account()), (Some("Acme"), Some("bob")));
    }

    #[test]
    fn percent_encoding_in_label_and_params() {
        let c = TotpConfig::parse("otpauth://totp/My%20Co:j%C3%BCrgen%40x.org?issuer=My%20Co&secret=MZXW%36YTB").unwrap();
        assert_eq!((c.issuer(), c.account()), (Some("My Co"), Some("jürgen@x.org")));
        assert_eq!(c.secret_base32().as_str(), "MZXW6YTB");
        let c = TotpConfig::parse("otpauth://totp/x?secret=MZXW6YTB&%61lgorithm=%53HA256&digits=%38").unwrap();
        assert_eq!((c.algorithm(), c.digits()), (Algorithm::Sha256, 8));
    }

    #[test]
    fn parameters_in_any_order_and_case() {
        let c = TotpConfig::parse("OTPAUTH://TOTP/x?ALGORITHM=sha512&Digits=8&PERIOD=60&Secret=mzxw6ytb").unwrap();
        assert_eq!((c.algorithm(), c.digits(), c.period()), (Algorithm::Sha512, 8, 60));
        for (text, want) in [("sha1", Algorithm::Sha1), ("Sha256", Algorithm::Sha256), ("SHA-512", Algorithm::Sha512)] {
            let c = TotpConfig::parse(&format!("otpauth://totp/x?secret=MZXW6YTB&algorithm={text}")).unwrap();
            assert_eq!(c.algorithm(), want, "{text}");
        }
    }

    #[test]
    fn secret_forms_in_uri() {
        let want = b"foobar".as_slice();
        for secret in ["MZXW6YTBOI", "mzxw6ytboi", "MZXW6YTBOI======", "MZXW%206YTB%20OI", "MZXW-6YTB-OI", "mzxw 6ytb oi"] {
            let uri = format!("otpauth://totp/x?secret={secret}");
            assert_eq!(TotpConfig::parse(&uri).unwrap().key.as_slice(), want, "{secret}");
        }
    }

    #[test]
    fn surrounding_whitespace_and_fragment_are_tolerated() {
        let c = TotpConfig::parse(&format!("  {KEEPASSXC_URI}\r\n")).unwrap();
        assert_eq!(c.period(), 30);
        let c = TotpConfig::parse("otpauth://totp/x?secret=MZXW6YTB#frag").unwrap();
        assert_eq!(c.key.as_slice(), b"fooba");
    }

    #[test]
    fn repeated_parameter_first_wins() {
        let c = TotpConfig::parse("otpauth://totp/x?secret=MZXW6YTB&digits=7&digits=8").unwrap();
        assert_eq!(c.digits(), 7);
    }

    #[test]
    fn rejections() {
        let err = |uri: &str| TotpConfig::parse(uri).unwrap_err();
        assert_eq!(err("http://totp/x?secret=MZXW6YTB"), Error::NotOtpauth);
        assert_eq!(err("otpauth-migration://offline?data=AAAA"), Error::NotOtpauth);
        assert_eq!(err("otpauth:totp/x?secret=MZXW6YTB"), Error::NotOtpauth);
        assert_eq!(err("otpauth://hotp/x?secret=MZXW6YTB&counter=1"), Error::UnsupportedHotp);
        assert_eq!(err("otpauth://HOTP/x?secret=MZXW6YTB"), Error::UnsupportedHotp);
        assert_eq!(err("otpauth://steam/x?secret=MZXW6YTB"), Error::UnsupportedType("steam".into()));
        assert_eq!(err("otpauth://totp/x"), Error::MissingSecret);
        assert_eq!(err("otpauth://totp/x?secret="), Error::MissingSecret);
        assert_eq!(err("otpauth://totp/x?issuer=a"), Error::MissingSecret);
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YT1"), Error::InvalidSecret);
        assert_eq!(err("otpauth://totp/x?secret=MZX"), Error::InvalidSecret);
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&digits=5"), Error::DigitsOutOfRange(5));
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&digits=9"), Error::DigitsOutOfRange(9));
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&digits=0"), Error::DigitsOutOfRange(0));
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&digits=300"), Error::DigitsOutOfRange(300));
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&digits=six"), Error::InvalidNumber("digits"));
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&period=0"), Error::ZeroPeriod);
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&period=-5"), Error::InvalidNumber("period"));
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&period="), Error::InvalidNumber("period"));
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&algorithm=MD5"), Error::UnknownAlgorithm("MD5".into()));
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&encoder=foo"), Error::UnsupportedEncoder("foo".into()));
        assert_eq!(err("otpauth://totp/x%zz?secret=MZXW6YTB"), Error::InvalidEncoding);
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&issuer=%C3%28"), Error::InvalidEncoding);
        assert_eq!(err("otpauth://totp/x?secret=MZXW6YTB&issuer=%4"), Error::InvalidEncoding);
        assert_eq!(err(""), Error::MissingSecret);
    }

    #[test]
    fn bare_secret_gets_defaults() {
        for text in ["MZXW6YTBOI", "mzxw 6ytb oi", " MZXW-6YTB-OI== \n"] {
            let c = TotpConfig::parse(text).unwrap();
            assert_eq!(c.key.as_slice(), b"foobar");
            assert_eq!((c.algorithm(), c.digits(), c.period()), (Algorithm::Sha1, 6, 30));
            assert_eq!(
                c.to_uri().as_str(),
                "otpauth://totp/?secret=MZXW6YTBOI&period=30&digits=6&algorithm=SHA1"
            );
        }
        assert_eq!(TotpConfig::parse("not base32!").unwrap_err(), Error::InvalidSecret);
        assert_eq!(TotpConfig::from_base32("MZXW6YTBOI").unwrap().key.as_slice(), b"foobar");
    }

    // --- Serialisation --------------------------------------------------------------------

    #[test]
    fn unmodified_uri_is_returned_byte_for_byte() {
        for uri in [
            KEEPASSXC_URI,
            "OTPAUTH://TOTP/x?Secret=mzxw 6ytb&foo=bar%20baz&flag&Image=https%3A%2F%2Fx%2Fi.png",
            "  otpauth://totp/a%3Ab?secret=MZXW6YTB&period=45  \n",
        ] {
            assert_eq!(TotpConfig::parse(uri).unwrap().to_uri().as_str(), uri);
        }
    }

    #[test]
    fn generated_uri_has_keepassxc_shape() {
        let mut c = TotpConfig::from_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        c.set_issuer(Some("Example"));
        c.set_account(Some("alice@example.com"));
        assert_eq!(c.to_uri().as_str(), KEEPASSXC_URI);
    }

    #[test]
    fn generated_uri_encodes_label_and_params() {
        let mut c = TotpConfig::from_base32("MZXW6YTB").unwrap();
        c.set_issuer(Some("My Co & Sons"));
        c.set_account(Some("jürgen:x y"));
        c.set_algorithm(Algorithm::Sha256);
        c.set_digits(8).unwrap();
        c.set_period(60).unwrap();
        let uri = c.to_uri();
        assert_eq!(
            uri.as_str(),
            "otpauth://totp/My%20Co%20%26%20Sons:j%C3%BCrgen%3Ax%20y?secret=MZXW6YTB&period=60&digits=8&issuer=My%20Co%20%26%20Sons&algorithm=SHA256"
        );
        let back = TotpConfig::parse(&uri).unwrap();
        assert_eq!((back.issuer(), back.account()), (Some("My Co & Sons"), Some("jürgen:x y")));
        assert_eq!((back.algorithm(), back.digits(), back.period()), (Algorithm::Sha256, 8, 60));
    }

    #[test]
    fn modification_regenerates_and_keeps_unknown_parameters() {
        let mut c = TotpConfig::parse("otpauth://totp/Acme:bob?secret=MZXW6YTB&image=a%2Fb&foo&Lock=1").unwrap();
        c.set_period(60).unwrap();
        assert_eq!(
            c.to_uri().as_str(),
            "otpauth://totp/Acme:bob?secret=MZXW6YTB&period=60&digits=6&issuer=Acme&algorithm=SHA1&image=a%2Fb&foo&Lock=1"
        );
        let again = TotpConfig::parse(&c.to_uri()).unwrap();
        assert_eq!(again.period(), 60);
        assert_eq!(again.to_uri().as_str(), c.to_uri().as_str());
    }

    #[test]
    fn round_trip_preserves_meaning() {
        for uri in [
            KEEPASSXC_URI,
            "otpauth://totp/?secret=MZXW6YTB&algorithm=SHA512&digits=8&period=15",
            "otpauth://totp/Acme:bob?secret=mzxw6ytb&issuer=Acme",
        ] {
            let a = TotpConfig::parse(uri).unwrap();
            let mut b = a.clone();
            b.set_period(a.period()).unwrap();
            let c = TotpConfig::parse(&b.to_uri()).unwrap();
            assert_eq!(c.key.as_slice(), a.key.as_slice());
            assert_eq!((c.algorithm(), c.digits(), c.period()), (a.algorithm(), a.digits(), a.period()));
            assert_eq!((c.issuer(), c.account()), (a.issuer(), a.account()));
            assert_eq!(c.code_at(1_234_567_890), a.code_at(1_234_567_890));
        }
    }

    #[test]
    fn steam_uri_round_trip() {
        let c = TotpConfig::parse("otpauth://totp/Steam:me?secret=MZXW6YTB&digits=5&issuer=Steam&encoder=steam").unwrap();
        assert_eq!((c.encoder(), c.digits()), (Encoder::Steam, 5));
        let mut m = c.clone();
        m.set_account(Some("you"));
        assert_eq!(
            m.to_uri().as_str(),
            "otpauth://totp/Steam:you?secret=MZXW6YTB&period=30&digits=5&issuer=Steam&algorithm=SHA1&encoder=steam"
        );
        // Steam code length follows `digits` (as in KeePassXC); default 5.
        let c = TotpConfig::parse("otpauth://totp/s?secret=MZXW6YTB&encoder=STEAM&digits=8").unwrap();
        assert_eq!((c.digits(), c.code_at(0).len()), (8, 8));
        let c = TotpConfig::parse("otpauth://totp/s?secret=MZXW6YTB&encoder=steam").unwrap();
        assert_eq!((c.digits(), c.code_at(0).len()), (5, 5));
        for bad in ["0", "11"] {
            let uri = format!("otpauth://totp/s?secret=MZXW6YTB&encoder=steam&digits={bad}");
            assert!(matches!(TotpConfig::parse(&uri), Err(Error::DigitsOutOfRange(_))), "{bad}");
        }
    }

    // --- Setters and secrecy --------------------------------------------------------------

    #[test]
    fn setters_validate() {
        let mut c = TotpConfig::from_key(KEY_SHA1).unwrap();
        assert_eq!(c.set_digits(5), Err(Error::DigitsOutOfRange(5)));
        assert_eq!(c.set_digits(9), Err(Error::DigitsOutOfRange(9)));
        assert_eq!(c.set_period(0), Err(Error::ZeroPeriod));
        assert_eq!(c.digits(), 6);
        assert_eq!(TotpConfig::from_key(&[]).unwrap_err(), Error::MissingSecret);
        c.set_encoder(Encoder::Steam);
        c.set_encoder(Encoder::Decimal);
        assert_eq!(c.digits(), 6);
    }

    #[test]
    fn debug_redacts_secret() {
        let c = TotpConfig::parse(KEEPASSXC_URI).unwrap();
        let text = format!("{c:?}");
        assert!(text.contains("<redacted>"));
        assert!(!text.contains("GEZDGNBV"));
        assert!(!text.contains("secret=") && !text.contains("49"));
        let bare = TotpConfig::parse("MZXW6YTBOI").unwrap();
        let text = format!("{bare:?}");
        assert!(!text.contains("MZXW") && !text.contains("102") && !text.contains("111"));
    }

    #[test]
    fn error_display_is_specific() {
        assert_eq!(Error::UnsupportedHotp.to_string(), "counter-based (HOTP) codes are not supported");
        assert!(Error::DigitsOutOfRange(9).to_string().contains('9'));
        assert!(Error::UnknownAlgorithm("MD5".into()).to_string().contains("MD5"));
    }
}
