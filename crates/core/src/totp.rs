//! Time-based one-time passwords (RFC 6238, built on the RFC 4226 HOTP truncation).
//!
//! The module is pure: the time is always passed in as Unix seconds (the only clock access is the
//! thin [`TotpConfig::code_now`] convenience) and nothing here knows about the vault.
//!
//! A [`TotpConfig`] is read from, and written back as, the `otpauth://totp/...` URI that
//! KeePassXC keeps in the entry field named `otp`. A URI that is parsed and not modified is
//! returned byte for byte by [`TotpConfig::to_uri`].
//!
//! # Reading follows KeePassXC, writing is strict
//!
//! [`TotpConfig::parse`] accepts what KeePassXC 2.8.0 accepts and shows the code KeePassXC shows
//! (`src/core/Totp.cpp`, checked against `keepassxc-cli show -t`): the number of digits is
//! clamped to 1-10 and the period to 1-86400 seconds (a value that is not a number counts as 0,
//! so `period=0` is one second), an unknown algorithm is SHA-1, any encoder other than `steam`
//! is the decimal one, parameter names are case sensitive, and the secret is cleaned up the way
//! KeePassXC does. What Aegis itself writes keeps the strict limits: [`TotpConfig::set_digits`]
//! takes 6 to 8 digits (1 to 10 for Steam), [`TotpConfig::set_period`] at least 1 second, and a
//! bare base32 secret ([`TotpConfig::from_base32`]) must be valid base32.
//!
//! KeePassXC's Steam variant (`encoder=steam`) is supported. The legacy `TOTP Seed` /
//! `TOTP Settings` formats and the KeePass 2 plug-in's fields are read by
//! [`TotpConfig::parse_keepassxc_settings`] and [`TotpConfig::from_keepass2_fields`]; which field
//! wins is decided by the vault (`vault/otp.rs`).
//!
//! The decoded key, the secret text and the original URI are wiped on drop, `Debug` never prints
//! them, and no intermediate buffer that held them is left behind unwiped. Generated codes are
//! short-lived and are returned as plain strings.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// Period in seconds when a URI does not give one.
pub const DEFAULT_PERIOD: u32 = 30;
/// Number of digits when a URI does not give one.
pub const DEFAULT_DIGITS: u8 = 6;
/// Number of characters in a Steam code that Aegis writes, and that `step;S` of the legacy
/// `TOTP Settings` gives: what KeePassXC 2.8.0 writes (`Totp::STEAM_DIGITS`).
const STEAM_DIGITS: u8 = 5;
/// Number of characters in a Steam code when an `otpauth` URI has no `digits` (decision D51,
/// checked against `keepassxc-cli show -t` 2.8.0, which shows 6 characters then).
const STEAM_DIGITS_WITHOUT_DIGITS: u8 = 6;
/// Most digits (characters, for Steam) KeePassXC reads: larger values are clamped to this.
const MAX_READ_DIGITS: u32 = 10;
/// Most digits a Steam code gets from [`TotpConfig::set_digits`].
const STEAM_MAX_DIGITS: u8 = 10;
/// Longest period KeePassXC reads, in seconds (one day): larger values are clamped to this.
const MAX_READ_PERIOD: u32 = 86_400;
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
    /// Steam Guard: characters from a 26-letter alphabet (`encoder=steam`); five when Aegis
    /// writes one and for `step;S`, six when a URI has no `digits`.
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
    /// `digits` given to [`TotpConfig::set_digits`] is outside the range Aegis writes: 6 to 8, or
    /// 1 to 10 for Steam codes. (Reading is not limited, see [`TotpConfig::parse`].)
    DigitsOutOfRange(u32),
    /// The period given to [`TotpConfig::set_period`] is zero.
    ZeroPeriod,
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
    /// A URI is read as KeePassXC 2.8.0 reads it (`Totp::parseSettings`):
    ///
    /// - `digits` is read as an unsigned number (surrounding spaces and a leading `+` are fine,
    ///   anything else that is not a number, or one above 4294967295, counts as 0) and clamped to
    ///   1-10, so `digits=3` gives 3-digit codes and `digits=99` 10-digit ones. Without it:
    ///   6 digits, or 6 characters for Steam too (decision D51; KeePassXC itself writes
    ///   `digits=5` for Steam, so a URI that has it keeps 5).
    /// - `period` is read the same way and clamped to 1-86400 seconds: `period=0`, `period=abc`
    ///   and an empty `period=` are one second, `period=100000` is a day. Without it: 30.
    /// - `algorithm` is `SHA1`, `SHA256`, `SHA512`, `HMAC-SHA-256` or `HMAC-SHA-512` in any
    ///   case, with no spaces; anything else, `SHA-256` included, is SHA-1.
    /// - `encoder=steam` (exactly, in lower case) selects Steam codes; any other value, or none,
    ///   the decimal ones.
    /// - Parameter names are case sensitive (`Secret=` or `DIGITS=` are not `secret` and
    ///   `digits`; they are kept as unknown parameters), the first of a repeated parameter wins,
    ///   and `+` is not a space. Percent-escapes are decoded, except `%25`, `%2B` and control
    ///   characters, which stay as the characters `%25`, `%2B`... as in Qt; a malformed escape
    ///   is read as `%25`.
    /// - The secret is cleaned up as `Base32::sanitizeInput` does: `0`, `1` and `8` become `O`, `L`
    ///   and `B`, and every character that is not a letter or `2`-`7` (padding, spaces, dashes,
    ///   `9`, ...) is dropped, so a secret copied with spaces or typed with look-alike digits
    ///   still works. Either case.
    ///
    /// The type after `otpauth://` must be `totp` (in any case), a deliberate difference:
    /// KeePassXC ignores it and computes a time-based code even for `hotp`, which would be a
    /// wrong code. The label and the `issuer` are only decoded (malformed escapes and invalid
    /// UTF-8 never fail the parse). Tolerated: surrounding whitespace (more than KeePassXC, which
    /// ignores an entry with leading white space), a fragment, label and issuer absent, a
    /// scheme in any case, and parameters in any order. The issuer is the `issuer` parameter, else
    /// the label prefix before the first `:`. Unknown parameters are kept.
    ///
    /// Input without `://` is read as a bare secret (not what KeePassXC stores in `otp`, a
    /// convenience for what a person types): strict base32 as [`from_base32`](Self::from_base32).
    ///
    /// # Errors
    ///
    /// [`Error::NotOtpauth`] for another scheme, [`Error::UnsupportedHotp`] for `hotp`,
    /// [`Error::UnsupportedType`] for any other type, [`Error::MissingSecret`] and
    /// [`Error::InvalidSecret`]: the secret is empty or missing, or has a length (after the
    /// clean-up) that cannot be base32 (1, 3 or 6 more than a multiple of 8). KeePassXC shows a
    /// meaningless code for those, computed from an empty key; there is nothing to compute here.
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

        let mut secret: Option<Zeroizing<String>> = None;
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
            let name = decode_query(raw_name);
            let value = decode_query(raw_value.unwrap_or(""));
            // names are compared as they are: KeePassXC asks Qt for the exact name
            match name.as_str() {
                "secret" if secret.is_none() => secret = Some(value),
                "algorithm" if algorithm.is_none() => algorithm = Some(read_algorithm(&value)),
                "digits" if digits.is_none() => digits = Some(read_uint(&value)),
                "period" if period.is_none() => period = Some(read_uint(&value)),
                "encoder" if encoder.is_none() => encoder = Some(read_encoder(&value)),
                "issuer" if issuer_param.is_none() => {
                    issuer_param = Some(decode_text(raw_value.unwrap_or("")))
                }
                "secret" | "algorithm" | "digits" | "period" | "encoder" | "issuer" => {}
                _ => extra.push((raw_name.to_owned(), raw_value.map(str::to_owned))),
            }
        }

        let secret = secret.ok_or(Error::MissingSecret)?;
        let key = decode_keepassxc_secret(&secret)?;
        drop(secret);

        let encoder = encoder.unwrap_or(Encoder::Decimal);
        let digits = match digits {
            None if encoder == Encoder::Steam => STEAM_DIGITS_WITHOUT_DIGITS,
            None => DEFAULT_DIGITS,
            Some(n) => n.clamp(1, MAX_READ_DIGITS) as u8, // at most 10
        };
        let period = period.map_or(DEFAULT_PERIOD, |p| p.clamp(1, MAX_READ_PERIOD));

        let label = decode_text(label);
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

    /// The text KeePassXC 2.8.0 keeps in an entry's `otp` field for this configuration
    /// (`Totp::writeSettings`, read from its sources): a value that was parsed from a URI and not
    /// modified is returned exactly as it was given (like [`to_uri`](Self::to_uri)); otherwise
    ///
    /// `otpauth://totp/{issuer}:{account}?secret={SECRET}&period={p}&digits={d}&issuer={issuer}`
    ///
    /// followed by `&encoder=steam` for Steam codes and `&algorithm=SHA256` / `SHA512` unless the
    /// algorithm is SHA-1 (which is left out), then any unknown parameters that were parsed.
    /// `issuer` and `account` are percent-encoded except for `A-Z a-z 0-9 - . _ ~`; the secret is
    /// upper-case base32 padded with `=` (written `%3D`) to a multiple of 8 characters.
    ///
    /// KeePassXC fills the issuer with the entry's title (`KeePassXC` when it is empty) and the
    /// account with its user name (`none` when empty). Here the issuer and account of the
    /// configuration are used when it has them, and `title` / `username` stand in for the ones
    /// it lacks.
    pub fn to_stored_uri(&self, title: &str, username: &str) -> Zeroizing<String> {
        if let Some(original) = &self.original {
            return original.clone();
        }
        let issuer = self
            .issuer
            .as_deref()
            .filter(|i| !i.is_empty())
            .unwrap_or(title);
        let issuer = if issuer.is_empty() {
            "KeePassXC"
        } else {
            issuer
        };
        let account = self
            .account
            .as_deref()
            .filter(|a| !a.is_empty())
            .unwrap_or(username);
        let account = if account.is_empty() { "none" } else { account };
        let secret = encode_base32(&self.key);
        // sized for the longest possible result, so that the buffer that holds the secret is never
        // reallocated (a reallocation would leave an unwiped copy behind)
        let extra_len: usize = self
            .extra
            .iter()
            .map(|(name, value)| name.len() + value.as_ref().map_or(0, String::len) + 2)
            .sum();
        let capacity = 160 + 6 * issuer.len() + 3 * account.len() + 3 * secret.len() + extra_len;
        let mut uri = Zeroizing::new(String::with_capacity(capacity));
        uri.push_str("otpauth://totp/");
        push_encoded(&mut uri, issuer, false);
        uri.push(':');
        push_encoded(&mut uri, account, false);
        uri.push_str("?secret=");
        uri.push_str(&secret);
        for _ in 0..(8 - secret.len() % 8) % 8 {
            uri.push_str("%3D");
        }
        uri.push_str(&format!(
            "&period={}&digits={}&issuer=",
            self.period, self.digits
        ));
        push_encoded(&mut uri, issuer, false);
        if self.encoder == Encoder::Steam {
            uri.push_str("&encoder=steam");
        }
        if self.algorithm != Algorithm::Sha1 {
            uri.push_str("&algorithm=");
            uri.push_str(self.algorithm.name());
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

    /// Reads the content of KeePassXC's `TOTP Settings` field (or of `otp`) together with the
    /// content of `TOTP Seed`, as `Totp::parseSettings(rawSettings, key)` does in KeePassXC 2.8.0:
    ///
    /// - both empty: `Ok(None)`, there are no settings;
    /// - an `otpauth://` URI: [`parse`](Self::parse), the seed is ignored;
    /// - a query string with a `key` item (`key=...&size=6&step=30&otpHashMode=SHA256`, the format
    ///   of the KeeOtp plug-in): `size` is the number of digits, `step` the period and
    ///   `otpHashMode` the algorithm, each read and clamped as in a URI;
    /// - anything else is the legacy `step;digits` (or `step;S` for Steam, which ignores the step
    ///   and gives 5 characters) written next to the secret in `TOTP Seed`; with fewer than two
    ///   parts, or no number, the defaults apply.
    ///
    /// The secret is cleaned up as in [`parse`](Self::parse). Digits and period are clamped to
    /// 1-10 and 1-86400.
    ///
    /// # Errors
    ///
    /// The errors of [`parse`](Self::parse) for a URI; [`Error::MissingSecret`] and
    /// [`Error::InvalidSecret`] for a secret that cannot be used; [`Error::NotOtpauth`] when the
    /// text is neither a URI nor a KeeOtp query and there is no seed (KeePassXC then treats the
    /// entry as having no TOTP at all).
    pub fn parse_keepassxc_settings(settings: &str, seed: &str) -> Result<Option<Self>, Error> {
        if settings.is_empty() && seed.is_empty() {
            return Ok(None);
        }
        // no trimming: KeePassXC does not read a URI that starts with white space
        if has_prefix_ignore_case(settings, "otpauth:") {
            return Self::parse(settings).map(Some);
        }
        let first_item = |wanted: &str| {
            settings
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
                .find(|(name, _)| decode_query(name).as_str() == wanted)
                .map(|(_, value)| decode_query(value))
        };
        let mut digits = u32::from(DEFAULT_DIGITS);
        let mut period = DEFAULT_PERIOD;
        let mut algorithm = Algorithm::Sha1;
        let mut encoder = Encoder::Decimal;
        let key = if let Some(key) = first_item("key") {
            if let Some(size) = first_item("size") {
                digits = read_uint(&size);
            }
            if let Some(step) = first_item("step") {
                period = read_uint(&step);
            }
            if let Some(mode) = first_item("otpHashMode") {
                algorithm = read_algorithm(&mode);
            }
            key
        } else {
            if seed.is_empty() {
                return Err(Error::NotOtpauth);
            }
            let parts: Vec<&str> = settings.split(';').collect();
            if parts.len() >= 2 {
                if parts[1] == "S" {
                    encoder = Encoder::Steam;
                    digits = u32::from(STEAM_DIGITS);
                } else {
                    period = read_uint(parts[0]);
                    digits = read_uint(parts[1]);
                }
            }
            let mut copy = String::with_capacity(seed.len());
            copy.push_str(seed);
            Zeroizing::new(copy)
        };
        let key = decode_keepassxc_secret(&key)?;
        Ok(Some(Self {
            key,
            algorithm,
            digits: digits.clamp(1, MAX_READ_DIGITS) as u8, // at most 10
            period: period.clamp(1, MAX_READ_PERIOD),
            encoder,
            issuer: None,
            account: None,
            extra: Vec::new(),
            original: None,
        }))
    }

    /// Reads the TOTP fields of the KeePass 2 plug-in as KeePassXC 2.8.0 does
    /// (`Totp::fromKeePass2Totp`): `TimeOtp-Secret-Base32`, `TimeOtp-Algorithm` (`HMAC-SHA-1`,
    /// `HMAC-SHA-256`, `HMAC-SHA-512`), `TimeOtp-Length` and `TimeOtp-Period`. An empty `secret`
    /// is `Ok(None)`; an empty `algorithm`, `length` or `period` leaves the default.
    ///
    /// # Errors
    ///
    /// [`Error::MissingSecret`] / [`Error::InvalidSecret`] for a secret that cannot be used;
    /// [`Error::ZeroPeriod`] for a period that is 0 or not a number (KeePassXC reports an
    /// invalid step); [`Error::DigitsOutOfRange`] for a length that is 0, not a number or above
    /// 10 (KeePassXC reports an invalid length for 0 and does not limit the rest; its code for
    /// more than 10 digits is not defined).
    pub fn from_keepass2_fields(
        secret: &str,
        algorithm: &str,
        length: &str,
        period: &str,
    ) -> Result<Option<Self>, Error> {
        if secret.is_empty() {
            return Ok(None);
        }
        let mut config = Self::from_key(&decode_keepassxc_secret(secret)?)?;
        if !algorithm.is_empty() {
            config.algorithm = read_algorithm(algorithm);
        }
        if !length.is_empty() {
            let digits = read_uint(length);
            if !(1..=MAX_READ_DIGITS).contains(&digits) {
                return Err(Error::DigitsOutOfRange(digits));
            }
            config.digits = digits as u8; // at most 10
        }
        if !period.is_empty() {
            config.period = match read_uint(period) {
                0 => return Err(Error::ZeroPeriod),
                step => step,
            };
        }
        Ok(Some(config))
    }

    /// The secret as unpadded upper-case base32.
    pub fn secret_base32(&self) -> Zeroizing<String> {
        encode_base32(&self.key)
    }

    /// The HMAC hash function.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The number of code characters: 6 to 8 (1 to 10 for Steam) when set by Aegis, 1 to 10 when
    /// read from a URI (see [`parse`](Self::parse)).
    pub fn digits(&self) -> u8 {
        self.digits
    }

    /// The period in seconds (at least 1; at most 86400 when read from a URI).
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
        let counter = unix_time / self.period64();
        let value = hotp(self.algorithm, &self.key, counter);
        match self.encoder {
            Encoder::Decimal => format_decimal(value, self.digits),
            Encoder::Steam => format_steam(value, self.digits),
        }
    }

    /// The period as a divisor: never 0, whatever the value (it cannot be 0 by construction).
    fn period64(&self) -> u64 {
        u64::from(self.period).max(1)
    }

    /// The code for the period after the one that contains `unix_time`.
    pub fn next_code_at(&self, unix_time: u64) -> String {
        let next = unix_time.saturating_add(u64::from(self.seconds_remaining(unix_time)));
        self.code_at(next)
    }

    /// Seconds until the code for `unix_time` expires, from 1 to the period. Exactly on a period
    /// boundary a new code has just started, so the result is the whole period.
    pub fn seconds_remaining(&self, unix_time: u64) -> u32 {
        let period = self.period64();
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

/// Qt's `QString::toUInt` as KeePassXC uses it for `digits` and `period`: spaces around the
/// number and a leading `+` are fine; no number, a negative one, one with other characters or
/// one above `u32::MAX` is 0.
fn read_uint(text: &str) -> u32 {
    let digits = text.trim_matches(' ');
    let digits = digits.strip_prefix('+').unwrap_or(digits);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    digits.parse().unwrap_or(0)
}

/// KeePassXC's `getHashTypeByName`: exact names (any case), SHA-1 for everything else.
fn read_algorithm(text: &str) -> Algorithm {
    match text.to_uppercase().as_str() {
        "SHA512" | "HMAC-SHA-512" => Algorithm::Sha512,
        "SHA256" | "HMAC-SHA-256" => Algorithm::Sha256,
        _ => Algorithm::Sha1,
    }
}

/// KeePassXC's `getEncoderByName`: `steam`, exactly, else the decimal encoder.
fn read_encoder(text: &str) -> Encoder {
    if text == "steam" {
        Encoder::Steam
    } else {
        Encoder::Decimal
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
///
/// The computation runs in stack frames of its own, which are overwritten once it has returned:
/// the `hmac` crate pads the key into a block on the stack (`get_der_key`) and XORs it with the
/// pads there, and wipes none of it. Measured in a release build (step 1.14): with the HMAC
/// inlined into [`TotpConfig::code_at`], the padded plain key sat in that frame and one copy
/// stayed in dead stack after the code was returned; in a frame of its own but not overwritten,
/// the key XORed with a pad stayed instead (as secret as the key). The same remedy as
/// `scrubbed` in `vendor/keepass/src/secure.rs` on the open and save paths.
fn hotp(algorithm: Algorithm, key: &[u8], counter: u64) -> u32 {
    let value = run_below(|| hotp_unscrubbed(algorithm, key, counter));
    scrub_stack();
    value
}

/// Bytes of stack overwritten after a code is computed: the HMAC frames (block-sized key pads,
/// hash states, message schedules) take a few hundred bytes to a few KiB; 16 KiB is a wide margin
/// and the scrub costs microseconds.
const STACK_SCRUB_BYTES: usize = 16 * 1024;

/// Keeps the frames of `work` at least `FRAME_GAP` bytes below the caller, so that the area that
/// `scrub_stack`, called from the same caller, overwrites (it starts a little below the caller,
/// after its own return address and saved registers) covers the topmost bytes of those frames too.
#[inline(never)]
fn run_below<R>(work: impl FnOnce() -> R) -> R {
    let gap = [0u8; FRAME_GAP];
    std::hint::black_box(&gap);
    run_in_own_frame(work)
}

const FRAME_GAP: usize = 512;

/// A frame of its own for `work`: an optimized build cannot inline it into the caller, whose
/// frame a scrub running below it could not reach.
#[inline(never)]
fn run_in_own_frame<R>(work: impl FnOnce() -> R) -> R {
    work()
}

#[inline(never)]
fn scrub_stack() {
    let mut area = [0u8; STACK_SCRUB_BYTES];
    area.zeroize();
    std::hint::black_box(&area);
}

fn hotp_unscrubbed(algorithm: Algorithm, key: &[u8], counter: u64) -> u32 {
    let message = counter.to_be_bytes();
    let mac = match algorithm {
        Algorithm::Sha1 => hmac_digest::<Hmac<Sha1>>(key, &message),
        Algorithm::Sha256 => hmac_digest::<Hmac<Sha256>>(key, &message),
        Algorithm::Sha512 => hmac_digest::<Hmac<Sha512>>(key, &message),
    };
    let offset = usize::from(mac[mac.len() - 1] & 0x0f);
    u32::from_be_bytes([
        mac[offset],
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]) & 0x7fff_ffff
}

/// `base` to the power `digits`, as KeePassXC computes it: `quint32 digitsPower = pow(base,
/// digits)`, a conversion from `double` that wraps modulo 2^32 on the x86-64 builds. It only
/// matters beyond 9 decimal digits (10^10) and 6 Steam characters (26^7): there the modulus is
/// the wrapped number, and the code shows what KeePassXC shows. Never 0.
fn code_modulus(base: u64, digits: u8) -> u32 {
    (base.pow(u32::from(digits)) as u32).max(1)
}

/// Decimal encoding: the truncated value modulo 10^`digits`, zero padded to `digits` digits.
fn format_decimal(value: u32, digits: u8) -> String {
    let modulus = code_modulus(10, digits);
    format!("{:0width$}", value % modulus, width = usize::from(digits))
}

/// Steam encoding: `digits` characters, least significant base-26 digit first.
fn format_steam(value: u32, digits: u8) -> String {
    let base = STEAM_ALPHABET.len() as u32;
    let mut value = value % code_modulus(u64::from(base), digits);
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
        return Err(if chars == 0 {
            Error::MissingSecret
        } else {
            Error::InvalidSecret
        });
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
            out.push(char::from(
                BASE32_ALPHABET[((buffer >> bits) & 0x1f) as usize],
            ));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(
            BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize],
        ));
    }
    out
}

/// The secret of a URI as KeePassXC reads it (`Base32::sanitizeInput` and `Base32::decode`): `0`,
/// `1` and `8` read as `O`, `L` and `B`, everything but letters and `2`-`7` dropped, then base32.
///
/// # Errors
///
/// [`Error::MissingSecret`] when nothing is left, [`Error::InvalidSecret`] for a length base32
/// cannot have (KeePassXC computes a code from an empty key in both cases).
fn decode_keepassxc_secret(text: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut cleaned = Zeroizing::new(Vec::with_capacity(text.len()));
    for byte in text.bytes() {
        match byte {
            b'0' => cleaned.push(b'O'),
            b'1' => cleaned.push(b'L'),
            b'8' => cleaned.push(b'B'),
            b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7' => cleaned.push(byte),
            _ => {}
        }
    }
    decode_base32(&cleaned)
}

/// Percent-decodes `text` the way Qt's `QUrlQuery` hands out a query item (pretty decoded, the
/// form KeePassXC reads, checked byte by byte against `keepassxc-cli`): an escape is decoded
/// unless it stands for a control character or for one of ``!$%'()*+,/:;?@[]``, which stay as
/// `%XX` text (so a `%25` stays, and `%2B` is not a `+`); a malformed escape is `%25` followed by
/// what came after the `%`; escaped bytes that are not UTF-8 stay as `%XX`; a raw control
/// character is escaped as well. A raw `+` stays a `+`. Never fails. The result is wiped when
/// dropped (it can be the secret).
fn decode_query(text: &str) -> Zeroizing<String> {
    let bytes = text.as_bytes();
    let escape_at = |i: usize| {
        (bytes.get(i) == Some(&b'%'))
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| Some(hex_value(hex[0])? << 4 | hex_value(hex[1])?))
    };
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        if let Some(first) = escape_at(i) {
            // the bytes of a run of escapes form UTF-8 text together
            let mut run = Zeroizing::new(vec![first]);
            i += 3;
            while let Some(next) = escape_at(i) {
                run.push(next);
                i += 3;
            }
            let mut rest: &[u8] = &run;
            while !rest.is_empty() {
                let valid_len = match std::str::from_utf8(rest) {
                    Ok(_) => rest.len(),
                    Err(err) => err.valid_up_to(),
                };
                for &byte in &rest[..valid_len] {
                    if stays_escaped(byte) {
                        push_escaped(&mut out, byte);
                    } else {
                        out.push(byte);
                    }
                }
                rest = &rest[valid_len..];
                if let Err(err) = std::str::from_utf8(rest) {
                    let bad = err.error_len().unwrap_or(rest.len());
                    for &byte in &rest[..bad] {
                        push_escaped(&mut out, byte);
                    }
                    rest = &rest[bad..];
                }
            }
        } else if bytes[i] == b'%' {
            out.extend_from_slice(b"%25");
            i += 1;
        } else {
            // a raw control character is escaped by Qt when it reads the URL
            if bytes[i] < 0x20 || bytes[i] == 0x7f {
                push_escaped(&mut out, bytes[i]);
            } else {
                out.push(bytes[i]);
            }
            i += 1;
        }
    }
    // valid UTF-8 by construction (the input is, and so is every run decoded or kept escaped);
    // the emptied buffer left behind is wiped by its own drop
    Zeroizing::new(String::from_utf8(std::mem::take(&mut *out)).unwrap_or_default())
}

/// True for a byte that Qt leaves percent-encoded in a decoded query item: control characters
/// and the reserved characters other than `#`, `&` and `=` (plus `%` itself).
fn stays_escaped(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f || b"!$%'()*+,/:;?@[]".contains(&byte)
}

/// Appends `%XX` (upper-case hex) for `byte`.
fn push_escaped(out: &mut Vec<u8>, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.extend_from_slice(&[
        b'%',
        HEX[usize::from(byte >> 4)],
        HEX[usize::from(byte & 0x0f)],
    ]);
}

/// Percent-decodes `text` completely, for text shown to a person (the label, the issuer): a
/// malformed escape stays as it is, bytes that are not UTF-8 become U+FFFD. Never fails.
fn decode_text(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escape = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| Some(hex_value(hex[0])? << 4 | hex_value(hex[1])?));
        match escape {
            Some(value) => {
                out.push(value);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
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
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (keep_at && b == b'@')
        {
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
    const RFC_TIMES: [u64; 6] = [
        59,
        1_111_111_109,
        1_111_111_111,
        1_234_567_890,
        2_000_000_000,
        20_000_000_000,
    ];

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
        let codes = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, (t, code)) in truncated.iter().zip(codes).enumerate() {
            let value = hotp(Algorithm::Sha1, KEY_SHA1, counter as u64);
            assert_eq!(value, *t, "counter {counter}");
            assert_eq!(format_decimal(value, 6), code, "counter {counter}");
        }
    }

    #[test]
    fn rfc6238_appendix_b_vectors() {
        let cases: [(&[u8], Algorithm, [&str; 6]); 3] = [
            (
                KEY_SHA1,
                Algorithm::Sha1,
                [
                    "94287082", "07081804", "14050471", "89005924", "69279037", "65353130",
                ],
            ),
            (
                KEY_SHA256,
                Algorithm::Sha256,
                [
                    "46119246", "68084774", "67062674", "91819424", "90698825", "77737706",
                ],
            ),
            (
                KEY_SHA512,
                Algorithm::Sha512,
                [
                    "90693936", "25091201", "99943326", "93441116", "38618901", "47863826",
                ],
            ),
        ];
        for (key, algorithm, expected) in cases {
            let c8 = config(key, algorithm, 8, 30);
            let c7 = config(key, algorithm, 7, 30);
            let c6 = config(key, algorithm, 6, 30);
            for (time, code) in RFC_TIMES.iter().zip(expected) {
                assert_eq!(c8.code_at(*time), code, "{algorithm:?} 8 digits t={time}");
                assert_eq!(
                    c7.code_at(*time),
                    code[1..],
                    "{algorithm:?} 7 digits t={time}"
                );
                assert_eq!(
                    c6.code_at(*time),
                    code[2..],
                    "{algorithm:?} 6 digits t={time}"
                );
            }
        }
    }

    #[test]
    fn leading_zeros_are_kept() {
        // RFC 6238, SHA-1, t=1111111109 is 07081804.
        assert_eq!(
            config(KEY_SHA1, Algorithm::Sha1, 8, 30).code_at(1_111_111_109),
            "07081804"
        );
        assert_eq!(
            config(KEY_SHA1, Algorithm::Sha1, 8, 30)
                .code_at(1_111_111_109)
                .len(),
            8
        );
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
        assert_eq!(
            config(KEY_SHA1, Algorithm::Sha1, 8, 90).code_at(59),
            "84755224"
        );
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
        assert_eq!(
            c.seconds_remaining(u64::MAX),
            (u64::from(u32::MAX) - u64::MAX % u64::from(u32::MAX)) as u32
        );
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
            (
                "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&period=30&digits=6&algorithm=SHA1",
                1_794_432_647u64,
                "877850",
            ),
            (
                "otpauth://totp/Acme:bob?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme&period=60&digits=8&algorithm=SHA256",
                1_794_432_669,
                "71799604",
            ),
            (
                "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=45&digits=7&algorithm=SHA512",
                1_794_432_670,
                "8872212",
            ),
            (
                "otpauth://totp/Steam:me?secret=JBSWY3DPEHPK3PXP&issuer=Steam&period=30&digits=5&encoder=steam",
                1_794_432_669,
                "B7DF4",
            ),
            (
                "otpauth://totp/Steam:me?secret=JBSWY3DPEHPK3PXP&issuer=Steam&encoder=steam&digits=6",
                1_794_432_671,
                "B7DF4N",
            ),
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
            assert_eq!(
                decode_base32(encoded.as_bytes()).unwrap().as_slice(),
                plain.as_bytes()
            );
            let padded = format!("{encoded}{}", "=".repeat((8 - encoded.len() % 8) % 8));
            assert_eq!(
                decode_base32(padded.as_bytes()).unwrap().as_slice(),
                plain.as_bytes()
            );
            assert_eq!(
                decode_base32(encoded.to_lowercase().as_bytes())
                    .unwrap()
                    .as_slice(),
                plain.as_bytes()
            );
        }
    }

    #[test]
    fn base32_tolerates_spaces_dashes_and_case() {
        let want = b"foobar".as_slice();
        for text in [
            "mzxw 6ytb oi",
            "MZXW-6YTB-OI",
            "MzXw6yTbOi",
            " MZXW6YTBOI\n",
            "MZXW 6YTB OI== ",
        ] {
            assert_eq!(
                decode_base32(text.as_bytes()).unwrap().as_slice(),
                want,
                "{text:?}"
            );
        }
    }

    #[test]
    fn base32_rejects_bad_input() {
        for text in [
            "MZXW6YTB1",
            "MZXW6YT0",
            "MZ=XW6YTB",
            "MZXW6YT!",
            "MZXW6YTBO",
            "M",
            "MZX",
            "MZXW6Y",
        ] {
            assert_eq!(
                decode_base32(text.as_bytes()).unwrap_err(),
                Error::InvalidSecret,
                "{text:?}"
            );
        }
        for text in ["", "   ", "====", "- -"] {
            assert_eq!(
                decode_base32(text.as_bytes()).unwrap_err(),
                Error::MissingSecret,
                "{text:?}"
            );
        }
    }

    #[test]
    fn base32_round_trips_every_length() {
        for len in 1..=40usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let text = encode_base32(&data);
            assert_eq!(
                decode_base32(text.as_bytes()).unwrap().as_slice(),
                data.as_slice(),
                "len {len}"
            );
        }
    }

    // --- URI parsing ----------------------------------------------------------------------

    const KEEPASSXC_URI: &str = "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&digits=6&issuer=Example&algorithm=SHA1";

    #[test]
    fn parses_keepassxc_shape() {
        let c = TotpConfig::parse(KEEPASSXC_URI).unwrap();
        assert_eq!(c.algorithm(), Algorithm::Sha1);
        assert_eq!((c.digits(), c.period()), (6, 30));
        assert_eq!(c.issuer(), Some("Example"));
        assert_eq!(c.account(), Some("alice@example.com"));
        assert_eq!(
            c.code_at(59),
            config(KEY_SHA1, Algorithm::Sha1, 6, 30).code_at(59)
        );
        assert_eq!(
            c.secret_base32().as_str(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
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
        for uri in [
            "otpauth://totp/?secret=MZXW6YTB",
            "otpauth://totp?secret=MZXW6YTB",
            "otpauth://totp/?secret=MZXW6YTB&issuer=",
        ] {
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
        let c = TotpConfig::parse(
            "otpauth://totp/My%20Co:j%C3%BCrgen%40x.org?issuer=My%20Co&secret=MZXW%36YTB",
        )
        .unwrap();
        assert_eq!(
            (c.issuer(), c.account()),
            (Some("My Co"), Some("jürgen@x.org"))
        );
        assert_eq!(c.secret_base32().as_str(), "MZXW6YTB");
        let c =
            TotpConfig::parse("otpauth://totp/x?secret=MZXW6YTB&%61lgorithm=%53HA256&digits=%38")
                .unwrap();
        assert_eq!((c.algorithm(), c.digits()), (Algorithm::Sha256, 8));
    }

    #[test]
    fn parameters_in_any_order_and_case() {
        // scheme and type in any case, values in any case, parameter names in lower case
        let c = TotpConfig::parse(
            "OTPAUTH://TOTP/x?algorithm=sha512&digits=8&period=60&secret=mzxw6ytb",
        )
        .unwrap();
        assert_eq!(
            (c.algorithm(), c.digits(), c.period()),
            (Algorithm::Sha512, 8, 60)
        );
        let c = TotpConfig::parse(
            "otpauth://totp/x?period=60&secret=mzxw6ytb&digits=7&algorithm=SHA256",
        )
        .unwrap();
        assert_eq!(
            (c.algorithm(), c.digits(), c.period()),
            (Algorithm::Sha256, 7, 60)
        );
        for (text, want) in [
            ("sha1", Algorithm::Sha1),
            ("Sha256", Algorithm::Sha256),
            ("sha512", Algorithm::Sha512),
            ("HMAC-SHA-256", Algorithm::Sha256),
            ("hmac-sha-512", Algorithm::Sha512),
            ("HMAC-SHA-1", Algorithm::Sha1),
            // anything else is SHA-1, as in KeePassXC (this includes "SHA-512" and " SHA512")
            ("SHA-512", Algorithm::Sha1),
            ("SHA-256", Algorithm::Sha1),
            ("%20SHA256", Algorithm::Sha1),
            ("MD5", Algorithm::Sha1),
            ("", Algorithm::Sha1),
        ] {
            let c = TotpConfig::parse(&format!(
                "otpauth://totp/x?secret=MZXW6YTB&algorithm={text}"
            ))
            .unwrap();
            assert_eq!(c.algorithm(), want, "{text}");
        }
    }

    #[test]
    fn parameter_names_are_case_sensitive() {
        // as in KeePassXC: `Secret=` is not `secret`, `DIGITS=` is not `digits`
        let c = TotpConfig::parse(
            "otpauth://totp/x?secret=MZXW6YTB&DIGITS=8&Period=60&ALGORITHM=SHA256&Encoder=steam",
        )
        .unwrap();
        assert_eq!(
            (c.algorithm(), c.digits(), c.period(), c.encoder()),
            (Algorithm::Sha1, 6, 30, Encoder::Decimal)
        );
        assert_eq!(
            TotpConfig::parse("otpauth://totp/x?Secret=MZXW6YTB").unwrap_err(),
            Error::MissingSecret
        );
        assert_eq!(
            TotpConfig::parse("otpauth://totp/x?SECRET=MZXW6YTB").unwrap_err(),
            Error::MissingSecret
        );
    }

    #[test]
    fn secret_forms_in_uri() {
        let want = b"foobar".as_slice();
        for secret in [
            "MZXW6YTBOI",
            "mzxw6ytboi",
            "MZXW6YTBOI======",
            "MZXW%206YTB%20OI",
            "MZXW-6YTB-OI",
            "mzxw 6ytb oi",
        ] {
            let uri = format!("otpauth://totp/x?secret={secret}");
            assert_eq!(
                TotpConfig::parse(&uri).unwrap().key.as_slice(),
                want,
                "{secret}"
            );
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
        assert_eq!(
            err("otpauth-migration://offline?data=AAAA"),
            Error::NotOtpauth
        );
        assert_eq!(err("otpauth:totp/x?secret=MZXW6YTB"), Error::NotOtpauth);
        assert_eq!(
            err("otpauth://hotp/x?secret=MZXW6YTB&counter=1"),
            Error::UnsupportedHotp
        );
        assert_eq!(
            err("otpauth://HOTP/x?secret=MZXW6YTB"),
            Error::UnsupportedHotp
        );
        assert_eq!(
            err("otpauth://steam/x?secret=MZXW6YTB"),
            Error::UnsupportedType("steam".into())
        );
        assert_eq!(err("otpauth://totp/x"), Error::MissingSecret);
        assert_eq!(err("otpauth://totp/x?secret="), Error::MissingSecret);
        assert_eq!(err("otpauth://totp/x?issuer=a"), Error::MissingSecret);
        assert_eq!(err("otpauth://totp/x?secret=MZX"), Error::InvalidSecret);
        // lengths base32 cannot have (1, 3 or 6 more than a multiple of 8), after the clean-up
        assert_eq!(err("otpauth://totp/x?secret=M"), Error::InvalidSecret);
        assert_eq!(err("otpauth://totp/x?secret=MZXW6Y"), Error::InvalidSecret);
        assert_eq!(
            err("otpauth://totp/x?secret=%25%25%25"),
            Error::InvalidSecret
        ); // "252525"
        assert_eq!(
            err("otpauth://totp/x?secret=99999&digits=6"),
            Error::MissingSecret
        );
        assert_eq!(err("otpauth://totp/x?secret=-%20=="), Error::MissingSecret);
        assert_eq!(err(""), Error::MissingSecret);
    }

    #[test]
    fn bare_secret_gets_defaults() {
        for text in ["MZXW6YTBOI", "mzxw 6ytb oi", " MZXW-6YTB-OI== \n"] {
            let c = TotpConfig::parse(text).unwrap();
            assert_eq!(c.key.as_slice(), b"foobar");
            assert_eq!(
                (c.algorithm(), c.digits(), c.period()),
                (Algorithm::Sha1, 6, 30)
            );
            assert_eq!(
                c.to_uri().as_str(),
                "otpauth://totp/?secret=MZXW6YTBOI&period=30&digits=6&algorithm=SHA1"
            );
        }
        assert_eq!(
            TotpConfig::parse("not base32!").unwrap_err(),
            Error::InvalidSecret
        );
        assert_eq!(
            TotpConfig::from_base32("MZXW6YTBOI")
                .unwrap()
                .key
                .as_slice(),
            b"foobar"
        );
    }

    // --- Reading as KeePassXC does --------------------------------------------------------

    fn read(params: &str) -> TotpConfig {
        TotpConfig::parse(&format!("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP{params}")).unwrap()
    }

    /// Every row was checked with KeePassXC 2.8.0 (`keepassxc-cli show -t`, see
    /// `vault::interop_tests`): the digits it shows are the digits read here.
    #[test]
    fn digits_are_read_and_clamped_as_keepassxc_does() {
        for (value, want) in [
            ("6", 6),
            ("1", 1),
            ("3", 3),
            ("9", 9),
            ("10", 10),
            ("11", 10),
            ("300", 10),
            ("4294967295", 10),
            ("0", 1),
            ("", 1),
            ("six", 1),
            ("-6", 1),
            ("8x", 1),
            ("7.0", 1),
            ("0x8", 1),
            ("99999999999", 1), // does not fit in 32 bits: not a number
            ("4294967296", 1),
            ("+6", 6),
            ("%2B6", 1), // an escaped "+" stays escaped
            ("%38", 8),
            ("007", 7),
            ("%207", 7),
            ("8%20", 8),
            ("%0A8", 1), // a control character is not a space
            ("8%0A", 1),
            ("%", 1),
            ("1%207", 1),
        ] {
            assert_eq!(
                read(&format!("&digits={value}")).digits(),
                want,
                "digits={value:?}"
            );
        }
        assert_eq!(read("").digits(), 6, "absent");
        // Steam: absent is 6 (decision D51), the rest as above
        for (params, want) in [
            ("&encoder=steam", 6),
            ("&encoder=steam&digits=5", 5),
            ("&encoder=steam&digits=8", 8),
            ("&encoder=steam&digits=0", 1),
            ("&encoder=steam&digits=99", 10),
        ] {
            assert_eq!(read(params).digits(), want, "{params}");
        }
    }

    #[test]
    fn period_is_read_and_clamped_as_keepassxc_does() {
        for (value, want) in [
            ("30", 30),
            ("60", 60),
            ("1", 1),
            ("0", 1),
            ("", 1),
            ("abc", 1),
            ("-5", 1),
            ("30.5", 1),
            ("86400", 86_400),
            ("86401", 86_400),
            ("100000", 86_400),
            ("4294967295", 86_400),
            ("4294967296", 1),
            ("99999999999", 1),
            ("%2030", 30),
            ("60%20", 60),
            ("6%200", 1),
            ("6%0A", 1),
        ] {
            assert_eq!(
                read(&format!("&period={value}")).period(),
                want,
                "period={value:?}"
            );
        }
        assert_eq!(read("").period(), 30, "absent");
        // period=0 is one second: no division by zero anywhere
        let c = read("&period=0");
        assert_eq!(c.period(), 1);
        assert_eq!(c.seconds_remaining(12_345), 1);
        assert_eq!(c.code_at(0), c.code_at(0));
        assert_ne!(c.code_at(0), c.code_at(1));
        assert_eq!(c.next_code_at(7), c.code_at(8));
    }

    #[test]
    fn encoder_and_algorithm_follow_keepassxc() {
        for (value, want) in [
            ("steam", Encoder::Steam),
            ("STEAM", Encoder::Decimal),
            ("Steam", Encoder::Decimal),
            ("foo", Encoder::Decimal),
            ("", Encoder::Decimal),
        ] {
            assert_eq!(
                read(&format!("&encoder={value}")).encoder(),
                want,
                "encoder={value:?}"
            );
        }
        assert_eq!(
            read("&encoder=steam&digits=5").code_at(1_794_477_153).len(),
            5
        );
    }

    #[test]
    fn secret_is_cleaned_up_like_keepassxc() {
        let key = |secret: &str| {
            TotpConfig::parse(&format!("otpauth://totp/x?secret={secret}"))
                .unwrap()
                .key
                .to_vec()
        };
        let want = key("MZXW6YTL"); // "fooba" with a trailing L
        // 0, 1 and 8 read as O, L and B; anything that is not a letter or 2-7 is dropped
        assert_eq!(key("MZXW6YT1"), want);
        assert_eq!(key("mzxw6yt1"), want);
        assert_eq!(key("MZXW6YTL====="), want);
        assert_eq!(key("MZ-XW 6Y9T%20L"), want);
        assert_eq!(key("MZ%3DXW6YTL"), want); // %3D is "=", dropped
        assert_eq!(key("MZXW6YT0"), key("MZXW6YTO"));
        assert_eq!(key("MZXW6YT8"), key("MZXW6YTB"));
        assert_eq!(key("GEZDGNBVGY3TQOJQ"), key("GEZDGNBVGY3TQOJQ&digits=8"));
        // a malformed escape is a "%25" (Qt keeps it encoded), whose "2" and "5" stay
        assert_eq!(key("MZXW6YTB%"), key("MZXW6YTB%25"));
        assert_eq!(key("MZXW6Y%25TB"), key("MZXW6Y25TB"));
        assert_eq!(key("JBSWY3DPEHPK%3PXP"), key("JBSWY3DPEHPK253PXP"));
        // a '+' is a letter-less character like any other
        assert_eq!(key("MZXW+6YTL"), want);
        // the first secret wins
        assert_eq!(key("MZXW6YTL&secret=GEZDGNBVGY3TQOJQ"), want);
        // whatever is in the secret, reading never panics
        for secret in [
            "%", "%%", "%2", "%C3", "%C3%28", "%FF%FE", "é", "\u{0}", "%00", "\n", "%zz",
        ] {
            let _ = TotpConfig::parse(&format!("otpauth://totp/x?secret={secret}MZXW6YTB"));
        }
    }

    #[test]
    fn label_and_issuer_never_fail_the_parse() {
        let c = TotpConfig::parse("otpauth://totp/x%zz:a%4?secret=MZXW6YTB&issuer=%C3%28").unwrap();
        assert_eq!(c.account(), Some("a%4"));
        assert!(c.issuer().is_some());
        let c = TotpConfig::parse("otpauth://totp/Acme:bob?secret=MZXW6YTB&issuer=%zz").unwrap();
        assert_eq!(c.issuer(), Some("%zz"));
    }

    /// KeePassXC computes `quint32 digitsPower = pow(10, digits)`: from 10^10 on the number
    /// wraps modulo 2^32, so 10-digit codes are taken modulo 1410065408 (checked against
    /// `keepassxc-cli` in `vault::interop_tests`).
    #[test]
    fn ten_digit_codes_wrap_like_keepassxc() {
        assert_eq!(code_modulus(10, 9), 1_000_000_000);
        assert_eq!(code_modulus(10, 10), 1_410_065_408);
        assert_eq!(format_decimal(2_000_000_000, 10), "0589934592");
        assert_eq!(format_decimal(1_410_065_407, 10), "1410065407");
        assert_eq!(format_decimal(123, 10), "0000000123");
        assert_eq!(format_decimal(2_000_000_000, 9), "000000000");
        // Steam: 26^7 = 8031810176 wraps to 3736842880 (> 2^31, so the 31-bit value is unchanged)
        assert_eq!(code_modulus(26, 7), 3_736_842_880);
        assert!(format_steam(1_284_755_224, 7).starts_with("GG5F5"));
        // every length of every kind, at the extremes: no panic, the right number of characters
        for digits in 1..=10u8 {
            for value in [0, 1, 0x7fff_ffff] {
                assert_eq!(format_decimal(value, digits).len(), usize::from(digits));
                assert_eq!(format_steam(value, digits).len(), usize::from(digits));
            }
        }
    }

    #[test]
    fn reading_never_panics_or_divides_by_zero() {
        for digits in [0, 1, 5, 6, 9, 10, 11, 4_000_000_000u32] {
            for period in [0u32, 1, 30, 86_400, 4_000_000_000] {
                for encoder in ["", "&encoder=steam"] {
                    let uri = format!(
                        "otpauth://totp/x?secret=MZXW6YTB&digits={digits}&period={period}{encoder}"
                    );
                    let c = TotpConfig::parse(&uri).unwrap();
                    assert!((1..=10).contains(&c.digits()) && (1..=86_400).contains(&c.period()));
                    for time in [0, 1, 29, 30, u64::from(u32::MAX), u64::MAX] {
                        assert_eq!(c.code_at(time).len(), usize::from(c.digits()));
                        let _ = c.next_code_at(time);
                        assert!((1..=c.period()).contains(&c.seconds_remaining(time)));
                    }
                }
            }
        }
    }

    /// What reading does not copy from KeePassXC (see [`TotpConfig::parse`]).
    #[test]
    fn deliberate_differences_from_keepassxc() {
        let err = |uri: &str| TotpConfig::parse(uri).unwrap_err();
        // KeePassXC computes a time-based code for every type; hotp would be a wrong code
        assert_eq!(
            err("otpauth://hotp/x?secret=MZXW6YTB&counter=1"),
            Error::UnsupportedHotp
        );
        assert_eq!(
            err("otpauth://foo/x?secret=MZXW6YTB"),
            Error::UnsupportedType("foo".into())
        );
        // KeePassXC computes a code from an empty key for these
        assert_eq!(err("otpauth://totp/x?secret="), Error::MissingSecret);
        assert_eq!(err("otpauth://totp/x"), Error::MissingSecret);
        assert_eq!(err("otpauth://totp/x?secret=MZX"), Error::InvalidSecret);
        // KeePassXC shows 6 characters for Steam without `digits` (decision D51)
        assert_eq!(
            TotpConfig::parse("otpauth://totp/x?secret=MZXW6YTB&encoder=steam")
                .unwrap()
                .digits(),
            6
        );
        // KeePassXC ignores an `otp` field with leading white space
        assert!(TotpConfig::parse("  otpauth://totp/x?secret=MZXW6YTB").is_ok());
        // writing keeps the strict limits
        let mut c = TotpConfig::from_key(KEY_SHA1).unwrap();
        assert_eq!(c.set_digits(10), Err(Error::DigitsOutOfRange(10)));
        assert_eq!(c.set_digits(5), Err(Error::DigitsOutOfRange(5)));
        assert_eq!(c.set_period(0), Err(Error::ZeroPeriod));
        assert_eq!(
            TotpConfig::from_base32("MZXW6YT1").unwrap_err(),
            Error::InvalidSecret
        );
        assert_eq!(
            TotpConfig::parse("MZXW6YT0").unwrap_err(),
            Error::InvalidSecret
        );
        // a parsed URI with 3 digits is read as such, and a modified one is written back as is
        let mut c =
            TotpConfig::parse("otpauth://totp/x?secret=MZXW6YTB&digits=3&period=0").unwrap();
        c.set_issuer(Some("I"));
        assert_eq!(
            c.to_uri().as_str(),
            "otpauth://totp/I:x?secret=MZXW6YTB&period=1&digits=3&issuer=I&algorithm=SHA1"
        );
    }

    // --- Serialisation --------------------------------------------------------------------

    #[test]
    fn unmodified_uri_is_returned_byte_for_byte() {
        for uri in [
            KEEPASSXC_URI,
            "OTPAUTH://TOTP/x?secret=mzxw 6ytb&foo=bar%20baz&flag&Image=https%3A%2F%2Fx%2Fi.png",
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
        assert_eq!(
            (back.issuer(), back.account()),
            (Some("My Co & Sons"), Some("jürgen:x y"))
        );
        assert_eq!(
            (back.algorithm(), back.digits(), back.period()),
            (Algorithm::Sha256, 8, 60)
        );
    }

    #[test]
    fn modification_regenerates_and_keeps_unknown_parameters() {
        let mut c =
            TotpConfig::parse("otpauth://totp/Acme:bob?secret=MZXW6YTB&image=a%2Fb&foo&Lock=1")
                .unwrap();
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
            assert_eq!(
                (c.algorithm(), c.digits(), c.period()),
                (a.algorithm(), a.digits(), a.period())
            );
            assert_eq!((c.issuer(), c.account()), (a.issuer(), a.account()));
            assert_eq!(c.code_at(1_234_567_890), a.code_at(1_234_567_890));
        }
    }

    #[test]
    fn steam_uri_round_trip() {
        let c = TotpConfig::parse(
            "otpauth://totp/Steam:me?secret=MZXW6YTB&digits=5&issuer=Steam&encoder=steam",
        )
        .unwrap();
        assert_eq!((c.encoder(), c.digits()), (Encoder::Steam, 5));
        let mut m = c.clone();
        m.set_account(Some("you"));
        assert_eq!(
            m.to_uri().as_str(),
            "otpauth://totp/Steam:you?secret=MZXW6YTB&period=30&digits=5&issuer=Steam&algorithm=SHA1&encoder=steam"
        );
        // Steam code length follows `digits` (as in KeePassXC); default 6 without `digits` (D51).
        let c =
            TotpConfig::parse("otpauth://totp/s?secret=MZXW6YTB&encoder=STEAM&digits=8").unwrap();
        assert_eq!((c.digits(), c.code_at(0).len()), (8, 8));
        let c = TotpConfig::parse("otpauth://totp/s?secret=MZXW6YTB&encoder=steam").unwrap();
        assert_eq!((c.digits(), c.code_at(0).len()), (6, 6));
        // out of range is clamped when reading (1 to 10), as KeePassXC does
        for (digits, want) in [("0", 1), ("11", 10), ("x", 1)] {
            let uri = format!("otpauth://totp/s?secret=MZXW6YTB&encoder=steam&digits={digits}");
            assert_eq!(TotpConfig::parse(&uri).unwrap().digits(), want, "{digits}");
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
        assert_eq!(
            Error::UnsupportedHotp.to_string(),
            "counter-based (HOTP) codes are not supported"
        );
        assert!(Error::DigitsOutOfRange(9).to_string().contains('9'));
        assert!(
            Error::UnsupportedType("foo".into())
                .to_string()
                .contains("foo")
        );
    }

    // ---- KeePassXC storage forms (step 1.7) -------------------------------------------------

    const RFC_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn stored_uri_is_what_keepassxc_writes() {
        let mut c = TotpConfig::from_base32(RFC_B32).unwrap();
        assert_eq!(
            c.to_stored_uri("Mail", "me@x.org").as_str(),
            format!(
                "otpauth://totp/Mail:me%40x.org?secret={RFC_B32}&period=30&digits=6&issuer=Mail"
            )
        );
        c.set_algorithm(Algorithm::Sha256);
        c.set_encoder(Encoder::Steam);
        assert_eq!(
            c.to_stored_uri("", "").as_str(),
            format!(
                "otpauth://totp/KeePassXC:none?secret={RFC_B32}&period=30&digits=5&issuer=KeePassXC&encoder=steam&algorithm=SHA256"
            )
        );
        // 10 bytes: 16 characters, no padding; 6 bytes: 10 characters and six `=`
        assert!(
            !TotpConfig::from_key(&[1; 10])
                .unwrap()
                .to_stored_uri("t", "u")
                .contains("%3D")
        );
        let six = TotpConfig::from_key(&[1; 6])
            .unwrap()
            .to_stored_uri("t", "u");
        assert_eq!(six.matches("%3D").count(), 6);
        assert!(six.contains("?secret=AEAQCAIBAE%3D%3D%3D%3D%3D%3D&"));
        // the configuration's own label and issuer win over the entry's
        let parsed =
            TotpConfig::parse(&format!("otpauth://totp/Acme:bob?secret={RFC_B32}")).unwrap();
        let mut changed = parsed.clone();
        changed.set_period(60).unwrap();
        assert!(
            changed
                .to_stored_uri("t", "u")
                .starts_with("otpauth://totp/Acme:bob?secret=")
        );
        // an unmodified URI is returned as it is
        assert_eq!(
            parsed.to_stored_uri("t", "u").as_str(),
            format!("otpauth://totp/Acme:bob?secret={RFC_B32}")
        );
        // and what is stored is read back to the same codes
        let back = TotpConfig::parse(&c.to_stored_uri("a b", "c&d")).unwrap();
        assert_eq!(back.algorithm(), Algorithm::Sha256);
        assert_eq!(back.encoder(), Encoder::Steam);
        assert_eq!(back.code_at(59), c.code_at(59));
    }

    #[test]
    fn legacy_and_keeotp_settings_follow_parse_settings() {
        let read =
            |settings: &str, seed: &str| TotpConfig::parse_keepassxc_settings(settings, seed);
        assert!(read("", "").unwrap().is_none());
        let c = read("60;8", RFC_B32).unwrap().unwrap();
        assert_eq!(
            (c.period(), c.digits(), c.encoder()),
            (60, 8, Encoder::Decimal)
        );
        let c = read("45;S", RFC_B32).unwrap().unwrap();
        assert_eq!(
            (c.period(), c.digits(), c.encoder()),
            (30, 5, Encoder::Steam)
        );
        let c = read("", RFC_B32).unwrap().unwrap();
        assert_eq!((c.period(), c.digits()), (30, 6));
        let c = read("0;99", RFC_B32).unwrap().unwrap();
        assert_eq!((c.period(), c.digits()), (1, 10));
        let c = read(
            &format!("key={RFC_B32}&size=8&step=60&otpHashMode=SHA512"),
            "",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            (c.period(), c.digits(), c.algorithm()),
            (60, 8, Algorithm::Sha512)
        );
        // a URI ignores the seed; leading white space is not a URI
        let uri = format!("otpauth://totp/x?secret={RFC_B32}");
        assert_eq!(
            read(&uri, "JBSWY3DP")
                .unwrap()
                .unwrap()
                .secret_base32()
                .as_str(),
            RFC_B32
        );
        assert_eq!(read(&format!(" {uri}"), "").err(), Some(Error::NotOtpauth));
        // no seed, not a KeeOtp text: nothing to compute
        assert_eq!(read("30;6", "").err(), Some(Error::NotOtpauth));
        assert_eq!(read("30;6", "!!").err(), Some(Error::MissingSecret));
        assert_eq!(read("30;6", "J").err(), Some(Error::InvalidSecret));
    }

    #[test]
    fn keepass2_plugin_fields_follow_from_keepass2_totp() {
        let read = TotpConfig::from_keepass2_fields;
        assert!(read("", "HMAC-SHA-1", "6", "30").unwrap().is_none());
        let c = read(RFC_B32, "HMAC-SHA-256", "8", "60").unwrap().unwrap();
        assert_eq!(
            (c.algorithm(), c.digits(), c.period()),
            (Algorithm::Sha256, 8, 60)
        );
        let c = read(RFC_B32, "", "", "").unwrap().unwrap();
        assert_eq!(
            (c.algorithm(), c.digits(), c.period()),
            (Algorithm::Sha1, 6, 30)
        );
        // the period is not limited to a day, as in KeePassXC
        assert_eq!(
            read(RFC_B32, "", "", "100000").unwrap().unwrap().period(),
            100_000
        );
        assert_eq!(
            read(RFC_B32, "", "0", "").unwrap_err(),
            Error::DigitsOutOfRange(0)
        );
        assert_eq!(
            read(RFC_B32, "", "11", "").unwrap_err(),
            Error::DigitsOutOfRange(11)
        );
        assert_eq!(read(RFC_B32, "", "", "0").unwrap_err(), Error::ZeroPeriod);
        assert_eq!(read("J", "", "", "").unwrap_err(), Error::InvalidSecret);
    }
}
