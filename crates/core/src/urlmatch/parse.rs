//! A deliberately small, strict URL reader: just enough to get scheme, host, port and path out
//! of a page URL or an entry URL. Anything doubtful is rejected (`None`), and a rejected URL
//! never matches anything.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use super::punycode;

/// Longest URL (in bytes) that is looked at; longer ones are rejected.
pub(super) const MAX_URL_LEN: usize = 8192;
pub(super) const MAX_HOST_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub(super) fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Host {
    /// ASCII lowercase domain name, no trailing dot; IDN labels in `xn--` form.
    Domain(String),
    Ip(IpAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Parsed {
    pub scheme: Scheme,
    pub host: Host,
    /// Effective port (the scheme's default when none is written).
    pub port: u16,
    /// Path without query and fragment, backslashes read as slashes; empty or starting with `/`.
    pub path: String,
}

/// Unallocated parts of a URL after validating length, characters, scheme and port.
pub(super) struct RawUrl<'a> {
    pub scheme: Scheme,
    pub host_text: &'a str,
    /// Effective port (the scheme's default when none is written).
    pub port: u16,
    /// Tail starting at the path/query/fragment delimiter (or empty).
    pub tail: &'a str,
}

/// Parses `input` into borrowed slices and validates scheme and port without allocating.
/// With `allow_schemeless`, `example.com/x` is read as an `https` URL.
pub(super) fn parse_raw(input: &str, allow_schemeless: bool) -> Option<RawUrl<'_>> {
    if input.len() > MAX_URL_LEN {
        return None;
    }
    let input = input.trim_matches(|c: char| c == ' ' || c == '\t');
    // control characters and any other whitespace anywhere: reject rather than guess what a
    // browser would strip
    if input.is_empty() {
        return None;
    }
    if input.is_ascii() {
        if input.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return None;
        }
    } else if input.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (scheme, rest) = match input.split_once("://") {
        Some((scheme, rest)) => {
            let scheme = if scheme.eq_ignore_ascii_case("https") {
                Scheme::Https
            } else if scheme.eq_ignore_ascii_case("http") {
                Scheme::Http
            } else {
                return None;
            };
            (scheme, rest)
        }
        None if allow_schemeless => {
            // "scheme:rest" without slashes (mailto:, javascript:, data:) is not a host
            if input.starts_with("//") || looks_like_scheme(input) {
                return None;
            }
            (Scheme::Https, input)
        }
        None => return None,
    };
    // like a browser, `\` ends the authority just as `/` does
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    // everything up to the LAST '@' is user information (`https://example.com@evil.com/`)
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host_text, port_text) = split_host_port(host_port)?;
    let port = match port_text {
        None | Some("") => scheme.default_port(),
        Some(text) => {
            if text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            match text.parse::<u16>() {
                Ok(0) | Err(_) => return None,
                Ok(port) => port,
            }
        }
    };
    Some(RawUrl {
        scheme,
        host_text,
        port,
        tail,
    })
}

/// Parses `input`. With `allow_schemeless`, `example.com/x` is read as an `https` URL (how users
/// write the URL of an entry); without it a scheme is required.
pub(super) fn parse(input: &str, allow_schemeless: bool) -> Option<Parsed> {
    let raw = parse_raw(input, allow_schemeless)?;
    let host = parse_host(raw.host_text)?;
    let path_end = raw.tail.find(['?', '#']).unwrap_or(raw.tail.len());
    let path = raw.tail[..path_end].replace('\\', "/");
    Some(Parsed {
        scheme: raw.scheme,
        host,
        port: raw.port,
        path,
    })
}

/// `name:...` where `name` is a plausible scheme and what follows is not a port number.
fn looks_like_scheme(input: &str) -> bool {
    let Some((name, after)) = input.split_once(':') else {
        return false;
    };
    let is_scheme = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !is_scheme {
        return false;
    }
    // "example.com:8443/x" is a host with a port, not a scheme
    let port_digits = after.split(['/', '\\', '?', '#']).next().unwrap_or("");
    !(port_digits.is_empty() || port_digits.bytes().all(|b| b.is_ascii_digit()))
}

fn split_host_port(host_port: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':')?),
        };
        // keep the brackets so that `parse_host` knows it is an IPv6 literal
        let host = host_port.get(..inside.len() + 2)?;
        Some((host, port))
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port)) => Some((host, Some(port))),
            None => Some((host_port, None)),
        }
    }
}

/// Parses an IP address literal (strict dotted-quad IPv4, with optional single trailing dot, or
/// bracketed IPv6) without allocating.
pub(super) fn parse_ip_host(text: &str) -> Option<IpAddr> {
    if let Some(inner) = text.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        return Ipv6Addr::from_str(inner).ok().map(IpAddr::V6);
    }
    let text = text.strip_suffix('.').unwrap_or(text);
    Ipv4Addr::from_str(text).ok().map(IpAddr::V4)
}

/// Normalizes an ASCII domain `text` into `buf` without heap allocation, returning the lowercase
/// slice if it is a valid non-IP domain name. Returns `None` if invalid, non-ASCII, bracketed
/// IPv6, or IPv4-like (all-digit or `0x`-prefixed final label).
pub(super) fn normalize_ascii_domain<'a>(
    text: &str,
    buf: &'a mut [u8; MAX_HOST_LEN],
) -> Option<&'a str> {
    if text.starts_with('[') || !text.is_ascii() {
        return None;
    }
    let text = text.strip_suffix('.').unwrap_or(text);
    if text.is_empty() || text.len() > MAX_HOST_LEN {
        return None;
    }
    let bytes = text.as_bytes();
    let mut label_start = 0usize;
    let mut last_label_start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'.' {
            let label_len = i - label_start;
            if label_len == 0 || label_len > MAX_LABEL_LEN {
                return None;
            }
            buf[i] = b'.';
            label_start = i + 1;
            last_label_start = label_start;
        } else {
            let lower = b.to_ascii_lowercase();
            if !valid_ascii_byte(lower) {
                return None;
            }
            buf[i] = lower;
        }
    }
    let last_len = bytes.len() - label_start;
    if last_len == 0 || last_len > MAX_LABEL_LEN {
        return None;
    }
    let last = &buf[last_label_start..bytes.len()];
    if last.iter().all(u8::is_ascii_digit) || last.starts_with(b"0x") {
        return None;
    }
    std::str::from_utf8(&buf[..bytes.len()]).ok()
}

pub(super) fn parse_host(text: &str) -> Option<Host> {
    if let Some(inner) = text.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        // zone identifiers (`%eth0`) and anything but a plain address are refused
        return Ipv6Addr::from_str(inner)
            .ok()
            .map(|ip| Host::Ip(IpAddr::V6(ip)));
    }
    let text = text.strip_suffix('.').unwrap_or(text);
    if text.is_empty() || text.len() > MAX_HOST_LEN * 4 {
        return None;
    }
    let mut ascii = String::with_capacity(text.len());
    for (i, label) in text.split('.').enumerate() {
        if i > 0 {
            ascii.push('.');
        }
        push_ascii_label(label, &mut ascii)?;
    }
    if ascii.len() > MAX_HOST_LEN {
        return None;
    }
    // A last label that is a number (or looks like 0x..) is an IPv4 address to a browser,
    // in forms Rust does not parse (`127.1`, `0x7f.1`, `2130706433`): accept only the strict
    // dotted quad, refuse the rest.
    let last = ascii.rsplit('.').next().unwrap_or("");
    if last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x") {
        return Ipv4Addr::from_str(&ascii)
            .ok()
            .map(|ip| Host::Ip(IpAddr::V4(ip)));
    }
    Some(Host::Domain(ascii))
}

/// Appends one label as lowercase ASCII (Punycode for non-ASCII) directly into `out` without
/// allocating a `String` per label, or returns `None` if it is not acceptable.
fn push_ascii_label(label: &str, out: &mut String) -> Option<()> {
    if label.is_empty() {
        return None;
    }
    if label.is_ascii() {
        if label.len() > MAX_LABEL_LEN {
            return None;
        }
        for b in label.bytes() {
            let lower = b.to_ascii_lowercase();
            if !valid_ascii_byte(lower) {
                return None;
            }
            out.push(lower as char);
        }
        Some(())
    } else {
        // No Unicode normalisation or mapping beyond lowercase: two spellings that merely look
        // alike stay different, which is the safe direction.
        let chars: Vec<char> = label.chars().flat_map(char::to_lowercase).collect();
        if chars.iter().any(|c| c.is_ascii() && !valid_ascii(*c)) {
            return None;
        }
        let encoded = punycode::encode(&chars)?;
        if 4 + encoded.len() > MAX_LABEL_LEN || !encoded.bytes().all(valid_ascii_byte) {
            return None;
        }
        out.push_str("xn--");
        out.push_str(&encoded);
        Some(())
    }
}

fn valid_ascii_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
}

fn valid_ascii(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_'
}
