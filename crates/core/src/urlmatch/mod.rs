//! Matching the URL of a web page with the URLs of vault entries, for the browser extension.
//!
//! The extension fills passwords according to the result, so every doubt means "no match": a
//! false positive would hand a password to the wrong site. The rules (decision D20: same
//! registrable domain, several URLs per entry):
//!
//! - only `http` and `https` pages and entry URLs count (`file://`, `ftp://`, `cmd://`, ... never
//!   match); an entry URL written without a scheme (`example.com`) is read as `https`;
//! - the scheme must be the same, with one exception (decision D50, as KeePassXC does): an entry
//!   saved as `http://` is also offered on an `https` page, the upgrade of the same site. The
//!   reverse never happens: an `https` entry is never offered on an `http` page;
//! - the port must be the same (the scheme's default when not written). For an `http` entry on
//!   an `https` page the ports cannot be "the same" by number, so only the natural upgrade is
//!   accepted: the entry on the `http` default port (80, written or not) and the page on the
//!   `https` default port (443, written or not). Any other port on either side, even the same
//!   number on both, does not match;
//! - the path never excludes a match; it only raises the [`Quality`];
//! - user information is ignored and never part of the host (`https://example.com@evil.com/`
//!   is `evil.com`); `\` ends the host like `/`, as in browsers;
//! - IP addresses (v4 strictly as dotted quad, v6 in brackets) match only the same address;
//! - single-label hosts (`localhost`) and public suffixes (`co.uk`, `github.io`) match only the
//!   identical host;
//! - otherwise two hosts match when they have the same registrable domain, so `login.example.com`
//!   and `example.com` match, but `a.github.io` and `b.github.io` do not;
//! - hosts are compared in lowercase ASCII, trailing dot removed, internationalised labels in
//!   Punycode (no Unicode mapping: lookalikes stay different);
//! - control characters, whitespace inside the URL, userinfo-only tricks, URLs over 8 KiB and
//!   anything not understood: no match.
//!
//! KeePassXC's extras (wildcards `*`, `"exact"` quoting, `keepassxc://` references, passkey
//! relying party) are not interpreted: an additional URL using them does not match.
//!
//! The additional URLs of an entry are read as KeePassXC 2.8 writes them: every custom field
//! whose name starts with `KP2A_URL` (`KP2A_URL`, `KP2A_URL_1`, ...) and whose value is not
//! empty and not protected. See [`Vault::find_entries_for_url`].
//!
//! Registrable domains come from the Public Suffix List (`psl` crate), see `suffix.rs`.

mod parse;
mod punycode;
mod suffix;

#[cfg(test)]
mod tests;

use std::borrow::Cow;

use parse::{Host, Parsed, Scheme};

use crate::vault::{EntryId, Vault};

/// Name prefix of the custom fields in which KeePassXC (and KeePassHttp's `KP2A_URL`) keeps an
/// entry's additional URLs.
pub const ADDITIONAL_URL_FIELD_PREFIX: &str = "KP2A_URL";

/// The name for a new additional URL field of an entry that already has fields named `taken`
/// (any names, not only the additional URLs): the first free one in KeePassXC's sequence
/// `KP2A_URL`, `KP2A_URL_1`, `KP2A_URL_2`, ...
pub fn free_additional_url_name<'a>(taken: impl IntoIterator<Item = &'a str>) -> String {
    let taken: Vec<&str> = taken.into_iter().collect();
    let mut name = ADDITIONAL_URL_FIELD_PREFIX.to_owned();
    let mut number = 0usize;
    while taken.contains(&name.as_str()) {
        number += 1;
        name = format!("{ADDITIONAL_URL_FIELD_PREFIX}_{number}");
    }
    name
}

/// How well an entry URL matches a page, worst first (so `Ord` ranks the better match higher).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Quality {
    /// Different hosts with the same registrable domain (`login.example.com` and `example.com`).
    SameDomain,
    /// Identical host (and scheme and port).
    SameHost,
    /// Identical host, and the page's path is the entry URL's path or below it.
    SameHostAndPath,
}

/// A page URL, read once to be compared with many entry URLs.
#[derive(Debug, Clone)]
pub struct SiteUrl {
    parsed: Parsed,
    /// Byte offset into `parsed.host` (when `Host::Domain`) where the registrable domain starts;
    /// cached once on parse so it is not recomputed for every vault entry.
    registrable_offset: Option<usize>,
}

impl SiteUrl {
    /// Reads the URL of a web page. `None` when it is not an acceptable `http`/`https` URL (see
    /// the module documentation); such a page matches nothing.
    pub fn parse(page_url: &str) -> Option<Self> {
        let parsed = parse::parse(page_url, false)?;
        let registrable_offset = match &parsed.host {
            Host::Domain(host) => {
                suffix::registrable_domain(host).map(|domain| host.len() - domain.len())
            }
            Host::Ip(_) => None,
        };
        Some(Self {
            parsed,
            registrable_offset,
        })
    }

    fn registrable_domain(&self) -> Option<&str> {
        match (&self.parsed.host, self.registrable_offset) {
            (Host::Domain(host), Some(offset)) => host.get(offset..),
            _ => None,
        }
    }

    /// How well `entry_url` matches this page, or `None` when it does not.
    pub fn match_entry_url(&self, entry_url: &str) -> Option<Quality> {
        let raw = parse::parse_raw(entry_url, true)?;
        let page = &self.parsed;
        if !scheme_and_port_match(raw.scheme, raw.port, page.scheme, page.port) {
            return None;
        }
        match &page.host {
            Host::Ip(page_ip) => {
                let entry_ip = parse::parse_ip_host(raw.host_text)?;
                (page_ip == &entry_ip).then(|| path_quality(&page.path, raw.tail))
            }
            Host::Domain(page_host) => {
                if raw.host_text.is_ascii() {
                    let mut buf = [0u8; parse::MAX_HOST_LEN];
                    let entry_host = parse::normalize_ascii_domain(raw.host_text, &mut buf)?;
                    self.match_domain(page_host, entry_host, raw.tail)
                } else {
                    let Host::Domain(entry_host) = parse::parse_host(raw.host_text)? else {
                        return None;
                    };
                    self.match_domain(page_host, &entry_host, raw.tail)
                }
            }
        }
    }

    fn match_domain(&self, page_host: &str, entry_host: &str, entry_tail: &str) -> Option<Quality> {
        if page_host == entry_host {
            return Some(path_quality(&self.parsed.path, entry_tail));
        }
        let da = self.registrable_domain()?;
        // Mathematically equivalent suffix pre-check: `registrable_domain(entry_host)` is always
        // a label-aligned suffix of `entry_host`, so it can only equal `da` when `entry_host` is
        // `da` or a subdomain `*.da`.
        let suffix_matches = entry_host == da
            || (entry_host.len() > da.len()
                && entry_host.as_bytes()[entry_host.len() - da.len() - 1] == b'.'
                && entry_host.ends_with(da));
        if !suffix_matches {
            return None;
        }
        let db = suffix::registrable_domain(entry_host)?;
        (da == db).then_some(Quality::SameDomain)
    }

    /// The WebAuthn origin of the page (`scheme://host[:port]`, default port left out, the form
    /// `clientDataJSON` carries), or `None` when the page cannot use WebAuthn here: an IP address
    /// (never a valid relying party ID), or plain `http` anywhere but `localhost` (not a secure
    /// context).
    pub fn webauthn_origin(&self) -> Option<String> {
        let Host::Domain(host) = &self.parsed.host else {
            return None;
        };
        let secure = match self.parsed.scheme {
            Scheme::Https => true,
            Scheme::Http => host == "localhost" || host.ends_with(".localhost"),
        };
        if !secure {
            return None;
        }
        let scheme = match self.parsed.scheme {
            Scheme::Https => "https",
            Scheme::Http => "http",
        };
        Some(if self.parsed.port == self.parsed.scheme.default_port() {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{}", self.parsed.port)
        })
    }

    /// The relying party ID a page gets when it names none: its host (`None` for an IP address).
    pub fn default_rp_id(&self) -> Option<String> {
        match &self.parsed.host {
            Host::Domain(host) => Some(host.clone()),
            Host::Ip(_) => None,
        }
    }

    /// Whether this page may use `rp_id` as relying party ID (WebAuthn: the ID is the page's
    /// host or a registrable domain suffix of it, so `login.example.com` may use `example.com`
    /// but never `com`, a public suffix like `github.io`, or another site). `rp_id` must be in
    /// canonical form: lowercase ASCII (Punycode for IDN), no trailing dot. A page whose host has
    /// no registrable domain (`localhost`, a public suffix) may only use its own host.
    pub fn allows_rp_id(&self, rp_id: &str) -> bool {
        let Host::Domain(host) = &self.parsed.host else {
            return false;
        };
        if rp_id.is_empty() {
            return false;
        }
        if rp_id == host {
            return true;
        }
        let Some(registrable) = self.registrable_domain() else {
            return false;
        };
        host.strip_suffix(rp_id)
            .is_some_and(|before| before.ends_with('.'))
            && rp_id.len() >= registrable.len()
    }

    /// The best quality over several entry URLs (one entry can have many), or `None`.
    pub fn best_match<'a>(&self, entry_urls: impl IntoIterator<Item = &'a str>) -> Option<Quality> {
        let mut best = None;
        for url in entry_urls {
            if let Some(q) = self.match_entry_url(url) {
                if q == Quality::SameHostAndPath {
                    return Some(Quality::SameHostAndPath);
                }
                if best.is_none_or(|b| q > b) {
                    best = Some(q);
                }
            }
        }
        best
    }
}

/// Same scheme and same port, or an `http` entry on its default port offered on an `https` page on
/// its default port (never the reverse).
fn scheme_and_port_match(
    entry_scheme: Scheme,
    entry_port: u16,
    page_scheme: Scheme,
    page_port: u16,
) -> bool {
    match (entry_scheme, page_scheme) {
        (Scheme::Http, Scheme::Https) => {
            entry_port == Scheme::Http.default_port() && page_port == Scheme::Https.default_port()
        }
        (a, b) => a == b && entry_port == page_port,
    }
}

fn path_quality(page_path: &str, entry_tail: &str) -> Quality {
    let path_end = entry_tail.find(['?', '#']).unwrap_or(entry_tail.len());
    let raw_path = &entry_tail[..path_end];
    let normalized: Cow<'_, str> = if raw_path.contains('\\') {
        Cow::Owned(raw_path.replace('\\', "/"))
    } else {
        Cow::Borrowed(raw_path)
    };
    let wanted = normalized.trim_end_matches('/');
    let under = wanted.is_empty()
        || page_path == wanted
        || page_path
            .strip_prefix(wanted)
            .is_some_and(|rest| rest.starts_with('/'));
    if under && !wanted.is_empty() {
        Quality::SameHostAndPath
    } else {
        Quality::SameHost
    }
}

/// One entry that matches a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UrlMatch {
    /// The entry.
    pub entry: EntryId,
    /// How well it matches (the best of its URLs).
    pub quality: Quality,
}

/// Pure convenience: `SiteUrl::parse(page_url)` then [`SiteUrl::best_match`].
pub fn match_urls<'a>(
    page_url: &str,
    entry_urls: impl IntoIterator<Item = &'a str>,
) -> Option<Quality> {
    SiteUrl::parse(page_url)?.best_match(entry_urls)
}

impl Vault {
    /// The entries whose URL (the `URL` field or any additional `KP2A_URL*` field) matches
    /// `page_url`, best match first; equal qualities keep the tree order. Entries in the
    /// recycle bin are left out. Expired entries are included. An unacceptable `page_url`
    /// gives an empty list.
    pub fn find_entries_for_url(&self, page_url: &str) -> Vec<UrlMatch> {
        let Some(site) = SiteUrl::parse(page_url) else {
            return Vec::new();
        };
        let mut found: Vec<UrlMatch> = self
            .groups_excluding_recycle_bin()
            .flat_map(|group| group.entries())
            .filter_map(|entry| {
                let quality = site.best_match(entry.url_candidates())?;
                Some(UrlMatch {
                    entry: entry.id(),
                    quality,
                })
            })
            .collect();
        // stable: equal qualities stay in tree order
        found.sort_by_key(|m| std::cmp::Reverse(m.quality));
        found
    }
}
