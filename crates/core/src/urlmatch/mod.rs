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
pub struct SiteUrl(Parsed);

impl SiteUrl {
    /// Reads the URL of a web page. `None` when it is not an acceptable `http`/`https` URL (see
    /// the module documentation); such a page matches nothing.
    pub fn parse(page_url: &str) -> Option<Self> {
        parse::parse(page_url, false).map(Self)
    }

    /// How well `entry_url` matches this page, or `None` when it does not.
    pub fn match_entry_url(&self, entry_url: &str) -> Option<Quality> {
        let entry = parse::parse(entry_url, true)?;
        let page = &self.0;
        if !scheme_and_port_match(&entry, page) {
            return None;
        }
        match (&page.host, &entry.host) {
            (Host::Ip(a), Host::Ip(b)) => (a == b).then(|| path_quality(page, &entry)),
            (Host::Domain(a), Host::Domain(b)) => {
                if a == b {
                    Some(path_quality(page, &entry))
                } else {
                    let (da, db) = (
                        suffix::registrable_domain(a)?,
                        suffix::registrable_domain(b)?,
                    );
                    (da == db).then_some(Quality::SameDomain)
                }
            }
            _ => None,
        }
    }

    /// The WebAuthn origin of the page (`scheme://host[:port]`, default port left out, the form
    /// `clientDataJSON` carries), or `None` when the page cannot use WebAuthn here: an IP address
    /// (never a valid relying party ID), or plain `http` anywhere but `localhost` (not a secure
    /// context).
    pub fn webauthn_origin(&self) -> Option<String> {
        let Host::Domain(host) = &self.0.host else {
            return None;
        };
        let secure = match self.0.scheme {
            Scheme::Https => true,
            Scheme::Http => host == "localhost" || host.ends_with(".localhost"),
        };
        if !secure {
            return None;
        }
        let scheme = match self.0.scheme {
            Scheme::Https => "https",
            Scheme::Http => "http",
        };
        Some(if self.0.port == self.0.scheme.default_port() {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{}", self.0.port)
        })
    }

    /// The relying party ID a page gets when it names none: its host (`None` for an IP address).
    pub fn default_rp_id(&self) -> Option<String> {
        match &self.0.host {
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
        let Host::Domain(host) = &self.0.host else {
            return false;
        };
        if rp_id.is_empty() {
            return false;
        }
        if rp_id == host {
            return true;
        }
        let Some(registrable) = suffix::registrable_domain(host) else {
            return false;
        };
        host.strip_suffix(rp_id)
            .is_some_and(|before| before.ends_with('.'))
            && rp_id.len() >= registrable.len()
    }

    /// The best quality over several entry URLs (one entry can have many), or `None`.
    pub fn best_match<'a>(&self, entry_urls: impl IntoIterator<Item = &'a str>) -> Option<Quality> {
        entry_urls
            .into_iter()
            .filter_map(|url| self.match_entry_url(url))
            .max()
    }
}

/// Same scheme and same port, or an `http` entry on its default port offered on an `https` page on
/// its default port (never the reverse).
fn scheme_and_port_match(entry: &Parsed, page: &Parsed) -> bool {
    match (entry.scheme, page.scheme) {
        (Scheme::Http, Scheme::Https) => {
            entry.port == Scheme::Http.default_port() && page.port == Scheme::Https.default_port()
        }
        (a, b) => a == b && entry.port == page.port,
    }
}

fn path_quality(page: &Parsed, entry: &Parsed) -> Quality {
    let wanted = entry.path.trim_end_matches('/');
    let under = wanted.is_empty()
        || page.path == wanted
        || page
            .path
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
            .entries()
            .filter(|entry| !entry.in_recycle_bin())
            .filter_map(|entry| {
                let additional = entry
                    .custom_fields()
                    .filter(|field| field.is_additional_url())
                    .filter_map(|field| entry.unprotected_field(field.name))
                    .filter(|value| !value.is_empty());
                let quality = site.best_match(std::iter::once(entry.url()).chain(additional))?;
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
