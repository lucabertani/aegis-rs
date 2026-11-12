//! Registrable domains ("eTLD+1"): the only place that knows about public suffixes.
//!
//! The Public Suffix List comes from the `psl` crate, compiled into the program (both the ICANN
//! section and the "private" one, so `github.io` and `blogspot.com` are suffixes like `co.uk`).
//! On top of the standard algorithm one rule keeps us prudent: a host whose suffix is **not in
//! the list** (an unknown top-level domain, which the standard algorithm would treat as a
//! one-label suffix) has no registrable domain, so it matches only itself.
//!
//! Everything else in `urlmatch` only calls [`registrable_domain`]. The input is an ASCII
//! lowercase host without trailing dot, with internationalised labels in Punycode; the list is
//! written in Unicode, so Punycode labels are decoded for the lookup only.

use psl::Psl;

use super::punycode;

/// The last `count` labels of `host`, if it has at least that many.
fn labels_suffix(host: &str, count: usize) -> Option<&str> {
    match host.rmatch_indices('.').nth(count - 1) {
        Some((dot, _)) => host.get(dot + 1..),
        None => (label_count(host) == count).then_some(host),
    }
}

fn label_count(host: &str) -> usize {
    host.matches('.').count() + 1
}

/// `host` with every `xn--` label decoded, or `None` when one of them is not valid Punycode.
/// The number of labels is unchanged.
fn to_unicode(host: &str) -> Option<String> {
    let mut out = String::with_capacity(host.len());
    for (i, label) in host.split('.').enumerate() {
        if i > 0 {
            out.push('.');
        }
        match label.strip_prefix("xn--") {
            Some(encoded) => out.push_str(&punycode::decode(encoded)?),
            None => out.push_str(label),
        }
    }
    Some(out)
}

/// The number of labels of the registrable domain of `lookup` (same label structure as the
/// host), or `None` when the host has none or its suffix is not in the list.
fn registrable_label_count(lookup: &str) -> Option<usize> {
    let domain = psl::List.domain(lookup.as_bytes())?;
    if !domain.suffix().is_known() {
        return None;
    }
    Some(domain.as_bytes().iter().filter(|&&b| b == b'.').count() + 1)
}

/// The registrable domain of `host` (ASCII, lowercase, no trailing dot), or `None` when the
/// host must only match itself: IP-like or single-label hosts, a host that is itself a public
/// suffix, and a host under a suffix that is not in the list.
pub(super) fn registrable_domain(host: &str) -> Option<&str> {
    if label_count(host) < 2 {
        return None;
    }
    let count = if host.split('.').any(|label| label.starts_with("xn--")) {
        registrable_label_count(&to_unicode(host)?)?
    } else {
        registrable_label_count(host)?
    };
    labels_suffix(host, count)
}
