//! Registrable domains ("eTLD+1"): the only place that knows about public suffixes.
//!
//! **PROVISIONAL.** This is a small hand-written subset of the Public Suffix List, built to be
//! *prudent*: whenever the answer is not certain it says "no registrable domain", which makes
//! the host match only itself. It must be replaced by the real list (decision pending, see the
//! report of step 1.10); everything else in `urlmatch` only calls [`registrable_domain`].
//!
//! Rules, on an ASCII lowercase host without trailing dot:
//! 1. a host under a listed multi-label suffix (`co.uk`, `github.io`, ...) has the suffix plus
//!    one more label as registrable domain; the suffix itself has none;
//! 2. a host hosted under a listed "exact only" suffix has none;
//! 3. otherwise, a host under a listed plain top-level domain has its last two labels;
//! 4. anything else (unknown top-level domain, country domains with structured second levels
//!    that are not listed) has none.

/// Multi-label public suffixes: second-level country suffixes and private suffixes where
/// unrelated people host sites (listed in the Public Suffix List's private section).
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    // United Kingdom
    "co.uk",
    "org.uk",
    "me.uk",
    "ltd.uk",
    "plc.uk",
    "net.uk",
    "sch.uk",
    "ac.uk",
    "gov.uk",
    "nhs.uk",
    "police.uk",
    // Australia
    "com.au",
    "net.au",
    "org.au",
    "asn.au",
    "id.au", // edu.au and gov.au omitted: state-level suffixes below them
    // Japan
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "go.jp",
    "ed.jp",
    "gr.jp",
    // New Zealand
    "co.nz",
    "org.nz",
    "net.nz",
    "ac.nz",
    "govt.nz",
    // South Africa
    "co.za",
    "org.za",
    "net.za",
    "ac.za",
    "gov.za",
    // Brazil
    "com.br",
    "net.br",
    "org.br",
    "gov.br",
    "edu.br",
    // China, Hong Kong, Taiwan, Korea, India, Singapore, Malaysia, Indonesia, Israel
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "com.hk",
    "com.tw",
    "co.kr",
    "or.kr",
    "ac.kr",
    "co.in",
    "net.in",
    "org.in",
    "ac.in",
    "gov.in",
    "com.sg",
    "com.my",
    "co.id",
    "co.il",
    // Latin America, Turkey, Ukraine, Poland
    "com.mx",
    "com.ar",
    "com.co",
    "com.pe",
    "com.tr",
    "com.ua",
    "com.pl",
    // Private suffixes: hosting platforms
    "github.io",
    "githubusercontent.com",
    "github.dev",
    "gitlab.io",
    "bitbucket.io",
    "blogspot.com",
    "herokuapp.com",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "workers.dev",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "azurewebsites.net",
    "azurestaticapps.net",
    "cloudfront.net",
    "s3.amazonaws.com",
    "fly.dev",
    "onrender.com",
    "myshopify.com",
    "tumblr.com",
    "wixsite.com",
    "weebly.com",
    "surge.sh",
    "glitch.me",
    "repl.co",
    "ngrok.io",
    "ngrok-free.app",
    "readthedocs.io",
    "myftpupload.com",
    "000webhostapp.com",
    "gitbook.io",
];

/// Suffixes under which everything is treated as unrelated: matches only the identical host.
const EXACT_ONLY_UNDER: &[&str] = &[
    "amazonaws.com",
    "compute.amazonaws.com",
    "elasticbeanstalk.com",
];

/// Top-level domains where anyone registers directly at the second level, so that
/// `www.example.<tld>` has the registrable domain `example.<tld>`. Country domains with
/// structured second levels (au, br, cn, in, jp, kr, nz, za, ...) are deliberately **not** here:
/// they are covered by [`MULTI_LABEL_SUFFIXES`] or give no registrable domain.
const PLAIN_TLDS: &[&str] = &[
    "com", "net", "org", "edu", "gov", "info", "biz", "name", "pro", "io", "co", "dev", "app",
    "me", "tv", "cc", "xyz", "online", "site", "tech", "cloud", "ai", "us", "ca", "de", "fr", "nl",
    "es", "it", "ch", "se", "no", "dk", "fi", "pl", "cz", "at", "be", "pt", "ie", "eu", "ru", "uk",
    "gr", "hu", "ro", "bg", "sk", "si", "hr", "lt", "lv", "ee", "is", "lu", "li", "mobi", "shop",
    "blog", "store", "club", "live", "news", "page", "link", "email", "world",
];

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

/// The registrable domain of `host` (ASCII, lowercase, no trailing dot), or `None` when the
/// host must only match itself.
pub(super) fn registrable_domain(host: &str) -> Option<&str> {
    let labels = label_count(host);
    if labels < 2 {
        return None;
    }
    if EXACT_ONLY_UNDER
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{s}")))
    {
        return None;
    }
    // longest listed suffix first (three labels cover `s3.amazonaws.com`)
    for count in [3usize, 2] {
        if let Some(tail) = labels_suffix(host, count)
            && MULTI_LABEL_SUFFIXES.contains(&tail)
        {
            // the host is the suffix itself, or has no label above it
            return if labels > count {
                labels_suffix(host, count + 1)
            } else {
                None
            };
        }
    }
    let tld = labels_suffix(host, 1)?;
    if PLAIN_TLDS.contains(&tld) {
        labels_suffix(host, 2)
    } else {
        None
    }
}
