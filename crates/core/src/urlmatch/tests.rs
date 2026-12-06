#![allow(clippy::unwrap_used, clippy::expect_used)]

use keepass::{
    config::{DatabaseConfig, KdfConfig},
    db::fields,
};

use super::*;
use crate::vault::Credentials;

fn q(page: &str, entry: &str) -> Option<Quality> {
    SiteUrl::parse(page).and_then(|s| s.match_entry_url(entry))
}

fn yes(page: &str, entry: &str) {
    assert!(q(page, entry).is_some(), "{page} should match {entry}");
}

fn no(page: &str, entry: &str) {
    assert_eq!(q(page, entry), None, "{page} must NOT match {entry}");
}

#[test]
fn identical_host_and_subdomains() {
    assert_eq!(
        q("https://example.com/", "https://example.com"),
        Some(Quality::SameHost)
    );
    assert_eq!(
        q("https://login.example.com/x", "https://example.com"),
        Some(Quality::SameDomain)
    );
    assert_eq!(
        q("https://example.com", "https://login.example.com"),
        Some(Quality::SameDomain)
    );
    assert_eq!(
        q("https://a.example.com", "https://b.example.com"),
        Some(Quality::SameDomain)
    );
    no("https://example.com", "https://example.org");
    no("https://notexample.com", "https://example.com");
    no("https://example.com.evil.com", "https://example.com");
    no("https://evilexample.com", "https://example.com");
}

#[test]
fn case_trailing_dot_and_whitespace() {
    assert_eq!(
        q("HTTPS://EXAMPLE.Com./", "https://example.com"),
        Some(Quality::SameHost)
    );
    assert_eq!(
        q("https://example.com", "  https://example.com  "),
        Some(Quality::SameHost)
    );
    no("https://example.com..", "https://example.com");
    no("https://example .com", "https://example.com");
    no("https://example.com", "https://exa mple.com");
}

#[test]
fn schemes() {
    yes("https://example.com", "http://example.com"); // D50: http entry on an https page
    no("http://example.com", "https://example.com");
    yes("http://example.com", "http://example.com");
    // schemeless entry URL = https
    yes("https://example.com", "example.com");
    yes("https://login.example.com", "example.com/login");
    no("http://example.com", "example.com");
    // other schemes never match, on either side
    no("ftp://example.com", "ftp://example.com");
    no("file:///etc/passwd", "file:///etc/passwd");
    no("https://example.com", "cmd://example.com");
    no("https://example.com", "mailto:user@example.com");
    no("https://example.com", "javascript:alert(1)");
    no("javascript:alert(1)", "example.com");
    no("data:text/html,example.com", "example.com");
    no("example.com", "example.com"); // a page URL always has a scheme
    no("//example.com", "example.com");
}

#[test]
fn ports() {
    yes("https://example.com:443/", "https://example.com");
    yes("https://example.com", "https://example.com:443");
    yes("http://example.com:80", "http://example.com");
    no("https://example.com:8443", "https://example.com");
    no("https://example.com", "https://example.com:8443");
    yes("https://example.com:8443", "https://example.com:8443/x");
    yes("https://sub.example.com:8443", "example.com:8443");
    no("https://example.com:444", "https://example.com:8443");
    no("https://example.com:0", "https://example.com");
    no("https://example.com:99999", "https://example.com");
    no("https://example.com:abc", "https://example.com");
    yes("https://example.com:", "https://example.com");
}

#[test]
fn paths_only_raise_quality() {
    assert_eq!(
        q(
            "https://example.com/login/step2?x=1#f",
            "https://example.com/login"
        ),
        Some(Quality::SameHostAndPath)
    );
    assert_eq!(
        q("https://example.com/loginx", "https://example.com/login"),
        Some(Quality::SameHost)
    );
    assert_eq!(
        q("https://example.com/other", "https://example.com/login"),
        Some(Quality::SameHost)
    );
    assert_eq!(
        q("https://example.com/other", "https://example.com/"),
        Some(Quality::SameHost)
    );
    assert_eq!(
        q("https://example.com/a", "https://example.com/a/"),
        Some(Quality::SameHostAndPath)
    );
    // a path never turns a no into a yes
    no("https://evil.com/example.com", "https://example.com");
    no("https://evil.com/?u=example.com", "https://example.com");
    no("https://evil.com/#example.com", "https://example.com");
    no("https://evil.com?example.com", "https://example.com");
}

#[test]
fn userinfo_and_backslash_tricks() {
    no("https://example.com@evil.com/", "https://example.com");
    yes("https://example.com@evil.com/", "https://evil.com");
    no("https://user:pw@evil.com/", "https://example.com");
    yes("https://user:pw@example.com/", "https://example.com");
    no("https://example.com:pw@evil.com/", "https://example.com");
    // a browser ends the host at the backslash
    yes("https://example.com\\@evil.com/", "https://example.com");
    no("https://example.com\\@evil.com/", "https://evil.com");
    no("https://evil.com/@example.com", "https://example.com");
    no("https://evil.com#@example.com", "https://example.com");
    // entry URLs get the same treatment
    no("https://example.com", "https://example.com@evil.com");
    yes("https://evil.com", "https://example.com@evil.com");
    no("https://a@b@example.com", "https://b.org");
    yes("https://a@b@example.com", "https://example.com");
}

#[test]
fn ip_addresses() {
    yes("http://192.168.1.1/", "http://192.168.1.1");
    yes("https://192.168.1.1:443", "192.168.1.1");
    no("http://192.168.1.2", "http://192.168.1.1");
    no("http://10.0.0.1", "http://1.0.0.1");
    // never "same domain" for addresses
    no("http://1.2.3.4", "http://5.2.3.4");
    no("https://1.2.3.4.example.com", "https://1.2.3.4");
    no("https://1.2.3.4", "https://1.2.3.4.example.com");
    // exotic spellings a browser reads as IPv4 are refused
    no("http://127.1/", "http://127.0.0.1");
    no("http://2130706433/", "http://127.0.0.1");
    no("http://0x7f.0.0.1/", "http://127.0.0.1");
    no("http://0177.0.0.1/", "http://127.0.0.1");
    no("http://256.1.1.1/", "http://256.1.1.1");
    no("http://1.2.3/", "http://1.2.3");
    // IPv6
    yes("http://[::1]/", "http://[::1]");
    yes("http://[::1]:80/", "http://[0:0:0:0:0:0:0:1]");
    yes("https://[2001:db8::1]:8443/x", "https://[2001:DB8::1]:8443");
    no("http://[::1]/", "http://[::2]");
    no("http://[::1]:8080/", "http://[::1]");
    no("http://[::1/", "http://[::1]");
    no("http://[fe80::1%25eth0]/", "http://[fe80::1%25eth0]");
    no("http://[::ffff:127.0.0.1]/", "http://127.0.0.1");
    no("http://[::1]x/", "http://[::1]");
    no("http://[]/", "http://[]");
}

#[test]
fn localhost_and_single_label_hosts() {
    yes("http://localhost:3000/", "http://localhost:3000");
    yes("http://localhost/", "http://localhost");
    no("http://localhost:3001/", "http://localhost:3000");
    no("http://sub.localhost/", "http://localhost");
    no("http://localhost/", "http://sub.localhost");
    no("http://localhost/", "http://127.0.0.1");
    yes("http://intranet/", "http://intranet");
    no("http://intranet/", "http://wiki");
    no("https://com", "https://example.com");
    no("https://example.com", "https://com");
}

#[test]
fn public_suffixes() {
    yes("https://www.example.co.uk", "https://example.co.uk");
    no("https://a.co.uk", "https://b.co.uk");
    no("https://example.co.uk", "https://co.uk");
    no("https://co.uk", "https://example.co.uk");
    yes("https://co.uk", "https://co.uk");
    no("https://alice.github.io", "https://bob.github.io");
    yes("https://alice.github.io", "https://alice.github.io");
    yes("https://www.alice.github.io", "https://alice.github.io");
    no("https://github.io", "https://alice.github.io");
    no("https://alice.blogspot.com", "https://bob.blogspot.com");
    no("https://a.s3.amazonaws.com", "https://b.s3.amazonaws.com");
    no(
        "https://a.s3.eu-west-1.amazonaws.com",
        "https://b.s3.eu-west-1.amazonaws.com",
    );
    yes(
        "https://a.s3.eu-west-1.amazonaws.com",
        "https://a.s3.eu-west-1.amazonaws.com",
    );
    no("https://a.com.au", "https://b.com.au");
    yes("https://x.a.com.au", "https://a.com.au");
    // unknown top-level domain: only the identical host (prudent)
    no("https://a.unknowntld", "https://b.unknowntld");
    no(
        "https://www.example.unknowntld",
        "https://example.unknowntld",
    );
    yes("https://example.unknowntld", "https://example.unknowntld");
    no("https://a.nsw.edu.au", "https://b.nsw.edu.au");
}

fn reg(host: &str) -> Option<&str> {
    suffix::registrable_domain(host)
}

#[test]
fn registrable_domains_from_the_public_suffix_list() {
    // structured second levels the old provisional list did not know
    assert_eq!(reg("www.school.nsw.edu.au"), Some("school.nsw.edu.au"));
    assert_eq!(reg("nsw.edu.au"), None);
    assert_eq!(reg("school.nsw.edu.au"), Some("school.nsw.edu.au"));
    // wildcard and exception: `*.ck`, `!www.ck`
    assert_eq!(reg("example.ck"), None);
    assert_eq!(reg("www.example.ck"), Some("www.example.ck"));
    assert_eq!(reg("a.www.example.ck"), Some("www.example.ck"));
    assert_eq!(reg("www.ck"), Some("www.ck"));
    assert_eq!(reg("a.www.ck"), Some("www.ck"));
    no("https://a.example.ck", "https://b.example.ck");
    yes("https://x.www.ck", "https://www.ck");
    // `*.kawasaki.jp`, `!city.kawasaki.jp`
    assert_eq!(reg("foo.kawasaki.jp"), None);
    assert_eq!(reg("a.foo.kawasaki.jp"), Some("a.foo.kawasaki.jp"));
    assert_eq!(reg("city.kawasaki.jp"), Some("city.kawasaki.jp"));
    assert_eq!(reg("www.city.kawasaki.jp"), Some("city.kawasaki.jp"));
    // private suffixes, also recent ones: unrelated sites never match
    for host in [
        "github.io",
        "blogspot.com",
        "pages.dev",
        "vercel.app",
        "web.app",
        "workers.dev",
        "herokuapp.com",
        "netlify.app",
        "myshopify.com",
        "azurewebsites.net",
        "cloudfront.net",
        "r2.dev",
        "fly.dev",
        "onrender.com",
        "lovable.app",
    ] {
        assert_eq!(reg(host), None, "{host} is a public suffix");
        let (a, b) = (format!("a.{host}"), format!("b.{host}"));
        assert_eq!(reg(&a), Some(a.as_str()));
        assert_eq!(reg(&format!("www.{a}")), Some(a.as_str()));
        no(&format!("https://{a}"), &format!("https://{b}"));
        yes(&format!("https://www.{a}"), &format!("https://{a}"));
    }
    // modern top-level domains
    assert_eq!(reg("www.example.app"), Some("example.app"));
    assert_eq!(reg("example.dev"), Some("example.dev"));
    assert_eq!(reg("a.b.example.dev"), Some("example.dev"));
    assert_eq!(reg("app"), None);
    yes("https://login.example.app", "https://example.app");
    no("https://example.app", "https://example.dev");
    // classic cases
    assert_eq!(reg("www.example.co.uk"), Some("example.co.uk"));
    assert_eq!(reg("co.uk"), None);
    assert_eq!(reg("uk"), None);
    assert_eq!(reg("a.b.example.com"), Some("example.com"));
    // a name that is no host the list knows about is a prudent "none"
    assert_eq!(reg("example.unknowntld"), None);
    assert_eq!(reg("a.b.unknowntld"), None);
}

#[test]
fn registrable_domains_of_internationalised_hosts() {
    // the list is Unicode, the hosts are Punycode: `рф` is xn--p1ai, `中国` is xn--fiqs8s
    assert_eq!(reg("www.example.xn--p1ai"), Some("example.xn--p1ai"));
    assert_eq!(reg("xn--p1ai"), None);
    assert_eq!(reg("example.xn--fiqs8s"), Some("example.xn--fiqs8s"));
    yes("https://www.пример.рф", "https://xn--e1afmkfd.xn--p1ai");
    // a second level in Unicode (`com.рф`-like suffixes do not exist, but `net.ru` and IDN
    // labels under a known suffix do)
    assert_eq!(reg("www.xn--bcher-kva.de"), Some("xn--bcher-kva.de"));
    assert_eq!(reg("a.xn--bcher-kva.co.uk"), Some("xn--bcher-kva.co.uk"));
    // invalid Punycode: no registrable domain, identical host only
    assert_eq!(reg("a.xn--.com"), None);
    assert_eq!(reg("a.xn--zzzzzzzzzzzzzzzzzzzzzzzzzzzz.com"), None);
    yes("https://a.xn--.com", "https://a.xn--.com");
    no("https://a.xn--.com", "https://b.xn--.com");
}

#[test]
fn punycode_decoding_round_trips() {
    let dec = punycode::decode;
    assert_eq!(dec("bcher-kva").as_deref(), Some("bücher"));
    assert_eq!(dec("mnchen-3ya").as_deref(), Some("münchen"));
    assert_eq!(dec("tda").as_deref(), Some("ü"));
    assert_eq!(
        dec("ihqwcrb4cv8a8dqg056pqjye").as_deref(),
        Some("他们为什么不说中文")
    );
    assert_eq!(dec("n3h").as_deref(), Some("☃"));
    for word in ["пример", "рф", "中国", "bücher", "ελλάδα", "日本語-test"] {
        let chars: Vec<char> = word.chars().collect();
        let enc = punycode::encode(&chars).unwrap();
        assert_eq!(dec(&enc).as_deref(), Some(word));
    }
    for bad in ["", "-", "zzzzzzzzzzzzzzzzzzzzzzzzz", "A", "é-abc", "a b"] {
        assert_eq!(dec(bad), None, "{bad}");
    }
}

#[test]
fn registrable_domain_never_panics() {
    // every string over a small alphabet, up to 7 characters, plus a few hostile shapes
    let alphabet = ['a', 'x', '.', '-', '_', '0'];
    let mut hosts = vec![String::new()];
    let mut frontier = vec![String::new()];
    for _ in 0..7 {
        let mut next = Vec::new();
        for base in &frontier {
            for c in alphabet {
                next.push(format!("{base}{c}"));
            }
        }
        hosts.extend(next.iter().cloned());
        frontier = next;
    }
    hosts.extend(
        [
            "xn--",
            "xn--.xn--",
            "a.xn--",
            "xn--xn--",
            "xn---",
            &"xn--a.".repeat(100),
            &"a.".repeat(300),
            &format!("{}.com", "xn--zz".repeat(50)),
        ]
        .map(String::from),
    );
    for host in &hosts {
        if let Some(domain) = reg(host) {
            assert!(host.ends_with(domain), "{host} -> {domain}");
        }
    }
}

#[test]
fn internationalised_hosts() {
    // the Unicode and the Punycode spelling are the same host
    yes("https://bücher.example/", "https://xn--bcher-kva.example/");
    yes("https://xn--bcher-kva.com/", "https://BÜCHER.com");
    yes("https://münchen.de", "https://xn--mnchen-3ya.de");
    // lookalikes are different
    no("https://аpple.com", "https://apple.com"); // Cyrillic a
    no("https://xn--pple-43d.com", "https://apple.com");
    no("https://ex\u{FF41}mple.com", "https://example.com"); // fullwidth a
    no("https://example\u{3002}com", "https://example.com"); // ideographic full stop
    no("https://example.com\u{200B}", "https://example.com"); // zero-width space
    no("https://exa\u{00A0}mple.com", "https://example.com"); // no-break space
    no("https://example.com%2f.evil.com", "https://example.com");
    no("https://exa%6dple.com", "https://example.com");
}

#[test]
fn punycode_vectors() {
    let enc = |s: &str| punycode::encode(&s.chars().collect::<Vec<_>>()).unwrap();
    assert_eq!(enc("bücher"), "bcher-kva");
    assert_eq!(enc("münchen"), "mnchen-3ya");
    assert_eq!(enc("ü"), "tda");
    assert_eq!(enc("他们为什么不说中文"), "ihqwcrb4cv8a8dqg056pqjye");
    assert_eq!(enc("☃"), "n3h");
}

#[test]
fn malformed_and_hostile_urls_never_panic() {
    let long_label = "a".repeat(64);
    let long_host = format!("{}.com", "a.".repeat(200));
    let big = format!("https://example.com/{}", "a".repeat(100_000));
    let nasty = [
        "",
        " ",
        "https://",
        "https:///",
        "https://:443",
        "https://.",
        "https://..com",
        "https://example..com",
        "https://-.com",
        "http://[",
        "http://]",
        "http://[[::1]]",
        "https://exa\u{0}mple.com",
        "https://example.com\r\n.evil.com",
        "https://example.com\t",
        "https://exam\tple.com",
        "https://\u{202E}moc.elpmaxe",
        "\u{FEFF}https://example.com",
        "://example.com",
        "https:/example.com",
        "https:example.com",
        "http://@",
        "http://@@@",
        "http://a@",
        "https://example.com:-1",
        "https://example.com:65536",
        "https://exa{mple.com",
        "https://exa<mple>.com",
        "https://\u{10FFFF}.com",
        "https://\u{1F4A9}.com",
        "https://a\u{0301}.com",
        &long_label,
        &long_host,
        &big,
        "%00",
        "\u{0}",
    ];
    for url in nasty {
        let _ = SiteUrl::parse(url);
        let _ = q("https://example.com", url);
        let _ = q(url, url);
        let _ = q(url, "example.com");
    }
    no(
        &format!("https://{long_label}.com"),
        &format!("https://{long_label}.com"),
    );
    no(&long_host, &long_host);
    no(&big, "https://example.com");
    no("https://example.com", &big);
    no("https://exa\u{0}mple.com", "https://exa\u{0}mple.com");
    no("https://example.com\r\n.evil.com", "https://example.com");
    no("https://example.com/\u{0}", "https://example.com");
    // all-punycode edge: very long non-ASCII label must not overflow or panic
    let wide = "\u{10FFFF}".repeat(5000);
    assert!(SiteUrl::parse(&format!("https://{wide}.com")).is_none());
}

#[test]
fn best_match_over_several_urls() {
    let site = SiteUrl::parse("https://login.example.com/signin").unwrap();
    assert_eq!(
        site.best_match(["https://other.org", "http://example.com"]),
        Some(Quality::SameDomain) // D50: the http entry is offered on an https page
    );
    assert_eq!(
        site.best_match(["https://other.org", "https://example.com"]),
        Some(Quality::SameDomain)
    );
    assert_eq!(
        site.best_match(["https://example.com", "https://login.example.com/signin"]),
        Some(Quality::SameHostAndPath)
    );
    assert_eq!(site.best_match(std::iter::empty()), None);
    assert_eq!(
        match_urls("https://a.com", ["a.com"]),
        Some(Quality::SameHost)
    );
    assert_eq!(match_urls("bad", ["a.com"]), None);
}

// ---- on a vault ------------------------------------------------------------------------

/// Opens a database built with the backend, so that custom fields (not editable through the
/// vault yet) can be set. Each item: title, URL, extra (field name, value) pairs.
type Item<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

fn vault(items: &[Item<'_>]) -> Vault {
    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1_000 };
    let mut db = keepass::Database::with_config(config);
    for (title, url, extra) in items {
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, *title);
            e.set_unprotected(fields::URL, *url);
            for (name, value) in *extra {
                e.set_unprotected(*name, *value);
            }
        });
    }
    let mut out = Vec::new();
    db.save(&mut out, keepass::DatabaseKey::new().with_password("pw"))
        .expect("save");
    Vault::open(&out, Credentials::new().with_password("pw")).expect("open")
}

fn titles(vault: &Vault, found: &[UrlMatch]) -> Vec<String> {
    found
        .iter()
        .map(|m| vault.entry(m.entry).unwrap().title().to_owned())
        .collect()
}

#[test]
fn vault_ranks_and_filters() {
    let v = vault(&[
        ("domain", "https://example.com", &[]),
        ("other", "https://other.org", &[]),
        ("host", "https://login.example.com", &[]),
        ("path", "https://login.example.com/signin", &[]),
        ("http", "http://login.example.com", &[]),
        ("empty", "", &[]),
        ("domain2", "example.com", &[]),
    ]);
    let found = v.find_entries_for_url("https://login.example.com/signin?x");
    // D50: the http entry is offered on this https page too
    assert_eq!(
        titles(&v, &found),
        ["path", "host", "http", "domain", "domain2"]
    );
    assert_eq!(found[0].quality, Quality::SameHostAndPath);
    assert_eq!(found[1].quality, Quality::SameHost);
    assert_eq!(found[2].quality, Quality::SameHost);
    assert_eq!(found[3].quality, Quality::SameDomain);
    // an http page gets only http entries: never the https ones
    let on_http = v.find_entries_for_url("http://login.example.com/");
    assert_eq!(titles(&v, &on_http), ["http"]);
    assert!(v.find_entries_for_url("javascript:1").is_empty());
    assert!(v.find_entries_for_url("").is_empty());
    assert!(v.find_entries_for_url("file:///x").is_empty());
}

#[test]
fn vault_reads_additional_urls_like_keepassxc() {
    let v = vault(&[
        (
            "multi",
            "https://primary.org",
            &[
                ("KP2A_URL", "https://second.net"),
                ("KP2A_URL_1", "third.io/login"),
                ("KP2A_URL_2", ""),
                ("kp2a_url_9", "https://lower.example"),
                ("URL2", "https://notit.example"),
                ("Notes2", "https://notit.example"),
            ],
        ),
        ("plain", "https://second.net", &[]),
    ]);
    let ids = |url: &str| titles(&v, &v.find_entries_for_url(url));
    assert_eq!(ids("https://primary.org"), ["multi"]);
    assert_eq!(ids("https://second.net/a"), ["multi", "plain"]);
    assert_eq!(ids("https://www.third.io/login/x"), ["multi"]);
    // names are case-sensitive and the prefix is exact, as in KeePassXC
    assert!(ids("https://lower.example").is_empty());
    assert!(ids("https://notit.example").is_empty());
    // wildcard / quoted forms are not interpreted
    let w = vault(&[(
        "w",
        "https://a.org",
        &[
            ("KP2A_URL", "https://*.evil.com"),
            ("KP2A_URL_1", "\"https://exact.com\""),
        ],
    )]);
    assert!(w.find_entries_for_url("https://x.evil.com").is_empty());
    assert!(w.find_entries_for_url("https://exact.com").is_empty());
    assert!(w.find_entries_for_url("https://*.evil.com").is_empty());
}

#[test]
fn vault_skips_recycle_bin() {
    let mut v = vault(&[
        ("keep", "https://example.com", &[]),
        ("gone", "https://example.com/x", &[]),
    ]);
    let gone = v.entries().find(|e| e.title() == "gone").unwrap().id();
    v.delete_entry(gone).unwrap();
    assert!(v.entry(gone).unwrap().in_recycle_bin());
    let found = v.find_entries_for_url("https://example.com/x");
    assert_eq!(titles(&v, &found), ["keep"]);
}

#[test]
fn http_entry_on_https_page_d50() {
    assert_eq!(
        q("https://example.com/", "http://example.com"),
        Some(Quality::SameHost)
    );
    assert_eq!(
        q("https://example.com/a/b", "http://example.com/a"),
        Some(Quality::SameHostAndPath)
    );
    assert_eq!(
        q("https://login.example.com", "http://example.com"),
        Some(Quality::SameDomain)
    );
    yes("https://example.com:443", "http://example.com:80");
    yes("https://example.com", "http://example.com:80/x");
    yes("https://example.com:443", "http://example.com");
    // the reverse is never accepted, whatever the ports or the hosts
    no("http://example.com", "https://example.com");
    no("http://example.com:80", "https://example.com:443");
    no("http://login.example.com", "https://example.com");
    no("http://example.com:443", "https://example.com:443");
    // non-default ports: no cross-scheme match, even the same number on both sides
    no("https://example.com:8443", "http://example.com:8443");
    no("https://example.com:8080", "http://example.com:8080");
    no("https://example.com:8443", "http://example.com");
    no("https://example.com", "http://example.com:8080");
    no("https://example.com:80", "http://example.com:80");
    no("https://example.com:443", "http://example.com:443");
    no("https://example.com", "http://example.com:443");
    // hosts still have to match
    no("https://example.org", "http://example.com");
    no("https://example.com.evil.com", "http://example.com");
    // IP addresses
    yes("https://192.168.1.1", "http://192.168.1.1");
    no("http://192.168.1.1", "https://192.168.1.1");
    no("https://192.168.1.2", "http://192.168.1.1");
    // a schemeless entry is https: it does not match an http page
    no("http://example.com", "example.com");
    // the best of several URLs
    let site = SiteUrl::parse("https://example.com/x").unwrap();
    assert_eq!(
        site.best_match(["http://example.com", "https://example.com/x"]),
        Some(Quality::SameHostAndPath)
    );
}

fn site(url: &str) -> SiteUrl {
    SiteUrl::parse(url).unwrap()
}

#[test]
fn webauthn_origin_is_the_secure_origin_of_the_page() {
    let origin = |url: &str| site(url).webauthn_origin();
    assert_eq!(
        origin("https://Login.Example.com/a?b#c").as_deref(),
        Some("https://login.example.com")
    );
    assert_eq!(
        origin("https://example.com:443/").as_deref(),
        Some("https://example.com")
    );
    assert_eq!(
        origin("https://example.com:8443/").as_deref(),
        Some("https://example.com:8443")
    );
    assert_eq!(
        origin("http://localhost:3000/x").as_deref(),
        Some("http://localhost:3000")
    );
    assert_eq!(
        origin("https://user:pw@example.com@evil.com/").as_deref(),
        Some("https://evil.com")
    );
    // not a secure context, or not a domain name
    assert_eq!(origin("http://example.com/"), None);
    assert_eq!(origin("http://localhost.evil.com/"), None);
    assert_eq!(origin("https://192.168.1.1/"), None);
    assert_eq!(origin("https://[::1]/"), None);
}

#[test]
fn rp_id_must_be_the_host_or_a_registrable_suffix_of_it() {
    let page = site("https://login.example.com/");
    assert_eq!(page.default_rp_id().as_deref(), Some("login.example.com"));
    for ok in ["login.example.com", "example.com"] {
        assert!(page.allows_rp_id(ok), "{ok}");
    }
    for bad in [
        "",
        "com",
        "evil.com",
        "example.org",
        "xample.com",
        "ogin.example.com",
        "other.login.example.com",
        ".example.com",
        "example.com.",
        "Example.com",
        "login.example.com.evil.com",
    ] {
        assert!(!page.allows_rp_id(bad), "{bad}");
    }
    // a suffix longer than the registrable domain is fine
    assert!(site("https://a.b.example.co.uk/").allows_rp_id("b.example.co.uk"));
    assert!(site("https://a.b.example.co.uk/").allows_rp_id("example.co.uk"));
    assert!(!site("https://a.b.example.co.uk/").allows_rp_id("co.uk"));
    // a public suffix page, a single-label host and an IP address: only the host itself (never IP)
    assert!(site("https://foo.github.io/").allows_rp_id("foo.github.io"));
    assert!(!site("https://foo.github.io/").allows_rp_id("github.io"));
    assert!(site("http://localhost:8080/").allows_rp_id("localhost"));
    assert!(!site("https://192.168.1.1/").allows_rp_id("192.168.1.1"));
    assert_eq!(site("https://192.168.1.1/").default_rp_id(), None);
}

#[test]
fn the_name_of_a_new_additional_url_is_the_first_free_one() {
    assert_eq!(free_additional_url_name([]), "KP2A_URL");
    assert_eq!(free_additional_url_name(["Notes", "pin"]), "KP2A_URL");
    assert_eq!(free_additional_url_name(["KP2A_URL"]), "KP2A_URL_1");
    assert_eq!(
        free_additional_url_name(["KP2A_URL_1", "KP2A_URL"]),
        "KP2A_URL_2"
    );
    // a gap is filled
    assert_eq!(
        free_additional_url_name(["KP2A_URL", "KP2A_URL_2"]),
        "KP2A_URL_1"
    );
    assert_eq!(free_additional_url_name(["KP2A_URL_1"]), "KP2A_URL");
}

#[test]
fn suffix_precheck_and_fast_paths_preserve_edge_cases() {
    // label boundary on suffix precheck: `notexample.com` ends with `example.com` without a dot
    no("https://login.example.com", "https://notexample.com");
    no("https://example.com", "https://sub.notexample.com");
    // invalid punycode subdomain under a matching registrable domain still fails PSL validation
    no("https://login.example.com", "https://xn--.example.com");
    no("https://xn--.example.com", "https://login.example.com");
    // trailing dot on IPv4 and uppercase IPv6
    yes("https://192.168.1.1/", "https://192.168.1.1.");
    no("https://192.168.1.1/", "https://192.168.1.1..");
    yes("https://[2001:db8::1]/a/b", "https://[2001:DB8::1]/a");
    // backslash in entry path still normalizes to `/`
    assert_eq!(
        q("https://example.com/a/b", "https://example.com\\a"),
        Some(Quality::SameHostAndPath)
    );
    // nested subgroup inside recycle bin is also skipped by group-level traversal
    let mut v = vault(&[("keep", "https://example.com", &[])]);
    let root = v.root().id();
    let folder = v.create_group(root, "Sub").unwrap();
    let nested = v.create_group(folder, "Deep").unwrap();
    let _ = v
        .create_entry(
            nested,
            &crate::vault::EntryFields::new()
                .title("deep-gone")
                .url("https://example.com/deep"),
        )
        .unwrap();
    v.delete_group(folder).unwrap();
    let found = v.find_entries_for_url("https://example.com/deep");
    assert_eq!(titles(&v, &found), ["keep"]);
}
