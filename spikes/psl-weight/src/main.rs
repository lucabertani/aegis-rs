//! Weight probe for the public suffix list (step 1.10, D47). Not part of the workspace.
//!
//! Without the `psl` feature it uses the old provisional list (`old_suffix.rs`, a copy of the
//! original `suffix.rs`); with it, the real `crates/core/src/urlmatch/suffix.rs` and
//! `punycode.rs` are compiled in through `#[path]`.
//!
//! Usage: `psl-weight <rounds> <hold-seconds>`. Prints the time per call, then holds the process
//! alive so an external tool can read its memory counters.

#[cfg(not(feature = "psl"))]
mod old_suffix;

#[cfg(feature = "psl")]
mod real {
    #[path = "../../../../crates/core/src/urlmatch/punycode.rs"]
    pub mod punycode;
    #[path = "../../../../crates/core/src/urlmatch/suffix.rs"]
    pub mod suffix;

    pub fn registrable_domain(host: &str) -> Option<&str> {
        suffix::registrable_domain(host)
    }
}

fn lookup(host: &str) -> Option<&str> {
    #[cfg(feature = "psl")]
    return real::registrable_domain(host);
    #[cfg(not(feature = "psl"))]
    return old_suffix::registrable_domain(host);
}

const HOSTS: &[&str] = &[
    "www.example.com",
    "login.accounts.google.com",
    "a.b.example.co.uk",
    "alice.github.io",
    "shop.example.com.au",
    "mail.example.org",
    "www.example.app",
    "x.y.z.example.dev",
    "bank.example.de",
    "foo.example.unknowntld",
    "www.school.nsw.edu.au",
    "www.example.ck",
    "a.foo.kawasaki.jp",
    "bucket.s3.eu-west-1.amazonaws.com",
    "www.example.xn--p1ai",
    "web.example.net",
    "app.vercel.app",
    "docs.example.io",
    "localhost",
    "example.com",
];

fn main() {
    let mut args = std::env::args().skip(1);
    let rounds: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or(100_000);
    let hold: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or(0);
    let calls_first: usize = args
        .next()
        .and_then(|a| a.parse().ok())
        .unwrap_or(HOSTS.len());
    // a first pass, so that memory is measured after the calls a real use would make
    let mut sum = 0usize;
    for h in HOSTS.iter().take(calls_first) {
        sum += lookup(h).map_or(0, str::len);
    }
    println!("first pass done {sum}");
    if hold > 0 {
        println!("ready pid {}", std::process::id());
        std::thread::sleep(std::time::Duration::from_secs(hold));
    }
    let start = std::time::Instant::now();
    for _ in 0..rounds {
        for h in HOSTS {
            sum += lookup(std::hint::black_box(h)).map_or(0, str::len);
        }
    }
    let ns = start.elapsed().as_nanos() as f64 / (rounds * HOSTS.len() as u64) as f64;
    println!("checksum {sum} ns/call {ns:.1}");
}
