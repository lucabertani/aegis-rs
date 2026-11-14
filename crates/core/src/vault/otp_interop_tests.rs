//! Step 1.7 against KeePassXC 2.8.0 (`keepassxc-cli`; the tests skip themselves when it is not
//! installed):
//!
//! - a TOTP set by Aegis shows the same code in `keepassxc-cli show -t` as Aegis computes, and
//!   `export -f xml` shows the field Aegis wrote as a protected `otp` with the expected text;
//! - a TOTP written in any form KeePassXC reads (`otp`, `TOTP Settings` + `TOTP Seed`, the KeeOtp
//!   text, the KeePass 2 plug-in's fields, and their precedence) shows in Aegis the code
//!   KeePassXC shows;
//! - the TOTP entry of the KeePassXC reference file in `testdata/`.
//!
//! `keepassxc-cli` cannot set a TOTP, so the format Aegis writes is checked against the text that
//! `Totp::writeSettings` makes (read from the 2.8.0 sources, see `otp_tests.rs`) and against what
//! KeePassXC reads back.
//!
//! The clock is real: a code is accepted when it is the one of any second from just before the
//! command started to just after it ended, so a change of time window during a test is harmless.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use keepass::db::Value;

use super::edit_tests::{fast_settings, root};
use super::file::tests::{TestDir, XC_PW, credentials_for, keepassxc_cli, password, testdata};
use super::interop_tests::{PW, export_xml, try_run};
use super::*;
use crate::totp::{self, Algorithm, Encoder, TotpConfig};

const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const OTHER_SECRET: &str = "JBSWY3DPEHPK3PXP";

/// A vault protected by the password the helpers of `interop_tests` feed to the CLI.
pub(super) fn new_vault() -> Vault {
    Vault::create(
        "otp interop",
        password(PW),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap()
}

pub(super) fn write(vault: &mut Vault, dir: &TestDir, name: &str) -> std::path::PathBuf {
    let path = dir.0.join(name);
    let mut data = Vec::new();
    vault.save_to(&mut data).unwrap();
    std::fs::write(&path, data).unwrap();
    path
}

pub(super) fn add_entry(vault: &mut Vault, title: &str, username: &str) -> EntryId {
    let group = root(vault);
    vault
        .create_entry(
            group,
            &EntryFields::new()
                .title(title)
                .username(username)
                .password("pw"),
        )
        .unwrap()
}

pub(super) fn raw(vault: &mut Vault, id: EntryId, name: &str, text: &str, protected: bool) {
    let mut entry = vault.db.entry_mut(id.to_kp()).unwrap();
    entry.set(
        name,
        if protected {
            Value::protected(text.to_owned())
        } else {
            Value::unprotected(text.to_owned())
        },
    );
}

/// What `keepassxc-cli show -t` printed for an entry, with the seconds that bracket the call.
struct Shown {
    ok: bool,
    text: String,
    before: u64,
    after: u64,
}

fn shown_by_keepassxc(cli: &Path, path: &Path, entry: &str) -> Shown {
    let before = totp::unix_now().unwrap();
    let (ok, text) = try_run(cli, "show", path, "", &["-t", entry]);
    let after = totp::unix_now().unwrap();
    Shown {
        ok,
        text: text.trim().to_owned(),
        before,
        after,
    }
}

/// Why KeePassXC and Aegis do not agree about the entry `title`, if they do not. Runs the CLI.
pub(super) fn disagreement(cli: &Path, path: &Path, vault: &Vault, title: &str) -> Option<String> {
    let entry = vault.entries().find(|e| e.title() == title).unwrap();
    let shown = shown_by_keepassxc(cli, path, title);
    match entry.totp() {
        Ok(config) => {
            let window: Vec<String> = (shown.before.saturating_sub(1)..=shown.after + 1)
                .map(|t| config.code_at(t))
                .collect();
            if shown.ok && window.contains(&shown.text) {
                None
            } else {
                Some(format!(
                    "{title}: KeePassXC shows {:?}, Aegis {window:?} (digits {}, period {}, {:?})",
                    shown.text,
                    config.digits(),
                    config.period(),
                    config.algorithm()
                ))
            }
        }
        Err(TotpError::NotSet) => {
            // KeePassXC has no TOTP for the entry either: the command fails
            if shown.ok {
                Some(format!(
                    "{title}: Aegis has no TOTP, KeePassXC shows {:?}",
                    shown.text
                ))
            } else {
                None
            }
        }
        Err(TotpError::Invalid(error)) => {
            // Aegis calls it invalid; KeePassXC does not show a usable code for it, or shows one
            // that Aegis deliberately does not (see the notes of `totp`)
            println!(
                "{title}: Aegis says invalid ({error}); KeePassXC: ok={} {:?}",
                shown.ok, shown.text
            );
            None
        }
        Err(other) => Some(format!("{title}: unexpected {other}")),
    }
}

/// Runs `disagreement` for every title, a few processes at a time.
pub(super) fn all_disagreements(
    cli: &Path,
    path: &Path,
    vault: &Vault,
    titles: &[String],
) -> Vec<String> {
    let found = std::sync::Mutex::new(Vec::new());
    let workers = 6;
    std::thread::scope(|scope| {
        for worker in 0..workers {
            let found = &found;
            scope.spawn(move || {
                for title in titles.iter().skip(worker).step_by(workers) {
                    if let Some(problem) = disagreement(cli, path, vault, title) {
                        found.lock().unwrap().push(problem);
                    }
                }
            });
        }
    });
    found.into_inner().unwrap()
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
}

#[test]
fn keepassxc_shows_the_code_of_a_totp_set_by_aegis() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let mut vault = new_vault();
    let mut titles = Vec::new();
    let mut expected_otp = Vec::new();

    // every padding length: 1 to 7 bytes are 2, 4, 5, 7, 8, 10 and 12 base32 characters
    for len in 1u8..=7 {
        let key: Vec<u8> = (0..len)
            .map(|i| i.wrapping_mul(37).wrapping_add(len))
            .collect();
        let title = format!("key{len}");
        let id = add_entry(&mut vault, &title, "user");
        vault
            .set_totp(id, &TotpConfig::from_key(&key).unwrap())
            .unwrap();
        titles.push(title);
    }
    // algorithms, digits, periods, Steam, with the keys that suit them
    let key20 = b"12345678901234567890".as_slice();
    let key32 = b"12345678901234567890123456789012".as_slice();
    let key64 = b"1234567890123456789012345678901234567890123456789012345678901234".as_slice();
    let mut n = 0;
    for (key, algorithm) in [
        (key20, Algorithm::Sha1),
        (key32, Algorithm::Sha256),
        (key64, Algorithm::Sha512),
    ] {
        for digits in [6u8, 7, 8] {
            for period in [30u32, 60, 45, 1, 86_400] {
                let mut config = TotpConfig::from_key(key).unwrap();
                config.set_algorithm(algorithm);
                config.set_digits(digits).unwrap();
                config.set_period(period).unwrap();
                let title = format!("cfg{n}");
                n += 1;
                let id = add_entry(&mut vault, &title, "user");
                vault.set_totp(id, &config).unwrap();
                titles.push(title);
            }
        }
    }
    for (key, digits) in [(key20, 5u8), (key32, 6), (key20, 10), (key64, 1)] {
        let mut config = TotpConfig::from_key(key).unwrap();
        config.set_encoder(Encoder::Steam);
        config.set_digits(digits).unwrap();
        let title = format!("steam{digits}");
        let id = add_entry(&mut vault, &title, "user");
        vault.set_totp(id, &config).unwrap();
        titles.push(title);
    }
    // labels that need percent-encoding, and an entry without title or user name
    for (title, username) in [
        ("Mail & Co / é €", "a+b@x.org"),
        ("100% sure; really?", "ünïcode user"),
        ("", ""),
    ] {
        let id = add_entry(&mut vault, title, username);
        let config = TotpConfig::from_base32(RFC_SECRET).unwrap();
        vault.set_totp(id, &config).unwrap();
        let text = vault
            .entry(id)
            .unwrap()
            .field_secret("otp")
            .unwrap()
            .as_str()
            .to_owned();
        expected_otp.push((id, text));
        if !title.is_empty() {
            titles.push(title.to_owned());
        }
    }
    // URIs set from text, kept as they are
    for (i, uri) in [
        format!("otpauth://totp/Acme:bob?secret={RFC_SECRET}&issuer=Acme&digits=8"),
        format!("otpauth://totp/x?secret={OTHER_SECRET}&algorithm=SHA256&period=15"),
        format!("otpauth://totp/x?secret={OTHER_SECRET}&encoder=steam&digits=5"),
        OTHER_SECRET.to_owned(),
        "gezd gnbv gy3t qojq gezd gnbv gy3t qojq".to_owned(),
    ]
    .iter()
    .enumerate()
    {
        let title = format!("uri{i}");
        let id = add_entry(&mut vault, &title, "user");
        vault.set_totp_from_text(id, uri).unwrap();
        titles.push(title);
    }
    // replaced: the old TOTP must not be the one KeePassXC shows
    let id = add_entry(&mut vault, "replaced", "user");
    vault
        .set_totp(id, &TotpConfig::from_base32(OTHER_SECRET).unwrap())
        .unwrap();
    raw(&mut vault, id, "TOTP Seed", OTHER_SECRET, true);
    raw(&mut vault, id, "TOTP Settings", "30;6", false);
    vault
        .set_totp(id, &TotpConfig::from_base32(RFC_SECRET).unwrap())
        .unwrap();
    titles.push("replaced".to_owned());
    // removed: KeePassXC must show no TOTP at all
    let removed = add_entry(&mut vault, "removed", "user");
    vault
        .set_totp(removed, &TotpConfig::from_base32(OTHER_SECRET).unwrap())
        .unwrap();
    raw(&mut vault, removed, "TOTP Seed", OTHER_SECRET, true);
    raw(&mut vault, removed, "TOTP Settings", "30;6", false);
    raw(
        &mut vault,
        removed,
        "TimeOtp-Secret-Base32",
        OTHER_SECRET,
        false,
    );
    vault.remove_totp(removed).unwrap();
    titles.push("removed".to_owned());

    let dir = TestDir::new("otp-set");
    let path = write(&mut vault, &dir, "set.kdbx");
    let problems = all_disagreements(&cli, &path, &vault, &titles);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    println!(
        "{} TOTP entries set by Aegis agree with keepassxc-cli",
        titles.len()
    );

    // what Aegis wrote, as KeePassXC exports it: a protected `otp` and nothing else of the TOTP
    let xml = export_xml(&cli, &path);
    for (id, text) in &expected_otp {
        let key = base64_of(id);
        let entry_xml = xml
            .split("<Entry>")
            .find(|part| part.contains(&format!("<UUID>{key}</UUID>")))
            .unwrap();
        // the `otp` string: <Key>otp</Key>, white space, a protected <Value> with the text
        let after_key = entry_xml
            .split("<Key>otp</Key>")
            .nth(1)
            .unwrap()
            .trim_start();
        let expected = format!(
            "<Value ProtectInMemory=\"True\">{}</Value>",
            xml_escape(text)
        );
        assert!(
            after_key.starts_with(&expected),
            "{expected}\nnot at the start of\n{after_key}"
        );
    }
    // the history keeps the old fields; the entries themselves must not have any of the others
    let mut current = String::new();
    let mut rest = xml.as_str();
    while let Some(start) = rest.find("<History>") {
        current.push_str(&rest[..start]);
        rest = &rest[start + rest[start..].find("</History>").unwrap()..];
    }
    current.push_str(rest);
    for gone in ["TOTP Seed", "TOTP Settings", "TimeOtp-Secret-Base32"] {
        assert!(!current.contains(&format!("<Key>{gone}</Key>")), "{gone}");
    }
    let removed_xml = xml
        .split("<Entry>")
        .find(|part| part.contains("<Value>removed</Value>"))
        .unwrap()
        .split("<History>")
        .next()
        .unwrap();
    assert!(!removed_xml.contains("<Key>otp</Key>"));
    let (ok, out) = try_run(&cli, "show", &path, "", &["-t", "removed"]);
    assert!(!ok, "{out}");
}

fn base64_of(id: &EntryId) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in id.as_bytes().chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
        for _ in chunk.len()..3 {
            out.push('=');
        }
    }
    out
}

#[test]
fn aegis_shows_the_code_of_every_form_keepassxc_reads() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let sha256_key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====";
    // (raw fields as (name, value, protected))
    type Fields<'a> = Vec<(&'a str, String, bool)>;
    let mut cases: Vec<Fields<'_>> = Vec::new();
    let seed = |s: &str| ("TOTP Seed", s.to_owned(), true);
    let settings = |s: &str| ("TOTP Settings", s.to_owned(), false);
    let otp = |s: &str| ("otp", s.to_owned(), true);

    // legacy: seed + settings
    for text in [
        "30;6",
        "60;8",
        "30;7",
        "15;6",
        "0;6",
        "30;0",
        "30;99",
        "30;S",
        "45;S",
        "30",
        "",
        ";",
        "a;b",
        "30;6;extra",
        " 30 ; 6 ",
        "+30;+8",
        "86400;10",
        "100000;6",
    ] {
        cases.push(vec![seed(RFC_SECRET), settings(text)]);
    }
    // sanitised seeds
    for secret in [
        "gezd gnbv gy3t qojq gezd gnbv gy3t qojq",
        "GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ",
        "JBSWY3DPEHPK3PXP======",
        "JBSWY3DP",
        "JBSWY3D",
        "J",
        "",
        "1B08",
    ] {
        cases.push(vec![seed(secret), settings("30;6")]);
    }
    // KeeOtp text, in `TOTP Settings` and in `otp`
    for text in [
        format!("key={RFC_SECRET}&size=8&step=30"),
        format!("key={RFC_SECRET}&size=8&step=60&otpHashMode=Sha1"),
        format!("key={sha256_key}&size=8&step=30&otpHashMode=SHA256"),
        format!("key={sha256_key}&size=6&otpHashMode=HMAC-SHA-256"),
        format!("key={sha256_key}&size=6&otpHashMode=HMAC-SHA-512"),
        format!("key={RFC_SECRET}&size=&step="),
        format!("key={RFC_SECRET}&size=99&step=99999"),
        format!("key={RFC_SECRET}&step=0"),
        format!("size=8&key={RFC_SECRET}&key={OTHER_SECRET}"),
        format!("Key={RFC_SECRET}&size=8"),
        "key=&size=8".to_owned(),
        format!("key={RFC_SECRET}%3D%3D"),
    ] {
        cases.push(vec![settings(&text)]);
        cases.push(vec![otp(&text)]);
        // a seed next to a KeeOtp text is not used
        cases.push(vec![seed(OTHER_SECRET), settings(&text)]);
    }
    // otpauth URIs in `TOTP Settings` (the seed is ignored) and in `otp`
    for uri in [
        format!("otpauth://totp/x?secret={RFC_SECRET}&digits=8"),
        format!("otpauth://totp/x?secret={RFC_SECRET}&algorithm=SHA512&period=60"),
        format!("otpauth://totp/x?secret={OTHER_SECRET}&encoder=steam&digits=5"),
    ] {
        cases.push(vec![seed(OTHER_SECRET), settings(&uri)]);
        cases.push(vec![otp(&uri)]);
    }
    // the KeePass 2 plug-in
    cases.push(vec![(
        "TimeOtp-Secret-Base32",
        RFC_SECRET.to_owned(),
        false,
    )]);
    for (algorithm, length, period) in [
        ("HMAC-SHA-1", "6", "30"),
        ("HMAC-SHA-256", "8", "60"),
        ("HMAC-SHA-512", "7", "45"),
        ("SHA256", "6", "30"),
        ("", "8", ""),
        ("md5", "6", "30"),
        ("HMAC-SHA-1", "6", "1"),
        ("HMAC-SHA-1", "6", "100000"),
        ("HMAC-SHA-1", "10", "30"),
        ("HMAC-SHA-1", "0", "30"),
        ("HMAC-SHA-1", "6", "0"),
        ("HMAC-SHA-1", "x", "30"),
        ("HMAC-SHA-1", "6", "x"),
    ] {
        cases.push(vec![
            ("TimeOtp-Secret-Base32", RFC_SECRET.to_owned(), false),
            ("TimeOtp-Algorithm", algorithm.to_owned(), false),
            ("TimeOtp-Length", length.to_owned(), false),
            ("TimeOtp-Period", period.to_owned(), false),
        ]);
    }
    cases.push(vec![("TimeOtp-Secret-Base32", String::new(), false)]);
    // which field decides
    let uri_a = format!("otpauth://totp/x?secret={RFC_SECRET}&digits=8");
    let uri_b = format!("otpauth://totp/x?secret={OTHER_SECRET}&digits=7");
    let kp2 = ("TimeOtp-Secret-Base32", OTHER_SECRET.to_owned(), false);
    cases.push(vec![otp(&uri_a), kp2.clone()]);
    cases.push(vec![kp2.clone(), otp(&uri_a)]);
    cases.push(vec![otp(&uri_a), seed(OTHER_SECRET), settings("30;6")]);
    cases.push(vec![otp(&uri_a), settings(&uri_b)]);
    cases.push(vec![otp(&uri_a), settings("")]);
    cases.push(vec![otp(&uri_a), seed(OTHER_SECRET)]);
    cases.push(vec![seed(OTHER_SECRET)]);
    cases.push(vec![kp2.clone(), seed(RFC_SECRET), settings("60;8")]);
    cases.push(vec![kp2.clone(), settings("")]);
    // an `otp` KeePassXC cannot use
    for text in [
        "",
        "JBSWY3DPEHPK3PXP",
        "https://example.org",
        "otpauth://hotp/x?secret=JBSWY3DP&counter=1",
        "otpauth://totp/x?secret=",
        "otpauth://totp/x?secret=J",
        " otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP ",
    ] {
        cases.push(vec![otp(text)]);
    }
    // lookalike names are other fields
    cases.push(vec![("OTP", uri_a.clone(), true)]);
    cases.push(vec![
        ("totp seed", RFC_SECRET.to_owned(), true),
        ("totp settings", "30;6".to_owned(), false),
    ]);
    cases.push(vec![]);

    let mut vault = new_vault();
    let mut titles = Vec::new();
    for (i, case) in cases.iter().enumerate() {
        let title = format!("case{i}");
        let id = add_entry(&mut vault, &title, "user");
        for (name, text, protected) in case {
            raw(&mut vault, id, name, text, *protected);
        }
        titles.push(title);
    }
    let dir = TestDir::new("otp-read");
    let path = write(&mut vault, &dir, "read.kdbx");
    // the file as written must read back the same in Aegis
    let reopened = Vault::open(&std::fs::read(&path).unwrap(), password(PW)).unwrap();
    let problems = all_disagreements(&cli, &path, &reopened, &titles);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    println!(
        "{} stored TOTP forms agree with keepassxc-cli",
        titles.len()
    );
}

#[test]
fn the_totp_entry_of_the_keepassxc_reference_file_agrees() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let path = testdata("xc-ref-v40.kdbx");
    let vault = Vault::open_path(&path, credentials_for("xc-ref-v40.kdbx")).unwrap();
    let before = totp::unix_now().unwrap();
    let out = run_with_password(&cli, &path, XC_PW, "TOTP entry");
    let after = totp::unix_now().unwrap();
    let entry = vault.entries().find(|e| e.title() == "TOTP entry").unwrap();
    let config = entry.totp().unwrap();
    assert_eq!(
        (config.digits(), config.period(), config.algorithm()),
        (6, 30, Algorithm::Sha1)
    );
    let window: Vec<String> = (before - 1..=after + 1)
        .map(|t| config.code_at(t))
        .collect();
    assert!(window.contains(&out), "{out} not in {window:?}");
    // the entries of that file that have no TOTP
    assert!(vault.entries().filter(|e| e.has_totp()).count() == 1);
}

/// `show -t` of an entry of a file that is not protected by the helpers' password.
fn run_with_password(cli: &Path, db: &Path, password: &str, entry: &str) -> String {
    let (ok, out) = super::create_tests::xc(
        cli,
        &[
            "show".as_ref(),
            "-q".as_ref(),
            "-t".as_ref(),
            db.as_os_str(),
            entry.as_ref(),
        ],
        &format!("{password}\n"),
    );
    assert!(ok, "{out}");
    out.trim().to_owned()
}
