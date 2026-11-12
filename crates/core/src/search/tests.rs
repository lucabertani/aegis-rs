//! Tests of the search index (step 1.8): matching, ranking, folding, scope, secrets, speed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::time::Instant;

use super::fold::fold;
use super::*;
use crate::vault::{CreateOptions, Credentials, CryptoSettings, EntryFields, Kdf};

// ---- helpers --------------------------------------------------------------------------------

fn eid(n: u32) -> EntryId {
    let mut bytes = [0u8; 16];
    bytes[12..].copy_from_slice(&n.to_be_bytes());
    EntryId::from_bytes(bytes)
}

/// A plain entry text with only the main fields.
fn text<'a>(title: &'a str, username: &'a str, url: &'a str, notes: &'a str) -> EntryText<'a> {
    EntryText {
        title,
        username,
        url,
        notes,
        tags: &[],
        custom: Vec::new(),
    }
}

/// An index built by hand: group 0 is the root (path ""), group 1 `Work/Mail`, group 2 the bin.
fn index_of(entries: &[(u32, u32, EntryText<'_>)]) -> SearchIndex {
    let mut builder = Builder::default();
    builder.add_group("", false);
    builder.add_group("Work/Mail", false);
    builder.add_group("Recycle Bin", true);
    for (n, group, entry) in entries {
        builder.add_entry(eid(*n), *group, entry);
    }
    builder.finish()
}

fn ids(hits: &[SearchHit]) -> Vec<EntryId> {
    hits.iter().map(|hit| hit.id).collect()
}

fn find(index: &SearchIndex, query: &str) -> Vec<SearchHit> {
    index.search(query, &SearchOptions::default())
}

fn fast_settings() -> CryptoSettings {
    CryptoSettings {
        kdf: Kdf::AesKdf { rounds: 1_000 },
        ..CryptoSettings::default()
    }
}

fn new_vault() -> Vault {
    Vault::create(
        "search tests",
        Credentials::new().with_password("pw"),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap()
}

// ---- folding --------------------------------------------------------------------------------

#[test]
fn fold_removes_case_and_accents() {
    assert_eq!(fold("Città"), "citta");
    assert_eq!(fold("ÀÈÌÒÙ àèìòù"), "aeiou aeiou");
    assert_eq!(
        fold("Müller Ångström Çelik Ñandú"),
        "muller angstrom celik nandu"
    );
    assert_eq!(
        fold("Łódź Žižek Straße Œuvre Æsir Øl"),
        "lodz zizek strasse oeuvre aesir ol"
    );
    assert_eq!(fold("İstanbul"), "istanbul");
}

#[test]
fn fold_drops_combining_marks() {
    // "e" + combining acute (decomposed form), as some systems store it
    assert_eq!(fold("cafe\u{301}"), "cafe");
}

#[test]
fn fold_keeps_non_latin_text_without_panic() {
    assert_eq!(fold("Пароль"), "пароль");
    assert_eq!(fold("ΑΒΓ"), "αβγ");
    assert_eq!(fold("日本語パスワード"), "日本語パスワード");
    assert_eq!(fold("🔑 key"), "🔑 key");
    // every code point of the two tables folds without panic
    for cp in 0x80u32..=0x24f {
        if let Some(ch) = char::from_u32(cp) {
            let _ = fold(&ch.to_string());
        }
    }
}

// ---- matching -------------------------------------------------------------------------------

#[test]
fn case_and_accent_insensitive() {
    let index = index_of(&[
        (1, 0, text("Città Vecchia", "", "", "")),
        (2, 0, text("Other", "", "", "")),
    ]);
    assert_eq!(ids(&find(&index, "citta")), vec![eid(1)]);
    assert_eq!(ids(&find(&index, "CITTÀ")), vec![eid(1)]);
    assert_eq!(ids(&find(&index, "VECCHIA citta")), vec![eid(1)]);
}

#[test]
fn substring_match_inside_words() {
    let index = index_of(&[(1, 0, text("Github account", "", "", ""))]);
    assert_eq!(find(&index, "thub").len(), 1);
    assert_eq!(find(&index, "count").len(), 1);
    assert!(find(&index, "gitlab").is_empty());
}

#[test]
fn all_terms_must_match_possibly_in_different_fields() {
    let index = index_of(&[
        (1, 0, text("Bank", "mario", "https://bank.example", "")),
        (2, 0, text("Bank", "luigi", "", "")),
    ]);
    assert_eq!(ids(&find(&index, "bank mario")), vec![eid(1)]);
    assert_eq!(ids(&find(&index, "mario bank")), vec![eid(1)]);
    assert_eq!(ids(&find(&index, "  bank \t luigi ")), vec![eid(2)]);
    assert!(find(&index, "bank zelda").is_empty());
    assert_eq!(find(&index, "bank").len(), 2);
}

#[test]
fn term_cannot_span_two_fields() {
    let index = index_of(&[(1, 0, text("abc", "def", "", ""))]);
    assert!(find(&index, "abcdef").is_empty());
    // a control character in the query separates terms; it never matches the field separator
    assert_eq!(find(&index, "abc\u{1}def").len(), 1);
    assert_eq!(find(&index, "abc def").len(), 1);
}

#[test]
fn searches_every_field_kind() {
    let tags = vec!["tagword".to_owned()];
    let entry = EntryText {
        title: "t",
        username: "usernameword",
        url: "https://urlword.example",
        notes: "notesword",
        tags: &tags,
        custom: vec![("Account ID", Some("customvalue")), ("Hidden", None)],
    };
    let index = index_of(&[(1, 1, entry)]);
    let check = |query: &str, field: Field| {
        let hits = find(&index, query);
        assert_eq!(hits.len(), 1, "{query}");
        assert!(hits[0].fields.contains(field), "{query}");
    };
    check("usernameword", Field::Username);
    check("urlword", Field::Url);
    check("notesword", Field::Notes);
    check("tagword", Field::Tag);
    check("customvalue", Field::Custom);
    check("account id", Field::Custom);
    check("work/mail", Field::Path);
    check("mail", Field::Path);
    // the name of a protected field is searchable, its value is not part of the index at all
    check("hidden", Field::Custom);
}

#[test]
fn matched_fields_lists_all_fields_that_matched() {
    let index = index_of(&[(1, 0, text("mail", "mail@x", "https://mail.x", "no"))]);
    let hit = find(&index, "mail")[0];
    let fields: Vec<Field> = hit.fields.iter().collect();
    assert_eq!(fields, vec![Field::Title, Field::Username, Field::Url]);
    assert!(!hit.fields.contains(Field::Notes));
}

// ---- ranking --------------------------------------------------------------------------------

#[test]
fn title_beats_username_url_and_notes() {
    let index = index_of(&[
        (1, 0, text("zzz", "", "", "mail")),
        (2, 0, text("zzz", "", "https://mail.example", "")),
        (3, 0, text("zzz", "mail", "", "")),
        (4, 0, text("mail", "", "", "")),
    ]);
    let hits = find(&index, "mail");
    // exact title (1000), exact username (500), url word start (300), notes exact (200)
    assert_eq!(ids(&hits), vec![eid(4), eid(3), eid(2), eid(1)]);
    assert_eq!(hits[0].score, 1000);
    assert_eq!(hits[1].score, 500);
    assert_eq!(hits[2].score, 5 * 60);
    assert_eq!(hits[3].score, 200);
}

#[test]
fn exact_then_prefix_then_word_start_then_inside() {
    let index = index_of(&[
        (1, 0, text("xxgithubxx", "", "", "")),
        (2, 0, text("my github", "", "", "")),
        (3, 0, text("github enterprise", "", "", "")),
        (4, 0, text("github", "", "", "")),
    ]);
    let hits = find(&index, "github");
    assert_eq!(ids(&hits), vec![eid(4), eid(3), eid(2), eid(1)]);
    assert_eq!(
        hits.iter().map(|h| h.score).collect::<Vec<_>>(),
        vec![1000, 800, 600, 300]
    );
}

#[test]
fn scores_add_up_over_terms() {
    let index = index_of(&[(1, 0, text("alpha beta", "", "", ""))]);
    // "alpha" prefix 80, "beta" word start 60, title weight 10
    assert_eq!(find(&index, "alpha beta")[0].score, 800 + 600);
}

#[test]
fn ties_are_ordered_by_title_then_path_then_id() {
    let index = index_of(&[
        (1, 0, text("same b", "", "", "")),
        (2, 1, text("same a", "", "", "")),
        (3, 0, text("same a", "", "", "")),
        (4, 0, text("same a", "", "", "")),
    ]);
    // all start with "same": equal scores; "same a" first; root path "" before "work/mail";
    // then by identifier
    assert_eq!(
        ids(&find(&index, "same")),
        vec![eid(3), eid(4), eid(2), eid(1)]
    );
}

#[test]
fn path_scores_lower_than_title() {
    let index = index_of(&[
        (1, 1, text("zzz", "", "", "")),
        (2, 0, text("mail", "", "", "")),
    ]);
    assert_eq!(ids(&find(&index, "mail")), vec![eid(2), eid(1)]);
}

#[test]
fn limit_returns_the_best_in_order() {
    let entries: Vec<_> = (0..50)
        .map(|n| {
            (
                n,
                0,
                text(if n % 2 == 0 { "item" } else { "my item" }, "", "", ""),
            )
        })
        .collect();
    let index = index_of(&entries);
    let all = find(&index, "item");
    for limit in [0, 1, 5, 25, 50, 80] {
        let limited = index.search(
            "item",
            &SearchOptions {
                limit: Some(limit),
                ..SearchOptions::default()
            },
        );
        assert_eq!(limited, all[..limit.min(all.len())], "limit {limit}");
    }
    let empty_limited = index.search(
        "",
        &SearchOptions {
            limit: Some(3),
            ..SearchOptions::default()
        },
    );
    assert_eq!(empty_limited.len(), 3);
}

// ---- empty query ----------------------------------------------------------------------------

#[test]
fn empty_query_lists_all_by_title() {
    let index = index_of(&[
        (1, 0, text("Zeta", "", "", "")),
        (2, 0, text("alpha", "", "", "")),
        (3, 0, text("Èdison", "", "", "")),
        (4, 2, text("in the bin", "", "", "")),
    ]);
    for query in ["", "   ", "\t"] {
        let hits = find(&index, query);
        assert_eq!(ids(&hits), vec![eid(2), eid(3), eid(1)], "{query:?}");
        assert!(hits.iter().all(|h| h.score == 0 && h.fields.is_empty()));
    }
}

#[test]
fn empty_index() {
    let index = index_of(&[]);
    assert!(index.is_empty());
    assert!(find(&index, "").is_empty());
    assert!(find(&index, "x").is_empty());
}

// ---- recycle bin, groups --------------------------------------------------------------------

#[test]
fn recycle_bin_is_excluded_unless_asked() {
    let index = index_of(&[
        (1, 0, text("shared name", "", "", "")),
        (2, 2, text("shared name", "", "", "")),
    ]);
    assert_eq!(ids(&find(&index, "shared")), vec![eid(1)]);
    let with_bin = SearchOptions {
        include_recycle_bin: true,
        ..SearchOptions::default()
    };
    assert_eq!(index.search("shared", &with_bin).len(), 2);
    assert_eq!(index.search("", &with_bin).len(), 2);
}

#[test]
fn vault_deleted_entry_goes_to_the_bin_and_out_of_results() {
    let mut vault = new_vault();
    let root = vault.root().id();
    let keep = vault
        .create_entry(root, &EntryFields::new().title("Keep me"))
        .unwrap();
    let gone = vault
        .create_entry(root, &EntryFields::new().title("Keep gone"))
        .unwrap();
    vault.delete_entry(gone).unwrap();
    let index = SearchIndex::build(&vault);
    assert_eq!(index.len(), 2);
    assert_eq!(ids(&find(&index, "keep")), vec![keep]);
    let with_bin = SearchOptions {
        include_recycle_bin: true,
        ..SearchOptions::default()
    };
    assert_eq!(index.search("keep", &with_bin).len(), 2);
}

#[test]
fn expired_entries_are_included() {
    // expiry is not looked at: an entry is indexed whatever its times
    let index = index_of(&[(1, 0, text("old login", "", "", ""))]);
    assert_eq!(find(&index, "old").len(), 1);
}

#[test]
fn build_with_skips_unsearchable_groups() {
    let mut vault = new_vault();
    let root = vault.root().id();
    let hidden = vault.create_group(root, "Hidden").unwrap();
    vault
        .create_entry(root, &EntryFields::new().title("visible one"))
        .unwrap();
    vault
        .create_entry(hidden, &EntryFields::new().title("visible two"))
        .unwrap();
    let all = SearchIndex::build(&vault);
    assert_eq!(find(&all, "visible").len(), 2);
    let some = SearchIndex::build_with(&vault, |group| group.name() != "Hidden");
    assert_eq!(find(&some, "visible").len(), 1);
}

#[test]
fn group_paths_exclude_root_and_nest() {
    let mut vault = new_vault();
    let root = vault.root().id();
    let work = vault.create_group(root, "Lavoro").unwrap();
    let mail = vault.create_group(work, "Posta").unwrap();
    let id = vault
        .create_entry(mail, &EntryFields::new().title("x"))
        .unwrap();
    let index = SearchIndex::build(&vault);
    let hits = find(&index, "lavoro/posta");
    assert_eq!(ids(&hits), vec![id]);
    assert!(hits[0].fields.contains(Field::Path));
    // the root group's name is not part of the path
    assert!(find(&index, "root").is_empty());
}

#[test]
fn rebuild_sees_changes() {
    let mut vault = new_vault();
    let root = vault.root().id();
    let mut index = SearchIndex::build(&vault);
    assert!(find(&index, "newcomer").is_empty());
    let id = vault
        .create_entry(root, &EntryFields::new().title("Newcomer"))
        .unwrap();
    index.rebuild(&vault);
    assert_eq!(ids(&find(&index, "newcomer")), vec![id]);
    vault
        .update_entry(id, &EntryFields::new().title("Renamed"))
        .unwrap();
    index.rebuild(&vault);
    assert!(find(&index, "newcomer").is_empty());
    assert_eq!(find(&index, "renamed").len(), 1);
}

// ---- secrets --------------------------------------------------------------------------------

#[test]
fn password_is_never_indexed() {
    let mut vault = new_vault();
    let root = vault.root().id();
    vault
        .create_entry(
            root,
            &EntryFields::new()
                .title("Site")
                .username("user")
                .password("Zq9-unique-PASSWORD-value"),
        )
        .unwrap();
    let index = SearchIndex::build(&vault);
    assert!(find(&index, "unique-password-value").is_empty());
    assert!(find(&index, "zq9").is_empty());
    assert!(!index.raw_text().contains("zq9"));
    assert!(!index.raw_text().contains("password-value"));
}

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name)
}

/// The KeePassXC reference file has a TOTP entry, protected and plain custom fields, tags and
/// notes: no protected value and no TOTP secret may be reachable through the index.
#[test]
fn protected_fields_and_totp_secret_are_not_indexed() {
    let vault = Vault::open_path(
        &testdata("xc-ref-v40.kdbx"),
        Credentials::new().with_password("spike-ref-pw"),
    )
    .unwrap();
    let index = SearchIndex::build(&vault);
    assert!(index.len() > 1);
    let mut secrets = 0;
    let mut visible = 0;
    for entry in vault.entries() {
        let mut values: Vec<String> = Vec::new();
        if let Some(password) = entry.password() {
            values.push(password.as_str().to_owned());
        }
        for field in entry.custom_fields() {
            let secret = field.protected || field.name.eq_ignore_ascii_case("otp");
            if let Some(value) = entry.field_secret(field.name) {
                if secret {
                    values.push(value.as_str().to_owned());
                } else {
                    visible += 1;
                }
            }
        }
        for value in values {
            let folded = fold(&value);
            if folded.len() >= 4 {
                secrets += 1;
                assert!(
                    !index.raw_text().contains(&folded),
                    "secret of {:?} found in the index",
                    entry.title()
                );
            }
        }
    }
    assert!(secrets > 0, "the file should hold secrets to look for");
    assert!(visible > 0, "the file should hold plain custom fields");
    // the TOTP URI scheme and the field name never appear
    assert!(!index.raw_text().contains("otpauth"));
}

#[test]
fn custom_field_values_are_indexed_only_when_unprotected() {
    let entry = EntryText {
        custom: vec![("Plain", Some("visiblevalue")), ("Secret", None)],
        ..text("t", "", "", "")
    };
    let index = index_of(&[(1, 0, entry)]);
    assert_eq!(find(&index, "visiblevalue").len(), 1);
    assert!(!index.raw_text().contains("secretvalue"));
}

// ---- non-Latin text -------------------------------------------------------------------------

#[test]
fn non_latin_text_works_without_panic() {
    let index = index_of(&[
        (1, 0, text("Пароль почты", "пользователь", "", "")),
        (2, 0, text("日本語のメモ", "", "", "🔑 emoji")),
        (3, 0, text("ΑΒΓ greek", "", "", "")),
    ]);
    assert_eq!(ids(&find(&index, "ПАРОЛЬ")), vec![eid(1)]);
    assert_eq!(ids(&find(&index, "почты")), vec![eid(1)]);
    assert_eq!(ids(&find(&index, "メモ")), vec![eid(2)]);
    assert_eq!(ids(&find(&index, "🔑")), vec![eid(2)]);
    assert_eq!(ids(&find(&index, "αβγ")), vec![eid(3)]);
    // a query that is only combining marks or control characters does not panic
    let _ = find(&index, "\u{301}");
    let _ = find(&index, "\u{1}\u{0}");
}

// ---- speed and memory -----------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % bound
    }
}

const WORDS: &[&str] = &[
    "amazon",
    "github",
    "google",
    "mail",
    "bank",
    "cloud",
    "server",
    "router",
    "wifi",
    "shop",
    "travel",
    "music",
    "video",
    "forum",
    "docs",
    "photo",
    "login",
    "admin",
    "backup",
    "office",
    "project",
    "client",
    "invoice",
    "tax",
    "health",
    "school",
    "gym",
    "game",
    "steam",
    "paypal",
    "netflix",
    "spotify",
    "hosting",
    "domain",
    "vpn",
    "firewall",
    "database",
    "staging",
    "prod",
    "città",
    "università",
    "café",
    "naïve",
    "zürich",
    "señor",
    "mario",
    "luigi",
    "rossi",
    "bianchi",
    "bruno",
];

fn words(rng: &mut Rng, count: usize) -> String {
    let mut out = String::new();
    for i in 0..count {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(WORDS[rng.next(WORDS.len())]);
    }
    out
}

/// `count` synthetic entries as a user's database would have them: title, user name, URL, notes
/// of about 120 characters, two tags and one custom field, spread over 20 groups.
fn synthetic_index(count: usize) -> SearchIndex {
    let mut rng = Rng(42);
    let mut builder = Builder::default();
    builder.add_group("", false);
    for g in 1..20 {
        builder.add_group(&format!("Group {g}/Sub {}", g % 3), g == 19);
    }
    for n in 0..count {
        let title = words(&mut rng, 2);
        let username = format!(
            "{}.{}@mail.example",
            WORDS[rng.next(50)],
            WORDS[rng.next(50)]
        );
        let url = format!(
            "https://www.{}.example/{}",
            WORDS[rng.next(50)],
            WORDS[rng.next(50)]
        );
        let notes = words(&mut rng, 18);
        let tags = vec![words(&mut rng, 1), words(&mut rng, 1)];
        let account = format!("{}", 100_000 + rng.next(900_000));
        let entry = EntryText {
            title: &title,
            username: &username,
            url: &url,
            notes: &notes,
            tags: &tags,
            custom: vec![("Account ID", Some(&account)), ("PIN", None)],
        };
        builder.add_entry(
            eid(u32::try_from(n).unwrap()),
            1 + u32::try_from(n % 19).unwrap(),
            &entry,
        );
    }
    builder.finish()
}

/// The queries of the speed check: 1, 3 and 8 characters, several words, and no result.
const QUERIES: &[(&str, &str)] = &[
    ("1 char", "a"),
    ("3 chars", "ama"),
    ("8 chars", "universi"),
    ("2 words", "mail login"),
    ("4 words", "git cloud mario rossi"),
    ("accents", "citta zurich"),
    ("no result", "qqqqzz"),
    ("empty", ""),
];

fn mean_search_ms(index: &SearchIndex, query: &str, rounds: u32) -> f64 {
    let options = SearchOptions::default();
    let start = Instant::now();
    let mut sink = 0usize;
    for _ in 0..rounds {
        sink += std::hint::black_box(index.search(std::hint::black_box(query), &options)).len();
    }
    std::hint::black_box(sink);
    start.elapsed().as_secs_f64() * 1000.0 / f64::from(rounds)
}

/// Loose bound that is stable in debug builds; the release bound is the 5 ms of V4.
#[test]
fn search_time_is_bounded_on_5000_entries() {
    let index = synthetic_index(5_000);
    assert_eq!(index.len(), 5_000);
    let bound = if cfg!(debug_assertions) { 250.0 } else { 5.0 };
    for (label, query) in QUERIES {
        let ms = mean_search_ms(&index, query, 5);
        assert!(ms < bound, "{label} ({query:?}) took {ms:.2} ms");
    }
}

/// `cargo test --release -p aegis-core search::tests::report -- --ignored --nocapture`
#[test]
#[ignore = "benchmark: prints timings"]
fn report() {
    for count in [500usize, 5_000] {
        let start = Instant::now();
        let index = synthetic_index(count);
        let built = start.elapsed();
        println!(
            "--- {count} entries: index {} KiB ({} B/entry), builder {built:?}",
            index.memory_bytes() / 1024,
            index.memory_bytes() / count
        );
        for (label, query) in QUERIES {
            let hits = index.search(query, &SearchOptions::default()).len();
            let ms = mean_search_ms(&index, query, 200);
            println!("{label:>10} {query:<24} {ms:>8.3} ms  {hits:>5} hits");
        }
        let limited = SearchOptions {
            limit: Some(20),
            ..SearchOptions::default()
        };
        let start = Instant::now();
        for _ in 0..200 {
            std::hint::black_box(index.search("a", &limited));
        }
        println!(
            "  1 char, limit 20: {:.3} ms",
            start.elapsed().as_secs_f64() * 5.0
        );
    }
    // build from a real Vault (views + folding), 500 and 5,000 entries
    for count in [500usize, 5_000] {
        let mut vault = new_vault();
        let root = vault.root().id();
        let mut rng = Rng(7);
        let groups: Vec<_> = (0..10)
            .map(|g| vault.create_group(root, &format!("Group {g}")).unwrap())
            .collect();
        for n in 0..count {
            let title = words(&mut rng, 2);
            let username = format!("{}@mail.example", WORDS[rng.next(50)]);
            let url = format!("https://www.{}.example/", WORDS[rng.next(50)]);
            let notes = words(&mut rng, 18);
            vault
                .create_entry(
                    groups[n % 10],
                    &EntryFields::new()
                        .title(&title)
                        .username(&username)
                        .url(&url)
                        .notes(&notes)
                        .password("pw"),
                )
                .unwrap();
        }
        let start = Instant::now();
        let mut total = 0;
        for _ in 0..20 {
            total += std::hint::black_box(SearchIndex::build(&vault)).len();
        }
        println!(
            "Vault -> index, {count} entries: {:.3} ms per build ({total})",
            start.elapsed().as_secs_f64() * 1000.0 / 20.0
        );
        let index = SearchIndex::build(&vault);
        println!(
            "  memory {} KiB, search 'mail login' {:.3} ms",
            index.memory_bytes() / 1024,
            mean_search_ms(&index, "mail login", 200)
        );
    }
}
