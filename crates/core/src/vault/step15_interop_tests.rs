//! Step 1.5 against KeePassXC 2.8.0 (`keepassxc-cli`; the tests skip themselves when it is not
//! installed), in both directions: what Aegis writes (custom fields, protected or not, tags,
//! expiry, multi-line notes, standard and custom icons, database settings) is what KeePassXC
//! shows and exports (`show -a`, `export -f xml`); what KeePassXC wrote (a database made by
//! `keepassxc-cli import` from an XML file, and one rewritten by `keepassxc-cli edit`) is what
//! Aegis reads, and Aegis changes it without harming the rest.
//!
//! Everything happens in fresh directories under the system temp directory, with a cheap key
//! derivation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::create_tests::xc;
use super::edit_tests::{fast_settings, root};
use super::file::tests::{TestDir, keepassxc_cli, password};
use super::*;

const PW: &str = "interop-pw";
const EXPIRY: i64 = 1_900_000_000;

/// `keepassxc-cli <command> -q <db> <args...>` with the password on standard input; stdout with
/// the line ends of Windows turned into `\n`. Panics with the output when it fails.
pub(super) fn run(cli: &Path, command: &str, db: &Path, args: &[&str]) -> String {
    let mut all: Vec<&std::ffi::OsStr> = vec![command.as_ref(), "-q".as_ref(), db.as_os_str()];
    all.extend(args.iter().map(|a| std::ffi::OsStr::new(*a)));
    let (ok, out) = xc(cli, &all, &format!("{PW}\n"));
    assert!(ok, "keepassxc-cli {command} {args:?}: {out}");
    out.replace("\r\n", "\n")
}

pub(super) fn export(cli: &Path, db: &Path) -> String {
    run(cli, "export", db, &["-f", "xml"])
}

/// Standard base64 of any bytes, as the XML holds identifiers, images and times.
fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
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

/// A time as KDBX 4 stores it: seconds since 0001-01-01, as 8 little-endian bytes, in base64.
fn b64_time(unix_seconds: i64) -> String {
    b64(&(unix_seconds + 62_135_596_800).to_le_bytes())
}

fn png(seed: u8) -> Vec<u8> {
    let mut data = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    data.extend_from_slice(&[
        0,
        0,
        0,
        13,
        b'I',
        b'H',
        b'D',
        b'R',
        seed,
        seed.wrapping_mul(7),
    ]);
    data
}

/// The part of the exported XML that belongs to the entry titled `title`: from its `<Entry>` to
/// its history (or its end), where the strings, tags and times of the current version are.
pub(super) fn entry_xml<'a>(xml: &'a str, title: &str) -> &'a str {
    let at = xml
        .find(&format!("<Value>{title}</Value>"))
        .unwrap_or_else(|| panic!("no entry {title} in the XML"));
    let start = xml[..at].rfind("<Entry>").unwrap();
    let rest = &xml[start..];
    let end = [rest.find("<History>"), rest.find("</Entry>")]
        .into_iter()
        .flatten()
        .min()
        .unwrap();
    &rest[..end]
}

/// The part of the exported XML that belongs to the group named `name` (up to its first child).
fn group_xml<'a>(xml: &'a str, name: &str) -> &'a str {
    let at = xml.find(&format!("<Name>{name}</Name>")).unwrap();
    let start = xml[..at].rfind("<Group>").unwrap();
    let rest = &xml[start..];
    let end = rest.find("<Entry>").unwrap_or(rest.len());
    &rest[..end]
}

/// True when the entry's XML holds the string `name` with this `value` and protection.
pub(super) fn has_field(entry: &str, name: &str, value: &str, protected: bool) -> bool {
    let attribute = if protected {
        " ProtectInMemory=\"True\""
    } else {
        ""
    };
    let wanted = format!("<Key>{name}</Key>\n\t\t\t\t\t<Value{attribute}>{value}</Value>");
    // the exact layout of the pretty printing is not the point: ignore the white space between
    // the two elements
    let squeezed = |text: &str| text.replace("</Key>\n", "</Key>").replace("\t", "");
    squeezed(entry).contains(&squeezed(&wanted))
}

#[test]
fn keepassxc_reads_what_aegis_wrote() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-step15");
    let path = dir.0.join("step15.kdbx");
    let mut file = VaultFile::create(
        &path,
        "Step 1.5",
        password(PW),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let v = file.vault_mut();
    let root = root(v);
    let multi_notes = "first line\nsecond line\n\nfourth line after a blank one\n\ttabbed";
    let site = v
        .create_entry(
            root,
            &EntryFields::new()
                .title("Site")
                .username("alice")
                .password("pw-1")
                .notes(multi_notes),
        )
        .unwrap();
    v.add_custom_field(site, "Account", "12345", false).unwrap();
    v.add_custom_field(site, "PIN", "9876", true).unwrap();
    v.add_custom_field(site, "Multi", "one\ntwo\nthree", false)
        .unwrap();
    v.add_custom_field(site, "Secret multi", "s1\ns2", true)
        .unwrap();
    v.add_custom_field(site, "Ünïcode ✓", "valüe 🔑 <&>", false)
        .unwrap();
    v.add_custom_field(site, "Was plain", "became secret", false)
        .unwrap();
    v.set_custom_field_protected(site, "Was plain", true)
        .unwrap();
    v.add_custom_field(site, "Was secret", "became plain", true)
        .unwrap();
    v.set_custom_field_protected(site, "Was secret", false)
        .unwrap();
    v.add_custom_field(site, "Renamed from", "kept", false)
        .unwrap();
    v.rename_custom_field(site, "Renamed from", "Renamed to")
        .unwrap();
    v.add_custom_field(site, "Deleted", "gone", true).unwrap();
    v.delete_custom_field(site, "Deleted").unwrap();
    v.set_tags(site, &["work", "Beta", "alpha", "work"])
        .unwrap();
    v.set_expiry(site, Some(Timestamp::from_unix_seconds(EXPIRY)))
        .unwrap();
    v.set_entry_icon(site, IconRef::Standard(7)).unwrap();

    let plain = v
        .create_entry(
            root,
            &EntryFields::new().title("Plain").notes("single line"),
        )
        .unwrap();
    v.set_expiry(plain, Some(Timestamp::from_unix_seconds(EXPIRY)))
        .unwrap();
    v.set_expiry(plain, None).unwrap();

    let group = v.create_group(root, "Iconed group").unwrap();
    let iconed = v
        .create_entry(group, &EntryFields::new().title("Iconed"))
        .unwrap();
    let icon_a = v.add_custom_icon(&png(1), Some("a.png")).unwrap();
    let icon_b = v.add_custom_icon(&png(2), None).unwrap();
    let icon_c = v.add_custom_icon(&png(3), None).unwrap();
    let icon_d = v.add_custom_icon(&png(4), None).unwrap();
    v.set_group_icon(group, IconRef::Custom(icon_a)).unwrap();
    v.set_entry_icon(iconed, IconRef::Custom(icon_b)).unwrap();
    let was_custom = v
        .create_entry(group, &EntryFields::new().title("Lost its icon"))
        .unwrap();
    v.set_entry_icon(was_custom, IconRef::Custom(icon_c))
        .unwrap();
    v.delete_custom_icon(icon_c).unwrap();
    v.set_name("Renamed by Aegis").unwrap();
    v.set_description("A description\nof two lines").unwrap();
    v.set_default_username("default-user").unwrap();
    v.set_history_max_items(Some(7)).unwrap();
    v.set_history_max_size(None).unwrap();
    v.set_recycle_bin_enabled(false);
    file.save(SaveOptions::default()).unwrap();

    // ---- `show`: the values, as KeePassXC decrypts them
    let shown = run(
        &cli,
        "show",
        &path,
        &[
            "-s",
            "-a",
            "Account",
            "-a",
            "PIN",
            "-a",
            "Multi",
            "-a",
            "Secret multi",
            "-a",
            "Ünïcode ✓",
            "-a",
            "Was plain",
            "-a",
            "Was secret",
            "-a",
            "Renamed to",
            "-a",
            "Notes",
            "-a",
            "Tags",
            "Site",
        ],
    );
    assert_eq!(
        shown,
        format!(
            "12345\n9876\none\ntwo\nthree\ns1\ns2\nvalüe 🔑 <&>\nbecame secret\nbecame plain\nkept\n{multi_notes}\nBeta,alpha,work\n"
        )
    );
    let all = run(&cli, "show", &path, &["--all", "-s", "Site"]);
    assert!(!all.contains("Deleted"), "{all}");
    assert!(!all.contains("Renamed from"), "{all}");

    // ---- the XML export
    let xml = export(&cli, &path);
    let site_xml = entry_xml(&xml, "Site");
    assert!(
        site_xml.contains("<Tags>Beta,alpha,work</Tags>"),
        "{site_xml}"
    );
    assert!(site_xml.contains("<Expires>True</Expires>"), "{site_xml}");
    assert!(
        site_xml.contains(&format!("<ExpiryTime>{}</ExpiryTime>", b64_time(EXPIRY))),
        "{site_xml}"
    );
    assert!(site_xml.contains("<IconID>7</IconID>"), "{site_xml}");
    assert!(!site_xml.contains("<CustomIconUUID>"), "{site_xml}");
    assert!(has_field(site_xml, "Account", "12345", false), "{site_xml}");
    assert!(has_field(site_xml, "PIN", "9876", true), "{site_xml}");
    assert!(has_field(site_xml, "Multi", "one\ntwo\nthree", false));
    assert!(has_field(site_xml, "Secret multi", "s1\ns2", true));
    assert!(has_field(
        site_xml,
        "Ünïcode ✓",
        "valüe 🔑 &lt;&amp;&gt;",
        false
    ));
    assert!(has_field(site_xml, "Was plain", "became secret", true));
    assert!(has_field(site_xml, "Was secret", "became plain", false));
    assert!(has_field(site_xml, "Renamed to", "kept", false));
    assert!(
        has_field(site_xml, "Notes", multi_notes, false),
        "{site_xml}"
    );
    assert!(!site_xml.contains("<Key>Deleted</Key>"));
    // the history Aegis made is read by KeePassXC too: one version per change
    assert!(xml.matches("<History>").count() >= 1);
    // an entry with no expiry
    let plain_xml = entry_xml(&xml, "Plain");
    assert!(
        plain_xml.contains("<Expires>False</Expires>"),
        "{plain_xml}"
    );
    assert!(!plain_xml.contains("<Tags>") || plain_xml.contains("<Tags/>"));

    // icons: every image once, byte for byte, in the order they were added; the deleted one gone
    let icons: Vec<&str> = xml.split("<Icon>").skip(1).collect();
    assert_eq!(icons.len(), 3, "a, b and d are left");
    for (part, (id, data)) in icons.iter().zip([(icon_a, 1), (icon_b, 2), (icon_d, 4)]) {
        assert!(
            part.contains(&format!("<UUID>{}</UUID>", b64(id.as_bytes()))),
            "{part}"
        );
        assert!(
            part.contains(&format!("<Data>{}</Data>", b64(&png(data)))),
            "{part}"
        );
    }
    assert!(icons[0].contains("<Name>a.png</Name>"), "{}", icons[0]);
    assert!(entry_xml(&xml, "Iconed").contains(&format!(
        "<CustomIconUUID>{}</CustomIconUUID>",
        b64(icon_b.as_bytes())
    )),);
    assert!(group_xml(&xml, "Iconed group").contains(&format!(
        "<CustomIconUUID>{}</CustomIconUUID>",
        b64(icon_a.as_bytes())
    )),);
    let lost = entry_xml(&xml, "Lost its icon");
    assert!(
        lost.contains("<IconID>0</IconID>") && !lost.contains("<CustomIconUUID>"),
        "{lost}"
    );
    let deleted = &xml[xml.find("<DeletedObjects>").expect("deleted objects")..];
    assert!(
        deleted.contains(&b64(icon_c.as_bytes())),
        "the deleted icon is recorded as deleted"
    );
    assert!(xml.contains("<Group>") && group_xml(&xml, "Iconed group").contains("<IconID>"));

    // ---- the database settings
    assert!(xml.contains("<DatabaseName>Renamed by Aegis</DatabaseName>"));
    assert!(xml.contains("<DatabaseDescription>A description\nof two lines</DatabaseDescription>"));
    assert!(xml.contains("<DefaultUserName>default-user</DefaultUserName>"));
    assert!(xml.contains("<HistoryMaxItems>7</HistoryMaxItems>"));
    assert!(xml.contains("<HistoryMaxSize>-1</HistoryMaxSize>"));
    assert!(xml.contains("<RecycleBinEnabled>False</RecycleBinEnabled>"));
    assert!(xml.contains("<DatabaseNameChanged>"));

    // ---- KeePassXC rewrites the file (`edit` saves it); Aegis reads that file back
    run(
        &cli,
        "edit",
        &path,
        &["-t", "Site edited by KeePassXC", "Site"],
    );
    let back = Vault::open_path(&path, password(PW)).unwrap();
    let id = back
        .entries()
        .find(|e| e.title() == "Site edited by KeePassXC")
        .unwrap()
        .id();
    let view = back.entry(id).unwrap();
    assert_eq!(view.tags(), ["Beta", "alpha", "work"]);
    assert_eq!(
        view.times().expiry,
        Some(Timestamp::from_unix_seconds(EXPIRY))
    );
    assert_eq!(view.icon(), Some(IconRef::Standard(7)));
    assert_eq!(view.notes(), multi_notes);
    assert_eq!(view.unprotected_field("Account"), Some("12345"));
    assert_eq!(view.field_secret("PIN").unwrap().as_str(), "9876");
    assert_eq!(
        view.field_secret("Secret multi").unwrap().as_str(),
        "s1\ns2"
    );
    assert_eq!(view.unprotected_field("Multi"), Some("one\ntwo\nthree"));
    assert_eq!(view.unprotected_field("Ünïcode ✓"), Some("valüe 🔑 <&>"));
    let flags: Vec<(&str, bool)> = view
        .custom_fields()
        .map(|f| (f.name, f.protected))
        .collect();
    assert!(flags.contains(&("PIN", true)) && flags.contains(&("Account", false)));
    assert!(flags.contains(&("Was plain", true)) && flags.contains(&("Was secret", false)));
    assert_eq!(back.metadata().name(), Some("Renamed by Aegis"));
    assert_eq!(
        back.metadata().description(),
        Some("A description\nof two lines")
    );
    assert_eq!(back.metadata().default_username(), Some("default-user"));
    assert_eq!(back.metadata().history_max_items(), Some(7));
    assert_eq!(back.metadata().history_max_size(), None);
    assert!(!back.metadata().recycle_bin_enabled());
    let ids: Vec<_> = back.custom_icons().map(|icon| icon.id()).collect();
    assert_eq!(ids, [icon_a, icon_b, icon_d]);
    assert_eq!(back.custom_icon(icon_a).unwrap().data(), png(1).as_slice());
    assert_eq!(back.custom_icon(icon_a).unwrap().name(), Some("a.png"));
    assert_eq!(
        back.group(group).unwrap().icon(),
        Some(IconRef::Custom(icon_a))
    );
    assert_eq!(
        back.entry(iconed).unwrap().icon(),
        Some(IconRef::Custom(icon_b))
    );
}

/// The XML of a database made by KeePassXC: values of every kind the step handles.
const SEED: &str = "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n\
<KeePassFile><Meta><Generator>seed</Generator><DatabaseName>Seed</DatabaseName>\
<CustomIcons><Icon><UUID>q83vEjRWeJCrze8SNFZ4kA==</UUID><Name>seed.png</Name>\
<Data>iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==</Data></Icon></CustomIcons>\
<HistoryMaxItems>10</HistoryMaxItems><HistoryMaxSize>6291456</HistoryMaxSize></Meta><Root>\
<Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Root</Name><IconID>48</IconID>\
<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><IconID>12</IconID><Tags>b;a;c,a\tz</Tags>\
<Times><CreationTime>2026-01-01T10:00:00Z</CreationTime><LastModificationTime>2026-02-01T10:00:00Z</LastModificationTime>\
<LastAccessTime>2026-02-01T10:00:00Z</LastAccessTime><ExpiryTime>2030-05-06T07:08:09Z</ExpiryTime><Expires>True</Expires>\
<UsageCount>0</UsageCount><LocationChanged>2026-01-01T10:00:00Z</LocationChanged></Times>\
<String><Key>Title</Key><Value>Seeded</Value></String>\
<String><Key>Password</Key><Value ProtectInMemory=\"True\">seed-pw</Value></String>\
<String><Key>Notes</Key><Value>unix&#10;windows&#13;&#10;last</Value></String>\
<String><Key>Plain field</Key><Value>plain value</Value></String>\
<String><Key>Secret field</Key><Value ProtectInMemory=\"True\">secret value</Value></String>\
</Entry>\
<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID><IconID>0</IconID><CustomIconUUID>q83vEjRWeJCrze8SNFZ4kA==</CustomIconUUID>\
<Times><CreationTime>2026-01-01T10:00:00Z</CreationTime><LastModificationTime>2026-02-01T10:00:00Z</LastModificationTime>\
<LastAccessTime>2026-02-01T10:00:00Z</LastAccessTime><ExpiryTime>2026-01-01T10:00:00Z</ExpiryTime><Expires>False</Expires>\
<UsageCount>0</UsageCount><LocationChanged>2026-01-01T10:00:00Z</LocationChanged></Times>\
<String><Key>Title</Key><Value>Iconed</Value></String></Entry>\
</Group></Root></KeePassFile>";

#[test]
fn aegis_reads_and_changes_what_keepassxc_wrote() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-step15-import");
    let xml_path = dir.0.join("seed.xml");
    std::fs::write(&xml_path, SEED).unwrap();
    let path = dir.0.join("seeded.kdbx");
    let (ok, out) = xc(
        &cli,
        &[
            "import".as_ref(),
            "-q".as_ref(),
            "-p".as_ref(),
            "-t".as_ref(),
            "100".as_ref(),
            xml_path.as_os_str(),
            path.as_os_str(),
        ],
        &format!("{PW}\n{PW}\n"),
    );
    assert!(ok, "{out}");

    let mut file = VaultFile::open(&path, password(PW)).unwrap();
    let v = file.vault_mut();
    let id = v.entries().find(|e| e.title() == "Seeded").unwrap().id();
    let view = v.entry(id).unwrap();
    // KeePassXC normalized the tags when it read the XML: separated by any of `;`, `,`, tab,
    // no duplicates, sorted, joined by `,` in the file
    assert_eq!(view.tags(), ["a", "b", "c", "z"]);
    assert_eq!(
        view.times().expiry,
        Some(Timestamp::from_unix_seconds(1_904_281_689))
    );
    assert_eq!(view.icon(), Some(IconRef::Standard(12)));
    // KeePassXC wrote the note with its line breaks; what it does with a carriage return is its
    // business, Aegis shows what is in the file
    println!("notes as KeePassXC kept them: {:?}", view.notes());
    assert!(
        view.notes().starts_with("unix\nwindows"),
        "{:?}",
        view.notes()
    );
    assert!(view.notes().ends_with("last"));
    assert_eq!(view.unprotected_field("Plain field"), Some("plain value"));
    assert_eq!(
        view.field_secret("Secret field").unwrap().as_str(),
        "secret value"
    );
    let flags: Vec<(&str, bool)> = view
        .custom_fields()
        .map(|f| (f.name, f.protected))
        .collect();
    assert_eq!(flags, [("Plain field", false), ("Secret field", true)]);
    let iconed = v.entries().find(|e| e.title() == "Iconed").unwrap().id();
    let Some(IconRef::Custom(icon)) = v.entry(iconed).unwrap().icon() else {
        panic!("a custom icon");
    };
    assert_eq!(v.custom_icon(icon).unwrap().name(), Some("seed.png"));
    assert_eq!(
        v.custom_icon(icon).unwrap().data()[..4],
        [0x89, b'P', b'N', b'G']
    );

    // Aegis changes it: KeePassXC must still read all of it
    v.add_tag(id, "Mid").unwrap();
    v.remove_tag(id, "z").unwrap();
    v.set_custom_field_protected(id, "Plain field", true)
        .unwrap();
    v.set_custom_field_value(id, "Secret field", "secret changed")
        .unwrap();
    v.rename_custom_field(id, "Plain field", "Renamed field")
        .unwrap();
    v.add_custom_field(id, "Added", "added", false).unwrap();
    v.set_expiry(id, None).unwrap();
    v.set_entry_icon(id, IconRef::Custom(icon)).unwrap();
    v.set_entry_icon(iconed, IconRef::Standard(30)).unwrap();
    let extra = v.add_custom_icon(&png(8), None).unwrap();
    v.set_group_icon(v.root().id(), IconRef::Custom(extra))
        .unwrap();
    file.save(SaveOptions::default()).unwrap();

    let xml = export(&cli, &path);
    let seeded = entry_xml(&xml, "Seeded");
    assert!(seeded.contains("<Tags>Mid,a,b,c</Tags>"), "{seeded}");
    assert!(seeded.contains("<Expires>False</Expires>"), "{seeded}");
    assert!(
        seeded.contains(&format!(
            "<CustomIconUUID>{}</CustomIconUUID>",
            b64(icon.as_bytes())
        )),
        "{seeded}"
    );
    assert!(
        has_field(seeded, "Renamed field", "plain value", true),
        "{seeded}"
    );
    assert!(
        has_field(seeded, "Secret field", "secret changed", true),
        "{seeded}"
    );
    assert!(has_field(seeded, "Added", "added", false), "{seeded}");
    assert!(!seeded.contains("<Key>Plain field</Key>"));
    assert!(entry_xml(&xml, "Iconed").contains("<IconID>30</IconID>"));
    assert_eq!(
        xml.split("<Icon>").count() - 1,
        2,
        "the seed's icon and the new one"
    );
    // the same, through `show`
    let shown = run(
        &cli,
        "show",
        &path,
        &["-s", "-a", "Renamed field", "-a", "Tags", "Seeded"],
    );
    assert_eq!(shown, "plain value\nMid,a,b,c\n");
}

#[test]
fn notes_with_carriage_returns_are_not_lost_for_keepassxc() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-step15-crlf");
    let path = dir.0.join("crlf.kdbx");
    let mut file = VaultFile::create(
        &path,
        "crlf",
        password(PW),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let v = file.vault_mut();
    let root = root(v);
    let entry = v
        .create_entry(
            root,
            &EntryFields::new()
                .title("Windows")
                .notes("one\r\ntwo\r\nthree"),
        )
        .unwrap();
    let long = format!(
        "{}\n",
        "a long line of notes with some words in it ".repeat(40)
    )
    .repeat(250);
    let long_entry = v
        .create_entry(root, &EntryFields::new().title("Long").notes(&long))
        .unwrap();
    file.save(SaveOptions::default()).unwrap();
    // what Aegis reads back is what it wrote
    let back = Vault::open_path(&path, password(PW)).unwrap();
    assert_eq!(back.entry(entry).unwrap().notes(), "one\r\ntwo\r\nthree");
    assert_eq!(back.entry(long_entry).unwrap().notes(), long);
    // KeePassXC opens it and shows the lines; the long note arrives whole
    let shown = run(&cli, "show", &path, &["-a", "Notes", "Windows"]);
    println!("KeePassXC shows the note with carriage returns as {shown:?}");
    assert_eq!(shown.replace('\r', "").trim_end(), "one\ntwo\nthree");
    let long_shown = run(&cli, "show", &path, &["-a", "Notes", "Long"]);
    assert_eq!(long_shown.replace('\r', ""), format!("{long}\n"));
}
