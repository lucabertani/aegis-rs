//! Step 1.4 against KeePassXC 2.8.0 (`keepassxc-cli`; the tests skip themselves when it is not
//! installed): a database changed by Aegis opens in KeePassXC and shows the expected values,
//! recycle bin and history; Aegis reads the bin, the history and the previous groups of a
//! database changed by `keepassxc-cli` (`add`, `edit`, `rm`, `mv`, `mkdir`, `rmdir`).
//!
//! Everything happens in fresh directories under the system temp directory, with a cheap key
//! derivation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{ffi::OsStr, path::Path};

use super::create_tests::xc;
use super::edit_tests::{fast_settings, root};
use super::file::tests::{TestDir, keepassxc_cli, password};
use super::*;

pub(super) const PW: &str = "interop-pw";

/// Runs `keepassxc-cli <command> -q <db> <args...>`, with the database password and then
/// `more_stdin` on standard input. Returns stdout; panics with the output when it fails.
pub(super) fn run(cli: &Path, command: &str, db: &Path, more_stdin: &str, args: &[&str]) -> String {
    let (ok, out) = try_run(cli, command, db, more_stdin, args);
    assert!(ok, "keepassxc-cli {command} {args:?}: {out}");
    out
}

pub(super) fn try_run(
    cli: &Path,
    command: &str,
    db: &Path,
    more_stdin: &str,
    args: &[&str],
) -> (bool, String) {
    let mut all: Vec<&OsStr> = vec![command.as_ref(), "-q".as_ref(), db.as_os_str()];
    all.extend(args.iter().map(|a| OsStr::new(*a)));
    xc(cli, &all, &format!("{PW}\n{more_stdin}"))
}

/// `show -s` of an entry as (field, value) lines.
fn show(cli: &Path, db: &Path, entry: &str) -> Vec<(String, String)> {
    run(cli, "show", db, "", &["-s", entry])
        .lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn field(lines: &[(String, String)], name: &str) -> String {
    lines
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| panic!("no {name} in {lines:?}"))
}

/// The flat list of paths (`ls -R -f`).
fn paths(cli: &Path, db: &Path) -> Vec<String> {
    run(cli, "ls", db, "", &["-R", "-f"])
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(super) fn export_xml(cli: &Path, db: &Path) -> String {
    run(cli, "export", db, "", &["-f", "xml"])
}

fn base64(bytes: &[u8; 16]) -> String {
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

fn b64_entry(id: EntryId) -> String {
    base64(id.as_bytes())
}

fn b64_group(id: GroupId) -> String {
    base64(id.as_bytes())
}

/// How many times the element `<tag>b64</tag>` occurs in the XML.
fn count(xml: &str, tag: &str, b64: &str) -> usize {
    xml.matches(&format!("<{tag}>{b64}</{tag}>")).count()
}

fn has_path(paths: &[String], wanted: &str) -> bool {
    paths.iter().any(|p| p == wanted)
}

#[test]
fn keepassxc_cli_opens_a_database_changed_by_aegis() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-edited");
    let path = dir.0.join("edited.kdbx");
    let mut file = VaultFile::create(
        &path,
        "Edited by Aegis",
        password(PW),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let v = file.vault_mut();
    let root = root(v);
    let work = v.create_group(root, "Work").unwrap();
    let mail = v.create_group(work, "Mail").unwrap();
    let site = v
        .create_entry(
            work,
            &EntryFields::new()
                .title("Site")
                .username("alice")
                .password("pw-1")
                .url("https://site.example")
                .notes("note one"),
        )
        .unwrap();
    v.update_entry(site, &EntryFields::new().password("pw-2"))
        .unwrap();
    v.update_entry(
        site,
        &EntryFields::new()
            .title("Site renamed")
            .notes("note two\nline two"),
    )
    .unwrap();
    let mailbox = v
        .create_entry(
            mail,
            &EntryFields::new().title("Mailbox").password("mail-pw"),
        )
        .unwrap();
    v.move_entry(mailbox, work).unwrap();
    let doomed = v
        .create_entry(
            root,
            &EntryFields::new().title("Doomed").password("doomed-pw"),
        )
        .unwrap();
    assert_eq!(v.delete_entry(doomed), Ok(Deletion::Recycled));
    assert_eq!(v.delete_entry(doomed), Ok(Deletion::Permanent));
    let binned = v
        .create_entry(
            root,
            &EntryFields::new().title("Binned").password("binned-pw"),
        )
        .unwrap();
    v.update_entry(binned, &EntryFields::new().password("binned-pw-2"))
        .unwrap();
    assert_eq!(v.delete_entry(binned), Ok(Deletion::Recycled));
    let old = v.create_group(root, "Old group").unwrap();
    let inside = v
        .create_entry(
            old,
            &EntryFields::new().title("Inside").password("inside-pw"),
        )
        .unwrap();
    assert_eq!(v.delete_group(old), Ok(Deletion::Recycled));
    let gone = v.create_group(root, "Gone").unwrap();
    assert_eq!(v.delete_group(gone), Ok(Deletion::Recycled));
    assert_eq!(v.delete_group(gone), Ok(Deletion::Permanent));
    let bin = v.metadata().recycle_bin().unwrap();
    file.save(SaveOptions::default()).unwrap();

    // the tree as KeePassXC lists it
    let listed = paths(&cli, &path);
    println!("{listed:?}");
    for wanted in [
        "Work/",
        "Work/Mail/",
        "Work/Site renamed",
        "Work/Mailbox",
        "Recycle Bin/",
        "Recycle Bin/Binned",
        "Recycle Bin/Old group/",
        "Recycle Bin/Old group/Inside",
    ] {
        assert!(has_path(&listed, wanted), "{wanted} missing in {listed:?}");
    }
    for unwanted in ["Doomed", "Recycle Bin/Doomed", "Gone/", "Recycle Bin/Gone/"] {
        assert!(
            !has_path(&listed, unwanted),
            "{unwanted} present in {listed:?}"
        );
    }

    // the fields of an edited entry
    let shown = show(&cli, &path, "Work/Site renamed");
    assert_eq!(field(&shown, "Title"), "Site renamed");
    assert_eq!(field(&shown, "UserName"), "alice");
    assert_eq!(field(&shown, "Password"), "pw-2");
    assert_eq!(field(&shown, "URL"), "https://site.example");
    assert!(field(&shown, "Notes").starts_with("note two"));
    assert_eq!(
        field(&shown, "Uuid"),
        format!("{{{}}}", file.vault().entry(site).unwrap().id())
    );
    let shown = show(&cli, &path, "Recycle Bin/Binned");
    assert_eq!(field(&shown, "Password"), "binned-pw-2");

    // history, bin metadata, previous groups and deleted objects in the XML KeePassXC exports
    let xml = export_xml(&cli, &path);
    assert_eq!(
        count(&xml, "UUID", &b64_entry(site)),
        3,
        "the entry and its 2 versions"
    );
    assert_eq!(
        count(&xml, "UUID", &b64_entry(binned)),
        2,
        "the entry and its 1 version"
    );
    for old_password in ["pw-1", "pw-2", "binned-pw"] {
        assert!(
            xml.contains(&format!(">{old_password}</Value>")),
            "history of {old_password} missing"
        );
    }
    assert_eq!(count(&xml, "RecycleBinUUID", &b64_group(bin)), 1);
    assert_eq!(count(&xml, "UUID", &b64_group(bin)), 1);
    assert!(xml.contains("<RecycleBinEnabled>True</RecycleBinEnabled>"));
    let bin_start = xml
        .find(&format!("<UUID>{}</UUID>", b64_group(bin)))
        .unwrap();
    let bin_xml = &xml[bin_start..bin_start + 900];
    assert!(bin_xml.contains("<Name>Recycle Bin</Name>"), "{bin_xml}");
    assert!(bin_xml.contains("<IconID>43</IconID>"), "{bin_xml}");
    assert!(
        bin_xml.contains("<EnableSearching>false</EnableSearching>"),
        "{bin_xml}"
    );
    assert!(
        bin_xml.contains("<EnableAutoType>false</EnableAutoType>"),
        "{bin_xml}"
    );
    // the entry "Binned" and the group "Old group" came from the root, "Mailbox" left "Mail"
    assert_eq!(count(&xml, "PreviousParentGroup", &b64_group(root)), 2);
    assert_eq!(count(&xml, "PreviousParentGroup", &b64_group(mail)), 1);
    let deleted = xml.split("<DeletedObjects>").nth(1).unwrap();
    assert!(deleted.contains(&b64_entry(doomed)));
    assert!(deleted.contains(&b64_group(gone)));
    assert!(
        !deleted.contains(&b64_entry(inside)),
        "recycled, not deleted"
    );
    assert!(!deleted.contains(&b64_group(old)));
}

#[test]
fn aegis_reads_a_database_changed_by_keepassxc_cli() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-changing");
    let path = dir.0.join("changing.kdbx");
    // a starting point written by Aegis
    {
        let mut file = VaultFile::create(
            &path,
            "Changed by KeePassXC",
            password(PW),
            &fast_settings(),
            &CreateOptions::default(),
        )
        .unwrap();
        let v = file.vault_mut();
        let root = root(v);
        let keep = v.create_group(root, "Keep").unwrap();
        v.create_entry(
            keep,
            &EntryFields::new()
                .title("Existing")
                .username("old")
                .password("existing-pw"),
        )
        .unwrap();
        file.save(SaveOptions::default()).unwrap();
    }

    // changes by KeePassXC
    run(&cli, "mkdir", &path, "", &["Projects"]);
    run(&cli, "mkdir", &path, "", &["Projects/Sub"]);
    run(
        &cli,
        "add",
        &path,
        "cli-pw-1\n",
        &[
            "-u",
            "bob",
            "-p",
            "--url",
            "https://cli.example",
            "--notes",
            "cli note",
            "Projects/CLI entry",
        ],
    );
    std::thread::sleep(std::time::Duration::from_millis(1100));
    run(
        &cli,
        "edit",
        &path,
        "cli-pw-2\n",
        &["-p", "Projects/CLI entry"],
    );
    std::thread::sleep(std::time::Duration::from_millis(1100));
    run(
        &cli,
        "edit",
        &path,
        "",
        &["-t", "CLI renamed", "-u", "bobby", "Projects/CLI entry"],
    );
    run(
        &cli,
        "add",
        &path,
        "mv-pw\n",
        &["-u", "mv", "-p", "Projects/Mover"],
    );
    run(&cli, "mv", &path, "", &["Projects/Mover", "Keep"]);
    run(&cli, "add", &path, "rm-pw\n", &["-p", "Keep/To remove"]);
    run(&cli, "rm", &path, "", &["Keep/To remove"]); // recycled
    run(&cli, "mkdir", &path, "", &["Keep/Temp"]);
    run(&cli, "rmdir", &path, "", &["Keep/Temp"]); // recycled
    run(
        &cli,
        "add",
        &path,
        "gone-pw\n",
        &["-p", "Keep/Gone for good"],
    );
    run(&cli, "rm", &path, "", &["Keep/Gone for good"]);
    run(&cli, "rm", &path, "", &["Recycle Bin/Gone for good"]); // for good
    println!("{:?}", paths(&cli, &path));

    // Aegis reads what KeePassXC did
    let mut file = VaultFile::open(&path, password(PW)).unwrap();
    // keepassxc-cli leaves the generator the starting file had
    assert_eq!(file.vault().metadata().generator(), Some("Aegis"));
    let v = file.vault_mut();
    let by_name = |v: &Vault, name: &str| v.groups().find(|g| g.name() == name).unwrap().id();
    let projects = by_name(v, "Projects");
    let keep = by_name(v, "Keep");
    let sub = by_name(v, "Sub");
    assert_eq!(v.group(sub).unwrap().parent(), Some(projects));
    let entry = |v: &Vault, title: &str| v.entries().find(|e| e.title() == title).map(|e| e.id());

    let cli_entry = entry(v, "CLI renamed").unwrap();
    {
        let e = v.entry(cli_entry).unwrap();
        assert_eq!(e.group(), projects);
        assert_eq!(
            (e.username(), e.url(), e.notes()),
            ("bobby", "https://cli.example", "cli note")
        );
        assert_eq!(e.password().unwrap().as_str(), "cli-pw-2");
        // KeePassXC appends versions; Aegis reads them in that order
        let old: Vec<(String, String)> = e
            .history()
            .map(|h| {
                (
                    h.title().to_owned(),
                    h.password().unwrap().as_str().to_owned(),
                )
            })
            .collect();
        println!("history by KeePassXC: {old:?}");
        assert!(old.len() >= 2, "{old:?}");
        assert_eq!(old[0], ("CLI entry".to_owned(), "cli-pw-1".to_owned()));
        assert_eq!(old[1], ("CLI entry".to_owned(), "cli-pw-2".to_owned()));
        let times: Vec<i64> = e
            .history()
            .map(|h| h.times().modified.unwrap().unix_seconds())
            .collect();
        assert!(
            times.windows(2).all(|w| w[0] <= w[1]),
            "oldest first: {times:?}"
        );
        assert!(times[0] < e.times().modified.unwrap().unix_seconds());
    }

    // mv: moved, previous group recorded, location time set
    let mover = entry(v, "Mover").unwrap();
    assert_eq!(v.entry(mover).unwrap().group(), keep);
    assert_eq!(v.entry(mover).unwrap().previous_group(), Some(projects));
    assert!(!v.entry(mover).unwrap().in_recycle_bin());

    // rm: into the recycle bin, which KeePassXC created and recorded
    let bin = v.metadata().recycle_bin().expect("KeePassXC made a bin");
    assert_eq!(v.group(bin).unwrap().name(), "Recycle Bin");
    assert_eq!(v.group(bin).unwrap().icon(), Some(IconRef::Standard(43)));
    let removed = entry(v, "To remove").unwrap();
    assert!(v.entry(removed).unwrap().in_recycle_bin());
    assert_eq!(v.entry(removed).unwrap().previous_group(), Some(keep));
    // rmdir: the group is in the bin too
    let temp = by_name(v, "Temp");
    assert!(v.group(temp).unwrap().in_recycle_bin());
    assert_eq!(v.group(temp).unwrap().previous_parent(), Some(keep));
    // rm in the bin: gone for good, recorded
    assert!(entry(v, "Gone for good").is_none());
    assert_eq!(v.db.deleted_objects.len(), 1);

    // Aegis can work on it: restore what KeePassXC recycled, to where KeePassXC says it was
    assert_eq!(v.restore_entry(removed), Ok(keep));
    assert_eq!(v.restore_group(temp), Ok(keep));
    assert!(!v.entry(removed).unwrap().in_recycle_bin());
    assert_eq!(
        v.empty_recycle_bin(),
        Ok(Removed::default()),
        "nothing left in the bin"
    );
    // ... edit, delete, and save; KeePassXC opens the result and sees all of it
    v.update_entry(cli_entry, &EntryFields::new().password("aegis-pw-3"))
        .unwrap();
    assert_eq!(v.delete_entry(mover), Ok(Deletion::Recycled));
    assert!(v.entry(cli_entry).unwrap().history_count() >= 3);
    file.save(SaveOptions::default()).unwrap();

    let listed = paths(&cli, &path);
    println!("{listed:?}");
    assert!(has_path(&listed, "Projects/CLI renamed"));
    assert!(has_path(&listed, "Recycle Bin/Mover"));
    assert!(has_path(&listed, "Keep/To remove"));
    assert!(has_path(&listed, "Keep/Temp/"));
    let shown = show(&cli, &path, "Projects/CLI renamed");
    assert_eq!(field(&shown, "Password"), "aegis-pw-3");
    assert_eq!(field(&shown, "UserName"), "bobby");
    let xml = export_xml(&cli, &path);
    assert_eq!(
        count(&xml, "UUID", &b64_entry(cli_entry)),
        1 + file.vault().entry(cli_entry).unwrap().history_count()
    );
}

// ---- TOTP read as KeePassXC reads it (step 1.11) --------------------------------------------

/// Every URI here is read by `TotpConfig::parse` and shows, in `keepassxc-cli show -t`, the same
/// code as `aegis_core::totp` computes (in the second before and after the call, which covers a
/// period change in between).
const TOTP_URIS_THAT_AGREE: &[&str] = &[
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&period=30&digits=6&algorithm=SHA1",
    "OTPAUTH://totp/x?secret=JBSWY3DPEHPK3PXP",
    "Otpauth://TOTP/x?secret=JBSWY3DPEHPK3PXP",
    // digits: clamped to 1-10, read as Qt's toUInt reads a number
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=10",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=11",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=0",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=3",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=1",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=six",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=-6",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=+6",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=%2B6",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=99999999999",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=4294967295",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=4294967296",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8x",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=%38",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7.0",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits= 7",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8 ",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=%207",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=0x8",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=007",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=%",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8%0A",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7&digits=8",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&DIGITS=8",
    // period: clamped to 1-86400
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=1",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=45",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=60&period=1",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=86400",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=100000",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=abc",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=-5",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=99999999999",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=4294967295",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=4294967296",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=30.5",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=%2030",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=60%20",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=6 0",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=6%0A",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&Period=60",
    // algorithm
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-256",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=HMAC-SHA-256",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=hmac-sha-512",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=sha512",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=%20SHA256",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=HMAC-SHA-1",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&ALGORITHM=SHA256",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=10&period=1",
    // encoder (Steam with `digits`; without it KeePassXC shows 6 characters, Aegis 5)
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam&digits=5",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam&digits=6",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam&digits=1",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam&digits=7",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam&digits=8",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam&digits=9",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam&digits=10",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam&digits=11",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam&digits=0",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=STEAM",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=Steam&digits=5",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=foo",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&Encoder=steam&digits=5",
    // secret: cleaned up, then base32
    "otpauth://totp/x?secret=jbswy3dpehpk3pxp",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP======",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PX",
    "otpauth://totp/x?secret=JBSW%20Y3DP%20EHPK%203PXP",
    "otpauth://totp/x?secret=JBSW-Y3DP-EHPK-3PXP",
    "otpauth://totp/x?secret=JBSW+Y3DP",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PX1",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PX0",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PX8",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PX9",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP;digits=8",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%26digits%3D8",
    "otpauth://totp/x?secret=JBSWY3DPEHPK%3PXP",
    "otpauth://totp/x?secret=JBSWY3DPEHPK%33PXP",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&secret=GEZDGNBVGY3TQOJQ",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%C3%28",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%41%C3%28AA",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%C3%28%41AA",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%FF%41AAAA",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%C3%A9",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%E2%82%AC",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%C3%41B%C3%28AAAAAAA",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%0A%41AAAAA",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%2BAAAAAA",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%7FAAAAAA",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%2F",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%3F%41AAAAAAA",
    "otpauth://totp/x?s%65cret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/x?&&secret=JBSWY3DPEHPK3PXP&&",
    // label, fragment, unusual structure
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP#frag",
    "otpauth://totp/x%zz?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=%C3%28",
    "otpauth://totp/Acme:bob%40x.org?secret=JBSWY3DPEHPK3PXP&issuer=Acme",
    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP ",
];

/// Reads that Aegis refuses on purpose (the module documentation of `totp` explains each one);
/// KeePassXC shows some code, or nothing, for them.
const TOTP_URIS_REFUSED_ON_PURPOSE: &[&str] = &[
    "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
    "otpauth://foo/x?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/x?secret=",
    "otpauth://totp/x?secret",
    "otpauth://totp/x",
    "otpauth://totp/x?Secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/x?SECRET=JBSWY3DPEHPK3PXP",
    "otpauth://totp/x?secret=J",
    "otpauth://totp/x?secret=JBSWY3DPEHPK%25PXP", // "...K25PXP": 17 letters
];

/// More secrets for the 10-digit codes, whose modulus wraps (10^10 does not fit in 32 bits):
/// about a third of the values are above the wrapped modulus, so a wrong rule shows.
const TOTP_SECRETS_FOR_TEN_DIGITS: [&str; 12] = [
    "GEZDGNBVGY3TQOJQ",
    "MFRGGZDFMZTWQ2LK",
    "NBSWY3DPFQQHO33SNRSCC",
    "KRSXG5CTMVRXEZLU",
    "ORSXG5BAON2HE2LOM4",
    "JBSWY3DPEB3W64TMMQ",
    "IFBEGRCFIZDUQSKK",
    "PFXXK4ZAMFZGKZLT",
    "MZXW6YTBOI======",
    "GE2DKMZQGM3TOMBX",
    "ONUGC43UEBXXK3TB",
    "LBSWY3DPEHPK3PXP",
];

/// Why `uri` (entry `e<i>` of `path`) does not show the same code in KeePassXC and in Aegis.
fn totp_disagreement(cli: &Path, path: &Path, i: usize, uri: &str) -> Option<String> {
    let config = match crate::totp::TotpConfig::parse(uri) {
        Ok(config) => config,
        Err(e) => return Some(format!("{uri}: Aegis refuses a URI KeePassXC reads: {e}")),
    };
    let before = crate::totp::unix_now().unwrap();
    let (ok, out) = try_run(cli, "show", path, "", &["-t", &format!("e{i}")]);
    let after = crate::totp::unix_now().unwrap();
    assert!(ok, "{uri}: keepassxc-cli: {out}");
    let shown = out.trim();
    let expected: Vec<String> = (before.saturating_sub(1)..=after + 1)
        .map(|t| config.code_at(t))
        .collect();
    if expected.iter().any(|code| code == shown) {
        return None;
    }
    Some(format!(
        "{uri}: KeePassXC shows {shown:?}, Aegis computes {expected:?} (digits {}, period {})",
        config.digits(),
        config.period()
    ))
}

#[test]
fn totp_codes_match_keepassxc_cli() {
    use keepass::{
        config::{DatabaseConfig, KdfConfig},
        db::fields,
    };

    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let mut uris: Vec<String> = TOTP_URIS_THAT_AGREE
        .iter()
        .map(|u| (*u).to_owned())
        .collect();
    for secret in TOTP_SECRETS_FOR_TEN_DIGITS {
        uris.push(format!(
            "otpauth://totp/x?secret={secret}&digits=10&period=86400"
        ));
        uris.push(format!(
            "otpauth://totp/x?secret={secret}&digits=10&algorithm=SHA256"
        ));
        uris.push(format!(
            "otpauth://totp/x?secret={secret}&encoder=steam&digits=9&period=86400"
        ));
    }
    let refused: Vec<String> = TOTP_URIS_REFUSED_ON_PURPOSE
        .iter()
        .map(|u| (*u).to_owned())
        .collect();

    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1_000 };
    let mut db = keepass::Database::with_config(config);
    for (i, uri) in uris.iter().chain(&refused).enumerate() {
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, format!("e{i}"));
            e.set_unprotected("otp", uri.as_str());
        });
    }
    let dir = TestDir::new("totp-xc");
    let path = dir.0.join("totp.kdbx");
    let mut data = Vec::new();
    db.save(&mut data, keepass::DatabaseKey::new().with_password(PW))
        .unwrap();
    std::fs::write(&path, data).unwrap();

    // one keepassxc-cli process per URI, a few at a time
    let disagreements = std::sync::Mutex::new(Vec::new());
    let workers = 6;
    std::thread::scope(|scope| {
        for worker in 0..workers {
            let (cli, path, uris, disagreements) = (&cli, &path, &uris, &disagreements);
            scope.spawn(move || {
                for (i, uri) in uris.iter().enumerate().skip(worker).step_by(workers) {
                    let problem = totp_disagreement(cli, path, i, uri);
                    if let Some(problem) = problem {
                        disagreements.lock().unwrap().push(problem);
                    }
                }
            });
        }
    });
    let disagreements = disagreements.into_inner().unwrap();
    assert!(
        disagreements.is_empty(),
        "{}",
        disagreements.join(
            "
"
        )
    );
    for (i, uri) in refused.iter().enumerate() {
        assert!(crate::totp::TotpConfig::parse(uri).is_err(), "{uri}");
        let entry = format!("e{}", uris.len() + i);
        let (_, out) = try_run(&cli, "show", &path, "", &["-t", &entry]);
        println!(
            "refused on purpose: {uri} -> KeePassXC shows {:?}",
            out.trim()
        );
    }
    println!("{} URIs agree with keepassxc-cli", uris.len());
}

/// The additional URLs (step 4.19, D135): the fields Aegis writes for an entry with several
/// sites are read by KeePassXC under the names it uses (`KP2A_URL`, `KP2A_URL_1`, ...), and
/// are still there, with their values, after KeePassXC saved the database again.
#[test]
fn keepassxc_cli_reads_the_additional_urls_aegis_writes_and_keeps_them() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-urls");
    let path = dir.0.join("urls.kdbx");
    let urls = ["https://second.example/login", "third.example"];
    {
        let mut file = VaultFile::create(
            &path,
            "Several sites",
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
                    .title("Multi")
                    .username("ann")
                    .password("multi-pw")
                    .url("https://first.example"),
            )
            .unwrap();
        // the names an interface takes one after the other (what the editor of the app does)
        let mut names = Vec::new();
        for url in urls {
            let name = crate::urlmatch::free_additional_url_name(
                v.entry(entry).unwrap().custom_fields().map(|f| f.name),
            );
            v.add_custom_field(entry, &name, url, false).unwrap();
            names.push(name);
        }
        assert_eq!(names, ["KP2A_URL", "KP2A_URL_1"]);
        file.save(SaveOptions::default()).unwrap();
    }

    // KeePassXC shows the attributes under those names
    for (name, url) in [("KP2A_URL", urls[0]), ("KP2A_URL_1", urls[1])] {
        let shown = run(&cli, "show", &path, "", &["-a", name, "Multi"]);
        assert_eq!(shown.trim(), url, "{name}");
    }
    assert_eq!(
        run(&cli, "show", &path, "", &["-a", "URL", "Multi"]).trim(),
        "https://first.example"
    );

    // KeePassXC saves the database again (it renames the entry): the additional URLs survive,
    // and Aegis still finds the entry for each of the sites
    run(&cli, "edit", &path, "", &["-t", "Multi renamed", "Multi"]);
    let file = VaultFile::open(&path, password(PW)).unwrap();
    let v = file.vault();
    let entry = v
        .entries()
        .find(|e| e.title() == "Multi renamed")
        .expect("the entry");
    assert_eq!(entry.unprotected_field("KP2A_URL"), Some(urls[0]));
    assert_eq!(entry.unprotected_field("KP2A_URL_1"), Some(urls[1]));
    for page in [
        "https://first.example/",
        "https://second.example/login",
        "https://third.example/",
    ] {
        let found = v.find_entries_for_url(page);
        assert_eq!(found.len(), 1, "{page}");
        assert_eq!(found[0].entry, entry.id(), "{page}");
    }
}
