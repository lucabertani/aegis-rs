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

const PW: &str = "interop-pw";

/// Runs `keepassxc-cli <command> -q <db> <args...>`, with the database password and then
/// `more_stdin` on standard input. Returns stdout; panics with the output when it fails.
fn run(cli: &Path, command: &str, db: &Path, more_stdin: &str, args: &[&str]) -> String {
    let (ok, out) = try_run(cli, command, db, more_stdin, args);
    assert!(ok, "keepassxc-cli {command} {args:?}: {out}");
    out
}

fn try_run(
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

fn export_xml(cli: &Path, db: &Path) -> String {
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
    let mut file =
        VaultFile::create(&path, "Edited by Aegis", password(PW), &fast_settings()).unwrap();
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
