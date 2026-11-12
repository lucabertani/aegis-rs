//! Step 1.6 against KeePassXC 2.8.0 (`keepassxc-cli`; the tests skip themselves when it is not
//! installed), in both directions: an attachment Aegis wrote is exported byte for byte by
//! `attachment-export`; an attachment `attachment-import` wrote is read byte for byte by Aegis.
//! Binary, empty and shared content, renaming, replacing and removing are covered.
//!
//! Everything happens in fresh directories under the system temp directory, with a cheap key
//! derivation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::create_tests::xc;
use super::edit_tests::{PW, fast_settings, root};
use super::file::tests::{TestDir, keepassxc_cli, password};
use super::*;

/// `keepassxc-cli <command> -q <db> <args...>` with the password on standard input.
fn run(cli: &Path, command: &str, db: &Path, args: &[&str]) -> (bool, String) {
    let mut all: Vec<&std::ffi::OsStr> = vec![command.as_ref(), "-q".as_ref(), db.as_os_str()];
    all.extend(args.iter().map(|a| std::ffi::OsStr::new(*a)));
    xc(cli, &all, &format!("{PW}\n"))
}

fn run_ok(cli: &Path, command: &str, db: &Path, args: &[&str]) -> String {
    let (ok, out) = run(cli, command, db, args);
    assert!(ok, "keepassxc-cli {command} {args:?}: {out}");
    out
}

/// What `attachment-export` writes for `name` of `entry`, or the CLI's message when it fails.
fn export(cli: &Path, db: &Path, dir: &Path, entry: &str, name: &str) -> Result<Vec<u8>, String> {
    let target = dir.join(format!("export-{}", name.replace(['/', '\\', ' '], "_")));
    let _ = std::fs::remove_file(&target);
    let (ok, out) = run(
        cli,
        "attachment-export",
        db,
        &[entry, name, target.to_str().unwrap()],
    );
    if ok {
        Ok(std::fs::read(&target).unwrap_or_else(|err| panic!("no export file: {err}: {out}")))
    } else {
        Err(out)
    }
}

/// Deterministic bytes that do not compress.
fn random(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

fn names(vault: &Vault, id: EntryId) -> Vec<String> {
    vault
        .entry(id)
        .unwrap()
        .attachments()
        .map(|a| a.name.to_owned())
        .collect()
}

#[test]
fn keepassxc_exports_what_aegis_attached() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-att-out");
    let path = dir.0.join("att.kdbx");
    let mut file = VaultFile::create(
        &path,
        "att",
        password(PW),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let top = root(file.vault());
    let docs = file
        .vault_mut()
        .create_entry(top, &EntryFields::new().title("Docs"))
        .unwrap();
    let copy = file
        .vault_mut()
        .create_entry(top, &EntryFields::new().title("Copy"))
        .unwrap();
    let text = b"hello, attachment\r\nsecond line\n".to_vec();
    let all_values: Vec<u8> = (0..=255).collect();
    let big = random(42, 100 * 1024);
    let v = file.vault_mut();
    v.add_attachment(docs, "hello.txt", &text).unwrap();
    v.add_attachment(docs, "all.bin", &all_values).unwrap();
    v.add_attachment(docs, "big.bin", &big).unwrap();
    v.add_attachment(docs, "empty.dat", b"").unwrap();
    v.add_attachment(copy, "same-as-big.bin", &big).unwrap();
    v.add_attachment(docs, "é 日本 🔑.txt", b"unicode name")
        .unwrap();
    file.save(SaveOptions::default()).unwrap();

    let out = &dir.0;
    for (entry, name, expected) in [
        ("Docs", "hello.txt", &text[..]),
        ("Docs", "all.bin", &all_values[..]),
        ("Docs", "big.bin", &big[..]),
        ("Docs", "empty.dat", &[][..]),
        ("Copy", "same-as-big.bin", &big[..]),
        ("Docs", "é 日本 🔑.txt", b"unicode name"),
    ] {
        assert_eq!(
            export(&cli, &path, out, entry, name).as_deref(),
            Ok(expected),
            "{entry}/{name}"
        );
    }

    // renaming and replacing: KeePassXC sees the new name and content, not the old ones
    let v = file.vault_mut();
    v.rename_attachment(docs, "hello.txt", "greeting.txt")
        .unwrap();
    let replaced = random(7, 4096);
    v.replace_attachment(docs, "big.bin", &replaced).unwrap();
    file.save(SaveOptions::default()).unwrap();
    assert_eq!(
        export(&cli, &path, out, "Docs", "greeting.txt").as_deref(),
        Ok(&text[..])
    );
    assert!(export(&cli, &path, out, "Docs", "hello.txt").is_err());
    assert_eq!(
        export(&cli, &path, out, "Docs", "big.bin").as_deref(),
        Ok(&replaced[..])
    );
    // the other entry kept the content the replacement left behind
    assert_eq!(
        export(&cli, &path, out, "Copy", "same-as-big.bin").as_deref(),
        Ok(&big[..])
    );

    // KeePassXC removes one; Aegis opens the rewritten file and sees the rest intact
    run_ok(&cli, "attachment-rm", &path, &["Docs", "all.bin"]);
    let back = Vault::open_path(&path, password(PW)).unwrap();
    // KeePassXC keeps the attachments of an entry sorted by name when it writes a file
    assert_eq!(
        names(&back, docs),
        ["big.bin", "empty.dat", "greeting.txt", "é 日本 🔑.txt"]
    );
    assert_eq!(
        back.read_attachment(docs, "big.bin").unwrap().as_slice(),
        replaced.as_slice()
    );
    assert_eq!(
        back.read_attachment(copy, "same-as-big.bin")
            .unwrap()
            .as_slice(),
        big.as_slice()
    );
    assert!(back.read_attachment(docs, "empty.dat").unwrap().is_empty());
    assert!(names(&back, docs).iter().all(|n| n != "all.bin"));
}

#[test]
fn aegis_reads_what_keepassxc_attached() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-att-in");
    let path = dir.0.join("att.kdbx");
    let mut file = VaultFile::create(
        &path,
        "att",
        password(PW),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let top = root(file.vault());
    let docs = file
        .vault_mut()
        .create_entry(top, &EntryFields::new().title("Docs"))
        .unwrap();
    file.vault_mut()
        .add_attachment(docs, "from-aegis.txt", b"aegis was here")
        .unwrap();
    file.save(SaveOptions::default()).unwrap();
    drop(file);

    let all_values: Vec<u8> = (0..=255).collect();
    let big = random(99, 100 * 1024);
    let mut sources = Vec::new();
    for (name, data) in [
        ("plain.txt", b"plain text\r\n".to_vec()),
        ("all.bin", all_values.clone()),
        ("big.bin", big.clone()),
        ("empty.dat", Vec::new()),
        ("copy-of-big.bin", big.clone()),
    ] {
        let source = dir.0.join(format!("source-{name}"));
        std::fs::write(&source, &data).unwrap();
        let (ok, out) = run(
            &cli,
            "attachment-import",
            &path,
            &["Docs", name, source.to_str().unwrap()],
        );
        println!(
            "attachment-import {name} ({} bytes): ok={ok} {}",
            data.len(),
            out.trim()
        );
        sources.push((name, data, ok));
    }
    let mut file = VaultFile::open(&path, password(PW)).unwrap();
    for (name, data, imported) in &sources {
        if *imported {
            assert_eq!(
                file.vault().read_attachment(docs, name).unwrap().as_slice(),
                data.as_slice(),
                "{name}"
            );
        } else {
            // KeePassXC could not import it (an empty file, say): nothing to compare
            assert!(file.vault().read_attachment(docs, name).is_err());
        }
    }
    assert!(sources.iter().filter(|s| s.2).count() >= 4);
    // KeePassXC pools identical content: the file holds the 100 KiB once
    assert_eq!(
        file.vault()
            .db
            .iter_all_attachments()
            .filter(|a| a.data.get().len() == 100 * 1024)
            .count(),
        1
    );
    // Aegis edits the KeePassXC file and KeePassXC reads the result
    let v = file.vault_mut();
    v.rename_attachment(docs, "plain.txt", "renamed.txt")
        .unwrap();
    v.replace_attachment(docs, "all.bin", b"short now").unwrap();
    v.delete_attachment(docs, "from-aegis.txt").unwrap();
    v.add_attachment(docs, "more.bin", &all_values).unwrap();
    file.save(SaveOptions::default()).unwrap();
    let out = &dir.0;
    assert_eq!(
        export(&cli, &path, out, "Docs", "renamed.txt").as_deref(),
        Ok(&b"plain text\r\n"[..])
    );
    assert_eq!(
        export(&cli, &path, out, "Docs", "all.bin").as_deref(),
        Ok(&b"short now"[..])
    );
    assert_eq!(
        export(&cli, &path, out, "Docs", "more.bin").as_deref(),
        Ok(&all_values[..])
    );
    assert_eq!(
        export(&cli, &path, out, "Docs", "copy-of-big.bin").as_deref(),
        Ok(&big[..])
    );
    assert!(export(&cli, &path, out, "Docs", "from-aegis.txt").is_err());
}
