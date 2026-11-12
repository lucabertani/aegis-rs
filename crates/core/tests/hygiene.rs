//! Secret hygiene of `aegis_core::vault`, adapted from `vendor/keepass/tests/hygiene.rs`.
//!
//! Builds a database protected by a password **and** a key file, opens it through the public
//! API with credentials built at run time, reads the entry password through the secret
//! accessor, saves it to disk through `VaultFile` (atomic save with verification, which
//! decrypts the new file a second time), then drops/locks everything and scans this process's committed, private,
//! read-write memory (heap and stacks, not the executable image) for copies of the master
//! password, the entry password and the key-file content.
//!
//! Step 1.4 paths: replacing an entry password (the old one moves to the history), clearing the
//! history, deleting one history version, restoring a version, and deleting an entry for good
//! (recycle bin first, then from the bin): each old password must be gone from memory as soon as
//! the vault lets go of it, while the vault is still alive, and nothing may remain after `lock()`.
//!
//! Step 1.3 paths: changing the master key of an open vault (the old password and key file must
//! be gone right after the change, the new ones after the save and `lock()`), and creating a
//! new database on disk with `VaultFile::create` (gone after `lock()`).
//!
//! The needles are string literals: their only copies outside the image are the ones the code
//! under test (or this test) makes. The search patterns are stored shifted by +1 so that they
//! never match themselves. Secrets are materialized at run time through `black_box`, as an
//! application gets them from its UI.
//!
//! Must be the only test of this binary (nothing else may allocate while scanning). Windows
//! only. `cargo test -p aegis-core --test hygiene -- --nocapture` prints the table;
//! add `--release` for the optimized build.
//!
//! Known, accepted residue that this test does not look for (see `vendor/keepass/VENDORED.md`):
//! unprotected values (titles, user names, ...) and Argon2's internal blocks.

#![cfg(windows)]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::{ffi::c_void, hint::black_box};

use aegis_core::vault::{
    Argon2Params, CreateOptions, Credentials, CryptoSettings, EntryFields, Kdf, KeyFile,
    SaveOptions, Vault, VaultFile,
};
use keepass::{
    config::{DatabaseConfig, KdfConfig},
    db::fields,
};
use zeroize::Zeroizing;

const ENTRY_PW: &str = "Qx8$wVrT-needle-ENTRYPW-6604";
const MASTER_PW: &str = "Qx8$wVrT-needle-MASTERPW-2297";
/// A "bare" key file (neither XML, 32 bytes nor 64 hex characters): KeePass hashes its content.
const KEY_FILE: &[u8] = b"Qx8$wVrT-needle-KEYFILE-9153-padding-padding-padding";
/// The master password and key file set by the change of credentials (step 1.3).
const NEW_MASTER_PW: &str = "Qx8$wVrT-needle-NEWMASTER-4471";
const NEW_KEY_FILE: &[u8] = b"Qx8$wVrT-needle-NEWKEYFILE-8830-padding-padding-padding";
/// Entry passwords set by the editing operations (step 1.4).
const SECOND_PW: &str = "Qx8$wVrT-needle-SECONDPW-3318";
const THIRD_PW: &str = "Qx8$wVrT-needle-THIRDPW-5920";

#[repr(C)]
#[allow(non_snake_case)]
struct MemoryBasicInformation {
    BaseAddress: *mut c_void,
    AllocationBase: *mut c_void,
    AllocationProtect: u32,
    PartitionId: u16,
    RegionSize: usize,
    State: u32,
    Protect: u32,
    Type: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualQuery(
        address: *const c_void,
        buffer: *mut MemoryBasicInformation,
        length: usize,
    ) -> usize;
}

const MEM_COMMIT: u32 = 0x1000;
const MEM_PRIVATE: u32 = 0x20000;
const PAGE_READWRITE: u32 = 0x04;

fn shifted(s: &[u8]) -> Vec<u8> {
    s.iter().map(|b| b.wrapping_add(1)).collect()
}

/// Number of non-overlapping occurrences of the (shifted) pattern in `bytes`.
fn count_in(bytes: &[u8], pattern: &[u8]) -> usize {
    let first = pattern[0].wrapping_sub(1);
    let n = pattern.len();
    let mut total = 0;
    let mut i = 0;
    while i + n <= bytes.len() {
        if bytes[i] == first && (1..n).all(|k| bytes[i + k].wrapping_add(1) == pattern[k]) {
            total += 1;
            i += n;
        } else {
            i += 1;
        }
    }
    total
}

/// Number of non-overlapping occurrences of the (shifted) pattern in private RW memory.
fn count(pattern: &[u8]) -> usize {
    let first = pattern[0].wrapping_sub(1);
    let n = pattern.len();
    let mut total = 0;
    let mut address = 0usize;
    loop {
        // SAFETY: VirtualQuery only writes the struct it is given; a zeroed
        // MEMORY_BASIC_INFORMATION is a valid value.
        let mut mbi: MemoryBasicInformation = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<MemoryBasicInformation>();
        // SAFETY: plain query of this process's address space.
        if unsafe { VirtualQuery(address as *const c_void, &mut mbi, size) } == 0 {
            break;
        }
        let base = mbi.BaseAddress as usize;
        let region = mbi.RegionSize;
        if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect == PAGE_READWRITE {
            // SAFETY: the region is committed and readable (PAGE_READWRITE, no guard flag), and
            // nothing else runs while this test scans.
            let bytes = unsafe { std::slice::from_raw_parts(base as *const u8, region) };
            let mut i = 0;
            while i + n <= bytes.len() {
                if bytes[i] == first && (1..n).all(|k| bytes[i + k].wrapping_add(1) == pattern[k]) {
                    total += 1;
                    i += n;
                } else {
                    i += 1;
                }
            }
        }
        address = base + region;
        if address == 0 {
            break;
        }
    }
    total
}

struct Needles {
    entry_pw: Vec<u8>,
    master_pw: Vec<u8>,
    key_file: Vec<u8>,
    new_master_pw: Vec<u8>,
    new_key_file: Vec<u8>,
    second_pw: Vec<u8>,
    third_pw: Vec<u8>,
}

/// Columns: entry password, master password, key file, new master password, new key file,
/// second entry password, third entry password.
type Counts = [usize; 7];

impl Needles {
    fn new() -> Self {
        // distinctive tails of the secrets (the shared prefix is common to all three)
        Needles {
            second_pw: shifted(b"SECONDPW-3318"),
            third_pw: shifted(b"THIRDPW-5920"),
            entry_pw: shifted(b"ENTRYPW-6604"),
            master_pw: shifted(b"MASTERPW-2297"),
            key_file: shifted(b"KEYFILE-9153-padding-padding-padding"),
            new_master_pw: shifted(b"NEWMASTER-4471"),
            new_key_file: shifted(b"NEWKEYFILE-8830-padding-padding-padding"),
        }
    }

    fn counts_in(&self, bytes: &[u8]) -> Counts {
        [
            count_in(bytes, &self.entry_pw),
            count_in(bytes, &self.master_pw),
            count_in(bytes, &self.key_file),
            count_in(bytes, &self.new_master_pw),
            count_in(bytes, &self.new_key_file),
            count_in(bytes, &self.second_pw),
            count_in(bytes, &self.third_pw),
        ]
    }

    fn counts(&self) -> Counts {
        [
            count(&self.entry_pw),
            count(&self.master_pw),
            count(&self.key_file),
            count(&self.new_master_pw),
            count(&self.new_key_file),
            count(&self.second_pw),
            count(&self.third_pw),
        ]
    }
}

/// The credentials as the application would build them: from runtime buffers that are wiped
/// right after.
fn credentials() -> Credentials {
    let password = Zeroizing::new(black_box(MASTER_PW).to_string());
    let key_file = Zeroizing::new(black_box(KEY_FILE).to_vec());
    Credentials::new()
        .with_password(&password)
        .with_key_file(&key_file)
}

/// The test database, written by the vendored backend (AES-KDF with few rounds, so the KDF
/// leaves no large internal buffers behind and the test stays fast).
fn database_file() -> Vec<u8> {
    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1_000 };
    let mut db = keepass::Database::with_config(config);
    db.root_mut().add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "needle");
        e.set_protected(fields::PASSWORD, black_box(ENTRY_PW).to_string());
    });
    let password = Zeroizing::new(black_box(MASTER_PW).to_string());
    let key_file = Zeroizing::new(black_box(KEY_FILE).to_vec());
    let key = keepass::DatabaseKey::new()
        .with_password(&password)
        .with_keyfile(&mut key_file.as_slice())
        .unwrap();
    let mut file = Vec::new();
    db.save(&mut file, key).unwrap();
    file
}

/// Writes the test database under `dir` for the edit-and-save stage.
fn path_for_edit(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("edited.kdbx");
    std::fs::write(&path, database_file()).unwrap();
    path
}

#[test]
fn no_secret_left_in_memory_after_lock() {
    let needles = Needles::new();
    let mut rows: Vec<(&str, Counts)> = Vec::new();
    let mut report = |stage: &'static str| rows.push((stage, needles.counts()));

    report("start");
    let file = database_file();
    report("test database written (backend db dropped)");

    let vault = Vault::open(&file, credentials()).unwrap();
    report("after open (vault alive, holds credentials)");
    let listed = vault
        .entries()
        .map(|e| e.title().len() + e.custom_fields().count())
        .sum::<usize>();
    assert!(listed > 0);
    report("after listing entries (vault alive)");
    let secret = vault.entries().next().unwrap().password().unwrap();
    assert_eq!(secret.as_str(), ENTRY_PW);
    report("password read (secret + vault alive)");
    drop(secret);
    report("after drop(secret)");
    vault.lock();
    report("after lock()");

    // a second cycle through the drop path rather than lock()
    let vault = Vault::open(&file, credentials()).unwrap();
    let secret = vault.entries().next().unwrap().password().unwrap();
    assert_eq!(secret.as_str(), ENTRY_PW);
    drop(vault);
    drop(secret);
    report("second open, drop(vault) then drop(secret)");

    // a failed open (wrong key file) must not leave the credentials behind either
    let wrong = Credentials::new()
        .with_password(&Zeroizing::new(black_box(MASTER_PW).to_string()))
        .with_key_file(b"wrong key file");
    assert!(Vault::open(&file, wrong).is_err());
    report("after failed open (wrong key file)");
    drop(file);
    report("after drop(file buffer)");

    // open from disk, save to disk (temporary file, read back, decrypted again to verify,
    // renamed over the target), then lock
    let dir = std::env::temp_dir().join(format!("aegis-core-hygiene-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hygiene.kdbx");
    std::fs::write(&path, database_file()).unwrap();
    report("database file written to disk");
    let mut vault_file = VaultFile::open(&path, credentials()).unwrap();
    report("VaultFile::open (vault alive)");
    let options = SaveOptions::default();
    assert!(options.verify, "verification is on by default");
    vault_file.save(options).unwrap();
    report("after save with verification (vault alive)");
    // the saved file (byte for byte the temporary file, which the save compared) is ciphertext
    let on_disk = std::fs::read(&path).unwrap();
    let in_file = needles.counts_in(&on_disk);
    drop(on_disk);
    vault_file.lock();
    report("after save, then lock()");
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["hygiene.kdbx"], "no temporary file left");
    report("after removing the file");

    // step 1.3: change the master key of an open vault, then save and lock
    std::fs::write(&path, database_file()).unwrap();
    let mut vault_file = VaultFile::open(&path, credentials()).unwrap();
    report("1.3: VaultFile::open with the old key (vault alive)");
    let new_password = Zeroizing::new(black_box(NEW_MASTER_PW).to_string());
    vault_file.vault_mut().set_password(&new_password);
    drop(new_password);
    let new_key = KeyFile::from_bytes(&Zeroizing::new(black_box(NEW_KEY_FILE).to_vec()));
    vault_file.vault_mut().set_key_file(new_key);
    report("1.3: after changing password and key file (vault alive)");
    vault_file.save(SaveOptions::default()).unwrap();
    report("1.3: after saving with the new key (vault alive)");
    let on_disk = std::fs::read(&path).unwrap();
    let in_rekeyed_file = needles.counts_in(&on_disk);
    drop(on_disk);
    vault_file.lock();
    report("1.3: after the change, save, lock()");
    // the file opens with the new key only
    let new_credentials = || {
        Credentials::new()
            .with_password(&Zeroizing::new(black_box(NEW_MASTER_PW).to_string()))
            .with_key_file(&Zeroizing::new(black_box(NEW_KEY_FILE).to_vec()))
    };
    assert!(Vault::open_path(&path, credentials()).is_err());
    let reopened = Vault::open_path(&path, new_credentials()).unwrap();
    let secret = reopened.entries().next().unwrap().password().unwrap();
    assert_eq!(secret.as_str(), ENTRY_PW);
    drop(secret);
    // removing the password alone also wipes it at once
    let mut reopened = reopened;
    reopened.remove_password().unwrap();
    report("1.3: reopened with the new key, password removed (vault alive)");
    reopened.lock();
    report("1.3: after reopening with the new key, lock()");
    std::fs::remove_file(&path).unwrap();

    // step 1.3: create a new database on disk, then lock
    let light = CryptoSettings {
        kdf: Kdf::Argon2id(Argon2Params {
            iterations: 1,
            memory_bytes: 1024 * 1024,
            parallelism: 1,
            version: Argon2Params::VERSION_13,
        }),
        ..CryptoSettings::default()
    };
    let created = VaultFile::create(
        &path,
        "hygiene",
        new_credentials(),
        &light,
        &CreateOptions::default(),
    )
    .unwrap();
    report("1.3: VaultFile::create (vault alive)");
    created.lock();
    report("1.3: after VaultFile::create, lock()");

    // step 1.4: editing. The vault keeps old passwords only in the history of an entry; every
    // path that lets go of one must wipe it (the values are protected `SecretBox`es).
    let set_password = |vault: &mut Vault, id, text: &str| {
        let text = Zeroizing::new(black_box(text).to_string());
        vault
            .update_entry(id, &EntryFields::new().password(&text))
            .unwrap();
    };
    let mut vault = Vault::open(&database_file(), credentials()).unwrap();
    let entry = vault.entries().next().unwrap().id();
    report("1.4: opened (vault alive)");
    set_password(&mut vault, entry, SECOND_PW);
    assert_eq!(vault.entry(entry).unwrap().history_count(), 1);
    report("1.4: password replaced, old one in the history (vault alive)");
    vault.clear_history(entry).unwrap();
    report("1.4: history cleared (vault alive)");
    set_password(&mut vault, entry, THIRD_PW);
    report("1.4: password replaced again, second one in the history (vault alive)");
    vault.delete_history_version(entry, 0).unwrap();
    report("1.4: one history version deleted (vault alive)");
    // restore: the version (second password) is copied over the current one (third password),
    // which goes to the history; clearing that frees the third password
    set_password(&mut vault, entry, SECOND_PW);
    vault.restore_history_version(entry, 0).unwrap();
    report("1.4: version restored (vault alive)");
    vault.clear_history(entry).unwrap();
    report("1.4: history cleared after the restore (vault alive)");
    // an entry with a history, deleted for good: into the bin first (everything stays), then out
    set_password(&mut vault, entry, SECOND_PW); // the third one goes to the history
    vault.delete_entry(entry).unwrap();
    report("1.4: entry in the recycle bin (vault alive)");
    vault.delete_entry(entry).unwrap();
    assert!(vault.entry(entry).is_none());
    report("1.4: entry deleted for good (vault alive)");
    let root = vault.root().id();
    let other = vault
        .create_entry(
            root,
            &EntryFields::new().title("limited").password(ENTRY_PW),
        )
        .unwrap();
    set_password(&mut vault, other, SECOND_PW);
    report("1.4: second entry, old password in its history (vault alive)");
    vault.lock();
    report("1.4: after lock()");

    // a save of an edited vault leaves nothing behind either
    let mut vault_file = VaultFile::open(&path_for_edit(&dir), credentials()).unwrap();
    let entry = vault_file.vault().entries().next().unwrap().id();
    set_password(vault_file.vault_mut(), entry, SECOND_PW);
    vault_file.save(SaveOptions::default()).unwrap();
    report("1.4: edited and saved through VaultFile (vault alive)");
    vault_file.lock();
    report("1.4: after the edited save, lock()");

    std::fs::remove_dir_all(&dir).unwrap();
    report("1.3: after removing the files");

    println!(
        "| stage | entry password | master password | key file | new master password | new key file | second password | third password |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    for (stage, c) in &rows {
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            stage, c[0], c[1], c[2], c[3], c[4], c[5], c[6]
        );
    }
    for (label, c) in [
        ("(in the saved file's bytes)", in_file),
        ("(in the re-keyed file's bytes)", in_rekeyed_file),
    ] {
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            label, c[0], c[1], c[2], c[3], c[4], c[5], c[6]
        );
    }
    assert_eq!(in_file, [0; 7], "the saved file holds no plaintext secret");
    assert_eq!(
        in_rekeyed_file, [0; 7],
        "the re-keyed file holds no plaintext secret"
    );

    let at = |stage: &str| rows.iter().find(|(s, _)| *s == stage).unwrap().1;
    // sanity: the scan does find live secrets
    assert!(
        at("password read (secret + vault alive)")[0] >= 1,
        "scan finds the live entry password"
    );
    assert!(
        at("after open (vault alive, holds credentials)")[1] >= 1,
        "scan finds the held master password"
    );
    assert!(
        at("after open (vault alive, holds credentials)")[2] >= 1,
        "scan finds the held key file"
    );
    assert!(
        at("after save with verification (vault alive)")[1] >= 1,
        "scan finds the credentials held across the save"
    );
    // sanity for the 1.3 stages: the new key is found while it is held
    let changed = at("1.3: after changing password and key file (vault alive)");
    assert!(
        changed[3] >= 1 && changed[4] >= 1,
        "scan finds the new key held by the vault"
    );
    assert!(
        at("1.3: VaultFile::create (vault alive)")[3] >= 1,
        "scan finds the key of the created database"
    );
    // the old key is gone as soon as it is replaced, the new one after lock()
    assert_eq!(
        [changed[1], changed[2]],
        [0, 0],
        "old master password / key file left after the change"
    );
    assert_eq!(
        at("1.3: after saving with the new key (vault alive)")[1..3],
        [0, 0],
        "old key reappeared during the save"
    );
    assert_eq!(
        at("1.3: reopened with the new key, password removed (vault alive)")[3],
        0,
        "removed password left in memory"
    );
    for stage in [
        "1.3: after the change, save, lock()",
        "1.3: after reopening with the new key, lock()",
        "1.3: after VaultFile::create, lock()",
        "1.3: after removing the files",
        "1.4: after lock()",
        "1.4: after the edited save, lock()",
    ] {
        assert_eq!(at(stage), [0; 7], "secrets left in memory: {stage}");
    }
    // step 1.4. Sanity: the scan finds what the vault holds (the old password sits in the
    // history), and a password is gone as soon as the vault lets go of it.
    let replaced = at("1.4: password replaced, old one in the history (vault alive)");
    assert!(
        replaced[0] >= 1,
        "scan finds the old password in the history"
    );
    assert!(replaced[5] >= 1, "scan finds the new password");
    let cleared = at("1.4: history cleared (vault alive)");
    assert_eq!(cleared[0], 0, "cleared history left the old password");
    assert!(cleared[5] >= 1, "the current password is still held");
    let again = at("1.4: password replaced again, second one in the history (vault alive)");
    assert!(again[5] >= 1 && again[6] >= 1);
    let deleted_version = at("1.4: one history version deleted (vault alive)");
    assert_eq!(deleted_version[5], 0, "deleted version left its password");
    assert!(deleted_version[6] >= 1);
    let restored = at("1.4: version restored (vault alive)");
    assert!(
        restored[5] >= 1 && restored[6] >= 2,
        "restore keeps the replaced password in the history, and the restored one twice"
    );
    let cleared_again = at("1.4: history cleared after the restore (vault alive)");
    // the restored content (third password) is the current one; the password it replaced
    // (second) was in the history and is gone with it
    assert_eq!(
        cleared_again[5], 0,
        "history cleared after a restore left a password"
    );
    assert!(
        cleared_again[6] >= 1,
        "the restored password is the current one"
    );
    let in_bin = at("1.4: entry in the recycle bin (vault alive)");
    assert!(
        in_bin[5] >= 1 && in_bin[6] >= 1,
        "a recycled entry is kept with its history"
    );
    let for_good = at("1.4: entry deleted for good (vault alive)");
    assert_eq!(
        [for_good[0], for_good[5], for_good[6]],
        [0, 0, 0],
        "a deleted entry left passwords in memory"
    );
    assert!(
        at("1.4: second entry, old password in its history (vault alive)")[0] >= 1,
        "scan finds the second entry history"
    );
    for stage in [
        "after lock()",
        "second open, drop(vault) then drop(secret)",
        "after failed open (wrong key file)",
        "after drop(file buffer)",
        "after save, then lock()",
        "after removing the file",
    ] {
        assert_eq!(at(stage), [0; 7], "secrets left in memory: {stage}");
    }
}
