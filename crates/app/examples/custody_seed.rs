//! Prepares a settings folder whose next `aegis --data-dir <folder>` starts with the database
//! already unlocked (key custody, D74), without typing the master password into the GUI. For
//! memory measurements (step 4.8) on copies of the databases in `testdata/`: never on a real
//! database.
//!
//! `cargo run --release -p aegis-app --example custody_seed -- <folder> <database> <password>`
//!
//! Writes `settings.conf` (the database remembered, key custody and the tray on) and
//! `key-custody.bin` (the file key of the database, protected by DPAPI for the current user, in
//! the format of the `custody` module: magic, version 1, flags, path, blob).

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::PathBuf;

    use aegis_app::{KEY_CUSTODY_FILE_NAME, SETTINGS_FILE_NAME};
    use aegis_core::vault::{Credentials, VaultFile};
    use aegis_platform::{KeyProtector, WindowsKeyProtector};

    let mut args = std::env::args().skip(1);
    let (Some(folder), Some(database), Some(password)) = (args.next(), args.next(), args.next())
    else {
        return Err("usage: custody_seed <folder> <database> <password>".into());
    };
    let folder = PathBuf::from(folder);
    let database = std::path::absolute(&database)?;
    let path = database.to_str().ok_or("the database path is not UTF-8")?;

    let file = VaultFile::open(&database, Credentials::new().with_password(&password))?;
    let key = file.file_key().ok_or("the database has no file key")?;
    let blob = WindowsKeyProtector::new().protect(key.expose_bytes())?;

    let mut custody = Vec::new();
    custody.extend_from_slice(b"AEGIS-KC");
    custody.extend_from_slice(&1u16.to_le_bytes());
    custody.push(0b01); // a password, no key file
    custody.extend_from_slice(&u32::try_from(path.len())?.to_le_bytes());
    custody.extend_from_slice(path.as_bytes());
    custody.extend_from_slice(&u32::try_from(blob.len())?.to_le_bytes());
    custody.extend_from_slice(&blob);

    let quoted = path.replace('\\', "\\\\").replace('"', "\\\"");
    let settings = format!(
        "format_version = 1\nminimize_to_tray = true\nkey_custody = true\nlanguage = it\nlast_database = \"{quoted}\"\n"
    );
    std::fs::create_dir_all(&folder)?;
    std::fs::write(folder.join(SETTINGS_FILE_NAME), settings)?;
    std::fs::write(folder.join(KEY_CUSTODY_FILE_NAME), custody)?;
    println!("ready: {}", folder.display());
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("custody_seed: Windows only");
}
