//! Prepares a settings folder whose next `aegis --data-dir <folder>` starts with the database
//! already unlocked (key custody, D74), without typing the master password into the GUI. For
//! memory measurements (step 4.8) on copies of the databases in `testdata/`: never on a real
//! database.
//!
//! `cargo run --release -p aegis-app --example custody_seed -- <folder> <database> <password> [--add-login <url> <username> <login-password>] [--browser-groups]`
//!
//! With `--add-login` an entry for that URL is added to the database (a copy, see above) before
//! the key is taken, so the browser checks (`extension/browser-check/e2e-app.mjs`, step 7.7) have a
//! login that matches their local test page. With `--browser-groups` (step 6.20) the groups
//! `E2E Default` and `E2E Chosen` are added under the root, and the first one becomes the group for
//! the entries saved from the browser.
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

    use aegis_core::vault::{EntryFields, SaveOptions};

    let mut args = std::env::args().skip(1);
    let (Some(folder), Some(database), Some(password)) = (args.next(), args.next(), args.next())
    else {
        return Err("usage: custody_seed <folder> <database> <password> [--add-login <url> <username> <login-password>] [--browser-groups]".into());
    };
    let mut login = None;
    let mut groups = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--add-login" => match (args.next(), args.next(), args.next()) {
                (Some(url), Some(user), Some(secret)) => login = Some((url, user, secret)),
                _ => return Err("--add-login needs <url> <username> <login-password>".into()),
            },
            "--browser-groups" => groups = true,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let folder = PathBuf::from(folder);
    let database = std::path::absolute(&database)?;
    let path = database.to_str().ok_or("the database path is not UTF-8")?;

    if let Some((url, user, secret)) = login {
        let mut file = VaultFile::open(&database, Credentials::new().with_password(&password))?;
        let root = file.vault().root().id();
        file.vault_mut().create_entry(
            root,
            &EntryFields::new()
                .title("Aegis e2e local")
                .username(&user)
                .password(&secret)
                .url(&url),
        )?;
        file.save(SaveOptions::default())?;
    }
    if groups {
        let mut file = VaultFile::open(&database, Credentials::new().with_password(&password))?;
        let root = file.vault().root().id();
        let default = file.vault_mut().create_group(root, "E2E Default")?;
        file.vault_mut().create_group(root, "E2E Chosen")?;
        file.vault_mut()
            .set_custom_data(aegis_app::BROWSER_GROUP_KEY, Some(&default.to_string()))?;
        file.save(SaveOptions::default())?;
    }
    // opened after the save: a save may change the file key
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
