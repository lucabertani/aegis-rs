//! Lists the passkeys a database file holds for a site: the end-to-end check
//! (`extension/browser-check/e2e-app.mjs`, step 7.8) uses it to see what the app really wrote.
//!
//! `cargo run --release -p aegis-app --example passkey_count -- <database> <password> <rp-id>`
//!
//! Prints one line per passkey, `<user name> <credential id, base64url>`, in database order. Reads
//! a COPY of the file (the app may have it open): never a real database.

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use aegis_core::passkey::base64url_encode;
    use aegis_core::vault::{Credentials, VaultFile};

    let mut args = std::env::args().skip(1);
    let (Some(database), Some(password), Some(site)) = (args.next(), args.next(), args.next())
    else {
        return Err("usage: passkey_count <database> <password> <rp-id>".into());
    };
    let copy =
        std::env::temp_dir().join(format!("aegis-passkey-count-{}.kdbx", std::process::id()));
    std::fs::copy(&database, &copy)?;
    let opened = VaultFile::open(&copy, Credentials::new().with_password(password.as_str()));
    let _ = std::fs::remove_file(&copy);
    let file = opened?;
    let vault = file.vault();
    for id in vault.passkey_entries(&site) {
        let Some(info) = vault.entry(id).and_then(|entry| entry.passkey().ok()) else {
            continue;
        };
        let credential = info
            .credential_id_bytes()
            .map(|bytes| base64url_encode(&bytes));
        println!("{} {}", info.username, credential.unwrap_or_default());
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("this example needs Windows");
}
