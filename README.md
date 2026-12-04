# Aegis

**[⬇ Download the latest version for Windows](https://github.com/lucabertani/aegis-rs/releases/latest/download/aegis-windows-x64.zip)** · [all releases](https://github.com/lucabertani/aegis-rs/releases)

A fast, lightweight password manager for Windows, written in Rust. It works on standard KeePass `.kdbx` databases (compatible with KeePassXC) and talks to a browser extension for Firefox, Chrome and Edge.

## Features

- Native UI (no webview), under ~16 MB of RAM with 5,000 entries open and under 2 MB in the tray
- Quick search popup from a global shortcut: type or copy username, password and TOTP
- TOTP codes, attachments, history, custom fields and icons
- Passkeys (WebAuthn) stored in the database, confirmed in the app
- Browser autofill, save and update of logins, TOTP fill
- Unlock with Windows Hello, auto-lock, clipboard clearing

## Install

1. Download the zip above and put `aegis.exe` in any folder (for example `%LOCALAPPDATA%\Programs\Aegis`). There is no installer.
2. Start it. On first start it registers itself for the browsers (current user only, no admin rights).
3. Load the browser extension: see [docs/extension-local-install.md](docs/extension-local-install.md).

To remove it: close Aegis, run `aegis.exe --uninstall`, delete the file. Your databases are never touched.
More details: [docs/install-windows.md](docs/install-windows.md).

## Build from source

```
cargo build --release -p aegis
```

The executable is `target/release/aegis.exe`. Requires Rust (edition 2024) on Windows 10/11 x64.

## License

[Apache License 2.0](LICENSE)
