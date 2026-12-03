# Installing Aegis on Windows

Aegis is one portable file, `aegis.exe`: no installer, no second program, no administrator rights (step 8.1, D29, D115).
It sets up by itself what it needs. This page says what, where, and how to take it away again.

## Get the file

```
powershell -File tools\package-windows.ps1
```

builds the release and writes `dist\aegis-<version>-windows-x64\` (`aegis.exe` and a short `README.txt`), the zip of that
folder and the SHA-256 of the exe. `-SkipBuild` packs the `target\release\aegis.exe` that is already there. The script stops if the exe
has no version information that matches `Cargo.toml`.

The exe carries its own icon (the shield of the tray) and version information (product name, version, description),
which Explorer, the task manager and the "Startup apps" page of Windows show.

## First start

Copy `aegis.exe` anywhere you can write (for example `%LOCALAPPDATA%\Programs\Aegis`) and start it. One Aegis runs per
Windows session: starting it again brings the first window forward.

On the first start (and on every later normal start, in the background and without a word) Aegis checks and, where it is
missing or wrong, writes the following. All of it is under the current user (`HKEY_CURRENT_USER`), so nothing needs
administrator rights.

| What | Where |
|------|-------|
| Native messaging manifests (Firefox; Chrome and Edge share one) | `%APPDATA%\Aegis\native-messaging\com.aegis.nm.firefox.json` and `com.aegis.nm.chrome.json`; each holds the real path of `aegis.exe` as it was started |
| Firefox registration | `HKCU\Software\Mozilla\NativeMessagingHosts\com.aegis.nm` (default value: path of the manifest) |
| Chrome registration | `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.aegis.nm` |
| Edge registration | `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.aegis.nm` |
| Settings, key custody file, list of approved browsers | `%APPDATA%\Aegis\settings.conf`, `key-custody.bin`, `browsers.bin` (created when the app needs them) |

Moving or renaming `aegis.exe` is fine: start it once from the new place and the manifests follow. A launch with
`--data-dir <folder>` is a trial instance: it never writes the browsers' keys (it keeps its own settings in that folder).

The browsers start `aegis.exe` itself (a bridge mode with no window) when the extension talks to the app; there is no other program.

## Start with Windows

It is a setting in the app (**Settings, Start with Windows**), off at first. When on, Aegis writes the value `Aegis` (the
quoted path of the exe) under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`; when off, it deletes that value.

## The extension

Chrome and Edge load the extension from a folder until it is in a store: see
[`extension-local-install.md`](extension-local-install.md). Firefox needs the signed package (step 8.2). The first click on
the extension asks the app to approve the browser.

## Removal

1. Close Aegis (a running Aegis writes the registrations again at its next start, not while it runs).
2. `aegis.exe --uninstall`

It removes the three browser registrations, the manifest files (and their folder when it is empty) and the `Aegis` value of
the `Run` key, then shows a message (English or Italian, by the language of Windows) with what it did and where the data
folder is. Running it again, or when nothing is registered, is not an error. The exit code is 0 when everything was done and 1
when something could not be removed (the message says what). From a script, `--quiet` leaves the message box out; the same
text goes to the standard error.

Left on purpose, never deleted by `--uninstall`:

- your databases (`.kdbx`), wherever they are;
- the folder `%APPDATA%\Aegis`: the settings, `browsers.bin` (the browsers you approved) and `key-custody.bin`.

The key custody file holds the keys of the databases for which "unlock without the master password" was chosen, protected by
Windows for your user. Leaving it is harmless to anyone but you, but if you want no trace, delete the folder by hand after the
removal (question 790). Then delete `aegis.exe`.

## Trying it without touching the real registry

```
aegis.exe --register-native-host --data-dir C:\Temp\aegis-trial --native-host-root Software\AegisTrial
aegis.exe --uninstall --data-dir C:\Temp\aegis-trial --native-host-root Software\AegisTrial --quiet
```

`--native-host-root` is a registry key under `HKEY_CURRENT_USER` that stands in for `Software` (the `Run` entry of
`--uninstall` goes under it too); with `--data-dir` it is required, so a trial never reaches the browsers' real keys.
