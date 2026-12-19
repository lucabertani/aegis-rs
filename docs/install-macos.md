# Installing Aegis on macOS

Aegis is one program, `Aegis.app`: no installer and no administrator rights. It needs a Mac with Apple silicon and
macOS 27.3 or later. This page says how to open it the first time, what it sets up, and how to take it away again.

## Get the program

Open `aegis-macos-arm64.dmg` and drag **Aegis** onto **Applications**.

To build the same image from source (`--ad-hoc` on both scripts signs without the certificate, for a trial):

```
tools/package-macos.sh
tools/dmg-macos.sh
```

The first writes `dist/Aegis.app`, the second `dist/aegis-macos-arm64.dmg` and its SHA-256.

## First opening

Aegis is signed with its own certificate and is not notarized by Apple, so macOS blocks the first opening of a copy that was
downloaded:

1. Open Aegis from Applications. macOS says that it cannot check it: close that message without moving Aegis to the Trash.
2. Open **System Settings > Privacy & Security**, go down to the message about Aegis and choose **Open Anyway**.
3. Confirm with Touch ID or the password of the Mac.

It is asked once for each downloaded version. Keep Aegis in Applications: opened from the disk image or from Downloads, macOS may run
it from a temporary copy, and Aegis then says so and does not register itself for the browsers.

## Where it is

Aegis has an icon in the menu bar for as long as it runs. It is in the Dock only while its window is open: the yellow button
and `⌘M` put the window away, and only the icon in the menu bar is left. `⌘Q` quits.

## What it asks for

| What | When | Where to change it |
|------|------|--------------------|
| Permission to type into other programs | the first time you type a value from the quick search | **System Settings > Privacy & Security > System & App Protection Override**: press **+** and choose Aegis. The dialog of Aegis has a button that opens the page |
| Access to its own key in the Keychain | after an update, if "Start already unlocked" is on or a browser was approved | answer **Always Allow** |
| Opening at login | only if you turn on **Settings, Open at login** | the same setting, or **System Settings > General > Login Items & Extensions** |

The permission to type is a broad one. Without it everything else works, copying included.

## What it sets up

On the first start (and on every later normal start, without a word) Aegis checks and, where it is missing or wrong, writes the
following. All of it is in your own Library folder.

| What | Where |
|------|-------|
| Native messaging manifests | `~/Library/Application Support/Mozilla/NativeMessagingHosts/com.aegis.nm.json` for Firefox, `.../Google/Chrome/NativeMessagingHosts/` for Chrome, `.../Microsoft Edge/NativeMessagingHosts/` for Edge |
| Settings, key custody file, list of approved browsers | `settings.conf`, `key-custody.bin` and `browsers.bin` in `~/Library/Application Support/Aegis` (created when the app needs them) |
| The key that protects the last two | an item of your login Keychain |

Moving Aegis is fine: start it once from the new place and the manifests follow. A launch with `--data-dir <folder>` is a
trial instance: it never writes the manifests, and keeps its settings in that folder.

## The extension

See [`extension-local-install.md`](extension-local-install.md). The first click on the extension asks the app to approve the
browser. The extension for Safari is not in this version, because Safari takes it only with a certificate that works on one
Mac: see [`safari-local-install.md`](safari-local-install.md) to build it for yourself, or use the quick search.

## Removal

1. Quit Aegis (`⌘Q`).
2. In Terminal:

```
/Applications/Aegis.app/Contents/MacOS/aegis --uninstall
```

3. Move Aegis to the Trash, and take it off the list of the permission to type if you had added it.

`--uninstall` removes the manifests of the three browsers, the opening at login and the key in the Keychain, then shows a
message (English or Italian, by the language of macOS) with what it did. The exit code is 0 when everything was done and 1
when something could not be removed. `--quiet` leaves the message box out.

Left on purpose, never deleted by `--uninstall`:

- your databases (`.kdbx`), wherever they are;
- the folder `~/Library/Application Support/Aegis`. Without the key in the Keychain its `key-custody.bin` and `browsers.bin`
  cannot be read any more: delete the folder by hand if you want no trace.
