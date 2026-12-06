# Loading the Aegis extension by hand (Chrome and Edge)

Until the extension is in a store, Chrome and Edge load it from a folder ("unpacked"). The id is fixed by the public
`key` in the manifest (step 5.6, D103): `ljjmblabdfpibdlpgpkpekhpckaceede`, the id the native host expects. The native host is the Aegis executable itself, under whatever name the file has (steps 8.0 and 8.0a: the manifests hold its real path, and renaming or moving the file is corrected by the next normal start): a browser that starts it for native messaging gets the bridge to the running app, with no window; the registration is written, and kept right, by every normal start of Aegis (or `aegis.exe --register-native-host`). The matching
private key stays outside the repository (`D:\workspace\personal\rust\resources\aegis-data`) and is not needed here.

## Build the package

```
cd extension
npm ci            # first time only
npm run package   # builds dist/chrome and dist/edge, then writes dist/package/aegis-<browser>-<version>.zip
```

`npm run package` stops if the manifest has no `key`, if the key does not give the id above, or if a private key ends up
among the files. `npm run package -- chrome` builds one browser only. Firefox is not packaged here: it needs the
signature of the user's own account (step 8.2, D108/615).

## Load it

1. Open `chrome://extensions` (Edge: `edge://extensions`) and turn on **Developer mode**.
2. **Load unpacked** and pick `extension/dist/chrome` (Edge: `extension/dist/edge`).
   To use the zip instead (another machine), unzip it into a folder of its own and pick that folder.
3. Check that the id shown is `ljjmblabdfpibdlpgpkpekhpckaceede`.
4. Pin the Aegis icon (puzzle-piece menu), then click it: the popup asks the app to approve the browser.

After a rebuild, press the reload button of the extension in `chrome://extensions`.

## The icon

`extension/icons/icon.svg` is the source (a shield with a keyhole, drawn for Aegis). `npm run icons` writes the PNGs of
16, 32, 48, 96 and 128 pixels next to it; `dist/<browser>/icons/` gets them at build time.

## "Never for this site"

The bar that offers to save or update a login has a **Never for this site** button. The sites chosen that way are listed
in the toolbar popup, each with a **Remove** button. The list holds host names only (with the port when there is one) and
lives in the extension's own IndexedDB, next to the pairing key.

## Firefox (signed package)

Firefox release accepts only signed extensions. The Firefox build is signed privately on addons.mozilla.org with the
user's own developer account, on the `unlisted` channel: the add-on is not listed or searchable on AMO (step 8.2, D132).

- Signed package: `extension/dist/signed/aegis-<version>-firefox-signed.xpi` (not in git).
- Install: drag the `.xpi` onto a Firefox window, or `about:addons` → gear menu → **Install Add-on From File…**.
- The id stays `aegis@aegis.local`, the one the native host registration expects.
- To sign again: raise `version` in the manifest (AMO refuses a version it already has), `npm run build`, then
  `web-ext sign --channel=unlisted --source-dir dist/firefox --artifacts-dir dist/signed` with the account's API key
  and secret in `WEB_EXT_API_KEY` / `WEB_EXT_API_SECRET` (never in the repository). On the development machine they
  live in `extension/.env`, ignored by git: `set -a; . ./.env; set +a` before `web-ext sign`.
