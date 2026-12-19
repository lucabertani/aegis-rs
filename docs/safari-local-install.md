# The Aegis extension in Safari

Safari takes an extension only from inside an application, signed with a certificate of Apple. Aegis uses the free
"Apple Development" certificate, which works **only on the Mac of who made it**: so the extension is not in the public disk
image, and who wants it builds Aegis on their own Mac. Everything else is as in the other browsers: the same approval with the
code, the same logins, the same rules.

## What it needs

- A Mac as in [`install-macos.md`](install-macos.md), with Rust, and Node with the packages of `extension/` (`npm ci` there).
- An "Apple Development" certificate in the login Keychain. It is free, and Xcode makes it: **Xcode > Settings > Apple
  Accounts**, add your Apple account, **Manage Certificates**, **+**, **Apple Development**.

## Build it

```
tools/package-macos.sh --safari
```

writes `dist/Aegis.app` with the extension inside. Move it to **Applications** in place of the one that is there, after
quitting Aegis (`⌘Q`). Aegis keeps its own signature ("Aegis Code Signing"); only the extension has Apple's.

**Do not give this copy to anybody.** The signature of the extension has your name or your e-mail address in it, and other Macs
refuse it anyway. `tools/dmg-macos.sh` does not make a disk image of it.

## Turn it on

1. Open Aegis once from Applications, then open Safari.
2. In Aegis go to **Settings > Authorized browsers**: next to **Extension for Safari** is its state, and the button **Open
   Safari settings**.
3. In Safari's settings, under **Extensions**, tick **Aegis**.
4. Allow the websites: Safari shows a page to the extension only where you said so. Click the Aegis icon in Safari's toolbar on
   a website and choose for how long, or allow all the websites in **Settings > Extensions > Aegis**.
5. The first time, Aegis asks to approve Safari. Check that the code is the same on both sides.
6. Turn off Safari's own offers, which otherwise come before those of Aegis: **Safari > Settings > AutoFill**, untick **User
   names and passwords**. The passwords already saved by Apple stay where they are, in the Passwords app.

"Allow unsigned extensions" is not needed. The extension stays on when Safari is closed and opened again, and after a new build.

## When something is wrong

| What you see | What to do |
|------|--------------------|
| "Safari does not know it yet" in Aegis | Aegis must be in Applications and opened once from there; then open Safari again |
| "Could not reach Aegis" in the popup | open Aegis: the extension does not start it |
| "Aegis cannot see this page" in the popup | allow the website (point 4), then reload the page |
| The extension was there and is gone | look at the certificate, below |

## Renewing the certificate

The free certificate lasts one year. To see until when:

```
security find-certificate -c "Apple Development" -p | openssl x509 -noout -enddate
```

When it is about to end, make a new one in Xcode as above, delete the old one in Keychain Access, and build again. Aegis itself
is not touched: permissions, approved browsers and the key in the Keychain stay.

## Removal

Put a copy of Aegis without the extension in Applications (`tools/package-macos.sh` without `--safari`, or the public disk
image), or move Aegis to the Trash: the extension goes with the application. The approval is taken away in **Settings >
Authorized browsers**.
