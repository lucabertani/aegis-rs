#!/usr/bin/env bash
# Recreates the KeePassXC-authored reference databases (needs keepassxc-cli 2.8.x; never starts the GUI).
# usage: make-refs.sh <testdata-dir> [path-to-keepassxc-cli]
# <testdata-dir> must contain xc-seed.xml, att-small.txt, att-100k.bin; the kdbx-spike binary must be built.
set -euo pipefail
D="$(cd "$1" && pwd)"
X="${2:-/c/Program Files/KeePassXC/keepassxc-cli.exe}"
SPIKE="$(cd "$(dirname "$0")" && pwd)/target/release/kdbx-spike.exe"
P=spike-ref-pw
cd "$D"

# 1. xc-ref-v40: KDBX 4.0, AES-KDF, authored by KeePassXC (import of xc-seed.xml: TOTP, tags, custom fields,
#    protected custom field, expiry, history, custom icon, custom data, autotype, nested groups, DeletedObjects).
printf "$P\n$P\n" | "$X" import -q -p -t 200 xc-seed.xml xc-ref-v40.kdbx
# 2. xc-ref-aes: same content (+ CLI edits below)
printf "$P\n$P\n" | "$X" import -q -p -t 200 xc-seed.xml xc-ref-aes.kdbx
# 3. xc-ref-argon2: empty Argon2id shell made by the crate, then KeePassXC merges xc-ref-v40 content into it
#    (keepassxc-cli cannot choose Argon2 itself) and rewrites the whole file.
"$SPIKE" empty xc-ref-argon2.kdbx $P
printf "$P\n$P\n" | "$X" merge -q -s xc-ref-argon2.kdbx xc-ref-v40.kdbx
# 4. CLI edits on both: nested group, new entry, two edits (=> history), attachments, delete (=> recycle bin)
for f in xc-ref-aes.kdbx xc-ref-argon2.kdbx; do
  echo $P | "$X" mkdir -q $f "Work"; echo $P | "$X" mkdir -q $f "Work/Projects"
  printf "$P\nxc-pw-1\n" | "$X" add -q -p -u xcuser --url https://xc.example.com --notes "added by keepassxc-cli" $f "Work/Projects/CLI entry"
  printf "$P\nxc-pw-2\n" | "$X" edit -q -p -u xcuser2 $f "Work/Projects/CLI entry"
  sleep 1.2
  printf "$P\nxc-pw-3\n" | "$X" edit -q -p --notes "second edit" -t "CLI entry v3" $f "Work/Projects/CLI entry"
  echo $P | "$X" attachment-import -q $f "Work/Projects/CLI entry v3" small.txt att-small.txt
  echo $P | "$X" attachment-import -q $f "Work/Projects/CLI entry v3" random100k.bin att-100k.bin
  printf "$P\nxc-pw-del\n" | "$X" add -q -p $f "Work/To be deleted"
  echo $P | "$X" rm -q $f "Work/To be deleted"
done
# 5. xc-ref-keyfile: password + KeePassXC-generated key file (db-create default is KDBX 3.1 + AES-KDF)
printf "spike-ref-kf\nspike-ref-kf\n" | "$X" db-create -q -p --set-key-file spike.keyx -t 200 xc-ref-keyfile.kdbx
