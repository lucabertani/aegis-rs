#!/usr/bin/env bash
# Runs every probe against ../../testdata and writes text results to results/. Needs keepassxc-cli only for the
# optional verification step at the end (skipped if absent). Reads only files in ../../testdata.
set -uo pipefail
cd "$(dirname "$0")"
cargo build --release || exit 1
B=./target/release/kdbx-spike.exe
T=../../testdata
R=results; O=target/rt-out
mkdir -p $R $O
PW=spike-test-pw-1

$B api $T/spike.keyx > $R/api.txt 2>&1
$B hygiene > $R/hygiene.txt 2>&1

: > $R/measure-open.txt
for f in small-argon2id small-aes medium-argon2id medium-aes large-argon2id large-aes; do
  { echo "##### $f"; $B measure $T/$f.kdbx $PW - open; echo; } >> $R/measure-open.txt 2>&1
done
{ echo "##### small-keyfile"; $B measure $T/small-keyfile.kdbx spike-test-pw-keyfile $T/spike.keyx open; } >> $R/measure-open.txt 2>&1
{ echo "##### medium-argon2id (strip attachments)"; $B measure $T/medium-argon2id.kdbx $PW - strip; } > $R/measure-strip.txt 2>&1
{ echo "##### large-argon2id (open/drop x4)"; $B measure $T/large-argon2id.kdbx $PW - cycle; } > $R/measure-cycle.txt 2>&1

: > $R/speed.txt
for f in small-argon2id small-aes medium-argon2id medium-aes large-argon2id large-aes; do
  $B speed $T/$f.kdbx $PW - $O >> $R/speed.txt 2>&1
done
$B speed $T/small-keyfile.kdbx spike-test-pw-keyfile $T/spike.keyx $O >> $R/speed.txt 2>&1

: > $R/roundtrip.txt
for f in xc-ref-v40 xc-ref-aes xc-ref-argon2; do
  $B rt $T/$f.kdbx spike-ref-pw - $O/$f.rt.kdbx >> $R/roundtrip.txt 2>&1
  echo "--- (retry forcing config.version = 4.1) ---" >> $R/roundtrip.txt
  $B rt $T/$f.kdbx spike-ref-pw - $O/$f.rt.kdbx --force-minor1 >> $R/roundtrip.txt 2>&1
  echo >> $R/roundtrip.txt
done
$B rt $T/xc-ref-keyfile.kdbx spike-ref-kf $T/spike.keyx $O/xc-ref-keyfile.rt.kdbx --force-minor1 >> $R/roundtrip.txt 2>&1
for f in small-argon2id small-aes medium-argon2id medium-aes large-argon2id large-aes; do
  $B rt $T/$f.kdbx $PW - $O/$f.rt.kdbx >> $R/roundtrip.txt 2>&1
done
$B rt $T/small-keyfile.kdbx spike-test-pw-keyfile $T/spike.keyx $O/small-keyfile.rt.kdbx >> $R/roundtrip.txt 2>&1

$B histtest $T/xc-ref-aes.kdbx spike-ref-pw > $R/history-order.txt 2>&1

# shared-attachment hazard: copy xc-ref-aes, let KeePassXC attach the same file to a second entry (it stores one
# shared binary), then delete one of the two entries with the crate. Needs keepassxc-cli.
X="${KEEPASSXC_CLI:-/c/Program Files/KeePassXC/keepassxc-cli.exe}"
if [ -x "$X" ]; then
  cp $T/xc-ref-aes.kdbx $O/shared.kdbx
  echo spike-ref-pw | "$X" attachment-import -q $O/shared.kdbx "TOTP entry" small.txt $T/att-small.txt
  { echo "### naive: remove entry right after open"; $B sharedtest $O/shared.kdbx spike-ref-pw $O/shared.naive.kdbx naive
    echo spike-ref-pw | "$X" show -q --show-attachments $O/shared.naive.kdbx "TOTP entry" | tail -3
    echo "### with Database::remove_unused_attachments() after open"; $B sharedtest $O/shared.kdbx spike-ref-pw $O/shared.fix.kdbx fix
    echo spike-ref-pw | "$X" show -q --show-attachments $O/shared.fix.kdbx "TOTP entry" | tail -3; } > $R/shared-attachment.txt 2>&1
fi
echo "done. results in $R/, round-tripped files in $O/ (verify them with keepassxc-cli, see README)"
