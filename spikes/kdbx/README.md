# KDBX spike (step 0.7)

Question: is the `keepass` crate (keepass-rs) a sound base for reading AND writing KDBX 4 in Aegis? Findings and
recommendation: `docs/kdbx-spike.md`. This directory is the code that produced the numbers. Standalone Cargo project
(own empty `[workspace]`), exact-pinned dependencies, committed `Cargo.lock`.

## Dependencies (all exact-pinned)

| crate | why |
|---|---|
| `keepass =0.17.0` (features `save_kdbx4`, `totp`) | the crate under test. `save_kdbx4` enables writing, `totp` enables otpauth parsing |
| `rust-argon2 =3.0.0` (as `argon2`) | only to name `argon2::Version` in `KdfConfig`; keepass does not re-export it; already in keepass' tree |
| `chrono =0.4.45` (no default features) | only for `NaiveDateTime` in `Times`/`Meta`; already in keepass' tree |
| `quick-xml =0.42.0`, `base64 =0.23.1` | only the round-trip XML comparison tool; same versions keepass uses |
| `windows =0.62.2` | `GetProcessMemoryInfo` (`PROCESS_MEMORY_COUNTERS_EX2`: private working set, commit, peaks), `HeapCompact`, `SetProcessWorkingSetSizeEx`, `VirtualQuery` (hygiene scan) |

## Build and run

```
cargo build --release
./run-all.sh              # api, hygiene, measure, speed, round-trip, shared-attachment, history order -> results/*.txt
```

Single commands (`B=target/release/kdbx-spike.exe`, paths relative to this dir):

```
$B gen ../../testdata                                     # (re)generate the crate-made test databases
$B api ../../testdata/spike.keyx                          # API coverage probes (OK/FAIL per feature)
$B measure <file> <password> <keyfile|-> [open|strip|cycle]   # fresh-process memory table (run one process per file!)
$B speed   <file> <password> <keyfile|-> <tmpdir>         # open / KDF / parse / save / atomic save timings (median of 3)
$B rt <file> <password> <keyfile|-> <out.kdbx> [--force-minor1]   # round trip: open, save, reopen, compare header + inner XML
$B hygiene                                                # scans own memory for secret copies after save/open/drop
$B sharedtest <file> <password> <out.kdbx> naive|fix      # shared-attachment deletion hazard
$B histtest <file> <password>                             # history ordering after edit_tracking
$B empty <out.kdbx> <password>                            # empty Argon2id shell (used by make-refs.sh)
./make-refs.sh ../../testdata                             # recreate the KeePassXC-authored references (needs keepassxc-cli)
```

`rt` writes `<out>.before.xml` / `<out>.after.xml` (decrypted inner XML, with protected values still encrypted by the
inner stream) next to the output. These contain secrets of the throwaway databases only. Round-tripped files go to
`target/rt-out/` (ignored by git); check them with `keepassxc-cli ls/show/attachment-export`.

## Method notes

- Memory: every row of the tables comes from a separate fresh process. Columns: private working set, commit
  (`PrivateUsage`), peak working set and peak commit since process start. "start" is the process before it touches the
  database (about 0.55 MiB private WS), so subtract it where the report says "over baseline".
- Timings: release build, median of 3 runs, one machine (Windows 11), warm file cache. The test KDF parameters are the
  ones given in the task (Argon2id 64 MiB/2/2, AES 6 M rounds), not tuned to ~1 s like a real database.
- XML comparison (`rt`): lines are flattened as `context | path | attrs = text`; times are decoded; protected values are
  masked by their length (their content is covered by the structural `Database ==` check); elements that are empty and
  have no attributes are ignored on both sides (the crate omits empty elements).
- `extras/unknown-elements-main.rs` is the test used to see what the crate does with unknown XML elements. The crate
  does not expose its XML parser, so it was run against a **copy** of keepass-0.17.0 with two public wrappers added to
  `lib.rs` (outside this repository, not committed):

```rust
pub fn spike_parse_xml(xml: &[u8]) -> Result<Database, String> {
    let mut c = crate::config::InnerCipherConfig::Plain.get_cipher(&[]).map_err(|e| e.to_string())?;
    crate::format::xml_db::parse_xml(xml, &[], &mut *c).map_err(|e| e.to_string())
}
pub fn spike_to_xml(db: &Database) -> Result<String, String> {
    let mut c = crate::config::InnerCipherConfig::Plain.get_cipher(&[]).map_err(|e| e.to_string())?;
    let (x, _) = crate::format::xml_db::to_xml(db, &mut *c).map_err(|e| e.to_string())?;
    Ok(String::from_utf8(x).unwrap())
}
```
  Its output is in `results/unknown-elements.txt`.

## Limits of this spike

- KeePassXC 2.8.0 CLI only; the KeePassXC GUI was never started; the original KeePass 2.x was not available.
- The KeePassXC-authored references were built with the CLI plus an XML import (see `testdata/README.md`); a database
  with Argon2 written end-to-end by KeePassXC could not be produced.
- Timings use the task's KDF parameters, not the ~1 s a real database usually has.
