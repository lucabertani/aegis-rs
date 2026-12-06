# Vendored `keepass` 0.17.0 (Aegis copy)

Corrected copy of the `keepass` crate used by Aegis (decision D36, step 1.0 of `PLAN.md`). The
upstream crate is MIT licensed; `LICENSE` is upstream's, unchanged. Every change made here is
listed below, so that upstream fixes can be ported and this list can be checked against a diff.
In the code, changed behaviour is marked with comments starting with `Aegis:` (plain removals of
feature-gated code and mechanical follow-ups, such as `remove` -> `shift_remove`, are not).

## Origin

| | |
|---|---|
| crate | `keepass` 0.17.0 (crates.io), published 2026-10-19 |
| repository | <https://github.com/sseemayer/keepass-rs> |
| upstream commit | `26cb076aa5cbbe36e175326dfdaf5a19799c4085` (from the archive's `.cargo_vcs_info.json`, which marks the published tree `dirty`) |
| checksum | sha256 `8025344cf174f72cccbac2a99640a8d1e82cf46922d57e06a45a32e49edfed16` of `keepass-0.17.0.crate`, the same as in `spikes/kdbx/Cargo.lock` (verified before extracting) |
| vendored | 2026-11-11, extracted from the registry archive (not from `spikes/kdbx/extras`) |
| version string | left at `0.17.0`, `publish = false` |

To see the full difference: extract `keepass-0.17.0.crate` and `diff -r` its `src/` with `src/` here.

## Files

- Kept unchanged: `LICENSE`, `README.md` (still describes the removed `utilities` binaries; it is
  also the crate-level rustdoc via `include_str!`).
- Not kept: `Cargo.toml.orig`, the registry-normalized `Cargo.toml`, `.cargo_vcs_info.json`,
  `Cargo.lock` (the workspace lock applies).
- Removed: `src/bin/*` (10 `kp-*` tools, feature `utilities`), `src/db/otp.rs` (feature `totp`),
  `src/key/yubikey.rs` (feature `challenge_response`), `src/db/merge.rs` (feature `_merge`).
- Added: `src/secure.rs`, `src/format/xml_db/unknown.rs`, `src/format/xml_db/stream.rs`,
  `src/db/types/ordered_map.rs`, `src/db/types/tags.rs`, `tests/regressions.rs`,
  `tests/round_trip.rs`, `tests/hygiene.rs`, this file.

## `Cargo.toml` (hand-written from upstream's `Cargo.toml.orig`)

- Every dependency pinned to `=x.y.z`, the versions resolved in `spikes/kdbx/Cargo.lock`.
- `default = ["save_kdbx4"]` (upstream: no default features). Aegis always needs the save path.
- Features removed: `totp` (deps `totp-lite`, `url`, `base32`; `url` pulls ICU, ~40 crates;
  Aegis implements TOTP in step 1.7), `utilities` (`anyhow`, `clap`, `rpassword`, the bins),
  `challenge_response` (`challenge_response`/`nusb`, `sha1`; YubiKey is out of scope in
  `PLAN.md`), `_merge` (see below). `serialization` kept, but without `serde_json`, which only the
  removed bins used: `serialization = ["chrono/serde"]`.
- Dependency removed: `block-modes` (declared upstream, never used by the source).
- wasm32-only dependencies removed (`js-sys`, `getrandom/wasm_js`, `uuid/js`): Aegis targets
  Windows and macOS.
- Dev-dependencies removed (`rustfmt`, `tempfile`, `rand`, `test-with`): they serve upstream's
  integration tests, which are not in the published crate.
- `zeroize` features switched on in `sha2`, `hmac`, `aes`, `salsa20`, `chacha20`, `cipher`,
  `twofish`, `cbc`, `hybrid-array` (zeroize-on-drop of hash buffers, key schedules and
  `GenericArray`). They add no crate to the tree (`zeroize` was already a dependency).
- `indexmap` and `zeroize` were already upstream dependencies; no new dependency was added.
- Lints: upstream's `[lints]` kept (not the workspace lints), except the `clippy::cargo` group,
  dropped because it only reports duplicate versions in the tree (`base64` 0.22 via
  `rust-argon2`, `syn` 2 and 3 via proc-macro crates), which this crate cannot fix and
  `-D warnings` would turn into errors.

## Changes, by the defect they fix

### 1. Secret hygiene (zeroizing intermediate buffers)

New module `src/secure.rs`: `reserve` (grows a `Zeroizing<Vec<u8>>` by hand, zeroizing the old
block), `read_to_end`, `SecretWriter` (`io::Write`), `SecretString` (`fmt::Write`), `into_string`
(decrypted bytes -> `String` without a copy), `scrubbed` (runs the work in its own, never-inlined frame, then overwrites 64 KiB of stack below
the caller).

- `key/mod.rs`: `KeyElement` is `Zeroizing<Vec<u8>>`. Key-file parsing reads borrowed XML events
  (no scratch buffer), keeps the key text in `Zeroizing<String>`, strips whitespace without
  intermediate strings (same result as upstream's `trim().replace(..)` chain), decodes hex/base64
  into zeroized buffers. The password hash is zeroized after use. `with_keyfile` reads with
  `secure::read_to_end`. `DatabaseKey`'s `Debug` is written by hand and redacts password and key
  file (upstream derived it and printed both).
- `crypt/kdf.rs`: AES-KDF intermediate blocks and the Argon2 output zeroized.
- `crypt/ciphers.rs`: `Cipher::decrypt` returns `Zeroizing<Vec<u8>>`; AES/Twofish keys stored in
  `Zeroizing`; the derived Salsa20/ChaCha20 inner-stream keys zeroized after the cipher is built.
  (Twofish `decrypt` still returns the buffer with its padding, as upstream; KDB relies on it.)
- `format/hmac_block_stream.rs`: per-block HMAC keys zeroized.
- `compression.rs`: rewritten on flate2's raw `Compress`/`Decompress` with hand-written gzip
  framing (header with FEXTRA/FNAME/FCOMMENT/FHCRC accepted; CRC32 and ISIZE checked as
  `GzDecoder` does). Decompression is one `Finish` call into a buffer sized from ISIZE, so
  miniz_oxide decodes straight into it instead of through its internal 32 KiB window (retried with
  a bigger buffer if ISIZE lies). After compressing, `Compress::reset()` zero-fills miniz_oxide's
  dictionary, LZ code buffer and output staging buffer. Both outputs are `Zeroizing` and never
  reallocate unzeroized. Output format unchanged (single-member gzip, level 6); the header bytes
  differ (mtime 0, OS 255).
- `format/kdbx4/parse.rs`: composite key, transformed key, master key, HMAC keys `Zeroizing`;
  decrypted and decompressed payload `Zeroizing`; the XML is moved down inside the payload buffer
  (`drain`) instead of copied (`xml.to_vec()` upstream), unless the attachments take most of the
  buffer (then copied, see §17); inner random stream key `Zeroizing`.
  `decrypt_kdbx4` returns a struct (`DecryptedKdbx4`) instead of a tuple.
- `format/kdbx4/dump.rs`: same for the save path; payload built in a pre-sized `SecretWriter`;
  the attachments are borrowed from the database, not copied (see §17); intermediates dropped as
  soon as used.
- `format/kdbx3.rs`, `format/kdb.rs`: key material `Zeroizing`; KDBX 3 block assembly pre-sized
  and `Zeroizing`.
- `format/xml_db/mod.rs`: the XML is serialized into a `SecretString` (upstream:
  `to_string_with_root(..).as_bytes().to_vec()`); header attachments are moved into the database,
  not cloned (`parse_xml` takes them by value).
- `format/xml_db/entry.rs`: decrypted protected values become their `String` without the
  `String::from_utf8_lossy(..).to_string()` copy (lossy conversion kept for invalid UTF-8).
- `format/xml_db/meta.rs`: KDBX 3 `Meta/Binaries` intermediates `Zeroizing`.
- `db/open.rs`, `db/save.rs`: `parse`, `get_xml` and `save` run inside `secure::scrubbed`; the
  `DatabaseKey` is dropped inside the scrubbed frame.

Measured with `tests/hygiene.rs` (see "Tests"): no copy of the master password, an entry
password, a protected attachment, the password hash or the composite key after dropping the
database and the key, debug and release builds. Known residue, not fixed here:

- Unprotected values (`Value::Unprotected`: titles, user names, URLs, notes, unprotected
  attachments) are not zeroized when the database is dropped, and serde/quick-xml make unzeroized
  copies of them (and of the base64 ciphertext of protected values) while parsing and
  serializing. Fixing it means a `Drop` on `Value` (breaks moving data out of it) and a parser that
  does not go through serde.
- `rust-argon2` neither zeroizes its memory blocks nor its pre-hash (both derived from the
  composite key, not plaintext). With the usual >= 512 KiB memory the blocks are released to the
  OS on free; small memory settings leave them in the heap. Needs a patched or different Argon2
  crate.
- When the caller builds `DatabaseKey` from a string literal, an optimized build may materialize
  the literal in the caller's stack frame (observed in release: one copy). Not reachable from
  this crate; an application passes runtime buffers.
- KDB (KeePass 1) parsing was only given zeroized key derivation; its payload walk was not audited.

### 2. Attachment back-references (spike §4.2)

- `db/types/mod.rs`: `Database::rebuild_attachment_refs` (the first half of
  `remove_unused_attachments`, which now calls it) and `Database::refresh_attachment_refs(id)`
  (recount one attachment's users from the entries and their history; remove it only if none).
- `format/xml_db/mod.rs`: `parse_xml` rebuilds the back-references after reading.
- `db/types/entry.rs`: `EntryMut::remove`, `remove_attachment_by_name`, `remove_attachment_by_id`
  and the replace branch of `add_attachment` call `refresh_attachment_refs` instead of trusting
  the back-reference set. Behaviour changes: removing an attachment from the current version keeps
  it while a history version still uses it (upstream dropped the references of the history
  versions too and deleted it); replacing an attachment by name no longer removes other names of
  the same entry that point at the old one.
- `db/types/entry.rs` (`Drop for EntryTrack`): the new history snapshot gets back-references
  `(entry, Some(index))` to its attachments and custom icon (upstream added none).

### 3. History order (spike §4.4)

- `db/types/history.rs`: `History::add_entry` appends (upstream: `insert(0, ..)`), so history
  stays oldest first as KeePass/KeePassXC write it and positions of existing versions never move.

### 4. Unknown elements and header fields (spike §4.3)

- `format/kdbx4/parse.rs`, `dump.rs`, `mod.rs`: outer and inner header fields with an unknown id
  are kept (`Database::unknown_header_fields`, `pub(crate)`) and written back before the end
  marker (outer: after the public custom data; inner: after the binaries). The outer comment field
  (id 1), dropped upstream, is kept the same way. Upstream: error, file unopenable.
- `format/kdbx3.rs`: unknown KDBX 3 header ids are skipped (upstream: error). KDBX 3 is never
  written, so nothing is preserved.
- `format/xml_db/unknown.rs` (new): before serde sees the XML, unknown direct children of
  `KeePassFile`, `Meta`, `Root`, `Group` and `Entry` (history versions too) are cut out as raw XML
  and stored on their owner (`Group::unknown_xml`, `Entry::unknown_xml`,
  `Database::unknown_xml`, all `pub(crate)`). On save each owner writes them back as its last
  children (placeholder element `AegisUnknownXml`, replaced after serialization). An unknown
  element containing `Protected="True"` makes the open fail
  (`ParseXmlError::UnknownElement(UnknownXmlError::Protected)`): its value is encrypted at a
  position of the inner stream this crate cannot account for.
- `format/xml_db/{mod,meta,group,entry}.rs`: the placeholder field on the XML structs; the new
  error variant `ParseXmlError::UnknownElement`.

Still tolerated but **dropped on save** (as upstream):
- unknown children of `Times`, `String` (entry field), `Binary` (entry attachment reference),
  `AutoType`, `Association`, `History` (anything that is not an `Entry`), `CustomData` and its
  `Item`, `MemoryProtection`, `CustomIcons` and its `Icon`, `Binaries` and its `Binary`,
  `DeletedObjects` and its `DeletedObject`;
- unknown attributes on any element (e.g. on `Value`);
- `Meta/HeaderHash` (KDBX 3), on purpose: it is a hash of the old header and would be wrong (and
  rejected by KeePass) in the rewritten file.

### 5. KDBX 4.0 files

- `db/save.rs`: `save` writes KDBX 4.1 for a database whose `config.version` is 4.0 or 4.1
  (upstream refused anything but 4.1). New `Database::save_version()` (the version `save`
  writes, or `UnsupportedVersion`) and `Database::save_upgrades_format()` (true for 4.0), with doc
  comments on `save`. KDB, KDBX 2/3 and 4.x > 4.1 are still refused; converting a KDBX 3
  database needs `config.version = KDB4(1)` set by the caller. `config.version` is not changed by
  `save` (it takes `&self`).
- `format/kdbx4/dump.rs`: uses `save_version()` instead of the hard `KDB4(1)` check.

### 6. Dependency diet

See `Cargo.toml` above. Code removed with the features: `db/otp.rs`, `key/yubikey.rs`,
`db/merge.rs`, `src/bin/*`, the `challenge_response`/`utilities`/`totp` blocks in `key/mod.rs`,
`crypt/mod.rs` (`calculate_hmac_sha1`), `kdbx4/parse.rs`, `kdbx4/dump.rs`, `kdbx4/mod.rs`
(`test_with_challenge_response`), `error.rs`, `lib.rs`, `db/mod.rs`.

`_merge` was removed rather than adapted: its history merge builds and expects newest-first
history (`merge_history`, `entries.first()` as "latest", `assert_history_ordered`), which fix 3
inverts, and upstream marks it unfinished (`TODO: attachments and custom_icons_id`, issue #336).
KDB and KDBX 3 reading are kept.

### 7. Field order

- `db/types/entry.rs`: `Entry::fields` is an `IndexMap<String, Value<String>>` (upstream
  `HashMap`; public type change), `Entry::attachments` (`pub(crate)`) too. Fields keep the file
  order, new fields go last, saves are deterministic. `IndexMap` equality ignores order, so
  `Database ==` is unchanged. Removals inside the crate use `shift_remove`. Callers using
  `fields.remove(..)` get indexmap's deprecation warning (it is `swap_remove`).
- `format/kdb.rs`: the KDB field map follows.
- `custom_data` of entries, groups and meta, custom icons and deleted objects were still
  `HashMap`s here (their order varied between saves); fixed in step 1.5, see §11.

### 8. Read accessors for `aegis-core` (step 1.1)

Additive, read-only; no behaviour change. `aegis_core::vault` hands out views that borrow from
the database for as long as it lives, and `EntryRef`/`GroupRef` only lend the entry or group for
their own lifetime (their `Deref` borrows the ref), so text could not be returned without
copying it.

- `db/types/mod.rs`: `Database::get_entry(id) -> Option<&Entry>`, `Database::get_group(id) ->
  Option<&Group>`, `Database::get_attachment(id) -> Option<&Attachment>`.
- `db/types/entry.rs`: `Entry::parent_id() -> GroupId`, `Entry::attachment_ids() -> impl
  Iterator<Item = (&str, AttachmentId)>` (getters for the `pub(crate)` fields `parent`,
  `attachments`).
- `db/types/group.rs`: `Group::parent_id() -> Option<GroupId>` (getter for `parent`).
- `error.rs`: re-exports `UnknownXmlError` (already the payload of the public
  `ParseXmlError::UnknownElement`, but unnameable), so a caller can tell its `Protected` case
  (refused on purpose) from a malformed file.

### 9. Editing support for `aegis-core` (step 1.4)

Additions (no behaviour change for existing callers):

- `db/types/history.rs`: `History::entries_mut()` (the versions, oldest first, to trim or delete
  them; `entries` is `pub(crate)` and `add_entry` is the only other way in).
- `db/types/entry.rs`: `Entry::copy_content_from(&Entry)` (replaces the content of an entry
  with that of one of its history versions: fields, tags, icon, colours, URL override, quality
  check, auto-type, custom data, attachment references, expiry; not identity, times, previous
  parent, history, unknown XML). The attachment map is `pub(crate)`.
- `db/types/mod.rs`: `Database::rebuild_custom_icon_refs()`, the custom-icon counterpart of
  `remove_unused_attachments` (both are needed after history versions are removed or replaced,
  since the back-references name history positions; the read path already rebuilt them at open).

Corrections (each has a test in `tests/regressions.rs`):

- `db/types/entry.rs` (`EntryMut::move_to`): the history versions get the new parent too. A
  version carries a copy of its entry's `parent`; a file read gives every version the entry's
  current parent, so after a move the database in memory was no longer equal to the one saved
  and read back, and Aegis' save verification refused it (`moving_an_entry_moves_its_history_versions_too`).
- `format/xml_db/entry.rs`, `custom_serde.rs` (new `cs_opt_string_exact`): the text of an entry
  field was read through the helper that turns a blank element into "none", which also dropped
  values made only of Unicode white space other than the four XML white space characters (a
  note of one non-breaking space was read back as empty). Now only a missing or empty element is
  empty (`unicode_whitespace_only_field_values_survive_a_save`).

Still wrong, not fixed here (worked around in `aegis-core`, which stores such a value as empty,
see `edit.rs`): an entry field value made only of the four XML white space characters (space,
tab, line feed, carriage return) is read back as empty, because quick-xml's deserializer skips
blank text before a field and has no `xml:space` support; KeePassXC keeps it. The value is lost
when the file is read, whoever wrote it.

## Other changes

- `lib.rs`: crate-level `#![allow(clippy::new_without_default, clippy::derivable_impls)]` (the
  workspace's newer clippy flags unchanged upstream code: `EntryId::new`, `GroupId::new`,
  `AutoType`'s `Default`) and `#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]`
  (upstream tests in `crypt/kdf.rs` and `format/xml_db/tags.rs` use them without a local allow).
- `db/mod.rs` `test_xml`: reads `../../testdata/xc-ref-v40.kdbx` (upstream's
  `tests/resources/` is not shipped in the crate).
- `db/types/meta.rs` test literal and `format/xml_db/mod.rs` test call updated for the new field
  / signature.
- Rust 1.100 (2026-11-13): `key/mod.rs` `DatabaseKey::is_empty` rewritten as a single expression
  (new `clippy::needless_bool` case); `Cargo.toml`: `homepage` dropped, identical to `repository`
  (cargo 1.100 warns about it).

## Tests

- Upstream unit tests: all kept and passing (58), except those of removed features: 33 in
  `db::merge::merge_tests`, 7 in `db::otp::kdbx4_otp_tests`, and
  `kdbx4_tests::test_with_challenge_response` (never compiled without `challenge_response`).
- New unit tests: `secure` (4), `compression` (4), `format::xml_db::unknown` (6, plus the
  `#[ignore]`d fixture generator `make_unknown_fixture`), `kdbx4_tests::test_unknown_header_fields_round_trip`,
  `entry::tests::history_snapshot_references_its_attachment_and_icon`.
- `tests/regressions.rs`: one test per fixed defect, upstream public API only; all 8 fail against
  pristine 0.17.0 and pass here.
- `tests/round_trip.rs`: open -> save -> reopen -> `==` for every `.kdbx` in `testdata/` (one test
  per file; `AEGIS_RT_OUT=<dir>` also writes the rewritten files), plus the `save_version` API.
- `tests/hygiene.rs` (Windows only): scans the process's private read-write memory for copies of
  the secrets after each stage of a save/open/drop cycle; asserts zero copies after the drops.
  `cargo test -p keepass --test hygiene -- --nocapture` prints the table.
- Step 1.4 added two tests to `tests/regressions.rs` (see §9), written against upstream's public
  API; each fails with its correction switched off (checked) and passes with it.
- Fixtures added to `testdata/` (see its README): `xc-ref-shared.kdbx` (KeePassXC, one binary
  shared by two entries), `aegis-unknown.kdbx` (unknown header fields and XML elements).

## 10. Key file check code (step 1.11)

- `key/mod.rs` (`parse_xml_keyfile`, `parse_keyfile`): a version 2.0 XML key file whose data is hex
  is checked against its `Hash` attribute (first 4 bytes of the key's SHA-256), as KeePassXC 2.8.0
  does (`FileKey::loadXml`; upstream had a `TODO`). Behaviour copied from the source and checked
  with `keepassxc-cli`: attribute name exact (`Hash`); code compared as hex, either case, every
  non-hex character in it skipped; missing, empty, wrong or longer code refused; odd number of key
  digits refused. White space in the key text is removed with `char::is_whitespace` (as Qt's
  `simplified()`; upstream removed only four characters, so a non-breaking space made a valid key
  file fall back to its raw text). New errors `ParseXmlKeyFileError::ChecksumMismatch` and
  `DatabaseKeyError::KeyFileChecksum`; `parse_keyfile` returns it instead of falling back to
  hashing the file. Not changed: 2.0 files whose data is not hex, other versions, and keys that
  are not 32 bytes (KeePassXC refuses/pads them; see the open questions in `PLAN.md`).
- Tests: `key::key_tests::xml_v2_check_code_is_verified_like_keepassxc` (table checked against
  `keepassxc-cli`), `tests/regressions.rs::key_file_with_a_wrong_check_code_is_refused` (fails on
  pristine 0.17.0).

## 11. Stable order, tags and icons for `aegis-core` (step 1.5, decision D41)

Public type changes (callers using only `insert` / `get` / iteration are unaffected; `fields.remove`
style calls need `shift_remove`, as in §7):

- `db/types/entry.rs`, `group.rs`, `meta.rs`: `custom_data` is an `IndexMap<String, CustomDataItem>`
  (upstream `HashMap`), in `format/xml_db/meta.rs` the conversions follow.
- `db/types/mod.rs`: `Database::custom_icons` (`pub(crate)`) and `Database::deleted_objects`
  (`pub`) are `IndexMap`s. Removing an icon uses `shift_remove` (`db/types/icon.rs`) so the others
  keep their order.
- `format/variant_dictionary.rs`: `VariantDictionary` wraps an `IndexMap` (the header's public
  custom data, and the KDF parameters, kept their order only by luck).
- Effect: reading a file and writing it again no longer reshuffles these parts; the XML written is
  the same, except what is random by construction (seeds, IVs, the inner stream key that encrypts
  protected values). Attachments were already written by increasing identifier, entries and groups
  in tree order. Not changed: `Database::entries`, `groups`, `attachments` (flat lookup maps that
  are never written in their own order).
- Test: `tests/regressions.rs::custom_data_icons_and_deleted_objects_keep_their_order` (fails on
  0.17.0: the XML of a database saved again after being read differs) and, in `aegis-core`,
  `step15_tests::saving_twice_writes_the_same_xml`.

Behaviour change:

- `format/xml_db/tags.rs`: tags are written joined by `,` (`TAG_DELIMITER`; upstream `;`), as
  KeePassXC 2.8.0 writes them (`Entry::tags()` joins with `,`). `;`, `,` and tab are all still
  read. Test: `tests/regressions.rs::tags_are_written_with_the_keepassxc_separator` (fails on
  0.17.0) and the updated unit test `join_uses_the_keepassxc_delimiter`.

Additions (no behaviour change for existing callers):

- `db/types/mod.rs`: `Database::get_custom_icon(id) -> Option<&CustomIcon>`,
  `Database::custom_icons_ordered() -> impl Iterator<Item = &CustomIcon>` and
  `Database::add_custom_icon(data, name, modified) -> CustomIconId`, which returns the existing
  icon instead of adding one when the bytes are already there (KeePassXC's `findCustomIcon`).
  `CustomIconId::new` and `from_uuid` are `pub(crate)`, so an icon can only be created here.
- `db/types/entry.rs`: `EntryMut::historical(index)` is `pub` (upstream `pub(crate)`), to put the
  default icon on history versions when their custom icon is deleted.

Test counts: 2 new regression tests (13 in `tests/regressions.rs`), one unit test renamed.

## 12. Attachments for `aegis-core` (step 1.6)

Additions (no behaviour change for existing callers; each has a unit test in `db/types/entry.rs`):

- `db/types/entry.rs`: `EntryMut::add_attachment_pooled(name, data)`, like `add_attachment` but
  points the name at an existing attachment with the same bytes and the same protection flag
  (`data` is dropped, wiped if protected), as KeePassXC stores identical attachments once; a
  replaced name drops its old attachment unless something else still uses it.
  `EntryMut::rename_attachment(old, new)` renames keeping the place in the map.
  Tests: `pooled_attachments_share_identical_content`, `renaming_an_attachment_keeps_its_place`.
- `db/types/mod.rs`: `Database::compact_attachment_ids()`, the in-place counterpart of the
  crate-private `with_dense_attachment_ids` (which `save` uses on a copy). Removing an attachment
  leaves a gap in the identifiers; a file numbers them 0..n, so a database with a gap did not
  compare equal to itself read back, and `aegis-core`'s verification after a save (which compares
  the two) would have refused it. `aegis-core` calls it when a save starts, so the in-memory
  database is numbered as the file will be, and the save does not take the copying path (which
  doubled the memory of an attachment-heavy database). Moves the attachments, never copies them.
  Test: `compacting_attachment_ids_closes_gaps_and_keeps_references`; in `aegis-core`,
  `step16_tests::saving_with_verification_after_an_attachment_vanished_from_the_middle`.

Not changed, on purpose: an unprotected attachment (flag cleared by a program other than
KeePassXC) is still freed without being wiped (accepted residue of unprotected values, D42);
attachments Aegis adds are protected, as KeePassXC writes them.

## 13. Malformed version 2.0 key files (step 1.12, decision D53)

- `key/mod.rs` (`parse_xml_keyfile`, new `check_v2_key`, `parse_keyfile`): in a key file that
  declares `<Version>2.0</Version>` before its `Data`, the `Data` text is collected whole (text,
  CDATA and entity references; the reader splits them into events, and upstream kept only the
  last piece, so `7C9B&#32;88DF` was refused for a wrong check code although KeePassXC reads it)
  and checked at the end tag, as KeePassXC 2.8.0 does (`FileKey::loadXml`; every row of the table
  below was tried with `keepassxc-cli ls -k`). Refused as a corrupt key file: empty `Data` (also
  `<Data/>` and white space only), text that is not only hex digits (a stray letter, `&amp;`,
  an unknown entity), an element inside `Data`, an XML error or the end of the file inside the
  text, any `Data` element that fails (each one is checked; the same valid one twice is fine), the
  version given after the key. New errors `ParseXmlKeyFileError::MalformedKeyData` and
  `DatabaseKeyError::KeyFileMalformed` (`aegis-core` maps both new and old to
  `Error::CorruptKeyFile`).
- Unchanged on purpose, because KeePassXC hashes the whole file then (an XML error outside the
  text of `Data`: a mismatched end tag, an attribute without quotes, a cut inside a tag, a wrong
  root element) or because it is outside "version 2.0": version 1.0 files, files with no or an
  unknown version (KeePassXC refuses those too: see the open questions in the step 1.12 report),
  keys that are not 32 bytes. Changed to follow KeePassXC: an attribute that is not well formed is
  an XML error (upstream skipped it, so an unquoted `Hash=` was read as a missing check code and
  refused; KeePassXC hashes the file). The difference left for a file cut after `</Data>` is closed by §14.
- Tests: `key::key_tests::xml_v2_malformed_key_data_is_refused_like_keepassxc` (table of 18 cases),
  the row of non-hex data moved out of `xml_v2_check_code_is_verified_like_keepassxc`,
  `tests/regressions.rs::key_file_with_malformed_key_data_is_refused` (fails on pristine 0.17.0).

## 14. Version, structure and end of XML key files (step 1.13, decision D57)

- `key/mod.rs` (`parse_xml_keyfile` rewritten, new `Walker`, `load_xml_meta`, `load_xml_key`,
  `check_v1_key`; `check_v2_key` unchanged): the key file is read the way KeePassXC 2.8.0 reads it
  (`FileKey::loadXml`, rebuilt from its behaviour: every row of the 125-case table in
  `aegis-core` `vault/step13_tests.rs` was tried with `keepassxc-cli ls -k`, and KeePassXC also
  opens a database that Aegis made with each file, so the keys are the same). The reader is a walk
  of `QXmlStreamReader`'s `readNextStartElement` (it stops at the first start element and at the
  first end element of *any* element) and `readElementText`. Consequences, all observed:
  - `Meta/Version` must be exactly `1.0` or `2.0` (white space, `2.00`, `2.1`, `1.1`, `1`, empty:
    "Unsupported key file version", refused as soon as it is read, also after the key and also
    when nothing else follows). The text read before an element or an entity error inside it is
    still checked. A `Data` read when no version is known (no `Meta`, `Meta` without `Version`,
    version after the key) is refused ("Unexpected key file data"); a `Version` that is not a child
    of `Meta` is ignored.
  - an unknown element in `KeyFile`, `Meta` or `Key` ends the walk (what follows it is not read),
    so the file is hashed unless a key was already read; so is a file cut after `</Data>` or
    `</Key>` (end of file inside an open element is an XML error), text other than white space
    before the root, a declaration that is not at the very start (a byte order mark may come
    first), version other than `1.0` in the declaration, `UTF-16` declared. Nothing after the end
    of the root element is read (junk, elements or a stray end tag there are fine).
  - version 1.0 `Data`: base64 with the white space removed, padding required, nothing else
    (url alphabet, missing padding, a stray character: refused); data that decodes to nothing
    leaves no key (the file is hashed, also when an earlier `Data` had a key); the key is the first
    32 bytes of the decoded data, padded with zeros when shorter (upstream: the decoded bytes
    whatever their length, or the text of the element when it was not base64). An element inside
    the data: refused if the text so far is not base64, hashed otherwise. The last `Data` counts.
  - version 2.0 is as in §13 (a cut file inside `Data` is still refused).
- Not changed (differences left, none seen in real key files): an encoding name that Qt does not
  know (KeePassXC hashes the file), prefixed element names (`<a:Meta xmlns:a=...>`: KeePassXC reads
  the local name, so it reads the key; Aegis, which compares the full name, hashes the file),
  non-ASCII declared encodings, and the key files that are not XML.
- Tests: `key::key_tests::xml_key_file_version_and_structure_are_read_like_keepassxc` (28 rows),
  the edited `test_key` and `xml_v2_check_code_is_verified_like_keepassxc` (a key file with no or
  an empty version is now refused),
  `tests/regressions.rs::key_file_with_an_unknown_version_or_cut_after_the_key_is_read_like_keepassxc`
  (fails on pristine 0.17.0).

## 15. Derived key of a KDBX 4 file, for key custody (step 3.5a, decisions D38, D74)

Additions; files written and errors returned by the existing functions (`parse`, `save`,
`get_xml`) are unchanged: they run the same code, which now also builds the derived key and drops
it (zeroized).

- `key/mod.rs`: new public `DerivedKey` (re-exported at the crate root with `DERIVED_KEY_LEN`,
  32): the file's transformed key (the KDF of the header, with its parameters and seed, applied to
  the composite key) together with the KDF seed and `KdfConfig` it belongs to. The key is on the
  heap in a `Zeroizing<Vec<u8>>` of exactly 32 bytes (moving the value moves a pointer, not the
  key); `Debug` by hand, redacted; not `Clone`. Getters `transformed_key()`, `kdf_seed()`,
  `kdf_config()`; built only inside the crate.
- `format/kdbx4/parse.rs`: new `OpenKey` (`Composite(&DatabaseKey)` | `Transformed(&[u8])`) and
  `decrypt_kdbx4_with` / `parse_kdbx4_with`, which `decrypt_kdbx4` / `parse_kdbx4` now call with
  `OpenKey::Composite`. With `Transformed` the KDF does not run; a key that is not 32 bytes is
  `DatabaseKeyError::IncorrectKey`, after the header hash check (the same place and error as a
  wrong password). `DecryptedKdbx4` gains `derived_key`, built after the header HMAC matched.
- `format/kdbx4/dump.rs`: new `SaveKey` (`Composite(&DatabaseKey)` | `Derived(&DerivedKey)`) and
  `dump_kdbx4_with`, which `dump_kdbx4` now calls with `SaveKey::Composite` and returns the derived
  key of the file written. `Composite`: as before (master seed, IV, inner stream key and **KDF seed**
  drawn in the same order, KDF run). `Derived`: the KDF seed of the key is written again and the KDF
  does not run; master seed, IV and inner stream key are drawn as always. Refused before anything
  is written (`DatabaseSaveError::DerivedKeyMismatch`, new variant) when the key's `KdfConfig` is
  not the database's `config.kdf_config`.
- `db/open.rs`: `Database::parse_keeping_derived_key(data, key)` (as `parse`, also returns the
  derived key) and `Database::parse_with_derived_key(data, transformed_key)`; both KDBX 4 only,
  anything else `DatabaseOpenError::UnsupportedVersion` (KDBX 3 derives its keys the same way, but
  nothing here needs it and it is never written).
- `db/save.rs`: `Database::save_keeping_derived_key(dest, key)` (writes exactly what `save` writes,
  returns the new derived key) and `Database::save_with_derived_key(dest, &derived)` (returns a copy
  of it); both run inside `secure::scrubbed` like `save`.
- Not changed, on purpose: `save` (and `save_keeping_derived_key`) still draws a new KDF seed at
  every save (`config.rs` `KdfConfig::get_kdf_and_seed`), as upstream.
- Tests (`format/kdbx4/mod.rs`, `kdbx4_tests`): `test_derived_key_round_trip`,
  `test_save_with_derived_key_keeps_the_kdf_seed`,
  `test_saves_with_the_composite_key_draw_a_new_kdf_seed`,
  `test_save_with_a_derived_key_of_other_kdf_parameters_is_refused`,
  `test_wrong_transformed_keys_are_an_incorrect_key`, `test_derived_key_functions_refuse_kdbx3`.
  No regression test: nothing upstream is fixed. `tests/hygiene.rs` does not look for the derived
  key (not measured).

## 16. Memory and speed of an open database (step 4.13)

Measured on `testdata/large-aes.kdbx` (5,000 entries) with a counting allocator
(`crates/app/examples/memprobe.rs` and a throwaway probe): the model took 8,805 KiB in 92,227
heap blocks, the open peaked at about 16 MB over the start; now about 4.7 MB in about 52,000
blocks, peak about 10.3 MB. Reopening from the derived key: about 200 ms before, about 140 ms
after, same machine at the same moment.

- `db/types/mod.rs`: `Database::entries` is a `HashMap<EntryId, Box<Entry>>` (upstream: `Entry`
  inline, `pub(crate)`). A hash map keeps up to twice as many slots as items and an `Entry` was
  536 bytes, so the empty slots cost about 1.7 MB at 5,000 entries. `get_entry` and the `Deref`
  of `EntryRef`/`EntryMut` give `&Entry` as before.
- New `db/types/ordered_map.rs`: `OrderedMap<V>`, a vector of (key, value) pairs that keeps
  insertion order, with the `IndexMap` methods the crate and `aegis-core` use (`get`, `get_mut`,
  `contains_key`, `insert` replacing in place, `shift_insert`, `shift_remove`,
  `shift_remove_full`, `retain`, `iter`, `keys`, `values`, `values_mut`, `Index<&str>`,
  `FromIterator`, `IntoIterator`); equality ignores order, as `IndexMap`'s. Keys are `Arc<str>`:
  the standard field names are one allocation for the process, and the XML reader shares every
  other name read from one file (`KeyInterner`, `insert_shared`). Iteration gives `&str` keys
  (was `&String`), owned iteration `String` keys. Public type change of `Entry::fields` and
  `Entry::custom_data` (`IndexMap` since §7 and §11); `Entry::attachments` (`pub(crate)`) too.
  Groups and meta keep their `IndexMap`s (few of them). Linear search: an entry has a handful of
  fields.
- New `db/types/tags.rs`: `Tags`, the tags of an entry joined by U+0000 in one
  `Option<Box<str>>` (upstream: `Vec<String>`, a block per tag); `iter`, `len`, `is_empty`,
  `contains`, `push`, `to_vec`, `From<Vec<String>>`, `FromIterator`, comparisons with slices,
  arrays and vectors. No tags and one empty tag stay distinct. A U+0000 given to `push` becomes
  U+FFFD (XML cannot hold it). Public type change of `Entry::tags`; groups keep `Vec<String>`.
  `format/xml_db/tags.rs`: `split_tags_iter` and `join_entry_tags` for it.
- New `format/xml_db/stream.rs`: the XML document is converted while it is deserialized, one
  entry at a time, instead of building the whole tree of `xml_db` types first (about 5 MB more at
  5,000 entries, and its small blocks stayed in the process as freed memory). `KeePassFile`,
  `Root` and `Group` are visited element by element with `serde` seeds; `Meta` is converted as
  soon as it is read (its protected `Binaries` first, as before); a group is added at its `UUID`;
  each `Entry` is deserialized with the old `Entry` type and converted at once with the old code,
  so protected values are decrypted in the same order. Used only for documents in schema order
  (`unknown::Extracted::canonical`: one `Meta` then one `Root`, one root `Group`, each group's
  `UUID` before its children), anything else takes the old path. `format/xml_db/mod.rs`:
  `parse_xml_with(.., streaming)`, the `Meta` conversion split out as `MetaParts::from_xml`,
  `DeletedObjects::into_db`; `format/xml_db/group.rs`: the group's own fields split out as
  `apply_fields`; `format/xml_db/unknown.rs`: the `canonical` flag. Entry and group conversions
  take the `KeyInterner`.
- `format/xml_db/mod.rs`: deserializes with `quick_xml::de::from_str` when the document is valid
  UTF-8 (otherwise `from_reader` as before, with the same errors). `from_reader` copied every XML
  event into a growing buffer of its own, freed without being zeroized (a plaintext copy of the
  XML outside the secure buffers of §1), and took about half of the open time.
- `format/xml_db/entry.rs`: the field map of an entry is sized once to its `<String>` elements.
- `format/xml_db/meta.rs`: conversions between `CustomData` and `OrderedMap<CustomDataItem>`.
- Callers adjusted: `format/kdb.rs`, `db/types/entry.rs`, `db/types/attachment.rs`,
  `format/xml_db/unknown.rs`, `db/mod.rs` (doc example), `tests/regressions.rs`.
- Tests: `db::types::ordered_map::tests`, `db::types::tags::tests`, `format::xml_db::stream::tests`
  (every `testdata/` file read by both readers gives the same database, the same order of groups,
  entries, fields and attachments; the unknown-elements fixture; documents out of schema order go
  the old way; what the old reader refuses is refused; a duplicate entry is reported as such).
  The Argon2 files are compared in `--release -- --ignored`.

## 17. Header checks, timestamps, custom data, saving and deleting (commit `34a4dd5`)

Written by another tool without an entry here; reviewed, commented (`Aegis:`) and documented
afterwards. Each item has a unit test in its file.

- Header lengths. `format/kdbx3.rs` (`parse_outer_header`, block loop of `decrypt_kdbx3`),
  `format/kdbx4/parse.rs` (`parse_outer_header`, `parse_inner_header`),
  `format/variant_dictionary.rs` (`VariantDictionary::parse`): offsets computed with checked
  arithmetic, and a fixed-size field must have exactly its size: KDBX 3 compression flags (4),
  transform rounds (8), inner stream id (4); KDBX 4 compression id (4) and inner stream id (4);
  variant dictionary `UInt32`/`Int32` (4), `UInt64`/`Int64` (8), `Bool` (1). Upstream read them
  with `byteorder`'s `read_*`, which panicked on a shorter field and read the start of a longer
  one; a `Bool` of any length other than a single 0 byte was true. Now an error: new variants
  `Kdbx3OuterHeaderError::InvalidFieldLength`, `Kdbx4OuterHeaderError::InvalidFieldLength`,
  `Kdbx4InnerHeaderError::InvalidFieldLength`, `VariantDictionaryError::InvalidValueLength`
  (public enums; a longer field, accepted before, is now refused). The `byteorder` reads are gone
  from these parsers (the writer still uses `WriteBytesExt`).
- Timestamps. `format/xml_db/timestamp.rs`: a base64 timestamp that is not 8 bytes is padded with
  zeros or cut to 8, as KeePassXC's `KdbxXmlReader::readDateTime` does (upstream: panic on a
  shorter one, first 8 bytes of a longer one); seconds out of `chrono`'s range are an error
  instead of a panic. `format/xml_db/times.rs`: `ExpiryTime` is read through `cs_opt_string`
  (`deserialize_expiry_time`): an empty element gives the KDBX epoch, 0001-01-01, as KeePassXC's
  `readDateTime` reads base64 of nothing padded with zeros (upstream: panic on an empty element);
  a missing element stays the default timestamp (`NaiveDateTime::default()`, 1970-01-01, as
  upstream). Only matters when `Expires` is true (D143).
- Custom data. `format/xml_db/meta.rs`: a `CustomData/Item/Value` is always read as a string
  (`CustomDataValue::String`). Upstream decoded anything that happened to be valid base64
  (`true`, `auto`, `1234`, the empty string) into `Binary`, so such values were lost as text and
  a verified save of them failed. The `Binary` variant is still written (as base64) but is then
  read back as `String`, so a database holding one would fail Aegis' verification after a save;
  nothing creates one today except tests (`meta.rs`, `aegis-core` `step15_tests.rs`, which does not
  save it).
- Saving without copies. `format/xml_db/mod.rs` (`to_xml`): returns the header attachments as
  references into the database, in id order (the same order as `with_dense_attachment_ids`),
  instead of clones; `format/kdbx4/dump.rs` writes them from there. With no copies,
  `secure::wipe` (which zeroized the unprotected copies) had no use and was removed. The XML
  buffer is sized up front (`estimate_xml_capacity`). `format/xml_db/meta.rs`: `From<&..>`
  conversions for `Meta`, `CustomData` (`IndexMap` and `OrderedMap`), `CustomDataValue`,
  `MemoryProtection`, `Icon` (the by-value ones delegate to them), `CustomData::from_db_iter`
  (was `db_to_xml`), so the meta, custom data and icons are no longer cloned before converting;
  `xml_db/entry.rs`, `xml_db/group.rs` use them.
- Opening. `format/kdbx4/parse.rs` (`decrypt_kdbx4_with`): when the buffer is much larger than
  the XML (capacity over twice the XML and over 64 KiB: the inner header attachments dominate),
  the XML is copied into a buffer of its own and the payload buffer is zeroized and freed before
  the database is built; otherwise the XML is moved down with `drain` as before (§1). After the
  `drain` the spare capacity is zeroized at once, because `get_xml` hands the buffer out of its
  `Zeroizing`. The encrypted payload is dropped as soon as it is decrypted.
- Deleting. `db/types/mod.rs`: `Database::refresh_attachment_refs_batch` (the recount of
  `refresh_attachment_refs` for a set of attachments in one pass over the entries) and
  `Database::remove_entries_and_groups_bulk` (removes entries and groups, their custom icon
  back-references, history versions included, the `last_top_visible_entry` hints and the
  `Meta` group UUIDs that named them, then recounts the attachments they used).
  `db/types/group.rs`: `GroupMut::remove` collects the subtree and calls it (upstream:
  `EntryMut::remove` per entry and a recursive call per child group, each scanning all groups
  and attachments); new public `GroupMut::clear_contents` removes everything inside a group but
  keeps the group (`aegis-core` uses it to empty the recycle bin). `db/types/entry.rs`
  (`EntryMut::remove`): several attachments are recounted with the batch function. Same result
  as before, fewer passes. Mechanical: icon back-reference sets use `remove` instead of
  `retain`, the `last_top_visible_entry` loop iterates `values_mut()`.
- Tests: `kdbx3::tests::truncated_kdbx3_outer_header_fields_return_error`,
  `kdbx4::parse::tests` (2), `variant_dictionary_tests::invalid_value_lengths_return_error_instead_of_panicking`,
  `timestamp::tests::test_deserialize_odd_lengths_and_overflow_timestamps_never_panic`,
  `times::tests::test_empty_and_malformed_expiry_time_never_panic`,
  `meta::tests::test_deserialize_custom_data_keeps_base64_looking_strings` (two older `meta`
  tests now expect a string where they expected `Binary`). No regression test in
  `tests/regressions.rs`.
