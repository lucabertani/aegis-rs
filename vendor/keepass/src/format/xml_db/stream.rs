//! Aegis addition (not in upstream keepass 0.17.0, step 4.13): reads the XML document into the
//! database while it is deserialized, one entry at a time.
//!
//! Upstream deserializes the whole document into the tree of `xml_db` types first and converts
//! it afterwards ([super::KeePassFile::xml_to_db]). With 5,000 entries that tree took about 5 MB
//! on top of the model, and its small blocks, freed only at the end and mixed with the model's
//! own, stayed in the process as freed but not returned memory (about 2 MB of working set).
//!
//! Here `KeePassFile`, `Root` and every `Group` are visited element by element: `Meta` is read
//! and converted as soon as it is complete (its protected `Binaries` are decrypted then, as
//! before), a group is added to the database at its `UUID`, and each `Entry` is deserialized with
//! the same [Entry] type as before and converted at once. The protected values are decrypted in
//! document order, as in the tree reader, so the inner stream gives the same bytes. The group's
//! own fields are collected in a [Group] without children and applied with the same code as the
//! tree reader ([Group::apply_fields]).
//!
//! Only used for documents in the order of the schema (`unknown::Extracted::canonical`); any
//! other document goes through the tree reader, unchanged.

use std::{collections::HashMap, fmt, str::FromStr};

use indexmap::IndexMap;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use serde::Deserialize;

use crate::{
    crypt::ciphers::Cipher,
    db::{Attachment, AttachmentId, CustomIcon, CustomIconId, Database, EntryId, GroupId, Value},
    format::xml_db::{
        custom_serde::{cs_opt_bool, cs_opt_fromstr, cs_opt_string},
        entry::{Entry, UnprotectError},
        group::Group,
        meta::{CustomData, Meta},
        times::Times,
        DeletedObjects, MetaParts, ParseXmlError, UUID,
    },
};

/// Reads `text` (a canonical document, see the module documentation) into a database.
pub(crate) fn parse(
    text: &str,
    header_attachments: Vec<Value<Vec<u8>>>,
    inner_decryptor: &mut dyn Cipher,
) -> Result<Database, ParseXmlError> {
    let mut ctx = Ctx {
        decryptor: inner_decryptor,
        header_attachments: Some(header_attachments),
        attachments: HashMap::new(),
        custom_icons: IndexMap::new(),
        meta: None,
        db: None,
        failed: None,
        keys: Default::default(),
    };
    let mut deserializer = quick_xml::de::Deserializer::from_str(text);
    let read = FileSeed { ctx: &mut ctx }.deserialize(&mut deserializer);
    // a conversion error is reported as itself, not as the XML error that stopped the reader
    if let Some(failed) = ctx.failed.take() {
        return Err(failed.into());
    }
    read?;

    let mut db = ctx
        .db
        .take()
        .ok_or_else(|| ParseXmlError::Xml(de::Error::missing_field("Root")))?;
    db.attachments = std::mem::take(&mut ctx.attachments);
    db.custom_icons = std::mem::take(&mut ctx.custom_icons);
    // the custom icons' back-references, from the icons set on the entries and groups
    db.rebuild_custom_icon_refs();
    Ok(db)
}

/// What the visitors share while the document is read.
struct Ctx<'a> {
    decryptor: &'a mut dyn Cipher,
    /// taken when `Meta` is converted
    header_attachments: Option<Vec<Value<Vec<u8>>>>,
    attachments: HashMap<AttachmentId, Attachment>,
    custom_icons: IndexMap<CustomIconId, CustomIcon>,
    /// the converted metadata, until the root group creates the database
    meta: Option<crate::db::Meta>,
    db: Option<Database>,
    /// the conversion error that stopped the reader
    failed: Option<UnprotectError>,
    /// one allocation per field or attachment name
    keys: crate::db::KeyInterner,
}

impl Ctx<'_> {
    /// Keeps `error` to report it and gives the reader an error to stop with.
    fn fail<E: de::Error>(&mut self, error: UnprotectError) -> E {
        let message = error.to_string();
        self.failed = Some(error);
        E::custom(message)
    }

    fn read_meta(&mut self, meta: Meta) -> Result<(), UnprotectError> {
        let header_attachments = self.header_attachments.take().unwrap_or_default();
        let parts = MetaParts::from_xml(meta, &mut *self.decryptor, header_attachments)?;
        self.attachments = parts.attachments;
        self.custom_icons = parts.custom_icons;
        self.meta = Some(parts.meta);
        Ok(())
    }

    fn database(&mut self) -> Result<&mut Database, &'static str> {
        self.db.as_mut().ok_or("group outside the root group")
    }

    /// Adds the group `id` under `parent` (`None`: the root group, which creates the database).
    fn add_group<E: de::Error>(&mut self, parent: Option<GroupId>, id: GroupId) -> Result<(), E> {
        match parent {
            None => {
                let meta = self
                    .meta
                    .take()
                    .ok_or_else(|| E::custom("the Root element comes before Meta"))?;
                let mut db = Database::new_with_root_id(id);
                db.meta = meta;
                self.db = Some(db);
                Ok(())
            }
            Some(parent) => {
                let db = self.database().map_err(E::custom)?;
                let added = match db.group_mut(parent) {
                    Some(mut group) => group.add_group_with_id(id).map(|_| ()),
                    None => return Err(E::custom("parent group not found")),
                };
                added.map_err(|e| self.fail(e.into()))
            }
        }
    }

    /// Adds `entry` under the group `parent` and converts it (fields decrypted, history).
    fn add_entry<E: de::Error>(&mut self, parent: GroupId, entry: Entry) -> Result<(), E> {
        let Ctx {
            decryptor,
            attachments,
            custom_icons,
            db,
            keys,
            ..
        } = self;
        let db = db.as_mut().ok_or_else(|| E::custom("entry outside the root group"))?;
        let converted = match db.group_mut(parent) {
            Some(mut group) => group
                .add_entry_with_id(EntryId::from_uuid(entry.uuid.0))
                .map_err(UnprotectError::from)
                .and_then(|target| entry.xml_to_db_handle(target, attachments, custom_icons, &mut **decryptor, keys)),
            None => return Err(E::custom("parent group not found")),
        };
        converted.map_err(|e| self.fail(e))
    }

    /// Moves the own fields collected in `head` into the group `id`.
    fn finish_group<E: de::Error>(&mut self, id: GroupId, head: Group) -> Result<(), E> {
        let Ctx { custom_icons, db, .. } = self;
        let db = db.as_mut().ok_or_else(|| E::custom("group outside the root group"))?;
        let mut group = db.group_mut(id).ok_or_else(|| E::custom("group not found"))?;
        head.apply_fields(&mut group, custom_icons);
        Ok(())
    }
}

// Wrappers that deserialize one value the way the derived `Group` does with `with = ..`.

#[derive(Deserialize)]
#[serde(transparent, bound = "T: Deserialize<'de>")]
struct OptString<T>(#[serde(with = "cs_opt_string")] Option<T>);

#[derive(Deserialize)]
#[serde(transparent)]
struct OptBool(#[serde(with = "cs_opt_bool")] Option<bool>);

#[derive(Deserialize)]
#[serde(transparent, bound = "T: FromStr, <T as FromStr>::Err: fmt::Display")]
struct OptFromStr<T>(#[serde(with = "cs_opt_fromstr")] Option<T>);

#[derive(Deserialize)]
#[serde(field_identifier)]
enum FileKey {
    Meta,
    Root,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
#[serde(field_identifier)]
enum RootKey {
    Group,
    DeletedObjects,
    #[serde(other)]
    Other,
}

/// The children of `<Group>` (names as in [Group]).
#[derive(Deserialize)]
#[serde(field_identifier)]
enum GroupKey {
    #[serde(rename = "UUID")]
    Uuid,
    Name,
    Notes,
    Tags,
    #[serde(rename = "IconID")]
    IconId,
    #[serde(rename = "CustomIconUUID")]
    CustomIconUuid,
    Times,
    IsExpanded,
    DefaultAutoTypeSequence,
    EnableAutoType,
    EnableSearching,
    LastTopVisibleEntry,
    CustomData,
    PreviousParentGroup,
    Group,
    Entry,
    /// text directly inside a group (the tree reader refuses it too: it is not a group or entry)
    #[serde(rename = "$text")]
    Text,
    #[serde(other)]
    Other,
}

struct FileSeed<'c, 'a> {
    ctx: &'c mut Ctx<'a>,
}

impl<'de> DeserializeSeed<'de> for FileSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_struct("KeePassFile", &["Meta", "Root"], self)
    }
}

impl<'de> Visitor<'de> for FileSeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a KeePassFile element")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut meta, mut root) = (false, false);
        while let Some(key) = map.next_key::<FileKey>()? {
            match key {
                FileKey::Meta if meta => return Err(de::Error::duplicate_field("Meta")),
                FileKey::Meta => {
                    meta = true;
                    let value: Meta = map.next_value()?;
                    if let Err(e) = self.ctx.read_meta(value) {
                        return Err(self.ctx.fail(e));
                    }
                }
                FileKey::Root if root => return Err(de::Error::duplicate_field("Root")),
                FileKey::Root => {
                    root = true;
                    map.next_value_seed(RootSeed { ctx: &mut *self.ctx })?;
                }
                FileKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if !meta {
            return Err(de::Error::missing_field("Meta"));
        }
        if !root {
            return Err(de::Error::missing_field("Root"));
        }
        Ok(())
    }
}

struct RootSeed<'c, 'a> {
    ctx: &'c mut Ctx<'a>,
}

impl<'de> DeserializeSeed<'de> for RootSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_struct("Root", &["Group", "DeletedObjects"], self)
    }
}

impl<'de> Visitor<'de> for RootSeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Root element")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut group, mut deleted) = (false, None::<Option<DeletedObjects>>);
        while let Some(key) = map.next_key::<RootKey>()? {
            match key {
                RootKey::Group if group => return Err(de::Error::duplicate_field("Group")),
                RootKey::Group => {
                    group = true;
                    map.next_value_seed(GroupSeed {
                        ctx: &mut *self.ctx,
                        parent: None,
                    })?;
                }
                RootKey::DeletedObjects if deleted.is_some() => {
                    return Err(de::Error::duplicate_field("DeletedObjects"))
                }
                RootKey::DeletedObjects => deleted = Some(map.next_value()?),
                RootKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if !group {
            return Err(de::Error::missing_field("Group"));
        }
        if let Some(Some(deleted)) = deleted {
            if let Some(db) = self.ctx.db.as_mut() {
                db.deleted_objects = deleted.into_db();
            }
        }
        Ok(())
    }
}

struct GroupSeed<'c, 'a> {
    ctx: &'c mut Ctx<'a>,
    /// `None` for the root group
    parent: Option<GroupId>,
}

impl<'de> DeserializeSeed<'de> for GroupSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_struct("Group", GROUP_FIELDS, self)
    }
}

const GROUP_FIELDS: &[&str] = &[
    "UUID",
    "Name",
    "Notes",
    "Tags",
    "IconID",
    "CustomIconUUID",
    "Times",
    "IsExpanded",
    "DefaultAutoTypeSequence",
    "EnableAutoType",
    "EnableSearching",
    "LastTopVisibleEntry",
    "CustomData",
    "PreviousParentGroup",
    "Group",
    "Entry",
];

/// Sets `slot` once; a second element of the same name is an error, as for a derived struct.
fn once<T, E: de::Error>(slot: &mut Option<T>, value: T, name: &'static str) -> Result<(), E> {
    if slot.is_some() {
        return Err(E::duplicate_field(name));
    }
    *slot = Some(value);
    Ok(())
}

impl<'de> Visitor<'de> for GroupSeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Group element")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut id: Option<GroupId> = None;
        let mut uuid: Option<UUID> = None;
        let mut name: Option<String> = None;
        let mut notes: Option<Option<String>> = None;
        let mut tags: Option<Option<String>> = None;
        let mut icon_id: Option<Option<usize>> = None;
        let mut custom_icon_uuid: Option<Option<UUID>> = None;
        let mut times: Option<Option<Times>> = None;
        let mut is_expanded: Option<Option<bool>> = None;
        let mut default_auto_type_sequence: Option<Option<String>> = None;
        let mut enable_auto_type: Option<Option<bool>> = None;
        let mut enable_searching: Option<Option<bool>> = None;
        let mut last_top_visible_entry: Option<Option<UUID>> = None;
        let mut custom_data: Option<Option<CustomData>> = None;
        let mut previous_parent_group: Option<Option<UUID>> = None;

        while let Some(key) = map.next_key::<GroupKey>()? {
            match key {
                GroupKey::Uuid => {
                    let value: UUID = map.next_value()?;
                    once(&mut uuid, value, "UUID")?;
                    let group = GroupId::from_uuid(value.0);
                    self.ctx.add_group(self.parent, group)?;
                    id = Some(group);
                }
                GroupKey::Name => once(&mut name, map.next_value()?, "Name")?,
                GroupKey::Notes => once(&mut notes, map.next_value::<OptString<String>>()?.0, "Notes")?,
                GroupKey::Tags => once(&mut tags, map.next_value::<OptString<String>>()?.0, "Tags")?,
                GroupKey::IconId => once(&mut icon_id, map.next_value::<OptFromStr<usize>>()?.0, "IconID")?,
                GroupKey::CustomIconUuid => once(&mut custom_icon_uuid, map.next_value()?, "CustomIconUUID")?,
                GroupKey::Times => once(&mut times, map.next_value()?, "Times")?,
                GroupKey::IsExpanded => once(&mut is_expanded, map.next_value::<OptBool>()?.0, "IsExpanded")?,
                GroupKey::DefaultAutoTypeSequence => once(
                    &mut default_auto_type_sequence,
                    map.next_value::<OptString<String>>()?.0,
                    "DefaultAutoTypeSequence",
                )?,
                GroupKey::EnableAutoType => {
                    once(&mut enable_auto_type, map.next_value::<OptBool>()?.0, "EnableAutoType")?
                }
                GroupKey::EnableSearching => {
                    once(&mut enable_searching, map.next_value::<OptBool>()?.0, "EnableSearching")?
                }
                GroupKey::LastTopVisibleEntry => once(
                    &mut last_top_visible_entry,
                    map.next_value::<OptString<UUID>>()?.0,
                    "LastTopVisibleEntry",
                )?,
                GroupKey::CustomData => once(&mut custom_data, map.next_value()?, "CustomData")?,
                GroupKey::PreviousParentGroup => {
                    once(&mut previous_parent_group, map.next_value()?, "PreviousParentGroup")?
                }
                GroupKey::Group => {
                    let parent = id.ok_or_else(|| de::Error::custom("a group comes before its UUID"))?;
                    map.next_value_seed(GroupSeed {
                        ctx: &mut *self.ctx,
                        parent: Some(parent),
                    })?;
                }
                GroupKey::Entry => {
                    let parent = id.ok_or_else(|| de::Error::custom("an entry comes before its group's UUID"))?;
                    let entry: Entry = map.next_value()?;
                    self.ctx.add_entry(parent, entry)?;
                }
                GroupKey::Text => return Err(de::Error::custom("text directly inside a Group element")),
                GroupKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }

        let (Some(id), Some(uuid)) = (id, uuid) else {
            return Err(de::Error::missing_field("UUID"));
        };
        let name = name.ok_or_else(|| de::Error::missing_field("Name"))?;
        let head = Group {
            uuid,
            name,
            notes: notes.flatten(),
            tags: tags.flatten(),
            icon_id: icon_id.flatten(),
            custom_icon_uuid: custom_icon_uuid.flatten(),
            times: times.flatten(),
            is_expanded: is_expanded.flatten(),
            default_auto_type_sequence: default_auto_type_sequence.flatten(),
            enable_auto_type: enable_auto_type.flatten(),
            enable_searching: enable_searching.flatten(),
            last_top_visible_entry: last_top_visible_entry.flatten(),
            custom_data: custom_data.flatten(),
            children: Vec::new(),
            previous_parent_group: previous_parent_group.flatten(),
            unknown_xml: None,
        };
        self.ctx.finish_group(id, head)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::path::PathBuf;

    use crate::{
        config::{DatabaseVersion, InnerCipherConfig},
        db::Database,
        format::xml_db::{entry::UnprotectError, ParseXmlError},
        format::{
            kdbx3::decrypt_kdbx3,
            kdbx4::{decrypt_kdbx4, decrypt_kdbx4_with, OpenKey},
            xml_db::{parse_xml_with, unknown},
        },
        DatabaseKey,
    };

    fn testdata() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
    }

    fn key(password: &str, keyfile: bool) -> DatabaseKey {
        let key = DatabaseKey::new().with_password(password);
        if keyfile {
            key.with_keyfile(&mut std::fs::File::open(testdata().join("spike.keyx")).unwrap())
                .unwrap()
        } else {
            key
        }
    }

    /// Same database, and the same order of groups, entries and fields, which `==` does not look
    /// at (`IndexSet` and `OrderedMap` equality ignore order).
    fn assert_same(streamed: &Database, tree: &Database) {
        assert_eq!(streamed, tree);
        for (id, group) in &tree.groups {
            let other = &streamed.groups[id];
            assert!(group.groups.iter().eq(other.groups.iter()), "group order");
            assert!(group.entries.iter().eq(other.entries.iter()), "entry order");
        }
        for (id, entry) in &tree.entries {
            let other = &streamed.entries[id];
            let versions = std::iter::once(&**entry).chain(entry.history.iter().flat_map(|h| h.entries.iter()));
            let others = std::iter::once(&**other).chain(other.history.iter().flat_map(|h| h.entries.iter()));
            for (a, b) in versions.zip(others) {
                assert!(a.fields.keys().eq(b.fields.keys()), "field order");
                assert!(a.attachments.keys().eq(b.attachments.keys()), "attachment order");
            }
        }
    }

    /// Reads one `testdata/` file with the streaming reader and with the tree reader (two
    /// decryptions, so that each reader gets an inner stream from its start) and compares.
    fn compare(name: &str, password: &str, keyfile: bool) {
        let data = std::fs::read(testdata().join(name)).unwrap();
        let key = key(password, keyfile);
        let (streamed, tree) = match DatabaseVersion::parse(&data).unwrap() {
            DatabaseVersion::KDB4(_) => {
                let first = decrypt_kdbx4(&data, &key).unwrap();
                let derived = OpenKey::Transformed(first.derived_key.transformed_key());
                let second = decrypt_kdbx4_with(&data, derived).unwrap();
                assert!(unknown::extract(&first.xml).unwrap().canonical, "{} is read by the tree reader", name);
                let (mut a, mut b) = (first.inner_decryptor, second.inner_decryptor);
                (
                    parse_xml_with(&first.xml, first.header_attachments, &mut *a, true).unwrap(),
                    parse_xml_with(&second.xml, second.header_attachments, &mut *b, false).unwrap(),
                )
            }
            DatabaseVersion::KDB3(_) => {
                let (_, mut a, xml_a) = decrypt_kdbx3(&data, &key).unwrap();
                let (_, mut b, xml_b) = decrypt_kdbx3(&data, &key).unwrap();
                assert!(unknown::extract(&xml_a).unwrap().canonical, "{} is read by the tree reader", name);
                (
                    parse_xml_with(&xml_a, Vec::new(), &mut *a, true).unwrap(),
                    parse_xml_with(&xml_b, Vec::new(), &mut *b, false).unwrap(),
                )
            }
            _ => unreachable!("only KDBX 3 and 4 in testdata"),
        };
        assert_same(&streamed, &tree);
    }

    #[test]
    fn streaming_reads_the_testdata_files_as_the_tree_reader() {
        compare("small-aes.kdbx", "spike-test-pw-1", false);
        compare("medium-aes.kdbx", "spike-test-pw-1", false);
        compare("large-aes.kdbx", "spike-test-pw-1", false);
        compare("xc-ref-v40.kdbx", "spike-ref-pw", false);
        compare("xc-ref-aes.kdbx", "spike-ref-pw", false);
        compare("xc-ref-shared.kdbx", "spike-ref-pw", false);
        compare("xc-ref-keyfile.kdbx", "spike-ref-kf", true);
        compare("aegis-unknown.kdbx", "aegis-unknown-pw", false);
    }

    #[test]
    #[ignore = "Argon2 64 MiB is slow in a debug build: cargo test --release -p keepass --lib stream -- --ignored"]
    fn streaming_reads_the_argon2_testdata_files_as_the_tree_reader() {
        compare("small-argon2id.kdbx", "spike-test-pw-1", false);
        compare("small-keyfile.kdbx", "spike-test-pw-keyfile", true);
        compare("medium-argon2id.kdbx", "spike-test-pw-1", false);
        compare("large-argon2id.kdbx", "spike-test-pw-1", false);
        compare("xc-ref-argon2.kdbx", "spike-ref-pw", false);
    }

    fn plain(xml: &str, streaming: bool) -> Result<Database, ParseXmlError> {
        let mut cipher = InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
        parse_xml_with(xml.as_bytes(), Vec::new(), &mut *cipher, streaming)
    }

    #[test]
    fn the_unknown_elements_fixture_reads_the_same() {
        let xml = unknown::tests::fixture_xml();
        assert!(unknown::extract(xml.as_bytes()).unwrap().canonical);
        assert_same(&plain(&xml, true).unwrap(), &plain(&xml, false).unwrap());
    }

    const GROUP: &str = "AAECAwQFBgcICQoLDA0ODw==";
    /// a group with an entry `ENTRY` twice
    const TWICE: &str = concat!(
        "<Group><UUID>AAECAwQFBgcICQoLDA0ODw==</UUID><Name>r</Name>",
        "<Entry><UUID>ICEiIyQlJicoKSorLC0uLw==</UUID></Entry>",
        "<Entry><UUID>ICEiIyQlJicoKSorLC0uLw==</UUID></Entry></Group>",
    );
    const ENTRY: &str = "ICEiIyQlJicoKSorLC0uLw==";

    fn document(root: &str) -> String {
        format!("<KeePassFile><Meta><Generator>t</Generator></Meta><Root>{root}</Root></KeePassFile>")
    }

    #[test]
    fn a_document_out_of_schema_order_is_read_by_the_tree_reader() {
        // the group's UUID after its entry, and Root before Meta: both still read, as before
        let late_uuid = document(&format!(
            "<Group><Name>r</Name><Entry><UUID>{ENTRY}</UUID></Entry><UUID>{GROUP}</UUID></Group>"
        ));
        let root_first = format!(
            "<KeePassFile><Root><Group><UUID>{GROUP}</UUID><Name>r</Name></Group></Root><Meta></Meta></KeePassFile>"
        );
        for xml in [late_uuid, root_first] {
            assert!(!unknown::extract(xml.as_bytes()).unwrap().canonical, "{}", xml);
            let db = plain(&xml, true).unwrap();
            assert_eq!(db, plain(&xml, false).unwrap());
        }
        let late = plain(
            &document(&format!(
                "<Group><Name>r</Name><Entry><UUID>{ENTRY}</UUID></Entry><UUID>{GROUP}</UUID></Group>"
            )),
            true,
        )
        .unwrap();
        assert_eq!(late.num_entries(), 1);
    }

    #[test]
    fn streaming_refuses_what_the_tree_reader_refuses() {
        let cases = [
            // no group name, duplicate entry, duplicate group name, text inside a group
            document(&format!("<Group><UUID>{GROUP}</UUID></Group>")),
            document(TWICE),
            document(&format!("<Group><UUID>{GROUP}</UUID><Name>r</Name><Name>s</Name></Group>")),
            document(&format!("<Group><UUID>{GROUP}</UUID><Name>r</Name>text</Group>")),
        ];
        for xml in cases {
            assert!(unknown::extract(xml.as_bytes()).unwrap().canonical, "{}", xml);
            assert!(plain(&xml, false).is_err(), "tree reader accepted {}", xml);
            assert!(plain(&xml, true).is_err(), "streaming reader accepted {}", xml);
        }
    }

    #[test]
    fn a_duplicate_entry_is_reported_as_such() {
        let xml = document(TWICE);
        let err = plain(&xml, true).unwrap_err();
        assert!(
            matches!(
                err,
                ParseXmlError::Unprotect(UnprotectError::DuplicateEntryId(_))
            ),
            "{:?}",
            err
        );
    }
}
