//! Aegis addition (not in upstream keepass 0.17.0): keeps XML elements this crate does not model,
//! so that a file written by a newer KeePass/KeePassXC (or a plugin) neither fails to open nor
//! loses them on save.
//!
//! Before the XML goes to serde, [extract] walks it once and cuts out every *unknown direct
//! child* of `KeePassFile`, `Meta`, `Root`, `Group` and `Entry` (also history versions), keeping
//! each one as raw XML text together with its owner. The rest of the document then parses as
//! before. Unknown children of `Group` used to make the file unopenable (serde's `$value` list
//! only accepts `Group` and `Entry`); unknown children elsewhere were dropped silently.
//!
//! On save each owner gets one `<AegisUnknownXml>` placeholder element (the raw XML, escaped as
//! text by the serializer); [inject] replaces the placeholders with the raw XML. The preserved
//! elements end up as the last children of their owner, in their original order.
//!
//! Not covered (still dropped on save, as upstream): unknown children of any other element
//! (`Times`, `String`, `Binary`, `AutoType`, `Association`, `History`, `CustomData`, `Item`,
//! `MemoryProtection`, `CustomIcons`, `Icon`, `Binaries`, `DeletedObjects`, `DeletedObject`) and
//! unknown attributes on any element. `Meta/HeaderHash` (KDBX 3) is known and dropped on purpose:
//! it is a hash of the old file header and would be wrong in the new file.
//!
//! An unknown element that contains a protected value (`Protected="True"`) is refused: its value
//! is encrypted with the inner stream at a position this crate cannot account for, so it could
//! be neither decrypted nor written back correctly.

use std::convert::TryFrom;

use base64::{engine::general_purpose as base64_engine, Engine as _};
use quick_xml::{
    events::{BytesStart, Event},
    reader::Reader,
};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(feature = "save_kdbx4")]
use crate::secure::SecretString;
use crate::db::{Database, EntryId, GroupId};

#[cfg(feature = "save_kdbx4")]
/// Name of the placeholder element written in place of the preserved XML of one owner.
pub(crate) const PLACEHOLDER: &str = "AegisUnknownXml";

/// Unknown XML elements stored on the database itself (owners that are not an entry or a group).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct UnknownXml {
    pub(crate) file: Vec<String>,
    pub(crate) meta: Vec<String>,
    pub(crate) root: Vec<String>,
}

/// Errors from looking for unknown elements in the XML document
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum UnknownXmlError {
    /// The XML document is malformed
    #[error("XML error while looking for unknown elements: {0}")]
    Xml(#[from] quick_xml::Error),

    /// An unknown element contains a protected value, which can be neither decrypted nor kept
    #[error("unknown XML element <{0}> contains a protected value")]
    Protected(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Meta,
    Root,
    Group,
    Entry { history_index: Option<usize> },
    History,
}

struct Frame {
    kind: Kind,
    uuid: Option<Uuid>,
    history_count: usize,
    fragments: Vec<String>,
    /// a `UUID` child was met (empty or not)
    seen_uuid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Owner {
    File,
    Meta,
    Root,
    Group(Uuid),
    Entry(Uuid, Option<usize>),
}

enum Child {
    /// a container whose children are inspected too
    Track(Kind),
    /// the `UUID` of a group or entry: read it, it keys the owner
    Uuid,
    /// a known element: left to serde
    Known,
    /// not modelled by this crate: cut out and kept
    Unknown,
}

const META_KNOWN: &[&str] = &[
    "Generator",
    "HeaderHash",
    "SettingsChanged",
    "DatabaseName",
    "DatabaseNameChanged",
    "DatabaseDescription",
    "DatabaseDescriptionChanged",
    "DefaultUserName",
    "DefaultUserNameChanged",
    "MaintenanceHistoryDays",
    "Color",
    "MasterKeyChanged",
    "MasterKeyChangeRec",
    "MasterKeyChangeForce",
    "MemoryProtection",
    "CustomIcons",
    "RecycleBinEnabled",
    "RecycleBinUUID",
    "RecycleBinChanged",
    "EntryTemplatesGroup",
    "EntryTemplatesGroupChanged",
    "LastSelectedGroup",
    "LastTopVisibleGroup",
    "HistoryMaxItems",
    "HistoryMaxSize",
    "Binaries",
    "CustomData",
];

const GROUP_KNOWN: &[&str] = &[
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
];

const ENTRY_KNOWN: &[&str] = &[
    "IconID",
    "CustomIconUUID",
    "ForegroundColor",
    "BackgroundColor",
    "OverrideURL",
    "Tags",
    "Times",
    "String",
    "Binary",
    "AutoType",
    "CustomData",
    "QualityCheck",
    "PreviousParentGroup",
];

fn classify(parent: Kind, name: &str) -> Child {
    match parent {
        Kind::File => match name {
            "Meta" => Child::Track(Kind::Meta),
            "Root" => Child::Track(Kind::Root),
            _ => Child::Unknown,
        },
        Kind::Meta if META_KNOWN.contains(&name) => Child::Known,
        Kind::Root => match name {
            "Group" => Child::Track(Kind::Group),
            "DeletedObjects" => Child::Known,
            _ => Child::Unknown,
        },
        Kind::Group => match name {
            "UUID" => Child::Uuid,
            "Group" => Child::Track(Kind::Group),
            "Entry" => Child::Track(Kind::Entry { history_index: None }),
            _ if GROUP_KNOWN.contains(&name) => Child::Known,
            _ => Child::Unknown,
        },
        Kind::Entry { history_index } => match name {
            "UUID" => Child::Uuid,
            "History" if history_index.is_none() => Child::Track(Kind::History),
            "History" => Child::Known,
            _ if ENTRY_KNOWN.contains(&name) => Child::Known,
            _ => Child::Unknown,
        },
        // `History` only holds `Entry` elements; anything else is left to serde (which drops it)
        Kind::History => match name {
            "Entry" => Child::Track(Kind::Entry { history_index: None }),
            _ => Child::Known,
        },
        Kind::Meta => Child::Unknown,
    }
}

fn is_protected(e: &BytesStart<'_>) -> bool {
    e.attributes().flatten().any(|a| {
        a.key.as_ref() == "Protected" && (a.value.eq_ignore_ascii_case("true") || a.value.as_ref() == "1")
    })
}

fn element_name(e: &BytesStart<'_>) -> String {
    e.name().as_ref().to_string()
}

/// The XML document with the unknown elements cut out, and the cut-out elements by owner.
pub(crate) struct Extracted<'a> {
    original: &'a [u8],
    /// the filtered copy, when something was cut out (zeroized on drop)
    filtered: Option<Zeroizing<Vec<u8>>>,
    pub(crate) unknown: Vec<(Owner, Vec<String>)>,
    /// Aegis (step 4.13): the document has the shape the streaming reader (`super::stream`)
    /// relies on, as the KeePass schema prescribes and KeePass and KeePassXC write it: under
    /// `KeePassFile`, one `Meta` and then one `Root`; under `Root`, one `Group`; in every `Group`,
    /// its `UUID` before any child `Group` or `Entry`. Otherwise the document is read as a whole
    /// tree first, as before.
    pub(crate) canonical: bool,
}

impl Extracted<'_> {
    pub(crate) fn xml(&self) -> &[u8] {
        match &self.filtered {
            Some(filtered) => filtered,
            None => self.original,
        }
    }
}

fn pos(reader: &Reader<&[u8]>) -> usize {
    usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX)
}

/// Finds and cuts out the unknown elements of `data` (see the module documentation).
pub(crate) fn extract(data: &[u8]) -> Result<Extracted<'_>, UnknownXmlError> {
    let mut reader = Reader::from_reader(data);
    let mut stack: Vec<Frame> = Vec::new();
    let mut cut: Vec<(usize, usize)> = Vec::new();
    let mut unknown: Vec<(Owner, Vec<String>)> = Vec::new();
    let mut top_level: Vec<Kind> = Vec::new();
    let mut root_groups = 0usize;
    let mut canonical = true;

    loop {
        let start = pos(&reader);
        let event = reader.read_event()?;
        let (e, is_empty) = match event {
            Event::Start(e) => (e, false),
            Event::Empty(e) => (e, true),
            Event::End(_) => {
                if let Some(frame) = stack.pop() {
                    let owner = match frame.kind {
                        Kind::File => Some(Owner::File),
                        Kind::Meta => Some(Owner::Meta),
                        Kind::Root => Some(Owner::Root),
                        Kind::Group => frame.uuid.map(Owner::Group),
                        Kind::Entry { history_index } => frame.uuid.map(|u| Owner::Entry(u, history_index)),
                        Kind::History => None,
                    };
                    if let (Some(owner), false) = (owner, frame.fragments.is_empty()) {
                        unknown.push((owner, frame.fragments));
                    }
                }
                continue;
            }
            Event::Eof => break,
            _ => continue,
        };

        let parent = match stack.last_mut() {
            Some(parent) => parent,
            None => {
                if !is_empty && e.name().as_ref() == "KeePassFile" {
                    stack.push(Frame {
                        kind: Kind::File,
                        uuid: None,
                        history_count: 0,
                        fragments: Vec::new(),
                        seen_uuid: false,
                    });
                }
                continue;
            }
        };

        match (parent.kind, e.name().as_ref()) {
            (Kind::File, "Meta") => top_level.push(Kind::Meta),
            (Kind::File, "Root") => top_level.push(Kind::Root),
            (Kind::Root, "Group") => root_groups += 1,
            (Kind::Group, "UUID") => parent.seen_uuid = true,
            (Kind::Group, "Group" | "Entry") if !parent.seen_uuid => canonical = false,
            _ => {}
        }

        match classify(parent.kind, e.name().as_ref()) {
            Child::Track(kind) if !is_empty => {
                let kind = match (parent.kind, kind) {
                    (Kind::History, Kind::Entry { .. }) => {
                        parent.history_count += 1;
                        Kind::Entry {
                            history_index: Some(parent.history_count - 1),
                        }
                    }
                    _ => kind,
                };
                stack.push(Frame {
                    kind,
                    uuid: None,
                    history_count: 0,
                    fragments: Vec::new(),
                    seen_uuid: false,
                });
            }
            Child::Track(_) | Child::Known => {
                if !is_empty {
                    reader.read_to_end(e.name())?;
                }
            }
            Child::Uuid => {
                if !is_empty {
                    let text = reader.read_text(e.name())?;
                    let s: &str = text.as_ref();
                    let uuid = base64_engine::STANDARD
                        .decode(s.trim())
                        .ok()
                        .and_then(|b| Uuid::from_slice(&b).ok());
                    parent.uuid = uuid;
                }
            }
            Child::Unknown => {
                if is_protected(&e) {
                    return Err(UnknownXmlError::Protected(element_name(&e)));
                }
                if !is_empty {
                    // walk the subtree to refuse protected values anywhere inside it
                    let mut depth = 1usize;
                    while depth > 0 {
                        match reader.read_event()? {
                            Event::Start(inner) => {
                                if is_protected(&inner) {
                                    return Err(UnknownXmlError::Protected(element_name(&e)));
                                }
                                depth += 1;
                            }
                            Event::Empty(inner) => {
                                if is_protected(&inner) {
                                    return Err(UnknownXmlError::Protected(element_name(&e)));
                                }
                            }
                            Event::End(_) => depth -= 1,
                            Event::Eof => break,
                            _ => {}
                        }
                    }
                }
                let end = pos(&reader);
                let raw = data.get(start..end).unwrap_or_default();
                parent.fragments.push(String::from_utf8_lossy(raw).into_owned());
                cut.push((start, end));
            }
        }
    }

    let canonical = canonical && top_level == [Kind::Meta, Kind::Root] && root_groups == 1;

    if cut.is_empty() {
        return Ok(Extracted {
            original: data,
            filtered: None,
            unknown,
            canonical,
        });
    }

    let mut filtered = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut last = 0;
    for (start, end) in cut {
        filtered.extend_from_slice(data.get(last..start).unwrap_or_default());
        last = end;
    }
    filtered.extend_from_slice(data.get(last..).unwrap_or_default());

    Ok(Extracted {
        original: data,
        filtered: Some(filtered),
        unknown,
        canonical,
    })
}

/// Stores the elements found by [extract] on their owners in the parsed database.
pub(crate) fn attach(db: &mut Database, unknown: Vec<(Owner, Vec<String>)>) {
    for (owner, mut fragments) in unknown {
        match owner {
            Owner::File => db.unknown_xml.file.append(&mut fragments),
            Owner::Meta => db.unknown_xml.meta.append(&mut fragments),
            Owner::Root => db.unknown_xml.root.append(&mut fragments),
            Owner::Group(uuid) => {
                if let Some(group) = db.groups.get_mut(&GroupId::from_uuid(uuid)) {
                    group.unknown_xml.append(&mut fragments);
                }
            }
            Owner::Entry(uuid, history_index) => {
                if let Some(entry) = db.entries.get_mut(&EntryId::from_uuid(uuid)) {
                    let target = match history_index {
                        None => Some(&mut **entry),
                        Some(i) => entry.history.as_mut().and_then(|h| h.entries.get_mut(i)),
                    };
                    if let Some(target) = target {
                        target.unknown_xml.append(&mut fragments);
                    }
                }
            }
        }
    }
}

#[cfg(feature = "save_kdbx4")]
/// Placeholder value for an owner's preserved elements (`None` when there are none).
pub(crate) fn placeholder(fragments: &[String]) -> Option<String> {
    if fragments.is_empty() {
        None
    } else {
        Some(fragments.concat())
    }
}

#[cfg(feature = "save_kdbx4")]
/// Replaces each `<AegisUnknownXml>escaped</AegisUnknownXml>` of the serialized document with
/// the raw XML it carries.
pub(crate) fn inject(xml: SecretString) -> Result<SecretString, quick_xml::escape::EscapeError> {
    let open = format!("<{}>", PLACEHOLDER);
    let close = format!("</{}>", PLACEHOLDER);
    if !xml.0.contains(&open) {
        return Ok(xml);
    }

    let mut out = SecretString::with_capacity(xml.0.len());
    let mut rest: &str = &xml.0;
    while let Some(start) = rest.find(&open) {
        let (before, after_open) = rest.split_at(start);
        let after_open = after_open.get(open.len()..).unwrap_or_default();
        let end = after_open.find(&close).unwrap_or(after_open.len());
        let (escaped, after) = after_open.split_at(end);
        let raw = quick_xml::escape::unescape(escaped)?;
        let _ = std::fmt::Write::write_str(&mut out, before);
        let _ = std::fmt::Write::write_str(&mut out, &raw);
        rest = after.get(close.len()..).unwrap_or_default();
    }
    let _ = std::fmt::Write::write_str(&mut out, rest);
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        config::InnerCipherConfig,
        db::{fields, Database},
        format::xml_db::parse_xml,
    };

    // UUIDs: root group, child group, entry (and its history version)
    const ROOT: &str = "AAECAwQFBgcICQoLDA0ODw==";
    const CHILD: &str = "EBESExQVFhcYGRobHB0eHw==";
    const ENTRY: &str = "ICEiIyQlJicoKSorLC0uLw==";

    /// A document with an unknown element under each owner this module handles, written the way
    /// a future KeePass version might (unknown elements before, between and after known ones).
    pub(crate) fn fixture_xml() -> String {
        format!(
            r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
	<Meta>
		<Generator>aegis-fixture</Generator>
		<FutureMetaThing a="1">meta &amp; extra</FutureMetaThing>
		<DatabaseName>unknown elements</DatabaseName>
		<HeaderHash>AAAA</HeaderHash>
	</Meta>
	<Root>
		<Group>
			<FutureGroupThing><Nested x="y">group &lt;extra&gt;</Nested><![CDATA[raw <cdata>]]></FutureGroupThing>
			<UUID>{ROOT}</UUID>
			<Name>Root</Name>
			<Entry>
				<UUID>{ENTRY}</UUID>
				<String><Key>Title</Key><Value>e1</Value></String>
				<FutureEntryThing>entry-extra</FutureEntryThing>
				<String><Key>Password</Key><Value Protected="True">c2VjcmV0</Value></String>
				<History>
					<Entry>
						<UUID>{ENTRY}</UUID>
						<String><Key>Title</Key><Value>e1-old</Value></String>
						<FutureHistoryThing/>
					</Entry>
				</History>
			</Entry>
			<Group>
				<UUID>{CHILD}</UUID>
				<Name>Child</Name>
				<FutureGroupThing>child-extra</FutureGroupThing>
			</Group>
			<FutureGroupTail/>
		</Group>
		<FutureRootThing>root-extra</FutureRootThing>
	</Root>
	<FutureFileThing>file-extra</FutureFileThing>
</KeePassFile>"#
        )
    }

    fn uuid(b64: &str) -> Uuid {
        Uuid::from_slice(&base64_engine::STANDARD.decode(b64).unwrap()).unwrap()
    }

    fn parse(xml: &str) -> Result<Database, crate::format::xml_db::ParseXmlError> {
        let mut cipher = InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
        parse_xml(xml.as_bytes(), Vec::new(), &mut *cipher)
    }

    #[test]
    fn extract_cuts_unknown_children_of_each_owner() {
        let xml = fixture_xml();
        let extracted = extract(xml.as_bytes()).unwrap();
        let filtered = std::str::from_utf8(extracted.xml()).unwrap();
        assert!(!filtered.contains("Future"), "{}", filtered);
        assert!(filtered.contains("<HeaderHash>"), "HeaderHash is known: left to serde");

        let owners: Vec<&Owner> = extracted.unknown.iter().map(|(o, _)| o).collect();
        assert!(owners.contains(&&Owner::Meta));
        assert!(owners.contains(&&Owner::Root));
        assert!(owners.contains(&&Owner::File));
        assert!(owners.contains(&&Owner::Group(uuid(ROOT))));
        assert!(owners.contains(&&Owner::Group(uuid(CHILD))));
        assert!(owners.contains(&&Owner::Entry(uuid(ENTRY), None)));
        assert!(owners.contains(&&Owner::Entry(uuid(ENTRY), Some(0))));

        let root_group = &extracted
            .unknown
            .iter()
            .find(|(o, _)| *o == Owner::Group(uuid(ROOT)))
            .unwrap()
            .1;
        assert_eq!(
            root_group,
            &vec![
                r#"<FutureGroupThing><Nested x="y">group &lt;extra&gt;</Nested><![CDATA[raw <cdata>]]></FutureGroupThing>"#
                    .to_string(),
                "<FutureGroupTail/>".to_string()
            ]
        );
    }

    #[test]
    fn group_with_unknown_child_opens() {
        // upstream: "unknown variant `FutureGroupThing`, expected `Group` or `Entry`"
        let db = parse(&fixture_xml()).unwrap();
        assert_eq!(db.root().name, "Root");
        assert_eq!(db.num_entries(), 1);
        assert_eq!(db.num_groups(), 2);
        let entry = db.iter_all_entries().next().unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("e1"));
        assert_eq!(entry.get(fields::PASSWORD), Some("secret"));
        assert_eq!(entry.history.as_ref().unwrap().get_entries().len(), 1);
    }

    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn unknown_elements_are_written_back() {
        let db = parse(&fixture_xml()).unwrap();
        assert_eq!(
            db.unknown_xml.meta,
            vec![r#"<FutureMetaThing a="1">meta &amp; extra</FutureMetaThing>"#]
        );
        assert_eq!(db.unknown_xml.root, vec!["<FutureRootThing>root-extra</FutureRootThing>"]);
        assert_eq!(db.unknown_xml.file, vec!["<FutureFileThing>file-extra</FutureFileThing>"]);
        let child = db.group(crate::db::GroupId::from_uuid(uuid(CHILD))).unwrap();
        assert_eq!(child.unknown_xml, vec!["<FutureGroupThing>child-extra</FutureGroupThing>"]);

        let mut cipher = InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
        let (xml, _) = crate::format::xml_db::to_xml(&db, &mut *cipher).unwrap();
        let xml = std::str::from_utf8(&xml).unwrap().to_string();
        for fragment in [
            r#"<FutureMetaThing a="1">meta &amp; extra</FutureMetaThing>"#,
            r#"<FutureGroupThing><Nested x="y">group &lt;extra&gt;</Nested><![CDATA[raw <cdata>]]></FutureGroupThing>"#,
            "<FutureGroupTail/>",
            "<FutureGroupThing>child-extra</FutureGroupThing>",
            "<FutureEntryThing>entry-extra</FutureEntryThing>",
            "<FutureHistoryThing/>",
            "<FutureRootThing>root-extra</FutureRootThing>",
            "<FutureFileThing>file-extra</FutureFileThing>",
        ] {
            assert_eq!(xml.matches(fragment).count(), 1, "{} in {}", fragment, xml);
        }
        assert!(!xml.contains(PLACEHOLDER));
        assert!(!xml.contains("HeaderHash"), "a KDBX 3 header hash must not be carried over");

        // reading the written XML gives the same database again
        let again = parse(&xml).unwrap();
        assert_eq!(again, db);
    }

    #[test]
    fn unknown_element_with_protected_value_is_refused() {
        let xml = fixture_xml().replace(
            "<FutureEntryThing>entry-extra</FutureEntryThing>",
            r#"<FutureEntryThing><Value Protected="True">c2VjcmV0</Value></FutureEntryThing>"#,
        );
        let err = parse(&xml).unwrap_err();
        assert!(err.to_string().contains("FutureEntryThing"), "{}", err);
    }

    #[test]
    fn document_without_unknown_elements_is_not_copied() {
        let xml = r#"<KeePassFile><Meta/><Root><Group><UUID>AAECAwQFBgcICQoLDA0ODw==</UUID><Name>R</Name></Group></Root></KeePassFile>"#;
        let extracted = extract(xml.as_bytes()).unwrap();
        assert!(extracted.unknown.is_empty());
        assert_eq!(extracted.xml().as_ptr(), xml.as_ptr());
    }

    /// Guard for the element lists above: nothing in files written by KeePassXC or by this crate
    /// (KDBX 3.1 and 4.x, custom icons, attachments, history, recycle bin, deleted objects, custom
    /// data) and nothing this crate writes is taken for unknown.
    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn every_element_of_real_files_is_known() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
        for (name, password, keyfile) in [
            ("xc-ref-v40.kdbx", "spike-ref-pw", false),
            ("xc-ref-aes.kdbx", "spike-ref-pw", false),
            ("xc-ref-keyfile.kdbx", "spike-ref-kf", true),
            ("medium-aes.kdbx", "spike-test-pw-1", false),
        ] {
            let key = || {
                let key = crate::DatabaseKey::new().with_password(password);
                if keyfile {
                    key.with_keyfile(&mut std::fs::File::open(dir.join("spike.keyx")).unwrap())
                        .unwrap()
                } else {
                    key
                }
            };
            let data = std::fs::read(dir.join(name)).unwrap();
            // one key derivation per file: decrypt once, then check and parse the same XML
            let (xml, db) = match crate::format::DatabaseVersion::parse(&data).unwrap() {
                crate::format::DatabaseVersion::KDB4(_) => {
                    let d = crate::format::kdbx4::decrypt_kdbx4(&data, &key()).unwrap();
                    let mut inner = d.inner_decryptor;
                    let db = parse_xml(&d.xml, d.header_attachments, &mut *inner).unwrap();
                    (d.xml, db)
                }
                _ => {
                    let (_, mut inner, xml) = crate::format::kdbx3::decrypt_kdbx3(&data, &key()).unwrap();
                    let db = parse_xml(&xml, Vec::new(), &mut *inner).unwrap();
                    (xml, db)
                }
            };
            assert!(extract(&xml).unwrap().unknown.is_empty(), "{}: as written", name);

            let mut cipher = InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
            let (written, _) = crate::format::xml_db::to_xml(&db, &mut *cipher).unwrap();
            assert!(extract(&written).unwrap().unknown.is_empty(), "{}: as rewritten", name);
        }
    }

    /// Regenerates `testdata/aegis-unknown.kdbx` (by hand:
    /// `cargo test -p keepass -- --ignored make_unknown_fixture`): [fixture_xml] saved as KDBX
    /// 4.1, password `aegis-unknown-pw`, with an unknown outer and inner header field (id 0x7e).
    #[cfg(feature = "save_kdbx4")]
    #[test]
    #[ignore = "writes testdata/aegis-unknown.kdbx"]
    fn make_unknown_fixture() {
        use crate::config::{CompressionConfig, DatabaseConfig, KdfConfig, OuterCipherConfig};
        use crate::format::{DatabaseVersion, KDBX4_CURRENT_MINOR_VERSION};

        let mut db = parse(&fixture_xml()).unwrap();
        db.config = DatabaseConfig {
            version: DatabaseVersion::KDB4(KDBX4_CURRENT_MINOR_VERSION),
            outer_cipher_config: OuterCipherConfig::AES256,
            compression_config: CompressionConfig::GZip,
            inner_cipher_config: InnerCipherConfig::ChaCha20,
            kdf_config: KdfConfig::Aes { rounds: 10_000 },
            public_custom_data: None,
        };
        db.unknown_header_fields
            .outer
            .push((0x7e, b"aegis-outer-extra".to_vec()));
        db.unknown_header_fields
            .inner
            .push((0x7e, Zeroizing::new(b"aegis-inner-extra".to_vec())));
        let mut file = std::fs::File::create("../../testdata/aegis-unknown.kdbx").unwrap();
        db.save(&mut file, crate::DatabaseKey::new().with_password("aegis-unknown-pw"))
            .unwrap();
    }
}
