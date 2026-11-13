//! Tests of step 1.13: XML key files read like KeePassXC 2.8.0 (`FileKey::loadXml`, D57) and the
//! empty names of the root group and of the recycle bin (D57).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::edit_tests::{fast_settings, new_vault as edit_vault};
use super::file::tests::{TestDir, keepassxc_cli, password};
use super::step12_tests::{HEX, database_made_with, valid_key_file};
use super::*;

// ---- key files --------------------------------------------------------------------------------

/// What a program does with a key file, seen through two databases: one made with the valid key
/// file of step 1.12 (its key is the 32 bytes of `HEX`) and one whose key is the SHA-256 of the
/// file (what a file that is not read as a key file gives).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// A corrupt key file: `Error::CorruptKeyFile`, "Failed to load key file" in KeePassXC.
    Refused,
    /// The key of the valid key file.
    Valid,
    /// The key is the SHA-256 of the whole file.
    Hashed,
    /// Another key. That Aegis and KeePassXC derive the same one is checked by opening a database
    /// that Aegis made with the file in KeePassXC.
    Other,
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).to_vec()
}

/// The same key as the valid key file, in base64 (what a version 1.0 key file holds).
const B64: &str = "NgV7HDUDf9liJXiTwKIkA+4/j7tQTZmBCLghywDSj4k=";

fn doc(version: &str, data: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile>\n  <Meta>\n    <Version>{version}</Version>\n  </Meta>\n  <Key>\n    <Data>{data}</Data>\n  </Key>\n</KeyFile>\n"
    )
}

fn meta(version: &str) -> String {
    format!("<Meta><Version>{version}</Version></Meta>")
}

fn key_v1() -> String {
    format!("<Key><Data>{B64}</Data></Key>")
}

fn data_v2() -> String {
    format!("<Data Hash=\"A65F0C2D\">{HEX}</Data>")
}

/// Every case, in the order of `EXPECTED`.
fn cases() -> Vec<(&'static str, Vec<u8>)> {
    let valid = valid_key_file();
    let v1 = doc("1.0", B64);
    let cut = |text: &str, marker: &str| -> String {
        let at = text.find(marker).unwrap() + marker.len();
        text[..at].to_owned()
    };
    let root = |inner: String| format!("<KeyFile>{inner}</KeyFile>");
    let m1 = meta("1.0");
    let k1 = key_v1();
    let mut out: Vec<(&'static str, String)> = vec![
        // version 1.0: base64 data, no check code
        ("v1 base64", v1.clone()),
        ("v1 hex data is base64 too: 48 bytes", doc("1.0", HEX)),
        ("v1 short base64: padded with zeros", doc("1.0", "aGVsbG8=")),
        ("v1 zero key", doc("1.0", "AAAA")),
        ("v1 not base64", doc("1.0", "hello world")),
        (
            "v1 base64 without padding",
            doc("1.0", B64.trim_end_matches('=')),
        ),
        (
            "v1 base64 url alphabet",
            doc("1.0", &B64.replace('+', "-").replace('/', "_")),
        ),
        (
            "v1 base64 padding in the middle",
            doc("1.0", &format!("{B64}{B64}")),
        ),
        (
            "v1 base64 33 bytes",
            doc("1.0", "NgV7HDUDf9liJXiTwKIkA+4/j7tQTZmBCLghywDSj4kA"),
        ),
        ("v1 base64 with spaces", doc("1.0", &format!("  {B64}  \n"))),
        (
            "v1 base64 over two lines",
            doc("1.0", &format!("{}\n{}", &B64[..20], &B64[20..])),
        ),
        (
            "v1 base64 with a tab",
            doc("1.0", &format!("{}\t{}", &B64[..20], &B64[20..])),
        ),
        (
            "v1 base64 with a character reference",
            doc("1.0", &B64.replace('+', "&#43;")),
        ),
        (
            "v1 base64 trailing bits",
            doc("1.0", &format!("{}AAB=", &B64[..40])),
        ),
        (
            "v1 base64 with a comment inside",
            root(format!(
                "{m1}<Key><Data>{}<!-- c -->{}</Data></Key>",
                &B64[..20],
                &B64[20..]
            )),
        ),
        (
            "v1 base64 in CDATA",
            root(format!("{m1}<Key><Data><![CDATA[{B64}]]></Data></Key>")),
        ),
        (
            "v1 data with a check code is not checked",
            root(format!(
                "{m1}<Key><Data Hash=\"00000000\">{B64}</Data></Key>"
            )),
        ),
        ("v1 empty data", doc("1.0", "")),
        ("v1 data of white space", doc("1.0", "  ")),
        ("v1 empty data tag", root(format!("{m1}<Key><Data/></Key>"))),
        ("v1 only padding", doc("1.0", "====")),
        ("v1 a single character", doc("1.0", "A")),
        (
            "v1 element inside the data, valid text so far",
            root(format!(
                "{m1}<Key><Data>{}<b/>{}</Data></Key>",
                &B64[..20],
                &B64[20..]
            )),
        ),
        (
            "v1 element inside the data, text so far not base64",
            root(format!("{m1}<Key><Data>!!<b/></Data></Key>")),
        ),
        (
            "v1 cut inside the data, text not base64",
            format!("<KeyFile>{m1}<Key><Data>!!"),
        ),
        (
            "v1 cut inside the data, text so far valid",
            format!("<KeyFile>{m1}<Key><Data>{B64}"),
        ),
        (
            "v1 unknown entity in the data",
            root(format!("{m1}<Key><Data>{}&foo;</Data></Key>", &B64[..20])),
        ),
        (
            "v1 two data, the last one counts",
            root(format!(
                "{m1}<Key><Data>{B64}</Data><Data>aGVsbG8=</Data></Key>"
            )),
        ),
        (
            "v1 two keys, the last one counts",
            root(format!("{m1}{k1}<Key><Data>aGVsbG8=</Data></Key>")),
        ),
        (
            "v1 data then an empty data: no key left",
            root(format!("{m1}<Key><Data>{B64}</Data><Data></Data></Key>")),
        ),
        (
            "v1 key then an empty key: no key left",
            root(format!("{m1}{k1}<Key><Data></Data></Key>")),
        ),
        (
            "v1 key then white space data",
            root(format!("{m1}{k1}<Key><Data> </Data></Key>")),
        ),
        (
            "v1 key then a key without data",
            root(format!("{m1}{k1}<Key><X/></Key>")),
        ),
        (
            "v1 key then an empty Meta",
            root(format!("{m1}{k1}<Meta/>")),
        ),
        (
            "v1 key then an unknown element",
            root(format!("{m1}{k1}<Other/>")),
        ),
        ("v1 key then the same Meta", root(format!("{m1}{k1}{m1}"))),
        // the version
        ("version 2.00", valid.replace("2.0", "2.00")),
        ("version 2.1", valid.replace("2.0", "2.1")),
        ("version 3.0", valid.replace("2.0", "3.0")),
        ("version 1.1", doc("1.1", B64)),
        ("version 1", doc("1", B64)),
        ("version empty, base64 data", doc("", B64)),
        (
            "version empty, hex data",
            valid.replace("<Version>2.0</Version>", "<Version></Version>"),
        ),
        (
            "version empty tag",
            root(format!("<Meta><Version/></Meta>{k1}")),
        ),
        ("version with spaces 1.0", doc(" 1.0 ", B64)),
        ("version with spaces 2.0", valid.replace("2.0", " 2.0 ")),
        ("version 2.0 with base64 data", doc("2.0", B64)),
        ("version only, 3.0, no key", root(meta("3.0"))),
        ("version only, 1.0, no key", root(m1.clone())),
        (
            "version nested in an unknown element of Meta",
            root("<Meta><X><Version>9.9</Version></X></Meta>".to_owned()),
        ),
        ("version after the key, 1.0", root(format!("{k1}{m1}"))),
        (
            "version after the key, 2.0",
            root(format!("<Key>{}</Key>{}", data_v2(), meta("2.0"))),
        ),
        (
            "version after the key, wrong",
            root(format!("{k1}{}", meta("9.9"))),
        ),
        (
            "version 1.0 then 2.0 before the key",
            root(format!(
                "<Meta><Version>1.0</Version><Version>2.0</Version></Meta>{k1}"
            )),
        ),
        (
            "version 2.0 then 1.0 before the key",
            root(format!(
                "<Meta><Version>2.0</Version><Version>1.0</Version></Meta>{k1}"
            )),
        ),
        (
            "version 1.0 then a wrong one",
            root(format!(
                "<Meta><Version>1.0</Version><Version>9</Version></Meta>{k1}"
            )),
        ),
        (
            "a wrong version after a good key",
            root(format!("{m1}{k1}{}", meta("9.9"))),
        ),
        (
            "version with a character reference",
            root(format!("<Meta><Version>1&#46;0</Version></Meta>{k1}")),
        ),
        (
            "version in CDATA",
            root(format!(
                "<Meta><Version><![CDATA[1.0]]></Version></Meta>{k1}"
            )),
        ),
        (
            "version with a comment inside",
            root(format!("<Meta><Version>1<!-- c -->.0</Version></Meta>{k1}")),
        ),
        (
            "version with an attribute",
            root(format!("<Meta><Version a=\"b\">1.0</Version></Meta>{k1}")),
        ),
        (
            "version with an element inside, text valid",
            root(format!("<Meta><Version>1.0<b/></Version></Meta>{k1}")),
        ),
        (
            "version with an element inside, text not valid",
            root(format!("<Meta><Version>1.<b/>0</Version></Meta>{k1}")),
        ),
        (
            "version with an unknown entity",
            root(format!("<Meta><Version>1&foo;0</Version></Meta>{k1}")),
        ),
        (
            "wrong version, then the file is cut",
            "<KeyFile><Meta><Version>9.9</Version>".to_owned(),
        ),
        (
            "wrong version, then a mismatched end tag",
            "<KeyFile><Meta><Version>9.9</Versio></Meta>".to_owned(),
        ),
        (
            "version outside Meta, 3.0",
            root(format!("<Version>3.0</Version>{k1}")),
        ),
        (
            "version outside Meta, 1.0",
            root(format!("<Version>1.0</Version>{k1}")),
        ),
        (
            "version outside Meta, 2.0",
            root(format!("<Version>2.0</Version><Key>{}</Key>", data_v2())),
        ),
        (
            "version outside Meta, then Meta",
            root(format!("<Version>1.0</Version>{m1}{k1}")),
        ),
        (
            "lower case names",
            root(format!("<meta><Version>9</Version></meta>{k1}")),
        ),
        (
            "lower case version",
            root(format!("<Meta><version>9</version></Meta>{k1}")),
        ),
        ("lower case root", format!("<keyfile>{m1}{k1}</keyfile>")),
        // no version at all
        ("no Meta, base64", root(k1.clone())),
        (
            "no Meta, hex",
            root(format!("<Key><Data>{HEX}</Data></Key>")),
        ),
        (
            "Meta without version",
            valid.replace("<Version>2.0</Version>", ""),
        ),
        ("empty Meta", root(format!("<Meta/>{k1}"))),
        (
            "no Meta, empty data",
            root("<Key><Data></Data></Key>".to_owned()),
        ),
        ("key before Meta, 1.0", root(format!("{k1}{m1}"))),
        // no key
        ("no key", root(m1.clone())),
        ("key without data", root(format!("{m1}<Key></Key>"))),
        (
            "key with an unknown element only",
            root(format!("{m1}<Key><X>a</X></Key>")),
        ),
        (
            "data outside the key",
            root(format!("{m1}<Data>{B64}</Data>")),
        ),
        ("two Meta", root(format!("{m1}{m1}{k1}"))),
        (
            "two keys, the first one bad",
            root(format!("{m1}<Key><Data>!!</Data></Key>{k1}")),
        ),
        // the structure
        (
            "unknown element before Meta",
            root(format!("<Other/>{m1}{k1}")),
        ),
        (
            "unknown element between Meta and Key",
            root(format!("{m1}<Other/>{k1}")),
        ),
        (
            "unknown element with text",
            root(format!("{m1}<Other>x</Other>{k1}")),
        ),
        (
            "unknown element in Meta",
            root(format!("<Meta><Other/><Version>1.0</Version></Meta>{k1}")),
        ),
        (
            "unknown element in Key",
            root(format!("{m1}<Key><Other/><Data>{B64}</Data></Key>")),
        ),
        (
            "unknown element after the key",
            root(format!("{m1}{k1}<Other/>")),
        ),
        ("a wrong root element", v1.replace("KeyFile", "KeyFil")),
        // cut files
        ("v1 cut after </Data>", cut(&v1, "</Data>")),
        ("v1 cut after </Key>", cut(&v1, "</Key>")),
        ("v2 cut after </Data>", cut(&valid, "</Data>")),
        ("v2 cut after </Key>", cut(&valid, "</Key>")),
        ("v1 cut inside the data text", cut(&v1, "<Data>NgV7")),
        (
            "v2 cut inside the data text",
            cut(&valid, "<Data Hash=\"A65F0C2D\">\n      36057B1C"),
        ),
        (
            "v2 cut after the whole text",
            format!("<KeyFile>{}<Key><Data Hash=\"A65F0C2D\">{HEX}", meta("2.0")),
        ),
        // what is before and after the root element
        ("leading space", format!(" {valid}")),
        ("leading newline", format!("\n{valid}")),
        ("leading space, version 1.0", format!("  {v1}")),
        (
            "leading space, no declaration",
            format!("  {}", valid.split_once('\n').unwrap().1),
        ),
        ("leading text", format!("junk<KeyFile>{m1}{k1}</KeyFile>")),
        (
            "leading comment",
            format!("<!-- c --><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        (
            "a comment before the declaration",
            format!("<!-- c --><?xml version=\"1.0\"?><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        (
            "a doctype",
            format!("<!DOCTYPE KeyFile><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        ("trailing text", format!("{valid}junk")),
        ("trailing element", format!("{valid}<Other/>")),
        ("trailing end tag", format!("{valid}</Foo>")),
        ("trailing white space", format!("{valid}   \n\n")),
        ("trailing comment", format!("{valid}<!-- c -->")),
        ("trailing text, version 1.0", format!("{v1}junk")),
        ("trailing element, version 1.0", format!("{v1}<Other/>")),
        // the declaration
        (
            "declaration version 1.1",
            format!("<?xml version=\"1.1\"?><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        (
            "declaration without version",
            format!("<?xml encoding=\"UTF-8\"?><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        (
            "declared UTF-16",
            format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        (
            "declared utf-16le",
            format!("<?xml version=\"1.0\" encoding=\"utf-16le\"?><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        (
            "declared ISO-8859-1",
            format!("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        (
            "declared US-ASCII",
            format!("<?xml version=\"1.0\" encoding=\"US-ASCII\"?><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        (
            "declared windows-1252",
            format!("<?xml version=\"1.0\" encoding=\"windows-1252\"?><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        (
            "declared utf-8 in lower case",
            format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        (
            "declaration with standalone",
            format!("<?xml version=\"1.0\" standalone=\"yes\"?><KeyFile>{m1}{k1}</KeyFile>"),
        ),
        // version 2.0 (the step 1.12 table has the rest)
        (
            "v2 empty check code",
            root(format!(
                "{}<Key><Data Hash=\"\">{HEX}</Data></Key>",
                meta("2.0")
            )),
        ),
    ];
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(valid.as_bytes());
    let mut cases: Vec<(&'static str, Vec<u8>)> =
        out.drain(..).map(|(l, t)| (l, t.into_bytes())).collect();
    cases.push(("byte order mark", bom));
    cases
}

/// What KeePassXC 2.8.0 does with each case (`keepassxc-cli ls -k`, see
/// `keepassxc_reads_every_key_file_case_the_same_way`).
const EXPECTED: &[(&str, Seen)] = &[
    ("v1 base64", Seen::Valid),
    ("v1 hex data is base64 too: 48 bytes", Seen::Other),
    ("v1 short base64: padded with zeros", Seen::Other),
    ("v1 zero key", Seen::Other),
    ("v1 not base64", Seen::Refused),
    ("v1 base64 without padding", Seen::Refused),
    ("v1 base64 url alphabet", Seen::Refused),
    ("v1 base64 padding in the middle", Seen::Refused),
    ("v1 base64 33 bytes", Seen::Valid),
    ("v1 base64 with spaces", Seen::Valid),
    ("v1 base64 over two lines", Seen::Valid),
    ("v1 base64 with a tab", Seen::Valid),
    ("v1 base64 with a character reference", Seen::Valid),
    ("v1 base64 trailing bits", Seen::Other),
    ("v1 base64 with a comment inside", Seen::Valid),
    ("v1 base64 in CDATA", Seen::Valid),
    ("v1 data with a check code is not checked", Seen::Valid),
    ("v1 empty data", Seen::Hashed),
    ("v1 data of white space", Seen::Hashed),
    ("v1 empty data tag", Seen::Hashed),
    ("v1 only padding", Seen::Refused),
    ("v1 a single character", Seen::Refused),
    (
        "v1 element inside the data, valid text so far",
        Seen::Hashed,
    ),
    (
        "v1 element inside the data, text so far not base64",
        Seen::Refused,
    ),
    ("v1 cut inside the data, text not base64", Seen::Hashed),
    ("v1 cut inside the data, text so far valid", Seen::Hashed),
    ("v1 unknown entity in the data", Seen::Hashed),
    ("v1 two data, the last one counts", Seen::Other),
    ("v1 two keys, the last one counts", Seen::Other),
    ("v1 data then an empty data: no key left", Seen::Hashed),
    ("v1 key then an empty key: no key left", Seen::Hashed),
    ("v1 key then white space data", Seen::Hashed),
    ("v1 key then a key without data", Seen::Valid),
    ("v1 key then an empty Meta", Seen::Valid),
    ("v1 key then an unknown element", Seen::Valid),
    ("v1 key then the same Meta", Seen::Valid),
    ("version 2.00", Seen::Refused),
    ("version 2.1", Seen::Refused),
    ("version 3.0", Seen::Refused),
    ("version 1.1", Seen::Refused),
    ("version 1", Seen::Refused),
    ("version empty, base64 data", Seen::Refused),
    ("version empty, hex data", Seen::Refused),
    ("version empty tag", Seen::Refused),
    ("version with spaces 1.0", Seen::Refused),
    ("version with spaces 2.0", Seen::Refused),
    ("version 2.0 with base64 data", Seen::Refused),
    ("version only, 3.0, no key", Seen::Refused),
    ("version only, 1.0, no key", Seen::Hashed),
    (
        "version nested in an unknown element of Meta",
        Seen::Refused,
    ),
    ("version after the key, 1.0", Seen::Refused),
    ("version after the key, 2.0", Seen::Refused),
    ("version after the key, wrong", Seen::Refused),
    ("version 1.0 then 2.0 before the key", Seen::Refused),
    ("version 2.0 then 1.0 before the key", Seen::Valid),
    ("version 1.0 then a wrong one", Seen::Refused),
    ("a wrong version after a good key", Seen::Refused),
    ("version with a character reference", Seen::Valid),
    ("version in CDATA", Seen::Valid),
    ("version with a comment inside", Seen::Valid),
    ("version with an attribute", Seen::Valid),
    ("version with an element inside, text valid", Seen::Hashed),
    (
        "version with an element inside, text not valid",
        Seen::Refused,
    ),
    ("version with an unknown entity", Seen::Refused),
    ("wrong version, then the file is cut", Seen::Refused),
    ("wrong version, then a mismatched end tag", Seen::Refused),
    ("version outside Meta, 3.0", Seen::Hashed),
    ("version outside Meta, 1.0", Seen::Hashed),
    ("version outside Meta, 2.0", Seen::Hashed),
    ("version outside Meta, then Meta", Seen::Hashed),
    ("lower case names", Seen::Hashed),
    ("lower case version", Seen::Hashed),
    ("lower case root", Seen::Hashed),
    ("no Meta, base64", Seen::Refused),
    ("no Meta, hex", Seen::Refused),
    ("Meta without version", Seen::Refused),
    ("empty Meta", Seen::Refused),
    ("no Meta, empty data", Seen::Refused),
    ("key before Meta, 1.0", Seen::Refused),
    ("no key", Seen::Hashed),
    ("key without data", Seen::Hashed),
    ("key with an unknown element only", Seen::Hashed),
    ("data outside the key", Seen::Hashed),
    ("two Meta", Seen::Valid),
    ("two keys, the first one bad", Seen::Refused),
    ("unknown element before Meta", Seen::Hashed),
    ("unknown element between Meta and Key", Seen::Hashed),
    ("unknown element with text", Seen::Hashed),
    ("unknown element in Meta", Seen::Hashed),
    ("unknown element in Key", Seen::Hashed),
    ("unknown element after the key", Seen::Valid),
    ("a wrong root element", Seen::Hashed),
    ("v1 cut after </Data>", Seen::Hashed),
    ("v1 cut after </Key>", Seen::Hashed),
    ("v2 cut after </Data>", Seen::Hashed),
    ("v2 cut after </Key>", Seen::Hashed),
    ("v1 cut inside the data text", Seen::Hashed),
    ("v2 cut inside the data text", Seen::Refused),
    ("v2 cut after the whole text", Seen::Refused),
    ("leading space", Seen::Hashed),
    ("leading newline", Seen::Hashed),
    ("leading space, version 1.0", Seen::Hashed),
    ("leading space, no declaration", Seen::Valid),
    ("leading text", Seen::Hashed),
    ("leading comment", Seen::Valid),
    ("a comment before the declaration", Seen::Hashed),
    ("a doctype", Seen::Valid),
    ("trailing text", Seen::Valid),
    ("trailing element", Seen::Valid),
    ("trailing end tag", Seen::Valid),
    ("trailing white space", Seen::Valid),
    ("trailing comment", Seen::Valid),
    ("trailing text, version 1.0", Seen::Valid),
    ("trailing element, version 1.0", Seen::Valid),
    ("declaration version 1.1", Seen::Hashed),
    ("declaration without version", Seen::Hashed),
    ("declared UTF-16", Seen::Hashed),
    ("declared utf-16le", Seen::Hashed),
    ("declared ISO-8859-1", Seen::Valid),
    ("declared US-ASCII", Seen::Valid),
    ("declared windows-1252", Seen::Valid),
    ("declared utf-8 in lower case", Seen::Valid),
    ("declaration with standalone", Seen::Valid),
    ("v2 empty check code", Seen::Refused),
    ("byte order mark", Seen::Valid),
];

fn expected(label: &str) -> Seen {
    EXPECTED
        .iter()
        .find(|(l, _)| *l == label)
        .unwrap_or_else(|| panic!("no expectation for {label:?}"))
        .1
}

/// What Aegis does with a key file, seen through the same two databases.
fn aegis_sees(valid_db: &[u8], key: &[u8]) -> Seen {
    match Vault::open(valid_db, Credentials::new().with_key_file(key)) {
        Ok(_) => Seen::Valid,
        Err(Error::CorruptKeyFile) => Seen::Refused,
        Err(_) => {
            let hashed = database_made_with(&sha256(key)).unwrap();
            if Vault::open(&hashed, Credentials::new().with_key_file(key)).is_ok() {
                Seen::Hashed
            } else {
                Seen::Other
            }
        }
    }
}

fn keepassxc_sees(
    cli: &std::path::Path,
    dir: &TestDir,
    valid_path: &std::path::Path,
    key: &[u8],
) -> (Seen, String) {
    use super::create_tests::xc;
    let key_path = dir.0.join("key.keyx");
    std::fs::write(&key_path, key).unwrap();
    let run = |db: &std::path::Path| {
        let args = [
            "ls".as_ref(),
            "--no-password".as_ref(),
            "-k".as_ref(),
            key_path.as_os_str(),
            db.as_os_str(),
        ];
        xc(cli, &args, "\n")
    };
    let (ok, text) = run(valid_path);
    if ok {
        return (Seen::Valid, text);
    }
    if text.contains("Failed to load key file") {
        return (Seen::Refused, text);
    }
    let hashed_path = dir.0.join("hashed.kdbx");
    std::fs::write(&hashed_path, database_made_with(&sha256(key)).unwrap()).unwrap();
    if run(&hashed_path).0 {
        (Seen::Hashed, text)
    } else {
        (Seen::Other, text)
    }
}

#[test]
fn every_key_file_case_has_an_expectation_and_no_label_is_used_twice() {
    let all = cases();
    for (label, _) in &all {
        assert_eq!(all.iter().filter(|(l, _)| l == label).count(), 1, "{label}");
        let _ = expected(label);
    }
    assert_eq!(all.len(), EXPECTED.len());
}

#[test]
fn xml_key_files_are_read_like_keepassxc() {
    let valid_db = database_made_with(valid_key_file().as_bytes()).unwrap();
    for (label, key) in cases() {
        let want = expected(label);
        let seen = aegis_sees(&valid_db, &key);
        assert_eq!(seen, want, "{label}");
        let made = database_made_with(&key);
        let with_password = Vault::open(&valid_db, password("pw").with_key_file(&key));
        if want == Seen::Refused {
            // refused when opening, with a password next to it, when making a database and when
            // a vault gets it as its key file
            assert!(
                matches!(made, Err(Error::CorruptKeyFile)),
                "{label}: {:?}",
                made.err()
            );
            assert!(
                matches!(with_password, Err(Error::CorruptKeyFile)),
                "{label}"
            );
            let mut vault = edit_vault();
            vault.set_key_file(KeyFile::from_bytes(&key));
            let mut out = Vec::new();
            assert!(
                matches!(vault.save_to(&mut out), Err(Error::CorruptKeyFile)),
                "{label}"
            );
            assert!(vault.has_unsaved_changes(), "{label}");
        } else {
            // a database made with the file opens with the same file
            let made = made.unwrap_or_else(|e| panic!("{label}: {e:?}"));
            Vault::open(&made, Credentials::new().with_key_file(&key))
                .unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert!(
                !matches!(with_password, Err(Error::CorruptKeyFile)),
                "{label}"
            );
        }
    }
}

#[test]
fn keepassxc_reads_every_key_file_case_the_same_way() {
    use super::create_tests::xc;
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("key-step13");
    let valid_path = dir.0.join("valid.kdbx");
    std::fs::write(
        &valid_path,
        database_made_with(valid_key_file().as_bytes()).unwrap(),
    )
    .unwrap();
    let key_path = dir.0.join("key.keyx");
    for (label, key) in cases() {
        let want = expected(label);
        let (seen, text) = keepassxc_sees(&cli, &dir, &valid_path, &key);
        assert_eq!(seen, want, "{label}: KeePassXC says {text:?}");
        // the key Aegis derives is the one KeePassXC derives: KeePassXC opens a database that
        // Aegis made with the file (a refused file makes no database)
        match database_made_with(&key) {
            Err(Error::CorruptKeyFile) => assert_eq!(want, Seen::Refused, "{label}"),
            Err(e) => panic!("{label}: {e:?}"),
            Ok(made) => {
                assert_ne!(want, Seen::Refused, "{label}");
                let made_path = dir.0.join("made.kdbx");
                std::fs::write(&made_path, made).unwrap();
                let args = [
                    "ls".as_ref(),
                    "--no-password".as_ref(),
                    "-k".as_ref(),
                    key_path.as_os_str(),
                    made_path.as_os_str(),
                ];
                let (ok, text) = xc(&cli, &args, "\n");
                assert!(ok, "{label}: KeePassXC cannot open it: {text:?}");
            }
        }
    }
}

// ---- empty names ------------------------------------------------------------------------------

const BLANK: [&str; 7] = ["", " ", "   ", "\t", "\n", " \t\r\n ", "\u{a0}\u{2003}"];

#[test]
fn an_empty_recycle_bin_name_is_refused_and_changes_nothing() {
    let mut vault = edit_vault();
    vault.set_recycle_bin_name("Cestino").unwrap();
    let dirty = vault.has_unsaved_changes();
    for bad in BLANK {
        assert_eq!(
            vault.set_recycle_bin_name(bad),
            Err(EditError::InvalidText {
                field: "recycle bin name"
            }),
            "{bad:?}"
        );
        assert_eq!(vault.recycle_bin_name(), "Cestino", "kept");
        assert_eq!(vault.has_unsaved_changes(), dirty, "{bad:?}");
    }
    // a name with white space and other characters is fine
    vault.set_recycle_bin_name(" Trash ").unwrap();
    assert_eq!(vault.recycle_bin_name(), " Trash ");
    vault.set_recycle_bin_name("\u{a0}x").unwrap();
}

#[test]
fn creating_a_database_with_an_empty_name_is_refused() {
    for bad in BLANK {
        for (options, field) in [
            (CreateOptions::new().root_group_name(bad), "root group name"),
            (
                CreateOptions::new().recycle_bin_name(bad),
                "recycle bin name",
            ),
        ] {
            let result = Vault::create("x", password("pw"), &fast_settings(), &options);
            assert!(
                matches!(&result, Err(Error::InvalidText { field: f }) if *f == field),
                "{bad:?} {field}: {:?}",
                result.err()
            );
        }
    }
    // the defaults and ordinary names still work
    let vault = Vault::create(
        "x",
        password("pw"),
        &fast_settings(),
        &CreateOptions::new()
            .root_group_name("Radice")
            .recycle_bin_name("Cestino"),
    )
    .unwrap();
    assert_eq!(vault.recycle_bin_name(), "Cestino");
    Vault::create(
        "x",
        password("pw"),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
}
