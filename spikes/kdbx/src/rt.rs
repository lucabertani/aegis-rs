//! Round-trip fidelity checker: open -> save -> reopen, compare structurally, header-wise and on the
//! decrypted inner XML (protected values masked, timestamps decoded).
use crate::make_key;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use keepass::config::DatabaseVersion;
use keepass::Database;
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::BTreeMap;
use std::fs;

// ---------------------------------------------------------------- header dump

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn dump_vd(b: &[u8]) -> Vec<String> {
    let mut out = vec![];
    if b.len() < 3 {
        return out;
    }
    let mut p = 2usize; // version u16
    loop {
        let t = b[p];
        p += 1;
        if t == 0 {
            break;
        }
        let kl = u32le(&b[p..]) as usize;
        p += 4;
        let key = String::from_utf8_lossy(&b[p..p + kl]).to_string();
        p += kl;
        let vl = u32le(&b[p..]) as usize;
        p += 4;
        let val = &b[p..p + vl];
        p += vl;
        let shown = match t {
            0x04 | 0x05 | 0x0C | 0x0D => {
                let mut a = [0u8; 8];
                a[..vl.min(8)].copy_from_slice(&val[..vl.min(8)]);
                format!("{}", u64::from_le_bytes(a))
            }
            0x08 => format!("{}", val[0] != 0),
            0x18 => format!("\"{}\"", String::from_utf8_lossy(val)),
            0x42 => format!("bytes[{}]", vl),
            _ => format!("type{t:#x}[{vl}]"),
        };
        out.push(format!("    vd {key} = {shown} (type {t:#x})"));
    }
    out
}

pub fn dump_header(data: &[u8]) -> Vec<String> {
    let mut out = vec![];
    let minor = u16::from_le_bytes([data[8], data[9]]);
    let major = u16::from_le_bytes([data[10], data[11]]);
    out.push(format!("  version {major}.{minor}"));
    if major != 4 {
        out.push("  (header dump only implemented for KDBX 4)".into());
        return out;
    }
    let mut p = 12;
    loop {
        let id = data[p];
        let len = u32le(&data[p + 1..]) as usize;
        let v = &data[p + 5..p + 5 + len];
        p += 5 + len;
        match id {
            0 => {
                out.push("  field 0 END".into());
                break;
            }
            2 => out.push(format!("  field 2 cipher {}", hex(v))),
            3 => out.push(format!("  field 3 compression {}", u32le(v))),
            4 => out.push(format!("  field 4 master seed [{}]", len)),
            7 => out.push(format!("  field 7 IV [{}]", len)),
            11 => {
                out.push("  field 11 KDF params".into());
                out.extend(dump_vd(v).into_iter().filter(|l| !l.contains(" S = ") && !l.contains(" $UUID")).collect::<Vec<_>>());
                if let Some(l) = dump_vd(v).into_iter().find(|l| l.contains("$UUID")) {
                    out.push(l);
                }
            }
            12 => {
                out.push("  field 12 public custom data".into());
                out.extend(dump_vd(v));
            }
            _ => out.push(format!("  field {id} UNKNOWN [{len}]")),
        }
    }
    out
}

// ---------------------------------------------------------------- xml tree

#[derive(Default, Debug)]
struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
    kids: Vec<Node>,
}

fn parse_tree_fixed(xml: &[u8]) -> Node {
    let mut r = Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut stack: Vec<Node> = vec![Node { name: "#root".into(), ..Default::default() }];
    loop {
        let ev = r.read_event_into(&mut buf).expect("xml");
        match ev {
            Event::Eof => break,
            Event::Start(ref e) | Event::Empty(ref e) => {
                let mut n = Node { name: e.name().as_ref().to_string(), ..Default::default() };
                for a in e.attributes() {
                    let a = a.unwrap();
                    n.attrs.push((a.key.as_ref().to_string(), a.normalized_value(quick_xml::XmlVersion::Implicit1_0).unwrap().to_string()));
                }
                stack.push(n);
                if matches!(ev, Event::Empty(_)) {
                    let n = stack.pop().unwrap();
                    stack.last_mut().unwrap().kids.push(n);
                }
            }
            Event::End(_) => {
                let n = stack.pop().unwrap();
                stack.last_mut().unwrap().kids.push(n);
            }
            Event::Text(t) => {
                let s = t.xml_content(quick_xml::XmlVersion::Implicit1_0).into_owned();
                stack.last_mut().unwrap().text.push_str(&s);
            }
            Event::GeneralRef(g) => {
                let name = g.as_ref().to_string();
                let c = match name.as_str() {
                    "amp" => "&".to_string(),
                    "lt" => "<".to_string(),
                    "gt" => ">".to_string(),
                    "quot" => "\"".to_string(),
                    "apos" => "'".to_string(),
                    n if n.starts_with("#x") => char::from_u32(u32::from_str_radix(&n[2..], 16).unwrap()).unwrap().to_string(),
                    n if n.starts_with('#') => char::from_u32(n[1..].parse().unwrap()).unwrap().to_string(),
                    other => format!("&{other};"),
                };
                stack.last_mut().unwrap().text.push_str(&c);
            }
            _ => {}
        }
        buf.clear();
    }
    stack.pop().unwrap()
}

fn kid<'a>(n: &'a Node, name: &str) -> Option<&'a Node> {
    n.kids.iter().find(|k| k.name == name)
}

fn kdbx_time(s: &str) -> Option<String> {
    let b = B64.decode(s.trim()).ok()?;
    if b.len() != 8 {
        return None;
    }
    let secs = i64::from_le_bytes(b.try_into().ok()?);
    // seconds since 0001-01-01; convert to unix
    let unix = secs - 62_135_596_800;
    let days = unix.div_euclid(86400);
    let rem = unix.rem_euclid(86400);
    // civil from days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    Some(format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60))
}

/// Flatten into "context | path | attrs = text" lines.
fn flatten(n: &Node, ctx: &str, path: &str, out: &mut Vec<String>) {
    let p = format!("{path}/{}", n.name);
    let is_time = n.name.ends_with("Time") || n.name.ends_with("Changed");
    let mut text = n.text.trim().to_string();
    if is_time {
        if let Some(t) = kdbx_time(&text) {
            text = t;
        }
    }
    let mut attrs: Vec<String> = vec![];
    let mut protected = false;
    for (k, v) in &n.attrs {
        match k.as_str() {
            "Protected" if v == "True" => {
                protected = true;
                attrs.push("Protected=True".into());
            }
            "Ref" => attrs.push("Ref=*".into()),
            "ProtectInMemory" => attrs.push(format!("ProtectInMemory={v}")),
            _ => attrs.push(format!("{k}={v}")),
        }
    }
    if protected {
        let len = B64.decode(&text).map(|b| b.len()).unwrap_or(0);
        text = format!("<protected {len} bytes>");
    }
    if n.kids.is_empty() && !(text.is_empty() && attrs.is_empty()) {
        out.push(format!("{ctx} | {p} | {} = {text}", attrs.join(" ")));
    }
    // per-node context
    let mut nctx = ctx.to_string();
    match n.name.as_str() {
        "Entry" | "Group" => {
            let id = kid(n, "UUID").map(|u| u.text.trim().to_string()).unwrap_or_default();
            nctx = format!("{n_}:{id}", n_ = n.name);
            if ctx.contains("History") {
                // history items share the UUID of their parent: keep ordinal via parent context
                nctx = format!("{ctx}>Entry");
            }
        }
        "History" => nctx = format!("{ctx}>History"),
        "String" => {
            let key = kid(n, "Key").map(|k| k.text.trim().to_string()).unwrap_or_default();
            nctx = format!("{ctx}>String[{key}]");
        }
        "Binary" => {
            let key = kid(n, "Key").map(|k| k.text.trim().to_string()).unwrap_or_default();
            nctx = format!("{ctx}>Binary[{key}]");
        }
        "Item" => {
            let key = kid(n, "Key").map(|k| k.text.trim().to_string()).unwrap_or_default();
            nctx = format!("{ctx}>Item[{key}]");
        }
        "Icon" => {
            let key = kid(n, "UUID").map(|k| k.text.trim().to_string()).unwrap_or_default();
            nctx = format!("{ctx}>Icon[{key}]");
        }
        _ => {}
    }
    // history entries: number them in order
    let mut hist_i = 0;
    for k in &n.kids {
        let mut c = nctx.clone();
        if n.name == "History" && k.name == "Entry" {
            c = format!("{nctx}#{hist_i}");
            hist_i += 1;
            let mut sub = vec![];
            flatten_hist(k, &c, &p, &mut sub);
            out.extend(sub);
            continue;
        }
        flatten(k, &c, &p, out);
    }
}

fn flatten_hist(n: &Node, ctx: &str, path: &str, out: &mut Vec<String>) {
    // history entry: treat children directly with ctx including ordinal
    let p = format!("{path}/{}", n.name);
    for k in &n.kids {
        let c = ctx.to_string();
        match k.name.as_str() {
            "String" | "Binary" => {
                let key = kid(k, "Key").map(|x| x.text.trim().to_string()).unwrap_or_default();
                flatten(k, &format!("{c}>{}[{key}]", k.name), &p, out);
            }
            _ => flatten(k, &c, &p, out),
        }
    }
}

fn strip_ids(line: &str) -> String {
    // pattern-level summary key: drop uuids / ordinals, keep path and field key class
    let mut parts = line.splitn(3, " | ");
    let ctx = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let kind = ctx.split('>').skip(1).map(|s| s.split('#').next().unwrap_or(s)).collect::<Vec<_>>().join(">");
    format!("{path} [{kind}]")
}

fn xml_lines(xml: &[u8]) -> Vec<String> {
    let t = parse_tree_fixed(xml);
    let mut out = vec![];
    for k in &t.kids {
        flatten(k, "", "", &mut out);
    }
    out
}

// ---------------------------------------------------------------- command

pub fn run(args: &[String]) {
    // rt <in.kdbx> <pw> <keyfile|-> <out.kdbx> [--force-minor1]
    let input = &args[0];
    let pw = &args[1];
    let kf = Some(args[2].as_str()).filter(|s| *s != "-");
    let out_path = &args[3];
    let force = args.iter().any(|a| a == "--force-minor1");

    let orig = fs::read(input).unwrap();
    println!("== {input} ({} bytes)", orig.len());
    println!("original header:");
    for l in dump_header(&orig) {
        println!("{l}");
    }
    let mut db = match Database::parse(&orig, make_key(pw, kf)) {
        Ok(d) => d,
        Err(e) => {
            println!("OPEN FAILED: {e}");
            return;
        }
    };
    println!("opened: version={} entries={} groups={} attachments={} icons={} deleted_objects={}",
        db.config.version, db.num_entries(), db.num_groups(), db.num_attachments(), db.num_custom_icons(), db.deleted_objects.len());
    println!("config: outer={:?} inner={:?} comp={:?} kdf={:?}", db.config.outer_cipher_config, db.config.inner_cipher_config, db.config.compression_config, db.config.kdf_config);

    let mut saved = Vec::new();
    if let Err(e) = db.save(&mut saved, make_key(pw, kf)) {
        println!("SAVE (as opened, version {}) FAILED: {e}", db.config.version);
        if force {
            db.config.version = DatabaseVersion::KDB4(1);
            saved.clear();
            if let Err(e) = db.save(&mut saved, make_key(pw, kf)) {
                println!("SAVE (forced minor 1) FAILED: {e}");
                return;
            }
            println!("save OK after forcing config.version = KDB4(1) (original was a different minor)");
        } else {
            return;
        }
    }
    fs::write(out_path, &saved).unwrap();
    println!("saved {} bytes -> {out_path}", saved.len());
    println!("saved header:");
    for l in dump_header(&saved) {
        println!("{l}");
    }

    let db2 = Database::parse(&saved, make_key(pw, kf)).expect("reopen saved");
    println!("reopened saved file; Database == original-parse: {}", db == db2);
    // structural spot checks beyond ==
    println!("counts after: entries={} groups={} attachments={} icons={} deleted_objects={}",
        db2.num_entries(), db2.num_groups(), db2.num_attachments(), db2.num_custom_icons(), db2.deleted_objects.len());

    // XML compare
    let xa = Database::get_xml(&mut orig.as_slice(), make_key(pw, kf)).unwrap();
    let xb = Database::get_xml(&mut saved.as_slice(), make_key(pw, kf)).unwrap();
    fs::write(format!("{out_path}.before.xml"), &xa).ok();
    fs::write(format!("{out_path}.after.xml"), &xb).ok();
    let la = xml_lines(&xa);
    let lb = xml_lines(&xb);
    println!("(empty elements like <Tags></Tags> are ignored in this comparison)
inner XML: before {} bytes / {} leaf lines, after {} bytes / {} leaf lines", xa.len(), la.len(), xb.len(), lb.len());
    let mut ca: BTreeMap<&str, i32> = BTreeMap::new();
    for l in &la {
        *ca.entry(l.as_str()).or_default() += 1;
    }
    let mut cb: BTreeMap<&str, i32> = BTreeMap::new();
    for l in &lb {
        *cb.entry(l.as_str()).or_default() += 1;
    }
    let mut only_a: Vec<&str> = vec![];
    let mut only_b: Vec<&str> = vec![];
    for (l, c) in &ca {
        let d = c - cb.get(l).copied().unwrap_or(0);
        for _ in 0..d.max(0) {
            only_a.push(l);
        }
    }
    for (l, c) in &cb {
        let d = c - ca.get(l).copied().unwrap_or(0);
        for _ in 0..d.max(0) {
            only_b.push(l);
        }
    }
    println!("lines only in ORIGINAL (dropped/changed): {}", only_a.len());
    println!("lines only in SAVED (added/changed): {}", only_b.len());
    if only_a.len() + only_b.len() <= 240 {
        for l in &only_a {
            println!("   - {l}");
        }
        for l in &only_b {
            println!("   + {l}");
        }
    } else {
        summarize("ORIGINAL-only", &only_a);
        summarize("SAVED-only", &only_b);
    }
    // order check on top-level element sequence for Meta
    let meta_order = |x: &[u8]| -> Vec<String> {
        let t = parse_tree_fixed(x);
        t.kids.iter().flat_map(|k| k.kids.iter().filter(|m| m.name == "Meta").flat_map(|m| m.kids.iter().map(|c| c.name.clone())).collect::<Vec<_>>()).collect()
    };
    println!("Meta child order before: {:?}", meta_order(&xa));
    println!("Meta child order after : {:?}", meta_order(&xb));
}

fn summarize(label: &str, lines: &[&str]) {
    let mut by: BTreeMap<String, (usize, &str)> = BTreeMap::new();
    for l in lines {
        let e = by.entry(strip_ids(l)).or_insert((0, l));
        e.0 += 1;
    }
    println!("-- {label}: {} distinct patterns", by.len());
    for (k, (c, ex)) in by.iter().take(60) {
        println!("   x{c:<5} {k}\n          e.g. {ex}");
    }
}
