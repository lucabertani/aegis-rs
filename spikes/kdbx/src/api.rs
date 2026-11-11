//! API coverage probes: each check builds data with the crate, saves to memory, reopens and compares.
use crate::gen::{argon2id, dt};
use argon2::Version;
use keepass::config::{
    CompressionConfig, DatabaseVersion, InnerCipherConfig, KdfConfig, OuterCipherConfig, VariantDictionary,
};
use keepass::db::{
    fields, AutoType, AutoTypeAssociation, CustomDataItem, CustomDataValue, DataTransferObfuscation, Icon, Times, Value,
};
use keepass::{Database, DatabaseKey};
use std::fs::File;

fn rt(db: &Database, key: impl Fn() -> DatabaseKey) -> Result<Database, String> {
    let mut buf = Vec::new();
    db.save(&mut buf, key()).map_err(|e| format!("save: {e}"))?;
    Database::parse(&buf, key()).map_err(|e| format!("open: {e}"))
}

fn report(name: &str, ok: bool, detail: &str) {
    println!("{:<4} {name}{}", if ok { "OK" } else { "FAIL" }, if detail.is_empty() { String::new() } else { format!("  -- {detail}") });
}

pub fn run(args: &[String]) {
    let keyfile = args.first().cloned().unwrap_or_else(|| "../../testdata/spike.keyx".into());
    let pw = || DatabaseKey::new().with_password("p1");

    // --- new db, groups, entries, fields, tags, expiry
    let mut db = Database::new();
    let (eid, gid) = {
        let mut root = db.root_mut();
        let mut g = root.add_group();
        g.name = "G".into();
        g.notes = Some("group notes".into());
        g.tags.push("gtag".into());
        g.default_autotype_sequence = Some("{PASSWORD}".into());
        g.enable_autotype = Some(false);
        g.enable_searching = Some(true);
        g.is_expanded = false;
        g.times.expires = Some(true);
        g.times.expiry = dt(2030, 1, 2);
        g.custom_data.insert("gk".into(), CustomDataItem { value: Some(CustomDataValue::String("gv".into())), last_modification_time: Some(dt(2026, 1, 1)) });
        let gid = g.id();
        let mut e = g.add_entry();
        e.set_unprotected(fields::TITLE, "T");
        e.set_protected(fields::PASSWORD, "secret");
        e.set_unprotected("Plain field", "pv");
        e.set_protected("Secret field", "sv");
        e.set_protected(fields::OTP, "otpauth://totp/Ex:a@b.c?secret=JBSWY3DPEHPK3PXP&issuer=Ex&period=30&digits=6");
        e.tags = vec!["a".into(), "b".into()];
        e.times.expires = Some(true);
        e.times.expiry = dt(2031, 3, 4);
        e.override_url = Some("cmd://x".into());
        e.foreground_color = Some("#112233".parse().unwrap());
        e.autotype = Some(AutoType {
            enabled: true,
            default_sequence: Some("{USERNAME}{TAB}{PASSWORD}".into()),
            data_transfer_obfuscation: DataTransferObfuscation::UseClipboard,
            associations: vec![AutoTypeAssociation { window: "*W*".into(), sequence: "{PASSWORD}".into() }],
        });
        e.custom_data.insert("ek".into(), CustomDataItem { value: Some(CustomDataValue::Binary(vec![1, 2, 3])), last_modification_time: None });
        e.set_icon_builtin(12);
        e.add_attachment("prot.bin", Value::protected(vec![9; 10]));
        e.add_attachment("plain.bin", Value::unprotected(vec![8; 10]));
        let eid = e.id();
        let mut g2 = g.add_group();
        g2.name = "nested".into();
        g2.set_icon_custom_new(vec![7, 7, 7]);
        (eid, gid)
    };
    db.meta.database_name = Some("N".into());
    db.meta.custom_data.insert("mk".into(), CustomDataItem { value: Some(CustomDataValue::String("mv".into())), last_modification_time: None });
    let mut pcd = VariantDictionary::new();
    pcd.set("example", 42u32);
    db.config.public_custom_data = Some(pcd);
    // history
    db.entry_mut(eid).unwrap().edit_tracking(|t| {
        t.set_protected(fields::PASSWORD, "secret2");
    });
    db.entry_mut(eid).unwrap().edit_tracking(|t| {
        t.set_protected(fields::PASSWORD, "secret3");
    });
    // recycle bin (no helper exists: build it by hand)
    let bin = {
        let mut r = db.root_mut();
        let mut b = r.add_group();
        b.name = "Recycle Bin".into();
        b.id()
    };
    db.meta.recyclebin_enabled = Some(true);
    db.meta.recyclebin_uuid = Some(bin.uuid());
    let doomed = db.group_mut(gid).unwrap().add_entry().edit(|e| e.set_unprotected(fields::TITLE, "doomed")).id();
    db.entry_mut(doomed).unwrap().move_to(bin).unwrap();
    let gone = db.group_mut(gid).unwrap().add_entry().id();
    db.entry_mut(gone).unwrap().track_changes().remove();

    let db2 = rt(&db, pw);
    match &db2 {
        Err(e) => report("new db + full feature save/reopen", false, e),
        Ok(d0) => {
            let mut d = d0.clone();
            let eq_raw = d == db;
            let refs_raw = d.iter_all_attachments().all(|a| a.entries(true).count() > 0);
            d.remove_unused_attachments();
            let d = &d;
            let mut orig = db.clone();
            orig.remove_unused_attachments();
            report("new db + full feature save/reopen == original", *d == orig, &format!("both sides normalised with Database::remove_unused_attachments() (in-memory db also lacks history back-refs); raw comparison equal: {eq_raw}"));
            report("attachment back-references populated after open", refs_raw, "NOT rebuilt by open(): any removal of an entry/attachment can delete a shared binary (see sharedtest)");
            if *d != orig {
                println!("     diff: config={} meta={} deleted_objects={}", d.config == db.config, d.meta == db.meta, d.deleted_objects == db.deleted_objects);
                if d.meta != db.meta { println!("     meta before: {:?}
     meta after : {:?}", db.meta, d.meta); }
                if d.config != db.config { println!("     cfg before: {:?}
     cfg after : {:?}", db.config, d.config); }
                for a in db.iter_all_entries() {
                    let b = d.entry(a.id()).unwrap();
                    if *a != *b { println!("     entry differs: {:?}
        vs {:?}", &*a, &*b); }
                }
                for a in db.iter_all_attachments() {
                    let b = d.attachment(a.id()).unwrap();
                    if *a != *b { println!("     attachment differs: id={} refs before {:?} after {:?}", a.id(), a.entries(true).map(|e| e.id().to_string()).collect::<Vec<_>>(), b.entries(true).map(|e| e.id().to_string()).collect::<Vec<_>>()); }
                }
                for a in db.iter_all_custom_icons() {
                    let b = d.custom_icon(a.id()).unwrap();
                    if *a != *b { println!("     custom icon differs: {:?} vs {:?}", &*a, &*b); }
                }
                println!("     counts: attachments {} vs {}, icons {} vs {}, entries {} vs {}, groups {} vs {}", db.num_attachments(), d.num_attachments(), db.num_custom_icons(), d.num_custom_icons(), db.num_entries(), d.num_entries(), db.num_groups(), d.num_groups());
                for a in db.iter_all_groups() {
                    let b = d.group(a.id()).unwrap();
                    if *a != *b { println!("     group differs: {:?}
        vs {:?}", &*a, &*b); }
                }
            }
            let e = d.entry(eid).unwrap();
            report("custom fields protected/unprotected kept", e.fields["Secret field"].is_protected() && !e.fields["Plain field"].is_protected(), "");
            report("tags / expiry / override url / colours", e.tags == ["a", "b"] && e.times.expiry == dt(2031, 3, 4) && e.times.expires == Some(true) && e.override_url.is_some() && e.foreground_color.is_some(), "");
            report("history (2 revisions, passwords)", e.history.as_ref().map(|h| h.get_entries().len()) == Some(2) && e.historical(0).unwrap().get(fields::PASSWORD) == Some("secret2"), "newest history item has index 0 in the Vec");
            report("attachments protected flag kept", e.attachment_by_name("prot.bin").unwrap().is_protected() && !e.attachment_by_name("plain.bin").unwrap().is_protected(), "");
            report("AutoType settings + associations", e.autotype.as_ref().map(|a| a.associations.len()) == Some(1), "");
            report("custom data entry/group/meta", !e.custom_data.is_empty() && !d.meta.custom_data.is_empty() && !d.group(gid).unwrap().custom_data.is_empty(), "");
            report("built-in icon + custom icon (group)", e.icon() == Some(&Icon::BuiltIn(12)) && d.num_custom_icons() == 1, "");
            report("group fields (notes, tags, autotype flags, expanded, expiry)", { let g = d.group(gid).unwrap(); g.notes.is_some() && g.tags == ["gtag"] && g.enable_autotype == Some(false) && !g.is_expanded && g.times.expiry == dt(2030, 1, 2) }, "");
            report("recycle bin + DeletedObjects", d.recycle_bin().map(|b| b.entries().count()) == Some(1) && d.deleted_objects.contains_key(&gone.uuid()), "move-to-bin must be written by the app (no helper); track_changes().remove() = hard delete + DeletedObjects");
            report("public custom data (outer header 12)", d.config.public_custom_data.is_some(), "");
            let otp = e.get_otp();
            report("TOTP parse + code (otpauth URI)", otp.is_ok() && otp.as_ref().unwrap().value_at(59).code.len() == 6, "feature `totp`; code for t=59 computed");
        }
    }

    // --- key handling
    let kf_ok = File::open(&keyfile).is_ok();
    if kf_ok {
        let mk = |p: Option<&str>, k: bool| {
            let mut key = DatabaseKey::new();
            if let Some(p) = p {
                key = key.with_password(p);
            }
            if k {
                key = key.with_keyfile(&mut File::open(&keyfile).unwrap()).unwrap();
            }
            key
        };
        for (n, p, k) in [("password only", Some("p1"), false), ("key file only", None, true), ("password + key file", Some("p1"), true)] {
            let mut buf = Vec::new();
            db.save(&mut buf, mk(p, k)).unwrap();
            let ok = Database::parse(&buf, mk(p, k)).is_ok();
            let wrong = Database::parse(&buf, mk(Some("wrong"), k)).is_err();
            let partial = if p.is_some() && k { Database::parse(&buf, mk(p, false)).is_err() && Database::parse(&buf, mk(None, true)).is_err() } else { true };
            report(&format!("open/save with {n}"), ok && wrong && partial, "");
        }
    } else {
        report("key file tests", false, "key file not found");
    }
    // change master key: open with p1, save with p2
    {
        let mut buf = Vec::new();
        db.save(&mut buf, pw()).unwrap();
        let opened = Database::parse(&buf, pw()).unwrap();
        let mut buf2 = Vec::new();
        opened.save(&mut buf2, DatabaseKey::new().with_password("p2")).unwrap();
        let old_fails = Database::parse(&buf2, pw()).is_err();
        let new_ok = Database::parse(&buf2, DatabaseKey::new().with_password("p2")).is_ok();
        report("change master key (re-save with other DatabaseKey)", old_fails && new_ok, "DatabaseKey is not stored in Database; it is passed to every save()");
    }
    // change KDF / ciphers / compression
    let kdfs = [
        ("AES-KDF 100k", KdfConfig::Aes { rounds: 100_000 }),
        ("Argon2d 8 MiB", KdfConfig::Argon2 { iterations: 3, memory: 8 << 20, parallelism: 2, version: Version::Version13 }),
        ("Argon2id 8 MiB", KdfConfig::Argon2id { iterations: 3, memory: 8 << 20, parallelism: 2, version: Version::Version13 }),
    ];
    for (n, k) in kdfs {
        let mut d = db.clone();
        d.config.kdf_config = k.clone();
        let ok = rt(&d, pw).map(|x| x.config.kdf_config == k).unwrap_or(false);
        report(&format!("change KDF -> {n}"), ok, "");
    }
    for (o, i, c) in [
        (OuterCipherConfig::ChaCha20, InnerCipherConfig::ChaCha20, CompressionConfig::None),
        (OuterCipherConfig::Twofish, InnerCipherConfig::Salsa20, CompressionConfig::GZip),
        (OuterCipherConfig::AES256, InnerCipherConfig::Plain, CompressionConfig::GZip),
    ] {
        let mut d = db.clone();
        d.config.kdf_config = KdfConfig::Aes { rounds: 1000 };
        d.config.outer_cipher_config = o.clone();
        d.config.inner_cipher_config = i.clone();
        d.config.compression_config = c.clone();
        let ok = rt(&d, pw).and_then(|mut x| { x.remove_unused_attachments(); let mut y = d.clone(); y.remove_unused_attachments(); Ok(x == y) }).unwrap_or(false);
        report(&format!("change ciphers outer={o:?} inner={i:?} compression={c:?}"), ok, "");
    }

    // --- time precision
    {
        let mut d = Database::new();
        let t = chrono::DateTime::from_timestamp(1_800_000_000, 123_456_789).unwrap().naive_utc();
        d.root_mut().add_entry().edit(|e| {
            e.times.last_modification = Some(t);
        });
        let d2 = rt(&d, pw).unwrap();
        let got = d2.iter_all_entries().next().unwrap().times.last_modification.unwrap();
        report("timestamp precision", got != t, &format!("wrote {t}, read back {got}: sub-second part is dropped (KDBX stores whole seconds)"));
        let _ = Times::now();
    }

    // --- field order stability
    {
        let mut d = Database::new();
        let id = d.root_mut().add_entry().edit(|e| {
            for i in 0..12 {
                e.set_unprotected(format!("Field{i:02}"), "x");
            }
        }).id();
        let mut orders = std::collections::BTreeSet::new();
        for _ in 0..5 {
            let d2 = rt(&d, pw).unwrap();
            // order observable only through the inner XML; use get_xml
            let mut buf = Vec::new();
            d2.save(&mut buf, pw()).unwrap();
            let xml = Database::get_xml(&mut buf.as_slice(), pw()).unwrap();
            let s = String::from_utf8(xml).unwrap();
            let order: Vec<&str> = s.split("<Key>").skip(1).map(|p| p.split('<').next().unwrap()).collect();
            orders.insert(order.join(","));
            let _ = id;
        }
        report("deterministic field order in saved XML", orders.len() == 1, &format!("{} distinct orders over 5 saves (fields are a HashMap)", orders.len()));
    }

    // --- version gating
    {
        let mut d = Database::new();
        d.config.version = DatabaseVersion::KDB4(0);
        let r = rt(&d, pw);
        report("save of KDBX 4.0 database (as opened)", r.is_err(), &format!("{:?}", r.err()));
        d.config.version = DatabaseVersion::KDB3(1);
        let r = rt(&d, pw);
        report("save of KDBX 3.x database", r.is_err(), &format!("{:?}", r.err()));
    }
    // argon2id default in this spike
    let _ = argon2id();
}
