//! Deterministic generation of throwaway test databases with the keepass crate.
use argon2::Version;
use chrono::NaiveDate;
use keepass::config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig};
use keepass::db::{fields, CustomDataItem, CustomDataValue, GroupId, Value};
use keepass::{Database, DatabaseKey};
use std::fs;
use std::path::Path;

pub const PW: &str = "spike-test-pw-1";
pub const PW_KEYFILE: &str = "spike-test-pw-keyfile";

pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    pub fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n + 8);
        while v.len() < n {
            v.extend_from_slice(&self.next().to_le_bytes());
        }
        v.truncate(n);
        v
    }
    pub fn password(&mut self, n: usize) -> String {
        const A: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*";
        (0..n).map(|_| A[(self.next() % A.len() as u64) as usize] as char).collect()
    }
}

pub fn argon2id() -> KdfConfig {
    KdfConfig::Argon2id { iterations: 2, memory: 64 * 1024 * 1024, parallelism: 2, version: Version::Version13 }
}
pub fn aes_kdf() -> KdfConfig {
    KdfConfig::Aes { rounds: 6_000_000 }
}

const SITES: [&str; 20] = [
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo",
    "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango",
];

pub fn dt(y: i32, m: u32, d: u32) -> chrono::NaiveDateTime {
    NaiveDate::from_ymd_opt(y, m, d).unwrap().and_hms_opt(12, 30, 45).unwrap()
}

pub fn build(kdf: KdfConfig, n: usize, extras: bool, seed: u64) -> Database {
    let mut cfg = DatabaseConfig::default();
    cfg.kdf_config = kdf;
    cfg.outer_cipher_config = OuterCipherConfig::AES256;
    cfg.inner_cipher_config = InnerCipherConfig::ChaCha20;
    cfg.compression_config = CompressionConfig::GZip;
    let mut db = Database::with_config(cfg);
    db.meta.database_name = Some("Aegis spike test db".into());
    db.meta.generator = Some("aegis-kdbx-spike".into());
    let mut rng = Rng::new(seed);

    // 10 top-level groups, each with 2 children => 30 groups.
    let mut group_ids: Vec<GroupId> = Vec::new();
    for g in 0..10 {
        let mut root = db.root_mut();
        let mut top = root.add_group();
        top.name = format!("Group {g:02}");
        group_ids.push(top.id());
        for c in 0..2 {
            let mut sub = top.add_group();
            sub.name = format!("Group {g:02}.{c}");
            group_ids.push(sub.id());
        }
    }

    let mut entry_ids = Vec::new();
    for i in 0..n {
        let gid = group_ids[i % group_ids.len()];
        let site = SITES[i % SITES.len()];
        let pw = rng.password(16);
        let pin = rng.password(6);
        let acc = rng.next() % 100_000_000;
        let mut g = db.group_mut(gid).unwrap();
        let mut e = g.add_entry();
        e.set_unprotected(fields::TITLE, format!("Entry {i:05} - {site}"));
        e.set_unprotected(fields::USERNAME, format!("user{i}@example.com"));
        e.set_protected(fields::PASSWORD, pw);
        e.set_unprotected(fields::URL, format!("https://{site}.example.com/login"));
        e.set_unprotected(
            fields::NOTES,
            format!("Notes for entry {i}. This is a fixed-size filler sentence to resemble real notes."),
        );
        e.set_unprotected("Account ID", format!("ACC-{acc:08}"));
        if i % 10 == 0 {
            e.set_protected("PIN", pin);
        }
        if i % 25 == 0 {
            e.set_protected(
                fields::OTP,
                "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&period=30&digits=6",
            );
        }
        e.tags.push(site.to_string());
        e.tags.push(format!("t{}", i % 7));
        e.times.creation = Some(dt(2025, 1 + (i % 12) as u32, 1 + (i % 28) as u32));
        e.times.last_modification = Some(dt(2026, 1 + (i % 12) as u32, 1 + (i % 28) as u32));
        if i % 20 == 0 {
            e.times.expires = Some(true);
            e.times.expiry = dt(2027, 6, 15);
        }
        entry_ids.push(e.id());
    }

    if extras {
        // attachments: three ~100 KB, one ~2 MB (pseudo-random => incompressible)
        for (k, idx) in [5usize, 50, 100].iter().enumerate() {
            if *idx < n {
                let data = rng.bytes(100 * 1024);
                let mut e = db.entry_mut(entry_ids[*idx]).unwrap();
                e.add_attachment(format!("doc{k}.bin"), Value::protected(data));
            }
        }
        if n > 200 {
            let data = rng.bytes(2 * 1024 * 1024);
            let mut e = db.entry_mut(entry_ids[200]).unwrap();
            e.add_attachment("big.bin", Value::protected(data));
        }
        // history: first 50 entries edited 3 times
        for idx in 0..50.min(n) {
            for r in 0..3 {
                let np = rng.password(16);
                let mut e = db.entry_mut(entry_ids[idx]).unwrap();
                e.edit_tracking(|t| {
                    t.set_protected(fields::PASSWORD, np);
                    t.set_unprotected(fields::NOTES, format!("revision {r} of entry {idx}"));
                });
            }
        }
        // custom data at entry / meta level
        {
            let mut e = db.entry_mut(entry_ids[1]).unwrap();
            e.custom_data.insert(
                "spike-entry".into(),
                CustomDataItem { value: Some(CustomDataValue::String("v".into())), last_modification_time: Some(dt(2026, 1, 1)) },
            );
        }
        db.meta.custom_data.insert(
            "spike-meta".into(),
            CustomDataItem { value: Some(CustomDataValue::String("v".into())), last_modification_time: None },
        );
        // custom icon
        {
            let mut e = db.entry_mut(entry_ids[2]).unwrap();
            e.set_icon_custom_new(vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4]);
        }
        // recycle bin: create group, register in meta, move 5 entries there; hard-delete one (DeletedObjects)
        let bin_id = {
            let mut root = db.root_mut();
            let mut bin = root.add_group();
            bin.name = "Recycle Bin".into();
            bin.id()
        };
        db.meta.recyclebin_enabled = Some(true);
        db.meta.recyclebin_uuid = Some(bin_id.uuid());
        for idx in 300..305.min(n) {
            db.entry_mut(entry_ids[idx]).unwrap().move_to(bin_id).unwrap();
        }
        if n > 310 {
            db.entry_mut(entry_ids[310]).unwrap().track_changes().remove();
        }
    }
    db
}

pub fn save_to(db: &Database, key: DatabaseKey, path: &Path) {
    let mut buf = Vec::new();
    db.save(&mut buf, key).expect("save");
    fs::write(path, &buf).expect("write");
    println!("wrote {} ({} bytes, {} entries)", path.display(), buf.len(), db.num_entries());
}

pub fn run(outdir: &Path) {
    fs::create_dir_all(outdir).unwrap();
    let keyfile = outdir.join("spike.keyx");
    let sizes = [("small", 50usize, false), ("medium", 500, true), ("large", 5000, false)];
    for (name, n, extras) in sizes {
        for (kname, kdf) in [("argon2id", argon2id()), ("aes", aes_kdf())] {
            let db = build(kdf, n, extras, 0xA361_0000 + n as u64);
            save_to(&db, DatabaseKey::new().with_password(PW), &outdir.join(format!("{name}-{kname}.kdbx")));
        }
    }
    if keyfile.exists() {
        let db = build(argon2id(), 50, false, 0xA361_0001);
        let mut f = fs::File::open(&keyfile).unwrap();
        let key = DatabaseKey::new().with_password(PW_KEYFILE).with_keyfile(&mut f).unwrap();
        save_to(&db, key, &outdir.join("small-keyfile.kdbx"));
    } else {
        eprintln!("spike.keyx missing: create it with keepassxc-cli first");
    }
}
