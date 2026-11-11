//! KDBX spike for Aegis: measurements of the `keepass` crate. See README.md.
mod api;
mod gen;
mod hygiene;
mod mem;
mod rt;

use keepass::db::{fields, Value};
use keepass::{Database, DatabaseKey};
use std::fs::{self, File};
use std::path::Path;
use std::time::Instant;

pub fn make_key(pw: &str, keyfile: Option<&str>) -> DatabaseKey {
    let mut k = DatabaseKey::new();
    if !pw.is_empty() {
        k = k.with_password(pw);
    }
    if let Some(kf) = keyfile {
        let mut f = File::open(kf).expect("keyfile");
        k = k.with_keyfile(&mut f).expect("read keyfile");
    }
    k
}

fn arg(args: &[String], i: usize) -> &str {
    args.get(i).map(|s| s.as_str()).unwrap_or_else(|| {
        eprintln!("missing argument {i}");
        std::process::exit(2)
    })
}

fn opt_keyfile(args: &[String], i: usize) -> Option<&str> {
    args.get(i).map(|s| s.as_str()).filter(|s| !s.is_empty() && *s != "-")
}

/// Fresh-process memory measurement. Prints markdown table rows.
/// mode: open (open, light view, drop db, compact, trim) | strip (open, drop attachment payloads, drop) |
///       cycle (open+drop x3)
fn measure(path: &str, pw: &str, keyfile: Option<&str>, mode: &str) {
    println!("| stage | private WS KiB | commit KiB | peak WS KiB | peak commit KiB |");
    println!("|---|---|---|---|---|");
    let base = mem::snapshot();
    mem::row("start", &base);
    let mut f = File::open(path).expect("open file");
    let t = Instant::now();
    let mut db = Database::open(&mut f, make_key(pw, keyfile)).expect("open db");
    drop(f);
    let open_ms = t.elapsed().as_millis();
    let after_open = mem::snapshot();
    mem::row(&format!("after open ({open_ms} ms, {} entries, {} attachments)", db.num_entries(), db.num_attachments()), &after_open);
    match mode {
        "strip" => {
            let mut total = 0usize;
            db.foreach_attachment_mut(|mut a| {
                total += a.data.get().len();
                a.data = Value::unprotected(Vec::<u8>::new());
            });
            mem::row(&format!("attachment payloads dropped ({} KiB freed)", total / 1024), &mem::snapshot());
            drop(db);
            mem::row("after drop(db)", &mem::snapshot());
        }
        "cycle" => {
            drop(db);
            mem::row("after drop #1", &mem::snapshot());
            for i in 2..=4 {
                let mut f = File::open(path).unwrap();
                let db = Database::open(&mut f, make_key(pw, keyfile)).unwrap();
                mem::row(&format!("after open #{i}"), &mem::snapshot());
                drop(db);
                mem::row(&format!("after drop #{i}"), &mem::snapshot());
            }
            mem::heap_compact();
            mem::row("after HeapCompact", &mem::snapshot());
            mem::trim_working_set();
            mem::row("after trim working set", &mem::snapshot());
        }
        _ => {
            // Light view an app would keep: (title, username, url, group name) per entry.
            let mut view: Vec<(String, String, String)> = Vec::with_capacity(db.num_entries());
            for e in db.iter_all_entries() {
                view.push((
                    e.get(fields::TITLE).unwrap_or("").to_string(),
                    e.get(fields::USERNAME).unwrap_or("").to_string(),
                    e.get(fields::URL).unwrap_or("").to_string(),
                ));
            }
            mem::row(&format!("light view built ({} rows), db still alive", view.len()), &mem::snapshot());
            drop(db);
            let m = mem::snapshot();
            mem::row("after drop(db), view kept", &m);
            drop(view);
            mem::row("after drop(view)", &mem::snapshot());
            mem::heap_compact();
            mem::row("after HeapCompact", &mem::snapshot());
            mem::trim_working_set();
            mem::row("after trim working set", &mem::snapshot());
        }
    }
    let end = mem::snapshot();
    println!(
        "\nsummary: baseline_pws={} KiB, steady_after_open_pws={} KiB (+{}), peak_ws={} KiB (+{}), peak_commit={} KiB (+{}), final_pws={} KiB",
        base.private_ws / 1024,
        after_open.private_ws / 1024,
        (after_open.private_ws.saturating_sub(base.private_ws)) / 1024,
        end.peak_ws / 1024,
        (end.peak_ws.saturating_sub(base.peak_ws)) / 1024,
        end.peak_commit / 1024,
        (end.peak_commit.saturating_sub(base.peak_commit)) / 1024,
        end.private_ws / 1024
    );
}

fn median(v: &mut Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

/// Timing: KDF-only (empty db with same KDF), decrypt-only (get_xml), full open, save (memory + atomic file).
fn speed(path: &str, pw: &str, keyfile: Option<&str>, tmpdir: &str) {
    let runs = 3;
    let data = fs::read(path).unwrap();
    let mut t_open = vec![];
    let mut t_xml = vec![];
    let mut t_kdf = vec![];
    let mut t_save = vec![];
    let mut t_atomic = vec![];
    let mut db = Database::parse(&data, make_key(pw, keyfile)).unwrap();
    for _ in 0..runs {
        let t = Instant::now();
        let d = Database::parse(&data, make_key(pw, keyfile)).unwrap();
        t_open.push(t.elapsed().as_secs_f64() * 1000.0);
        drop(d);
        let t = Instant::now();
        let x = Database::get_xml(&mut data.as_slice(), make_key(pw, keyfile)).unwrap();
        t_xml.push(t.elapsed().as_secs_f64() * 1000.0);
        let xml_len = x.len();
        drop(x);
        let _ = xml_len;
        // KDF only: empty db with the same config, saved and opened (both operations dominated by KDF)
        let empty = Database::with_config(db.config.clone());
        let mut buf = Vec::new();
        empty.save(&mut buf, make_key(pw, keyfile)).unwrap();
        let t = Instant::now();
        let _ = Database::parse(&buf, make_key(pw, keyfile)).unwrap();
        t_kdf.push(t.elapsed().as_secs_f64() * 1000.0);
        // save: needs minor version 1
        let t = Instant::now();
        let mut out = Vec::new();
        db.save(&mut out, make_key(pw, keyfile)).unwrap();
        t_save.push(t.elapsed().as_secs_f64() * 1000.0);
        // atomic save to disk: temp file in same dir + fsync + rename
        let t = Instant::now();
        atomic_save(&db, make_key(pw, keyfile), &Path::new(tmpdir).join("speed-atomic.kdbx"));
        t_atomic.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    db.meta.database_name = db.meta.database_name.clone();
    println!(
        "{path}: size={} KiB open={:.0} ms (kdf~{:.0}, decrypt+inflate w/o parse={:.0}, xml-parse~{:.0}) save_mem={:.0} ms atomic_save_disk={:.0} ms",
        data.len() / 1024,
        median(&mut t_open.clone()),
        median(&mut t_kdf.clone()),
        median(&mut t_xml.clone()),
        (median(&mut t_open.clone()) - median(&mut t_xml.clone())).max(0.0),
        median(&mut t_save),
        median(&mut t_atomic)
    );
    let _ = fs::remove_file(Path::new(tmpdir).join("speed-atomic.kdbx"));
}

/// Demonstrates that `Database::save` writes to any `Write`: temp file + fsync + rename.
pub fn atomic_save(db: &Database, key: DatabaseKey, dest: &Path) {
    use std::io::Write;
    let tmp = dest.with_extension("kdbx.tmp");
    {
        let mut f = File::create(&tmp).unwrap();
        let mut w = std::io::BufWriter::new(&mut f);
        db.save(&mut w, key).unwrap();
        w.flush().unwrap();
        drop(w);
        f.sync_all().unwrap();
    }
    fs::rename(&tmp, dest).unwrap();
}

/// Shared-attachment hazard: open a db where two entries share one binary, delete one entry, save.
fn shared_test(path: &str, pw: &str, out: &str, fix: bool) {
    let mut db = Database::open(&mut File::open(path).unwrap(), make_key(pw, None)).unwrap();
    println!("attachments in pool: {}", db.num_attachments());
    for a in db.iter_all_attachments() {
        println!("  attachment {} -> back-references after open: {}", a.id(), a.entries(true).count());
    }
    if fix {
        let removed = db.remove_unused_attachments();
        println!("remove_unused_attachments() removed {removed}; back-references now:");
        for a in db.iter_all_attachments() {
            println!("  attachment {} -> back-references: {}", a.id(), a.entries(true).count());
        }
    }
    let id = db.iter_all_entries().find(|e| e.get(fields::TITLE) == Some("CLI entry v3")).unwrap().id();
    db.entry_mut(id).unwrap().remove();
    println!("after removing 'CLI entry v3': attachments in pool: {}", db.num_attachments());
    let mut buf = Vec::new();
    db.save(&mut buf, make_key(pw, None)).unwrap();
    fs::write(out, &buf).unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match arg(&args, 0) {
        "gen" => gen::run(Path::new(arg(&args, 1))),
        "measure" => measure(arg(&args, 1), arg(&args, 2), opt_keyfile(&args, 3), args.get(4).map(|s| s.as_str()).unwrap_or("open")),
        "speed" => speed(arg(&args, 1), arg(&args, 2), opt_keyfile(&args, 3), arg(&args, 4)),
        "empty" => {
            // empty Argon2id shell database (used as a starting point for KeePassXC-authored files)
            let db = gen::build(gen::argon2id(), 0, false, 1);
            gen::save_to(&db, make_key(arg(&args, 2), opt_keyfile(&args, 3)), Path::new(arg(&args, 1)));
        }
        "sharedtest" => shared_test(arg(&args, 1), arg(&args, 2), arg(&args, 3), arg(&args, 4) == "fix"),
        "histtest" => {
            let mut db = Database::open(&mut File::open(arg(&args, 1)).unwrap(), make_key(arg(&args, 2), None)).unwrap();
            let id = db.iter_all_entries().find(|e| e.get(fields::TITLE) == Some("CLI entry v3")).unwrap().id();
            let show = |db: &Database, label: &str| {
                let e = db.entry(id).unwrap();
                let v: Vec<String> = e.history.as_ref().unwrap().get_entries().iter().map(|h| format!("{} / {}", h.times.last_modification.map(|t| t.to_string()).unwrap_or_default(), h.get(fields::USERNAME).unwrap_or(""))).collect();
                println!("{label}: {} history items in Vec order: {:?}", v.len(), v);
            };
            show(&db, "loaded");
            db.entry_mut(id).unwrap().edit_tracking(|t| t.set_unprotected(fields::USERNAME, "edited-by-crate"));
            show(&db, "after one edit_tracking (new snapshot = previous state of entry)");
        }
        "hygiene" => hygiene::run(),
        "rt" => rt::run(&args[1..]),
        "api" => api::run(&args[1..]),
        c => {
            eprintln!("unknown command {c}");
            std::process::exit(2)
        }
    }
}
