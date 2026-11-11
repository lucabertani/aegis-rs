//! Secret-hygiene probe: scans this process's own private committed memory for known secret strings
//! after each stage (save, drop, open, drop). The needles are compile-time literals (they live in the
//! image, which is not scanned) and the search pattern is stored shifted by +1 so the plaintext needle
//! never exists in a scanned region except through the crate's own copies.
use keepass::db::{fields, Value};
use keepass::{Database, DatabaseKey};
use std::ffi::c_void;
use windows::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_GUARD, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS,
    PAGE_READWRITE,
};

const ENTRY_PW: &str = "Zq7#pLmN-needle-PASS-4491";
const MASTER_PW: &str = "Zq7#pLmN-needle-MASTER-8812";
const ATTACH: &[u8] = b"Zq7#pLmN-needle-ATTACHMENT-5530-padding-padding";

fn enc(s: &[u8]) -> Vec<u8> {
    s.iter().map(|b| b.wrapping_add(1)).collect()
}

fn count(pat_enc: &[u8]) -> usize {
    let mut total = 0usize;
    let mut addr: usize = 0;
    unsafe {
        loop {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            if VirtualQuery(Some(addr as *const c_void), &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) == 0 {
                break;
            }
            let base = mbi.BaseAddress as usize;
            let size = mbi.RegionSize;
            let readable = mbi.State == MEM_COMMIT
                && mbi.Type == MEM_PRIVATE
                && (mbi.Protect & PAGE_GUARD) == PAGE_PROTECTION_FLAGS(0)
                && (mbi.Protect & PAGE_NOACCESS) == PAGE_PROTECTION_FLAGS(0)
                && mbi.Protect == PAGE_READWRITE;
            if readable {
                let s = std::slice::from_raw_parts(base as *const u8, size);
                // naive scan on shifted bytes
                let n = pat_enc.len();
                if s.len() >= n {
                    let first = pat_enc[0].wrapping_sub(1);
                    let mut i = 0;
                    while i + n <= s.len() {
                        if s[i] == first {
                            let mut ok = true;
                            for k in 1..n {
                                if s[i + k].wrapping_add(1) != pat_enc[k] {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                total += 1;
                                i += n;
                                continue;
                            }
                        }
                        i += 1;
                    }
                }
            }
            addr = base + size;
            if addr == 0 {
                break;
            }
        }
    }
    total
}

pub fn run() {
    let pw_pat = enc(b"PASS-4491");
    let master_pat = enc(b"MASTER-8812");
    let att_pat = enc(b"ATTACHMENT-5530-padding-padding");
    let report = |stage: &str| {
        // the pattern vectors are shifted, so they do not match themselves
        println!("| {stage} | {} | {} | {} |", count(&pw_pat), count(&master_pat), count(&att_pat));
    };
    println!("| stage | entry password copies | master password copies | attachment copies |");
    println!("|---|---|---|---|");
    report("start");
    let mut db = Database::new();
    db.root_mut().add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "needle");
        e.set_protected(fields::PASSWORD, ENTRY_PW);
        e.add_attachment("a.bin", Value::protected(ATTACH.to_vec()));
    });
    report("db built in memory (live db)");
    let mut buf = Vec::new();
    db.save(&mut buf, DatabaseKey::new().with_password(MASTER_PW)).unwrap();
    report("after save (db alive, key consumed)");
    drop(db);
    report("after drop(db)");
    let db2 = Database::parse(&buf, DatabaseKey::new().with_password(MASTER_PW)).unwrap();
    report("after open (db2 alive)");
    drop(db2);
    report("after drop(db2)");
    drop(buf);
    report("after drop(file buffer)");
}
