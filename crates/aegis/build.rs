//! Embeds `aegis.manifest` in the executable (step 4.13): the process uses the Windows segment
//! heap. With the default heap the small blocks of a 5,000-entry database took about 1.3 MB more
//! private working set. Only the MSVC linker is given the manifest; other targets build as before.

fn main() {
    println!("cargo:rerun-if-changed=aegis.manifest");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "msvc");
    if let (true, Ok(dir)) = (msvc, std::env::var("CARGO_MANIFEST_DIR")) {
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bins=/MANIFESTINPUT:{dir}/aegis.manifest");
    }
}
