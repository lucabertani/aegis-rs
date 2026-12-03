//! Build script of the executable (steps 4.13 and 8.1).
//!
//! - Embeds `aegis.manifest` (step 4.13): the process uses the Windows segment heap. With the
//!   default heap the small blocks of a 5,000-entry database took about 1.3 MB more private
//!   working set.
//! - Embeds a resource file (step 8.1) with the version information (product name, version from
//!   the workspace, description: what Explorer, the task manager and the startup list show) and
//!   the icon of the program: the shield of the tray, drawn by `crates/platform/src/icon.rs`.
//!
//! No tool and no crate is needed: the `.res` file is written here, byte by byte, instead of
//! being compiled by `rc.exe`, which is not on every machine that has the MSVC linker. Only the
//! MSVC linker is given the files; other targets build as before.

use std::path::PathBuf;

// The drawing of the tray icon. The file refers to `crate::TrayIcon`: this stands in for it.
#[allow(
    dead_code,
    reason = "the stand-in has the two variants of the real enum"
)]
#[derive(Clone, Copy)]
enum TrayIcon {
    Active,
    Inactive,
}

#[allow(
    dead_code,
    missing_docs,
    reason = "the file is shared with the platform crate"
)]
#[path = "../platform/src/icon.rs"]
mod icon;

/// Sizes of the icon images, in pixels. Larger ones are scaled by Windows.
const ICON_SIZES: [u32; 6] = [16, 24, 32, 48, 64, 128];

/// Language of the resources: English (United States), code page Unicode.
const LANGUAGE: u16 = 0x0409;
const CODE_PAGE: u16 = 0x04B0;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;

fn main() {
    println!("cargo:rerun-if-changed=aegis.manifest");
    println!("cargo:rerun-if-changed=../platform/src/icon.rs");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "msvc");
    let (true, Ok(dir), Ok(out)) = (
        msvc,
        std::env::var("CARGO_MANIFEST_DIR"),
        std::env::var("OUT_DIR"),
    ) else {
        return;
    };
    println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bins=/MANIFESTINPUT:{dir}/aegis.manifest");

    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_owned());
    let res = PathBuf::from(out).join("aegis.res");
    std::fs::write(&res, resource_file(&version)).expect("the resource file can be written");
    println!("cargo:rustc-link-arg-bins={}", res.display());
}

/// The whole `.res` file: the empty entry that starts every such file, the icon images, the
/// icon group and the version information.
fn resource_file(version: &str) -> Vec<u8> {
    let mut out = Vec::new();
    resource(&mut out, 0, 0, 0, &[]);
    let mut group = Vec::new();
    group.extend_from_slice(&0_u16.to_le_bytes()); // reserved
    group.extend_from_slice(&1_u16.to_le_bytes()); // type: icon
    group.extend_from_slice(
        &u16::try_from(ICON_SIZES.len())
            .expect("a few")
            .to_le_bytes(),
    );
    for (index, size) in ICON_SIZES.into_iter().enumerate() {
        let id = u16::try_from(index + 1).expect("a few");
        let image = icon_image(size);
        resource(&mut out, RT_ICON, id, LANGUAGE, &image);
        let side = u8::try_from(size).unwrap_or(0); // 0 means 256
        group.extend_from_slice(&[side, side, 0, 0]);
        group.extend_from_slice(&1_u16.to_le_bytes()); // planes
        group.extend_from_slice(&32_u16.to_le_bytes()); // bits per pixel
        group.extend_from_slice(&u32::try_from(image.len()).expect("small").to_le_bytes());
        group.extend_from_slice(&id.to_le_bytes());
    }
    // the group with the lowest id is the icon of the program in Explorer
    resource(&mut out, RT_GROUP_ICON, 1, LANGUAGE, &group);
    resource(&mut out, RT_VERSION, 1, LANGUAGE, &version_info(version));
    out
}

/// One entry of the file, with the type and the name as numbers.
fn resource(out: &mut Vec<u8>, kind: u16, name: u16, language: u16, data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).expect("small").to_le_bytes());
    out.extend_from_slice(&32_u32.to_le_bytes()); // size of this header
    for number in [kind, name] {
        out.extend_from_slice(&0xFFFF_u16.to_le_bytes());
        out.extend_from_slice(&number.to_le_bytes());
    }
    out.extend_from_slice(&0_u32.to_le_bytes()); // data version
    out.extend_from_slice(&0x0030_u16.to_le_bytes()); // movable, pure
    out.extend_from_slice(&language.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // version
    out.extend_from_slice(&0_u32.to_le_bytes()); // characteristics
    out.extend_from_slice(data);
    pad(out);
}

fn pad(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

/// An icon image as the system stores it in a resource: a bitmap header, the pixels from the
/// bottom row up (blue, green, red, alpha) and an all-zero mask (the alpha channel does the work).
fn icon_image(size: u32) -> Vec<u8> {
    let mut image = Vec::new();
    image.extend_from_slice(&40_u32.to_le_bytes());
    image.extend_from_slice(&size.to_le_bytes());
    image.extend_from_slice(&(size * 2).to_le_bytes()); // the image and the mask
    image.extend_from_slice(&1_u16.to_le_bytes());
    image.extend_from_slice(&32_u16.to_le_bytes());
    image.extend_from_slice(&[0; 24]); // no compression, default size and resolution, no palette
    let pixels = icon::shield_bgra(size);
    let row = usize::try_from(size).expect("small") * 4;
    for line in pixels.chunks(row).rev() {
        image.extend_from_slice(line);
    }
    let mask_row = usize::try_from(size.div_ceil(32) * 4).expect("small");
    image.resize(
        image.len() + mask_row * usize::try_from(size).expect("small"),
        0,
    );
    image
}

/// A UTF-16 string with its end mark.
fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// One block of a version resource: length, value length, kind (1 text, 0 binary), key, value,
/// children; every part starts on a four-byte boundary.
fn block(
    key: &str,
    value: &[u8],
    value_length: usize,
    text: bool,
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = vec![0, 0];
    out.extend_from_slice(&u16::try_from(value_length).expect("small").to_le_bytes());
    out.extend_from_slice(&u16::from(text).to_le_bytes());
    out.extend_from_slice(&wide(key));
    pad(&mut out);
    out.extend_from_slice(value);
    pad(&mut out);
    for child in children {
        out.extend_from_slice(child);
        pad(&mut out);
    }
    let length = u16::try_from(out.len()).expect("small");
    out[..2].copy_from_slice(&length.to_le_bytes());
    out
}

/// The version resource: the fixed numbers and the texts Explorer shows.
fn version_info(version: &str) -> Vec<u8> {
    let mut numbers = version
        .split(|c: char| !c.is_ascii_digit())
        .map(|part| part.parse::<u16>().unwrap_or(0));
    let mut next = || numbers.next().unwrap_or(0);
    let (major, minor, patch) = (next(), next(), next());
    let file_version = format!("{major}.{minor}.{patch}.0");

    let mut fixed = Vec::new();
    let number = u32::from(major) << 16 | u32::from(minor);
    let low = u32::from(patch) << 16;
    for word in [
        0xFEEF_04BD_u32,
        0x0001_0000,
        number,
        low,
        number,
        low,
        0x3F,        // flags that mean anything
        0,           // none of them is set
        0x0004_0004, // Windows NT, 32 bit
        1,           // an application
        0,
        0,
        0,
    ] {
        fixed.extend_from_slice(&word.to_le_bytes());
    }

    let strings: Vec<Vec<u8>> = [
        ("FileDescription", "Aegis password manager".to_owned()),
        ("FileVersion", file_version.clone()),
        ("InternalName", "aegis".to_owned()),
        ("LegalCopyright", "Copyright (C) 2026 Aegis".to_owned()),
        ("OriginalFilename", "aegis.exe".to_owned()),
        ("ProductName", "Aegis".to_owned()),
        ("ProductVersion", format!("{major}.{minor}.{patch}")),
    ]
    .into_iter()
    .map(|(key, value)| {
        let data = wide(&value);
        block(key, &data, data.len() / 2, true, &[])
    })
    .collect();
    let table = block(
        &format!("{LANGUAGE:04X}{CODE_PAGE:04X}"),
        &[],
        0,
        true,
        &strings,
    );
    let string_info = block("StringFileInfo", &[], 0, true, &[table]);
    let mut translation = LANGUAGE.to_le_bytes().to_vec();
    translation.extend_from_slice(&CODE_PAGE.to_le_bytes());
    let var = block("Translation", &translation, 4, false, &[]);
    let var_info = block("VarFileInfo", &[], 0, true, &[var]);
    block(
        "VS_VERSION_INFO",
        &fixed,
        fixed.len(),
        false,
        &[string_info, var_info],
    )
}
