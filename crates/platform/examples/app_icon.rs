//! Writes the icon of `Aegis.app` as an `.iconset` folder of PNG files, the input of `iconutil`
//! (M4.1 of `PLAN-MACOS.md`, called by `tools/package-macos.sh`). The drawing is
//! [`aegis_platform::icon::app_icon_rgba`]; the PNG files are stored without compression, which
//! `iconutil` applies when it makes the `.icns`.
//!
//! `cargo run --release -p aegis-platform --example app_icon -- <folder>.iconset`

use std::path::Path;

/// The files `iconutil` expects in an `.iconset`, with their side in pixels.
const FILES: [(&str, u32); 10] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
];

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn chunk(png: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    let length = u32::try_from(data.len()).expect("a chunk under 4 GiB");
    png.extend_from_slice(&length.to_be_bytes());
    let start = png.len();
    png.extend_from_slice(kind);
    png.extend_from_slice(data);
    let crc = crc32(&png[start..]);
    png.extend_from_slice(&crc.to_be_bytes());
}

/// A PNG of `side` x `side` pixels in RGBA order, deflate in stored blocks.
fn png(side: u32, rgba: &[u8]) -> Vec<u8> {
    let row = usize::try_from(side).expect("side fits") * 4;
    let mut raw = Vec::with_capacity(rgba.len() + rgba.len() / row);
    for line in rgba.chunks(row) {
        raw.push(0); // filter: none
        raw.extend_from_slice(line);
    }
    let mut zlib = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (i, block) in blocks.iter().enumerate() {
        zlib.push(u8::from(i + 1 == blocks.len()));
        let length = u16::try_from(block.len()).expect("a stored block is at most 65535 bytes");
        zlib.extend_from_slice(&length.to_le_bytes());
        zlib.extend_from_slice(&(!length).to_le_bytes());
        zlib.extend_from_slice(block);
    }
    let (mut a, mut b) = (1_u32, 0_u32);
    for byte in &raw {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());

    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut header = Vec::with_capacity(13);
    header.extend_from_slice(&side.to_be_bytes());
    header.extend_from_slice(&side.to_be_bytes());
    // 8 bits per channel, RGBA, deflate, adaptive filtering, no interlace
    header.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut png, b"IHDR", &header);
    chunk(&mut png, b"IDAT", &zlib);
    chunk(&mut png, b"IEND", &[]);
    png
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let folder = std::env::args()
        .nth(1)
        .ok_or("usage: app_icon <folder>.iconset")?;
    let folder = Path::new(&folder);
    std::fs::create_dir_all(folder)?;
    for (name, side) in FILES {
        let pixels = aegis_platform::icon::app_icon_rgba(side);
        std::fs::write(folder.join(name), png(side, &pixels))?;
    }
    println!("{} files in {}", FILES.len(), folder.display());
    Ok(())
}
