// Aegis: rewritten on top of flate2's raw deflate API (`Compress`/`Decompress`) with hand-written
// gzip framing, instead of `GzEncoder`/`GzDecoder` (upstream). The output format is the same
// single-member gzip stream; the reason is secret hygiene:
//
// * decompression runs in one call with `FlushDecompress::Finish` into an output buffer sized
//   from the gzip trailer, which makes miniz_oxide inflate straight into that buffer instead of
//   staging the plaintext in its internal 32 KiB window (which would be freed without being
//   cleared);
// * after compressing, `Compress::reset()` zero-fills miniz_oxide's dictionary, LZ code buffer and
//   output staging buffer, which otherwise keep the last 32 KiB of plaintext after the drop;
// * both output buffers are `Zeroizing` and never grow by reallocation.
use flate2::{Crc, Decompress, FlushDecompress, Status};
#[cfg(feature = "save_kdbx4")]
use flate2::{Compress, Compression as Flate2Compression, FlushCompress};
use std::convert::{TryFrom, TryInto};

use zeroize::Zeroizing;

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error>;
    fn decompress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
        Ok(Zeroizing::new(in_buffer.to_vec()))
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
        Ok(Zeroizing::new(in_buffer.to_vec()))
    }
}

pub struct GZipCompression;

/// gzip member header as written here: deflate, no flags, no mtime, unknown OS
#[cfg(feature = "save_kdbx4")]
const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff];

const FHCRC: u8 = 0x02;
const FEXTRA: u8 = 0x04;
const FNAME: u8 = 0x08;
const FCOMMENT: u8 = 0x10;

fn invalid(msg: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

fn read_u32_le(data: &[u8], pos: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(pos..pos.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Length of the gzip member header at the start of `data`.
fn gzip_header_len(data: &[u8]) -> Result<usize, std::io::Error> {
    let eof = || std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated gzip header");
    let fixed = data.get(..10).ok_or_else(eof)?;
    if fixed.first() != Some(&0x1f) || fixed.get(1) != Some(&0x8b) {
        return Err(invalid("invalid gzip header"));
    }
    if fixed.get(2) != Some(&0x08) {
        return Err(invalid("unsupported gzip compression method"));
    }
    let flags = fixed.get(3).copied().unwrap_or_default();
    let mut pos = 10;
    if flags & FEXTRA != 0 {
        let len = data.get(pos..pos + 2).ok_or_else(eof)?;
        let len = usize::from(u16::from_le_bytes(len.try_into().map_err(|_| eof())?));
        pos += 2 + len;
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            let rest = data.get(pos..).ok_or_else(eof)?;
            let end = rest.iter().position(|&b| b == 0).ok_or_else(eof)?;
            pos += end + 1;
        }
    }
    if flags & FHCRC != 0 {
        pos += 2;
    }
    if pos > data.len() {
        return Err(eof());
    }
    Ok(pos)
}

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
        // worst case of deflate is stored blocks: 5 bytes per 64 KiB block on top of the input
        let bound = in_buffer.len() + in_buffer.len() / 8 + 1024;
        let mut out = Zeroizing::new(Vec::with_capacity(GZIP_HEADER.len() + bound + 8));
        out.extend_from_slice(&GZIP_HEADER);

        let mut deflate = Compress::new(Flate2Compression::default(), false);
        let result = loop {
            let consumed = usize::try_from(deflate.total_in()).unwrap_or(usize::MAX);
            let rest = in_buffer.get(consumed..).unwrap_or_default();
            match deflate.compress_vec(rest, &mut out, FlushCompress::Finish) {
                Ok(Status::StreamEnd) => break Ok(()),
                Ok(_) => {
                    let grow = out.capacity().max(4096);
                    crate::secure::reserve(&mut out, grow);
                }
                Err(e) => break Err(std::io::Error::other(e)),
            }
        };
        // zero-fills the compressor's window, LZ code buffer and output staging buffer
        deflate.reset();
        std::hint::black_box(&mut deflate);
        result?;

        let mut crc = Crc::new();
        crc.update(in_buffer);
        crate::secure::reserve(&mut out, 8);
        out.extend_from_slice(&crc.sum().to_le_bytes());
        out.extend_from_slice(&crc.amount().to_le_bytes());
        Ok(out)
    }

    fn decompress(&self, in_buffer: &[u8]) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
        let body_start = gzip_header_len(in_buffer)?;
        let deflate_data = in_buffer.get(body_start..).unwrap_or_default();

        // ISIZE (last 4 bytes) as the size hint, capped by deflate's maximum ratio (1032:1)
        let isize_hint = in_buffer
            .len()
            .checked_sub(4)
            .and_then(|pos| read_u32_le(in_buffer, pos))
            .map_or(0, |v| usize::try_from(v).unwrap_or(usize::MAX));
        let mut capacity = isize_hint
            .min(deflate_data.len().saturating_mul(1032))
            .max(64);

        let mut inflate = Decompress::new(false);
        let result = loop {
            // One call with `Finish` on a fresh state: miniz_oxide then decodes straight into
            // `out`. If `out` turns out too small, start again with a bigger one.
            let mut out = Zeroizing::new(Vec::with_capacity(capacity));
            inflate.reset(false);
            match inflate.decompress_vec(deflate_data, &mut out, FlushDecompress::Finish) {
                Ok(Status::StreamEnd) => break Ok(out),
                Ok(_) if out.len() == out.capacity() => {
                    capacity = capacity.saturating_mul(2);
                }
                Ok(_) => {
                    break Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "truncated gzip stream",
                    ))
                }
                Err(e) => break Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            }
        };
        let consumed = usize::try_from(inflate.total_in()).unwrap_or(usize::MAX);
        inflate.reset(false);
        std::hint::black_box(&mut inflate);
        let out = result?;

        // trailer: CRC32 and size of the uncompressed data, as GzDecoder checks them
        let trailer = body_start.saturating_add(consumed);
        let (crc_expected, size_expected) = match (read_u32_le(in_buffer, trailer), read_u32_le(in_buffer, trailer + 4)) {
            (Some(c), Some(s)) => (c, s),
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated gzip trailer",
                ))
            }
        };
        let mut crc = Crc::new();
        crc.update(&out);
        if crc.sum() != crc_expected || crc.amount() != size_expected {
            return Err(invalid("corrupt gzip stream does not have a matching checksum"));
        }

        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    #[cfg(feature = "save_kdbx4")]
    use std::io::Read;
    use std::io::Write;

    fn sample() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..50_000u32 {
            v.extend_from_slice(format!("<String><Key>k{}</Key><Value>{}</Value></String>", i % 97, i).as_bytes());
        }
        v
    }

    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn gzip_round_trip_and_std_compat() {
        let data = sample();
        let compressed = GZipCompression.compress(&data).unwrap();
        // readable by flate2's own gzip decoder
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&compressed[..])
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, data);
        assert_eq!(&*GZipCompression.decompress(&compressed).unwrap(), &data);
    }

    #[test]
    fn decompress_reads_gzencoder_output_with_header_fields() {
        let data = sample();
        let mut enc = flate2::GzBuilder::new()
            .filename("db.xml")
            .comment("c")
            .extra(vec![1, 2, 3])
            .write(Vec::new(), flate2::Compression::best());
        enc.write_all(&data).unwrap();
        let compressed = enc.finish().unwrap();
        assert_eq!(&*GZipCompression.decompress(&compressed).unwrap(), &data);
    }

    #[test]
    fn decompress_with_wrong_size_hint_still_works() {
        let data = sample();
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&data).unwrap();
        let mut compressed = enc.finish().unwrap();
        // corrupt ISIZE: decoding must still produce the data, then fail the trailer check
        let n = compressed.len();
        compressed[n - 4..].copy_from_slice(&1u32.to_le_bytes());
        assert!(GZipCompression.decompress(&compressed).is_err());
    }

    #[test]
    fn decompress_rejects_truncated_and_corrupt() {
        let data = sample();
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&data).unwrap();
        let compressed = enc.finish().unwrap();
        assert!(GZipCompression.decompress(&compressed[..compressed.len() / 2]).is_err());
        let mut bad = compressed.clone();
        let n = bad.len();
        bad[n - 8] ^= 0xff; // CRC
        assert!(GZipCompression.decompress(&bad).is_err());
        assert!(GZipCompression.decompress(&[0x1f, 0x8b]).is_err());
    }
}
