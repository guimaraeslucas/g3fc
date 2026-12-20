//! Zstandard compression and bounded anti-zipbomb decompression helpers.

use std::io::{Cursor, Read};

use crate::error::{G3fcError, Result};

/// Compresses `src` using Zstandard at the specified level (`1..=22`).
pub fn compress_zstd(src: &[u8], level: i32) -> Result<Vec<u8>> {
    let lvl = if level <= 0 { 6 } else { level.clamp(1, 22) };
    Ok(zstd::stream::encode_all(Cursor::new(src), lvl)?)
}

/// Decompresses `src` while strictly enforcing `max_bytes` to defeat decompression bombs.
///
/// When `exact_match` is `true`, the decompressed length MUST equal `max_bytes`.
pub fn decompress_zstd_bounded(src: &[u8], max_bytes: u64, exact_match: bool) -> Result<Vec<u8>> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(src))?;
    let mut limited = decoder.take(max_bytes.saturating_add(1));
    let mut out = Vec::new();
    limited.read_to_end(&mut out)?;

    if out.len() as u64 > max_bytes {
        return Err(G3fcError::ZipBomb(format!(
            "zstd output exceeds {max_bytes} bytes"
        )));
    }
    if exact_match && out.len() as u64 != max_bytes {
        return Err(G3fcError::ZipBomb(format!(
            "zstd output length {} != declared {max_bytes}",
            out.len()
        )));
    }
    Ok(out)
}

/// Enforces `Limits::max_compression_ratio` when configured (`max_ratio > 0.0`).
pub fn check_compression_ratio(uncompressed: u64, compressed: u64, max_ratio: f64) -> Result<()> {
    if max_ratio <= 0.0 || uncompressed == 0 {
        return Ok(());
    }
    if compressed == 0 {
        return Err(G3fcError::ZipBomb(format!(
            "zero compressed size for {uncompressed} uncompressed bytes"
        )));
    }
    let ratio = uncompressed as f64 / compressed as f64;
    if ratio > max_ratio {
        return Err(G3fcError::ZipBomb(format!(
            "compression ratio {ratio:.2}x exceeds limit {max_ratio:.2}x"
        )));
    }
    Ok(())
}
