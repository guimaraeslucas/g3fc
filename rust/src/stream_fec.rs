use anyhow::{Context, Result};
use reed_solomon_erasure::galois_8::Field as ReedSolomonField;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use crate::constants;

const FEC_STRIPE_SIZE: usize = 64 * 1024; // 64 KB * 255 shards <= ~16 MB peak RAM

pub fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
        .with_context(|| format!("failed reading {} bytes at offset {}", buf.len(), offset))
}

pub fn write_all_at(file: &mut File, offset: u64, buf: &[u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(buf)
        .with_context(|| format!("failed writing {} bytes at offset {}", buf.len(), offset))
}

/// Computes Reed-Solomon parity shards for [data_offset, data_offset + data_len) in `file`
/// and writes them at `fec_offset` using bounded stripe memory. Output is bit-for-bit identical
/// to `helpers::create_fec`.
pub fn write_fec_from_file(
    file: &mut File,
    data_offset: u64,
    data_len: u64,
    fec_offset: u64,
    fec_level: u8,
) -> Result<u64> {
    if data_len == 0 || fec_level == 0 {
        return Ok(0);
    }

    let parity_shards_count = ((fec_level as usize * (constants::MAX_FEC_LIB_SHARDS - 1)) / 100)
        .max(constants::MIN_FEC_SHARDS)
        .min(constants::MAX_FEC_SHARDS);
    let data_shards_count = constants::MAX_FEC_LIB_SHARDS - parity_shards_count;

    let rs: reed_solomon_erasure::ReedSolomon<ReedSolomonField> =
        reed_solomon_erasure::ReedSolomon::new(data_shards_count, parity_shards_count)?;

    let shard_size = (data_len + data_shards_count as u64 - 1) / data_shards_count as u64;
    let stripe_len = (FEC_STRIPE_SIZE as u64).min(shard_size) as usize;
    let total_shards = data_shards_count + parity_shards_count;

    let mut shards = vec![vec![0u8; stripe_len]; total_shards];

    let mut pos: u64 = 0;
    while pos < shard_size {
        let cur_stripe = ((shard_size - pos) as usize).min(stripe_len);

        for (d, shard) in shards.iter_mut().take(data_shards_count).enumerate() {
            let buf = &mut shard[..cur_stripe];
            let shard_byte_start = (d as u64) * shard_size + pos;
            if shard_byte_start >= data_len {
                buf.fill(0);
                continue;
            }
            let avail = data_len - shard_byte_start;
            if avail >= cur_stripe as u64 {
                read_exact_at(file, data_offset + shard_byte_start, buf)?;
            } else {
                let avail_usize = avail as usize;
                read_exact_at(file, data_offset + shard_byte_start, &mut buf[..avail_usize])?;
                buf[avail_usize..].fill(0);
            }
        }

        if cur_stripe == stripe_len {
            rs.encode(&mut shards)?;
        } else {
            let mut slice_refs: Vec<&mut [u8]> =
                shards.iter_mut().map(|s| &mut s[..cur_stripe]).collect();
            rs.encode(&mut slice_refs)?;
        }

        for (p, shard) in shards.iter().skip(data_shards_count).enumerate() {
            let parity_off = fec_offset + (p as u64) * shard_size + pos;
            write_all_at(file, parity_off, &shard[..cur_stripe])?;
        }

        pos += cur_stripe as u64;
    }

    Ok((parity_shards_count as u64) * shard_size)
}
