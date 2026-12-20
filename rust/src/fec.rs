//! Streaming and block-level Reed-Solomon Forward Error Correction for G3FC v2.0.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
use std::os::windows::fs::FileExt;

use crate::error::{G3fcError, Result};
use crate::format::{FEC_HEADER_SIZE, FecHeader, split_fec_volume_path, split_volume_path};
use crate::options::DEFAULT_FEC_SHARD_SIZE;
use crate::rs_cauchy::CauchyReedSolomon;

/// Portable `read_at` helper backed by OS positional I/O on Unix and Windows.
pub(crate) fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> Result<()> {
    while !buf.is_empty() {
        #[cfg(unix)]
        let n = file.read_at(buf, offset)?;
        #[cfg(windows)]
        let n = file.seek_read(buf, offset)?;
        #[cfg(not(any(unix, windows)))]
        let n = {
            use std::io::{Seek, SeekFrom};
            let mut f = file;
            f.seek(SeekFrom::Start(offset))?;
            f.read(buf)?
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF in read_exact_at",
            )
            .into());
        }
        buf = &mut buf[n..];
        offset += n as u64;
    }
    Ok(())
}

/// Portable `write_at` helper backed by OS positional I/O on Unix and Windows.
pub(crate) fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> Result<()> {
    while !buf.is_empty() {
        #[cfg(unix)]
        let n = file.write_at(buf, offset)?;
        #[cfg(windows)]
        let n = file.seek_write(buf, offset)?;
        #[cfg(not(any(unix, windows)))]
        let n = {
            use std::io::{Seek, SeekFrom};
            let mut f = file;
            f.seek(SeekFrom::Start(offset))?;
            f.write(buf)?
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write_all_at wrote zero bytes",
            )
            .into());
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

/// Selects a compact shard size `S` for Metadata FEC while keeping `S <= preferred`.
pub fn choose_metadata_shard_size(protected_len: u64, k: u8, preferred: u32) -> u32 {
    let pref = if preferred == 0 {
        DEFAULT_FEC_SHARD_SIZE
    } else {
        preferred
    };
    let per_shard = protected_len.div_ceil(u64::from(k)).max(64);
    per_shard.min(u64::from(pref)) as u32
}

/// Writes a complete FEC block (`FECHeader` + parity shards) to `dst` from a protected byte reader.
pub fn encode_fec_stream<W: Write, R: Read>(
    dst: &mut W,
    src: &mut R,
    protected_len: u64,
    k: u8,
    m: u8,
    shard_size: u32,
) -> Result<u64> {
    let s_u32 = if shard_size == 0 {
        DEFAULT_FEC_SHARD_SIZE
    } else {
        shard_size
    };
    let enc = CauchyReedSolomon::new(usize::from(k), usize::from(m))?;

    let hdr = FecHeader {
        magic: crate::format::FEC_MAGIC,
        shard_size: s_u32,
        protected_length: protected_len,
    };
    dst.write_all(&hdr.marshal_binary())?;
    let mut written = FEC_HEADER_SIZE as u64;

    if protected_len == 0 {
        return Ok(written);
    }

    let s = s_u32 as usize;
    let total_shards = usize::from(k) + usize::from(m);
    let mut shards: Vec<Vec<u8>> = (0..total_shards).map(|_| vec![0u8; s]).collect();
    let mut stripe_buf = vec![0u8; usize::from(k) * s];
    let mut remaining = protected_len;

    while remaining > 0 {
        stripe_buf.fill(0);
        let to_read = remaining.min(stripe_buf.len() as u64) as usize;
        src.read_exact(&mut stripe_buf[..to_read])?;
        remaining -= to_read as u64;

        for i in 0..usize::from(k) {
            shards[i].copy_from_slice(&stripe_buf[i * s..(i + 1) * s]);
        }
        enc.encode(&mut shards)?;
        for j in 0..usize::from(m) {
            dst.write_all(&shards[usize::from(k) + j])?;
            written += s as u64;
        }
    }
    Ok(written)
}

/// Computes an in-memory FEC block (`FECHeader` + parity shards).
pub fn encode_fec_bytes(data: &[u8], k: u8, m: u8, shard_size: u32) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = std::io::Cursor::new(data);
    encode_fec_stream(&mut out, &mut cursor, data.len() as u64, k, m, shard_size)?;
    Ok(out)
}

/// Verifies every stripe of a protected region in `file` at `[protected_offset..]` against
/// its FEC block at `[fec_offset..fec_offset + fec_len)`.
pub fn verify_fec_region(
    protected_file: &File,
    protected_offset: u64,
    fec_file: &File,
    fec_offset: u64,
    fec_len: u64,
    k: u8,
    m: u8,
) -> Result<bool> {
    if fec_len < FEC_HEADER_SIZE as u64 {
        return Err(G3fcError::FecCorrupted(
            "FEC block shorter than header".into(),
        ));
    }
    let mut hdr_buf = [0u8; FEC_HEADER_SIZE];
    read_exact_at(fec_file, &mut hdr_buf, fec_offset)?;
    let hdr = FecHeader::parse(&hdr_buf)?;
    let enc = CauchyReedSolomon::new(usize::from(k), usize::from(m))?;

    let s = hdr.shard_size as usize;
    let stripe_data_bytes = u64::from(k) * hdr.shard_size as u64;
    let parity_stripe_bytes = u64::from(m) * hdr.shard_size as u64;
    let num_stripes = if hdr.protected_length == 0 {
        0
    } else {
        hdr.protected_length.div_ceil(stripe_data_bytes)
    };
    if fec_len < FEC_HEADER_SIZE as u64 + num_stripes * parity_stripe_bytes {
        return Err(G3fcError::FecCorrupted("FEC block truncated".into()));
    }

    let mut shards: Vec<Vec<u8>> = (0..usize::from(k) + usize::from(m))
        .map(|_| vec![0u8; s])
        .collect();
    let mut stripe_buf = vec![0u8; stripe_data_bytes as usize];

    for st in 0..num_stripes {
        stripe_buf.fill(0);
        let data_off = st * stripe_data_bytes;
        let to_read = stripe_data_bytes.min(hdr.protected_length - data_off) as usize;
        read_exact_at(
            protected_file,
            &mut stripe_buf[..to_read],
            protected_offset + data_off,
        )?;
        for i in 0..usize::from(k) {
            shards[i].copy_from_slice(&stripe_buf[i * s..(i + 1) * s]);
        }

        let parity_off = fec_offset + FEC_HEADER_SIZE as u64 + st * parity_stripe_bytes;
        for j in 0..usize::from(m) {
            read_exact_at(
                fec_file,
                &mut shards[usize::from(k) + j],
                parity_off + (j * s) as u64,
            )?;
        }

        if !enc.verify(&shards)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Verifies an in-memory protected byte slice against its FEC block.
pub fn verify_fec_bytes(protected: &[u8], fec_bytes: &[u8], k: u8, m: u8) -> Result<bool> {
    if fec_bytes.len() < FEC_HEADER_SIZE {
        return Err(G3fcError::FecCorrupted(
            "FEC block shorter than header".into(),
        ));
    }
    let hdr = FecHeader::parse(&fec_bytes[..FEC_HEADER_SIZE])?;
    if protected.len() as u64 != hdr.protected_length {
        return Err(G3fcError::FecCorrupted("protected_length mismatch".into()));
    }
    let enc = CauchyReedSolomon::new(usize::from(k), usize::from(m))?;
    let s = hdr.shard_size as usize;
    let stripe_bytes = usize::from(k) * s;
    let parity_bytes = usize::from(m) * s;
    let num_stripes = if protected.is_empty() {
        0
    } else {
        protected.len().div_ceil(stripe_bytes)
    };
    if fec_bytes.len() < FEC_HEADER_SIZE + num_stripes * parity_bytes {
        return Err(G3fcError::FecCorrupted("FEC block truncated".into()));
    }

    let mut shards: Vec<Vec<u8>> = (0..usize::from(k) + usize::from(m))
        .map(|_| vec![0u8; s])
        .collect();
    let mut stripe_buf = vec![0u8; stripe_bytes];

    for st in 0..num_stripes {
        stripe_buf.fill(0);
        let start = st * stripe_bytes;
        let end = (start + stripe_bytes).min(protected.len());
        stripe_buf[..end - start].copy_from_slice(&protected[start..end]);
        for i in 0..usize::from(k) {
            shards[i].copy_from_slice(&stripe_buf[i * s..(i + 1) * s]);
        }
        let p_off = FEC_HEADER_SIZE + st * parity_bytes;
        for j in 0..usize::from(m) {
            shards[usize::from(k) + j]
                .copy_from_slice(&fec_bytes[p_off + j * s..p_off + (j + 1) * s]);
        }
        if !enc.verify(&shards)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Attempts to recover a single corrupted stripe using suspect candidate indices or full probing.
pub fn repair_stripe_with_probe<F>(
    enc: &CauchyReedSolomon,
    shards: &mut [Vec<u8>],
    candidates: &[usize],
    k: usize,
    m: usize,
    mut validate: Option<F>,
) -> Result<bool>
where
    F: FnMut(&[u8]) -> bool,
{
    let s = shards[0].len();
    let total = k + m;

    if !candidates.is_empty() && candidates.len() <= m {
        let mut attempt: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
        for &idx in candidates {
            attempt[idx] = None;
        }
        enc.reconstruct(&mut attempt, false)?;
        let unwrapped: Vec<Vec<u8>> = attempt.into_iter().map(|x| x.unwrap()).collect();
        if !enc.verify(&unwrapped)? {
            return Err(G3fcError::TooManyMissingShards(
                "verification failed after reconstruction".into(),
            ));
        }
        if let Some(ref mut v) = validate {
            let flat = flatten_data_shards(&unwrapped, k, s);
            if !v(&flat) {
                return Err(G3fcError::TooManyMissingShards(
                    "data validation failed after reconstruction".into(),
                ));
            }
        }
        shards.clone_from_slice(&unwrapped);
        return Ok(true);
    }

    if enc.verify(shards)? {
        return Ok(false);
    }

    let probe_list: Vec<usize> = if candidates.is_empty() {
        (0..total).collect()
    } else {
        candidates.to_vec()
    };

    for &cand_idx in &probe_list {
        let mut attempt: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
        attempt[cand_idx] = None;
        if enc.reconstruct(&mut attempt, false).is_err() {
            continue;
        }
        let unwrapped: Vec<Vec<u8>> = attempt.into_iter().map(|x| x.unwrap()).collect();
        if !enc.verify(&unwrapped).unwrap_or(false) {
            continue;
        }
        if let Some(ref mut v) = validate
            && ((m == 1 && cand_idx >= k) || cand_idx < k)
        {
            let flat = flatten_data_shards(&unwrapped, k, s);
            if !v(&flat) {
                continue;
            }
        }
        shards.clone_from_slice(&unwrapped);
        return Ok(true);
    }

    if m >= 2 {
        for idx_a in 0..probe_list.len() {
            for idx_b in (idx_a + 1)..probe_list.len() {
                let a = probe_list[idx_a];
                let b = probe_list[idx_b];
                let mut attempt: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
                attempt[a] = None;
                attempt[b] = None;
                if enc.reconstruct(&mut attempt, false).is_err() {
                    continue;
                }
                let unwrapped: Vec<Vec<u8>> = attempt.into_iter().map(|x| x.unwrap()).collect();
                if !enc.verify(&unwrapped).unwrap_or(false) {
                    continue;
                }
                if let Some(ref mut v) = validate {
                    let flat = flatten_data_shards(&unwrapped, k, s);
                    if !v(&flat) {
                        continue;
                    }
                }
                shards.clone_from_slice(&unwrapped);
                return Ok(true);
            }
        }
    }

    Err(G3fcError::TooManyMissingShards(
        "corruption exceeds parity recovery capacity".into(),
    ))
}

pub(crate) fn flatten_data_shards(shards: &[Vec<u8>], k: usize, s: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(k * s);
    for shard in &shards[..k] {
        out.extend_from_slice(shard);
    }
    out
}

/// Attempts to recover a corrupted Main Header and/or encrypted File Index via Metadata FEC.
pub fn repair_metadata_with_fec<F>(
    protected: &[u8],
    fec_bytes: &[u8],
    k: u8,
    m: u8,
    mut validate: F,
) -> Result<(Vec<u8>, bool)>
where
    F: FnMut(&[u8]) -> bool,
{
    if fec_bytes.len() < FEC_HEADER_SIZE {
        return Err(G3fcError::FecCorrupted("metadata FEC too short".into()));
    }
    let hdr = FecHeader::parse(&fec_bytes[..FEC_HEADER_SIZE])?;
    if protected.len() as u64 != hdr.protected_length {
        return Err(G3fcError::FecCorrupted(format!(
            "protected length {} != expected {}",
            protected.len(),
            hdr.protected_length
        )));
    }
    let enc = CauchyReedSolomon::new(usize::from(k), usize::from(m))?;

    let s = hdr.shard_size as usize;
    let stripe_bytes = usize::from(k) * s;
    let parity_bytes = usize::from(m) * s;
    let num_stripes = protected.len().div_ceil(stripe_bytes);
    if fec_bytes.len() < FEC_HEADER_SIZE + num_stripes * parity_bytes {
        return Err(G3fcError::FecCorrupted("metadata FEC truncated".into()));
    }

    let mut recovered = protected.to_vec();
    let mut changed = false;

    for st in 0..num_stripes {
        let start = st * stripe_bytes;
        let end = (start + stripe_bytes).min(recovered.len());
        let mut stripe_scratch = vec![0u8; stripe_bytes];
        stripe_scratch[..end - start].copy_from_slice(&recovered[start..end]);

        let mut shards: Vec<Vec<u8>> = Vec::with_capacity(usize::from(k) + usize::from(m));
        for i in 0..usize::from(k) {
            shards.push(stripe_scratch[i * s..(i + 1) * s].to_vec());
        }
        let p_off = FEC_HEADER_SIZE + st * parity_bytes;
        for j in 0..usize::from(m) {
            shards.push(fec_bytes[p_off + j * s..p_off + (j + 1) * s].to_vec());
        }

        if enc.verify(&shards)? {
            continue;
        }

        let base_snapshot = recovered.clone();
        let stripe_repaired = repair_stripe_with_probe(
            &enc,
            &mut shards,
            &[],
            usize::from(k),
            usize::from(m),
            Some(|cand_stripe: &[u8]| {
                let mut full_cand = base_snapshot.clone();
                full_cand[start..end].copy_from_slice(&cand_stripe[..end - start]);
                validate(&full_cand)
            }),
        )?;
        if stripe_repaired {
            let flat = flatten_data_shards(&shards, usize::from(k), s);
            recovered[start..end].copy_from_slice(&flat[..end - start]);
            changed = true;
        }
    }

    if !validate(&recovered) {
        return Err(G3fcError::TooManyMissingShards(
            "metadata validation failed after FEC repair".into(),
        ));
    }
    Ok((recovered, changed))
}

/// Writes `<archive>.fec0 .. <archive>.fec<m-1>` parity volumes across split data volumes.
pub fn encode_split_data_fec(
    archive_path: &Path,
    volume_lengths: &[u64],
    k: u8,
    m: u8,
    shard_size: u32,
) -> Result<()> {
    let s_u32 = if shard_size == 0 {
        DEFAULT_FEC_SHARD_SIZE
    } else {
        shard_size
    };
    let enc = CauchyReedSolomon::new(usize::from(k), usize::from(m))?;
    let total_protected: u64 = volume_lengths.iter().sum();

    let mut parity_files = Vec::with_capacity(usize::from(m));
    let hdr_bytes = FecHeader {
        magic: crate::format::FEC_MAGIC,
        shard_size: s_u32,
        protected_length: total_protected,
    }
    .marshal_binary();

    for j in 0..usize::from(m) {
        let mut f = File::create(split_fec_volume_path(archive_path, j))?;
        f.write_all(&hdr_bytes)?;
        parity_files.push(f);
    }

    let s = s_u32 as usize;
    let volume_count = volume_lengths.len();
    let num_batches = volume_count.div_ceil(usize::from(k)).max(1);
    let mut shards: Vec<Vec<u8>> = (0..usize::from(k) + usize::from(m))
        .map(|_| vec![0u8; s])
        .collect();

    for b in 0..num_batches {
        let batch_start = b * usize::from(k);
        let batch_end = (batch_start + usize::from(k)).min(volume_count);
        let mut batch_max_len = 0u64;
        let mut vol_files: Vec<Option<File>> = (0..usize::from(k)).map(|_| None).collect();
        for idx in batch_start..batch_end {
            batch_max_len = batch_max_len.max(volume_lengths[idx]);
            vol_files[idx - batch_start] =
                Some(File::open(split_volume_path(archive_path, idx as u32))?);
        }

        let num_stripes = if batch_max_len == 0 {
            0
        } else {
            batch_max_len.div_ceil(s as u64)
        };

        for st in 0..num_stripes {
            let off = st * s as u64;
            for i in 0..usize::from(k) {
                shards[i].fill(0);
                if let Some(ref vf) = vol_files[i] {
                    let v_len = volume_lengths[batch_start + i];
                    if off < v_len {
                        let to_read = (s as u64).min(v_len - off) as usize;
                        read_exact_at(vf, &mut shards[i][..to_read], off)?;
                    }
                }
            }
            enc.encode(&mut shards)?;
            for j in 0..usize::from(m) {
                parity_files[j].write_all(&shards[usize::from(k) + j])?;
            }
        }
    }

    for f in &mut parity_files {
        f.sync_all()?;
    }
    Ok(())
}

/// Verifies split data volumes against `.fec<n>` parity files and reconstructs missing/damaged volumes when `repair` is true.
pub fn verify_or_repair_split_data_fec(
    archive_path: &Path,
    volume_lengths: &[u64],
    damaged_volumes: &HashMap<usize, bool>,
    k: u8,
    m: u8,
    repair: bool,
) -> Result<(bool, usize)> {
    let enc = CauchyReedSolomon::new(usize::from(k), usize::from(m))?;
    let mut parity_files: Vec<Option<File>> = (0..usize::from(m)).map(|_| None).collect();
    let mut shard_size = 0u32;

    for (j, slot) in parity_files.iter_mut().enumerate().take(usize::from(m)) {
        let Ok(mut f) = File::open(split_fec_volume_path(archive_path, j)) else {
            continue;
        };
        let mut hdr_buf = [0u8; FEC_HEADER_SIZE];
        if f.read_exact(&mut hdr_buf).is_err() {
            continue;
        }
        let Ok(hdr) = FecHeader::parse(&hdr_buf) else {
            continue;
        };
        if shard_size == 0 {
            shard_size = hdr.shard_size;
        } else if hdr.shard_size != shard_size {
            continue;
        }
        *slot = Some(f);
    }

    if shard_size == 0 {
        return Err(G3fcError::FecCorrupted(
            "no valid split FEC parity files found".into(),
        ));
    }

    let s = shard_size as usize;
    let volume_count = volume_lengths.len();
    let num_batches = volume_count.div_ceil(usize::from(k)).max(1);
    let mut all_valid = true;
    let mut reconstructed_vols = 0usize;
    let mut parity_stripe_idx = 0u64;

    for b in 0..num_batches {
        let batch_start = b * usize::from(k);
        let batch_end = (batch_start + usize::from(k)).min(volume_count);
        let batch_max_len = (batch_start..batch_end)
            .map(|idx| volume_lengths[idx])
            .max()
            .unwrap_or(0);
        let num_stripes = if batch_max_len == 0 {
            0
        } else {
            batch_max_len.div_ceil(s as u64)
        };

        let mut vol_files: Vec<Option<File>> = (0..usize::from(k)).map(|_| None).collect();
        let mut missing_in_batch = HashMap::new();
        for (i, slot) in vol_files.iter_mut().enumerate().take(usize::from(k)) {
            let vol_idx = batch_start + i;
            if vol_idx >= volume_count {
                continue;
            }
            if damaged_volumes.get(&vol_idx).copied().unwrap_or(false) {
                missing_in_batch.insert(i, true);
                continue;
            }
            let vp = split_volume_path(archive_path, vol_idx as u32);
            match fs::metadata(&vp).and_then(|meta| {
                if meta.len() != volume_lengths[vol_idx] {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "volume length mismatch",
                    ))
                } else {
                    File::open(&vp)
                }
            }) {
                Ok(vf) => *slot = Some(vf),
                Err(_) => {
                    missing_in_batch.insert(i, true);
                }
            }
        }

        let mut repair_out: HashMap<usize, File> = HashMap::new();
        if repair && !missing_in_batch.is_empty() {
            for &i in missing_in_batch.keys() {
                let vol_idx = batch_start + i;
                let mut tmp_path = split_volume_path(archive_path, vol_idx as u32).into_os_string();
                tmp_path.push(".tmp_repair");
                let rf = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(tmp_path)?;
                repair_out.insert(i, rf);
            }
        }

        for st in 0..num_stripes {
            let off = st * s as u64;
            let parity_off = FEC_HEADER_SIZE as u64 + (parity_stripe_idx + st) * s as u64;

            let mut shards: Vec<Option<Vec<u8>>> =
                (0..usize::from(k) + usize::from(m)).map(|_| None).collect();

            for i in 0..usize::from(k) {
                let vol_idx = batch_start + i;
                if vol_idx >= volume_count {
                    shards[i] = Some(vec![0u8; s]);
                    continue;
                }
                if missing_in_batch.contains_key(&i) {
                    continue;
                }
                let mut buf = vec![0u8; s];
                let v_len = volume_lengths[vol_idx];
                if off < v_len {
                    let to_read = (s as u64).min(v_len - off) as usize;
                    if read_exact_at(vol_files[i].as_ref().unwrap(), &mut buf[..to_read], off)
                        .is_err()
                    {
                        continue;
                    }
                }
                shards[i] = Some(buf);
            }

            for j in 0..usize::from(m) {
                let Some(ref pf) = parity_files[j] else {
                    continue;
                };
                let mut buf = vec![0u8; s];
                if read_exact_at(pf, &mut buf, parity_off).is_ok() {
                    shards[usize::from(k) + j] = Some(buf);
                }
            }

            if !missing_in_batch.is_empty() {
                all_valid = false;
                if !repair {
                    continue;
                }
                enc.reconstruct(&mut shards, true)?;
                for (&i, rf) in &mut repair_out {
                    let vol_idx = batch_start + i;
                    let v_len = volume_lengths[vol_idx];
                    if off < v_len {
                        let to_write = (s as u64).min(v_len - off) as usize;
                        rf.write_all(&shards[i].as_ref().unwrap()[..to_write])?;
                    }
                }
            } else {
                let present_all = shards.iter().all(Option::is_some);
                if !present_all {
                    all_valid = false;
                } else {
                    let unwrapped: Vec<Vec<u8>> = shards.into_iter().map(|x| x.unwrap()).collect();
                    if !enc.verify(&unwrapped)? {
                        all_valid = false;
                    }
                }
            }
        }

        drop(vol_files);
        for (i, rf) in repair_out {
            rf.sync_all()?;
            drop(rf);
            let vol_idx = batch_start + i;
            let target = split_volume_path(archive_path, vol_idx as u32);
            let mut tmp_path = target.as_os_str().to_os_string();
            tmp_path.push(".tmp_repair");
            let _ = fs::remove_file(&target);
            fs::rename(tmp_path, &target)?;
            reconstructed_vols += 1;
        }
        parity_stripe_idx += num_stripes;
    }

    Ok((all_valid, reconstructed_vols))
}
