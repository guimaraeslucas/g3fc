//! Integrity verification (`verify`) and Reed-Solomon FEC recovery (`repair` / `repair_archive`).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions as StdOpenOptions};
use std::io;
use std::path::Path;

use zeroize::Zeroizing;

use crate::archive::{Archive, VolumeReaderCache};
use crate::compress::decompress_zstd_bounded;
use crate::crypto::{
    derive_master_key, derive_subkeys, make_chunk_aad, make_chunk_nonce, open_aead,
    validate_kdf_params,
};
use crate::error::{G3fcError, Result};
use crate::fec::{
    flatten_data_shards, read_exact_at, repair_metadata_with_fec, repair_stripe_with_probe,
    verify_fec_bytes, verify_fec_region, verify_or_repair_split_data_fec, write_all_at,
};
use crate::format::{
    CHUNK_HEADER_SIZE, ChunkHeader, FEC_HEADER_SIZE, FOOTER_SIZE, FecHeader, Footer,
    MAIN_HEADER_SIZE, MainHeader, split_volume_path,
};
use crate::index::{ChunkDescriptor, FileEntry, decode_file_index};
use crate::options::{
    CompressionAlgorithm, DEFAULT_FEC_DATA_SHARDS, DEFAULT_FEC_PARITY_SHARDS, EncryptionAlgorithm,
    EntryStatus, FecScheme, Limits, OpenOptions, ProgressEvent, RepairReport, TYPE_FILE,
    VerifyReport,
};
use crate::rs_cauchy::CauchyReedSolomon;

impl Archive {
    /// Verifies Main Header, Footer, File Index, all active chunks/BLAKE3 hashes, and FEC parity.
    pub fn verify(&self) -> Result<VerifyReport> {
        self.verify_with_progress(|_| {})
    }

    /// Verifies the archive while emitting per-file progress notifications to `on_progress`.
    pub fn verify_with_progress<F: FnMut(ProgressEvent)>(
        &self,
        mut on_progress: F,
    ) -> Result<VerifyReport> {
        let mut report = VerifyReport {
            header_valid: true,
            footer_valid: true,
            index_valid: true,
            files_checked: 0,
            chunks_checked: 0,
            metadata_fec_valid: None,
            data_fec_valid: None,
            errors: Vec::new(),
        };

        let file = File::open(&self.path)?;
        let mut vols = VolumeReaderCache::new(&self.path, self.header.is_split());

        let total_files = self
            .entries
            .iter()
            .filter(|e| e.status != EntryStatus::Deleted && e.entry_type == TYPE_FILE)
            .count();
        let total_bytes: u64 = self
            .entries
            .iter()
            .filter(|e| e.status != EntryStatus::Deleted && e.entry_type == TYPE_FILE)
            .fold(0u64, |acc, e| acc.saturating_add(e.uncompressed_size));
        let mut completed_files = 0usize;
        let mut bytes_done = 0u64;

        for e in &self.entries {
            if e.status == EntryStatus::Deleted || e.entry_type != TYPE_FILE {
                continue;
            }
            on_progress(ProgressEvent {
                stage: "Verifying".to_owned(),
                current_path: e.path.clone(),
                completed_items: completed_files,
                total_items: total_files,
                bytes_done,
                total_bytes,
            });
            let mut file_bytes = 0u64;
            let entry_path = e.path.clone();
            let stream_res = {
                let mut on_chunk = |delta: u64| {
                    file_bytes = file_bytes.saturating_add(delta);
                    on_progress(ProgressEvent {
                        stage: "Verifying".to_owned(),
                        current_path: entry_path.clone(),
                        completed_items: completed_files,
                        total_items: total_files,
                        bytes_done: bytes_done.saturating_add(file_bytes),
                        total_bytes,
                    });
                };
                self.stream_entry_to_writer(
                    e,
                    &mut io::sink(),
                    &mut vols,
                    self.limits,
                    &mut on_chunk,
                )
            };
            if let Err(err) = stream_res {
                report.errors.push(format!("file {:?}: {err}", e.path));
            }
            report.files_checked += 1;
            report.chunks_checked += e.chunks.len() as u64;
            completed_files += 1;
            bytes_done = bytes_done.saturating_add(e.uncompressed_size);
            on_progress(ProgressEvent {
                stage: "Verifying".to_owned(),
                current_path: e.path.clone(),
                completed_items: completed_files,
                total_items: total_files,
                bytes_done,
                total_bytes,
            });
        }

        if self.header.fec_scheme == FecScheme::RsCauchy {
            if self.footer.metadata_fec_length > 0 {
                let mut index_bytes = vec![0u8; self.footer.file_index_length as usize];
                match read_exact_at(&file, &mut index_bytes, self.footer.file_index_offset) {
                    Err(err) => {
                        report.metadata_fec_valid = Some(false);
                        report.errors.push(format!("metadata fec read: {err}"));
                    }
                    Ok(()) => {
                        let mut protected_meta =
                            Vec::with_capacity(MAIN_HEADER_SIZE + index_bytes.len());
                        protected_meta.extend_from_slice(&self.header_raw);
                        protected_meta.extend_from_slice(&index_bytes);
                        let mut fec_bytes = vec![0u8; self.footer.metadata_fec_length as usize];
                        match read_exact_at(&file, &mut fec_bytes, self.footer.metadata_fec_offset)
                            .and_then(|()| {
                                verify_fec_bytes(
                                    &protected_meta,
                                    &fec_bytes,
                                    self.header.fec_data_shards,
                                    self.header.fec_parity_shards,
                                )
                            }) {
                            Ok(ok) => {
                                report.metadata_fec_valid = Some(ok);
                                if !ok {
                                    report
                                        .errors
                                        .push("metadata fec verification failed".into());
                                }
                            }
                            Err(err) => {
                                report.metadata_fec_valid = Some(false);
                                report
                                    .errors
                                    .push(format!("metadata fec verification failed: {err}"));
                            }
                        }
                    }
                }
            }

            if !self.header.is_split() && self.header.data_fec_length > 0 {
                let data_len = self.header.data_fec_offset - MAIN_HEADER_SIZE as u64;
                match verify_fec_region(
                    &file,
                    MAIN_HEADER_SIZE as u64,
                    &file,
                    self.header.data_fec_offset,
                    self.header.data_fec_length,
                    self.header.fec_data_shards,
                    self.header.fec_parity_shards,
                ) {
                    Ok(ok) => {
                        report.data_fec_valid = Some(ok);
                        if !ok {
                            report.errors.push("data fec verification failed".into());
                        }
                    }
                    Err(err) => {
                        report.data_fec_valid = Some(false);
                        report
                            .errors
                            .push(format!("data fec verification failed: {err}"));
                    }
                }
                let _ = data_len;
            } else if self.header.is_split() {
                let vol_lengths = expected_split_volume_lengths(&self.entries);
                let empty_damaged = HashMap::new();
                match verify_or_repair_split_data_fec(
                    &self.path,
                    &vol_lengths,
                    &empty_damaged,
                    self.header.fec_data_shards,
                    self.header.fec_parity_shards,
                    false,
                ) {
                    Ok((ok, _)) => {
                        report.data_fec_valid = Some(ok);
                        if !ok {
                            report
                                .errors
                                .push("split data fec verification failed".into());
                        }
                    }
                    Err(err) => {
                        report.data_fec_valid = Some(false);
                        report
                            .errors
                            .push(format!("split data fec verification failed: {err}"));
                    }
                }
            }
        }

        Ok(report)
    }

    /// Performs Reed-Solomon FEC data recovery on an already-open `Archive`.
    pub fn repair(&self) -> Result<RepairReport> {
        if self.header.fec_scheme != FecScheme::RsCauchy {
            return Err(G3fcError::FecUnavailable);
        }

        let mut report = RepairReport {
            edit_version: self.header.edit_version,
            ..Default::default()
        };

        let file = StdOpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)?;
        if !self.header.is_split() {
            if self.header.data_fec_length > 0 {
                report.data_shards_repaired =
                    repair_non_split_data_fec(&file, &self.header, &self.entries, &self.data_key)?;
            }
        } else {
            let vol_lengths = expected_split_volume_lengths(&self.entries);
            let damaged = find_damaged_split_volumes(
                &self.path,
                &self.header,
                &self.entries,
                &vol_lengths,
                &self.data_key,
            );
            let (_, rebuilt) = verify_or_repair_split_data_fec(
                &self.path,
                &vol_lengths,
                &damaged,
                self.header.fec_data_shards,
                self.header.fec_parity_shards,
                true,
            )?;
            report.volumes_reconstructed = rebuilt;
        }
        file.sync_all()?;
        Ok(report)
    }
}

/// Opens (or repairs corrupted Main Header / File Index via Metadata FEC) and repairs damaged
/// data chunks or missing split volumes using Reed-Solomon Data FEC.
pub fn repair_archive(archive_path: impl AsRef<Path>, opts: OpenOptions) -> Result<RepairReport> {
    let archive_path = archive_path.as_ref();
    let limits = opts.limits.with_defaults();
    let mut report = RepairReport::default();

    let file = StdOpenOptions::new()
        .read(true)
        .write(true)
        .open(archive_path)?;
    let file_size = file.metadata()?.len();
    if file_size < (MAIN_HEADER_SIZE + FOOTER_SIZE) as u64 {
        return Err(G3fcError::HeaderCorrupted(
            "archive smaller than header + footer".into(),
        ));
    }

    let mut header_raw = vec![0u8; MAIN_HEADER_SIZE];
    read_exact_at(&file, &mut header_raw, 0)?;
    let mut footer_raw = [0u8; FOOTER_SIZE];
    read_exact_at(&file, &mut footer_raw, file_size - FOOTER_SIZE as u64)?;

    let footer = Footer::parse(&footer_raw)?;
    let header = match MainHeader::parse(&header_raw) {
        Ok(h) => h,
        Err(err) => {
            if footer.metadata_fec_length == 0 {
                return Err(err);
            }
            let (repaired_hdr, repaired_raw) =
                try_auto_repair_metadata(&file, file_size, &header_raw, &footer)?;
            write_all_at(&file, &repaired_raw, 0)?;
            header_raw = repaired_raw;
            report.header_repaired = true;
            repaired_hdr
        }
    };

    if header.fec_scheme != FecScheme::RsCauchy {
        return Err(G3fcError::FecUnavailable);
    }

    let mut index_key = Zeroizing::new(Vec::new());
    let mut data_key = Zeroizing::new(Vec::new());
    if header.encryption_algo != EncryptionAlgorithm::None {
        if opts.password.is_empty() {
            return Err(G3fcError::PasswordRequired);
        }
        validate_kdf_params(
            header.kdf_memory_kib,
            header.kdf_iterations,
            header.kdf_parallelism,
            opts.allow_insecure_kdf,
            limits,
        )?;
        let mk = derive_master_key(
            &opts.password,
            &header.kdf_salt,
            header.kdf_memory_kib,
            header.kdf_iterations,
            header.kdf_parallelism,
        )?;
        let (ik, dk) = derive_subkeys(&mk, &header.container_uuid, header.edit_version)?;
        index_key = ik;
        data_key = dk;
    }

    let mut index_bytes = vec![0u8; footer.file_index_length as usize];
    read_exact_at(&file, &mut index_bytes, footer.file_index_offset)?;

    let entries = match decode_file_index(&index_bytes, &header, &header_raw, &index_key, limits) {
        Ok(e) => e,
        Err(err) => {
            if footer.metadata_fec_length == 0 {
                return Err(err);
            }
            let (repaired_bytes, repaired_entries) = repair_corrupted_index_only(
                &file,
                &header,
                &header_raw,
                &footer,
                &index_bytes,
                &index_key,
                limits,
            )?;
            write_all_at(&file, &repaired_bytes, footer.file_index_offset)?;
            report.index_repaired = true;
            repaired_entries
        }
    };

    if !header.is_split() {
        if header.data_fec_length > 0 {
            report.data_shards_repaired +=
                repair_non_split_data_fec(&file, &header, &entries, &data_key)?;
        }
    } else {
        let vol_lengths = expected_split_volume_lengths(&entries);
        let damaged =
            find_damaged_split_volumes(archive_path, &header, &entries, &vol_lengths, &data_key);
        let (_, rebuilt) = verify_or_repair_split_data_fec(
            archive_path,
            &vol_lengths,
            &damaged,
            header.fec_data_shards,
            header.fec_parity_shards,
            true,
        )?;
        report.volumes_reconstructed += rebuilt;
    }

    file.sync_all()?;
    drop(file);

    // Final cryptographic verification pass.
    let ar = Archive::open(archive_path, opts)?;
    let vr = ar.verify()?;
    if !vr.valid() {
        return Err(G3fcError::TooManyMissingShards(format!(
            "archive failed post-repair verification: {:?}",
            vr.errors
        )));
    }
    report.edit_version = ar.header.edit_version;
    Ok(report)
}

pub(crate) fn try_auto_repair_metadata(
    file: &File,
    file_size: u64,
    header_raw: &[u8],
    footer: &Footer,
) -> Result<(MainHeader, Vec<u8>)> {
    if footer.file_index_offset < MAIN_HEADER_SIZE as u64
        || footer.metadata_fec_offset + footer.metadata_fec_length > file_size - FOOTER_SIZE as u64
    {
        return Err(G3fcError::FecCorrupted(
            "metadata FEC bounds out of range".into(),
        ));
    }
    let mut index_bytes = vec![0u8; footer.file_index_length as usize];
    read_exact_at(file, &mut index_bytes, footer.file_index_offset)?;
    let mut fec_bytes = vec![0u8; footer.metadata_fec_length as usize];
    read_exact_at(file, &mut fec_bytes, footer.metadata_fec_offset)?;

    let mut protected = Vec::with_capacity(MAIN_HEADER_SIZE + index_bytes.len());
    protected.extend_from_slice(header_raw);
    protected.extend_from_slice(&index_bytes);

    let mut candidates = Vec::new();
    let hk = header_raw[160];
    let hm = header_raw[161];
    if hk >= 1 && hm >= 1 && usize::from(hk) + usize::from(hm) <= 255 {
        candidates.push((hk, hm));
    }
    if hk != DEFAULT_FEC_DATA_SHARDS || hm != DEFAULT_FEC_PARITY_SHARDS {
        candidates.push((DEFAULT_FEC_DATA_SHARDS, DEFAULT_FEC_PARITY_SHARDS));
    }

    for (k, m) in candidates {
        if let Ok((recovered, _)) = repair_metadata_with_fec(&protected, &fec_bytes, k, m, |cand| {
            cand.len() >= MAIN_HEADER_SIZE && MainHeader::parse(&cand[..MAIN_HEADER_SIZE]).is_ok()
        }) && let Ok(parsed) = MainHeader::parse(&recovered[..MAIN_HEADER_SIZE])
        {
            return Ok((parsed, recovered[..MAIN_HEADER_SIZE].to_vec()));
        }
    }

    Err(G3fcError::HeaderCorrupted(
        "metadata FEC could not recover Main Header".into(),
    ))
}

pub(crate) fn repair_corrupted_index_only(
    file: &File,
    header: &MainHeader,
    header_raw: &[u8],
    footer: &Footer,
    corrupted_index: &[u8],
    index_key: &[u8],
    limits: Limits,
) -> Result<(Vec<u8>, Vec<FileEntry>)> {
    let mut fec_bytes = vec![0u8; footer.metadata_fec_length as usize];
    read_exact_at(file, &mut fec_bytes, footer.metadata_fec_offset)?;

    let mut protected = Vec::with_capacity(MAIN_HEADER_SIZE + corrupted_index.len());
    protected.extend_from_slice(header_raw);
    protected.extend_from_slice(corrupted_index);

    let mut decoded: Option<Vec<FileEntry>> = None;
    let (recovered, _) = repair_metadata_with_fec(
        &protected,
        &fec_bytes,
        header.fec_data_shards,
        header.fec_parity_shards,
        |cand| {
            if cand.len() < MAIN_HEADER_SIZE || &cand[..MAIN_HEADER_SIZE] != header_raw {
                return false;
            }
            if let Ok(entries) = decode_file_index(
                &cand[MAIN_HEADER_SIZE..],
                header,
                header_raw,
                index_key,
                limits,
            ) {
                decoded = Some(entries);
                true
            } else {
                false
            }
        },
    )?;

    let idx_bytes = recovered[MAIN_HEADER_SIZE..].to_vec();
    let entries = match decoded {
        Some(e) => e,
        None => decode_file_index(&idx_bytes, header, header_raw, index_key, limits)?,
    };
    Ok((idx_bytes, entries))
}

fn repair_non_split_data_fec(
    file: &File,
    header: &MainHeader,
    entries: &[FileEntry],
    data_key: &[u8],
) -> Result<usize> {
    let data_len = header.data_fec_offset - MAIN_HEADER_SIZE as u64;
    let mut fec_bytes = vec![0u8; header.data_fec_length as usize];
    read_exact_at(file, &mut fec_bytes, header.data_fec_offset)?;
    let fec_hdr = FecHeader::parse(&fec_bytes[..FEC_HEADER_SIZE])?;
    if fec_hdr.protected_length != data_len {
        return Err(G3fcError::FecCorrupted("protected_length mismatch".into()));
    }

    let enc = CauchyReedSolomon::new(
        usize::from(header.fec_data_shards),
        usize::from(header.fec_parity_shards),
    )?;
    let s = fec_hdr.shard_size as usize;
    let k = usize::from(header.fec_data_shards);
    let m = usize::from(header.fec_parity_shards);
    let stripe_bytes = (k * s) as u64;
    let parity_bytes = m * s;
    let num_stripes = if data_len == 0 {
        0
    } else {
        data_len.div_ceil(stripe_bytes)
    };

    let mut damaged_by_stripe: HashMap<u64, HashSet<usize>> = HashMap::new();
    let mut mark_byte_range = |start_abs: u64, length: u64| {
        if start_abs < MAIN_HEADER_SIZE as u64 || length == 0 {
            return;
        }
        let rel_start = start_abs - MAIN_HEADER_SIZE as u64;
        let rel_end = rel_start + length;
        let mut pos = rel_start;
        while pos < rel_end {
            let st = pos / stripe_bytes;
            let shard_idx = ((pos % stripe_bytes) / s as u64) as usize;
            damaged_by_stripe.entry(st).or_default().insert(shard_idx);
            let next_boundary = ((pos / s as u64) + 1) * s as u64;
            pos = next_boundary.min(rel_end);
        }
    };

    for e in entries {
        if e.entry_type != TYPE_FILE {
            continue;
        }
        for desc in &e.chunks {
            if !verify_single_chunk(file, header, desc, data_key) {
                mark_byte_range(desc.offset, desc.stored_size);
            }
        }
    }

    let mut repaired_count = 0usize;
    for st in 0..num_stripes {
        let data_off = st * stripe_bytes;
        let to_read = stripe_bytes.min(data_len - data_off) as usize;
        let mut stripe_buf = vec![0u8; stripe_bytes as usize];
        read_exact_at(
            file,
            &mut stripe_buf[..to_read],
            MAIN_HEADER_SIZE as u64 + data_off,
        )?;

        let mut shards: Vec<Vec<u8>> = Vec::with_capacity(k + m);
        for i in 0..k {
            shards.push(stripe_buf[i * s..(i + 1) * s].to_vec());
        }
        let p_off = FEC_HEADER_SIZE + (st as usize) * parity_bytes;
        for j in 0..m {
            shards.push(fec_bytes[p_off + j * s..p_off + (j + 1) * s].to_vec());
        }

        if enc.verify(&shards)? {
            continue;
        }

        let mut known: Vec<usize> = damaged_by_stripe
            .get(&st)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        known.sort_unstable();

        let use_validate = m == 1
            && (known.is_empty() || known.len() > m)
            && header.encryption_algo == EncryptionAlgorithm::None;
        let repaired = if use_validate {
            repair_stripe_with_probe(
                &enc,
                &mut shards,
                &known,
                k,
                m,
                Some(|cand_stripe: &[u8]| {
                    validate_candidate_data_stripe(
                        file,
                        header,
                        entries,
                        data_off,
                        to_read as u64,
                        &cand_stripe[..to_read],
                    )
                }),
            )?
        } else {
            repair_stripe_with_probe(&enc, &mut shards, &known, k, m, None::<fn(&[u8]) -> bool>)?
        };

        if repaired {
            let flat = flatten_data_shards(&shards, k, s);
            write_all_at(file, &flat[..to_read], MAIN_HEADER_SIZE as u64 + data_off)?;
            for j in 0..m {
                fec_bytes[p_off + j * s..p_off + (j + 1) * s].copy_from_slice(&shards[k + j]);
            }
            write_all_at(
                file,
                &fec_bytes[p_off..p_off + parity_bytes],
                header.data_fec_offset + p_off as u64,
            )?;
            repaired_count += 1;
        }
    }

    Ok(repaired_count)
}

fn validate_candidate_data_stripe(
    file: &File,
    header: &MainHeader,
    entries: &[FileEntry],
    data_off: u64,
    to_read: u64,
    cand: &[u8],
) -> bool {
    let abs_start = MAIN_HEADER_SIZE as u64 + data_off;
    let abs_end = abs_start + to_read;
    for e in entries {
        if e.entry_type != TYPE_FILE {
            continue;
        }
        for desc in &e.chunks {
            if desc.offset + desc.stored_size <= abs_start || desc.offset >= abs_end {
                continue;
            }
            let mut raw = vec![0u8; desc.stored_size as usize];
            if read_exact_at(file, &mut raw, desc.offset).is_err() {
                return false;
            }
            let ov_start = desc.offset.max(abs_start);
            let ov_end = (desc.offset + desc.stored_size).min(abs_end);
            let dst_off = (ov_start - desc.offset) as usize;
            let src_off = (ov_start - abs_start) as usize;
            let ov_len = (ov_end - ov_start) as usize;
            raw[dst_off..dst_off + ov_len].copy_from_slice(&cand[src_off..src_off + ov_len]);

            let Ok(ch) = ChunkHeader::parse(&raw[..CHUNK_HEADER_SIZE], header.chunk_size) else {
                return false;
            };
            if CHUNK_HEADER_SIZE as u64 + u64::from(ch.payload_length()) != desc.stored_size {
                return false;
            }
            if header.compression_algo == CompressionAlgorithm::Zstd {
                if decompress_zstd_bounded(
                    &raw[CHUNK_HEADER_SIZE..],
                    u64::from(ch.uncompressed_len),
                    true,
                )
                .is_err()
                {
                    return false;
                }
            } else if raw[CHUNK_HEADER_SIZE..].len() != ch.uncompressed_len as usize {
                return false;
            }
        }
    }
    true
}

fn verify_single_chunk(
    file: &File,
    header: &MainHeader,
    desc: &ChunkDescriptor,
    data_key: &[u8],
) -> bool {
    if desc.stored_size < CHUNK_HEADER_SIZE as u64 {
        return false;
    }
    let mut raw = vec![0u8; desc.stored_size as usize];
    if read_exact_at(file, &mut raw, desc.offset).is_err() {
        return false;
    }
    let Ok(ch) = ChunkHeader::parse(&raw[..CHUNK_HEADER_SIZE], header.chunk_size) else {
        return false;
    };
    if CHUNK_HEADER_SIZE as u64 + u64::from(ch.payload_length()) != desc.stored_size {
        return false;
    }

    let payload = if header.encryption_algo != EncryptionAlgorithm::None {
        if ch.nonce != make_chunk_nonce(desc.volume_idx, desc.chunk_seq_id) {
            return false;
        }
        let aad = make_chunk_aad(
            &header.container_uuid,
            desc.volume_idx,
            desc.chunk_seq_id,
            ch.uncompressed_len,
        );
        match open_aead(
            header.encryption_algo,
            data_key,
            &ch.nonce,
            &ch.auth_tag,
            &raw[CHUNK_HEADER_SIZE..],
            &aad,
        ) {
            Ok(p) => p,
            Err(_) => return false,
        }
    } else {
        raw[CHUNK_HEADER_SIZE..].to_vec()
    };

    if header.compression_algo == CompressionAlgorithm::Zstd {
        decompress_zstd_bounded(&payload, u64::from(ch.uncompressed_len), true).is_ok()
    } else {
        payload.len() == ch.uncompressed_len as usize
    }
}

fn expected_split_volume_lengths(entries: &[FileEntry]) -> Vec<u64> {
    let mut max_vol_idx = 0u32;
    let mut vol_end: HashMap<u32, u64> = HashMap::new();
    for e in entries {
        for c in &e.chunks {
            max_vol_idx = max_vol_idx.max(c.volume_idx);
            let end = c.offset + c.stored_size;
            let cur = vol_end.entry(c.volume_idx).or_insert(0);
            *cur = (*cur).max(end);
        }
    }
    (0..=max_vol_idx)
        .map(|i| vol_end.get(&i).copied().unwrap_or(0))
        .collect()
}

fn find_damaged_split_volumes(
    archive_path: &Path,
    header: &MainHeader,
    entries: &[FileEntry],
    vol_lengths: &[u64],
    data_key: &[u8],
) -> HashMap<usize, bool> {
    let mut damaged = HashMap::new();
    let mut files: HashMap<u32, File> = HashMap::new();

    for (i, &expected_len) in vol_lengths.iter().enumerate() {
        let vp = split_volume_path(archive_path, i as u32);
        match fs::metadata(&vp).and_then(|meta| {
            if meta.len() != expected_len {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "length mismatch",
                ))
            } else {
                File::open(&vp)
            }
        }) {
            Ok(f) => {
                files.insert(i as u32, f);
            }
            Err(_) => {
                damaged.insert(i, true);
            }
        }
    }

    for e in entries {
        if e.entry_type != TYPE_FILE {
            continue;
        }
        for desc in &e.chunks {
            if damaged
                .get(&(desc.volume_idx as usize))
                .copied()
                .unwrap_or(false)
            {
                continue;
            }
            let ok = files
                .get(&desc.volume_idx)
                .is_some_and(|f| verify_single_chunk(f, header, desc, data_key));
            if !ok {
                damaged.insert(desc.volume_idx as usize, true);
            }
        }
    }

    damaged
}
