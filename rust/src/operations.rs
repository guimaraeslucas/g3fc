use anyhow::{Result, bail};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::index_update::{
    TempFileGuard, build_footer, build_metadata_fec, compress_and_encrypt_index,
    create_temp_file_in_dir, encode_index_exact_size, finalize_header, is_split_archive,
    read_archive_metadata_verified,
};
use crate::stream_crypto::{AesGcmDecryptReader, AesGcmEncryptWriter};
use crate::stream_fec::{write_all_at, write_fec_from_file};
use crate::{FileEntry, MainHeader, constants, helpers};

pub fn normalize_archive_path(p: &str) -> String {
    p.replace('\\', "/").trim_matches('/').to_string()
}

fn normalize_targets(targets: &[String]) -> Vec<String> {
    targets
        .iter()
        .map(|t| normalize_archive_path(t))
        .filter(|t| !t.is_empty())
        .collect()
}

fn matches_target_path(entry_path: &str, normalized_targets: &[String]) -> bool {
    let norm_entry = normalize_archive_path(entry_path);
    normalized_targets.iter().any(|target| {
        norm_entry == *target || norm_entry.starts_with(&format!("{}/", target))
    })
}

fn count_distinct_paths(entries: &[&FileEntry]) -> usize {
    let mut seen = HashSet::with_capacity(entries.len());
    for e in entries {
        seen.insert(e.path.as_str());
    }
    seen.len()
}

fn split_block_path(archive_path: &Path, block_idx: u32) -> PathBuf {
    let mut os = archive_path.as_os_str().to_os_string();
    os.push(block_idx.to_string());
    PathBuf::from(os)
}

fn format_kb(bytes: u64) -> String {
    format!("{:.2} KB", bytes as f64 / 1024.0)
}

/// Marks matching files or directories as deleted (`status = 2`) in the File Index
/// per G3FC specification Section 10 without removing data blocks.
pub fn delete_files_in_archive(
    archive_path: &Path,
    password: Option<&str>,
    target_paths: &[String],
) -> Result<()> {
    let targets = normalize_targets(target_paths);
    if targets.is_empty() {
        bail!("At least one valid target path is required for 'delete'.");
    }

    let (mut file_index, header, _footer, read_key) =
        read_archive_metadata_verified(archive_path, password)?;

    let mut matched_entries = 0usize;
    let mut changed_paths = HashSet::new();
    let mut changed_count = 0usize;

    for entry in &mut file_index {
        if matches_target_path(&entry.path, &targets) {
            matched_entries += 1;
            if entry.status != constants::STATUS_DELETED {
                entry.status = constants::STATUS_DELETED;
                changed_paths.insert(entry.path.clone());
                changed_count += 1;
            }
        }
    }

    if matched_entries == 0 {
        bail!("No matching files or directories found in '{}'.", archive_path.display());
    }
    if changed_count == 0 {
        println!("All matching entries are already marked as deleted. No changes made.");
        return Ok(());
    }

    let in_place = crate::index_update::update_archive_index(
        archive_path,
        header,
        &file_index,
        read_key,
    )?;

    let mode = if in_place {
        "in-place index update (zero data blocks rewritten)"
    } else {
        "streaming index update (data blocks untouched)"
    };
    println!(
        "Marked {} file/directory ({} index entries) as deleted using {}.",
        changed_paths.len(),
        changed_count,
        mode
    );
    Ok(())
}

/// Restores deleted files or directories (`status 2 -> 0`) in the File Index.
pub fn restore_files_in_archive(
    archive_path: &Path,
    password: Option<&str>,
    target_paths: &[String],
    restore_all: bool,
) -> Result<()> {
    let targets = normalize_targets(target_paths);
    if !restore_all && targets.is_empty() {
        bail!("Specify at least one path to restore or use --all.");
    }

    let (mut file_index, header, _footer, read_key) =
        read_archive_metadata_verified(archive_path, password)?;

    let mut matched_entries = 0usize;
    let mut restored_paths = HashSet::new();
    let mut restored_count = 0usize;

    for entry in &mut file_index {
        if restore_all {
            if entry.status == constants::STATUS_DELETED {
                entry.status = constants::STATUS_NORMAL;
                restored_paths.insert(entry.path.clone());
                restored_count += 1;
            }
        } else if matches_target_path(&entry.path, &targets) {
            matched_entries += 1;
            if entry.status == constants::STATUS_DELETED {
                entry.status = constants::STATUS_NORMAL;
                restored_paths.insert(entry.path.clone());
                restored_count += 1;
            }
        }
    }

    if !restore_all && matched_entries == 0 {
        bail!("No matching files or directories found in '{}'.", archive_path.display());
    }
    if restored_count == 0 {
        println!("No deleted entries matched for restoration. No changes made.");
        return Ok(());
    }

    let in_place = crate::index_update::update_archive_index(
        archive_path,
        header,
        &file_index,
        read_key,
    )?;

    let mode = if in_place {
        "in-place index update (zero data blocks rewritten)"
    } else {
        "streaming index update (data blocks untouched)"
    };
    println!(
        "Restored {} file/directory ({} index entries) using {}.",
        restored_paths.len(),
        restored_count,
        mode
    );
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct DataRange {
    old_offset: u64,
    length: u64,
    entry_index: usize,
}

struct OffsetWriter<'a> {
    file: &'a mut File,
    offset: u64,
    written: u64,
}

impl<'a> OffsetWriter<'a> {
    fn new(file: &'a mut File, offset: u64) -> Self {
        Self {
            file,
            offset,
            written: 0,
        }
    }
}

impl<'a> Write for OffsetWriter<'a> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write_all_at(self.file, self.offset, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.offset += buf.len() as u64;
        self.written += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn prepare_kept_ranges(entries: &mut [FileEntry], indices: &[usize]) -> Result<(Vec<DataRange>, u64)> {
    let mut ranges = Vec::with_capacity(indices.len());
    for &idx in indices {
        if entries[idx].data_size == 0 {
            entries[idx].data_offset = 0;
            continue;
        }
        ranges.push(DataRange {
            old_offset: entries[idx].data_offset,
            length: entries[idx].data_size,
            entry_index: idx,
        });
    }

    ranges.sort_by(|a, b| {
        a.old_offset
            .cmp(&b.old_offset)
            .then_with(|| a.entry_index.cmp(&b.entry_index))
    });

    let mut cursor: u64 = 0;
    for i in 0..ranges.len() {
        if i > 0 && ranges[i].old_offset < ranges[i - 1].old_offset + ranges[i - 1].length {
            bail!("Overlapping data ranges detected at offset {}.", ranges[i].old_offset);
        }
        entries[ranges[i].entry_index].data_offset = cursor;
        cursor += ranges[i].length;
    }

    Ok((ranges, cursor))
}

fn copy_exact_buf<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    mut n: u64,
    buf: &mut [u8],
) -> Result<()> {
    while n > 0 {
        let to_read = (n as usize).min(buf.len());
        src.read_exact(&mut buf[..to_read])?;
        dst.write_all(&buf[..to_read])?;
        n -= to_read as u64;
    }
    Ok(())
}

fn discard_exact_buf<R: Read>(src: &mut R, mut n: u64, buf: &mut [u8]) -> Result<()> {
    while n > 0 {
        let to_read = (n as usize).min(buf.len());
        src.read_exact(&mut buf[..to_read])?;
        n -= to_read as u64;
    }
    Ok(())
}

fn compact_data_stream_to_file(
    src_file: &mut File,
    src_offset: u64,
    src_len: u64,
    dst_file: &mut File,
    dst_offset: u64,
    kept_ranges: &[DataRange],
    global_comp: bool,
    enc_mode: u8,
    read_key: Option<[u8; 32]>,
    comp_level: u8,
) -> Result<u64> {
    let mut buf = vec![0u8; constants::STREAM_COPY_BUF_SIZE];

    // Fast streaming case: no global compression and no encryption -> seek directly to kept slices.
    if !global_comp && enc_mode == 0 {
        if kept_ranges.is_empty() {
            return Ok(0);
        }
        let mut merged: Vec<DataRange> = Vec::with_capacity(kept_ranges.len());
        for &r in kept_ranges {
            if let Some(last) = merged.last_mut() {
                if last.old_offset + last.length == r.old_offset {
                    last.length += r.length;
                    continue;
                }
            }
            merged.push(r);
        }

        let mut total_written: u64 = 0;
        dst_file.seek(SeekFrom::Start(dst_offset))?;
        for r in merged {
            if r.old_offset + r.length > src_len {
                bail!(
                    "File entry range [{}, {}) exceeds data block size {}.",
                    r.old_offset,
                    r.old_offset + r.length,
                    src_len
                );
            }
            src_file.seek(SeekFrom::Start(src_offset + r.old_offset))?;
            copy_exact_buf(src_file, dst_file, r.length, &mut buf)?;
            total_written += r.length;
        }
        return Ok(total_written);
    }

    // Build source reader (optional decrypt -> optional global zstd decompress).
    let mut src_reader: Box<dyn Read + '_> = if enc_mode > 0 {
        let key = read_key.ok_or_else(|| anyhow::anyhow!("Encryption key required"))?;
        Box::new(AesGcmDecryptReader::new(src_file, src_offset, src_len, &key)?)
    } else {
        src_file.seek(SeekFrom::Start(src_offset))?;
        Box::new(src_file.take(src_len))
    };

    if global_comp {
        let dec = zstd::stream::read::Decoder::new(src_reader)?;
        src_reader = Box::new(dec);
    }

    // Stream through kept ranges into destination writer (optional global zstd -> optional encrypt).
    match (global_comp, enc_mode > 0) {
        (false, true) => {
            let key = read_key.ok_or_else(|| anyhow::anyhow!("Encryption key required"))?;
            let mut ew = AesGcmEncryptWriter::new(dst_file, dst_offset, &key)?;
            stream_kept_ranges(&mut src_reader, &mut ew, kept_ranges, &mut buf)?;
            ew.finish()
        }
        (true, false) => {
            let ow = OffsetWriter::new(dst_file, dst_offset);
            let mut enc = zstd::stream::write::Encoder::new(ow, comp_level as i32)?;
            stream_kept_ranges(&mut src_reader, &mut enc, kept_ranges, &mut buf)?;
            let ow = enc.finish()?;
            Ok(ow.written)
        }
        (true, true) => {
            let key = read_key.ok_or_else(|| anyhow::anyhow!("Encryption key required"))?;
            let ew = AesGcmEncryptWriter::new(dst_file, dst_offset, &key)?;
            let mut enc = zstd::stream::write::Encoder::new(ew, comp_level as i32)?;
            stream_kept_ranges(&mut src_reader, &mut enc, kept_ranges, &mut buf)?;
            let ew = enc.finish()?;
            ew.finish()
        }
        (false, false) => unreachable!(),
    }
}

fn stream_kept_ranges<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    kept_ranges: &[DataRange],
    buf: &mut [u8],
) -> Result<()> {
    let mut cursor: u64 = 0;
    for &r in kept_ranges {
        if r.old_offset < cursor {
            bail!("Non-monotonic kept range offset {} < {}.", r.old_offset, cursor);
        }
        let gap = r.old_offset - cursor;
        if gap > 0 {
            discard_exact_buf(src, gap, buf)?;
            cursor += gap;
        }
        if r.length > 0 {
            copy_exact_buf(src, dst, r.length, buf)?;
            cursor += r.length;
        }
    }
    Ok(())
}

/// Physically removes purged entries from the archive and reclaims disk space.
/// If `target_paths` is empty, all entries with `status == 2` (`STATUS_DELETED`) are purged.
/// If `target_paths` is non-empty, only matching entries are purged, preserving any other deleted entries.
pub fn purge_archive(
    archive_path: &Path,
    password: Option<&str>,
    target_paths: &[String],
    compression_level: u8,
) -> Result<()> {
    let comp_level = if compression_level == 0 { 6 } else { compression_level };
    if !(1..=22).contains(&comp_level) {
        bail!("Invalid compression level {}: must be between 1 and 22.", comp_level);
    }

    let (file_index, header, _footer, read_key) =
        read_archive_metadata_verified(archive_path, password)?;

    let targets = normalize_targets(target_paths);
    let mut kept_entries: Vec<FileEntry> = Vec::with_capacity(file_index.len());
    let mut purged_entries: Vec<FileEntry> = Vec::new();

    if targets.is_empty() {
        for entry in file_index {
            if entry.status == constants::STATUS_DELETED {
                purged_entries.push(entry);
            } else {
                kept_entries.push(entry);
            }
        }
    } else {
        for entry in file_index {
            if matches_target_path(&entry.path, &targets) {
                purged_entries.push(entry);
            } else {
                kept_entries.push(entry);
            }
        }
        if purged_entries.is_empty() {
            bail!("No matching entries found in '{}'.", archive_path.display());
        }
    }

    if purged_entries.is_empty() {
        println!("No deleted entries to purge. Archive is already compact.");
        return Ok(());
    }

    if is_split_archive(&header) {
        purge_split_archive(
            archive_path,
            header,
            kept_entries,
            purged_entries,
            read_key,
            comp_level,
        )
    } else {
        purge_non_split_archive(
            archive_path,
            header,
            kept_entries,
            purged_entries,
            read_key,
            comp_level,
        )
    }
}

fn purge_split_archive(
    archive_path: &Path,
    mut header: MainHeader,
    mut kept_entries: Vec<FileEntry>,
    purged_entries: Vec<FileEntry>,
    read_key: Option<[u8; 32]>,
    comp_level: u8,
) -> Result<()> {
    let mut kept_by_block: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, e) in kept_entries.iter().enumerate() {
        kept_by_block.entry(e.block_file_index).or_default().push(i);
    }

    let mut purged_by_block: HashMap<u32, Vec<&FileEntry>> = HashMap::new();
    for e in &purged_entries {
        purged_by_block.entry(e.block_file_index).or_default().push(e);
    }

    let mut all_blocks = BTreeSet::new();
    for &b in kept_by_block.keys() {
        all_blocks.insert(b);
    }
    for &b in purged_by_block.keys() {
        all_blocks.insert(b);
    }

    let dir = archive_path.parent().unwrap_or_else(|| Path::new("."));
    let mut surviving_blocks: Vec<u32> = Vec::new();
    let mut empty_blocks: Vec<u32> = Vec::new();
    let mut mixed_tmps: HashMap<u32, TempFileGuard> = HashMap::new();
    let mut untouched_count = 0usize;
    let mut compacted_count = 0usize;
    let mut reclaimed_bytes: u64 = 0;

    for old_idx in all_blocks {
        let block_path = split_block_path(archive_path, old_idx);
        let meta = fs::metadata(&block_path);
        let old_size = meta.as_ref().map(|m| m.len()).unwrap_or(0);

        let Some(kept_idxs) = kept_by_block.get(&old_idx) else {
            empty_blocks.push(old_idx);
            reclaimed_bytes += old_size;
            continue;
        };

        surviving_blocks.push(old_idx);
        let has_purged_bytes = purged_by_block
            .get(&old_idx)
            .map(|v| v.iter().any(|e| e.data_size > 0))
            .unwrap_or(false);

        if !has_purged_bytes {
            untouched_count += 1;
            continue;
        }

        if let Err(e) = meta {
            bail!("Missing split data block '{}': {}", block_path.display(), e);
        }

        let (ranges, _) = prepare_kept_ranges(&mut kept_entries, kept_idxs)?;
        let mut src_file = File::open(&block_path)?;
        let (tmp_guard, mut tmp_file) =
            create_temp_file_in_dir(dir, &format!(".g3fc-blk{}", old_idx))?;

        let new_size = compact_data_stream_to_file(
            &mut src_file,
            0,
            old_size,
            &mut tmp_file,
            0,
            &ranges,
            header.global_compression == 1,
            header.encryption_mode,
            read_key,
            comp_level,
        )?;
        tmp_file.sync_all()?;
        drop(src_file);
        drop(tmp_file);

        reclaimed_bytes += old_size.saturating_sub(new_size);
        mixed_tmps.insert(old_idx, tmp_guard);
        compacted_count += 1;
    }

    // Renumber surviving blocks densely 0..k-1 in kept_entries before writing index.
    let mut old_to_new: HashMap<u32, u32> = HashMap::with_capacity(surviving_blocks.len());
    for (new_idx, &old_idx) in surviving_blocks.iter().enumerate() {
        old_to_new.insert(old_idx, new_idx as u32);
    }
    for entry in &mut kept_entries {
        entry.block_file_index = old_to_new[&entry.block_file_index];
    }

    let uncompressed_cbor = serde_cbor::to_vec(&kept_entries)?;
    header.edit_version += 1;
    header.modification_timestamp = helpers::get_net_ticks_now();
    let index_block_bytes = compress_and_encrypt_index(&uncompressed_cbor, &header, read_key)?;
    header.file_index_offset = constants::HEADER_SIZE;
    header.file_index_length = index_block_bytes.len() as u64;
    header.fec_data_offset = 0;
    header.fec_data_length = 0;

    let metadata_fec_bytes = build_metadata_fec(&header, &uncompressed_cbor)?;
    let metadata_fec_offset = header.file_index_offset + header.file_index_length;
    let (_footer, footer_bytes) =
        build_footer(&header, metadata_fec_offset, metadata_fec_bytes.len() as u64)?;
    let header_bytes = finalize_header(&mut header)?;

    let (mut tmp_idx_guard, mut tmp_idx_file) = create_temp_file_in_dir(dir, ".g3fc-purge-idx")?;
    tmp_idx_file.write_all(&header_bytes)?;
    tmp_idx_file.write_all(&index_block_bytes)?;
    if !metadata_fec_bytes.is_empty() {
        tmp_idx_file.write_all(&metadata_fec_bytes)?;
    }
    tmp_idx_file.write_all(&footer_bytes)?;
    tmp_idx_file.sync_all()?;
    drop(tmp_idx_file);

    // Commit phase: replace compacted blocks, remove emptied blocks, renumber surviving blocks, swap index.
    for (old_idx, mut guard) in mixed_tmps {
        let target_path = split_block_path(archive_path, old_idx);
        fs::rename(guard.path(), &target_path)?;
        guard.disarm();
    }
    for old_idx in empty_blocks.iter().copied() {
        let block_path = split_block_path(archive_path, old_idx);
        match fs::remove_file(&block_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    for (new_idx, &old_idx) in surviving_blocks.iter().enumerate() {
        if new_idx as u32 != old_idx {
            let old_path = split_block_path(archive_path, old_idx);
            let new_path = split_block_path(archive_path, new_idx as u32);
            fs::rename(&old_path, &new_path)?;
        }
    }
    fs::rename(tmp_idx_guard.path(), archive_path)?;
    tmp_idx_guard.disarm();

    let purged_refs: Vec<&FileEntry> = purged_entries.iter().collect();
    println!(
        "Purged {} file(s) ({} index entries) from split archive.",
        count_distinct_paths(&purged_refs),
        purged_entries.len()
    );
    println!(
        "Blocks: {} untouched, {} compacted, {} removed. Reclaimed: {}.",
        untouched_count,
        compacted_count,
        empty_blocks.len(),
        format_kb(reclaimed_bytes)
    );
    Ok(())
}

fn purge_non_split_archive(
    archive_path: &Path,
    mut header: MainHeader,
    mut kept_entries: Vec<FileEntry>,
    purged_entries: Vec<FileEntry>,
    read_key: Option<[u8; 32]>,
    comp_level: u8,
) -> Result<()> {
    let old_file_size = fs::metadata(archive_path)?.len();
    let old_data_start = header.file_index_offset + header.file_index_length;
    let old_fec_offset = header.fec_data_offset;
    if old_fec_offset < old_data_start {
        bail!("Invalid archive offsets: negative data block length.");
    }
    let old_data_len = old_fec_offset - old_data_start;

    // Tail-only fast path: global_compression == 0 && encryption_mode == 0 && fec_scheme == 0,
    // kept non-empty entries form a contiguous prefix starting at offset 0, and new index fits in old slot.
    if header.global_compression == 0 && header.encryption_mode == 0 && header.fec_scheme == 0 {
        let mut kept_copy = kept_entries.clone();
        let mut spans: Vec<(u64, u64)> = kept_copy
            .iter()
            .filter(|e| e.data_size > 0)
            .map(|e| (e.data_offset, e.data_size))
            .collect();
        spans.sort_unstable_by_key(|s| s.0);

        let mut prefix_end = 0u64;
        let mut is_contiguous_prefix = true;
        for (off, sz) in spans {
            if off != prefix_end {
                is_contiguous_prefix = false;
                break;
            }
            prefix_end += sz;
        }

        if is_contiguous_prefix {
            for e in &mut kept_copy {
                if e.data_size == 0 {
                    e.data_offset = 0;
                }
            }
            let uncompressed_cbor = serde_cbor::to_vec(&kept_copy)?;
            let old_idx_len = header.file_index_length as usize;
            let exact_index = if header.file_index_compression == 1 {
                encode_index_exact_size(&uncompressed_cbor, old_idx_len)?
            } else if header.file_index_compression == 0 && uncompressed_cbor.len() == old_idx_len {
                Some(uncompressed_cbor)
            } else {
                None
            };

            if let Some(exact_index_bytes) = exact_index {
                header.edit_version += 1;
                header.modification_timestamp = helpers::get_net_ticks_now();
                let new_footer_offset = header.file_index_offset + header.file_index_length + prefix_end;
                header.fec_data_offset = new_footer_offset;
                header.fec_data_length = 0;

                let (_footer, footer_bytes) = build_footer(&header, new_footer_offset, 0)?;
                let header_bytes = finalize_header(&mut header)?;

                let mut f = OpenOptions::new().read(true).write(true).open(archive_path)?;
                write_all_at(&mut f, header.file_index_offset, &exact_index_bytes)?;
                write_all_at(&mut f, new_footer_offset, &footer_bytes)?;
                let new_file_size = new_footer_offset + constants::FOOTER_SIZE;
                f.set_len(new_file_size)?;
                write_all_at(&mut f, 0, &header_bytes)?;
                f.sync_all()?;

                let reclaimed = old_file_size.saturating_sub(new_file_size);
                let purged_refs: Vec<&FileEntry> = purged_entries.iter().collect();
                println!(
                    "Purged {} file(s) ({} index entries) using tail-truncate fast path (zero kept bytes rewritten). Reclaimed: {}.",
                    count_distinct_paths(&purged_refs),
                    purged_entries.len(),
                    format_kb(reclaimed)
                );
                return Ok(());
            }
        }
    }

    // General streaming compaction path: O(1) RAM, streams kept data directly to temp file.
    let kept_indices: Vec<usize> = (0..kept_entries.len()).collect();
    let (kept_ranges, _) = prepare_kept_ranges(&mut kept_entries, &kept_indices)?;

    let uncompressed_cbor = serde_cbor::to_vec(&kept_entries)?;
    header.edit_version += 1;
    header.modification_timestamp = helpers::get_net_ticks_now();
    let index_block_bytes = compress_and_encrypt_index(&uncompressed_cbor, &header, read_key)?;
    header.file_index_offset = constants::HEADER_SIZE;
    header.file_index_length = index_block_bytes.len() as u64;

    let dir = archive_path.parent().unwrap_or_else(|| Path::new("."));
    let (mut tmp_guard, mut tmp_file) = create_temp_file_in_dir(dir, ".g3fc-purge")?;
    let mut src_file = File::open(archive_path)?;

    let zero_header = [0u8; constants::HEADER_SIZE as usize];
    write_all_at(&mut tmp_file, 0, &zero_header)?;
    write_all_at(&mut tmp_file, constants::HEADER_SIZE, &index_block_bytes)?;

    let new_data_start = constants::HEADER_SIZE + index_block_bytes.len() as u64;
    let new_data_len = compact_data_stream_to_file(
        &mut src_file,
        old_data_start,
        old_data_len,
        &mut tmp_file,
        new_data_start,
        &kept_ranges,
        header.global_compression == 1,
        header.encryption_mode,
        read_key,
        comp_level,
    )?;
    drop(src_file);

    let fec_data_offset = new_data_start + new_data_len;
    let fec_data_len = if header.fec_scheme == 1 && new_data_len > 0 {
        write_fec_from_file(&mut tmp_file, new_data_start, new_data_len, fec_data_offset, header.fec_level)?
    } else {
        0
    };

    header.fec_data_offset = fec_data_offset;
    header.fec_data_length = fec_data_len;

    let metadata_fec_bytes = build_metadata_fec(&header, &uncompressed_cbor)?;
    let metadata_fec_offset = fec_data_offset + fec_data_len;
    let (_footer, footer_bytes) =
        build_footer(&header, metadata_fec_offset, metadata_fec_bytes.len() as u64)?;

    if !metadata_fec_bytes.is_empty() {
        write_all_at(&mut tmp_file, metadata_fec_offset, &metadata_fec_bytes)?;
    }
    let footer_off = metadata_fec_offset + metadata_fec_bytes.len() as u64;
    write_all_at(&mut tmp_file, footer_off, &footer_bytes)?;

    let header_bytes = finalize_header(&mut header)?;
    write_all_at(&mut tmp_file, 0, &header_bytes)?;
    tmp_file.sync_all()?;
    drop(tmp_file);

    fs::rename(tmp_guard.path(), archive_path)?;
    tmp_guard.disarm();

    let new_file_size = footer_off + constants::FOOTER_SIZE;
    let reclaimed = old_file_size.saturating_sub(new_file_size);
    let purged_refs: Vec<&FileEntry> = purged_entries.iter().collect();
    println!(
        "Purged {} file(s) ({} index entries) via streaming compaction. Reclaimed: {}.",
        count_distinct_paths(&purged_refs),
        purged_entries.len(),
        format_kb(reclaimed)
    );
    Ok(())
}
