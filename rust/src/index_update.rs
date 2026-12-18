use anyhow::{Context, Result, bail};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::stream_fec::{read_exact_at, write_all_at};
use crate::{FileEntry, Footer, MainHeader, constants, helpers};

pub struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub fn path(&self) -> &Path {
        self.path.as_deref().expect("temp file guard already disarmed")
    }

    pub fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn create_temp_file_in_dir(dir: &Path, prefix: &str) -> Result<(TempFileGuard, File)> {
    let target_dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    for _ in 0..16 {
        let name = format!("{}-{}.tmp", prefix, Uuid::new_v4().simple());
        let path = target_dir.join(name);
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((TempFileGuard { path: Some(path) }, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("failed creating temp file in '{}'", target_dir.display())),
        }
    }
    bail!("failed to allocate unique temporary file in '{}'", target_dir.display())
}

pub fn is_split_archive(header: &MainHeader) -> bool {
    let fec_off = header.fec_data_offset;
    let fec_len = header.fec_data_length;
    fec_off == 0 && fec_len == 0
}

pub fn format_entry_status(status: u8) -> String {
    match status {
        constants::STATUS_NORMAL => "Normal".to_string(),
        constants::STATUS_HIDDEN => "Hidden".to_string(),
        constants::STATUS_DELETED => "Deleted".to_string(),
        other => format!("Unknown({})", other),
    }
}

pub fn finalize_header(header: &mut MainHeader) -> Result<Vec<u8>> {
    header.header_checksum = 0;
    let raw = header.to_bytes()?;
    header.header_checksum = helpers::crc32_compute(&raw[..277]);
    header.to_bytes()
}

pub fn build_footer(
    header: &MainHeader,
    metadata_fec_offset: u64,
    metadata_fec_len: u64,
) -> Result<(Footer, Vec<u8>)> {
    let mut footer = Footer {
        main_index_offset: header.file_index_offset,
        main_index_length: header.file_index_length,
        metadata_fec_block_offset: metadata_fec_offset,
        metadata_fec_block_length: metadata_fec_len,
        footer_checksum: 0,
        footer_magic: *constants::FOOTER_MAGIC,
    };
    let raw_pre = footer.to_bytes()?;
    footer.footer_checksum = helpers::crc32_compute(&raw_pre[..32]);
    let raw = footer.to_bytes()?;
    Ok((footer, raw))
}

pub fn build_metadata_fec(header: &MainHeader, uncompressed_index_bytes: &[u8]) -> Result<Vec<u8>> {
    if header.fec_scheme != 1 {
        return Ok(Vec::new());
    }
    let mut h_copy = header.clone();
    h_copy.header_checksum = 0;
    let header_bytes = h_copy.to_bytes()?;
    let mut metadata_to_protect = Vec::with_capacity(header_bytes.len() + uncompressed_index_bytes.len());
    metadata_to_protect.extend_from_slice(&header_bytes);
    metadata_to_protect.extend_from_slice(uncompressed_index_bytes);
    helpers::create_fec(&metadata_to_protect, 10)
}

pub fn read_archive_metadata_verified(
    archive_path: &Path,
    password: Option<&str>,
) -> Result<(Vec<FileEntry>, MainHeader, Footer, Option<[u8; 32]>)> {
    let mut file = File::open(archive_path)
        .with_context(|| format!("failed to open archive '{}'", archive_path.display()))?;
    let file_len = file.metadata()?.len();
    if file_len < constants::HEADER_SIZE + constants::FOOTER_SIZE {
        bail!("Invalid G3FC archive: file too small.");
    }

    let mut header_bytes = [0u8; constants::HEADER_SIZE as usize];
    read_exact_at(&mut file, 0, &mut header_bytes)?;
    let mut hdr_cursor = io::Cursor::new(&header_bytes[..]);
    let header = MainHeader::from_reader(&mut hdr_cursor)?;

    if &header.magic_number != constants::MAGIC_NUMBER {
        bail!("Invalid header magic number.");
    }
    let header_checksum = header.header_checksum;
    if helpers::crc32_compute(&header_bytes[..277]) != header_checksum {
        bail!("Header checksum mismatch: archive header may be corrupted.");
    }

    let mut footer_bytes = [0u8; constants::FOOTER_SIZE as usize];
    read_exact_at(&mut file, file_len - constants::FOOTER_SIZE, &mut footer_bytes)?;
    let mut ftr_cursor = io::Cursor::new(&footer_bytes[..]);
    let footer = Footer::from_reader(&mut ftr_cursor)?;

    if &footer.footer_magic != constants::FOOTER_MAGIC {
        bail!("Invalid footer magic number. File may be corrupt or not a G3FC archive.");
    }
    let footer_checksum = footer.footer_checksum;
    if helpers::crc32_compute(&footer_bytes[..32]) != footer_checksum {
        bail!("Footer checksum mismatch: archive footer may be corrupted.");
    }

    let hdr_idx_off = header.file_index_offset;
    let hdr_idx_len = header.file_index_length;
    let ftr_idx_off = footer.main_index_offset;
    let ftr_idx_len = footer.main_index_length;
    if ftr_idx_off != hdr_idx_off || ftr_idx_len != hdr_idx_len {
        bail!("Header and footer file index descriptors do not match.");
    }
    if hdr_idx_off < constants::HEADER_SIZE || hdr_idx_off + hdr_idx_len > file_len - constants::FOOTER_SIZE {
        bail!("Invalid file index bounds in header.");
    }

    let read_key = if header.encryption_mode > 0 {
        let pass = password.ok_or_else(|| anyhow::anyhow!("Password required for this archive."))?;
        if pass.is_empty() {
            bail!("Password required for this archive.");
        }
        Some(helpers::derive_key(pass, &header.read_salt, header.kdf_iterations))
    } else {
        None
    };

    let mut index_block = vec![0u8; hdr_idx_len as usize];
    read_exact_at(&mut file, hdr_idx_off, &mut index_block)?;

    if let Some(key) = read_key {
        index_block = helpers::decrypt_aes_gcm(&index_block, &key)
            .context("failed to decrypt index")?;
    }

    match header.file_index_compression {
        0 => {}
        1 => {
            index_block = zstd::decode_all(&*index_block)
                .context("failed to decompress index")?;
        }
        other => bail!("Unsupported file index compression mode: {}", other),
    }

    let file_index: Vec<FileEntry> =
        serde_cbor::from_slice(&index_block).context("failed to deserialize index")?;
    Ok((file_index, header, footer, read_key))
}

fn verify_zstd_round_trip(compressed: &[u8], expected_plain: &[u8]) -> bool {
    match zstd::decode_all(compressed) {
        Ok(decoded) => decoded == expected_plain,
        Err(_) => false,
    }
}

fn compress_zstd_frame(uncompressed: &[u8], level: i32, include_checksum: bool) -> Result<Vec<u8>> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), level)?;
    enc.include_checksum(include_checksum)?;
    enc.set_pledged_src_size(Some(uncompressed.len() as u64))?;
    enc.write_all(uncompressed)?;
    Ok(enc.finish()?)
}

/// Attempts to Zstd-compress `uncompressed_cbor` into a single valid RFC 8878 Zstandard frame
/// of exact byte length `target_len` so non-split archives can update the File Index in-place.
pub fn encode_index_exact_size(uncompressed_cbor: &[u8], target_len: usize) -> Result<Option<Vec<u8>>> {
    if target_len == 0 {
        return Ok(None);
    }

    let levels = [3i32, 9, 19];
    let crc_opts = [false, true];

    let mut candidates: Vec<Vec<u8>> = Vec::new();
    for &lvl in &levels {
        for &with_crc in &crc_opts {
            let compressed = compress_zstd_frame(uncompressed_cbor, lvl, with_crc)?;
            if compressed.len() == target_len && verify_zstd_round_trip(&compressed, uncompressed_cbor) {
                return Ok(Some(compressed));
            }
            if compressed.len() < target_len {
                candidates.push(compressed);
            }
        }
    }

    if candidates.is_empty() {
        return Ok(None);
    }

    // Try largest (< target_len) first to minimize 0-byte Raw Block padding.
    candidates.sort_by(|a, b| b.len().cmp(&a.len()));

    for base in candidates {
        if let Some(padded) = pad_zstd_frame_to_size(&base, uncompressed_cbor.len() as u64, target_len) {
            if verify_zstd_round_trip(&padded, uncompressed_cbor) {
                return Ok(Some(padded));
            }
        }
    }

    Ok(None)
}

fn pad_zstd_frame_to_size(frame: &[u8], uncompressed_size: u64, target_len: usize) -> Option<Vec<u8>> {
    // Zstandard magic: 0xFD2FB528 little-endian = 28 B5 2F FD
    if frame.len() < 6 || frame[0..4] != [0x28, 0xB5, 0x2F, 0xFD] {
        return None;
    }

    let fhd = frame[4];
    if (fhd & 0x18) != 0 {
        return None;
    }
    let fcs_flag = (fhd >> 6) & 0x03;
    let ss_flag = (fhd >> 5) & 0x01;
    let checksum_bit = fhd & 0x04;
    let did_flag = fhd & 0x03;

    let mut pos = 5usize;
    if ss_flag == 0 {
        if pos >= frame.len() {
            return None;
        }
        pos += 1; // skip Window_Descriptor
    }
    let did_len = [0usize, 1, 2, 4][did_flag as usize];
    if pos + did_len > frame.len() {
        return None;
    }
    let did_bytes = &frame[pos..pos + did_len];
    pos += did_len;

    let mut fcs_len = [0usize, 2, 4, 8][fcs_flag as usize];
    if fcs_flag == 0 && ss_flag == 1 {
        fcs_len = 1;
    }
    if pos + fcs_len > frame.len() {
        return None;
    }
    pos += fcs_len;

    let rest = &frame[pos..];

    struct HeaderVariant {
        ss: u8,
        fcs_flag: u8,
        fcs_len: usize,
        win_len: usize,
    }
    let mut variants = Vec::with_capacity(8);
    if uncompressed_size <= 255 {
        variants.push(HeaderVariant { ss: 1, fcs_flag: 0, fcs_len: 1, win_len: 0 });
    }
    variants.push(HeaderVariant { ss: 0, fcs_flag: 0, fcs_len: 0, win_len: 1 });
    if (256..=65791).contains(&uncompressed_size) {
        variants.push(HeaderVariant { ss: 1, fcs_flag: 1, fcs_len: 2, win_len: 0 });
        variants.push(HeaderVariant { ss: 0, fcs_flag: 1, fcs_len: 2, win_len: 1 });
    }
    if uncompressed_size <= u32::MAX as u64 {
        variants.push(HeaderVariant { ss: 1, fcs_flag: 2, fcs_len: 4, win_len: 0 });
        variants.push(HeaderVariant { ss: 0, fcs_flag: 2, fcs_len: 4, win_len: 1 });
    }
    variants.push(HeaderVariant { ss: 1, fcs_flag: 3, fcs_len: 8, win_len: 0 });
    variants.push(HeaderVariant { ss: 0, fcs_flag: 3, fcs_len: 8, win_len: 1 });

    let wlog = if uncompressed_size == 0 {
        10u32
    } else {
        (64 - uncompressed_size.leading_zeros()).max(10)
    };
    let exp = (wlog - 10).min(20) as u8;
    let window_desc = exp << 3;

    for v in variants {
        let new_header_total = 4 + 1 + v.win_len + did_len + v.fcs_len;
        let new_len = new_header_total + rest.len();
        if new_len > target_len {
            continue;
        }
        let delta = target_len - new_len;
        if delta % 3 != 0 {
            continue;
        }

        let mut out = Vec::with_capacity(target_len);
        out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
        let new_fhd = (v.fcs_flag << 6) | (v.ss << 5) | checksum_bit | did_flag;
        out.push(new_fhd);
        if v.win_len == 1 {
            out.push(window_desc);
        }
        out.extend_from_slice(did_bytes);

        match v.fcs_len {
            1 => out.push(uncompressed_size as u8),
            2 => out.extend_from_slice(&((uncompressed_size - 256) as u16).to_le_bytes()),
            4 => out.extend_from_slice(&(uncompressed_size as u32).to_le_bytes()),
            8 => out.extend_from_slice(&uncompressed_size.to_le_bytes()),
            _ => {}
        }

        for _ in 0..(delta / 3) {
            out.extend_from_slice(&[0x00, 0x00, 0x00]);
        }
        out.extend_from_slice(rest);

        if out.len() == target_len {
            return Some(out);
        }
    }

    None
}

pub fn compress_and_encrypt_index(
    uncompressed_cbor: &[u8],
    header: &MainHeader,
    read_key: Option<[u8; 32]>,
) -> Result<Vec<u8>> {
    let payload = match header.file_index_compression {
        0 => uncompressed_cbor.to_vec(),
        1 => zstd::encode_all(uncompressed_cbor, 3)?,
        other => bail!("Unsupported file index compression mode: {}", other),
    };
    if header.encryption_mode > 0 {
        let key = read_key.ok_or_else(|| anyhow::anyhow!("Encryption key required"))?;
        helpers::encrypt_aes_gcm(&payload, &key)
    } else {
        Ok(payload)
    }
}

/// Persists an updated File Index without touching data blocks whenever possible.
/// Returns `Ok(true)` if updated in-place / split index-only, `Ok(false)` if streaming fallback was used.
pub fn update_archive_index(
    archive_path: &Path,
    mut header: MainHeader,
    file_index: &[FileEntry],
    read_key: Option<[u8; 32]>,
) -> Result<bool> {
    let uncompressed_cbor = serde_cbor::to_vec(&file_index)?;
    header.edit_version += 1;
    header.modification_timestamp = helpers::get_net_ticks_now();

    if is_split_archive(&header) {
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

        write_split_index_atomic(
            archive_path,
            &header_bytes,
            &index_block_bytes,
            &metadata_fec_bytes,
            &footer_bytes,
        )?;
        return Ok(true);
    }

    // Non-split archive: attempt in-place update preserving file_index_length.
    let old_index_offset = header.file_index_offset;
    let old_index_length = header.file_index_length;
    let enc_overhead = if header.encryption_mode > 0 {
        constants::AES_NONCE_SIZE + constants::AES_TAG_SIZE
    } else {
        0
    };
    let target_plain_len = (old_index_length as usize).saturating_sub(enc_overhead);

    let exact_payload = if old_index_length as usize > enc_overhead && target_plain_len > 0 {
        if header.file_index_compression == 1 {
            encode_index_exact_size(&uncompressed_cbor, target_plain_len)?
        } else if header.file_index_compression == 0 && uncompressed_cbor.len() == target_plain_len {
            Some(uncompressed_cbor.clone())
        } else {
            None
        }
    } else {
        None
    };

    if let Some(payload) = exact_payload {
        let index_block_bytes = if header.encryption_mode > 0 {
            let key = read_key.ok_or_else(|| anyhow::anyhow!("Encryption key required"))?;
            helpers::encrypt_aes_gcm(&payload, &key)?
        } else {
            payload
        };
        if index_block_bytes.len() as u64 == old_index_length {
            let metadata_fec_bytes = build_metadata_fec(&header, &uncompressed_cbor)?;
            let metadata_fec_offset = header.fec_data_offset + header.fec_data_length;
            let (_footer, footer_bytes) =
                build_footer(&header, metadata_fec_offset, metadata_fec_bytes.len() as u64)?;
            let header_bytes = finalize_header(&mut header)?;

            let mut f = OpenOptions::new().read(true).write(true).open(archive_path)?;
            write_all_at(&mut f, old_index_offset, &index_block_bytes)?;
            if !metadata_fec_bytes.is_empty() {
                write_all_at(&mut f, metadata_fec_offset, &metadata_fec_bytes)?;
            }
            let footer_off = metadata_fec_offset + metadata_fec_bytes.len() as u64;
            write_all_at(&mut f, footer_off, &footer_bytes)?;
            f.set_len(footer_off + constants::FOOTER_SIZE)?;
            // Write finalized Header last after index, metadata FEC, and footer are in place.
            write_all_at(&mut f, 0, &header_bytes)?;
            f.sync_all()?;
            return Ok(true);
        }
    }

    // Fallback: index grew beyond old slot; stream-copy File Data Block + Data FEC verbatim.
    let index_block_bytes = compress_and_encrypt_index(&uncompressed_cbor, &header, read_key)?;

    let old_data_start = old_index_offset + old_index_length;
    let old_data_and_fec_end = header.fec_data_offset + header.fec_data_length;
    if old_data_and_fec_end < old_data_start {
        bail!("Invalid archive offsets: data block length is negative.");
    }
    let old_data_and_fec_len = old_data_and_fec_end - old_data_start;

    let new_index_len = index_block_bytes.len() as u64;
    let new_fec_data_offset = header.fec_data_offset + new_index_len - old_index_length;
    header.file_index_offset = constants::HEADER_SIZE;
    header.file_index_length = new_index_len;
    header.fec_data_offset = new_fec_data_offset;

    let metadata_fec_bytes = build_metadata_fec(&header, &uncompressed_cbor)?;
    let metadata_fec_offset = header.fec_data_offset + header.fec_data_length;
    let (_footer, footer_bytes) =
        build_footer(&header, metadata_fec_offset, metadata_fec_bytes.len() as u64)?;
    let header_bytes = finalize_header(&mut header)?;

    let dir = archive_path.parent().unwrap_or_else(|| Path::new("."));
    let (mut tmp_guard, mut tmp_file) = create_temp_file_in_dir(dir, ".g3fc-update")?;
    let mut src_file = File::open(archive_path)?;

    tmp_file.write_all(&header_bytes)?;
    tmp_file.write_all(&index_block_bytes)?;
    if old_data_and_fec_len > 0 {
        src_file.seek(SeekFrom::Start(old_data_start))?;
        let mut buf = vec![0u8; constants::STREAM_COPY_BUF_SIZE];
        let mut remaining = old_data_and_fec_len;
        while remaining > 0 {
            let chunk = (remaining as usize).min(buf.len());
            src_file.read_exact(&mut buf[..chunk])?;
            tmp_file.write_all(&buf[..chunk])?;
            remaining -= chunk as u64;
        }
    }
    if !metadata_fec_bytes.is_empty() {
        tmp_file.write_all(&metadata_fec_bytes)?;
    }
    tmp_file.write_all(&footer_bytes)?;
    tmp_file.sync_all()?;

    // Close both handles before renaming (required on Windows).
    drop(src_file);
    drop(tmp_file);
    fs::rename(tmp_guard.path(), archive_path)?;
    tmp_guard.disarm();

    Ok(false)
}

pub fn write_split_index_atomic(
    archive_path: &Path,
    header_bytes: &[u8],
    index_block_bytes: &[u8],
    metadata_fec_bytes: &[u8],
    footer_bytes: &[u8],
) -> Result<()> {
    let dir = archive_path.parent().unwrap_or_else(|| Path::new("."));
    let (mut tmp_guard, mut tmp_file) = create_temp_file_in_dir(dir, ".g3fc-split-idx")?;

    tmp_file.write_all(header_bytes)?;
    tmp_file.write_all(index_block_bytes)?;
    if !metadata_fec_bytes.is_empty() {
        tmp_file.write_all(metadata_fec_bytes)?;
    }
    tmp_file.write_all(footer_bytes)?;
    tmp_file.sync_all()?;
    drop(tmp_file);

    fs::rename(tmp_guard.path(), archive_path)?;
    tmp_guard.disarm();
    Ok(())
}
