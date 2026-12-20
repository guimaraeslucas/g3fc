//! Core archive creation, opening, querying, streaming file reads, and confined extraction.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions as StdOpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions as CapOpenOptions};
use chrono::Utc;
use regex::RegexBuilder;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::archive_verify::{repair_corrupted_index_only, try_auto_repair_metadata};
use crate::compress::{check_compression_ratio, compress_zstd, decompress_zstd_bounded};
use crate::crypto::{
    SALT_SIZE, derive_master_key, derive_subkeys, make_chunk_aad, make_chunk_nonce, open_aead,
    random_bytes, seal_aead, validate_kdf_params,
};
use crate::error::{G3fcError, Result};
use crate::fec::{
    choose_metadata_shard_size, encode_fec_bytes, encode_fec_stream, encode_split_data_fec,
    read_exact_at, write_all_at,
};
use crate::format::{
    AUTH_TAG_SIZE, CHUNK_HEADER_SIZE, ChunkHeader, FLAG_SPLIT_ARCHIVE, FOOTER_SIZE, Footer,
    MAIN_HEADER_SIZE, MAIN_MAGIC, MainHeader, NONCE_SIZE, decode_fixed_string, encode_fixed_string,
    split_volume_path, ticks_to_datetime, time_to_ticks,
};
use crate::index::{ChunkDescriptor, FileEntry, decode_file_index, encode_file_index};
use crate::options::{
    ArchiveInfo, ArchiveSummary, CREATING_SYSTEM, CompressionAlgorithm, CreateOptions,
    DEFAULT_CHUNK_SIZE, DEFAULT_FEC_DATA_SHARDS, DEFAULT_FEC_PARITY_SHARDS, DEFAULT_FEC_SHARD_SIZE,
    EncryptionAlgorithm, EntryInfo, EntryStatus, ExtractOptions, ExtractReport,
    FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR, FecScheme, FindOptions, KdfAlgorithm, Limits,
    MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, OpenOptions, ProgressEvent, RECOMMENDED_KDF_ITERATIONS,
    RECOMMENDED_KDF_MEMORY_KIB, RECOMMENDED_KDF_PARALLELISM, SOFTWARE_VERSION, TYPE_DIRECTORY,
    TYPE_FILE, TYPE_SYMLINK,
};
use crate::path::{
    InputItem, collect_input_items, normalize_archive_query, ticks_to_system_time,
    validate_archive_path, validate_symlink_target,
};

/// Open G3FC v2.0 container handle for reading, querying, editing, verifying, and repairing.
pub struct Archive {
    pub(crate) path: PathBuf,
    pub(crate) header: MainHeader,
    pub(crate) header_raw: Vec<u8>,
    pub(crate) footer: Footer,
    pub(crate) entries: Vec<FileEntry>,
    pub(crate) master_key: Zeroizing<Vec<u8>>,
    pub(crate) index_key: Zeroizing<Vec<u8>>,
    pub(crate) data_key: Zeroizing<Vec<u8>>,
    pub(crate) limits: Limits,
}

/// Builds a new G3FC v2.0 archive at `archive_path` from the specified files and directories.
pub fn create(
    archive_path: impl AsRef<Path>,
    inputs: &[PathBuf],
    opts: CreateOptions,
) -> Result<ArchiveSummary> {
    create_with_progress(archive_path, inputs, opts, |_| {})
}

/// Builds a new G3FC v2.0 archive at `archive_path` while reporting progress to `on_progress`.
pub fn create_with_progress<F: FnMut(ProgressEvent)>(
    archive_path: impl AsRef<Path>,
    inputs: &[PathBuf],
    opts: CreateOptions,
    on_progress: F,
) -> Result<ArchiveSummary> {
    let (summary, _archive) = create_internal(
        archive_path.as_ref(),
        inputs,
        opts,
        Limits::default(),
        false,
        on_progress,
    )?;
    Ok(summary)
}

/// Builds a new G3FC v2.0 archive and returns an already-opened [`Archive`] handle without
/// repeating Argon2id key derivation.
pub fn create_and_open_with_progress<F: FnMut(ProgressEvent)>(
    archive_path: impl AsRef<Path>,
    inputs: &[PathBuf],
    opts: CreateOptions,
    open_limits: Limits,
    on_progress: F,
) -> Result<(ArchiveSummary, Archive)> {
    let (summary, archive) = create_internal(
        archive_path.as_ref(),
        inputs,
        opts,
        open_limits,
        true,
        on_progress,
    )?;
    Ok((summary, archive.expect("archive requested")))
}

fn create_internal<F: FnMut(ProgressEvent)>(
    archive_path: &Path,
    inputs: &[PathBuf],
    mut opts: CreateOptions,
    open_limits: Limits,
    return_archive: bool,
    mut on_progress: F,
) -> Result<(ArchiveSummary, Option<Archive>)> {
    if archive_path.as_os_str().is_empty() {
        return Err(G3fcError::InvalidArgument(
            "archive path is required".into(),
        ));
    }
    if opts.chunk_size == 0 {
        opts.chunk_size = DEFAULT_CHUNK_SIZE;
    }
    if opts.chunk_size < MIN_CHUNK_SIZE || opts.chunk_size > MAX_CHUNK_SIZE {
        return Err(G3fcError::InvalidChunkSize(opts.chunk_size));
    }
    if opts.compression_level <= 0 {
        opts.compression_level = 6;
    }
    if !opts.password.is_empty() && opts.encryption == EncryptionAlgorithm::None {
        opts.encryption = EncryptionAlgorithm::Aes256Gcm;
    }
    if opts.encryption != EncryptionAlgorithm::None && opts.password.is_empty() {
        return Err(G3fcError::PasswordRequired);
    }

    on_progress(ProgressEvent {
        stage: "Collecting input files".to_owned(),
        current_path: String::new(),
        completed_items: 0,
        total_items: 0,
        bytes_done: 0,
        total_bytes: 0,
    });
    let items = collect_input_items(inputs, opts.preserve_base_dir, opts.follow_symlinks, "")?;

    let now_ticks = time_to_ticks(Utc::now());
    let mut header = MainHeader {
        magic_number: MAIN_MAGIC,
        format_version_major: FORMAT_VERSION_MAJOR,
        format_version_minor: FORMAT_VERSION_MINOR,
        container_uuid: *Uuid::new_v4().as_bytes(),
        creation_timestamp: now_ticks,
        modification_timestamp: now_ticks,
        edit_version: 1,
        creating_system: [0u8; 32],
        software_version: [0u8; 32],
        chunk_size: opts.chunk_size,
        compression_algo: opts.compression,
        encryption_algo: opts.encryption,
        kdf_algo: KdfAlgorithm::None,
        fec_scheme: opts.fec_scheme,
        kdf_salt: [0u8; 32],
        kdf_memory_kib: 0,
        kdf_iterations: 0,
        kdf_parallelism: 0,
        fec_data_shards: 0,
        fec_parity_shards: 0,
        flags: if opts.split_size > 0 {
            FLAG_SPLIT_ARCHIVE
        } else {
            0
        },
        data_fec_offset: 0,
        data_fec_length: 0,
        header_hash: [0u8; 32],
        reserved: [0u8; 44],
    };
    encode_fixed_string(&mut header.creating_system, CREATING_SYSTEM);
    encode_fixed_string(&mut header.software_version, SOFTWARE_VERSION);

    let mut master_key = Zeroizing::new(Vec::new());
    let mut index_key = Zeroizing::new(Vec::new());
    let mut data_key = Zeroizing::new(Vec::new());
    if header.encryption_algo != EncryptionAlgorithm::None {
        header.kdf_algo = KdfAlgorithm::Argon2id;
        if opts.kdf_memory_kib == 0 {
            opts.kdf_memory_kib = RECOMMENDED_KDF_MEMORY_KIB;
        }
        if opts.kdf_iterations == 0 {
            opts.kdf_iterations = RECOMMENDED_KDF_ITERATIONS;
        }
        if opts.kdf_parallelism == 0 {
            opts.kdf_parallelism = RECOMMENDED_KDF_PARALLELISM;
        }
        validate_kdf_params(
            opts.kdf_memory_kib,
            opts.kdf_iterations,
            opts.kdf_parallelism,
            opts.allow_insecure_kdf,
            Limits::default(),
        )?;
        let salt = random_bytes(SALT_SIZE)?;
        header.kdf_salt.copy_from_slice(&salt);
        header.kdf_memory_kib = opts.kdf_memory_kib;
        header.kdf_iterations = opts.kdf_iterations;
        header.kdf_parallelism = opts.kdf_parallelism;

        on_progress(ProgressEvent {
            stage: "Deriving encryption key (Argon2id)".to_owned(),
            current_path: archive_path.display().to_string(),
            completed_items: 0,
            total_items: 0,
            bytes_done: 0,
            total_bytes: 0,
        });
        let mk = derive_master_key(
            &opts.password,
            &header.kdf_salt,
            header.kdf_memory_kib,
            header.kdf_iterations,
            header.kdf_parallelism,
        )?;
        let (ik, dk) = derive_subkeys(&mk, &header.container_uuid, header.edit_version)?;
        master_key = mk;
        index_key = ik;
        data_key = dk;
    }

    if header.fec_scheme == FecScheme::RsCauchy {
        if opts.fec_data_shards == 0 {
            opts.fec_data_shards = DEFAULT_FEC_DATA_SHARDS;
        }
        if opts.fec_parity_shards == 0 {
            opts.fec_parity_shards = DEFAULT_FEC_PARITY_SHARDS;
        }
        if opts.fec_data_shards < 1
            || opts.fec_parity_shards < 1
            || usize::from(opts.fec_data_shards) + usize::from(opts.fec_parity_shards) > 255
        {
            return Err(G3fcError::InvalidArgument(format!(
                "invalid FEC shards k={} m={}",
                opts.fec_data_shards, opts.fec_parity_shards
            )));
        }
        header.fec_data_shards = opts.fec_data_shards;
        header.fec_parity_shards = opts.fec_parity_shards;
        if opts.fec_shard_size == 0 {
            opts.fec_shard_size = DEFAULT_FEC_SHARD_SIZE;
        }
    }

    if let Some(parent) = archive_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut main_file = StdOpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(archive_path)?;

    let res = (|| -> Result<(ArchiveSummary, Option<Archive>)> {
        main_file.write_all(&[0u8; MAIN_HEADER_SIZE])?;

        let mut cw = ChunkStreamWriter::new(
            archive_path,
            Some(&mut main_file),
            opts.split_size,
            0,
            MAIN_HEADER_SIZE as u64,
            0,
        )?;
        let mut summary = ArchiveSummary {
            archive_path: archive_path.display().to_string(),
            edit_version: header.edit_version,
            files_added: 0,
            dirs_added: 0,
            symlinks_added: 0,
            chunks_written: 0,
            bytes_original: 0,
            bytes_stored: 0,
            volumes_created: 0,
        };

        let entries = write_input_items(
            &items,
            &mut cw,
            &header,
            &data_key,
            opts.compression_level,
            &mut summary,
            &mut on_progress,
        )?;
        let vol_lengths = cw.vol_lengths.clone();
        let next_seq_id = cw.next_seq_id;
        let non_split_end = cw.main_offset;
        cw.close_volumes()?;

        let mut main_cursor = MAIN_HEADER_SIZE as u64;
        if !header.is_split() {
            main_cursor = non_split_end;
            if header.fec_scheme == FecScheme::RsCauchy {
                on_progress(ProgressEvent {
                    stage: "Computing Reed-Solomon FEC".to_owned(),
                    current_path: archive_path.display().to_string(),
                    completed_items: 0,
                    total_items: 0,
                    bytes_done: 0,
                    total_bytes: 0,
                });
                let data_len = main_cursor - MAIN_HEADER_SIZE as u64;
                let data_fec_offset = main_cursor;
                main_file.seek(SeekFrom::Start(data_fec_offset))?;
                let mut reader =
                    FileRegionReader::new(&main_file, MAIN_HEADER_SIZE as u64, data_len);
                let mut fec_buf = Vec::new();
                let fec_len = encode_fec_stream(
                    &mut fec_buf,
                    &mut reader,
                    data_len,
                    header.fec_data_shards,
                    header.fec_parity_shards,
                    opts.fec_shard_size,
                )?;
                main_file.write_all(&fec_buf)?;
                header.data_fec_offset = data_fec_offset;
                header.data_fec_length = fec_len;
                main_cursor += fec_len;
            }
        } else {
            summary.volumes_created = vol_lengths.len();
            if header.fec_scheme == FecScheme::RsCauchy {
                on_progress(ProgressEvent {
                    stage: "Computing Reed-Solomon FEC".to_owned(),
                    current_path: archive_path.display().to_string(),
                    completed_items: 0,
                    total_items: 0,
                    bytes_done: 0,
                    total_bytes: 0,
                });
                encode_split_data_fec(
                    archive_path,
                    &vol_lengths,
                    header.fec_data_shards,
                    header.fec_parity_shards,
                    opts.fec_shard_size,
                )?;
            }
        }

        on_progress(ProgressEvent {
            stage: "Writing file index & footer".to_owned(),
            current_path: archive_path.display().to_string(),
            completed_items: 0,
            total_items: 0,
            bytes_done: 0,
            total_bytes: 0,
        });
        let header_raw = header.marshal_binary()?;
        let index_bytes = encode_file_index(
            &entries,
            &header,
            &header_raw,
            &index_key,
            opts.compression_level,
        )?;

        main_file.seek(SeekFrom::Start(main_cursor))?;
        let file_index_offset = main_cursor;
        main_file.write_all(&index_bytes)?;
        main_cursor += index_bytes.len() as u64;

        let mut meta_fec_offset = 0u64;
        let mut meta_fec_length = 0u64;
        if header.fec_scheme == FecScheme::RsCauchy {
            let mut protected_meta = Vec::with_capacity(MAIN_HEADER_SIZE + index_bytes.len());
            protected_meta.extend_from_slice(&header_raw);
            protected_meta.extend_from_slice(&index_bytes);
            let meta_shard_size = choose_metadata_shard_size(
                protected_meta.len() as u64,
                header.fec_data_shards,
                opts.fec_shard_size,
            );
            let meta_fec_bytes = encode_fec_bytes(
                &protected_meta,
                header.fec_data_shards,
                header.fec_parity_shards,
                meta_shard_size,
            )?;
            meta_fec_offset = main_cursor;
            meta_fec_length = meta_fec_bytes.len() as u64;
            main_file.write_all(&meta_fec_bytes)?;
        }

        let mut footer = Footer {
            file_index_offset,
            file_index_length: index_bytes.len() as u64,
            metadata_fec_offset: meta_fec_offset,
            metadata_fec_length: meta_fec_length,
            total_data_chunks: next_seq_id,
            edit_version: header.edit_version,
            footer_hash: [0u8; 32],
            footer_magic: [0u8; 4],
        };
        main_file.write_all(&footer.marshal_binary())?;
        write_all_at(&main_file, &header_raw, 0)?;
        main_file.sync_all()?;
        let opened = if return_archive {
            Some(Archive {
                path: archive_path.to_path_buf(),
                header,
                header_raw: header_raw.to_vec(),
                footer,
                entries,
                master_key,
                index_key,
                data_key,
                limits: open_limits.with_defaults(),
            })
        } else {
            None
        };
        Ok((summary, opened))
    })();

    if res.is_err() {
        drop(main_file);
        let _ = fs::remove_file(archive_path);
    }
    res
}

impl Archive {
    /// Opens an existing G3FC v2.0 archive, verifies its Main Header and Footer, derives keys,
    /// and decodes the CBOR File Index.
    pub fn open(archive_path: impl AsRef<Path>, opts: OpenOptions) -> Result<Self> {
        Self::open_with_progress(archive_path, opts, |_| {})
    }

    /// Opens an existing G3FC v2.0 archive while emitting progress notifications to `on_progress`.
    pub fn open_with_progress<F: FnMut(ProgressEvent)>(
        archive_path: impl AsRef<Path>,
        opts: OpenOptions,
        mut on_progress: F,
    ) -> Result<Self> {
        let archive_path = archive_path.as_ref().to_path_buf();
        let path_label = archive_path.display().to_string();
        let limits = opts.limits.with_defaults();

        on_progress(ProgressEvent {
            stage: "Reading header & footer".to_owned(),
            current_path: path_label.clone(),
            completed_items: 0,
            total_items: 0,
            bytes_done: 0,
            total_bytes: 0,
        });

        let file = File::open(&archive_path)?;
        let file_size = file.metadata()?.len();
        if file_size < (MAIN_HEADER_SIZE + FOOTER_SIZE) as u64 {
            return Err(G3fcError::HeaderCorrupted(format!(
                "file too small ({file_size} bytes)"
            )));
        }

        let mut header_raw = vec![0u8; MAIN_HEADER_SIZE];
        read_exact_at(&file, &mut header_raw, 0)?;
        let mut footer_raw = [0u8; FOOTER_SIZE];
        read_exact_at(&file, &mut footer_raw, file_size - FOOTER_SIZE as u64)?;

        let mut hdr_res = MainHeader::parse(&header_raw);
        let mut footer = Footer::parse(&footer_raw)?;

        if let Err(ref _e) = hdr_res
            && opts.auto_repair_metadata
            && footer.metadata_fec_length > 0
            && let Ok((repaired_hdr, repaired_raw)) =
                try_auto_repair_metadata(&file, file_size, &header_raw, &footer)
        {
            header_raw = repaired_raw;
            hdr_res = Ok(repaired_hdr);
        }

        let header = hdr_res?;
        if header.edit_version != footer.edit_version {
            return Err(G3fcError::FooterCorrupted(format!(
                "header edit_version {} != footer edit_version {}",
                header.edit_version, footer.edit_version
            )));
        }
        if footer.file_index_offset < MAIN_HEADER_SIZE as u64
            || footer.file_index_offset + footer.file_index_length > file_size - FOOTER_SIZE as u64
        {
            return Err(G3fcError::FooterCorrupted(
                "file index bounds out of range".into(),
            ));
        }
        if header.compression_algo == CompressionAlgorithm::None
            && limits.max_index_size > 0
            && footer.file_index_length > limits.max_index_size
        {
            return Err(G3fcError::ZipBomb(format!(
                "index length {} exceeds limit {}",
                footer.file_index_length, limits.max_index_size
            )));
        }
        if limits.max_index_size > 0
            && footer.file_index_length > limits.max_index_size + (64 << 20)
        {
            return Err(G3fcError::ZipBomb(format!(
                "raw index length {} exceeds limit",
                footer.file_index_length
            )));
        }

        let mut master_key = Zeroizing::new(Vec::new());
        let mut index_key = Zeroizing::new(Vec::new());
        let mut data_key = Zeroizing::new(Vec::new());

        if header.encryption_algo != EncryptionAlgorithm::None {
            if opts.password.is_empty() {
                return Err(G3fcError::PasswordRequired);
            }
            if header.kdf_algo != KdfAlgorithm::Argon2id {
                return Err(G3fcError::UnsupportedVersion(format!(
                    "KDF algorithm {:?}",
                    header.kdf_algo
                )));
            }
            validate_kdf_params(
                header.kdf_memory_kib,
                header.kdf_iterations,
                header.kdf_parallelism,
                opts.allow_insecure_kdf,
                limits,
            )?;
            on_progress(ProgressEvent {
                stage: "Deriving encryption key (Argon2id)".to_owned(),
                current_path: path_label.clone(),
                completed_items: 0,
                total_items: 0,
                bytes_done: 0,
                total_bytes: 0,
            });
            master_key = derive_master_key(
                &opts.password,
                &header.kdf_salt,
                header.kdf_memory_kib,
                header.kdf_iterations,
                header.kdf_parallelism,
            )?;
            let (ik, dk) =
                derive_subkeys(&master_key, &header.container_uuid, header.edit_version)?;
            index_key = ik;
            data_key = dk;
        }

        let index_stage = if header.encryption_algo != EncryptionAlgorithm::None {
            "Decrypting & loading file index"
        } else {
            "Loading file index"
        };
        on_progress(ProgressEvent {
            stage: index_stage.to_owned(),
            current_path: path_label,
            completed_items: 0,
            total_items: 0,
            bytes_done: 0,
            total_bytes: footer.file_index_length,
        });
        let mut index_bytes = vec![0u8; footer.file_index_length as usize];
        read_exact_at(&file, &mut index_bytes, footer.file_index_offset)?;

        let entries =
            match decode_file_index(&index_bytes, &header, &header_raw, &index_key, limits) {
                Ok(e) => e,
                Err(err) => {
                    if opts.auto_repair_metadata
                        && header.fec_scheme == FecScheme::RsCauchy
                        && footer.metadata_fec_length > 0
                    {
                        let (_, repaired_entries) = repair_corrupted_index_only(
                            &file,
                            &header,
                            &header_raw,
                            &footer,
                            &index_bytes,
                            &index_key,
                            limits,
                        )?;
                        repaired_entries
                    } else {
                        return Err(err);
                    }
                }
            };

        // Ensure footer is mutable-clean if anything needs edit_version later.
        let _ = &mut footer;

        Ok(Self {
            path: archive_path,
            header,
            header_raw,
            footer,
            entries,
            master_key,
            index_key,
            data_key,
            limits,
        })
    }

    /// Returns the filesystem path of the main `.g3fc` container file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns a reference to the parsed `MainHeader`.
    pub fn header(&self) -> &MainHeader {
        &self.header
    }

    /// Returns a reference to the parsed `Footer`.
    pub fn footer(&self) -> &Footer {
        &self.footer
    }

    /// Returns a slice of all `FileEntry` records in the File Index.
    pub fn entries(&self) -> &[FileEntry] {
        &self.entries
    }

    /// Lists entries matching `opts`.
    pub fn list(&self, opts: &FindOptions) -> Result<Vec<FileEntry>> {
        self.find(opts)
    }

    /// Searches archive entries by substring or regular expression.
    pub fn find(&self, opts: &FindOptions) -> Result<Vec<FileEntry>> {
        let re = if opts.regex && !opts.pattern.is_empty() {
            Some(
                RegexBuilder::new(&opts.pattern)
                    .case_insensitive(opts.case_insensitive)
                    .build()
                    .map_err(|e| G3fcError::InvalidArgument(format!("invalid regex: {e}")))?,
            )
        } else {
            None
        };

        let norm_pat = normalize_archive_query(&opts.pattern);
        let pat_lower = if opts.case_insensitive {
            norm_pat.to_lowercase()
        } else {
            norm_pat.clone()
        };

        let mut matched = Vec::new();
        for e in &self.entries {
            if e.status == EntryStatus::Deleted && !opts.include_deleted {
                continue;
            }
            if e.status == EntryStatus::Hidden && !opts.include_hidden {
                continue;
            }
            if !opts.pattern.is_empty() {
                if let Some(ref rx) = re {
                    if !rx.is_match(&e.path) {
                        continue;
                    }
                } else if opts.case_insensitive {
                    if !e.path.to_lowercase().contains(&pat_lower) {
                        continue;
                    }
                } else if !e.path.contains(&pat_lower) {
                    continue;
                }
            }
            matched.push(e.clone());
        }
        Ok(matched)
    }

    /// Builds a structured `ArchiveInfo` snapshot suitable for JSON export or display.
    pub fn info(&self) -> ArchiveInfo {
        let container_uuid = Uuid::from_bytes(self.header.container_uuid).to_string();
        let mut active_entry_count = 0usize;
        let mut deleted_entry_count = 0usize;
        let mut total_uncompressed_size = 0u64;
        let mut entry_infos = Vec::with_capacity(self.entries.len());

        for e in &self.entries {
            if e.status == EntryStatus::Deleted {
                deleted_entry_count += 1;
            } else {
                active_entry_count += 1;
            }
            if e.entry_type == TYPE_FILE && e.status != EntryStatus::Deleted {
                total_uncompressed_size =
                    total_uncompressed_size.saturating_add(e.uncompressed_size);
            }
            entry_infos.push(EntryInfo {
                path: e.path.clone(),
                entry_type: e.entry_type.clone(),
                uuid: Uuid::from_bytes(e.uuid).to_string(),
                creation_time: ticks_to_datetime(e.creation_time),
                modification_time: ticks_to_datetime(e.modification_time),
                permissions: format!("{:04o}", e.permissions),
                uid: e.uid,
                gid: e.gid,
                symlink_target: e.symlink_target.clone(),
                status: e.status.to_string(),
                uncompressed_size: e.uncompressed_size,
                stored_size: e.stored_bytes(),
                chunk_count: e.chunks.len(),
                blake3_hash: if e.entry_type == TYPE_FILE {
                    Some(hex_encode(&e.blake3_hash))
                } else {
                    None
                },
            });
        }

        let has_kdf = self.header.kdf_algo == KdfAlgorithm::Argon2id;
        let has_fec = self.header.fec_scheme == FecScheme::RsCauchy;

        ArchiveInfo {
            container_uuid,
            format_version: format!(
                "{}.{}",
                self.header.format_version_major, self.header.format_version_minor
            ),
            creating_system: decode_fixed_string(&self.header.creating_system),
            software_version: decode_fixed_string(&self.header.software_version),
            creation_time: ticks_to_datetime(self.header.creation_timestamp),
            modification_time: ticks_to_datetime(self.header.modification_timestamp),
            edit_version: self.header.edit_version,
            chunk_size: self.header.chunk_size,
            compression: self.header.compression_algo.to_string(),
            encryption: self.header.encryption_algo.to_string(),
            kdf: self.header.kdf_algo.to_string(),
            kdf_memory_kib: has_kdf.then_some(self.header.kdf_memory_kib),
            kdf_iterations: has_kdf.then_some(self.header.kdf_iterations),
            kdf_parallelism: has_kdf.then_some(self.header.kdf_parallelism),
            fec_scheme: self.header.fec_scheme.to_string(),
            fec_data_shards: has_fec.then_some(self.header.fec_data_shards),
            fec_parity_shards: has_fec.then_some(self.header.fec_parity_shards),
            split_archive: self.header.is_split(),
            total_data_chunks: self.footer.total_data_chunks,
            file_index_offset: self.footer.file_index_offset,
            file_index_length: self.footer.file_index_length,
            data_fec_offset: (self.header.data_fec_offset > 0)
                .then_some(self.header.data_fec_offset),
            data_fec_length: (self.header.data_fec_length > 0)
                .then_some(self.header.data_fec_length),
            metadata_fec_offset: (self.footer.metadata_fec_offset > 0)
                .then_some(self.footer.metadata_fec_offset),
            metadata_fec_length: (self.footer.metadata_fec_length > 0)
                .then_some(self.footer.metadata_fec_length),
            entry_count: self.entries.len(),
            active_entry_count,
            deleted_entry_count,
            total_uncompressed_size,
            entries: entry_infos,
        }
    }

    /// Writes `ArchiveInfo` formatted as indented JSON to `writer`.
    pub fn write_info_json(&self, writer: impl Write) -> Result<()> {
        let info = self.info();
        serde_json::to_writer_pretty(writer, &info)?;
        Ok(())
    }

    /// Reads, decrypts, decompresses, and BLAKE3-verifies one active regular file into memory.
    pub fn read_file(&self, archive_path: &str, limits: Limits) -> Result<Vec<u8>> {
        self.read_file_with_progress(archive_path, limits, |_| {})
    }

    /// Reads one active regular file into memory while reporting progress to `on_progress`.
    pub fn read_file_with_progress<F: FnMut(ProgressEvent)>(
        &self,
        archive_path: &str,
        limits: Limits,
        mut on_progress: F,
    ) -> Result<Vec<u8>> {
        let eff_limits = self.limits.merge(limits);
        let target = normalize_archive_query(archive_path);
        let entry = self
            .entries
            .iter()
            .find(|e| e.status != EntryStatus::Deleted && e.path == target)
            .ok_or_else(|| G3fcError::EntryNotFound(archive_path.to_owned()))?;

        if entry.entry_type != TYPE_FILE {
            return Err(G3fcError::NotAFile(format!(
                "{archive_path} ({})",
                entry.entry_type
            )));
        }
        if eff_limits.max_file_size > 0 && entry.uncompressed_size > eff_limits.max_file_size {
            return Err(G3fcError::ZipBomb(format!(
                "file {:?} size {} exceeds limit {}",
                entry.path, entry.uncompressed_size, eff_limits.max_file_size
            )));
        }

        let stage = if self.header.encryption_algo != EncryptionAlgorithm::None {
            "Decrypting & reading"
        } else {
            "Reading"
        };
        let total_bytes = entry.uncompressed_size;
        let entry_path = entry.path.clone();
        on_progress(ProgressEvent {
            stage: stage.to_owned(),
            current_path: entry_path.clone(),
            completed_items: 0,
            total_items: 1,
            bytes_done: 0,
            total_bytes,
        });

        let mut vols = VolumeReaderCache::new(&self.path, self.header.is_split());
        let cap = entry.uncompressed_size.min(64 << 20) as usize;
        let mut out = Vec::with_capacity(cap);
        let mut bytes_done = 0u64;
        let mut on_chunk = |delta: u64| {
            bytes_done = bytes_done.saturating_add(delta);
            on_progress(ProgressEvent {
                stage: stage.to_owned(),
                current_path: entry_path.clone(),
                completed_items: 0,
                total_items: 1,
                bytes_done,
                total_bytes,
            });
        };
        self.stream_entry_to_writer(entry, &mut out, &mut vols, eff_limits, &mut on_chunk)?;
        on_progress(ProgressEvent {
            stage: stage.to_owned(),
            current_path: entry_path,
            completed_items: 1,
            total_items: 1,
            bytes_done: total_bytes,
            total_bytes,
        });
        Ok(out)
    }

    /// Extracts all non-deleted entries into `dest_dir` with `cap-std` directory confinement.
    pub fn extract_all(
        &self,
        dest_dir: impl AsRef<Path>,
        opts: ExtractOptions,
    ) -> Result<ExtractReport> {
        self.extract_selected(dest_dir.as_ref(), &[], opts, |_| {})
    }

    /// Extracts all non-deleted entries into `dest_dir` while reporting progress to `on_progress`.
    pub fn extract_all_with_progress<F: FnMut(ProgressEvent)>(
        &self,
        dest_dir: impl AsRef<Path>,
        opts: ExtractOptions,
        on_progress: F,
    ) -> Result<ExtractReport> {
        self.extract_selected(dest_dir.as_ref(), &[], opts, on_progress)
    }

    /// Extracts specific archive entries (or directory subtrees) into `dest_dir`.
    pub fn extract_entries(
        &self,
        dest_dir: impl AsRef<Path>,
        archive_paths: &[String],
        opts: ExtractOptions,
    ) -> Result<ExtractReport> {
        self.extract_entries_with_progress(dest_dir, archive_paths, opts, |_| {})
    }

    /// Extracts specific archive entries into `dest_dir` while reporting progress to `on_progress`.
    pub fn extract_entries_with_progress<F: FnMut(ProgressEvent)>(
        &self,
        dest_dir: impl AsRef<Path>,
        archive_paths: &[String],
        opts: ExtractOptions,
        on_progress: F,
    ) -> Result<ExtractReport> {
        if archive_paths.is_empty() {
            return Err(G3fcError::InvalidArgument(
                "at least one archive path is required".into(),
            ));
        }
        self.extract_selected(dest_dir.as_ref(), archive_paths, opts, on_progress)
    }

    fn extract_selected<F: FnMut(ProgressEvent)>(
        &self,
        dest_dir: &Path,
        targets: &[String],
        opts: ExtractOptions,
        mut on_progress: F,
    ) -> Result<ExtractReport> {
        if dest_dir.as_os_str().is_empty() {
            return Err(G3fcError::InvalidArgument(
                "destination directory is required".into(),
            ));
        }
        fs::create_dir_all(dest_dir)?;
        let root = Dir::open_ambient_dir(dest_dir, ambient_authority())?;

        let eff_limits = self.limits.merge(opts.limits);
        let norm_targets: Vec<String> =
            targets.iter().map(|t| normalize_archive_query(t)).collect();

        let mut selected = Vec::new();
        for e in &self.entries {
            if e.status == EntryStatus::Deleted {
                continue;
            }
            if e.status == EntryStatus::Hidden && !opts.include_hidden {
                continue;
            }
            if !norm_targets.is_empty() && !matches_any_target(&e.path, &norm_targets) {
                continue;
            }
            validate_archive_path(&e.path)?;
            selected.push(e);
        }
        if !norm_targets.is_empty() && selected.is_empty() {
            return Err(G3fcError::EntryNotFound("no matching entries found".into()));
        }

        let mut vols = VolumeReaderCache::new(&self.path, self.header.is_split());
        let mut report = ExtractReport::default();
        let mut deferred_symlinks = Vec::new();

        for &e in &selected {
            match e.entry_type.as_str() {
                TYPE_DIRECTORY => {
                    root.create_dir_all(&e.path)?;
                    if opts.preserve_permissions && e.permissions != 0 {
                        apply_cap_permissions(&root, &e.path, e.permissions)?;
                    }
                    report.dirs_created += 1;
                }
                TYPE_SYMLINK if opts.create_symlinks => {
                    let target = e.symlink_target.as_deref().unwrap_or("");
                    validate_symlink_target(&e.path, target)?;
                    deferred_symlinks.push(e);
                }
                _ => {}
            }
        }

        let total_files = selected
            .iter()
            .filter(|e| e.entry_type == TYPE_FILE)
            .count();
        let total_bytes: u64 = selected
            .iter()
            .filter(|e| e.entry_type == TYPE_FILE)
            .fold(0u64, |acc, e| acc.saturating_add(e.uncompressed_size));
        let extract_stage = if self.header.encryption_algo != EncryptionAlgorithm::None {
            "Decrypting & extracting"
        } else {
            "Extracting"
        };
        let mut completed_files = 0usize;
        let mut bytes_done = 0u64;

        for &e in &selected {
            if e.entry_type != TYPE_FILE {
                continue;
            }
            if eff_limits.max_file_size > 0 && e.uncompressed_size > eff_limits.max_file_size {
                return Err(G3fcError::ZipBomb(format!(
                    "file {:?} size {} exceeds limit {}",
                    e.path, e.uncompressed_size, eff_limits.max_file_size
                )));
            }
            if eff_limits.max_total_extract_size > 0
                && report
                    .bytes_uncompressed
                    .saturating_add(e.uncompressed_size)
                    > eff_limits.max_total_extract_size
            {
                return Err(G3fcError::ZipBomb(format!(
                    "total extracted size exceeds limit {}",
                    eff_limits.max_total_extract_size
                )));
            }

            on_progress(ProgressEvent {
                stage: extract_stage.to_owned(),
                current_path: e.path.clone(),
                completed_items: completed_files,
                total_items: total_files,
                bytes_done,
                total_bytes,
            });

            if let Some((parent, _)) = e.path.rsplit_once('/')
                && !parent.is_empty()
            {
                root.create_dir_all(parent)?;
            }

            let mut cap_opts = CapOpenOptions::new();
            cap_opts.write(true);
            if opts.overwrite {
                cap_opts.create(true).truncate(true);
            } else {
                cap_opts.create_new(true);
            }

            let mut out_file = root.open_with(&e.path, &cap_opts)?;
            let mut file_bytes = 0u64;
            let entry_path = e.path.clone();
            let stream_res = {
                let mut on_chunk = |delta: u64| {
                    file_bytes = file_bytes.saturating_add(delta);
                    on_progress(ProgressEvent {
                        stage: extract_stage.to_owned(),
                        current_path: entry_path.clone(),
                        completed_items: completed_files,
                        total_items: total_files,
                        bytes_done: bytes_done.saturating_add(file_bytes),
                        total_bytes,
                    });
                };
                self.stream_entry_to_writer(e, &mut out_file, &mut vols, eff_limits, &mut on_chunk)
            };
            let written = match stream_res {
                Ok(n) => n,
                Err(err) => {
                    drop(out_file);
                    let _ = root.remove_file(&e.path);
                    return Err(err);
                }
            };

            if eff_limits.max_total_extract_size > 0
                && report.bytes_uncompressed.saturating_add(written)
                    > eff_limits.max_total_extract_size
            {
                drop(out_file);
                let _ = root.remove_file(&e.path);
                return Err(G3fcError::ZipBomb(format!(
                    "total extracted size exceeds limit {}",
                    eff_limits.max_total_extract_size
                )));
            }

            out_file.flush()?;
            if opts.preserve_timestamps {
                let std_file = out_file.into_std();
                let _ = std_file.set_modified(ticks_to_system_time(e.modification_time));
            }
            if opts.preserve_permissions && e.permissions != 0 {
                apply_cap_permissions(&root, &e.path, e.permissions)?;
            }

            report.bytes_uncompressed += written;
            report.files_extracted += 1;
            completed_files += 1;
            bytes_done = bytes_done.saturating_add(written);
            on_progress(ProgressEvent {
                stage: extract_stage.to_owned(),
                current_path: e.path.clone(),
                completed_items: completed_files,
                total_items: total_files,
                bytes_done,
                total_bytes,
            });
        }

        for e in deferred_symlinks {
            if let Some((parent, _)) = e.path.rsplit_once('/')
                && !parent.is_empty()
            {
                root.create_dir_all(parent)?;
            }
            if opts.overwrite {
                let _ = root.remove_file(&e.path);
            }
            let target = e.symlink_target.as_deref().unwrap_or("");
            create_confined_symlink(&root, &e.path, target)?;
            report.symlinks_created += 1;
        }

        Ok(report)
    }

    pub(crate) fn stream_entry_to_writer<W: Write>(
        &self,
        entry: &FileEntry,
        dst: &mut W,
        vols: &mut VolumeReaderCache,
        limits: Limits,
        on_bytes: &mut dyn FnMut(u64),
    ) -> Result<u64> {
        let mut hasher = blake3::Hasher::new();
        let mut total_written = 0u64;
        let mut total_stored_payload = 0u64;

        for desc in &entry.chunks {
            if desc.stored_size < CHUNK_HEADER_SIZE as u64 {
                return Err(G3fcError::ZipBomb(format!(
                    "chunk stored_size {} < {CHUNK_HEADER_SIZE}",
                    desc.stored_size
                )));
            }
            let file = vols.get(desc.volume_idx)?;
            let mut hdr_buf = [0u8; CHUNK_HEADER_SIZE];
            read_exact_at(file, &mut hdr_buf, desc.offset)?;
            let ch = ChunkHeader::parse(&hdr_buf, self.header.chunk_size)?;
            let payload_len = ch.payload_length();
            if CHUNK_HEADER_SIZE as u64 + u64::from(payload_len) != desc.stored_size {
                return Err(G3fcError::HeaderCorrupted(
                    "chunk stored_size mismatch".into(),
                ));
            }

            let mut payload = vec![0u8; payload_len as usize];
            if payload_len > 0 {
                read_exact_at(file, &mut payload, desc.offset + CHUNK_HEADER_SIZE as u64)?;
            }

            let plain_or_compressed = if self.header.encryption_algo != EncryptionAlgorithm::None {
                let expected_nonce = make_chunk_nonce(desc.volume_idx, desc.chunk_seq_id);
                if ch.nonce != expected_nonce {
                    return Err(G3fcError::DecryptionFailed);
                }
                let aad = make_chunk_aad(
                    &self.header.container_uuid,
                    desc.volume_idx,
                    desc.chunk_seq_id,
                    ch.uncompressed_len,
                );
                open_aead(
                    self.header.encryption_algo,
                    &self.data_key,
                    &ch.nonce,
                    &ch.auth_tag,
                    &payload,
                    &aad,
                )?
            } else {
                payload
            };

            total_stored_payload += plain_or_compressed.len() as u64;
            let plaintext = if self.header.compression_algo == CompressionAlgorithm::Zstd {
                let dec = decompress_zstd_bounded(
                    &plain_or_compressed,
                    u64::from(ch.uncompressed_len),
                    true,
                )?;
                check_compression_ratio(
                    u64::from(ch.uncompressed_len),
                    plain_or_compressed.len() as u64,
                    limits.max_compression_ratio,
                )?;
                dec
            } else {
                if plain_or_compressed.len() != ch.uncompressed_len as usize {
                    return Err(G3fcError::ZipBomb(format!(
                        "uncompressed chunk length {} != {}",
                        plain_or_compressed.len(),
                        ch.uncompressed_len
                    )));
                }
                plain_or_compressed
            };

            if total_written + plaintext.len() as u64 > entry.uncompressed_size {
                return Err(G3fcError::ZipBomb(format!(
                    "decompressed file exceeds declared uncompressed_size {}",
                    entry.uncompressed_size
                )));
            }
            if limits.max_file_size > 0
                && total_written + plaintext.len() as u64 > limits.max_file_size
            {
                return Err(G3fcError::ZipBomb(format!(
                    "extracted bytes exceed max_file_size {}",
                    limits.max_file_size
                )));
            }

            hasher.update(&plaintext);
            dst.write_all(&plaintext)?;
            let chunk_len = plaintext.len() as u64;
            total_written += chunk_len;
            on_bytes(chunk_len);
        }

        if total_written != entry.uncompressed_size {
            return Err(G3fcError::ZipBomb(format!(
                "extracted {total_written} bytes != declared {}",
                entry.uncompressed_size
            )));
        }
        if self.header.compression_algo == CompressionAlgorithm::Zstd {
            check_compression_ratio(
                total_written,
                total_stored_payload,
                limits.max_compression_ratio,
            )?;
        }

        let computed = hasher.finalize();
        if computed.as_bytes() != &entry.blake3_hash {
            return Err(G3fcError::HashMismatch(entry.path.clone()));
        }
        Ok(total_written)
    }
}

pub(crate) fn matches_any_target(entry_path: &str, norm_targets: &[String]) -> bool {
    norm_targets.iter().any(|t| {
        entry_path == t
            || (entry_path.len() > t.len()
                && entry_path.starts_with(t)
                && entry_path.as_bytes()[t.len()] == b'/')
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(unix)]
fn apply_cap_permissions(root: &Dir, rel: &str, mode: u16) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perm = cap_std::fs::Permissions::from_std(std::fs::Permissions::from_mode(u32::from(mode)));
    let _ = root.set_permissions(rel, perm);
    Ok(())
}

#[cfg(not(unix))]
fn apply_cap_permissions(_root: &Dir, _rel: &str, _mode: u16) -> Result<()> {
    Ok(())
}

#[cfg(not(windows))]
fn create_confined_symlink(root: &Dir, link_path: &str, target: &str) -> Result<()> {
    root.symlink(target, link_path)?;
    Ok(())
}

#[cfg(windows)]
fn create_confined_symlink(root: &Dir, link_path: &str, target: &str) -> Result<()> {
    let native_target = target.replace('/', "\\");
    let resolved_rel = match link_path.rsplit_once('/') {
        Some((parent, _)) => format!("{parent}/{target}"),
        None => target.to_owned(),
    };
    let is_dir = root
        .metadata(&resolved_rel)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    if is_dir {
        root.symlink_dir(native_target, link_path)?;
    } else {
        root.symlink_file(native_target, link_path)?;
    }
    Ok(())
}

/// Caches read-only file handles for main or split volumes.
pub(crate) struct VolumeReaderCache {
    archive_path: PathBuf,
    is_split: bool,
    files: HashMap<u32, File>,
}

impl VolumeReaderCache {
    pub fn new(archive_path: &Path, is_split: bool) -> Self {
        Self {
            archive_path: archive_path.to_path_buf(),
            is_split,
            files: HashMap::new(),
        }
    }

    pub fn get(&mut self, volume_idx: u32) -> Result<&File> {
        if !self.files.contains_key(&volume_idx) {
            let path = if self.is_split {
                split_volume_path(&self.archive_path, volume_idx)
            } else if volume_idx != 0 {
                return Err(G3fcError::HeaderCorrupted(format!(
                    "non-zero volume_idx {volume_idx} in non-split archive"
                )));
            } else {
                self.archive_path.clone()
            };
            let f = File::open(path)?;
            self.files.insert(volume_idx, f);
        }
        Ok(self.files.get(&volume_idx).unwrap())
    }
}

/// Sequential chunk writer supporting single-file and split-volume layouts.
pub(crate) struct ChunkStreamWriter<'a> {
    archive_path: &'a Path,
    pub is_split: bool,
    pub split_size: u64,
    pub main_file: Option<&'a mut File>,
    pub main_offset: u64,
    pub vol_idx: u32,
    pub vol_file: Option<File>,
    pub vol_lengths: Vec<u64>,
    pub next_seq_id: u64,
}

impl<'a> ChunkStreamWriter<'a> {
    pub fn new(
        archive_path: &'a Path,
        main_file: Option<&'a mut File>,
        split_size: u64,
        start_vol_idx: u32,
        start_offset: u64,
        start_seq_id: u64,
    ) -> Result<Self> {
        let is_split = split_size > 0;
        let mut vol_file = None;
        let mut vol_lengths = Vec::new();
        let mut main_file = main_file;

        if !is_split {
            let mf = main_file.as_deref_mut().ok_or_else(|| {
                G3fcError::InvalidArgument("main_file required for non-split writer".into())
            })?;
            mf.seek(SeekFrom::Start(start_offset))?;
        } else {
            vol_lengths = vec![0u64; start_vol_idx as usize + 1];
            let vp = split_volume_path(archive_path, start_vol_idx);
            let mut vf = if start_offset > 0 {
                let mut f = StdOpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .open(vp)?;
                f.seek(SeekFrom::Start(start_offset))?;
                f
            } else {
                StdOpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(true)
                    .open(vp)?
            };
            let _ = &mut vf;
            vol_lengths[start_vol_idx as usize] = start_offset;
            vol_file = Some(vf);
        }

        Ok(Self {
            archive_path,
            is_split,
            split_size,
            main_file,
            main_offset: start_offset,
            vol_idx: start_vol_idx,
            vol_file,
            vol_lengths,
            next_seq_id: start_seq_id,
        })
    }

    pub fn write_chunk_record(&mut self, record: &[u8]) -> Result<ChunkDescriptor> {
        let seq_id = self.next_seq_id;
        self.next_seq_id += 1;

        if !self.is_split {
            let off = self.main_offset;
            self.main_file
                .as_deref_mut()
                .ok_or_else(|| G3fcError::InvalidArgument("missing main_file".into()))?
                .write_all(record)?;
            self.main_offset += record.len() as u64;
            return Ok(ChunkDescriptor {
                volume_idx: 0,
                offset: off,
                stored_size: record.len() as u64,
                chunk_seq_id: seq_id,
            });
        }

        let cur_len = self.vol_lengths[self.vol_idx as usize];
        if cur_len > 0 && cur_len.saturating_add(record.len() as u64) > self.split_size {
            if let Some(mut vf) = self.vol_file.take() {
                vf.flush()?;
                vf.sync_all()?;
            }
            self.vol_idx += 1;
            self.vol_lengths.push(0);
            let vf = StdOpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(split_volume_path(self.archive_path, self.vol_idx))?;
            self.vol_file = Some(vf);
        }

        let cur_len = self.vol_lengths[self.vol_idx as usize];
        self.vol_file.as_mut().unwrap().write_all(record)?;
        self.vol_lengths[self.vol_idx as usize] = cur_len + record.len() as u64;
        Ok(ChunkDescriptor {
            volume_idx: self.vol_idx,
            offset: cur_len,
            stored_size: record.len() as u64,
            chunk_seq_id: seq_id,
        })
    }

    pub fn close_volumes(&mut self) -> Result<()> {
        if let Some(mut vf) = self.vol_file.take() {
            vf.flush()?;
            vf.sync_all()?;
        }
        Ok(())
    }
}

/// Streams input items into compressed/encrypted chunk records via `ChunkStreamWriter`.
pub(crate) fn write_input_items(
    items: &[InputItem],
    cw: &mut ChunkStreamWriter<'_>,
    header: &MainHeader,
    data_key: &[u8],
    comp_level: i32,
    summary: &mut ArchiveSummary,
    on_progress: &mut dyn FnMut(ProgressEvent),
) -> Result<Vec<FileEntry>> {
    let mut entries = Vec::with_capacity(items.len());
    let mut plain_buf = vec![0u8; header.chunk_size as usize];

    let total_files = items.iter().filter(|i| i.entry_type == TYPE_FILE).count();
    let total_bytes: u64 = items
        .iter()
        .filter(|i| i.entry_type == TYPE_FILE)
        .fold(0u64, |acc, i| {
            acc.saturating_add(fs::metadata(&i.local_path).map(|m| m.len()).unwrap_or(0))
        });
    let stage = if header.encryption_algo != EncryptionAlgorithm::None {
        "Compressing & encrypting"
    } else {
        "Adding"
    };
    let mut completed_files = 0usize;
    let mut bytes_done = 0u64;

    for item in items {
        let mut entry = FileEntry {
            path: item.archive_path.clone(),
            entry_type: item.entry_type.to_owned(),
            uuid: *Uuid::new_v4().as_bytes(),
            creation_time: item.meta.creation_time,
            modification_time: item.meta.modification_time,
            permissions: item.meta.permissions,
            uid: item.meta.uid,
            gid: item.meta.gid,
            symlink_target: item.symlink_target.clone(),
            status: EntryStatus::Normal,
            uncompressed_size: 0,
            blake3_hash: [0u8; 32],
            chunks: Vec::new(),
        };

        match item.entry_type {
            TYPE_DIRECTORY => summary.dirs_added += 1,
            TYPE_SYMLINK => summary.symlinks_added += 1,
            TYPE_FILE => {
                on_progress(ProgressEvent {
                    stage: stage.to_owned(),
                    current_path: item.archive_path.clone(),
                    completed_items: completed_files,
                    total_items: total_files,
                    bytes_done,
                    total_bytes,
                });

                let mut f = File::open(&item.local_path)?;
                let mut hasher = blake3::Hasher::new();
                let mut file_size = 0u64;
                let mut chunks = Vec::new();

                loop {
                    let n = read_up_to(&mut f, &mut plain_buf)?;
                    if n == 0 {
                        break;
                    }
                    let chunk_plain = &plain_buf[..n];
                    hasher.update(chunk_plain);
                    file_size += n as u64;

                    let mut payload = if header.compression_algo == CompressionAlgorithm::Zstd {
                        compress_zstd(chunk_plain, comp_level)?
                    } else {
                        chunk_plain.to_vec()
                    };

                    let vol_idx = if cw.is_split {
                        let predicted_total = CHUNK_HEADER_SIZE as u64 + payload.len() as u64;
                        let cur_len = cw.vol_lengths[cw.vol_idx as usize];
                        if cur_len > 0 && cur_len.saturating_add(predicted_total) > cw.split_size {
                            cw.vol_idx + 1
                        } else {
                            cw.vol_idx
                        }
                    } else {
                        0
                    };

                    let seq_id = cw.next_seq_id;
                    let mut nonce = [0u8; NONCE_SIZE];
                    let mut tag = [0u8; AUTH_TAG_SIZE];
                    if header.encryption_algo != EncryptionAlgorithm::None {
                        nonce = make_chunk_nonce(vol_idx, seq_id);
                        let aad = make_chunk_aad(&header.container_uuid, vol_idx, seq_id, n as u32);
                        let (ct, t) =
                            seal_aead(header.encryption_algo, data_key, &nonce, &payload, &aad)?;
                        payload = ct;
                        tag = t;
                    }

                    let ch = ChunkHeader {
                        stored_length: (payload.len() + AUTH_TAG_SIZE) as u32,
                        uncompressed_len: n as u32,
                        nonce,
                        auth_tag: tag,
                    };
                    let mut record = Vec::with_capacity(CHUNK_HEADER_SIZE + payload.len());
                    record.extend_from_slice(&ch.marshal_binary());
                    record.extend_from_slice(&payload);

                    let desc = cw.write_chunk_record(&record)?;
                    summary.chunks_written += 1;
                    summary.bytes_stored += desc.stored_size;
                    chunks.push(desc);

                    bytes_done = bytes_done.saturating_add(n as u64);
                    on_progress(ProgressEvent {
                        stage: stage.to_owned(),
                        current_path: item.archive_path.clone(),
                        completed_items: completed_files,
                        total_items: total_files,
                        bytes_done,
                        total_bytes,
                    });
                }

                entry.uncompressed_size = file_size;
                entry.blake3_hash = *hasher.finalize().as_bytes();
                entry.chunks = chunks;
                summary.files_added += 1;
                summary.bytes_original += file_size;
                completed_files += 1;
                on_progress(ProgressEvent {
                    stage: stage.to_owned(),
                    current_path: item.archive_path.clone(),
                    completed_items: completed_files,
                    total_items: total_files,
                    bytes_done,
                    total_bytes,
                });
            }
            _ => {}
        }

        entries.push(entry);
    }
    Ok(entries)
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Positional `Read` adapter over a fixed byte span of an open `File`.
pub(crate) struct FileRegionReader<'a> {
    file: &'a File,
    offset: u64,
    remaining: u64,
}

impl<'a> FileRegionReader<'a> {
    pub fn new(file: &'a File, offset: u64, len: u64) -> Self {
        Self {
            file,
            offset,
            remaining: len,
        }
    }
}

impl Read for FileRegionReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let to_read = (buf.len() as u64).min(self.remaining) as usize;
        read_exact_at(self.file, &mut buf[..to_read], self.offset)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.offset += to_read as u64;
        self.remaining -= to_read as u64;
        Ok(to_read)
    }
}
