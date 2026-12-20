//! Archive mutation operations: fast append (`add`), `delete`, `restore`, `set_status`, and `purge`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions as StdOpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use chrono::Utc;
use zeroize::Zeroizing;

use crate::archive::{
    Archive, ChunkStreamWriter, FileRegionReader, VolumeReaderCache, matches_any_target,
    write_input_items,
};
use crate::crypto::{derive_subkeys, make_chunk_aad, make_chunk_nonce, open_aead, seal_aead};
use crate::error::{G3fcError, Result};
use crate::fec::{
    choose_metadata_shard_size, encode_fec_bytes, encode_fec_stream, encode_split_data_fec,
    read_exact_at, write_all_at,
};
use crate::format::{
    AUTH_TAG_SIZE, CHUNK_HEADER_SIZE, ChunkHeader, FOOTER_SIZE, Footer, MAIN_HEADER_SIZE,
    MainHeader, split_fec_volume_path, split_volume_path, time_to_ticks,
};
use crate::index::{FileEntry, encode_file_index};
use crate::options::{
    AddOptions, ArchiveSummary, DEFAULT_FEC_SHARD_SIZE, EncryptionAlgorithm, EntryPropertiesUpdate,
    EntryStatus, FecScheme, ProgressEvent, PurgeOptions, PurgeReport,
};
use crate::path::{collect_input_items, normalize_archive_query};

impl Archive {
    /// Appends new files or directories to the archive without moving existing data chunks (Section 10).
    pub fn add(
        &mut self,
        inputs: &[std::path::PathBuf],
        opts: AddOptions,
    ) -> Result<ArchiveSummary> {
        self.add_with_progress(inputs, opts, |_| {})
    }

    /// Appends new files or directories while emitting progress notifications to `on_progress`.
    pub fn add_with_progress<F: FnMut(ProgressEvent)>(
        &mut self,
        inputs: &[std::path::PathBuf],
        mut opts: AddOptions,
        mut on_progress: F,
    ) -> Result<ArchiveSummary> {
        if opts.compression_level <= 0 {
            opts.compression_level = 6;
        }
        on_progress(ProgressEvent {
            stage: "Collecting input files".to_owned(),
            current_path: String::new(),
            completed_items: 0,
            total_items: 0,
            bytes_done: 0,
            total_bytes: 0,
        });
        let items = collect_input_items(
            inputs,
            opts.preserve_base_dir,
            opts.follow_symlinks,
            &opts.archive_prefix,
        )?;

        let mut updated_entries = self.entries.clone();
        let mut active_index = HashMap::with_capacity(updated_entries.len());
        for (i, e) in updated_entries.iter().enumerate() {
            if e.status != EntryStatus::Deleted {
                active_index.insert(e.path.clone(), i);
            }
        }

        for item in &items {
            if let Some(&idx) = active_index.get(&item.archive_path) {
                if !opts.replace_existing {
                    return Err(G3fcError::InvalidArgument(format!(
                        "entry {:?} already exists in archive",
                        item.archive_path
                    )));
                }
                updated_entries[idx].status = EntryStatus::Deleted;
            }
        }

        let next_seq_id = self.next_chunk_seq_id();
        let new_edit_version = self.header.edit_version + 1;
        let mut new_header = self.header.clone();
        new_header.edit_version = new_edit_version;
        new_header.modification_timestamp = time_to_ticks(Utc::now());

        let mut new_index_key = Zeroizing::new(Vec::new());
        if new_header.encryption_algo != EncryptionAlgorithm::None {
            let (ik, _) = derive_subkeys(
                &self.master_key,
                &new_header.container_uuid,
                new_edit_version,
            )?;
            new_index_key = ik;
        }

        let mut main_file = StdOpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)?;
        let mut summary = ArchiveSummary {
            archive_path: self.path.display().to_string(),
            edit_version: new_edit_version,
            files_added: 0,
            dirs_added: 0,
            symlinks_added: 0,
            chunks_written: 0,
            bytes_original: 0,
            bytes_stored: 0,
            volumes_created: 0,
        };

        let added_entries: Vec<FileEntry>;
        let main_cursor: u64 = if !new_header.is_split() {
            let append_offset = if new_header.data_fec_length > 0 {
                new_header.data_fec_offset
            } else {
                self.footer.file_index_offset
            };
            let mut cw = ChunkStreamWriter::new(
                &self.path,
                Some(&mut main_file),
                0,
                0,
                append_offset,
                next_seq_id,
            )?;
            added_entries = write_input_items(
                &items,
                &mut cw,
                &new_header,
                &self.data_key,
                opts.compression_level,
                &mut summary,
                &mut on_progress,
            )?;
            let mut cursor = cw.main_offset;
            cw.close_volumes()?;

            if new_header.fec_scheme == FecScheme::RsCauchy {
                on_progress(ProgressEvent {
                    stage: "Computing Reed-Solomon FEC".to_owned(),
                    current_path: self.path.display().to_string(),
                    completed_items: 0,
                    total_items: 0,
                    bytes_done: 0,
                    total_bytes: 0,
                });
                let data_len = cursor - MAIN_HEADER_SIZE as u64;
                let data_fec_offset = cursor;
                main_file.seek(SeekFrom::Start(data_fec_offset))?;
                let mut reader =
                    FileRegionReader::new(&main_file, MAIN_HEADER_SIZE as u64, data_len);
                let mut fec_buf = Vec::new();
                let fec_len = encode_fec_stream(
                    &mut fec_buf,
                    &mut reader,
                    data_len,
                    new_header.fec_data_shards,
                    new_header.fec_parity_shards,
                    DEFAULT_FEC_SHARD_SIZE,
                )?;
                main_file.write_all(&fec_buf)?;
                new_header.data_fec_offset = data_fec_offset;
                new_header.data_fec_length = fec_len;
                cursor += fec_len;
            }
            cursor
        } else {
            let (vol_lengths, inferred_split) = detect_split_volumes(&self.path, &updated_entries);
            let last_vol_idx = (vol_lengths.len() - 1) as u32;
            let last_vol_len = vol_lengths[last_vol_idx as usize];
            let mut cw = ChunkStreamWriter::new(
                &self.path,
                None,
                inferred_split,
                last_vol_idx,
                last_vol_len,
                next_seq_id,
            )?;
            cw.vol_lengths = vol_lengths;
            added_entries = write_input_items(
                &items,
                &mut cw,
                &new_header,
                &self.data_key,
                opts.compression_level,
                &mut summary,
                &mut on_progress,
            )?;
            let updated_vol_lengths = cw.vol_lengths.clone();
            cw.close_volumes()?;
            summary.volumes_created = updated_vol_lengths.len();
            if new_header.fec_scheme == FecScheme::RsCauchy {
                on_progress(ProgressEvent {
                    stage: "Computing Reed-Solomon FEC".to_owned(),
                    current_path: self.path.display().to_string(),
                    completed_items: 0,
                    total_items: 0,
                    bytes_done: 0,
                    total_bytes: 0,
                });
                encode_split_data_fec(
                    &self.path,
                    &updated_vol_lengths,
                    new_header.fec_data_shards,
                    new_header.fec_parity_shards,
                    DEFAULT_FEC_SHARD_SIZE,
                )?;
            }
            MAIN_HEADER_SIZE as u64
        };

        updated_entries.extend(added_entries);
        let total_chunks = count_all_chunks(&updated_entries);

        on_progress(ProgressEvent {
            stage: "Writing file index & footer".to_owned(),
            current_path: self.path.display().to_string(),
            completed_items: 0,
            total_items: 0,
            bytes_done: 0,
            total_bytes: 0,
        });
        let (header_raw, footer) = write_metadata_sections(
            &mut main_file,
            main_cursor,
            &mut new_header,
            &updated_entries,
            &new_index_key,
            opts.compression_level,
            total_chunks,
        )?;
        main_file.sync_all()?;

        self.header = new_header;
        self.header_raw = header_raw;
        self.footer = footer;
        self.entries = updated_entries;
        self.index_key = new_index_key;
        Ok(summary)
    }

    /// Marks specified archive paths (and directory subtrees) as deleted (`status = 2`).
    pub fn delete(&mut self, paths: &[String]) -> Result<usize> {
        self.set_status(paths, EntryStatus::Deleted)
    }

    /// Restores deleted entries back to normal (`status = 0`).
    pub fn restore(&mut self, paths: &[String], restore_all: bool) -> Result<usize> {
        if !restore_all && paths.is_empty() {
            return Err(G3fcError::InvalidArgument(
                "paths or restore_all required".into(),
            ));
        }
        let mut updated = self.entries.clone();
        let norm_targets: Vec<String> = paths.iter().map(|p| normalize_archive_query(p)).collect();

        let mut changed = 0usize;
        for e in &mut updated {
            if restore_all {
                if e.status == EntryStatus::Deleted {
                    e.status = EntryStatus::Normal;
                    changed += 1;
                }
            } else if e.status == EntryStatus::Deleted && matches_any_target(&e.path, &norm_targets)
            {
                e.status = EntryStatus::Normal;
                changed += 1;
            }
        }
        if changed == 0 {
            return Ok(0);
        }

        self.commit_metadata_update(updated)?;
        Ok(changed)
    }

    /// Sets the lifecycle status (`Normal`, `Hidden`, or `Deleted`) for matching archive paths.
    pub fn set_status(&mut self, paths: &[String], status: EntryStatus) -> Result<usize> {
        if paths.is_empty() {
            return Err(G3fcError::InvalidArgument(
                "at least one path is required".into(),
            ));
        }
        let mut updated = self.entries.clone();
        let norm_targets: Vec<String> = paths.iter().map(|p| normalize_archive_query(p)).collect();

        let mut changed = 0usize;
        for e in &mut updated {
            if matches_any_target(&e.path, &norm_targets) && e.status != status {
                e.status = status;
                changed += 1;
            }
        }
        if changed == 0 {
            return Ok(0);
        }

        self.commit_metadata_update(updated)?;
        Ok(changed)
    }

    /// Updates editable File Index properties (`status`, `permissions`, `uid`, `gid`,
    /// `modification_time`) for `entry_path` without moving data chunks.
    pub fn update_entry_properties(
        &mut self,
        entry_path: &str,
        update: EntryPropertiesUpdate,
    ) -> Result<()> {
        let target = normalize_archive_query(entry_path);
        if target.is_empty() {
            return Err(G3fcError::InvalidArgument("entry path is required".into()));
        }
        let mut updated = self.entries.clone();
        let pos = updated
            .iter()
            .position(|e| e.path == target && e.status != EntryStatus::Deleted)
            .or_else(|| updated.iter().position(|e| e.path == target))
            .ok_or_else(|| G3fcError::EntryNotFound(entry_path.to_owned()))?;

        let entry = &mut updated[pos];
        let mut changed = false;
        if let Some(status) = update.status
            && entry.status != status
        {
            entry.status = status;
            changed = true;
        }
        if let Some(perms) = update.permissions
            && entry.permissions != perms
        {
            entry.permissions = perms;
            changed = true;
        }
        if let Some(uid) = update.uid
            && entry.uid != uid
        {
            entry.uid = uid;
            changed = true;
        }
        if let Some(gid) = update.gid
            && entry.gid != gid
        {
            entry.gid = gid;
            changed = true;
        }
        if let Some(mtime) = update.modification_time
            && entry.modification_time != mtime
        {
            entry.modification_time = mtime;
            changed = true;
        }

        if !changed {
            return Ok(());
        }
        self.commit_metadata_update(updated)
    }

    /// Physically removes deleted entries (plus any entries matching `opts.paths`) and compacts the archive.
    pub fn purge(&mut self, mut opts: PurgeOptions) -> Result<PurgeReport> {
        if opts.compression_level <= 0 {
            opts.compression_level = 6;
        }
        let norm_targets: Vec<String> = opts
            .paths
            .iter()
            .map(|p| normalize_archive_query(p))
            .collect();

        let mut kept = Vec::with_capacity(self.entries.len());
        let mut removed_count = 0usize;
        for e in &self.entries {
            if e.status == EntryStatus::Deleted
                || (!norm_targets.is_empty() && matches_any_target(&e.path, &norm_targets))
            {
                removed_count += 1;
                continue;
            }
            kept.push(e.clone());
        }

        let old_size =
            archive_total_disk_size(&self.path, self.header.is_split(), self.header.fec_scheme);

        let new_edit_version = self.header.edit_version + 1;
        let mut new_header = self.header.clone();
        new_header.edit_version = new_edit_version;
        new_header.modification_timestamp = time_to_ticks(Utc::now());
        new_header.data_fec_offset = 0;
        new_header.data_fec_length = 0;

        let mut new_index_key = Zeroizing::new(Vec::new());
        if new_header.encryption_algo != EncryptionAlgorithm::None {
            let (ik, _) = derive_subkeys(
                &self.master_key,
                &new_header.container_uuid,
                new_edit_version,
            )?;
            new_index_key = ik;
        }

        let mut tmp_main_os = self.path.as_os_str().to_os_string();
        tmp_main_os.push(".purge_tmp");
        let tmp_main_path = std::path::PathBuf::from(tmp_main_os);

        let mut tmp_main = StdOpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&tmp_main_path)?;
        tmp_main.write_all(&[0u8; MAIN_HEADER_SIZE])?;

        let mut vols = VolumeReaderCache::new(&self.path, self.header.is_split());
        let mut total_chunks = 0u64;

        if !new_header.is_split() {
            let mut main_cursor = MAIN_HEADER_SIZE as u64;
            for entry in &mut kept {
                for desc in &mut entry.chunks {
                    let src_file = vols.get(desc.volume_idx)?;
                    let mut raw_chunk = vec![0u8; desc.stored_size as usize];
                    read_exact_at(src_file, &mut raw_chunk, desc.offset)?;
                    let new_off = main_cursor;
                    tmp_main.write_all(&raw_chunk)?;
                    desc.volume_idx = 0;
                    desc.offset = new_off;
                    // Preserve chunk_seq_id so nonces/tags remain valid without re-sealing.
                    main_cursor += desc.stored_size;
                    total_chunks += 1;
                }
            }

            if new_header.fec_scheme == FecScheme::RsCauchy {
                let data_len = main_cursor - MAIN_HEADER_SIZE as u64;
                let data_fec_offset = main_cursor;
                tmp_main.seek(SeekFrom::Start(data_fec_offset))?;
                let mut reader =
                    FileRegionReader::new(&tmp_main, MAIN_HEADER_SIZE as u64, data_len);
                let mut fec_buf = Vec::new();
                let fec_len = encode_fec_stream(
                    &mut fec_buf,
                    &mut reader,
                    data_len,
                    new_header.fec_data_shards,
                    new_header.fec_parity_shards,
                    DEFAULT_FEC_SHARD_SIZE,
                )?;
                tmp_main.write_all(&fec_buf)?;
                new_header.data_fec_offset = data_fec_offset;
                new_header.data_fec_length = fec_len;
                main_cursor += fec_len;
            }

            drop(vols);
            let (header_raw, footer) = write_metadata_sections(
                &mut tmp_main,
                main_cursor,
                &mut new_header,
                &kept,
                &new_index_key,
                opts.compression_level,
                total_chunks,
            )?;
            tmp_main.sync_all()?;
            drop(tmp_main);
            replace_file(&tmp_main_path, &self.path)?;

            self.header = new_header;
            self.header_raw = header_raw;
            self.footer = footer;
            self.entries = kept;
            self.index_key = new_index_key;

            let new_size = archive_total_disk_size(&self.path, false, self.header.fec_scheme);
            return Ok(PurgeReport {
                entries_removed: removed_count,
                entries_kept: self.entries.len(),
                old_size,
                new_size,
                edit_version: new_edit_version,
            });
        }

        // Split archive compaction: re-seal encrypted chunks with fresh strictly monotonic
        // seqIDs past previous max so compacted volume indices never reuse any nonce.
        let (old_vol_lengths, split_size) = detect_split_volumes(&self.path, &self.entries);
        let next_seq_id = self.next_chunk_seq_id();
        let mut tmp_base_os = self.path.as_os_str().to_os_string();
        tmp_base_os.push(".purge_split");
        let tmp_base = std::path::PathBuf::from(tmp_base_os);

        let mut cw = ChunkStreamWriter::new(&tmp_base, None, split_size, 0, 0, next_seq_id)?;

        let purge_split_res = (|| -> Result<(Vec<u64>, Vec<u8>, Footer)> {
            for entry in &mut kept {
                for desc in &mut entry.chunks {
                    let src_file = vols.get(desc.volume_idx)?;
                    let mut raw_chunk = vec![0u8; desc.stored_size as usize];
                    read_exact_at(src_file, &mut raw_chunk, desc.offset)?;

                    let record_to_write = if new_header.encryption_algo != EncryptionAlgorithm::None
                    {
                        let ch = ChunkHeader::parse(
                            &raw_chunk[..CHUNK_HEADER_SIZE],
                            new_header.chunk_size,
                        )?;
                        let old_aad = make_chunk_aad(
                            &new_header.container_uuid,
                            desc.volume_idx,
                            desc.chunk_seq_id,
                            ch.uncompressed_len,
                        );
                        let inner = open_aead(
                            new_header.encryption_algo,
                            &self.data_key,
                            &ch.nonce,
                            &ch.auth_tag,
                            &raw_chunk[CHUNK_HEADER_SIZE..],
                            &old_aad,
                        )?;

                        let predicted_len = CHUNK_HEADER_SIZE as u64 + inner.len() as u64;
                        let cur_len = cw.vol_lengths[cw.vol_idx as usize];
                        let target_vol_idx = if cur_len > 0
                            && cur_len.saturating_add(predicted_len) > cw.split_size
                        {
                            cw.vol_idx + 1
                        } else {
                            cw.vol_idx
                        };
                        let new_seq_id = cw.next_seq_id;
                        let new_nonce = make_chunk_nonce(target_vol_idx, new_seq_id);
                        let new_aad = make_chunk_aad(
                            &new_header.container_uuid,
                            target_vol_idx,
                            new_seq_id,
                            ch.uncompressed_len,
                        );
                        let (ct, tag) = seal_aead(
                            new_header.encryption_algo,
                            &self.data_key,
                            &new_nonce,
                            &inner,
                            &new_aad,
                        )?;
                        let new_ch = ChunkHeader {
                            stored_length: (ct.len() + AUTH_TAG_SIZE) as u32,
                            uncompressed_len: ch.uncompressed_len,
                            nonce: new_nonce,
                            auth_tag: tag,
                        };
                        let mut rec = Vec::with_capacity(CHUNK_HEADER_SIZE + ct.len());
                        rec.extend_from_slice(&new_ch.marshal_binary());
                        rec.extend_from_slice(&ct);
                        rec
                    } else {
                        raw_chunk
                    };

                    *desc = cw.write_chunk_record(&record_to_write)?;
                    total_chunks += 1;
                }
            }

            let new_vol_lengths = cw.vol_lengths.clone();
            cw.close_volumes()?;
            drop(vols);

            let (header_raw, footer) = write_metadata_sections(
                &mut tmp_main,
                MAIN_HEADER_SIZE as u64,
                &mut new_header,
                &kept,
                &new_index_key,
                opts.compression_level,
                total_chunks,
            )?;
            tmp_main.sync_all()?;
            Ok((new_vol_lengths, header_raw, footer))
        })();

        let (new_vol_lengths, header_raw, footer) = match purge_split_res {
            Ok(v) => v,
            Err(err) => {
                let _ = cw.close_volumes();
                for i in 0..cw.vol_lengths.len() {
                    let _ = fs::remove_file(split_volume_path(&tmp_base, i as u32));
                }
                drop(tmp_main);
                let _ = fs::remove_file(&tmp_main_path);
                return Err(err);
            }
        };

        drop(tmp_main);
        for i in 0..old_vol_lengths.len() {
            let _ = fs::remove_file(split_volume_path(&self.path, i as u32));
        }
        if self.header.fec_scheme == FecScheme::RsCauchy {
            for j in 0..usize::from(self.header.fec_parity_shards) {
                let _ = fs::remove_file(split_fec_volume_path(&self.path, j));
            }
        }
        for i in 0..new_vol_lengths.len() {
            replace_file(
                &split_volume_path(&tmp_base, i as u32),
                &split_volume_path(&self.path, i as u32),
            )?;
        }
        replace_file(&tmp_main_path, &self.path)?;

        if new_header.fec_scheme == FecScheme::RsCauchy {
            encode_split_data_fec(
                &self.path,
                &new_vol_lengths,
                new_header.fec_data_shards,
                new_header.fec_parity_shards,
                DEFAULT_FEC_SHARD_SIZE,
            )?;
        }

        self.header = new_header;
        self.header_raw = header_raw;
        self.footer = footer;
        self.entries = kept;
        self.index_key = new_index_key;

        let new_size = archive_total_disk_size(&self.path, true, self.header.fec_scheme);
        Ok(PurgeReport {
            entries_removed: removed_count,
            entries_kept: self.entries.len(),
            old_size,
            new_size,
            edit_version: new_edit_version,
        })
    }

    fn commit_metadata_update(&mut self, updated: Vec<FileEntry>) -> Result<()> {
        let new_edit_version = self.header.edit_version + 1;
        let mut new_header = self.header.clone();
        new_header.edit_version = new_edit_version;
        new_header.modification_timestamp = time_to_ticks(Utc::now());

        let mut new_index_key = Zeroizing::new(Vec::new());
        if new_header.encryption_algo != EncryptionAlgorithm::None {
            let (ik, _) = derive_subkeys(
                &self.master_key,
                &new_header.container_uuid,
                new_edit_version,
            )?;
            new_index_key = ik;
        }

        let mut main_file = StdOpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)?;
        let (header_raw, footer) = write_metadata_sections(
            &mut main_file,
            self.footer.file_index_offset,
            &mut new_header,
            &updated,
            &new_index_key,
            6,
            self.footer.total_data_chunks,
        )?;
        main_file.sync_all()?;

        self.header = new_header;
        self.header_raw = header_raw;
        self.footer = footer;
        self.entries = updated;
        self.index_key = new_index_key;
        Ok(())
    }

    fn next_chunk_seq_id(&self) -> u64 {
        let mut next_id = self.footer.total_data_chunks;
        for e in &self.entries {
            for c in &e.chunks {
                next_id = next_id.max(c.chunk_seq_id + 1);
            }
        }
        next_id
    }
}

fn write_metadata_sections(
    main_file: &mut File,
    index_offset: u64,
    header: &mut MainHeader,
    entries: &[FileEntry],
    index_key: &[u8],
    comp_level: i32,
    total_chunks: u64,
) -> Result<(Vec<u8>, Footer)> {
    let header_raw = header.marshal_binary()?.to_vec();
    let index_bytes = encode_file_index(entries, header, &header_raw, index_key, comp_level)?;

    main_file.seek(SeekFrom::Start(index_offset))?;
    main_file.write_all(&index_bytes)?;
    let mut cursor = index_offset + index_bytes.len() as u64;

    let mut meta_fec_offset = 0u64;
    let mut meta_fec_length = 0u64;
    if header.fec_scheme == FecScheme::RsCauchy {
        let mut protected_meta = Vec::with_capacity(MAIN_HEADER_SIZE + index_bytes.len());
        protected_meta.extend_from_slice(&header_raw);
        protected_meta.extend_from_slice(&index_bytes);
        let meta_shard_size = choose_metadata_shard_size(
            protected_meta.len() as u64,
            header.fec_data_shards,
            DEFAULT_FEC_SHARD_SIZE,
        );
        let meta_fec_bytes = encode_fec_bytes(
            &protected_meta,
            header.fec_data_shards,
            header.fec_parity_shards,
            meta_shard_size,
        )?;
        meta_fec_offset = cursor;
        meta_fec_length = meta_fec_bytes.len() as u64;
        main_file.write_all(&meta_fec_bytes)?;
        cursor += meta_fec_length;
    }

    let mut footer = Footer {
        file_index_offset: index_offset,
        file_index_length: index_bytes.len() as u64,
        metadata_fec_offset: meta_fec_offset,
        metadata_fec_length: meta_fec_length,
        total_data_chunks: total_chunks,
        edit_version: header.edit_version,
        footer_hash: [0u8; 32],
        footer_magic: [0u8; 4],
    };
    main_file.write_all(&footer.marshal_binary())?;
    cursor += FOOTER_SIZE as u64;

    main_file.set_len(cursor)?;
    write_all_at(main_file, &header_raw, 0)?;
    Ok((header_raw, footer))
}

fn count_all_chunks(entries: &[FileEntry]) -> u64 {
    entries.iter().map(|e| e.chunks.len() as u64).sum()
}

fn detect_split_volumes(archive_path: &Path, entries: &[FileEntry]) -> (Vec<u64>, u64) {
    let mut max_vol_idx = 0u32;
    let mut vol_end_from_index: HashMap<u32, u64> = HashMap::new();
    for e in entries {
        for c in &e.chunks {
            max_vol_idx = max_vol_idx.max(c.volume_idx);
            let end = c.offset + c.stored_size;
            let cur = vol_end_from_index.entry(c.volume_idx).or_insert(0);
            *cur = (*cur).max(end);
        }
    }
    while split_volume_path(archive_path, max_vol_idx + 1).exists() {
        max_vol_idx += 1;
    }

    let count = max_vol_idx as usize + 1;
    let mut lengths = vec![0u64; count];
    let mut inferred_split = 0u64;
    for (i, len_slot) in lengths.iter_mut().enumerate() {
        let vp = split_volume_path(archive_path, i as u32);
        *len_slot = match fs::metadata(vp) {
            Ok(meta) => meta.len(),
            Err(_) => vol_end_from_index.get(&(i as u32)).copied().unwrap_or(0),
        };
        if i + 1 < count {
            inferred_split = inferred_split.max(*len_slot);
        }
    }
    if inferred_split == 0 {
        inferred_split = u64::MAX;
    }
    (lengths, inferred_split)
}

fn archive_total_disk_size(archive_path: &Path, is_split: bool, fec_scheme: FecScheme) -> u64 {
    let mut total = fs::metadata(archive_path).map(|m| m.len()).unwrap_or(0);
    if !is_split {
        return total;
    }
    for i in 0u32.. {
        match fs::metadata(split_volume_path(archive_path, i)) {
            Ok(m) => total += m.len(),
            Err(_) => break,
        }
    }
    if fec_scheme == FecScheme::RsCauchy {
        for j in 0usize.. {
            match fs::metadata(split_fec_volume_path(archive_path, j)) {
                Ok(m) => total += m.len(),
                Err(_) => break,
            }
        }
    }
    total
}

fn replace_file(src: &Path, dst: &Path) -> Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    let _ = fs::remove_file(dst);
    fs::rename(src, dst)?;
    Ok(())
}

#[allow(dead_code)]
fn _touch(_: HashSet<u32>, _: &File) {}
