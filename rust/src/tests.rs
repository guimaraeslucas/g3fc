use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use rand::RngCore;

use crate::index_update::{
    build_metadata_fec, encode_index_exact_size, is_split_archive, read_archive_metadata_verified,
    update_archive_index,
};
use crate::operations::{delete_files_in_archive, purge_archive, restore_files_in_archive};
use crate::stream_crypto::{AesGcmDecryptReader, AesGcmEncryptWriter};
use crate::stream_fec::{read_exact_at, write_all_at, write_fec_from_file};
use crate::{
    CreateArgs, ExtractArgs, ExtractSingleArgs, FileEntry, Footer, MainHeader, commands, constants,
    helpers, reader, writer,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "g3fc_rust_test_{}_{}",
            label,
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn deterministic_bytes(n: usize, seed: u8) -> Vec<u8> {
    let mut b = vec![0u8; n];
    let mut x: u32 = (seed as u32).wrapping_mul(1664525).wrapping_add(1013904223);
    for byte in &mut b {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        *byte = (x >> 24) as u8;
    }
    b
}

fn write_temp_file(dir: &Path, rel_path: &str, data: &[u8]) -> PathBuf {
    let full = dir.join(rel_path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&full, data).unwrap();
    full
}

fn make_create_args(
    inputs: Vec<PathBuf>,
    output: PathBuf,
    password: Option<&str>,
    global_compression: bool,
    fec_level: u8,
) -> CreateArgs {
    CreateArgs {
        input_paths: inputs,
        output,
        password: password.map(|s| s.to_string()),
        compression_level: 6,
        global_compression,
        fec_level,
        split: None,
    }
}

fn assert_archive_spec_valid(
    archive_path: &Path,
    password: Option<&str>,
    expected_edit_version: u32,
) -> (Vec<FileEntry>, MainHeader, Footer) {
    let (file_index, header, footer, _) =
        read_archive_metadata_verified(archive_path, password).expect("verified metadata");

    let ver_major = header.format_version_major;
    let ver_minor = header.format_version_minor;
    let edit_ver = header.edit_version;
    assert_eq!((ver_major, ver_minor), (1, 0));
    assert_eq!(edit_ver, expected_edit_version);

    let file_len = fs::metadata(archive_path).unwrap().len();
    let mut f = File::open(archive_path).unwrap();

    let idx_off = header.file_index_offset;
    let idx_len = header.file_index_length;
    let fec_off = header.fec_data_offset;
    let fec_len = header.fec_data_length;
    let meta_fec_off = footer.metadata_fec_block_offset;
    let meta_fec_len = footer.metadata_fec_block_length;
    let fec_scheme = header.fec_scheme;
    let fec_level = header.fec_level;

    if is_split_archive(&header) {
        let expected_size = constants::HEADER_SIZE + idx_len + meta_fec_len + constants::FOOTER_SIZE;
        assert_eq!(file_len, expected_size, "split archive size mismatch");
    } else {
        assert!(fec_off >= idx_off + idx_len, "invalid fec_data_offset");
        let expected_meta_off = fec_off + fec_len;
        assert_eq!(meta_fec_off, expected_meta_off, "MetadataFECBlockOffset mismatch");
        let expected_size = expected_meta_off + meta_fec_len + constants::FOOTER_SIZE;
        assert_eq!(file_len, expected_size, "non-split archive size mismatch");

        let data_start = idx_off + idx_len;
        let data_len = fec_off - data_start;
        if fec_scheme == 1 && data_len > 0 {
            let mut data_bytes = vec![0u8; data_len as usize];
            read_exact_at(&mut f, data_start, &mut data_bytes).unwrap();
            let expected_data_fec = helpers::create_fec(&data_bytes, fec_level).unwrap();
            let mut actual_data_fec = vec![0u8; fec_len as usize];
            read_exact_at(&mut f, fec_off, &mut actual_data_fec).unwrap();
            assert_eq!(actual_data_fec, expected_data_fec, "Data FEC mismatch");
        }
    }

    // Verify Metadata FEC bit-for-bit on mutated archives (edit_version >= 2) where HeaderChecksum=0
    // is computed against the exact final ModificationTimestamp.
    if fec_scheme == 1 && edit_ver >= 2 {
        let uncompressed_cbor = serde_cbor::to_vec(&file_index).unwrap();
        let expected_meta_fec = build_metadata_fec(&header, &uncompressed_cbor).unwrap();
        let mut actual_meta_fec = vec![0u8; meta_fec_len as usize];
        read_exact_at(&mut f, meta_fec_off, &mut actual_meta_fec).unwrap();
        assert_eq!(actual_meta_fec, expected_meta_fec, "Metadata FEC mismatch");
    }

    (file_index, header, footer)
}

#[test]
fn test_stream_aes_gcm_equivalence_and_tamper() {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);

    let sizes = [0usize, 1, 15, 16, 17, 1024, 65536, 1_500_000];
    let tmp = TempDir::new("aes_gcm");

    for sz in sizes {
        let plain = deterministic_bytes(sz, (sz & 0xFF) as u8);

        // 1. encrypt_aes_gcm -> AesGcmDecryptReader
        let enc_payload = helpers::encrypt_aes_gcm(&plain, &key).unwrap();
        let p1 = tmp.path().join(format!("enc1_{}.bin", sz));
        fs::write(&p1, &enc_payload).unwrap();
        let mut f1 = File::open(&p1).unwrap();
        let mut dr = AesGcmDecryptReader::new(&mut f1, 0, enc_payload.len() as u64, &key).unwrap();
        let mut got = Vec::new();
        dr.read_to_end(&mut got).unwrap();
        assert_eq!(got, plain, "decrypted mismatch for size {}", sz);

        // 2. AesGcmEncryptWriter -> decrypt_aes_gcm (with non-zero offset)
        let p2 = tmp.path().join(format!("enc2_{}.bin", sz));
        let mut f2 = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&p2)
            .unwrap();
        const OFF: u64 = 123;
        let mut ew = AesGcmEncryptWriter::new(&mut f2, OFF, &key).unwrap();
        let mut pos = 0usize;
        let step = 3333usize;
        while pos < plain.len() {
            let end = (pos + step).min(plain.len());
            std::io::Write::write_all(&mut ew, &plain[pos..end]).unwrap();
            pos = end;
        }
        let written_len = ew.finish().unwrap();
        let mut payload2 = vec![0u8; written_len as usize];
        read_exact_at(&mut f2, OFF, &mut payload2).unwrap();

        let got2 = helpers::decrypt_aes_gcm(&payload2, &key).unwrap();
        assert_eq!(got2, plain, "AesGcmEncryptWriter roundtrip mismatch for size {}", sz);

        // 3. Tamper detection (wrong key, flipped nonce/tag/ciphertext)
        let mut wrong_key = key;
        wrong_key[0] ^= 0xFF;
        let mut ft = File::open(&p1).unwrap();
        assert!(
            AesGcmDecryptReader::new(&mut ft, 0, enc_payload.len() as u64, &wrong_key).is_err(),
            "expected wrong key error for size {}",
            sz
        );

        for flip_idx in [0usize, constants::AES_NONCE_SIZE, enc_payload.len() - 1] {
            let mut corrupted = enc_payload.clone();
            corrupted[flip_idx] ^= 0x01;
            let pc = tmp.path().join(format!("tamper_{}_{}.bin", sz, flip_idx));
            fs::write(&pc, &corrupted).unwrap();
            let mut fc = File::open(&pc).unwrap();
            assert!(
                AesGcmDecryptReader::new(&mut fc, 0, corrupted.len() as u64, &key).is_err(),
                "expected tamper error at byte {} for size {}",
                flip_idx,
                sz
            );
        }
    }
}

#[test]
fn test_write_fec_from_file_equivalence() {
    let tmp = TempDir::new("fec");
    let sizes = [1usize, 254, 255, 1000, 50000, 300000];
    let levels = [5u8, 10, 25, 50];

    for sz in sizes {
        let data = deterministic_bytes(sz, (sz & 0xFF) as u8);
        for lvl in levels {
            let expected = helpers::create_fec(&data, lvl).unwrap();
            let p = tmp.path().join(format!("fec_{}_{}.bin", sz, lvl));
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&p)
                .unwrap();
            const DATA_OFF: u64 = 77;
            write_all_at(&mut f, DATA_OFF, &data).unwrap();
            let fec_off = DATA_OFF + sz as u64;
            let fec_len = write_fec_from_file(&mut f, DATA_OFF, sz as u64, fec_off, lvl).unwrap();
            let mut actual = vec![0u8; fec_len as usize];
            read_exact_at(&mut f, fec_off, &mut actual).unwrap();
            assert_eq!(actual, expected, "FEC mismatch for size={} level={}", sz, lvl);
        }
    }
}

#[test]
fn test_encode_index_exact_size() {
    for count in [0usize, 1, 5, 30] {
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            entries.push(FileEntry {
                path: format!("folder_{}/file_{:03}.txt", i % 4, i),
                entry_type: "file".to_string(),
                uuid: deterministic_bytes(16, (i + 1) as u8),
                creation_time: helpers::get_net_ticks_now(),
                modification_time: helpers::get_net_ticks_now(),
                permissions: 0o644,
                status: constants::STATUS_NORMAL,
                original_filename: format!("file_{:03}.txt", i),
                uncompressed_size: (1000 + i * 137) as u64,
                checksum: (i + 100) as u32,
                data_offset: (i * 512) as u64,
                data_size: 512,
                compression: 1,
                block_file_index: 0,
                chunk_group_id: Vec::new(),
                chunk_index: 0,
                total_chunks: 1,
            });
        }
        let raw_cbor = serde_cbor::to_vec(&entries).unwrap();
        let base = zstd::encode_all(&*raw_cbor, 3).unwrap();

        let deltas: &[usize] = if count == 0 {
            // For a 1-byte empty CBOR array, libzstd produces a 10-byte minimal Raw frame;
            // all sizes >= +6 (plus +0, +3, +4) are representable in RFC 8878.
            &[0, 3, 4, 6, 7, 8, 9, 10, 11, 45, 100]
        } else {
            &[0, 3, 4, 5, 6, 7, 11, 45, 100]
        };

        for &delta in deltas {
            let target = base.len() + delta;
            let encoded = encode_index_exact_size(&raw_cbor, target)
                .unwrap()
                .unwrap_or_else(|| panic!("expected exact fit count={} base={} delta={}", count, base.len(), delta));
            assert_eq!(encoded.len(), target);
            let decoded = zstd::decode_all(&*encoded).unwrap();
            assert_eq!(decoded, raw_cbor);
        }
    }
}

#[test]
fn test_delete_restore_non_split_in_place_and_data_untouched() {
    let tmp = TempDir::new("del_restore_inplace");
    let src_dir = tmp.path().join("src");
    let archive_path = tmp.path().join("test.g3fc");

    let f1_data = deterministic_bytes(4096, 11);
    let f2_data = deterministic_bytes(8192, 22);
    let f3_data = deterministic_bytes(2048, 33);
    write_temp_file(&src_dir, "alpha.txt", &f1_data);
    write_temp_file(&src_dir, "sub/beta.bin", &f2_data);
    write_temp_file(&src_dir, "tail.dat", &f3_data);

    let args = make_create_args(vec![src_dir], archive_path.clone(), None, false, 0);
    writer::create_archive(&args).unwrap();

    let (_, hdr_before, _) = assert_archive_spec_valid(&archive_path, None, 1);
    let data_start = hdr_before.file_index_offset + hdr_before.file_index_length;
    let data_len = hdr_before.fec_data_offset - data_start;
    let mut raw_data_before = vec![0u8; data_len as usize];
    read_exact_at(&mut File::open(&archive_path).unwrap(), data_start, &mut raw_data_before).unwrap();

    // Delete middle file
    delete_files_in_archive(&archive_path, None, &["src/sub/beta.bin".to_string()]).unwrap();
    let (idx_after_del, hdr_after_del, _) = assert_archive_spec_valid(&archive_path, None, 2);
    let idx_len_before = hdr_before.file_index_length;
    let idx_len_after = hdr_after_del.file_index_length;
    assert_eq!(idx_len_after, idx_len_before, "expected in-place delete");

    let mut raw_data_after_del = vec![0u8; data_len as usize];
    read_exact_at(
        &mut File::open(&archive_path).unwrap(),
        hdr_after_del.file_index_offset + hdr_after_del.file_index_length,
        &mut raw_data_after_del,
    )
    .unwrap();
    assert_eq!(raw_data_before, raw_data_after_del, "File Data Block bytes changed during delete");

    let beta_status = idx_after_del
        .iter()
        .find(|e| e.path == "src/sub/beta.bin")
        .unwrap()
        .status;
    assert_eq!(beta_status, constants::STATUS_DELETED);

    // ExtractArchive skips deleted; ExtractSingleFile rejects deleted
    let out1 = tmp.path().join("out1");
    fs::create_dir_all(&out1).unwrap();
    reader::extract_archive(&ExtractArgs {
        archive_path: archive_path.clone(),
        output: out1.clone(),
        password: None,
    })
    .unwrap();
    assert!(!out1.join("src/sub/beta.bin").exists());
    assert_eq!(fs::read(out1.join("src/alpha.txt")).unwrap(), f1_data);
    assert!(
        commands::extract_single_file(&ExtractSingleArgs {
            archive_path: archive_path.clone(),
            file_in_archive: "src/sub/beta.bin".to_string(),
            output: out1,
            password: None,
        })
        .is_err()
    );

    // Restore deleted file
    restore_files_in_archive(&archive_path, None, &["src/sub/beta.bin".to_string()], false).unwrap();
    assert_archive_spec_valid(&archive_path, None, 3);

    let out2 = tmp.path().join("out2");
    fs::create_dir_all(&out2).unwrap();
    reader::extract_archive(&ExtractArgs {
        archive_path,
        output: out2.clone(),
        password: None,
    })
    .unwrap();
    assert_eq!(fs::read(out2.join("src/sub/beta.bin")).unwrap(), f2_data);
}

#[test]
fn test_purge_non_split_tail_fast_path_and_middle_compaction() {
    let tmp = TempDir::new("purge_tail_mid");
    let src_dir = tmp.path().join("src");
    let archive_path = tmp.path().join("purge.g3fc");

    let a_data = deterministic_bytes(16384, 1);
    let b_data = deterministic_bytes(16384, 2);
    let c_data = deterministic_bytes(32768, 3);
    write_temp_file(&src_dir, "a.bin", &a_data);
    write_temp_file(&src_dir, "b.bin", &b_data);
    write_temp_file(&src_dir, "c.bin", &c_data);

    let args = make_create_args(vec![src_dir], archive_path.clone(), None, false, 0);
    writer::create_archive(&args).unwrap();
    let size_orig = fs::metadata(&archive_path).unwrap().len();

    // Delete tail file and purge (tail-truncate fast path)
    delete_files_in_archive(&archive_path, None, &["src/c.bin".to_string()]).unwrap();
    purge_archive(&archive_path, None, &[], 6).unwrap();
    let (idx1, _, _) = assert_archive_spec_valid(&archive_path, None, 3);
    assert_eq!(idx1.len(), 2);
    let size_after_tail = fs::metadata(&archive_path).unwrap().len();
    assert!(size_after_tail < size_orig);

    // Delete head file and purge (streaming compaction path)
    delete_files_in_archive(&archive_path, None, &["src/a.bin".to_string()]).unwrap();
    purge_archive(&archive_path, None, &[], 6).unwrap();
    let (idx2, _, _) = assert_archive_spec_valid(&archive_path, None, 5);
    assert_eq!(idx2.len(), 1);
    assert_eq!(idx2[0].path, "src/b.bin");
    assert_eq!(idx2[0].data_offset, 0);
    let size_after_head = fs::metadata(&archive_path).unwrap().len();
    assert!(size_after_head < size_after_tail);

    let out = tmp.path().join("out");
    fs::create_dir_all(&out).unwrap();
    reader::extract_archive(&ExtractArgs {
        archive_path,
        output: out.clone(),
        password: None,
    })
    .unwrap();
    assert_eq!(fs::read(out.join("src/b.bin")).unwrap(), b_data);
}

#[test]
fn test_delete_restore_purge_non_split_modes() {
    let modes = [
        ("GlobalComp", true, None, 0u8),
        ("Encrypted", false, Some("S3cretPass!"), 0u8),
        ("EncryptedGlobalCompFEC", true, Some("S3cretPass!"), 15u8),
    ];

    for (name, gc, pw, fec) in modes {
        let tmp = TempDir::new(&format!("mode_{}", name));
        let src_dir = tmp.path().join("src");
        let archive_path = tmp.path().join("mode.g3fc");

        let d1 = deterministic_bytes(12000, 10);
        let d2 = deterministic_bytes(24000, 20);
        let d3 = deterministic_bytes(18000, 30);
        write_temp_file(&src_dir, "one.dat", &d1);
        write_temp_file(&src_dir, "two.dat", &d2);
        write_temp_file(&src_dir, "three.dat", &d3);

        let args = make_create_args(vec![src_dir], archive_path.clone(), pw, gc, fec);
        writer::create_archive(&args).unwrap();

        delete_files_in_archive(&archive_path, pw, &["src/two.dat".to_string()]).unwrap();
        assert_archive_spec_valid(&archive_path, pw, 2);

        restore_files_in_archive(&archive_path, pw, &["src/two.dat".to_string()], false).unwrap();
        assert_archive_spec_valid(&archive_path, pw, 3);

        delete_files_in_archive(&archive_path, pw, &["src/two.dat".to_string()]).unwrap();
        assert_archive_spec_valid(&archive_path, pw, 4);

        purge_archive(&archive_path, pw, &[], 6).unwrap();
        let (idx, _, _) = assert_archive_spec_valid(&archive_path, pw, 5);
        assert_eq!(idx.len(), 2);

        let out = tmp.path().join("out");
        fs::create_dir_all(&out).unwrap();
        reader::extract_archive(&ExtractArgs {
            archive_path,
            output: out.clone(),
            password: pw.map(|s| s.to_string()),
        })
        .unwrap();
        assert_eq!(fs::read(out.join("src/one.dat")).unwrap(), d1);
        assert_eq!(fs::read(out.join("src/three.dat")).unwrap(), d3);
        assert!(!out.join("src/two.dat").exists());
    }
}

#[test]
fn test_delete_restore_purge_split_archive() {
    for encrypted in [false, true] {
        let (pw, gc, fec) = if encrypted {
            (Some("split-secret"), true, 10u8)
        } else {
            (None, false, 0u8)
        };
        let tmp = TempDir::new(if encrypted { "split_enc" } else { "split_plain" });
        let src_dir = tmp.path().join("src");
        let archive_path = tmp.path().join("split.g3fc");

        let d1 = deterministic_bytes(1000, 41);
        let d2 = deterministic_bytes(1000, 42);
        let d3 = deterministic_bytes(1000, 43);
        write_temp_file(&src_dir, "01.bin", &d1);
        write_temp_file(&src_dir, "02.bin", &d2);
        write_temp_file(&src_dir, "03.bin", &d3);

        let args = make_create_args(vec![src_dir], archive_path.clone(), pw, gc, fec);
        writer::create_archive_with_split_bytes(&args, Some(1024)).unwrap();

        let b0_path = PathBuf::from(format!("{}0", archive_path.display()));
        let b0_before = fs::read(&b0_path).unwrap();

        delete_files_in_archive(&archive_path, pw, &["src/02.bin".to_string()]).unwrap();
        assert_archive_spec_valid(&archive_path, pw, 2);
        assert_eq!(fs::read(&b0_path).unwrap(), b0_before, "block 0 touched during delete");

        restore_files_in_archive(&archive_path, pw, &["src/02.bin".to_string()], false).unwrap();
        assert_archive_spec_valid(&archive_path, pw, 3);

        delete_files_in_archive(&archive_path, pw, &["src/02.bin".to_string()]).unwrap();
        purge_archive(&archive_path, pw, &[], 6).unwrap();

        let (idx, _, _) = assert_archive_spec_valid(&archive_path, pw, 5);
        assert!(idx.iter().all(|e| e.path != "src/02.bin"));

        let max_blk = idx.iter().map(|e| e.block_file_index).max().unwrap_or(0);
        let stale_blk = PathBuf::from(format!("{}{}", archive_path.display(), max_blk + 1));
        assert!(!stale_blk.exists(), "stale split block still exists");

        let out = tmp.path().join("out");
        fs::create_dir_all(&out).unwrap();
        reader::extract_archive(&ExtractArgs {
            archive_path,
            output: out.clone(),
            password: pw.map(|s| s.to_string()),
        })
        .unwrap();
        assert_eq!(fs::read(out.join("src/01.bin")).unwrap(), d1);
        assert_eq!(fs::read(out.join("src/03.bin")).unwrap(), d3);
    }
}

#[test]
fn test_split_archive_empty_middle_block_removal() {
    let tmp = TempDir::new("split_mid_empty");
    let src_dir = tmp.path().join("src");
    let archive_path = tmp.path().join("mid_empty.g3fc");

    let d1 = deterministic_bytes(1000, 51);
    let d2 = deterministic_bytes(2200, 52);
    let d3 = deterministic_bytes(1000, 53);
    write_temp_file(&src_dir, "01.bin", &d1);
    write_temp_file(&src_dir, "02.bin", &d2);
    write_temp_file(&src_dir, "03.bin", &d3);

    let args = make_create_args(vec![src_dir], archive_path.clone(), None, false, 0);
    writer::create_archive_with_split_bytes(&args, Some(1050)).unwrap();

    let (idx0, _, _) = assert_archive_spec_valid(&archive_path, None, 1);
    let max_old_blk = idx0.iter().map(|e| e.block_file_index).max().unwrap();
    let kept_old_blocks: HashSet<u32> = idx0
        .iter()
        .filter(|e| e.path != "src/02.bin")
        .map(|e| e.block_file_index)
        .collect();
    assert!(max_old_blk >= 3);
    assert!((kept_old_blocks.len() as u32) < max_old_blk + 1);

    let last_old_bytes = fs::read(format!("{}{}", archive_path.display(), max_old_blk)).unwrap();

    delete_files_in_archive(&archive_path, None, &["src/02.bin".to_string()]).unwrap();
    purge_archive(&archive_path, None, &[], 6).unwrap();

    let (idx_after, _, _) = assert_archive_spec_valid(&archive_path, None, 3);
    let max_new_blk = idx_after.iter().map(|e| e.block_file_index).max().unwrap();
    assert_eq!(max_new_blk, kept_old_blocks.len() as u32 - 1);
    assert!(!PathBuf::from(format!("{}{}", archive_path.display(), max_old_blk)).exists());

    let last_new_bytes = fs::read(format!("{}{}", archive_path.display(), max_new_blk)).unwrap();
    assert_eq!(last_old_bytes, last_new_bytes);

    let out = tmp.path().join("out");
    fs::create_dir_all(&out).unwrap();
    reader::extract_archive(&ExtractArgs {
        archive_path,
        output: out.clone(),
        password: None,
    })
    .unwrap();
    assert_eq!(fs::read(out.join("src/01.bin")).unwrap(), d1);
    assert_eq!(fs::read(out.join("src/03.bin")).unwrap(), d3);
}

#[test]
fn test_directory_prefix_explicit_purge_and_empty_archive() {
    let tmp = TempDir::new("dir_prefix_empty");
    let src_dir = tmp.path().join("root");
    let archive_path = tmp.path().join("dirs.g3fc");

    let f1 = deterministic_bytes(1500, 61);
    let f2 = deterministic_bytes(2500, 62);
    let f3 = deterministic_bytes(3500, 63);
    write_temp_file(&src_dir, "docs/a.txt", &f1);
    write_temp_file(&src_dir, "docs/sub/b.txt", &f2);
    write_temp_file(&src_dir, "keep.txt", &f3);

    let args = make_create_args(vec![src_dir], archive_path.clone(), None, false, 0);
    writer::create_archive(&args).unwrap();

    // Delete directory prefix "root/docs"
    delete_files_in_archive(&archive_path, None, &["root/docs".to_string()]).unwrap();
    let (idx, _, _) = assert_archive_spec_valid(&archive_path, None, 2);
    for e in &idx {
        if e.path == "root/keep.txt" {
            assert_eq!(e.status, constants::STATUS_NORMAL);
        } else {
            assert_eq!(e.status, constants::STATUS_DELETED);
        }
    }

    // Explicit target purge of root/keep.txt MUST preserve deleted root/docs/* entries
    purge_archive(&archive_path, None, &["root/keep.txt".to_string()], 6).unwrap();
    let (idx2, _, _) = assert_archive_spec_valid(&archive_path, None, 3);
    assert_eq!(idx2.len(), 2);

    // Restore --all
    restore_files_in_archive(&archive_path, None, &[], true).unwrap();
    assert_archive_spec_valid(&archive_path, None, 4);
    let out = tmp.path().join("out");
    fs::create_dir_all(&out).unwrap();
    reader::extract_archive(&ExtractArgs {
        archive_path: archive_path.clone(),
        output: out.clone(),
        password: None,
    })
    .unwrap();
    assert_eq!(fs::read(out.join("root/docs/a.txt")).unwrap(), f1);
    assert_eq!(fs::read(out.join("root/docs/sub/b.txt")).unwrap(), f2);

    // Purge all remaining entries -> valid empty archive
    delete_files_in_archive(&archive_path, None, &["root/docs".to_string()]).unwrap();
    purge_archive(&archive_path, None, &[], 6).unwrap();
    let (idx_empty, _, _) = assert_archive_spec_valid(&archive_path, None, 6);
    assert!(idx_empty.is_empty());

    let out_empty = tmp.path().join("out_empty");
    fs::create_dir_all(&out_empty).unwrap();
    reader::extract_archive(&ExtractArgs {
        archive_path,
        output: out_empty,
        password: None,
    })
    .unwrap();
}

#[test]
fn test_index_growth_streaming_fallback() {
    let tmp = TempDir::new("idx_growth");
    let src_dir = tmp.path().join("src");
    let archive_path = tmp.path().join("growth.g3fc");

    let f_data = deterministic_bytes(4096, 77);
    write_temp_file(&src_dir, "item.bin", &f_data);

    let args = make_create_args(vec![src_dir], archive_path.clone(), None, false, 10);
    writer::create_archive(&args).unwrap();

    let (mut idx, hdr, _, _) = read_archive_metadata_verified(&archive_path, None).unwrap();
    let mut extra = idx[0].clone();
    extra.path = "extra_long_incompressible_path_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_!@#$%^&*()_+".to_string();
    extra.data_size = 0;
    extra.uncompressed_size = 0;
    idx.push(extra);

    let in_place = update_archive_index(&archive_path, hdr, &idx, None).unwrap();
    assert!(!in_place, "expected streaming fallback when index grew");

    let (idx_after, _, _) = assert_archive_spec_valid(&archive_path, None, 2);
    assert_eq!(idx_after.len(), 2);

    let out = tmp.path().join("out");
    fs::create_dir_all(&out).unwrap();
    commands::extract_single_file(&ExtractSingleArgs {
        archive_path,
        file_in_archive: "src/item.bin".to_string(),
        output: out.clone(),
        password: None,
    })
    .unwrap();
    assert_eq!(fs::read(out.join("src/item.bin")).unwrap(), f_data);
}

#[test]
fn test_zero_byte_file_handling() {
    let tmp = TempDir::new("zero_byte");
    let src_dir = tmp.path().join("src");
    let archive_path = tmp.path().join("zero.g3fc");

    write_temp_file(&src_dir, "empty.txt", &[]);
    let non_empty = deterministic_bytes(2048, 88);
    write_temp_file(&src_dir, "full.bin", &non_empty);

    let args = make_create_args(vec![src_dir], archive_path.clone(), None, false, 0);
    writer::create_archive_with_split_bytes(&args, Some(1024)).unwrap();

    delete_files_in_archive(&archive_path, None, &["src/full.bin".to_string()]).unwrap();
    purge_archive(&archive_path, None, &[], 6).unwrap();

    let (idx, _, _) = assert_archive_spec_valid(&archive_path, None, 3);
    assert_eq!(idx.len(), 1);
    assert_eq!(idx[0].path, "src/empty.txt");

    let out = tmp.path().join("out");
    fs::create_dir_all(&out).unwrap();
    reader::extract_archive(&ExtractArgs {
        archive_path,
        output: out.clone(),
        password: None,
    })
    .unwrap();
    assert_eq!(fs::read(out.join("src/empty.txt")).unwrap().len(), 0);
}
