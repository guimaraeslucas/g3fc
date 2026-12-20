use std::fs;

use g3fc::{
    AddOptions, Archive, ArchiveInfo, CompressionAlgorithm, CreateOptions, EncryptionAlgorithm,
    EntryPropertiesUpdate, EntryStatus, ExtractOptions, FindOptions, Footer, G3fcError, Limits,
    MAIN_HEADER_SIZE, MIN_CHUNK_SIZE, MIN_KDF_ITERATIONS, MIN_KDF_MEMORY_KIB, MainHeader,
    OpenOptions, PurgeOptions,
};
use tempfile::TempDir;

fn test_create_opts(pw: &str, enc: EncryptionAlgorithm) -> CreateOptions {
    CreateOptions {
        kdf_memory_kib: MIN_KDF_MEMORY_KIB,
        kdf_iterations: MIN_KDF_ITERATIONS,
        kdf_parallelism: 1,
        encryption: enc,
        password: pw.as_bytes().to_vec(),
        ..Default::default()
    }
}

fn fill_pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((x & 0xFF) as u8);
    }
    out
}

#[test]
fn binary_format_offsets_and_magic() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("hello.txt");
    fs::write(&src, b"G3FC v2 binary format test").unwrap();

    let arc = tmp.path().join("out.g3fc");
    g3fc::create(
        &arc,
        &[src],
        test_create_opts("pw", EncryptionAlgorithm::Aes256Gcm),
    )
    .unwrap();

    let raw = fs::read(&arc).unwrap();
    assert_eq!(&raw[0..4], b"G3FC");
    assert_eq!(&raw[raw.len() - 4..], b"G3CE");

    let hdr = MainHeader::parse(&raw[..MAIN_HEADER_SIZE]).unwrap();
    assert_eq!(hdr.format_version_major, 2);
    assert_eq!(hdr.format_version_minor, 0);
    assert_eq!(hdr.edit_version, 1);

    let ftr = Footer::parse(&raw[raw.len() - g3fc::FOOTER_SIZE..]).unwrap();
    assert_eq!(ftr.edit_version, hdr.edit_version);
}

#[test]
fn single_file_and_directory_round_trip() {
    let tmp = TempDir::new().unwrap();
    let single = tmp.path().join("single.bin");
    let single_data = fill_pseudo_random(150 * 1024, 42);
    fs::write(&single, &single_data).unwrap();

    let folder = tmp.path().join("project");
    let empty_dir = folder.join("empty_sub");
    let nested_dir = folder.join("nested").join("deep");
    fs::create_dir_all(&empty_dir).unwrap();
    fs::create_dir_all(&nested_dir).unwrap();

    let zero_file = folder.join("zero.txt");
    fs::write(&zero_file, b"").unwrap();
    let nested_file = nested_dir.join("notes.txt");
    let nested_content = "G3PIX G3FC Archiver 2.0!\n".repeat(500).into_bytes();
    fs::write(&nested_file, &nested_content).unwrap();

    let cases = [
        (
            "plain",
            CompressionAlgorithm::None,
            EncryptionAlgorithm::None,
            "",
        ),
        (
            "zstd_plain",
            CompressionAlgorithm::Zstd,
            EncryptionAlgorithm::None,
            "",
        ),
        (
            "zstd_aes",
            CompressionAlgorithm::Zstd,
            EncryptionAlgorithm::Aes256Gcm,
            "secret-aes",
        ),
        (
            "zstd_chacha",
            CompressionAlgorithm::Zstd,
            EncryptionAlgorithm::ChaCha20Poly1305,
            "secret-chacha",
        ),
    ];

    for (name, comp, enc, pw) in cases {
        let arc = tmp.path().join(format!("{name}.g3fc"));
        let mut opts = test_create_opts(pw, enc);
        opts.compression = comp;
        opts.chunk_size = MIN_CHUNK_SIZE;

        let sum = g3fc::create(&arc, &[single.clone(), folder.clone()], opts).unwrap();
        assert_eq!(sum.files_added, 3);
        assert_eq!(sum.dirs_added, 4);

        let ar = Archive::open(
            &arc,
            OpenOptions {
                password: pw.as_bytes().to_vec(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(ar.entries().len(), 7);

        let got_single = ar.read_file("single.bin", Limits::default()).unwrap();
        assert_eq!(got_single, single_data);
        let got_zero = ar.read_file("project/zero.txt", Limits::default()).unwrap();
        assert!(got_zero.is_empty());

        let out_dir = tmp.path().join(format!("out_{name}"));
        let rep = ar
            .extract_all(
                &out_dir,
                ExtractOptions {
                    preserve_timestamps: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(rep.files_extracted, 3);
        assert_eq!(
            fs::read(out_dir.join("project/nested/deep/notes.txt")).unwrap(),
            nested_content
        );
        assert!(out_dir.join("project/empty_sub").is_dir());

        let vr = ar.verify().unwrap();
        assert!(vr.valid(), "verify errors for {name}: {:?}", vr.errors);
    }
}

#[test]
fn fast_append_find_delete_restore_purge() {
    let tmp = TempDir::new().unwrap();
    let f1 = tmp.path().join("alpha.txt");
    let f2 = tmp.path().join("beta.log");
    let f3 = tmp.path().join("gamma.txt");
    fs::write(&f1, "ALPHA-".repeat(2000)).unwrap();
    fs::write(&f2, "BETA-".repeat(5000)).unwrap();
    fs::write(&f3, b"GAMMA-APPENDED").unwrap();

    let arc = tmp.path().join("lifecycle.g3fc");
    g3fc::create(
        &arc,
        &[f1, f2],
        test_create_opts("pw123", EncryptionAlgorithm::ChaCha20Poly1305),
    )
    .unwrap();

    let mut ar = Archive::open(
        &arc,
        OpenOptions {
            password: b"pw123".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();

    let orig_index_off = ar.footer().file_index_offset as usize;
    let orig_raw = fs::read(&arc).unwrap();
    let orig_data = orig_raw[MAIN_HEADER_SIZE..orig_index_off].to_vec();

    ar.add(
        &[f3],
        AddOptions {
            archive_prefix: "added".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ar.header().edit_version, 2);

    let after_add = fs::read(&arc).unwrap();
    assert_eq!(
        &after_add[MAIN_HEADER_SIZE..orig_index_off],
        orig_data.as_slice(),
        "fast append must not modify existing data chunks"
    );

    let found_sub = ar
        .find(&FindOptions {
            pattern: "BETA".into(),
            case_insensitive: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(found_sub.len(), 1);
    assert_eq!(found_sub[0].path, "beta.log");

    let found_re = ar
        .find(&FindOptions {
            pattern: r"\.txt$".into(),
            regex: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(found_re.len(), 2);

    let mut json_buf = Vec::new();
    ar.write_info_json(&mut json_buf).unwrap();
    let parsed: ArchiveInfo = serde_json::from_slice(&json_buf).unwrap();
    assert_eq!(parsed.entry_count, 3);
    assert_eq!(parsed.edit_version, 2);

    assert_eq!(
        ar.set_status(&["added/gamma.txt".into()], EntryStatus::Hidden)
            .unwrap(),
        1
    );
    assert_eq!(ar.list(&FindOptions::default()).unwrap().len(), 2);
    assert_eq!(
        ar.set_status(&["added/gamma.txt".into()], EntryStatus::Normal)
            .unwrap(),
        1
    );

    assert_eq!(ar.delete(&["beta.log".into()]).unwrap(), 1);
    assert!(matches!(
        ar.read_file("beta.log", Limits::default()),
        Err(G3fcError::EntryNotFound(_))
    ));
    assert_eq!(ar.restore(&["beta.log".into()], false).unwrap(), 1);
    assert_eq!(
        ar.read_file("beta.log", Limits::default()).unwrap().len(),
        25000
    );

    ar.delete(&["beta.log".into()]).unwrap();
    let pur = ar.purge(PurgeOptions::default()).unwrap();
    assert_eq!(pur.entries_removed, 1);
    assert_eq!(pur.entries_kept, 2);
    assert!(pur.new_size < pur.old_size);

    ar.update_entry_properties(
        "added/gamma.txt",
        EntryPropertiesUpdate {
            status: Some(EntryStatus::Hidden),
            permissions: Some(0o600),
            uid: Some(Some(1000)),
            gid: Some(Some(1000)),
            modification_time: Some(639_000_000_000_000_000),
        },
    )
    .unwrap();
    drop(ar);

    let ar2 = Archive::open(
        &arc,
        OpenOptions {
            password: b"pw123".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(ar2.verify().unwrap().valid());
    let gamma = ar2
        .entries()
        .iter()
        .find(|e| e.path == "added/gamma.txt")
        .unwrap();
    assert_eq!(gamma.status, EntryStatus::Hidden);
    assert_eq!(gamma.permissions, 0o600);
    assert_eq!(gamma.uid, Some(1000));
    assert_eq!(gamma.gid, Some(1000));
    assert_eq!(gamma.modification_time, 639_000_000_000_000_000);
    assert_eq!(
        ar2.read_file("added/gamma.txt", Limits::default()).unwrap(),
        b"GAMMA-APPENDED"
    );
}

#[test]
fn split_archive_full_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let p1 = tmp.path().join("part1.bin");
    let p2 = tmp.path().join("part2.bin");
    let p3 = tmp.path().join("part3.bin");
    let d1 = fill_pseudo_random(140 * 1024, 1);
    let d2 = fill_pseudo_random(140 * 1024, 2);
    let d3 = fill_pseudo_random(90 * 1024, 3);
    fs::write(&p1, &d1).unwrap();
    fs::write(&p2, &d2).unwrap();
    fs::write(&p3, &d3).unwrap();

    let arc = tmp.path().join("split.g3fc");
    let mut opts = test_create_opts("split-pw", EncryptionAlgorithm::Aes256Gcm);
    opts.chunk_size = MIN_CHUNK_SIZE;
    opts.split_size = 100 * 1024;

    let sum = g3fc::create(&arc, &[p1, p2], opts).unwrap();
    assert!(sum.volumes_created >= 3);

    let mut ar = Archive::open(
        &arc,
        OpenOptions {
            password: b"split-pw".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();
    ar.add(&[p3], AddOptions::default()).unwrap();

    assert_eq!(ar.read_file("part1.bin", Limits::default()).unwrap(), d1);
    assert_eq!(ar.read_file("part3.bin", Limits::default()).unwrap(), d3);

    ar.delete(&["part1.bin".into()]).unwrap();
    let pur = ar.purge(PurgeOptions::default()).unwrap();
    assert_eq!(pur.entries_removed, 1);
    assert!(pur.new_size < pur.old_size);

    let out_dir = tmp.path().join("split_out");
    ar.extract_all(&out_dir, ExtractOptions::default()).unwrap();
    assert_eq!(fs::read(out_dir.join("part2.bin")).unwrap(), d2);
    assert_eq!(fs::read(out_dir.join("part3.bin")).unwrap(), d3);
}
