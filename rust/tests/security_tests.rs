use std::fs;

use g3fc::{
    Archive, CreateOptions, EncryptionAlgorithm, ExtractOptions, FindOptions, G3fcError, Limits,
    MAIN_HEADER_HASH_OFFSET, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, MIN_KDF_ITERATIONS,
    MIN_KDF_MEMORY_KIB, OpenOptions,
};
use tempfile::TempDir;

fn test_opts(pw: &str, enc: EncryptionAlgorithm) -> CreateOptions {
    CreateOptions {
        chunk_size: MIN_CHUNK_SIZE,
        kdf_memory_kib: MIN_KDF_MEMORY_KIB,
        kdf_iterations: MIN_KDF_ITERATIONS,
        kdf_parallelism: 1,
        encryption: enc,
        password: pw.as_bytes().to_vec(),
        ..Default::default()
    }
}

#[test]
fn header_and_chunk_tamper_detection() {
    let tmp = TempDir::new().unwrap();
    let f1 = tmp.path().join("a.txt");
    let f2 = tmp.path().join("b.txt");
    fs::write(&f1, vec![b'A'; 70 * 1024]).unwrap();
    fs::write(&f2, vec![b'B'; 70 * 1024]).unwrap();

    let arc = tmp.path().join("tamper.g3fc");
    g3fc::create(
        &arc,
        &[f1, f2],
        test_opts("strong-pw", EncryptionAlgorithm::Aes256Gcm),
    )
    .unwrap();

    assert!(matches!(
        Archive::open(
            &arc,
            OpenOptions {
                password: b"wrong".to_vec(),
                ..Default::default()
            }
        ),
        Err(G3fcError::DecryptionFailed)
    ));

    // Modify header timestamp and recompute header_hash: File Index AAD must still reject it.
    let raw = fs::read(&arc).unwrap();
    let mut tampered_hdr = raw.clone();
    tampered_hdr[24] ^= 0x01;
    let sum = blake3::hash(&tampered_hdr[..MAIN_HEADER_HASH_OFFSET]);
    tampered_hdr[180..212].copy_from_slice(sum.as_bytes());
    let hdr_tamper_path = tmp.path().join("hdr_tamper.g3fc");
    fs::write(&hdr_tamper_path, &tampered_hdr).unwrap();

    assert!(matches!(
        Archive::open(
            &hdr_tamper_path,
            OpenOptions {
                password: b"strong-pw".to_vec(),
                ..Default::default()
            }
        ),
        Err(G3fcError::DecryptionFailed)
    ));

    // Tamper uncompressed_len inside chunk header: Data Chunk AAD must fail.
    let ar = Archive::open(
        &arc,
        OpenOptions {
            password: b"strong-pw".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();
    let entries = ar.list(&FindOptions::default()).unwrap();
    let first_chunk_off = entries[0].chunks[0].offset as usize;
    drop(ar);

    let mut tampered_chunk = raw;
    tampered_chunk[first_chunk_off + 4..first_chunk_off + 8]
        .copy_from_slice(&1234u32.to_le_bytes());
    let chunk_tamper_path = tmp.path().join("chunk_tamper.g3fc");
    fs::write(&chunk_tamper_path, &tampered_chunk).unwrap();

    let ar_t = Archive::open(
        &chunk_tamper_path,
        OpenOptions {
            password: b"strong-pw".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(
        ar_t.read_file("a.txt", Limits::default()),
        Err(G3fcError::DecryptionFailed)
    ));
}

#[test]
fn kdf_minimum_and_dos_protection() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("kdf.txt");
    fs::write(&src, b"kdf test").unwrap();
    let arc = tmp.path().join("weak_kdf.g3fc");

    let mut opts = CreateOptions {
        password: b"pw".to_vec(),
        encryption: EncryptionAlgorithm::Aes256Gcm,
        kdf_memory_kib: 1024,
        kdf_iterations: 1,
        kdf_parallelism: 1,
        ..Default::default()
    };

    assert!(matches!(
        g3fc::create(&arc, std::slice::from_ref(&src), opts.clone()),
        Err(G3fcError::InsecureKdf(_))
    ));

    opts.allow_insecure_kdf = true;
    g3fc::create(&arc, &[src], opts).unwrap();

    assert!(matches!(
        Archive::open(
            &arc,
            OpenOptions {
                password: b"pw".to_vec(),
                ..Default::default()
            }
        ),
        Err(G3fcError::InsecureKdf(_))
    ));

    let ar = Archive::open(
        &arc,
        OpenOptions {
            password: b"pw".to_vec(),
            allow_insecure_kdf: true,
            ..Default::default()
        },
    )
    .unwrap();
    drop(ar);

    assert!(matches!(
        Archive::open(
            &arc,
            OpenOptions {
                password: b"pw".to_vec(),
                allow_insecure_kdf: true,
                limits: Limits {
                    max_kdf_memory_kib: 512,
                    ..Default::default()
                },
                ..Default::default()
            }
        ),
        Err(G3fcError::ExcessiveKdf(_))
    ));
}

#[test]
fn zipbomb_mitigations() {
    let tmp = TempDir::new().unwrap();
    let bomb_src = tmp.path().join("zeros.bin");
    fs::write(&bomb_src, vec![0u8; 512 * 1024]).unwrap();

    let arc = tmp.path().join("bomb.g3fc");
    g3fc::create(&arc, &[bomb_src], test_opts("", EncryptionAlgorithm::None)).unwrap();

    let ar = Archive::open(&arc, OpenOptions::default()).unwrap();
    assert!(matches!(
        ar.read_file(
            "zeros.bin",
            Limits {
                max_compression_ratio: 50.0,
                ..Default::default()
            }
        ),
        Err(G3fcError::ZipBomb(_))
    ));

    assert!(matches!(
        ar.extract_all(
            tmp.path().join("out1"),
            ExtractOptions {
                limits: Limits {
                    max_file_size: 100 * 1024,
                    ..Default::default()
                },
                ..Default::default()
            }
        ),
        Err(G3fcError::ZipBomb(_))
    ));

    assert!(matches!(
        ar.extract_all(
            tmp.path().join("out2"),
            ExtractOptions {
                limits: Limits {
                    max_total_extract_size: 100 * 1024,
                    ..Default::default()
                },
                ..Default::default()
            }
        ),
        Err(G3fcError::ZipBomb(_))
    ));

    let first_chunk_off = ar.entries()[0].chunks[0].offset as usize;
    drop(ar);

    let raw = fs::read(&arc).unwrap();
    let mut forged_len = raw.clone();
    forged_len[first_chunk_off + 4..first_chunk_off + 8]
        .copy_from_slice(&(MAX_CHUNK_SIZE + 1).to_le_bytes());
    let forged_len_path = tmp.path().join("forged_len.g3fc");
    fs::write(&forged_len_path, &forged_len).unwrap();
    let ar_len = Archive::open(&forged_len_path, OpenOptions::default()).unwrap();
    assert!(matches!(
        ar_len.read_file("zeros.bin", Limits::default()),
        Err(G3fcError::ZipBomb(_))
    ));

    let mut forged_expand = raw.clone();
    forged_expand[first_chunk_off + 4..first_chunk_off + 8].copy_from_slice(&16u32.to_le_bytes());
    let forged_expand_path = tmp.path().join("forged_expand.g3fc");
    fs::write(&forged_expand_path, &forged_expand).unwrap();
    let ar_exp = Archive::open(&forged_expand_path, OpenOptions::default()).unwrap();
    assert!(matches!(
        ar_exp.read_file("zeros.bin", Limits::default()),
        Err(G3fcError::ZipBomb(_))
    ));

    let mut forged_hdr = raw;
    forged_hdr[108..112].copy_from_slice(&(MAX_CHUNK_SIZE + 1).to_le_bytes());
    let sum = blake3::hash(&forged_hdr[..MAIN_HEADER_HASH_OFFSET]);
    forged_hdr[180..212].copy_from_slice(sum.as_bytes());
    let forged_hdr_path = tmp.path().join("forged_hdr.g3fc");
    fs::write(&forged_hdr_path, &forged_hdr).unwrap();
    assert!(matches!(
        Archive::open(&forged_hdr_path, OpenOptions::default()),
        Err(G3fcError::InvalidChunkSize(_))
    ));
}

#[test]
fn path_traversal_and_symlinks() {
    assert!(matches!(
        g3fc::path::validate_archive_path("../evil.txt"),
        Err(G3fcError::PathTraversal(_))
    ));
    assert!(matches!(
        g3fc::path::validate_archive_path("/etc/passwd"),
        Err(G3fcError::PathTraversal(_))
    ));
    assert!(matches!(
        g3fc::path::validate_archive_path("C:\\evil.txt"),
        Err(G3fcError::PathTraversal(_))
    ));
    assert!(matches!(
        g3fc::path::validate_symlink_target("symtest/escape", "../../outside"),
        Err(G3fcError::PathTraversal(_))
    ));
    assert!(g3fc::path::validate_symlink_target("symtest/link.txt", "sub/target.txt").is_ok());

    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("symtest");
    fs::create_dir_all(src_dir.join("sub")).unwrap();
    fs::write(src_dir.join("sub").join("target.txt"), b"inside").unwrap();

    let escape_link = src_dir.join("escape");
    #[cfg(unix)]
    let sym_res = std::os::unix::fs::symlink("../../outside", &escape_link);
    #[cfg(windows)]
    let sym_res = std::os::windows::fs::symlink_file("..\\..\\outside", &escape_link);

    if let Err(err) = sym_res {
        #[cfg(windows)]
        if err.raw_os_error() == Some(1314) {
            return;
        }
        panic!("symlink creation failed: {err}");
    }

    let esc_arc = tmp.path().join("escape.g3fc");
    assert!(matches!(
        g3fc::create(
            &esc_arc,
            std::slice::from_ref(&src_dir),
            test_opts("", EncryptionAlgorithm::None)
        ),
        Err(G3fcError::PathTraversal(_))
    ));

    fs::remove_file(&escape_link).unwrap();
    let safe_link = src_dir.join("link.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink("sub/target.txt", &safe_link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file("sub\\target.txt", &safe_link).unwrap();

    let safe_arc = tmp.path().join("safe_sym.g3fc");
    g3fc::create(
        &safe_arc,
        &[src_dir],
        test_opts("", EncryptionAlgorithm::None),
    )
    .unwrap();

    let ar = Archive::open(&safe_arc, OpenOptions::default()).unwrap();
    let out_dir = tmp.path().join("sym_out");
    let rep = ar
        .extract_all(
            &out_dir,
            ExtractOptions {
                create_symlinks: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(rep.symlinks_created, 1);
    assert_eq!(
        fs::read_to_string(out_dir.join("symtest/link.txt")).unwrap(),
        "inside"
    );
}
