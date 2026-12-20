use std::fs;

use g3fc::{
    Archive, CHUNK_HEADER_SIZE, CreateOptions, EncryptionAlgorithm, FecScheme, Limits,
    MAIN_HEADER_SIZE, MIN_CHUNK_SIZE, MIN_KDF_ITERATIONS, MIN_KDF_MEMORY_KIB, OpenOptions,
    format::split_volume_path,
};
use tempfile::TempDir;

fn test_fec_opts(pw: &str, enc: EncryptionAlgorithm) -> CreateOptions {
    CreateOptions {
        chunk_size: MIN_CHUNK_SIZE,
        kdf_memory_kib: MIN_KDF_MEMORY_KIB,
        kdf_iterations: MIN_KDF_ITERATIONS,
        kdf_parallelism: 1,
        encryption: enc,
        password: pw.as_bytes().to_vec(),
        fec_scheme: FecScheme::RsCauchy,
        fec_data_shards: 6,
        fec_parity_shards: 2,
        fec_shard_size: 4096,
        ..Default::default()
    }
}

fn fill_data(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed ^ 0xA5A5_5A5A_1234_5678;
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
fn non_split_data_and_metadata_fec_repair() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("payload.bin");
    let orig = fill_data(200 * 1024, 99);
    fs::write(&src, &orig).unwrap();

    let arc = tmp.path().join("fec.g3fc");
    g3fc::create(
        &arc,
        &[src],
        test_fec_opts("fec-pw", EncryptionAlgorithm::Aes256Gcm),
    )
    .unwrap();

    let ar0 = Archive::open(
        &arc,
        OpenOptions {
            password: b"fec-pw".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();
    let idx_off = ar0.footer().file_index_offset as usize;
    drop(ar0);

    let mut raw = fs::read(&arc).unwrap();
    raw[12] ^= 0xFF;
    raw[idx_off + 5] ^= 0xA5;
    raw[MAIN_HEADER_SIZE + CHUNK_HEADER_SIZE + 100] ^= 0x5A;
    fs::write(&arc, &raw).unwrap();

    assert!(
        Archive::open(
            &arc,
            OpenOptions {
                password: b"fec-pw".to_vec(),
                ..Default::default()
            }
        )
        .is_err()
    );

    let rep = g3fc::repair_archive(
        &arc,
        OpenOptions {
            password: b"fec-pw".to_vec(),
            auto_repair_metadata: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(rep.header_repaired);
    assert!(rep.index_repaired);
    assert!(rep.data_shards_repaired > 0);

    let ar = Archive::open(
        &arc,
        OpenOptions {
            password: b"fec-pw".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        ar.read_file("payload.bin", Limits::default()).unwrap(),
        orig
    );
    assert!(ar.verify().unwrap().valid());
}

#[test]
fn split_archive_missing_volume_fec_repair() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("big.bin");
    let orig = fill_data(320 * 1024, 101);
    fs::write(&src, &orig).unwrap();

    let arc = tmp.path().join("split_fec.g3fc");
    let mut opts = test_fec_opts("split-fec-pw", EncryptionAlgorithm::ChaCha20Poly1305);
    opts.split_size = 80 * 1024;
    opts.fec_data_shards = 4;
    opts.fec_parity_shards = 2;

    let sum = g3fc::create(&arc, &[src], opts).unwrap();
    assert!(sum.volumes_created >= 3);

    fs::remove_file(split_volume_path(&arc, 1)).unwrap();
    let v2_path = split_volume_path(&arc, 2);
    let mut v2 = fs::read(&v2_path).unwrap();
    let mid = v2.len() / 2;
    v2[mid] ^= 0xFF;
    fs::write(&v2_path, &v2).unwrap();

    let rep = g3fc::repair_archive(
        &arc,
        OpenOptions {
            password: b"split-fec-pw".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.volumes_reconstructed, 2);

    let ar = Archive::open(
        &arc,
        OpenOptions {
            password: b"split-fec-pw".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ar.read_file("big.bin", Limits::default()).unwrap(), orig);
}
