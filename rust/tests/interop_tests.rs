use std::fs;
use std::path::Path;
use std::process::Command;

use g3fc::{
    Archive, CHUNK_HEADER_SIZE, CreateOptions, EncryptionAlgorithm, FecScheme, Limits,
    MAIN_HEADER_SIZE, MIN_CHUNK_SIZE, MIN_KDF_ITERATIONS, MIN_KDF_MEMORY_KIB, OpenOptions,
};
use tempfile::TempDir;

#[test]
fn go_and_rust_interoperability() {
    let go_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("golang");
    if !go_dir.join("go.mod").exists() {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let payload_path = tmp.path().join("interop.bin");
    let mut payload = Vec::with_capacity(180 * 1024);
    for i in 0..(180 * 1024) {
        payload.push(((i * 31 + 7) & 0xFF) as u8);
    }
    fs::write(&payload_path, &payload).unwrap();

    // 1. Create encrypted + Zstd + Cauchy RS FEC archive with Go, then open/verify/corrupt/repair/extract in Rust.
    let go_arc = tmp.path().join("from_go.g3fc");
    let go_status = Command::new("go")
        .current_dir(&go_dir)
        .args([
            "run",
            "./cmd/g3fc",
            "create",
            "-o",
            go_arc.to_str().unwrap(),
            "-p",
            "interop-pw",
            "--encryption",
            "chacha",
            "--chunk-size",
            "64KiB",
            "--kdf-memory",
            "65536",
            "--kdf-iterations",
            "3",
            "--kdf-parallelism",
            "1",
            "--fec-scheme",
            "rs-cauchy",
            "--fec-data",
            "4",
            "--fec-parity",
            "2",
            "--fec-shard-size",
            "4KiB",
            payload_path.to_str().unwrap(),
        ])
        .output();

    let Ok(out) = go_status else {
        // Go toolchain not installed in this environment; skip cross-tool step.
        return;
    };
    assert!(
        out.status.success(),
        "go create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let ar = Archive::open(
        &go_arc,
        OpenOptions {
            password: b"interop-pw".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(ar.verify().unwrap().valid());
    assert_eq!(
        ar.read_file("interop.bin", Limits::default()).unwrap(),
        payload
    );
    drop(ar);

    // Corrupt a data byte in the Go-created archive and repair it in Rust using Cauchy RS parity!
    let mut raw = fs::read(&go_arc).unwrap();
    raw[MAIN_HEADER_SIZE + CHUNK_HEADER_SIZE + 50] ^= 0xFF;
    fs::write(&go_arc, &raw).unwrap();

    let rep = g3fc::repair_archive(
        &go_arc,
        OpenOptions {
            password: b"interop-pw".to_vec(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(rep.data_shards_repaired > 0);

    // 2. Create encrypted + Zstd + Cauchy RS FEC archive in Rust, then verify/extract with Go!
    let rust_arc = tmp.path().join("from_rust.g3fc");
    let opts = CreateOptions {
        chunk_size: MIN_CHUNK_SIZE,
        encryption: EncryptionAlgorithm::Aes256Gcm,
        password: b"interop-pw".to_vec(),
        kdf_memory_kib: MIN_KDF_MEMORY_KIB,
        kdf_iterations: MIN_KDF_ITERATIONS,
        kdf_parallelism: 1,
        fec_scheme: FecScheme::RsCauchy,
        fec_data_shards: 4,
        fec_parity_shards: 2,
        fec_shard_size: 4096,
        ..Default::default()
    };
    g3fc::create(&rust_arc, &[payload_path], opts).unwrap();

    let go_verify = Command::new("go")
        .current_dir(&go_dir)
        .args([
            "run",
            "./cmd/g3fc",
            "verify",
            "-p",
            "interop-pw",
            rust_arc.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        go_verify.status.success(),
        "go verify on Rust archive failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&go_verify.stdout),
        String::from_utf8_lossy(&go_verify.stderr)
    );

    let go_out_dir = tmp.path().join("go_extracted");
    let go_ext = Command::new("go")
        .current_dir(&go_dir)
        .args([
            "run",
            "./cmd/g3fc",
            "extract",
            "-o",
            go_out_dir.to_str().unwrap(),
            "-p",
            "interop-pw",
            rust_arc.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        go_ext.status.success(),
        "go extract on Rust archive failed: {}",
        String::from_utf8_lossy(&go_ext.stderr)
    );
    assert_eq!(fs::read(go_out_dir.join("interop.bin")).unwrap(), payload);
}
