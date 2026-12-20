//! G3PIX G3FC Archiver 2.0 library implementing the G3FC v2.0 (`g3fc-spec-02`) container format.
//!
//! # Features
//! - Memory-hard Argon2id key derivation (`>= 64 MiB`, `>= 3` iterations) and HKDF-SHA256 subkeys.
//! - Chunked AEAD encryption (`AES-256-GCM` and `ChaCha20-Poly1305`) with deterministic nonces and strict AAD.
//! - Per-chunk Zstandard compression applied prior to encryption.
//! - End-of-archive CBOR File Index (`g3fc-spec-02` Section 5) for O(1) reads and fast append.
//! - BLAKE3-256 integrity hashing on Main Header, Footer, and uncompressed file streams.
//! - Systematic Cauchy Reed-Solomon FEC over `GF(2^8)` (`0x11D`) for metadata and data/split volumes.
//! - Built-in anti-zipbomb and capability-confined (`cap-std`) path-traversal protections.
//!
//! # Quick Example
//! ```no_run
//! use std::path::PathBuf;
//! use g3fc::{Archive, CreateOptions, ExtractOptions, OpenOptions};
//!
//! let mut opts = CreateOptions::default();
//! opts.password = b"correct-horse-battery-staple".to_vec();
//! g3fc::create("backup.g3fc", &[PathBuf::from("./docs")], opts).unwrap();
//!
//! let ar = Archive::open("backup.g3fc", OpenOptions {
//!     password: b"correct-horse-battery-staple".to_vec(),
//!     ..Default::default()
//! }).unwrap();
//! ar.extract_all("./out", ExtractOptions::default()).unwrap();
//! ```

pub mod archive;
pub mod archive_edit;
pub mod archive_verify;
pub mod compress;
pub mod crypto;
pub mod error;
pub mod fec;
pub mod format;
pub mod index;
pub mod options;
pub mod path;
pub mod rs_cauchy;

pub use archive::{Archive, create, create_and_open_with_progress, create_with_progress};
pub use archive_verify::repair_archive;
pub use error::{G3fcError, Result};
pub use format::{
    CHUNK_HEADER_SIZE, ChunkHeader, FEC_HEADER_SIZE, FOOTER_SIZE, FecHeader, Footer,
    MAIN_HEADER_HASH_OFFSET, MAIN_HEADER_SIZE, MainHeader,
};
pub use index::{ChunkDescriptor, FileEntry};
pub use options::{
    AddOptions, ArchiveInfo, ArchiveSummary, CREATING_SYSTEM, CompressionAlgorithm, CreateOptions,
    DEFAULT_CHUNK_SIZE, DEFAULT_FEC_DATA_SHARDS, DEFAULT_FEC_PARITY_SHARDS, DEFAULT_FEC_SHARD_SIZE,
    EncryptionAlgorithm, EntryInfo, EntryPropertiesUpdate, EntryStatus, ExtractOptions,
    ExtractReport, FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR, FecScheme, FindOptions,
    KdfAlgorithm, Limits, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, MIN_KDF_ITERATIONS, MIN_KDF_MEMORY_KIB,
    MIN_KDF_PARALLELISM, OpenOptions, ProgressEvent, PurgeOptions, PurgeReport,
    RECOMMENDED_KDF_ITERATIONS, RECOMMENDED_KDF_MEMORY_KIB, RECOMMENDED_KDF_PARALLELISM,
    RepairReport, SOFTWARE_VERSION, TYPE_DIRECTORY, TYPE_FILE, TYPE_SYMLINK, VerifyReport,
};
