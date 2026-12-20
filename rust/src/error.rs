//! Error types returned by G3FC v2.0 archive operations.

use thiserror::Error;

/// Unified error type for all G3FC v2.0 library operations.
#[derive(Debug, Error)]
pub enum G3fcError {
    /// Header or footer magic signature is missing or invalid.
    #[error("g3fc: invalid magic number")]
    InvalidMagic,

    /// Container major or minor format version or algorithm ID is unsupported.
    #[error("g3fc: unsupported version or algorithm: {0}")]
    UnsupportedVersion(String),

    /// Main Header hash check or structural validation failed.
    #[error("g3fc: main header corrupted: {0}")]
    HeaderCorrupted(String),

    /// Footer magic, bounds, or hash check failed.
    #[error("g3fc: footer corrupted: {0}")]
    FooterCorrupted(String),

    /// Plaintext `chunk_size` is outside `[64 KiB, 64 MiB]`.
    #[error("g3fc: chunk_size {0} outside permitted bounds [65536, 67108864]")]
    InvalidChunkSize(u32),

    /// Argon2id parameters fall below RFC 9106 / G3FC v2.0 minimum security thresholds.
    #[error("g3fc: insecure KDF parameters: {0}")]
    InsecureKdf(String),

    /// Argon2id parameters exceed configured anti-DoS resource limits.
    #[error("g3fc: KDF parameters exceed configured limits: {0}")]
    ExcessiveKdf(String),

    /// An encrypted container was opened or created without a password.
    #[error("g3fc: password required for encrypted archive")]
    PasswordRequired,

    /// AEAD authentication failed due to a wrong password or data tampering.
    #[error("g3fc: decryption failed (wrong password or tampered data)")]
    DecryptionFailed,

    /// Decompressed data, compression ratio, or metadata size exceeded safe bounds.
    #[error("g3fc: decompression bomb or resource limit exceeded: {0}")]
    ZipBomb(String),

    /// Unsafe path, absolute path, traversal segment, or escaping symbolic link detected.
    #[error("g3fc: unsafe path or traversal detected: {0}")]
    PathTraversal(String),

    /// BLAKE3-256 content verification failed for an archived file.
    #[error("g3fc: blake3 hash mismatch for {0}")]
    HashMismatch(String),

    /// Forward Error Correction is not enabled on this archive.
    #[error("g3fc: forward error correction is not enabled")]
    FecUnavailable,

    /// Reed-Solomon FEC block header or shard layout is invalid.
    #[error("g3fc: forward error correction metadata corrupted: {0}")]
    FecCorrupted(String),

    /// Corruption exceeds the Reed-Solomon recovery capacity (`m` shards per stripe).
    #[error("g3fc: too many damaged shards to reconstruct: {0}")]
    TooManyMissingShards(String),

    /// Invalid split volume size configuration.
    #[error("g3fc: invalid split size: {0}")]
    InvalidSplitSize(String),

    /// Requested archive entry was not found.
    #[error("g3fc: entry not found: {0}")]
    EntryNotFound(String),

    /// Operation expected a regular file entry.
    #[error("g3fc: entry is not a regular file: {0}")]
    NotAFile(String),

    /// Caller supplied invalid options or arguments.
    #[error("g3fc: invalid argument: {0}")]
    InvalidArgument(String),

    /// Underlying filesystem or I/O error.
    #[error("g3fc: I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// CBOR serialization or deserialization error.
    #[error("g3fc: CBOR error: {0}")]
    Cbor(String),

    /// JSON serialization error.
    #[error("g3fc: JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Convenient `Result` alias using [`G3fcError`].
pub type Result<T> = std::result::Result<T, G3fcError>;
