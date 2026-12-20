//! Configuration options, protocol constants, and structured operation reports.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// UTF-8 creating system identifier written into the Main Header.
pub const CREATING_SYSTEM: &str = "G3PIX G3FC Archiver 2.0";
/// UTF-8 software version written into the Main Header.
pub const SOFTWARE_VERSION: &str = "2.0.0";

/// G3FC major format version specified by `g3fc-spec-02`.
pub const FORMAT_VERSION_MAJOR: u16 = 2;
/// G3FC minor format version specified by `g3fc-spec-02`.
pub const FORMAT_VERSION_MINOR: u16 = 0;

/// Minimum allowed plaintext chunk size (64 KiB).
pub const MIN_CHUNK_SIZE: u32 = 65_536;
/// Default plaintext chunk size (4 MiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 4 * 1024 * 1024;
/// Maximum allowed plaintext chunk size (64 MiB).
pub const MAX_CHUNK_SIZE: u32 = 64 * 1024 * 1024;

/// Minimum permitted Argon2id memory cost in KiB (64 MiB).
pub const MIN_KDF_MEMORY_KIB: u32 = 65_536;
/// Recommended Argon2id memory cost in KiB (256 MiB).
pub const RECOMMENDED_KDF_MEMORY_KIB: u32 = 262_144;
/// Minimum permitted Argon2id time cost.
pub const MIN_KDF_ITERATIONS: u32 = 3;
/// Recommended Argon2id time cost.
pub const RECOMMENDED_KDF_ITERATIONS: u32 = 4;
/// Minimum permitted Argon2id lane count.
pub const MIN_KDF_PARALLELISM: u32 = 1;
/// Recommended Argon2id lane count.
pub const RECOMMENDED_KDF_PARALLELISM: u32 = 4;

/// Default Reed-Solomon shard length `S` in bytes (64 KiB).
pub const DEFAULT_FEC_SHARD_SIZE: u32 = 65_536;
/// Default Reed-Solomon data shard count `k`.
pub const DEFAULT_FEC_DATA_SHARDS: u8 = 10;
/// Default Reed-Solomon parity shard count `m`.
pub const DEFAULT_FEC_PARITY_SHARDS: u8 = 2;

/// `FileEntry` type string for regular files.
pub const TYPE_FILE: &str = "file";
/// `FileEntry` type string for directories.
pub const TYPE_DIRECTORY: &str = "directory";
/// `FileEntry` type string for symbolic links.
pub const TYPE_SYMLINK: &str = "symlink";

/// Chunk and File Index compression algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum CompressionAlgorithm {
    /// Store chunks and index without compression.
    None = 0,
    /// Compress chunks and index with Zstandard (RFC 8878).
    #[default]
    Zstd = 1,
}

impl CompressionAlgorithm {
    /// Converts a raw header byte into `CompressionAlgorithm`.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Zstd),
            _ => None,
        }
    }
}

impl fmt::Display for CompressionAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Zstd => f.write_str("zstd"),
        }
    }
}

/// AEAD cipher used to encrypt data chunks and the File Index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum EncryptionAlgorithm {
    /// Store data without encryption.
    #[default]
    None = 0,
    /// Encrypt with AES-256-GCM.
    Aes256Gcm = 1,
    /// Encrypt with ChaCha20-Poly1305.
    ChaCha20Poly1305 = 2,
}

impl EncryptionAlgorithm {
    /// Converts a raw header byte into `EncryptionAlgorithm`.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Aes256Gcm),
            2 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }
}

impl fmt::Display for EncryptionAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Aes256Gcm => f.write_str("aes-256-gcm"),
            Self::ChaCha20Poly1305 => f.write_str("chacha20-poly1305"),
        }
    }
}

/// Key derivation function used when encryption is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum KdfAlgorithm {
    /// No KDF configured.
    #[default]
    None = 0,
    /// Derive the 32-byte Master Key with Argon2id (RFC 9106).
    Argon2id = 1,
}

impl KdfAlgorithm {
    /// Converts a raw header byte into `KdfAlgorithm`.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Argon2id),
            _ => None,
        }
    }
}

impl fmt::Display for KdfAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Argon2id => f.write_str("argon2id"),
        }
    }
}

/// Forward Error Correction scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum FecScheme {
    /// Disable Forward Error Correction.
    #[default]
    None = 0,
    /// Systematic Cauchy Reed-Solomon over GF(2^8) with polynomial `0x11D`.
    RsCauchy = 1,
}

impl FecScheme {
    /// Converts a raw header byte into `FecScheme`.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::RsCauchy),
            _ => None,
        }
    }
}

impl fmt::Display for FecScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::RsCauchy => f.write_str("rs-gf256-cauchy"),
        }
    }
}

/// Lifecycle status of an archived `FileEntry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum EntryStatus {
    /// Active visible entry.
    #[default]
    Normal = 0,
    /// Hidden entry.
    Hidden = 1,
    /// Logically deleted entry awaiting physical purge.
    Deleted = 2,
}

impl EntryStatus {
    /// Converts a raw status byte into `EntryStatus`.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Normal),
            1 => Some(Self::Hidden),
            2 => Some(Self::Deleted),
            _ => None,
        }
    }
}

impl fmt::Display for EntryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Normal => f.write_str("normal"),
            Self::Hidden => f.write_str("hidden"),
            Self::Deleted => f.write_str("deleted"),
        }
    }
}

/// Anti-zipbomb and anti-DoS resource boundaries enforced when reading or extracting archives.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum uncompressed bytes permitted for any single file (`0` uses default).
    pub max_file_size: u64,
    /// Maximum cumulative uncompressed bytes extracted in one run (`0` uses default).
    pub max_total_extract_size: u64,
    /// Maximum number of entries permitted in the File Index (`0` uses default).
    pub max_file_count: usize,
    /// Maximum total chunk descriptors permitted across all entries (`0` uses default).
    pub max_chunk_count: u64,
    /// Maximum decompressed CBOR File Index size in bytes (`0` uses default).
    pub max_index_size: u64,
    /// Maximum allowed uncompressed-to-compressed ratio when `> 0.0`.
    pub max_compression_ratio: f64,
    /// Maximum Argon2id memory allocation in KiB accepted on untrusted headers (`0` uses default).
    pub max_kdf_memory_kib: u32,
    /// Maximum Argon2id time cost accepted on untrusted headers (`0` uses default).
    pub max_kdf_iterations: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_size: 16 << 30,
            max_total_extract_size: 64 << 30,
            max_file_count: 1_000_000,
            max_chunk_count: 1_000_000,
            max_index_size: 256 << 20,
            max_compression_ratio: 0.0,
            max_kdf_memory_kib: 2 * 1024 * 1024,
            max_kdf_iterations: 100,
        }
    }
}

impl Limits {
    /// Fills any zeroed field with its conservative default value.
    pub(crate) fn with_defaults(mut self) -> Self {
        let def = Self::default();
        if self.max_file_size == 0 {
            self.max_file_size = def.max_file_size;
        }
        if self.max_total_extract_size == 0 {
            self.max_total_extract_size = def.max_total_extract_size;
        }
        if self.max_file_count == 0 {
            self.max_file_count = def.max_file_count;
        }
        if self.max_chunk_count == 0 {
            self.max_chunk_count = def.max_chunk_count;
        }
        if self.max_index_size == 0 {
            self.max_index_size = def.max_index_size;
        }
        if self.max_kdf_memory_kib == 0 {
            self.max_kdf_memory_kib = def.max_kdf_memory_kib;
        }
        if self.max_kdf_iterations == 0 {
            self.max_kdf_iterations = def.max_kdf_iterations;
        }
        self
    }

    /// Merges non-zero override limits onto `self`.
    pub(crate) fn merge(self, override_limits: Self) -> Self {
        let mut merged = self.with_defaults();
        if override_limits.max_file_size > 0 {
            merged.max_file_size = override_limits.max_file_size;
        }
        if override_limits.max_total_extract_size > 0 {
            merged.max_total_extract_size = override_limits.max_total_extract_size;
        }
        if override_limits.max_file_count > 0 {
            merged.max_file_count = override_limits.max_file_count;
        }
        if override_limits.max_chunk_count > 0 {
            merged.max_chunk_count = override_limits.max_chunk_count;
        }
        if override_limits.max_index_size > 0 {
            merged.max_index_size = override_limits.max_index_size;
        }
        if override_limits.max_compression_ratio > 0.0 {
            merged.max_compression_ratio = override_limits.max_compression_ratio;
        }
        if override_limits.max_kdf_memory_kib > 0 {
            merged.max_kdf_memory_kib = override_limits.max_kdf_memory_kib;
        }
        if override_limits.max_kdf_iterations > 0 {
            merged.max_kdf_iterations = override_limits.max_kdf_iterations;
        }
        merged
    }
}

/// Options configuring creation of a new G3FC v2.0 archive.
#[derive(Debug, Clone)]
pub struct CreateOptions {
    /// Plaintext chunk size in `[64 KiB, 64 MiB]`. Defaults to 4 MiB.
    pub chunk_size: u32,
    /// Compression algorithm (`None` or `Zstd`).
    pub compression: CompressionAlgorithm,
    /// Zstandard compression level (`1..=22`). Defaults to `6`.
    pub compression_level: i32,
    /// Encryption cipher (`None`, `Aes256Gcm`, or `ChaCha20Poly1305`).
    /// When `password` is non-empty and `encryption == None`, `Aes256Gcm` is selected.
    pub encryption: EncryptionAlgorithm,
    /// UTF-8 password bytes used for Argon2id Master Key derivation.
    pub password: Vec<u8>,
    /// Argon2id memory cost in KiB (`>= 65536`). Defaults to `262144`.
    pub kdf_memory_kib: u32,
    /// Argon2id time cost (`>= 3`). Defaults to `4`.
    pub kdf_iterations: u32,
    /// Argon2id lane count (`>= 1`). Defaults to `4`.
    pub kdf_parallelism: u32,
    /// Permit Argon2id parameters below RFC minimums (testing only).
    pub allow_insecure_kdf: bool,
    /// Forward Error Correction scheme.
    pub fec_scheme: FecScheme,
    /// Reed-Solomon data shard count `k` (`1..=254`). Defaults to `10`.
    pub fec_data_shards: u8,
    /// Reed-Solomon parity shard count `m` (`1..=254`). Defaults to `2`.
    pub fec_parity_shards: u8,
    /// Reed-Solomon shard length `S` in bytes. Defaults to `65536`.
    pub fec_shard_size: u32,
    /// Split volume byte threshold (`> 0` creates `.g3fc0`, `.g3fc1`, ...).
    pub split_size: u64,
    /// Archive symlink targets as files/directories instead of symlink entries.
    pub follow_symlinks: bool,
    /// Preserve the top-level directory name for directory inputs.
    pub preserve_base_dir: bool,
    /// Zeroize `password` in place after key derivation.
    pub zero_password: bool,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            compression: CompressionAlgorithm::Zstd,
            compression_level: 6,
            encryption: EncryptionAlgorithm::None,
            password: Vec::new(),
            kdf_memory_kib: RECOMMENDED_KDF_MEMORY_KIB,
            kdf_iterations: RECOMMENDED_KDF_ITERATIONS,
            kdf_parallelism: RECOMMENDED_KDF_PARALLELISM,
            allow_insecure_kdf: false,
            fec_scheme: FecScheme::None,
            fec_data_shards: DEFAULT_FEC_DATA_SHARDS,
            fec_parity_shards: DEFAULT_FEC_PARITY_SHARDS,
            fec_shard_size: DEFAULT_FEC_SHARD_SIZE,
            split_size: 0,
            follow_symlinks: false,
            preserve_base_dir: true,
            zero_password: false,
        }
    }
}

impl Drop for CreateOptions {
    fn drop(&mut self) {
        if self.zero_password {
            self.password.zeroize();
        }
    }
}

/// Options configuring opening an existing G3FC v2.0 archive.
#[derive(Debug, Clone, Default)]
pub struct OpenOptions {
    /// UTF-8 password bytes for encrypted archives.
    pub password: Vec<u8>,
    /// Permit opening archives whose Argon2id parameters are below RFC minimums.
    pub allow_insecure_kdf: bool,
    /// Automatically attempt Metadata FEC recovery when Main Header or File Index fails validation.
    pub auto_repair_metadata: bool,
    /// Anti-zipbomb and anti-DoS resource boundaries.
    pub limits: Limits,
}

/// Options configuring fast-append (`add`) operations.
#[derive(Debug, Clone)]
pub struct AddOptions {
    /// Zstandard compression level (`1..=22`). Defaults to `6`.
    pub compression_level: i32,
    /// Archive symlink targets instead of symlink entries.
    pub follow_symlinks: bool,
    /// Preserve top-level directory names for added directory inputs.
    pub preserve_base_dir: bool,
    /// Mark existing active entries with matching archive paths as deleted before appending.
    pub replace_existing: bool,
    /// Optional archive directory prefix placed ahead of added paths.
    pub archive_prefix: String,
}

impl Default for AddOptions {
    fn default() -> Self {
        Self {
            compression_level: 6,
            follow_symlinks: false,
            preserve_base_dir: true,
            replace_existing: false,
            archive_prefix: String::new(),
        }
    }
}

/// Options configuring extraction (`extract_all` / `extract_entries`).
#[derive(Debug, Clone, Default)]
pub struct ExtractOptions {
    /// Overwrite existing files at the destination.
    pub overwrite: bool,
    /// Apply stored POSIX mode bits after extraction.
    pub preserve_permissions: bool,
    /// Apply stored modification timestamps after extraction.
    pub preserve_timestamps: bool,
    /// Include entries with `EntryStatus::Hidden`.
    pub include_hidden: bool,
    /// Recreate symbolic link entries after validating their targets.
    pub create_symlinks: bool,
    /// Anti-zipbomb resource bounds for this extraction call.
    pub limits: Limits,
}

/// Options configuring listing and searching (`list` / `find`).
#[derive(Debug, Clone, Default)]
pub struct FindOptions {
    /// Substring or regular expression filter pattern.
    pub pattern: String,
    /// Interpret `pattern` as a regular expression.
    pub regex: bool,
    /// Match case-insensitively.
    pub case_insensitive: bool,
    /// Include entries with `EntryStatus::Hidden`.
    pub include_hidden: bool,
    /// Include entries with `EntryStatus::Deleted`.
    pub include_deleted: bool,
}

/// Mutable metadata fields for updating an existing entry via [`Archive::update_entry_properties`].
#[derive(Debug, Clone, Default)]
pub struct EntryPropertiesUpdate {
    /// New lifecycle status (`Normal`, `Hidden`, or `Deleted`).
    pub status: Option<EntryStatus>,
    /// New POSIX permission mode bits (for example `0o644` or `0o755`).
    pub permissions: Option<u16>,
    /// New POSIX owner UID (`Some(None)` clears the optional field).
    pub uid: Option<Option<u32>>,
    /// New POSIX owner GID (`Some(None)` clears the optional field).
    pub gid: Option<Option<u32>>,
    /// New modification timestamp in 100-nanosecond ticks since `0001-01-01T00:00:00Z`.
    pub modification_time: Option<i64>,
}

/// Options configuring archive compaction (`purge`).
#[derive(Debug, Clone)]
pub struct PurgeOptions {
    /// Additional archive paths to physically remove alongside deleted entries.
    pub paths: Vec<String>,
    /// Zstandard compression level for the compacted File Index.
    pub compression_level: i32,
}

impl Default for PurgeOptions {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            compression_level: 6,
        }
    }
}

/// Summary returned by `create` and `add`.
#[derive(Debug, Clone)]
pub struct ArchiveSummary {
    /// Path to the main `.g3fc` container file.
    pub archive_path: String,
    /// Resulting `edit_version`.
    pub edit_version: u32,
    /// Number of regular files written.
    pub files_added: usize,
    /// Number of directory entries written.
    pub dirs_added: usize,
    /// Number of symbolic link entries written.
    pub symlinks_added: usize,
    /// Number of chunks written.
    pub chunks_written: u64,
    /// Total uncompressed input bytes written.
    pub bytes_original: u64,
    /// Total stored chunk bytes written.
    pub bytes_stored: u64,
    /// Number of split data volumes present (`0` for non-split archives).
    pub volumes_created: usize,
}

/// JSON-serializable view of one entry in the File Index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryInfo {
    /// POSIX path relative to the archive root.
    pub path: String,
    /// Entry kind (`"file"`, `"directory"`, or `"symlink"`).
    #[serde(rename = "type")]
    pub entry_type: String,
    /// Entry UUIDv4 string.
    pub uuid: String,
    /// Creation timestamp in UTC.
    pub creation_time: DateTime<Utc>,
    /// Modification timestamp in UTC.
    pub modification_time: DateTime<Utc>,
    /// Octal POSIX permission string.
    pub permissions: String,
    /// Optional POSIX UID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Optional POSIX GID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Optional symbolic link target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    /// Entry lifecycle status string.
    pub status: String,
    /// Uncompressed file byte length.
    pub uncompressed_size: u64,
    /// Total stored chunk byte length.
    pub stored_size: u64,
    /// Number of data chunks belonging to this entry.
    pub chunk_count: usize,
    /// Hex-encoded BLAKE3-256 hash for regular files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blake3_hash: Option<String>,
}

/// Complete JSON-serializable metadata snapshot of an archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveInfo {
    /// Container UUIDv4 string.
    pub container_uuid: String,
    /// Format version string (`"2.0"`).
    pub format_version: String,
    /// Software identifier from the Main Header.
    pub creating_system: String,
    /// Software version from the Main Header.
    pub software_version: String,
    /// Container creation timestamp in UTC.
    pub creation_time: DateTime<Utc>,
    /// Container last-modification timestamp in UTC.
    pub modification_time: DateTime<Utc>,
    /// Monotonic edit version counter.
    pub edit_version: u32,
    /// Plaintext chunk size in bytes.
    pub chunk_size: u32,
    /// Compression algorithm name.
    pub compression: String,
    /// Encryption algorithm name.
    pub encryption: String,
    /// KDF algorithm name.
    pub kdf: String,
    /// Argon2id memory cost in KiB when encrypted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kdf_memory_kib: Option<u32>,
    /// Argon2id iteration count when encrypted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kdf_iterations: Option<u32>,
    /// Argon2id parallelism when encrypted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
    /// FEC scheme name.
    pub fec_scheme: String,
    /// Reed-Solomon data shard count `k` when FEC is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fec_data_shards: Option<u8>,
    /// Reed-Solomon parity shard count `m` when FEC is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fec_parity_shards: Option<u8>,
    /// Whether this container uses split volume files.
    pub split_archive: bool,
    /// Total chunks recorded in the Footer.
    pub total_data_chunks: u64,
    /// Byte offset of the File Index.
    pub file_index_offset: u64,
    /// Byte length of the File Index.
    pub file_index_length: u64,
    /// Byte offset of the non-split Data FEC block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_fec_offset: Option<u64>,
    /// Byte length of the non-split Data FEC block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_fec_length: Option<u64>,
    /// Byte offset of the Metadata FEC block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_fec_offset: Option<u64>,
    /// Byte length of the Metadata FEC block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_fec_length: Option<u64>,
    /// Total entries in the File Index.
    pub entry_count: usize,
    /// Non-deleted entry count.
    pub active_entry_count: usize,
    /// Deleted entry count.
    pub deleted_entry_count: usize,
    /// Sum of uncompressed sizes across active regular files.
    pub total_uncompressed_size: u64,
    /// Detailed entries list.
    pub entries: Vec<EntryInfo>,
}

/// Summary of extracted files, directories, and bytes.
#[derive(Debug, Clone, Default)]
pub struct ExtractReport {
    /// Count of regular files extracted.
    pub files_extracted: usize,
    /// Count of directories created.
    pub dirs_created: usize,
    /// Count of symbolic links created.
    pub symlinks_created: usize,
    /// Total uncompressed bytes written across extracted files.
    pub bytes_uncompressed: u64,
}

/// Summary of space reclaimed by `purge`.
#[derive(Debug, Clone)]
pub struct PurgeReport {
    /// Number of entries physically removed.
    pub entries_removed: usize,
    /// Number of entries retained.
    pub entries_kept: usize,
    /// Total archive size on disk before compaction.
    pub old_size: u64,
    /// Total archive size on disk after compaction.
    pub new_size: u64,
    /// Resulting `edit_version`.
    pub edit_version: u32,
}

/// Integrity report produced by `verify`.
#[derive(Debug, Clone)]
pub struct VerifyReport {
    /// Whether the Main Header passed validation.
    pub header_valid: bool,
    /// Whether the Footer passed validation.
    pub footer_valid: bool,
    /// Whether the File Index decoded and authenticated cleanly.
    pub index_valid: bool,
    /// Number of active regular files verified.
    pub files_checked: usize,
    /// Number of chunks verified.
    pub chunks_checked: u64,
    /// Metadata FEC verification result (`None` if FEC is disabled).
    pub metadata_fec_valid: Option<bool>,
    /// Data FEC verification result (`None` if FEC is disabled).
    pub data_fec_valid: Option<bool>,
    /// Detailed verification failures, if any.
    pub errors: Vec<String>,
}

impl VerifyReport {
    /// Returns `true` when every checked section passed without errors.
    pub fn valid(&self) -> bool {
        if !self.header_valid || !self.footer_valid || !self.index_valid || !self.errors.is_empty()
        {
            return false;
        }
        if self.metadata_fec_valid == Some(false) || self.data_fec_valid == Some(false) {
            return false;
        }
        true
    }
}

/// Summary of Reed-Solomon recovery performed by `repair` or `repair_archive`.
#[derive(Debug, Clone, Default)]
pub struct RepairReport {
    /// Whether the Main Header was reconstructed via Metadata FEC.
    pub header_repaired: bool,
    /// Whether the encrypted File Index was reconstructed via Metadata FEC.
    pub index_repaired: bool,
    /// Number of non-split data stripes repaired.
    pub data_shards_repaired: usize,
    /// Number of split data volumes reconstructed.
    pub volumes_reconstructed: usize,
    /// Resulting `edit_version`.
    pub edit_version: u32,
}

/// Progress notification emitted by `*_with_progress` archive operations.
#[derive(Debug, Clone)]
pub struct ProgressEvent {
    /// Human-readable phase name (for example, `"Deriving encryption key (Argon2id)"`).
    pub stage: String,
    /// Archive path currently being processed, or empty for non-file phases.
    pub current_path: String,
    /// Number of completed file items in the current phase.
    pub completed_items: usize,
    /// Total number of file items in the current phase (`0` when indeterminate).
    pub total_items: usize,
    /// Cumulative bytes processed so far in the current phase.
    pub bytes_done: u64,
    /// Total bytes expected in the current phase (`0` when indeterminate).
    pub total_bytes: u64,
}
