package g3fc

import (
	"fmt"
	"time"
)

const (
	// CreatingSystem is the UTF-8 creating system identifier written into the Main Header.
	CreatingSystem = "G3PIX G3FC Archiver 2.0"
	// SoftwareVersion is the UTF-8 software version written into the Main Header.
	SoftwareVersion = "2.0.0"

	// FormatVersionMajor is the G3FC major format version specified by g3fc-spec-02.
	FormatVersionMajor uint16 = 2
	// FormatVersionMinor is the G3FC minor format version specified by g3fc-spec-02.
	FormatVersionMinor uint16 = 0

	// MinChunkSize is the minimum allowed plaintext chunk size (64 KiB).
	MinChunkSize uint32 = 65536
	// DefaultChunkSize is the default plaintext chunk size (4 MiB).
	DefaultChunkSize uint32 = 4 * 1024 * 1024
	// MaxChunkSize is the maximum allowed plaintext chunk size (64 MiB).
	MaxChunkSize uint32 = 64 * 1024 * 1024

	// MinKDFMemoryKiB is the minimum permitted Argon2id memory cost in KiB (64 MiB).
	MinKDFMemoryKiB uint32 = 65536
	// RecommendedKDFMemoryKiB is the recommended Argon2id memory cost in KiB (256 MiB).
	RecommendedKDFMemoryKiB uint32 = 262144
	// MinKDFIterations is the minimum permitted Argon2id time cost.
	MinKDFIterations uint32 = 3
	// RecommendedKDFIterations is the recommended Argon2id time cost.
	RecommendedKDFIterations uint32 = 4
	// MinKDFParallelism is the minimum permitted Argon2id lane count.
	MinKDFParallelism uint32 = 1
	// RecommendedKDFParallelism is the recommended Argon2id lane count.
	RecommendedKDFParallelism uint32 = 4

	// DefaultFECShardSize is the default Reed-Solomon shard length S in bytes (64 KiB).
	DefaultFECShardSize uint32 = 65536
	// DefaultFECDataShards is the default Reed-Solomon data shard count k.
	DefaultFECDataShards uint8 = 10
	// DefaultFECParityShards is the default Reed-Solomon parity shard count m.
	DefaultFECParityShards uint8 = 2
)

// CompressionAlgorithm identifies the chunk and index compression algorithm.
type CompressionAlgorithm uint8

const (
	// CompressionNone stores data without compression.
	CompressionNone CompressionAlgorithm = 0
	// CompressionZstd compresses data using Zstandard (RFC 8878).
	CompressionZstd CompressionAlgorithm = 1
)

// String returns the human-readable name of the compression algorithm.
func (c CompressionAlgorithm) String() string {
	switch c {
	case CompressionNone:
		return "none"
	case CompressionZstd:
		return "zstd"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(c))
	}
}

// EncryptionAlgorithm identifies the AEAD cipher used to encrypt chunks and the File Index.
type EncryptionAlgorithm uint8

const (
	// EncryptionNone stores data without encryption.
	EncryptionNone EncryptionAlgorithm = 0
	// EncryptionAES256GCM encrypts data using AES-256-GCM.
	EncryptionAES256GCM EncryptionAlgorithm = 1
	// EncryptionChaCha20Poly1305 encrypts data using ChaCha20-Poly1305.
	EncryptionChaCha20Poly1305 EncryptionAlgorithm = 2
)

// String returns the human-readable name of the encryption algorithm.
func (e EncryptionAlgorithm) String() string {
	switch e {
	case EncryptionNone:
		return "none"
	case EncryptionAES256GCM:
		return "aes-256-gcm"
	case EncryptionChaCha20Poly1305:
		return "chacha20-poly1305"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(e))
	}
}

// KDFAlgorithm identifies the key derivation function used when encryption is enabled.
type KDFAlgorithm uint8

const (
	// KDFNone indicates no key derivation function is configured.
	KDFNone KDFAlgorithm = 0
	// KDFArgon2id derives the Master Key using Argon2id (RFC 9106).
	KDFArgon2id KDFAlgorithm = 1
)

// String returns the human-readable name of the KDF algorithm.
func (k KDFAlgorithm) String() string {
	switch k {
	case KDFNone:
		return "none"
	case KDFArgon2id:
		return "argon2id"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(k))
	}
}

// FECScheme identifies the Forward Error Correction scheme.
type FECScheme uint8

const (
	// FECNone disables Forward Error Correction.
	FECNone FECScheme = 0
	// FECRSCauchy enables systematic Reed-Solomon GF(2^8) Cauchy parity.
	FECRSCauchy FECScheme = 1
)

// String returns the human-readable name of the FEC scheme.
func (f FECScheme) String() string {
	switch f {
	case FECNone:
		return "none"
	case FECRSCauchy:
		return "rs-gf256-cauchy"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(f))
	}
}

// EntryStatus defines the lifecycle status of a FileEntry in the File Index.
type EntryStatus uint8

const (
	// StatusNormal marks an active visible entry.
	StatusNormal EntryStatus = 0
	// StatusHidden marks a hidden entry.
	StatusHidden EntryStatus = 1
	// StatusDeleted marks a logically deleted entry awaiting purge.
	StatusDeleted EntryStatus = 2
)

// String returns the human-readable name of the entry status.
func (s EntryStatus) String() string {
	switch s {
	case StatusNormal:
		return "normal"
	case StatusHidden:
		return "hidden"
	case StatusDeleted:
		return "deleted"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(s))
	}
}

const (
	// TypeFile is the FileEntry type string for regular files.
	TypeFile = "file"
	// TypeDirectory is the FileEntry type string for directories.
	TypeDirectory = "directory"
	// TypeSymlink is the FileEntry type string for symbolic links.
	TypeSymlink = "symlink"
)

// Limits enforces anti-zipbomb and resource exhaustion caps when reading or extracting archives.
type Limits struct {
	// MaxFileSize limits the uncompressed size of any single file (0 disables the cap).
	MaxFileSize uint64
	// MaxTotalExtractSize limits cumulative uncompressed bytes extracted in one run (0 disables).
	MaxTotalExtractSize uint64
	// MaxFileCount limits the number of entries permitted in the File Index (0 disables).
	MaxFileCount int
	// MaxChunkCount limits total chunk descriptors permitted in an archive (0 disables).
	MaxChunkCount uint64
	// MaxIndexSize limits the decompressed CBOR File Index size in bytes (0 disables).
	MaxIndexSize uint64
	// MaxCompressionRatio limits the uncompressed-to-compressed ratio when > 0.
	MaxCompressionRatio float64
	// MaxKDFMemoryKiB limits Argon2id memory allocation on untrusted headers (0 disables).
	MaxKDFMemoryKiB uint32
	// MaxKDFIterations limits Argon2id iterations on untrusted headers (0 disables).
	MaxKDFIterations uint32
}

// DefaultLimits returns conservative anti-zipbomb and anti-DoS defaults suitable for untrusted archives.
func DefaultLimits() Limits {
	return Limits{
		MaxFileSize:         16 << 30, // 16 GiB
		MaxTotalExtractSize: 64 << 30, // 64 GiB
		MaxFileCount:        1_000_000,
		MaxChunkCount:       1_000_000,
		MaxIndexSize:        256 << 20, // 256 MiB
		MaxCompressionRatio: 0,
		MaxKDFMemoryKiB:     2 * 1024 * 1024, // 2 GiB
		MaxKDFIterations:    100,
	}
}

func (l Limits) withDefaults() Limits {
	def := DefaultLimits()
	if l.MaxFileSize == 0 {
		l.MaxFileSize = def.MaxFileSize
	}
	if l.MaxTotalExtractSize == 0 {
		l.MaxTotalExtractSize = def.MaxTotalExtractSize
	}
	if l.MaxFileCount == 0 {
		l.MaxFileCount = def.MaxFileCount
	}
	if l.MaxChunkCount == 0 {
		l.MaxChunkCount = def.MaxChunkCount
	}
	if l.MaxIndexSize == 0 {
		l.MaxIndexSize = def.MaxIndexSize
	}
	if l.MaxKDFMemoryKiB == 0 {
		l.MaxKDFMemoryKiB = def.MaxKDFMemoryKiB
	}
	if l.MaxKDFIterations == 0 {
		l.MaxKDFIterations = def.MaxKDFIterations
	}
	return l
}

// CreateOptions configures new G3FC v2.0 archive creation.
type CreateOptions struct {
	// ChunkSize sets the plaintext chunk size in [64 KiB, 64 MiB]. Defaults to 4 MiB.
	ChunkSize uint32
	// Compression selects CompressionNone or CompressionZstd.
	Compression CompressionAlgorithm
	// CompressionLevel sets the Zstandard compression level (1-22). Defaults to 6.
	CompressionLevel int
	// Encryption selects EncryptionNone, EncryptionAES256GCM, or EncryptionChaCha20Poly1305.
	// If Password is non-empty and Encryption is EncryptionNone, EncryptionAES256GCM is selected.
	Encryption EncryptionAlgorithm
	// Password provides the UTF-8 password used for Argon2id key derivation.
	Password []byte
	// KDFMemoryKiB sets Argon2id memory cost in KiB (>= 65536). Defaults to 262144.
	KDFMemoryKiB uint32
	// KDFIterations sets Argon2id time cost (>= 3). Defaults to 4.
	KDFIterations uint32
	// KDFParallelism sets Argon2id lane count (>= 1). Defaults to 4.
	KDFParallelism uint32
	// AllowInsecureKDF permits KDF parameters below the specification minimum (for testing only).
	AllowInsecureKDF bool
	// FECScheme enables Reed-Solomon FEC when set to FECRSCauchy.
	FECScheme FECScheme
	// FECDataShards sets Reed-Solomon data shard count k (1-254). Defaults to 10 when FEC is active.
	FECDataShards uint8
	// FECParityShards sets Reed-Solomon parity shard count m (1-254). Defaults to 2 when FEC is active.
	FECParityShards uint8
	// FECShardSize sets Reed-Solomon shard length S in bytes. Defaults to 65536.
	FECShardSize uint32
	// SplitSize splits data blocks across .g3fc<n> volume files when > 0.
	SplitSize int64
	// FollowSymlinks archives symlink targets instead of symlink entries when true.
	FollowSymlinks bool
	// PreserveBaseDir preserves the root directory name of each input path in the archive.
	// When false, directory inputs contribute their relative contents without the top directory name,
	// unless multiple inputs would collide. By default, true keeps top-level directory names distinct.
	PreserveBaseDir bool
	// ZeroPassword zeroes Password in-place after key derivation when true.
	ZeroPassword bool
}

// DefaultCreateOptions returns specification-recommended defaults for creating a G3FC v2.0 archive.
func DefaultCreateOptions() CreateOptions {
	return CreateOptions{
		ChunkSize:        DefaultChunkSize,
		Compression:      CompressionZstd,
		CompressionLevel: 6,
		Encryption:       EncryptionNone,
		KDFMemoryKiB:     RecommendedKDFMemoryKiB,
		KDFIterations:    RecommendedKDFIterations,
		KDFParallelism:   RecommendedKDFParallelism,
		FECScheme:        FECNone,
		FECDataShards:    DefaultFECDataShards,
		FECParityShards:  DefaultFECParityShards,
		FECShardSize:     DefaultFECShardSize,
		PreserveBaseDir:  true,
	}
}

// OpenOptions configures opening an existing G3FC v2.0 archive.
type OpenOptions struct {
	// Password provides the UTF-8 password for encrypted archives.
	Password []byte
	// AllowInsecureKDF permits opening archives whose Argon2id cost is below RFC minimums.
	AllowInsecureKDF bool
	// AutoRepairMetadata attempts Metadata FEC recovery automatically when Main Header or File Index
	// validation fails on open.
	AutoRepairMetadata bool
	// Limits configures anti-zipbomb and anti-DoS resource boundaries.
	Limits Limits
}

// AddOptions configures appending files or directories to an existing archive.
type AddOptions struct {
	// CompressionLevel overrides the Zstandard level (1-22). Defaults to 6.
	CompressionLevel int
	// FollowSymlinks archives symlink targets instead of symlink entries when true.
	FollowSymlinks bool
	// PreserveBaseDir preserves the root directory name of added directory inputs.
	PreserveBaseDir bool
	// ReplaceExisting marks any existing active entry with the same archive path as deleted before appending.
	ReplaceExisting bool
	// ArchivePrefix optionally places added paths under a subdirectory prefix inside the archive.
	ArchivePrefix string
}

// ExtractOptions configures file extraction.
type ExtractOptions struct {
	// Overwrite allows overwriting existing files in the destination directory.
	Overwrite bool
	// PreservePermissions applies stored POSIX permissions after extraction.
	PreservePermissions bool
	// PreserveTimestamps applies stored modification timestamps after extraction.
	PreserveTimestamps bool
	// IncludeHidden includes entries with StatusHidden when true.
	IncludeHidden bool
	// CreateSymlinks enables recreating symbolic link entries after validating their targets.
	CreateSymlinks bool
	// Limits optionally tightens anti-zipbomb resource bounds for this extraction call.
	Limits Limits
}

// FindOptions configures searching and listing archive entries.
type FindOptions struct {
	// Pattern filters entries by substring (default) or regular expression (when Regex is true).
	Pattern string
	// Regex treats Pattern as a regular expression.
	Regex bool
	// CaseInsensitive performs case-insensitive matching when Regex is false.
	CaseInsensitive bool
	// IncludeHidden includes entries with StatusHidden.
	IncludeHidden bool
	// IncludeDeleted includes entries with StatusDeleted.
	IncludeDeleted bool
}

// PurgeOptions configures archive compaction and physical deletion.
type PurgeOptions struct {
	// Paths specifies additional archive paths to physically remove alongside already-deleted entries.
	Paths []string
	// CompressionLevel sets the Zstandard level for the compacted File Index (chunks are copied raw).
	CompressionLevel int
}

// ArchiveSummary describes the outcome of Create, Add, or Purge operations.
type ArchiveSummary struct {
	ArchivePath    string
	EditVersion    uint32
	FilesAdded     int
	DirsAdded      int
	SymlinksAdded  int
	ChunksWritten  uint64
	BytesOriginal  uint64
	BytesStored    uint64
	VolumesCreated int
}

// EntryInfo provides a structured JSON-friendly view of an archive entry.
type EntryInfo struct {
	Path             string    `json:"path"`
	Type             string    `json:"type"`
	UUID             string    `json:"uuid"`
	CreationTime     time.Time `json:"creation_time"`
	ModificationTime time.Time `json:"modification_time"`
	Permissions      string    `json:"permissions"`
	UID              *uint32   `json:"uid,omitempty"`
	GID              *uint32   `json:"gid,omitempty"`
	SymlinkTarget    string    `json:"symlink_target,omitempty"`
	Status           string    `json:"status"`
	UncompressedSize uint64    `json:"uncompressed_size"`
	StoredSize       uint64    `json:"stored_size"`
	ChunkCount       int       `json:"chunk_count"`
	BLAKE3Hash       string    `json:"blake3_hash,omitempty"`
}

// ArchiveInfo provides a complete metadata snapshot of an archive for inspection and JSON export.
type ArchiveInfo struct {
	ContainerUUID         string      `json:"container_uuid"`
	FormatVersion         string      `json:"format_version"`
	CreatingSystem        string      `json:"creating_system"`
	SoftwareVersion       string      `json:"software_version"`
	CreationTime          time.Time   `json:"creation_time"`
	ModificationTime      time.Time   `json:"modification_time"`
	EditVersion           uint32      `json:"edit_version"`
	ChunkSize             uint32      `json:"chunk_size"`
	Compression           string      `json:"compression"`
	Encryption            string      `json:"encryption"`
	KDF                   string      `json:"kdf"`
	KDFMemoryKiB          uint32      `json:"kdf_memory_kib,omitempty"`
	KDFIterations         uint32      `json:"kdf_iterations,omitempty"`
	KDFParallelism        uint32      `json:"kdf_parallelism,omitempty"`
	FECScheme             string      `json:"fec_scheme"`
	FECDataShards         uint8       `json:"fec_data_shards,omitempty"`
	FECParityShards       uint8       `json:"fec_parity_shards,omitempty"`
	SplitArchive          bool        `json:"split_archive"`
	TotalDataChunks       uint64      `json:"total_data_chunks"`
	FileIndexOffset       uint64      `json:"file_index_offset"`
	FileIndexLength       uint64      `json:"file_index_length"`
	DataFECOffset         uint64      `json:"data_fec_offset,omitempty"`
	DataFECLength         uint64      `json:"data_fec_length,omitempty"`
	MetadataFECOffset     uint64      `json:"metadata_fec_offset,omitempty"`
	MetadataFECLength     uint64      `json:"metadata_fec_length,omitempty"`
	EntryCount            int         `json:"entry_count"`
	ActiveEntryCount      int         `json:"active_entry_count"`
	DeletedEntryCount     int         `json:"deleted_entry_count"`
	TotalUncompressedSize uint64      `json:"total_uncompressed_size"`
	Entries               []EntryInfo `json:"entries"`
}

// ExtractReport summarizes the files, directories, and bytes written during extraction.
type ExtractReport struct {
	FilesExtracted    int
	DirsCreated       int
	SymlinksCreated   int
	BytesUncompressed uint64
}

// PurgeReport summarizes space reclaimed by a Purge operation.
type PurgeReport struct {
	EntriesRemoved int
	EntriesKept    int
	OldSize        int64
	NewSize        int64
	EditVersion    uint32
}

// VerifyReport describes the integrity status of every section of an archive.
type VerifyReport struct {
	HeaderValid      bool
	FooterValid      bool
	IndexValid       bool
	FilesChecked     int
	ChunksChecked    uint64
	MetadataFECValid *bool
	DataFECValid     *bool
	Errors           []string
}

// Valid reports whether all checked archive sections passed verification without errors.
func (r VerifyReport) Valid() bool {
	if !r.HeaderValid || !r.FooterValid || !r.IndexValid || len(r.Errors) > 0 {
		return false
	}
	if r.MetadataFECValid != nil && !*r.MetadataFECValid {
		return false
	}
	if r.DataFECValid != nil && !*r.DataFECValid {
		return false
	}
	return true
}

// RepairReport summarizes what Reed-Solomon FEC recovered during a Repair call.
type RepairReport struct {
	HeaderRepaired       bool
	IndexRepaired        bool
	DataShardsRepaired   int
	VolumesReconstructed int
	EditVersion          uint32
}
