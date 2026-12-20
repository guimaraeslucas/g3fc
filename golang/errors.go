package g3fc

import "errors"

var (
	// ErrInvalidMagic indicates that a header or footer magic signature is missing or invalid.
	ErrInvalidMagic = errors.New("g3fc: invalid magic number")
	// ErrUnsupportedVersion indicates an unsupported container major or minor format version.
	ErrUnsupportedVersion = errors.New("g3fc: unsupported format version")
	// ErrHeaderCorrupted indicates that the Main Header hash verification failed.
	ErrHeaderCorrupted = errors.New("g3fc: main header hash mismatch")
	// ErrFooterCorrupted indicates that the Footer is malformed or its hash verification failed.
	ErrFooterCorrupted = errors.New("g3fc: footer corrupted")
	// ErrInvalidChunkSize indicates that chunk_size is outside the permitted [64 KiB, 64 MiB] range.
	ErrInvalidChunkSize = errors.New("g3fc: chunk_size outside permitted bounds")
	// ErrInsecureKDF indicates that Argon2id parameters do not meet minimum security requirements.
	ErrInsecureKDF = errors.New("g3fc: insecure KDF parameters")
	// ErrExcessiveKDF indicates that Argon2id parameters exceed configured resource limits.
	ErrExcessiveKDF = errors.New("g3fc: KDF parameters exceed configured limits")
	// ErrPasswordRequired indicates that an encrypted archive was opened without a password.
	ErrPasswordRequired = errors.New("g3fc: password required for encrypted archive")
	// ErrDecryptionFailed indicates that AEAD authentication failed due to a wrong password or tampering.
	ErrDecryptionFailed = errors.New("g3fc: decryption failed (wrong password or tampered data)")
	// ErrZipBomb indicates that decompressed data or archive metadata exceeded safe resource bounds.
	ErrZipBomb = errors.New("g3fc: decompression bomb or resource limit exceeded")
	// ErrPathTraversal indicates an unsafe relative path, absolute path, or symlink escape attempt.
	ErrPathTraversal = errors.New("g3fc: unsafe path or traversal detected")
	// ErrHashMismatch indicates that a BLAKE3 integrity check failed.
	ErrHashMismatch = errors.New("g3fc: blake3 hash mismatch")
	// ErrFECUnavailable indicates that the archive does not contain Forward Error Correction parity.
	ErrFECUnavailable = errors.New("g3fc: forward error correction is not enabled")
	// ErrFECCorrupted indicates that a Reed-Solomon FEC header or shard layout is invalid.
	ErrFECCorrupted = errors.New("g3fc: forward error correction metadata corrupted")
	// ErrTooManyMissingShards indicates that corruption exceeds the Reed-Solomon recovery capacity.
	ErrTooManyMissingShards = errors.New("g3fc: too many damaged shards to reconstruct")
	// ErrInvalidSplitSize indicates an invalid split volume size configuration.
	ErrInvalidSplitSize = errors.New("g3fc: invalid split size")
	// ErrEntryNotFound indicates that the requested archive entry does not exist.
	ErrEntryNotFound = errors.New("g3fc: entry not found")
	// ErrNotAFile indicates that an operation expected a regular file entry.
	ErrNotAFile = errors.New("g3fc: entry is not a regular file")
	// ErrInvalidArgument indicates invalid caller options or arguments.
	ErrInvalidArgument = errors.New("g3fc: invalid argument")
	// ErrClosed indicates that an operation was attempted on a closed Archive handle.
	ErrClosed = errors.New("g3fc: archive is closed")
)
