package g3fc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	subkeySize = 32
	saltSize   = 32
)

// validateKDFParams verifies Argon2id parameters against RFC 9106 / G3FC Section 8.1 bounds.
func validateKDFParams(memKiB, iters, parallel uint32, allowInsecure bool, limits Limits) error {
	if parallel == 0 || parallel > 255 {
		return fmt.Errorf("%w: parallelism %d must be in [1, 255]", ErrInsecureKDF, parallel)
	}
	if !allowInsecure {
		if memKiB < MinKDFMemoryKiB {
			return fmt.Errorf("%w: kdf_memory_kib %d < minimum %d", ErrInsecureKDF, memKiB, MinKDFMemoryKiB)
		}
		if iters < MinKDFIterations {
			return fmt.Errorf("%w: kdf_iterations %d < minimum %d", ErrInsecureKDF, iters, MinKDFIterations)
		}
	} else {
		if memKiB < 8 {
			return fmt.Errorf("%w: kdf_memory_kib %d too small", ErrInsecureKDF, memKiB)
		}
		if iters < 1 {
			return fmt.Errorf("%w: kdf_iterations %d must be >= 1", ErrInsecureKDF, iters)
		}
	}
	if limits.MaxKDFMemoryKiB > 0 && memKiB > limits.MaxKDFMemoryKiB {
		return fmt.Errorf("%w: kdf_memory_kib %d > limit %d", ErrExcessiveKDF, memKiB, limits.MaxKDFMemoryKiB)
	}
	if limits.MaxKDFIterations > 0 && iters > limits.MaxKDFIterations {
		return fmt.Errorf("%w: kdf_iterations %d > limit %d", ErrExcessiveKDF, iters, limits.MaxKDFIterations)
	}
	return nil
}

// deriveMasterKey derives the 32-byte Master Key (MK) using Argon2id (Section 8.1).
func deriveMasterKey(password, salt []byte, memKiB, iters, parallel uint32) []byte {
	return argon2.IDKey(password, salt, iters, memKiB, uint8(parallel), subkeySize)
}

// deriveSubkeys derives the domain-separated 32-byte index_key and data_key using HKDF-SHA256 (Section 8.2).
func deriveSubkeys(masterKey []byte, containerUUID [16]byte, editVersion uint32) (indexKey, dataKey []byte, err error) {
	prk, err := hkdf.Extract(sha256.New, masterKey, containerUUID[:])
	if err != nil {
		return nil, nil, err
	}
	defer clear(prk)

	var evBytes [4]byte
	binary.LittleEndian.PutUint32(evBytes[:], editVersion)
	indexInfo := append([]byte("g3fc-v2-index-key"), evBytes[:]...)

	indexKey, err = hkdf.Expand(sha256.New, prk, string(indexInfo), subkeySize)
	if err != nil {
		return nil, nil, err
	}
	dataKey, err = hkdf.Expand(sha256.New, prk, "g3fc-v2-data-key", subkeySize)
	if err != nil {
		clear(indexKey)
		return nil, nil, err
	}
	return indexKey, dataKey, nil
}

// newAEAD constructs the cipher.AEAD corresponding to EncryptionAlgorithm.
func newAEAD(algo EncryptionAlgorithm, key []byte) (cipher.AEAD, error) {
	switch algo {
	case EncryptionAES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case EncryptionChaCha20Poly1305:
		return chacha20poly1305.New(key)
	default:
		return nil, fmt.Errorf("%w: unsupported encryption algorithm %d", ErrUnsupportedVersion, algo)
	}
}

// randomBytes fills a newly allocated slice of length n using the OS CSPRNG.
func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// makeChunkNonce constructs the deterministic 96-bit chunk nonce (Section 8.3):
// volume_idx (4B LE) || chunk_seq_id (8B LE).
func makeChunkNonce(volumeIdx uint32, chunkSeqID uint64) [NonceSize]byte {
	var nonce [NonceSize]byte
	binary.LittleEndian.PutUint32(nonce[0:4], volumeIdx)
	binary.LittleEndian.PutUint64(nonce[4:12], chunkSeqID)
	return nonce
}

// makeIndexAAD builds the File Index Additional Authenticated Data (Section 8.4):
// Main_Header[0..179] || "INDEX" || edit_version (4B LE).
func makeIndexAAD(headerRaw []byte, editVersion uint32) []byte {
	aad := make([]byte, MainHeaderHashOffset+5+4)
	copy(aad[:MainHeaderHashOffset], headerRaw[:MainHeaderHashOffset])
	copy(aad[MainHeaderHashOffset:], "INDEX")
	binary.LittleEndian.PutUint32(aad[MainHeaderHashOffset+5:], editVersion)
	return aad
}

// makeChunkAAD builds the Data Chunk Additional Authenticated Data (Section 8.4):
// container_uuid (16B) || "CHUNK" || volume_idx (4B LE) || chunk_seq_id (8B LE) || uncompressed_len (4B LE).
func makeChunkAAD(containerUUID [16]byte, volumeIdx uint32, chunkSeqID uint64, uncompressedLen uint32) []byte {
	aad := make([]byte, 16+5+4+8+4)
	copy(aad[0:16], containerUUID[:])
	copy(aad[16:21], "CHUNK")
	binary.LittleEndian.PutUint32(aad[21:25], volumeIdx)
	binary.LittleEndian.PutUint64(aad[25:33], chunkSeqID)
	binary.LittleEndian.PutUint32(aad[33:37], uncompressedLen)
	return aad
}

// sealChunk encrypts payload with the given AEAD and splits the 16-byte tag from ciphertext.
func sealChunk(aead cipher.AEAD, nonce [NonceSize]byte, plaintext, aad []byte) (ciphertext []byte, tag [AuthTagSize]byte) {
	sealed := aead.Seal(nil, nonce[:], plaintext, aad)
	ctLen := len(sealed) - AuthTagSize
	ciphertext = sealed[:ctLen]
	copy(tag[:], sealed[ctLen:])
	return ciphertext, tag
}

// openChunk authenticates and decrypts ciphertext + tag using the given AEAD.
func openChunk(aead cipher.AEAD, nonce [NonceSize]byte, tag [AuthTagSize]byte, ciphertext, aad []byte) ([]byte, error) {
	combined := make([]byte, len(ciphertext)+AuthTagSize)
	copy(combined, ciphertext)
	copy(combined[len(ciphertext):], tag[:])
	plaintext, err := aead.Open(nil, nonce[:], combined, aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}
