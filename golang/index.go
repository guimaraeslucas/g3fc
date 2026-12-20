package g3fc

import (
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// ChunkDescriptor locates one encrypted/compressed chunk inside a data block or split volume.
// Wire format is a 4-element CBOR array: [volume_idx, offset, stored_size, chunk_seq_id].
type ChunkDescriptor struct {
	_          struct{} `cbor:",toarray"`
	VolumeIdx  uint32
	Offset     uint64
	StoredSize uint64
	ChunkSeqID uint64
}

// FileEntry represents a single file, directory, or symbolic link in the G3FC File Index.
type FileEntry struct {
	Path             string
	Type             string
	UUID             [16]byte
	CreationTime     int64
	ModificationTime int64
	Permissions      uint16
	UID              *uint32
	GID              *uint32
	SymlinkTarget    string
	Status           EntryStatus
	UncompressedSize uint64
	BLAKE3Hash       [32]byte
	Chunks           []ChunkDescriptor
}

// StoredBytes returns the total on-disk byte footprint of all chunks referenced by this entry.
func (e FileEntry) StoredBytes() uint64 {
	var total uint64
	for _, c := range e.Chunks {
		total += c.StoredSize
	}
	return total
}

// cborFileEntry matches Table 3 of g3fc-spec-02 exactly, ensuring 0-byte files still encode
// uncompressed_size, blake3_hash, and chunks while directories and symlinks omit them.
type cborFileEntry struct {
	Path             string             `cbor:"path"`
	Type             string             `cbor:"type"`
	UUID             []byte             `cbor:"uuid"`
	CreationTime     int64              `cbor:"creation_time"`
	ModificationTime int64              `cbor:"modification_time"`
	Permissions      uint16             `cbor:"permissions"`
	UID              *uint32            `cbor:"uid,omitempty"`
	GID              *uint32            `cbor:"gid,omitempty"`
	SymlinkTarget    string             `cbor:"symlink_target,omitempty"`
	Status           uint8              `cbor:"status"`
	UncompressedSize *uint64            `cbor:"uncompressed_size,omitempty"`
	BLAKE3Hash       []byte             `cbor:"blake3_hash,omitempty"`
	Chunks           *[]ChunkDescriptor `cbor:"chunks,omitempty"`
}

func toCBORFileEntry(e FileEntry) cborFileEntry {
	out := cborFileEntry{
		Path:             e.Path,
		Type:             e.Type,
		UUID:             e.UUID[:],
		CreationTime:     e.CreationTime,
		ModificationTime: e.ModificationTime,
		Permissions:      e.Permissions,
		UID:              e.UID,
		GID:              e.GID,
		SymlinkTarget:    e.SymlinkTarget,
		Status:           uint8(e.Status),
	}
	if e.Type == TypeFile {
		sz := e.UncompressedSize
		chunks := e.Chunks
		if chunks == nil {
			chunks = []ChunkDescriptor{}
		}
		out.UncompressedSize = &sz
		out.BLAKE3Hash = e.BLAKE3Hash[:]
		out.Chunks = &chunks
	}
	return out
}

func fromCBORFileEntry(in cborFileEntry) (FileEntry, error) {
	cleanPath, err := validateArchivePath(in.Path)
	if err != nil {
		return FileEntry{}, err
	}
	if len(in.UUID) != 16 {
		return FileEntry{}, fmt.Errorf("%w: entry %q invalid uuid length %d", ErrHeaderCorrupted, cleanPath, len(in.UUID))
	}
	if in.Status > uint8(StatusDeleted) {
		return FileEntry{}, fmt.Errorf("%w: entry %q invalid status %d", ErrHeaderCorrupted, cleanPath, in.Status)
	}

	e := FileEntry{
		Path:             cleanPath,
		Type:             in.Type,
		CreationTime:     in.CreationTime,
		ModificationTime: in.ModificationTime,
		Permissions:      in.Permissions,
		UID:              in.UID,
		GID:              in.GID,
		SymlinkTarget:    in.SymlinkTarget,
		Status:           EntryStatus(in.Status),
	}
	copy(e.UUID[:], in.UUID)

	switch in.Type {
	case TypeFile:
		if in.UncompressedSize != nil {
			e.UncompressedSize = *in.UncompressedSize
		}
		if len(in.BLAKE3Hash) != 32 {
			return FileEntry{}, fmt.Errorf("%w: file %q invalid blake3_hash length %d", ErrHeaderCorrupted, cleanPath, len(in.BLAKE3Hash))
		}
		copy(e.BLAKE3Hash[:], in.BLAKE3Hash)
		if in.Chunks != nil {
			e.Chunks = *in.Chunks
		}
	case TypeDirectory:
	case TypeSymlink:
		if err := validateSymlinkTarget(cleanPath, in.SymlinkTarget); err != nil {
			return FileEntry{}, err
		}
	default:
		return FileEntry{}, fmt.Errorf("%w: unsupported entry type %q", ErrHeaderCorrupted, in.Type)
	}
	return e, nil
}

// encodeFileIndex serializes entries to CBOR, applies Zstandard compression if configured,
// and encrypts with Nonce (12B) || AuthTag (16B) || Ciphertext if encryption is active.
func encodeFileIndex(entries []FileEntry, header MainHeader, headerRaw []byte, indexKey []byte, compLevel int) ([]byte, error) {
	wire := make([]cborFileEntry, len(entries))
	for i, e := range entries {
		wire[i] = toCBORFileEntry(e)
	}
	cborBytes, err := cbor.Marshal(wire)
	if err != nil {
		return nil, err
	}

	payload := cborBytes
	if header.CompressionAlgo == CompressionZstd {
		payload, err = compressZstd(cborBytes, compLevel)
		if err != nil {
			return nil, err
		}
	}

	if header.EncryptionAlgo == EncryptionNone {
		return payload, nil
	}

	aead, err := newAEAD(header.EncryptionAlgo, indexKey)
	if err != nil {
		return nil, err
	}
	nonceBytes, err := randomBytes(NonceSize)
	if err != nil {
		return nil, err
	}
	var nonce [NonceSize]byte
	copy(nonce[:], nonceBytes)

	aad := makeIndexAAD(headerRaw, header.EditVersion)
	sealed := aead.Seal(nil, nonce[:], payload, aad)
	ctLen := len(sealed) - AuthTagSize
	ciphertext := sealed[:ctLen]
	tag := sealed[ctLen:]

	// Section 5 exact prefix: Nonce (12B) || Auth Tag (16B) || Ciphertext.
	out := make([]byte, 0, NonceSize+AuthTagSize+len(ciphertext))
	out = append(out, nonce[:]...)
	out = append(out, tag...)
	out = append(out, ciphertext...)
	return out, nil
}

// decodeFileIndex decrypts (if encrypted), decompresses (with zipbomb bounds), and decodes the CBOR File Index.
func decodeFileIndex(raw []byte, header MainHeader, headerRaw []byte, indexKey []byte, limits Limits) ([]FileEntry, error) {
	limits = limits.withDefaults()
	payload := raw

	if header.EncryptionAlgo != EncryptionNone {
		if len(raw) < NonceSize+AuthTagSize {
			return nil, ErrDecryptionFailed
		}
		aead, err := newAEAD(header.EncryptionAlgo, indexKey)
		if err != nil {
			return nil, err
		}
		var nonce [NonceSize]byte
		var tag [AuthTagSize]byte
		copy(nonce[:], raw[:NonceSize])
		copy(tag[:], raw[NonceSize:NonceSize+AuthTagSize])
		ciphertext := raw[NonceSize+AuthTagSize:]

		aad := makeIndexAAD(headerRaw, header.EditVersion)
		payload, err = openChunk(aead, nonce, tag, ciphertext, aad)
		if err != nil {
			return nil, err
		}
	}

	if header.CompressionAlgo == CompressionZstd {
		compressedLen := uint64(len(payload))
		decompressed, err := decompressZstdBounded(payload, limits.MaxIndexSize, limits.MaxIndexSize, false)
		if err != nil {
			return nil, err
		}
		if err := checkCompressionRatio(uint64(len(decompressed)), compressedLen, limits.MaxCompressionRatio); err != nil {
			return nil, err
		}
		payload = decompressed
	} else if uint64(len(payload)) > limits.MaxIndexSize {
		return nil, fmt.Errorf("%w: file index size %d exceeds limit %d", ErrZipBomb, len(payload), limits.MaxIndexSize)
	}

	maxElems := max(limits.MaxFileCount, 1024)
	decMode, err := cbor.DecOptions{
		MaxArrayElements: maxElems,
		MaxMapPairs:      maxElems,
		MaxNestedLevels:  8,
	}.DecMode()
	if err != nil {
		return nil, err
	}

	var wire []cborFileEntry
	if err := decMode.Unmarshal(payload, &wire); err != nil {
		return nil, fmt.Errorf("%w: invalid CBOR file index: %v", ErrHeaderCorrupted, err)
	}
	if limits.MaxFileCount > 0 && len(wire) > limits.MaxFileCount {
		return nil, fmt.Errorf("%w: entry count %d exceeds limit %d", ErrZipBomb, len(wire), limits.MaxFileCount)
	}

	entries := make([]FileEntry, 0, len(wire))
	var totalChunks uint64
	for _, w := range wire {
		e, err := fromCBORFileEntry(w)
		if err != nil {
			return nil, err
		}
		totalChunks += uint64(len(e.Chunks))
		if limits.MaxChunkCount > 0 && totalChunks > limits.MaxChunkCount {
			return nil, fmt.Errorf("%w: chunk count %d exceeds limit %d", ErrZipBomb, totalChunks, limits.MaxChunkCount)
		}
		entries = append(entries, e)
	}
	return entries, nil
}
