package g3fc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/zeebo/blake3"
)

const (
	// MainHeaderSize is the fixed byte length of the Main Header (Section 3).
	MainHeaderSize = 256
	// MainHeaderHashOffset is the byte offset of header_hash and the end of hashed bytes 0..179.
	MainHeaderHashOffset = 180
	// FooterSize is the fixed byte length of the Footer (Section 9).
	FooterSize = 80
	// FooterHashOffset is the byte offset within the Footer where footer_hash starts (bytes 0..43 are hashed).
	FooterHashOffset = 44
	// ChunkHeaderSize is the fixed byte length of a chunk record header before payload (Section 4.1).
	ChunkHeaderSize = 36
	// FECHeaderSize is the fixed byte length of a Reed-Solomon FEC block header (Section 7.2).
	FECHeaderSize = 16
	// AuthTagSize is the fixed 128-bit AEAD authentication tag length.
	AuthTagSize = 16
	// NonceSize is the fixed 96-bit AEAD nonce length.
	NonceSize = 12

	// FlagSplitArchive indicates bit 0 in MainHeader.Flags for split volume containers.
	FlagSplitArchive uint16 = 1 << 0

	// dotNetEpochTicks is the number of 100-nanosecond intervals between
	// 0001-01-01T00:00:00Z and 1970-01-01T00:00:00Z.
	dotNetEpochTicks int64 = 621355968000000000
)

var (
	mainMagicBytes   = [4]byte{'G', '3', 'F', 'C'}
	footerMagicBytes = [4]byte{'G', '3', 'C', 'E'}
	fecMagicBytes    = [4]byte{'G', '3', 'R', 'S'}
)

// MainHeader represents the fixed 256-byte Main Header at byte offset 0 of a .g3fc file.
type MainHeader struct {
	MagicNumber           [4]byte
	FormatVersionMajor    uint16
	FormatVersionMinor    uint16
	ContainerUUID         [16]byte
	CreationTimestamp     int64
	ModificationTimestamp int64
	EditVersion           uint32
	CreatingSystem        [32]byte
	SoftwareVersion       [32]byte
	ChunkSize             uint32
	CompressionAlgo       CompressionAlgorithm
	EncryptionAlgo        EncryptionAlgorithm
	KDFAlgo               KDFAlgorithm
	FECScheme             FECScheme
	KDFSalt               [32]byte
	KDFMemoryKiB          uint32
	KDFIterations         uint32
	KDFParallelism        uint32
	FECDataShards         uint8
	FECParityShards       uint8
	Flags                 uint16
	DataFECOffset         uint64
	DataFECLength         uint64
	HeaderHash            [32]byte
	Reserved              [44]byte
}

// IsSplit reports whether FlagSplitArchive is set in Flags.
func (h MainHeader) IsSplit() bool {
	return h.Flags&FlagSplitArchive != 0
}

// MarshalBinary encodes MainHeader into its 256-byte Little Endian wire representation
// and populates HeaderHash with the BLAKE3-256 digest of bytes 0..179.
func (h *MainHeader) MarshalBinary() ([]byte, error) {
	if h.ChunkSize < MinChunkSize || h.ChunkSize > MaxChunkSize {
		return nil, fmt.Errorf("%w: %d", ErrInvalidChunkSize, h.ChunkSize)
	}
	buf := make([]byte, MainHeaderSize)
	copy(buf[0:4], h.MagicNumber[:])
	binary.LittleEndian.PutUint16(buf[4:6], h.FormatVersionMajor)
	binary.LittleEndian.PutUint16(buf[6:8], h.FormatVersionMinor)
	copy(buf[8:24], h.ContainerUUID[:])
	binary.LittleEndian.PutUint64(buf[24:32], uint64(h.CreationTimestamp))
	binary.LittleEndian.PutUint64(buf[32:40], uint64(h.ModificationTimestamp))
	binary.LittleEndian.PutUint32(buf[40:44], h.EditVersion)
	copy(buf[44:76], h.CreatingSystem[:])
	copy(buf[76:108], h.SoftwareVersion[:])
	binary.LittleEndian.PutUint32(buf[108:112], h.ChunkSize)
	buf[112] = byte(h.CompressionAlgo)
	buf[113] = byte(h.EncryptionAlgo)
	buf[114] = byte(h.KDFAlgo)
	buf[115] = byte(h.FECScheme)
	copy(buf[116:148], h.KDFSalt[:])
	binary.LittleEndian.PutUint32(buf[148:152], h.KDFMemoryKiB)
	binary.LittleEndian.PutUint32(buf[152:156], h.KDFIterations)
	binary.LittleEndian.PutUint32(buf[156:160], h.KDFParallelism)
	buf[160] = h.FECDataShards
	buf[161] = h.FECParityShards
	binary.LittleEndian.PutUint16(buf[162:164], h.Flags)
	binary.LittleEndian.PutUint64(buf[164:172], h.DataFECOffset)
	binary.LittleEndian.PutUint64(buf[172:180], h.DataFECLength)

	sum := blake3.Sum256(buf[:MainHeaderHashOffset])
	h.HeaderHash = sum
	copy(buf[180:212], sum[:])
	// Bytes 212..255 remain zeroed as reserved.
	return buf, nil
}

// ParseMainHeader decodes a 256-byte Main Header and verifies its magic, version,
// header_hash, and chunk_size bounds before returning.
func ParseMainHeader(raw []byte) (MainHeader, error) {
	var h MainHeader
	if len(raw) != MainHeaderSize {
		return h, fmt.Errorf("%w: expected %d header bytes, got %d", ErrHeaderCorrupted, MainHeaderSize, len(raw))
	}
	copy(h.MagicNumber[:], raw[0:4])
	if h.MagicNumber != mainMagicBytes {
		return h, ErrInvalidMagic
	}
	copy(h.HeaderHash[:], raw[180:212])
	expectedHash := blake3.Sum256(raw[:MainHeaderHashOffset])
	if !bytes.Equal(h.HeaderHash[:], expectedHash[:]) {
		return h, ErrHeaderCorrupted
	}

	h.FormatVersionMajor = binary.LittleEndian.Uint16(raw[4:6])
	h.FormatVersionMinor = binary.LittleEndian.Uint16(raw[6:8])
	if h.FormatVersionMajor != FormatVersionMajor || h.FormatVersionMinor != FormatVersionMinor {
		return h, fmt.Errorf("%w: %d.%d", ErrUnsupportedVersion, h.FormatVersionMajor, h.FormatVersionMinor)
	}

	copy(h.ContainerUUID[:], raw[8:24])
	h.CreationTimestamp = int64(binary.LittleEndian.Uint64(raw[24:32]))
	h.ModificationTimestamp = int64(binary.LittleEndian.Uint64(raw[32:40]))
	h.EditVersion = binary.LittleEndian.Uint32(raw[40:44])
	copy(h.CreatingSystem[:], raw[44:76])
	copy(h.SoftwareVersion[:], raw[76:108])
	h.ChunkSize = binary.LittleEndian.Uint32(raw[108:112])
	if h.ChunkSize < MinChunkSize || h.ChunkSize > MaxChunkSize {
		return h, fmt.Errorf("%w: %d", ErrInvalidChunkSize, h.ChunkSize)
	}
	h.CompressionAlgo = CompressionAlgorithm(raw[112])
	h.EncryptionAlgo = EncryptionAlgorithm(raw[113])
	h.KDFAlgo = KDFAlgorithm(raw[114])
	h.FECScheme = FECScheme(raw[115])
	copy(h.KDFSalt[:], raw[116:148])
	h.KDFMemoryKiB = binary.LittleEndian.Uint32(raw[148:152])
	h.KDFIterations = binary.LittleEndian.Uint32(raw[152:156])
	h.KDFParallelism = binary.LittleEndian.Uint32(raw[156:160])
	h.FECDataShards = raw[160]
	h.FECParityShards = raw[161]
	h.Flags = binary.LittleEndian.Uint16(raw[162:164])
	h.DataFECOffset = binary.LittleEndian.Uint64(raw[164:172])
	h.DataFECLength = binary.LittleEndian.Uint64(raw[172:180])
	copy(h.Reserved[:], raw[212:256])

	if h.Flags&^FlagSplitArchive != 0 {
		return h, fmt.Errorf("%w: unsupported header flags 0x%04x", ErrHeaderCorrupted, h.Flags)
	}
	if h.CompressionAlgo > CompressionZstd {
		return h, fmt.Errorf("%w: unsupported compression algorithm %d", ErrUnsupportedVersion, h.CompressionAlgo)
	}
	if h.EncryptionAlgo > EncryptionChaCha20Poly1305 {
		return h, fmt.Errorf("%w: unsupported encryption algorithm %d", ErrUnsupportedVersion, h.EncryptionAlgo)
	}
	if h.FECScheme > FECRSCauchy {
		return h, fmt.Errorf("%w: unsupported fec scheme %d", ErrUnsupportedVersion, h.FECScheme)
	}
	return h, nil
}

// HeaderAuthenticatedBytes returns the 180-byte prefix (bytes 0..179) bound into File Index AAD.
func HeaderAuthenticatedBytes(raw []byte) []byte {
	return raw[:MainHeaderHashOffset]
}

// Footer represents the fixed 80-byte Footer located at the end of a .g3fc file.
type Footer struct {
	FileIndexOffset   uint64
	FileIndexLength   uint64
	MetadataFECOffset uint64
	MetadataFECLength uint64
	TotalDataChunks   uint64
	EditVersion       uint32
	FooterHash        [32]byte
	FooterMagic       [4]byte
}

// MarshalBinary encodes Footer into its 80-byte Little Endian wire format and computes FooterHash.
func (f *Footer) MarshalBinary() []byte {
	buf := make([]byte, FooterSize)
	binary.LittleEndian.PutUint64(buf[0:8], f.FileIndexOffset)
	binary.LittleEndian.PutUint64(buf[8:16], f.FileIndexLength)
	binary.LittleEndian.PutUint64(buf[16:24], f.MetadataFECOffset)
	binary.LittleEndian.PutUint64(buf[24:32], f.MetadataFECLength)
	binary.LittleEndian.PutUint64(buf[32:40], f.TotalDataChunks)
	binary.LittleEndian.PutUint32(buf[40:44], f.EditVersion)

	sum := blake3.Sum256(buf[:FooterHashOffset])
	f.FooterHash = sum
	f.FooterMagic = footerMagicBytes
	copy(buf[44:76], sum[:])
	copy(buf[76:80], footerMagicBytes[:])
	return buf
}

// ParseFooter decodes and verifies the 80-byte Footer at the end of a .g3fc file.
func ParseFooter(raw []byte) (Footer, error) {
	var f Footer
	if len(raw) != FooterSize {
		return f, fmt.Errorf("%w: expected %d footer bytes, got %d", ErrFooterCorrupted, FooterSize, len(raw))
	}
	copy(f.FooterMagic[:], raw[76:80])
	if f.FooterMagic != footerMagicBytes {
		return f, fmt.Errorf("%w: invalid footer magic", ErrFooterCorrupted)
	}
	copy(f.FooterHash[:], raw[44:76])
	expected := blake3.Sum256(raw[:FooterHashOffset])
	if !bytes.Equal(f.FooterHash[:], expected[:]) {
		return f, ErrFooterCorrupted
	}

	f.FileIndexOffset = binary.LittleEndian.Uint64(raw[0:8])
	f.FileIndexLength = binary.LittleEndian.Uint64(raw[8:16])
	f.MetadataFECOffset = binary.LittleEndian.Uint64(raw[16:24])
	f.MetadataFECLength = binary.LittleEndian.Uint64(raw[24:32])
	f.TotalDataChunks = binary.LittleEndian.Uint64(raw[32:40])
	f.EditVersion = binary.LittleEndian.Uint32(raw[40:44])
	return f, nil
}

// ChunkHeader represents the 36-byte metadata prefix of a stored data chunk (Section 4.1).
type ChunkHeader struct {
	StoredLength    uint32 // Byte length of payload + 16-byte tag field.
	UncompressedLen uint32 // Plaintext byte length of this chunk.
	Nonce           [NonceSize]byte
	AuthTag         [AuthTagSize]byte
}

// MarshalBinary encodes ChunkHeader into its 36-byte Little Endian wire format.
func (c ChunkHeader) MarshalBinary() []byte {
	buf := make([]byte, ChunkHeaderSize)
	binary.LittleEndian.PutUint32(buf[0:4], c.StoredLength)
	binary.LittleEndian.PutUint32(buf[4:8], c.UncompressedLen)
	copy(buf[8:20], c.Nonce[:])
	copy(buf[20:36], c.AuthTag[:])
	return buf
}

// ParseChunkHeader decodes a 36-byte ChunkHeader and validates stored_length and uncompressed_len.
func ParseChunkHeader(raw []byte, maxChunkSize uint32) (ChunkHeader, error) {
	var c ChunkHeader
	if len(raw) != ChunkHeaderSize {
		return c, fmt.Errorf("%w: short chunk header", ErrDecryptionFailed)
	}
	c.StoredLength = binary.LittleEndian.Uint32(raw[0:4])
	c.UncompressedLen = binary.LittleEndian.Uint32(raw[4:8])
	if c.StoredLength < AuthTagSize {
		return c, fmt.Errorf("%w: chunk stored_length %d < %d", ErrZipBomb, c.StoredLength, AuthTagSize)
	}
	if c.UncompressedLen > maxChunkSize {
		return c, fmt.Errorf("%w: chunk uncompressed_len %d exceeds chunk_size %d", ErrZipBomb, c.UncompressedLen, maxChunkSize)
	}
	copy(c.Nonce[:], raw[8:20])
	copy(c.AuthTag[:], raw[20:36])
	return c, nil
}

// PayloadLength returns the byte length of the chunk payload following the 36-byte ChunkHeader.
func (c ChunkHeader) PayloadLength() uint32 {
	return c.StoredLength - AuthTagSize
}

// FECHeader represents the 16-byte header at the start of a Reed-Solomon FEC block (Section 7.2).
type FECHeader struct {
	Magic           [4]byte
	ShardSize       uint32
	ProtectedLength uint64
}

// MarshalBinary encodes FECHeader into its 16-byte Little Endian wire format.
func (h FECHeader) MarshalBinary() []byte {
	buf := make([]byte, FECHeaderSize)
	copy(buf[0:4], fecMagicBytes[:])
	binary.LittleEndian.PutUint32(buf[4:8], h.ShardSize)
	binary.LittleEndian.PutUint64(buf[8:16], h.ProtectedLength)
	return buf
}

// ParseFECHeader decodes and validates a 16-byte FECHeader.
func ParseFECHeader(raw []byte) (FECHeader, error) {
	var h FECHeader
	if len(raw) != FECHeaderSize {
		return h, fmt.Errorf("%w: expected %d bytes, got %d", ErrFECCorrupted, FECHeaderSize, len(raw))
	}
	copy(h.Magic[:], raw[0:4])
	if h.Magic != fecMagicBytes {
		return h, fmt.Errorf("%w: invalid FEC magic", ErrFECCorrupted)
	}
	h.ShardSize = binary.LittleEndian.Uint32(raw[4:8])
	h.ProtectedLength = binary.LittleEndian.Uint64(raw[8:16])
	if h.ShardSize == 0 {
		return h, fmt.Errorf("%w: zero shard_size", ErrFECCorrupted)
	}
	return h, nil
}

// encodeFixedString copies s into dst, truncating cleanly if longer and padding remaining bytes with 0x00.
func encodeFixedString(dst []byte, s string) {
	clear(dst)
	copy(dst, s)
}

// decodeFixedString extracts a UTF-8 string from a null-padded fixed byte slice.
func decodeFixedString(src []byte) string {
	return string(bytes.TrimRight(src, "\x00"))
}

// timeToTicks converts time.Time into 100-nanosecond intervals since 0001-01-01T00:00:00Z.
func timeToTicks(t time.Time) int64 {
	utc := t.UTC()
	return utc.Unix()*10_000_000 + int64(utc.Nanosecond()/100) + dotNetEpochTicks
}

// ticksToTime converts 100-nanosecond ticks since 0001-01-01T00:00:00Z into UTC time.Time.
func ticksToTime(ticks int64) time.Time {
	unixTicks := ticks - dotNetEpochTicks
	sec := unixTicks / 10_000_000
	rem := unixTicks % 10_000_000
	if rem < 0 {
		sec--
		rem += 10_000_000
	}
	return time.Unix(sec, rem*100).UTC()
}

// splitVolumePath returns the split data volume path (<archive>.g3fc<n> or <archive><n>).
func splitVolumePath(archivePath string, volumeIdx uint32) string {
	return fmt.Sprintf("%s%d", archivePath, volumeIdx)
}

// splitFECVolumePath returns the split Data FEC parity volume path (<archive>.fec<n>).
func splitFECVolumePath(archivePath string, parityIdx int) string {
	return fmt.Sprintf("%s.fec%d", archivePath, parityIdx)
}
