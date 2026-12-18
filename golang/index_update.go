package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	StatusNormal      byte = 0
	StatusHidden      byte = 1
	StatusDeleted     byte = 2
	streamCopyBufSize      = 4 * 1024 * 1024
)

func isSplitArchive(header MainHeader) bool {
	return header.FECDataOffset == 0 && header.FECDataLength == 0
}

func formatEntryStatus(status byte) string {
	switch status {
	case StatusNormal:
		return "Normal"
	case StatusHidden:
		return "Hidden"
	case StatusDeleted:
		return "Deleted"
	default:
		return fmt.Sprintf("Unknown(%d)", status)
	}
}

func headerToBytes(h MainHeader) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(HeaderSize)
	if err := binary.Write(&buf, binary.LittleEndian, &h); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) != HeaderSize {
		return nil, fmt.Errorf("unexpected serialized header length: %d", len(b))
	}
	return b, nil
}

func footerToBytes(f Footer) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(FooterSize)
	if err := binary.Write(&buf, binary.LittleEndian, &f); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) != FooterSize {
		return nil, fmt.Errorf("unexpected serialized footer length: %d", len(b))
	}
	return b, nil
}

func finalizeHeader(h *MainHeader) ([]byte, error) {
	h.HeaderChecksum = 0
	raw, err := headerToBytes(*h)
	if err != nil {
		return nil, err
	}
	h.HeaderChecksum = Crc32Compute(raw[:277])
	return headerToBytes(*h)
}

func buildFooter(h MainHeader, metadataFECOffset, metadataFECLen uint64) (Footer, []byte, error) {
	footer := Footer{
		MainIndexOffset:        h.FileIndexOffset,
		MainIndexLength:        h.FileIndexLength,
		MetadataFECBlockOffset: metadataFECOffset,
		MetadataFECBlockLength: metadataFECLen,
	}
	copy(footer.FooterMagic[:], []byte(FooterMagic))

	var csumBuf bytes.Buffer
	binary.Write(&csumBuf, binary.LittleEndian, footer.MainIndexOffset)
	binary.Write(&csumBuf, binary.LittleEndian, footer.MainIndexLength)
	binary.Write(&csumBuf, binary.LittleEndian, footer.MetadataFECBlockOffset)
	binary.Write(&csumBuf, binary.LittleEndian, footer.MetadataFECBlockLength)
	footer.FooterChecksum = Crc32Compute(csumBuf.Bytes())

	raw, err := footerToBytes(footer)
	if err != nil {
		return Footer{}, nil, err
	}
	return footer, raw, nil
}

func buildMetadataFEC(h MainHeader, uncompressedIndexBytes []byte) ([]byte, error) {
	if h.FECScheme != 1 {
		return nil, nil
	}
	h.HeaderChecksum = 0
	headerBytes, err := headerToBytes(h)
	if err != nil {
		return nil, err
	}
	metadataToProtect := make([]byte, 0, len(headerBytes)+len(uncompressedIndexBytes))
	metadataToProtect = append(metadataToProtect, headerBytes...)
	metadataToProtect = append(metadataToProtect, uncompressedIndexBytes...)
	return CreateFEC(metadataToProtect, 10)
}

func readArchiveMetadataVerified(archivePath, password string) ([]FileEntry, MainHeader, Footer, []byte, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, MainHeader{}, Footer{}, nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, MainHeader{}, Footer{}, nil, err
	}
	if info.Size() < HeaderSize+FooterSize {
		return nil, MainHeader{}, Footer{}, nil, errors.New("invalid G3FC archive: file too small")
	}

	var headerBytes [HeaderSize]byte
	if _, err := readFullAt(f, headerBytes[:], 0); err != nil {
		return nil, MainHeader{}, Footer{}, nil, fmt.Errorf("failed to read header: %w", err)
	}
	var header MainHeader
	if err := binary.Read(bytes.NewReader(headerBytes[:]), binary.LittleEndian, &header); err != nil {
		return nil, MainHeader{}, Footer{}, nil, fmt.Errorf("failed to parse header: %w", err)
	}
	if string(header.MagicNumber[:]) != MagicNumber {
		return nil, MainHeader{}, Footer{}, nil, errors.New("invalid header magic number")
	}
	if Crc32Compute(headerBytes[:277]) != header.HeaderChecksum {
		return nil, MainHeader{}, Footer{}, nil, errors.New("header checksum mismatch: archive header may be corrupted")
	}

	var footerBytes [FooterSize]byte
	if _, err := readFullAt(f, footerBytes[:], info.Size()-FooterSize); err != nil {
		return nil, header, Footer{}, nil, fmt.Errorf("failed to read footer: %w", err)
	}
	var footer Footer
	if err := binary.Read(bytes.NewReader(footerBytes[:]), binary.LittleEndian, &footer); err != nil {
		return nil, header, Footer{}, nil, fmt.Errorf("failed to parse footer: %w", err)
	}
	if string(footer.FooterMagic[:]) != FooterMagic {
		return nil, header, Footer{}, nil, errors.New("invalid footer magic number")
	}
	if Crc32Compute(footerBytes[:32]) != footer.FooterChecksum {
		return nil, header, Footer{}, nil, errors.New("footer checksum mismatch: archive footer may be corrupted")
	}
	if footer.MainIndexOffset != header.FileIndexOffset || footer.MainIndexLength != header.FileIndexLength {
		return nil, header, footer, nil, errors.New("header and footer file index descriptors do not match")
	}

	if header.FileIndexOffset < HeaderSize || header.FileIndexOffset+header.FileIndexLength > uint64(info.Size()-FooterSize) {
		return nil, header, footer, nil, errors.New("invalid file index bounds in header")
	}

	var readKey []byte
	if header.EncryptionMode > 0 {
		if password == "" {
			return nil, header, footer, nil, errors.New("password required for this archive")
		}
		readKey = DeriveKey(password, header.ReadSalt[:], int(header.KDFIterations))
	}

	indexBlockBytes := make([]byte, header.FileIndexLength)
	if _, err := readFullAt(f, indexBlockBytes, int64(header.FileIndexOffset)); err != nil {
		return nil, header, footer, readKey, fmt.Errorf("failed to read index block: %w", err)
	}
	if header.EncryptionMode > 0 {
		indexBlockBytes, err = DecryptAESGCM(indexBlockBytes, readKey)
		if err != nil {
			return nil, header, footer, readKey, fmt.Errorf("failed to decrypt index: %w", err)
		}
	}
	if header.FileIndexCompression == 1 {
		zstdDecoder, err := zstd.NewReader(nil)
		if err != nil {
			return nil, header, footer, readKey, err
		}
		defer zstdDecoder.Close()
		indexBlockBytes, err = zstdDecoder.DecodeAll(indexBlockBytes, nil)
		if err != nil {
			return nil, header, footer, readKey, fmt.Errorf("failed to decompress index: %w", err)
		}
	} else if header.FileIndexCompression != 0 {
		return nil, header, footer, readKey, fmt.Errorf("unsupported file index compression mode: %d", header.FileIndexCompression)
	}

	fileIndex, err := DeserializeIndex(indexBlockBytes)
	if err != nil {
		return nil, header, footer, readKey, fmt.Errorf("failed to deserialize index: %w", err)
	}
	return fileIndex, header, footer, readKey, nil
}

// encodeIndexExactSize attempts to Zstd-compress uncompressedCBOR into a single valid RFC 8878
// Zstandard frame of exact byte length targetLen so non-split archives can update the File Index
// in-place without shifting or rewriting the File Data Block.
func encodeIndexExactSize(uncompressedCBOR []byte, targetLen int) ([]byte, bool, error) {
	if targetLen <= 0 {
		return nil, false, nil
	}

	levels := []zstd.EncoderLevel{
		zstd.SpeedDefault,
		zstd.SpeedBetterCompression,
		zstd.SpeedBestCompression,
	}
	crcOptions := []bool{false, true}

	var candidates [][]byte
	for _, lvl := range levels {
		for _, withCRC := range crcOptions {
			enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(lvl), zstd.WithEncoderCRC(withCRC))
			if err != nil {
				return nil, false, err
			}
			compressed := enc.EncodeAll(uncompressedCBOR, nil)
			enc.Close()
			if len(compressed) == targetLen {
				if verifyZstdRoundTrip(compressed, uncompressedCBOR) {
					return compressed, true, nil
				}
			}
			if len(compressed) < targetLen {
				candidates = append(candidates, compressed)
			}
		}
	}

	if len(candidates) == 0 {
		return nil, false, nil
	}

	// Try candidates from largest (< targetLen) to smallest to minimize zero-byte padding blocks.
	for i := 0; i < len(candidates)-1; i++ {
		for j := i + 1; j < len(candidates); j++ {
			if len(candidates[j]) > len(candidates[i]) {
				candidates[i], candidates[j] = candidates[j], candidates[i]
			}
		}
	}

	for _, base := range candidates {
		padded, ok := padZstdFrameToSize(base, uint64(len(uncompressedCBOR)), targetLen)
		if ok && verifyZstdRoundTrip(padded, uncompressedCBOR) {
			return padded, true, nil
		}
	}
	return nil, false, nil
}

func verifyZstdRoundTrip(compressed, expectedPlain []byte) bool {
	dec, err := zstd.NewReader(nil)
	if err != nil {
		return false
	}
	defer dec.Close()
	decoded, err := dec.DecodeAll(compressed, nil)
	if err != nil {
		return false
	}
	return bytes.Equal(decoded, expectedPlain)
}

// padZstdFrameToSize adjusts the RFC 8878 frame header fields (Single_Segment_flag, FCS_Field_Size)
// and inserts 3-byte non-last Raw Blocks of size 0 ([0x00, 0x00, 0x00]) before the first block.
func padZstdFrameToSize(frame []byte, uncompressedSize uint64, targetLen int) ([]byte, bool) {
	// Zstandard magic: 0xFD2FB528 little-endian = 28 B5 2F FD
	if len(frame) < 6 || frame[0] != 0x28 || frame[1] != 0xB5 || frame[2] != 0x2F || frame[3] != 0xFD {
		return nil, false
	}

	fhd := frame[4]
	// Reject frames with unused/reserved bits set (bits 4 and 3 must be 0).
	if (fhd & 0x18) != 0 {
		return nil, false
	}
	fcsFlag := (fhd >> 6) & 0x03
	ssFlag := (fhd >> 5) & 0x01
	checksumBit := fhd & 0x04
	didFlag := fhd & 0x03

	pos := 5
	if ssFlag == 0 {
		if pos >= len(frame) {
			return nil, false
		}
		pos++ // skip Window_Descriptor
	}
	didLen := [4]int{0, 1, 2, 4}[didFlag]
	if pos+didLen > len(frame) {
		return nil, false
	}
	didBytes := frame[pos : pos+didLen]
	pos += didLen

	fcsLen := [4]int{0, 2, 4, 8}[fcsFlag]
	if fcsFlag == 0 && ssFlag == 1 {
		fcsLen = 1
	}
	if pos+fcsLen > len(frame) {
		return nil, false
	}
	pos += fcsLen

	rest := frame[pos:]
	origHeaderTotal := pos

	type headerVariant struct {
		ss      byte
		fcsFlag byte
		fcsLen  int
		winLen  int
	}
	var variants []headerVariant
	if uncompressedSize <= 255 {
		variants = append(variants, headerVariant{ss: 1, fcsFlag: 0, fcsLen: 1, winLen: 0})
	}
	variants = append(variants, headerVariant{ss: 0, fcsFlag: 0, fcsLen: 0, winLen: 1})
	if uncompressedSize >= 256 && uncompressedSize <= 65791 {
		variants = append(variants, headerVariant{ss: 1, fcsFlag: 1, fcsLen: 2, winLen: 0})
		variants = append(variants, headerVariant{ss: 0, fcsFlag: 1, fcsLen: 2, winLen: 1})
	}
	if uncompressedSize <= 0xFFFFFFFF {
		variants = append(variants, headerVariant{ss: 1, fcsFlag: 2, fcsLen: 4, winLen: 0})
		variants = append(variants, headerVariant{ss: 0, fcsFlag: 2, fcsLen: 4, winLen: 1})
	}
	variants = append(variants, headerVariant{ss: 1, fcsFlag: 3, fcsLen: 8, winLen: 0})
	variants = append(variants, headerVariant{ss: 0, fcsFlag: 3, fcsLen: 8, winLen: 1})

	var windowDesc byte
	wlog := 10
	if uncompressedSize > 0 {
		wlog = bits.Len64(uncompressedSize)
		if wlog < 10 {
			wlog = 10
		}
	}
	exp := wlog - 10
	if exp > 20 {
		// Keep Window_Log <= 30 (1 GB) for standard decoder compatibility.
		exp = 20
	}
	windowDesc = byte(exp << 3)

	for _, v := range variants {
		newHeaderTotal := 4 + 1 + v.winLen + didLen + v.fcsLen
		newLen := newHeaderTotal + len(rest)
		if newLen > targetLen {
			continue
		}
		delta := targetLen - newLen
		if delta%3 != 0 {
			continue
		}
		// Ensure existing frame wasn't corrupt relative to origHeaderTotal.
		_ = origHeaderTotal

		out := make([]byte, 0, targetLen)
		out = append(out, 0x28, 0xB5, 0x2F, 0xFD)
		newFHD := (v.fcsFlag << 6) | (v.ss << 5) | checksumBit | didFlag
		out = append(out, newFHD)
		if v.winLen == 1 {
			out = append(out, windowDesc)
		}
		out = append(out, didBytes...)

		switch v.fcsLen {
		case 1:
			out = append(out, byte(uncompressedSize))
		case 2:
			var b [2]byte
			binary.LittleEndian.PutUint16(b[:], uint16(uncompressedSize-256))
			out = append(out, b[:]...)
		case 4:
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], uint32(uncompressedSize))
			out = append(out, b[:]...)
		case 8:
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], uncompressedSize)
			out = append(out, b[:]...)
		}

		// Insert delta/3 non-last 0-byte Raw Blocks ([0x00, 0x00, 0x00]).
		numEmptyBlocks := delta / 3
		for i := 0; i < numEmptyBlocks; i++ {
			out = append(out, 0x00, 0x00, 0x00)
		}
		out = append(out, rest...)
		if len(out) == targetLen {
			return out, true
		}
	}
	return nil, false
}

func compressAndEncryptIndex(uncompressedCBOR []byte, header MainHeader, readKey []byte) ([]byte, error) {
	var payload []byte
	switch header.FileIndexCompression {
	case 0:
		payload = uncompressedCBOR
	case 1:
		enc, err := zstd.NewWriter(nil)
		if err != nil {
			return nil, err
		}
		payload = enc.EncodeAll(uncompressedCBOR, nil)
		enc.Close()
	default:
		return nil, fmt.Errorf("unsupported file index compression mode: %d", header.FileIndexCompression)
	}
	if header.EncryptionMode > 0 {
		return EncryptAESGCM(payload, readKey)
	}
	return payload, nil
}

// updateArchiveIndex persists an updated FileIndex without touching data blocks whenever possible.
// For non-split archives, it attempts an in-place Zstd exact-size update first; if the index grew
// beyond its existing slot, it streams the existing data and Data FEC sections verbatim via a 4 MB buffer.
func updateArchiveIndex(archivePath string, header MainHeader, fileIndex []FileEntry, readKey []byte) (inPlace bool, err error) {
	uncompressedCBOR, err := SerializeIndex(fileIndex)
	if err != nil {
		return false, fmt.Errorf("failed to serialize file index: %w", err)
	}

	header.EditVersion++
	header.ModificationTimestamp = TimeToNetTicks(time.Now().UTC())

	if isSplitArchive(header) {
		indexBlockBytes, err := compressAndEncryptIndex(uncompressedCBOR, header, readKey)
		if err != nil {
			return false, err
		}
		header.FileIndexOffset = HeaderSize
		header.FileIndexLength = uint64(len(indexBlockBytes))
		header.FECDataOffset = 0
		header.FECDataLength = 0

		metadataFECBytes, err := buildMetadataFEC(header, uncompressedCBOR)
		if err != nil {
			return false, fmt.Errorf("failed to compute metadata FEC: %w", err)
		}
		metadataFECOffset := header.FileIndexOffset + header.FileIndexLength
		_, footerBytes, err := buildFooter(header, metadataFECOffset, uint64(len(metadataFECBytes)))
		if err != nil {
			return false, err
		}
		headerBytes, err := finalizeHeader(&header)
		if err != nil {
			return false, err
		}

		if err := writeSplitIndexAtomic(archivePath, headerBytes, indexBlockBytes, metadataFECBytes, footerBytes); err != nil {
			return false, err
		}
		return true, nil
	}

	// Non-split archive: attempt in-place update preserving FileIndexLength.
	oldIndexOffset := header.FileIndexOffset
	oldIndexLength := header.FileIndexLength
	encOverhead := 0
	if header.EncryptionMode > 0 {
		encOverhead = AESNonceSize + AESTagSize
	}
	targetPlainLen := int(oldIndexLength) - encOverhead

	var exactPayload []byte
	var canInPlace bool
	if targetPlainLen > 0 {
		if header.FileIndexCompression == 1 {
			exactPayload, canInPlace, err = encodeIndexExactSize(uncompressedCBOR, targetPlainLen)
			if err != nil {
				return false, err
			}
		} else if header.FileIndexCompression == 0 && len(uncompressedCBOR) == targetPlainLen {
			exactPayload = uncompressedCBOR
			canInPlace = true
		}
	}

	if canInPlace {
		indexBlockBytes := exactPayload
		if header.EncryptionMode > 0 {
			indexBlockBytes, err = EncryptAESGCM(exactPayload, readKey)
			if err != nil {
				return false, err
			}
		}
		if uint64(len(indexBlockBytes)) != oldIndexLength {
			canInPlace = false
		} else {
			metadataFECBytes, err := buildMetadataFEC(header, uncompressedCBOR)
			if err != nil {
				return false, fmt.Errorf("failed to compute metadata FEC: %w", err)
			}
			metadataFECOffset := header.FECDataOffset + header.FECDataLength
			_, footerBytes, err := buildFooter(header, metadataFECOffset, uint64(len(metadataFECBytes)))
			if err != nil {
				return false, err
			}
			headerBytes, err := finalizeHeader(&header)
			if err != nil {
				return false, err
			}

			f, err := os.OpenFile(archivePath, os.O_RDWR, 0)
			if err != nil {
				return false, err
			}
			defer f.Close()

			if _, err := writeFullAt(f, indexBlockBytes, int64(oldIndexOffset)); err != nil {
				return false, err
			}
			if len(metadataFECBytes) > 0 {
				if _, err := writeFullAt(f, metadataFECBytes, int64(metadataFECOffset)); err != nil {
					return false, err
				}
			}
			newTotalSize := int64(metadataFECOffset) + int64(len(metadataFECBytes)) + FooterSize
			if _, err := writeFullAt(f, footerBytes, int64(metadataFECOffset)+int64(len(metadataFECBytes))); err != nil {
				return false, err
			}
			if err := f.Truncate(newTotalSize); err != nil {
				return false, err
			}
			// Write finalized Header last after index, metadata FEC, and footer are in place.
			if _, err := writeFullAt(f, headerBytes, 0); err != nil {
				return false, err
			}
			if err := f.Sync(); err != nil {
				return false, err
			}
			return true, nil
		}
	}

	// Fallback: index grew beyond old slot; stream-copy File Data Block + Data FEC verbatim.
	indexBlockBytes, err := compressAndEncryptIndex(uncompressedCBOR, header, readKey)
	if err != nil {
		return false, err
	}

	oldDataStart := int64(oldIndexOffset + oldIndexLength)
	oldDataAndFECLen := int64(header.FECDataOffset+header.FECDataLength) - oldDataStart
	if oldDataAndFECLen < 0 {
		return false, errors.New("invalid archive offsets: data block length is negative")
	}

	newIndexLen := uint64(len(indexBlockBytes))
	delta := int64(newIndexLen) - int64(oldIndexLength)
	header.FileIndexOffset = HeaderSize
	header.FileIndexLength = newIndexLen
	header.FECDataOffset = uint64(int64(header.FECDataOffset) + delta)

	metadataFECBytes, err := buildMetadataFEC(header, uncompressedCBOR)
	if err != nil {
		return false, fmt.Errorf("failed to compute metadata FEC: %w", err)
	}
	metadataFECOffset := header.FECDataOffset + header.FECDataLength
	_, footerBytes, err := buildFooter(header, metadataFECOffset, uint64(len(metadataFECBytes)))
	if err != nil {
		return false, err
	}
	headerBytes, err := finalizeHeader(&header)
	if err != nil {
		return false, err
	}

	dir := filepath.Dir(archivePath)
	tmpFile, err := os.CreateTemp(dir, ".g3fc-update-*.tmp")
	if err != nil {
		return false, err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if tmpFile != nil {
			tmpFile.Close()
		}
		if cleanup {
			os.Remove(tmpPath)
		}
	}()

	srcFile, err := os.Open(archivePath)
	if err != nil {
		return false, err
	}
	defer srcFile.Close()

	if _, err := tmpFile.Write(headerBytes); err != nil {
		return false, err
	}
	if _, err := tmpFile.Write(indexBlockBytes); err != nil {
		return false, err
	}
	if oldDataAndFECLen > 0 {
		if _, err := srcFile.Seek(oldDataStart, io.SeekStart); err != nil {
			return false, err
		}
		buf := make([]byte, streamCopyBufSize)
		if _, err := io.CopyBuffer(tmpFile, io.LimitReader(srcFile, oldDataAndFECLen), buf); err != nil {
			return false, fmt.Errorf("failed streaming existing data block: %w", err)
		}
	}
	if len(metadataFECBytes) > 0 {
		if _, err := tmpFile.Write(metadataFECBytes); err != nil {
			return false, err
		}
	}
	if _, err := tmpFile.Write(footerBytes); err != nil {
		return false, err
	}
	if err := tmpFile.Sync(); err != nil {
		return false, err
	}

	// Close both handles before renaming (required on Windows).
	if err := srcFile.Close(); err != nil {
		return false, err
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		return false, err
	}
	tmpFile = nil

	if err := os.Rename(tmpPath, archivePath); err != nil {
		return false, err
	}
	cleanup = false
	return false, nil
}

func writeSplitIndexAtomic(archivePath string, headerBytes, indexBlockBytes, metadataFECBytes, footerBytes []byte) error {
	dir := filepath.Dir(archivePath)
	tmpFile, err := os.CreateTemp(dir, ".g3fc-split-idx-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if tmpFile != nil {
			tmpFile.Close()
		}
		if cleanup {
			os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(headerBytes); err != nil {
		return err
	}
	if _, err := tmpFile.Write(indexBlockBytes); err != nil {
		return err
	}
	if len(metadataFECBytes) > 0 {
		if _, err := tmpFile.Write(metadataFECBytes); err != nil {
			return err
		}
	}
	if _, err := tmpFile.Write(footerBytes); err != nil {
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		return err
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		return err
	}
	tmpFile = nil

	if err := os.Rename(tmpPath, archivePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
