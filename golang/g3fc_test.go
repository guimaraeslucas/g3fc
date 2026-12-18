package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func deterministicBytes(n int, seed byte) []byte {
	b := make([]byte, n)
	var x uint32 = uint32(seed)*1664525 + 1013904223
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x >> 24)
	}
	return b
}

func writeTempFile(t *testing.T, dir, relPath string, data []byte) string {
	t.Helper()
	full := filepath.Join(dir, relPath)
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0644); err != nil {
		t.Fatal(err)
	}
	return full
}

func assertArchiveSpecValid(t *testing.T, archivePath, password string, expectedEditVersion uint32) ([]FileEntry, MainHeader, Footer) {
	t.Helper()
	fileIndex, header, footer, _, err := readArchiveMetadataVerified(archivePath, password)
	if err != nil {
		t.Fatalf("readArchiveMetadataVerified failed: %v", err)
	}
	if header.FormatVersionMajor != 1 || header.FormatVersionMinor != 0 {
		t.Fatalf("unexpected format version %d.%d", header.FormatVersionMajor, header.FormatVersionMinor)
	}
	if header.EditVersion != expectedEditVersion {
		t.Fatalf("expected EditVersion=%d, got %d", expectedEditVersion, header.EditVersion)
	}

	info, err := os.Stat(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if isSplitArchive(header) {
		expectedSize := int64(HeaderSize) + int64(header.FileIndexLength) + int64(footer.MetadataFECBlockLength) + FooterSize
		if info.Size() != expectedSize {
			t.Fatalf("split archive size mismatch: got %d, expected %d", info.Size(), expectedSize)
		}
	} else {
		if header.FECDataOffset < header.FileIndexOffset+header.FileIndexLength {
			t.Fatalf("invalid FECDataOffset %d < indexEnd %d", header.FECDataOffset, header.FileIndexOffset+header.FileIndexLength)
		}
		expectedMetaOff := header.FECDataOffset + header.FECDataLength
		if footer.MetadataFECBlockOffset != expectedMetaOff {
			t.Fatalf("MetadataFECBlockOffset=%d, expected=%d", footer.MetadataFECBlockOffset, expectedMetaOff)
		}
		expectedSize := int64(expectedMetaOff) + int64(footer.MetadataFECBlockLength) + FooterSize
		if info.Size() != expectedSize {
			t.Fatalf("non-split archive size mismatch: got %d, expected %d", info.Size(), expectedSize)
		}

		// Verify Data FEC bit-for-bit if present.
		dataStart := int64(header.FileIndexOffset + header.FileIndexLength)
		dataLen := int64(header.FECDataOffset) - dataStart
		if header.FECScheme == 1 && dataLen > 0 {
			dataBytes := make([]byte, dataLen)
			if _, err := readFullAt(f, dataBytes, dataStart); err != nil {
				t.Fatal(err)
			}
			expectedDataFEC, err := CreateFEC(dataBytes, header.FECLevel)
			if err != nil {
				t.Fatal(err)
			}
			actualDataFEC := make([]byte, header.FECDataLength)
			if _, err := readFullAt(f, actualDataFEC, int64(header.FECDataOffset)); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(expectedDataFEC, actualDataFEC) {
				t.Fatalf("Data FEC block mismatch (got %d bytes, expected %d bytes)", len(actualDataFEC), len(expectedDataFEC))
			}
		}
	}

	// Verify Metadata FEC bit-for-bit if FECScheme == 1.
	if header.FECScheme == 1 {
		uncompressedCBOR, err := SerializeIndex(fileIndex)
		if err != nil {
			t.Fatal(err)
		}
		expectedMetaFEC, err := buildMetadataFEC(header, uncompressedCBOR)
		if err != nil {
			t.Fatal(err)
		}
		actualMetaFEC := make([]byte, footer.MetadataFECBlockLength)
		if _, err := readFullAt(f, actualMetaFEC, int64(footer.MetadataFECBlockOffset)); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(expectedMetaFEC, actualMetaFEC) {
			t.Fatalf("Metadata FEC block mismatch (got %d bytes, expected %d bytes)", len(actualMetaFEC), len(expectedMetaFEC))
		}
	}

	return fileIndex, header, footer
}

func TestStreamAESGCMEquivalenceAndTamper(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	sizes := []int{0, 1, 15, 16, 17, 1024, 65536, 1500000}
	tmpDir := t.TempDir()

	for _, sz := range sizes {
		plain := deterministicBytes(sz, byte(sz+1))

		// 1. EncryptAESGCM -> NewAESGCMDecryptReader
		encPayload, err := EncryptAESGCM(plain, key)
		if err != nil {
			t.Fatalf("EncryptAESGCM(%d): %v", sz, err)
		}
		p1 := filepath.Join(tmpDir, fmt.Sprintf("enc1_%d.bin", sz))
		if err := os.WriteFile(p1, encPayload, 0644); err != nil {
			t.Fatal(err)
		}
		f1, err := os.Open(p1)
		if err != nil {
			t.Fatal(err)
		}
		dr, err := NewAESGCMDecryptReader(f1, 0, int64(len(encPayload)), key)
		if err != nil {
			f1.Close()
			t.Fatalf("NewAESGCMDecryptReader(%d): %v", sz, err)
		}
		got, err := io.ReadAll(dr)
		f1.Close()
		if err != nil {
			t.Fatalf("ReadAll(%d): %v", sz, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("decrypted mismatch for size %d", sz)
		}

		// 2. AESGCMEncryptWriter -> DecryptAESGCM (with non-zero offset)
		p2 := filepath.Join(tmpDir, fmt.Sprintf("enc2_%d.bin", sz))
		f2, err := os.OpenFile(p2, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0644)
		if err != nil {
			t.Fatal(err)
		}
		const off = 123
		ew, err := NewAESGCMEncryptWriter(f2, off, key)
		if err != nil {
			f2.Close()
			t.Fatal(err)
		}
		// Write in uneven chunks to exercise partial block buffering.
		pos := 0
		step := 3333
		for pos < len(plain) {
			end := min(pos+step, len(plain))
			if _, err := ew.Write(plain[pos:end]); err != nil {
				f2.Close()
				t.Fatal(err)
			}
			pos = end
		}
		writtenLen, err := ew.Close()
		if err != nil {
			f2.Close()
			t.Fatal(err)
		}
		payload2 := make([]byte, writtenLen)
		if _, err := readFullAt(f2, payload2, off); err != nil {
			f2.Close()
			t.Fatal(err)
		}
		f2.Close()

		got2, err := DecryptAESGCM(payload2, key)
		if err != nil {
			t.Fatalf("DecryptAESGCM(%d): %v", sz, err)
		}
		if !bytes.Equal(got2, plain) {
			t.Fatalf("AESGCMEncryptWriter roundtrip mismatch for size %d", sz)
		}

		// 3. Tamper detection (wrong key, flipped nonce/tag/ciphertext)
		wrongKey := append([]byte(nil), key...)
		wrongKey[0] ^= 0xFF
		fTamper, err := os.Open(p1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewAESGCMDecryptReader(fTamper, 0, int64(len(encPayload)), wrongKey); err == nil {
			fTamper.Close()
			t.Fatalf("expected wrong key error for size %d", sz)
		}
		fTamper.Close()

		for _, flipIdx := range []int{0, AESNonceSize, len(encPayload) - 1} {
			corrupted := append([]byte(nil), encPayload...)
			corrupted[flipIdx] ^= 0x01
			pc := filepath.Join(tmpDir, fmt.Sprintf("tamper_%d_%d.bin", sz, flipIdx))
			if err := os.WriteFile(pc, corrupted, 0644); err != nil {
				t.Fatal(err)
			}
			fc, err := os.Open(pc)
			if err != nil {
				t.Fatal(err)
			}
			_, err = NewAESGCMDecryptReader(fc, 0, int64(len(corrupted)), key)
			fc.Close()
			if err == nil {
				t.Fatalf("expected tamper error at byte %d for size %d", flipIdx, sz)
			}
		}
	}
}

func TestWriteFECFromFileEquivalence(t *testing.T) {
	tmpDir := t.TempDir()
	sizes := []int{1, 254, 255, 1000, 50000, 300000}
	levels := []byte{5, 10, 25, 50}

	for _, sz := range sizes {
		data := deterministicBytes(sz, byte(sz))
		for _, lvl := range levels {
			expected, err := CreateFEC(data, lvl)
			if err != nil {
				t.Fatalf("CreateFEC(%d, %d): %v", sz, lvl, err)
			}
			p := filepath.Join(tmpDir, fmt.Sprintf("fec_%d_%d.bin", sz, lvl))
			f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0644)
			if err != nil {
				t.Fatal(err)
			}
			const dataOff = 77
			if _, err := writeFullAt(f, data, dataOff); err != nil {
				f.Close()
				t.Fatal(err)
			}
			fecOff := int64(dataOff + sz)
			fecLen, err := WriteFECFromFile(f, dataOff, int64(sz), fecOff, lvl)
			if err != nil {
				f.Close()
				t.Fatalf("WriteFECFromFile(%d, %d): %v", sz, lvl, err)
			}
			actual := make([]byte, fecLen)
			if _, err := readFullAt(f, actual, fecOff); err != nil {
				f.Close()
				t.Fatal(err)
			}
			f.Close()

			if !bytes.Equal(actual, expected) {
				t.Fatalf("FEC mismatch for size=%d level=%d: got %d bytes, expected %d bytes", sz, lvl, len(actual), len(expected))
			}
		}
	}
}

func TestEncodeIndexExactSize(t *testing.T) {
	for _, count := range []int{0, 1, 5, 30} {
		entries := make([]FileEntry, count)
		for i := 0; i < count; i++ {
			entries[i] = FileEntry{
				Path:             fmt.Sprintf("folder_%d/file_%03d.txt", i%4, i),
				Type:             "file",
				UUID:             deterministicBytes(16, byte(i+1)),
				CreationTime:     TimeToNetTicks(time.Now().UTC()),
				ModificationTime: TimeToNetTicks(time.Now().UTC()),
				Permissions:      0644,
				Status:           StatusNormal,
				OriginalFilename: fmt.Sprintf("file_%03d.txt", i),
				UncompressedSize: uint64(1000 + i*137),
				Checksum:         uint32(i + 100),
				DataOffset:       uint64(i * 512),
				DataSize:         512,
				Compression:      1,
				ChunkGroupId:     make([]byte, 0),
			}
		}
		rawCBOR, err := SerializeIndex(entries)
		if err != nil {
			t.Fatal(err)
		}
		base, err := compressAndEncryptIndex(rawCBOR, MainHeader{FileIndexCompression: 1}, nil)
		if err != nil {
			t.Fatal(err)
		}

		for _, delta := range []int{0, 3, 4, 5, 6, 7, 11, 45, 100} {
			target := len(base) + delta
			encoded, ok, err := encodeIndexExactSize(rawCBOR, target)
			if err != nil {
				t.Fatalf("encodeIndexExactSize(count=%d, target=%d): %v", count, target, err)
			}
			if !ok {
				t.Fatalf("expected exact size fit for count=%d base=%d delta=%d", count, len(base), delta)
			}
			if len(encoded) != target {
				t.Fatalf("length mismatch: got %d, want %d", len(encoded), target)
			}
			if !verifyZstdRoundTrip(encoded, rawCBOR) {
				t.Fatalf("round-trip decode failed for count=%d target=%d", count, target)
			}
		}
	}
}

func TestDeleteRestoreNonSplitInPlaceAndDataUntouched(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	archivePath := filepath.Join(tmp, "test.g3fc")

	f1Data := deterministicBytes(4096, 11)
	f2Data := deterministicBytes(8192, 22)
	f3Data := deterministicBytes(2048, 33)
	writeTempFile(t, srcDir, "alpha.txt", f1Data)
	writeTempFile(t, srcDir, "sub/beta.bin", f2Data)
	writeTempFile(t, srcDir, "tail.dat", f3Data)

	cfg := Config{CompressionLevel: 6, KDFIterations: 100000}
	if err := CreateG3FCArchive(archivePath, []string{srcDir}, cfg); err != nil {
		t.Fatal(err)
	}

	_, hdrBefore, _ := assertArchiveSpecValid(t, archivePath, "", 1)
	fBefore, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	dataStart := int64(hdrBefore.FileIndexOffset + hdrBefore.FileIndexLength)
	dataLen := int64(hdrBefore.FECDataOffset) - dataStart
	rawDataBefore := make([]byte, dataLen)
	if _, err := readFullAt(fBefore, rawDataBefore, dataStart); err != nil {
		fBefore.Close()
		t.Fatal(err)
	}
	fBefore.Close()

	// Delete middle file
	if err := DeleteFilesInArchive(archivePath, "", []string{"src/sub/beta.bin"}); err != nil {
		t.Fatal(err)
	}
	idxAfterDel, hdrAfterDel, _ := assertArchiveSpecValid(t, archivePath, "", 2)
	if hdrAfterDel.FileIndexLength != hdrBefore.FileIndexLength {
		t.Fatalf("expected in-place delete (FileIndexLength %d != %d)", hdrAfterDel.FileIndexLength, hdrBefore.FileIndexLength)
	}
	fAfterDel, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	rawDataAfterDel := make([]byte, dataLen)
	if _, err := readFullAt(fAfterDel, rawDataAfterDel, int64(hdrAfterDel.FileIndexOffset+hdrAfterDel.FileIndexLength)); err != nil {
		fAfterDel.Close()
		t.Fatal(err)
	}
	fAfterDel.Close()
	if !bytes.Equal(rawDataBefore, rawDataAfterDel) {
		t.Fatal("File Data Block bytes changed during delete")
	}

	// Verify status == 2 in index
	var betaStatus byte
	for _, e := range idxAfterDel {
		if e.Path == "src/sub/beta.bin" {
			betaStatus = e.Status
		}
	}
	if betaStatus != StatusDeleted {
		t.Fatalf("expected StatusDeleted (2), got %d", betaStatus)
	}

	// ExtractArchive must skip deleted file; ExtractSingleFile must reject deleted file.
	out1 := filepath.Join(tmp, "out1")
	if err := ExtractArchive(archivePath, out1, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out1, "src/sub/beta.bin")); !os.IsNotExist(err) {
		t.Fatal("deleted file should not be extracted")
	}
	gotAlpha, err := os.ReadFile(filepath.Join(out1, "src/alpha.txt"))
	if err != nil || !bytes.Equal(gotAlpha, f1Data) {
		t.Fatalf("alpha.txt extraction mismatch: %v", err)
	}
	if err := ExtractSingleFile(archivePath, "", "src/sub/beta.bin", out1); err == nil {
		t.Fatal("expected ExtractSingleFile to refuse deleted file")
	}

	// Restore deleted file
	if err := RestoreFilesInArchive(archivePath, "", []string{"src/sub/beta.bin"}, false); err != nil {
		t.Fatal(err)
	}
	assertArchiveSpecValid(t, archivePath, "", 3)

	out2 := filepath.Join(tmp, "out2")
	if err := ExtractArchive(archivePath, out2, ""); err != nil {
		t.Fatal(err)
	}
	gotBeta, err := os.ReadFile(filepath.Join(out2, "src/sub/beta.bin"))
	if err != nil || !bytes.Equal(gotBeta, f2Data) {
		t.Fatalf("restored beta.bin extraction mismatch: %v", err)
	}
}

func TestPurgeNonSplitTailFastPathAndMiddleCompaction(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	archivePath := filepath.Join(tmp, "purge.g3fc")

	aData := deterministicBytes(16384, 1)
	bData := deterministicBytes(16384, 2)
	cData := deterministicBytes(32768, 3)
	writeTempFile(t, srcDir, "a.bin", aData)
	writeTempFile(t, srcDir, "b.bin", bData)
	writeTempFile(t, srcDir, "c.bin", cData)

	cfg := Config{CompressionLevel: 6, KDFIterations: 100000}
	if err := CreateG3FCArchive(archivePath, []string{srcDir}, cfg); err != nil {
		t.Fatal(err)
	}
	infoOrig, _ := os.Stat(archivePath)

	// Delete tail file and purge (tail-truncate fast path)
	if err := DeleteFilesInArchive(archivePath, "", []string{"src/c.bin"}); err != nil {
		t.Fatal(err)
	}
	if err := PurgeArchive(archivePath, "", nil, 6); err != nil {
		t.Fatal(err)
	}
	idx1, _, _ := assertArchiveSpecValid(t, archivePath, "", 3)
	if len(idx1) != 2 {
		t.Fatalf("expected 2 remaining entries, got %d", len(idx1))
	}
	infoAfterTailPurge, _ := os.Stat(archivePath)
	if infoAfterTailPurge.Size() >= infoOrig.Size() {
		t.Fatalf("expected archive to shrink after tail purge: %d >= %d", infoAfterTailPurge.Size(), infoOrig.Size())
	}

	// Delete head file and purge (streaming compaction path)
	if err := DeleteFilesInArchive(archivePath, "", []string{"src/a.bin"}); err != nil {
		t.Fatal(err)
	}
	if err := PurgeArchive(archivePath, "", nil, 6); err != nil {
		t.Fatal(err)
	}
	idx2, _, _ := assertArchiveSpecValid(t, archivePath, "", 5)
	if len(idx2) != 1 || idx2[0].Path != "src/b.bin" || idx2[0].DataOffset != 0 {
		t.Fatalf("unexpected index after middle purge: %+v", idx2)
	}
	infoAfterHeadPurge, _ := os.Stat(archivePath)
	if infoAfterHeadPurge.Size() >= infoAfterTailPurge.Size() {
		t.Fatalf("expected archive to shrink after head purge: %d >= %d", infoAfterHeadPurge.Size(), infoAfterTailPurge.Size())
	}

	out := filepath.Join(tmp, "out")
	if err := ExtractArchive(archivePath, out, ""); err != nil {
		t.Fatal(err)
	}
	gotB, err := os.ReadFile(filepath.Join(out, "src/b.bin"))
	if err != nil || !bytes.Equal(gotB, bData) {
		t.Fatalf("b.bin mismatch after purge: %v", err)
	}
}

func TestDeleteRestorePurgeNonSplitModes(t *testing.T) {
	modes := []struct {
		name       string
		globalComp bool
		encMode    byte
		password   string
		fecScheme  byte
		fecLevel   byte
	}{
		{"GlobalComp", true, 0, "", 0, 0},
		{"Encrypted", false, 1, "S3cretPass!", 0, 0},
		{"EncryptedGlobalCompFEC", true, 1, "S3cretPass!", 1, 15},
	}

	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			tmp := t.TempDir()
			srcDir := filepath.Join(tmp, "src")
			archivePath := filepath.Join(tmp, "mode.g3fc")

			d1 := deterministicBytes(12000, 10)
			d2 := deterministicBytes(24000, 20)
			d3 := deterministicBytes(18000, 30)
			writeTempFile(t, srcDir, "one.dat", d1)
			writeTempFile(t, srcDir, "two.dat", d2)
			writeTempFile(t, srcDir, "three.dat", d3)

			cfg := Config{
				CompressionLevel:  6,
				GlobalCompression: m.globalComp,
				EncryptionMode:    m.encMode,
				ReadPassword:      m.password,
				KDFIterations:     1000, // fast for unit tests
				FECScheme:         m.fecScheme,
				FECLevel:          m.fecLevel,
			}
			if err := CreateG3FCArchive(archivePath, []string{srcDir}, cfg); err != nil {
				t.Fatal(err)
			}

			if err := DeleteFilesInArchive(archivePath, m.password, []string{"src/two.dat"}); err != nil {
				t.Fatal(err)
			}
			assertArchiveSpecValid(t, archivePath, m.password, 2)

			if err := RestoreFilesInArchive(archivePath, m.password, []string{"src/two.dat"}, false); err != nil {
				t.Fatal(err)
			}
			assertArchiveSpecValid(t, archivePath, m.password, 3)

			if err := DeleteFilesInArchive(archivePath, m.password, []string{"src/two.dat"}); err != nil {
				t.Fatal(err)
			}
			assertArchiveSpecValid(t, archivePath, m.password, 4)

			if err := PurgeArchive(archivePath, m.password, nil, 6); err != nil {
				t.Fatal(err)
			}
			idx, _, _ := assertArchiveSpecValid(t, archivePath, m.password, 5)
			if len(idx) != 2 {
				t.Fatalf("expected 2 entries after purge, got %d", len(idx))
			}

			out := filepath.Join(tmp, "out")
			if err := ExtractArchive(archivePath, out, m.password); err != nil {
				t.Fatal(err)
			}
			if got1, err := os.ReadFile(filepath.Join(out, "src/one.dat")); err != nil || !bytes.Equal(got1, d1) {
				t.Fatalf("one.dat mismatch: %v", err)
			}
			if got3, err := os.ReadFile(filepath.Join(out, "src/three.dat")); err != nil || !bytes.Equal(got3, d3) {
				t.Fatalf("three.dat mismatch: %v", err)
			}
			if _, err := os.Stat(filepath.Join(out, "src/two.dat")); !os.IsNotExist(err) {
				t.Fatal("two.dat should not exist after purge")
			}
		})
	}
}

func TestDeleteRestorePurgeSplitArchive(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		name := "Plain"
		pw := ""
		var encMode byte
		var gc bool
		var fecScheme, fecLevel byte
		if encrypted {
			name = "EncryptedGlobalCompFEC"
			pw = "split-secret"
			encMode = 1
			gc = true
			fecScheme = 1
			fecLevel = 10
		}
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			srcDir := filepath.Join(tmp, "src")
			archivePath := filepath.Join(tmp, "split.g3fc")

			// Create 3 files sized ~1000B each with SplitSize=1024 so each lands cleanly or spans blocks.
			d1 := deterministicBytes(1000, 41)
			d2 := deterministicBytes(1000, 42)
			d3 := deterministicBytes(1000, 43)
			writeTempFile(t, srcDir, "01.bin", d1)
			writeTempFile(t, srcDir, "02.bin", d2)
			writeTempFile(t, srcDir, "03.bin", d3)

			cfg := Config{
				CompressionLevel:  6,
				GlobalCompression: gc,
				EncryptionMode:    encMode,
				ReadPassword:      pw,
				KDFIterations:     1000,
				FECScheme:         fecScheme,
				FECLevel:          fecLevel,
				SplitSize:         1024,
			}
			if err := CreateG3FCArchive(archivePath, []string{srcDir}, cfg); err != nil {
				t.Fatal(err)
			}

			// Verify block 0 exists and capture its bytes before delete/restore.
			b0Before, err := os.ReadFile(archivePath + "0")
			if err != nil {
				t.Fatal(err)
			}
			if err := DeleteFilesInArchive(archivePath, pw, []string{"src/02.bin"}); err != nil {
				t.Fatal(err)
			}
			assertArchiveSpecValid(t, archivePath, pw, 2)
			b0AfterDel, err := os.ReadFile(archivePath + "0")
			if err != nil || !bytes.Equal(b0Before, b0AfterDel) {
				t.Fatal("split block 0 was modified during delete")
			}

			if err := RestoreFilesInArchive(archivePath, pw, []string{"src/02.bin"}, false); err != nil {
				t.Fatal(err)
			}
			assertArchiveSpecValid(t, archivePath, pw, 3)

			// Delete 02.bin again and purge; untouched block 0 bytes should stay identical when 01.bin fits in block 0 alone!
			if err := DeleteFilesInArchive(archivePath, pw, []string{"src/02.bin"}); err != nil {
				t.Fatal(err)
			}
			if err := PurgeArchive(archivePath, pw, nil, 6); err != nil {
				t.Fatal(err)
			}
			idx, _, _ := assertArchiveSpecValid(t, archivePath, pw, 5)
			for _, e := range idx {
				if e.Path == "src/02.bin" {
					t.Fatal("02.bin should have been purged")
				}
			}

			// Check that surviving blocks are contiguous starting at 0 with no stale higher blocks.
			maxBlk := uint32(0)
			for _, e := range idx {
				if e.BlockFileIndex > maxBlk {
					maxBlk = e.BlockFileIndex
				}
			}
			if _, err := os.Stat(fmt.Sprintf("%s%d", archivePath, maxBlk+1)); !os.IsNotExist(err) {
				t.Fatalf("stale split block %d still exists after purge", maxBlk+1)
			}

			out := filepath.Join(tmp, "out")
			if err := ExtractArchive(archivePath, out, pw); err != nil {
				t.Fatal(err)
			}
			if got1, err := os.ReadFile(filepath.Join(out, "src/01.bin")); err != nil || !bytes.Equal(got1, d1) {
				t.Fatalf("01.bin mismatch: %v", err)
			}
			if got3, err := os.ReadFile(filepath.Join(out, "src/03.bin")); err != nil || !bytes.Equal(got3, d3) {
				t.Fatalf("03.bin mismatch: %v", err)
			}
		})
	}
}

func TestSplitArchiveEmptyMiddleBlockRemoval(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	archivePath := filepath.Join(tmp, "mid_empty.g3fc")

	// Size 02.bin so it completely owns block 1 (while 01.bin is in block 0 and 03.bin owns block 3).
	d1 := deterministicBytes(1000, 51)
	d2 := deterministicBytes(2200, 52)
	d3 := deterministicBytes(1000, 53)
	writeTempFile(t, srcDir, "01.bin", d1)
	writeTempFile(t, srcDir, "02.bin", d2)
	writeTempFile(t, srcDir, "03.bin", d3)

	cfg := Config{CompressionLevel: 6, SplitSize: 1050}
	if err := CreateG3FCArchive(archivePath, []string{srcDir}, cfg); err != nil {
		t.Fatal(err)
	}
	idx0, _, _ := assertArchiveSpecValid(t, archivePath, "", 1)

	maxOldBlk := uint32(0)
	keptOldBlocks := make(map[uint32]bool)
	for _, e := range idx0 {
		if e.BlockFileIndex > maxOldBlk {
			maxOldBlk = e.BlockFileIndex
		}
		if e.Path != "src/02.bin" {
			keptOldBlocks[e.BlockFileIndex] = true
		}
	}
	if maxOldBlk < 3 {
		t.Fatalf("expected at least 4 split blocks (0..3), got max block %d", maxOldBlk)
	}
	expectedSurviving := uint32(len(keptOldBlocks))
	if expectedSurviving >= maxOldBlk+1 {
		t.Fatalf("expected at least one middle block to become completely empty")
	}
	lastOldBlockBytes, err := os.ReadFile(fmt.Sprintf("%s%d", archivePath, maxOldBlk))
	if err != nil {
		t.Fatal(err)
	}

	if err := DeleteFilesInArchive(archivePath, "", []string{"src/02.bin"}); err != nil {
		t.Fatal(err)
	}
	if err := PurgeArchive(archivePath, "", nil, 6); err != nil {
		t.Fatal(err)
	}
	idxAfter, _, _ := assertArchiveSpecValid(t, archivePath, "", 3)

	maxNewBlk := uint32(0)
	for _, e := range idxAfter {
		if e.BlockFileIndex > maxNewBlk {
			maxNewBlk = e.BlockFileIndex
		}
	}
	if maxNewBlk != expectedSurviving-1 {
		t.Fatalf("expected max new block %d, got %d", expectedSurviving-1, maxNewBlk)
	}
	if _, err := os.Stat(fmt.Sprintf("%s%d", archivePath, maxOldBlk)); !os.IsNotExist(err) {
		t.Fatalf("expected old block %d to be removed/renamed", maxOldBlk)
	}
	lastNewBlockBytes, err := os.ReadFile(fmt.Sprintf("%s%d", archivePath, maxNewBlk))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(lastOldBlockBytes, lastNewBlockBytes) {
		t.Fatalf("expected untouched last block %d to be renamed to %d verbatim", maxOldBlk, maxNewBlk)
	}

	out := filepath.Join(tmp, "out")
	if err := ExtractArchive(archivePath, out, ""); err != nil {
		t.Fatal(err)
	}
	if got1, err := os.ReadFile(filepath.Join(out, "src/01.bin")); err != nil || !bytes.Equal(got1, d1) {
		t.Fatalf("01.bin mismatch: %v", err)
	}
	if got3, err := os.ReadFile(filepath.Join(out, "src/03.bin")); err != nil || !bytes.Equal(got3, d3) {
		t.Fatalf("03.bin mismatch: %v", err)
	}
}

func TestDirectoryPrefixExplicitPurgeAndEmptyArchive(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "root")
	archivePath := filepath.Join(tmp, "dirs.g3fc")

	f1 := deterministicBytes(1500, 61)
	f2 := deterministicBytes(2500, 62)
	f3 := deterministicBytes(3500, 63)
	writeTempFile(t, srcDir, "docs/a.txt", f1)
	writeTempFile(t, srcDir, "docs/sub/b.txt", f2)
	writeTempFile(t, srcDir, "keep.txt", f3)

	if err := CreateG3FCArchive(archivePath, []string{srcDir}, Config{CompressionLevel: 6}); err != nil {
		t.Fatal(err)
	}

	// Delete directory prefix "root/docs"
	if err := DeleteFilesInArchive(archivePath, "", []string{"root/docs"}); err != nil {
		t.Fatal(err)
	}
	idx, _, _ := assertArchiveSpecValid(t, archivePath, "", 2)
	for _, e := range idx {
		if e.Path == "root/keep.txt" && e.Status != StatusNormal {
			t.Fatalf("keep.txt should remain normal, got %d", e.Status)
		}
		if (e.Path == "root/docs/a.txt" || e.Path == "root/docs/sub/b.txt") && e.Status != StatusDeleted {
			t.Fatalf("expected %s to be deleted, got %d", e.Path, e.Status)
		}
	}

	// Explicit target purge of root/keep.txt MUST preserve deleted root/docs/* entries!
	if err := PurgeArchive(archivePath, "", []string{"root/keep.txt"}, 6); err != nil {
		t.Fatal(err)
	}
	idx2, _, _ := assertArchiveSpecValid(t, archivePath, "", 3)
	if len(idx2) != 2 {
		t.Fatalf("expected 2 deleted entries preserved, got %d", len(idx2))
	}

	// Restore --all
	if err := RestoreFilesInArchive(archivePath, "", nil, true); err != nil {
		t.Fatal(err)
	}
	assertArchiveSpecValid(t, archivePath, "", 4)
	out := filepath.Join(tmp, "out")
	if err := ExtractArchive(archivePath, out, ""); err != nil {
		t.Fatal(err)
	}
	if got1, err := os.ReadFile(filepath.Join(out, "root/docs/a.txt")); err != nil || !bytes.Equal(got1, f1) {
		t.Fatalf("a.txt mismatch: %v", err)
	}
	if got2, err := os.ReadFile(filepath.Join(out, "root/docs/sub/b.txt")); err != nil || !bytes.Equal(got2, f2) {
		t.Fatalf("b.txt mismatch: %v", err)
	}

	// Purge all remaining entries -> valid empty archive
	if err := DeleteFilesInArchive(archivePath, "", []string{"root/docs"}); err != nil {
		t.Fatal(err)
	}
	if err := PurgeArchive(archivePath, "", nil, 6); err != nil {
		t.Fatal(err)
	}
	idxEmpty, _, _ := assertArchiveSpecValid(t, archivePath, "", 6)
	if len(idxEmpty) != 0 {
		t.Fatalf("expected 0 entries in empty archive, got %d", len(idxEmpty))
	}
	outEmpty := filepath.Join(tmp, "out_empty")
	if err := ExtractArchive(archivePath, outEmpty, ""); err != nil {
		t.Fatalf("ExtractArchive on empty archive failed: %v", err)
	}
}

func TestIndexGrowthStreamingFallback(t *testing.T) {
	tmp := t.TempDir()
	archivePath := filepath.Join(tmp, "uncomp_idx.g3fc")

	fData := deterministicBytes(4096, 77)

	// Write an archive with FileIndexCompression=1 and a tight index, then force growth by
	// testing updateArchiveIndex directly with an extra entry so newIndexLen > oldIndexLen.
	srcDir := filepath.Join(tmp, "src")
	writeTempFile(t, srcDir, "item.bin", fData)
	if err := CreateG3FCArchive(archivePath, []string{srcDir}, Config{CompressionLevel: 6, FECScheme: 1, FECLevel: 10}); err != nil {
		t.Fatal(err)
	}
	idx, hdr, _, _, err := readArchiveMetadataVerified(archivePath, "")
	if err != nil {
		t.Fatal(err)
	}
	// Duplicate entry with a long random-looking path so compressed index definitely exceeds oldIndexLen.
	extra := idx[0]
	extra.Path = "extra_long_incompressible_path_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_!@#$%^&*()_+"
	extra.DataSize = 0
	extra.UncompressedSize = 0
	idx = append(idx, extra)

	inPlace, err := updateArchiveIndex(archivePath, hdr, idx, nil)
	if err != nil {
		t.Fatalf("updateArchiveIndex growth fallback failed: %v", err)
	}
	if inPlace {
		t.Fatal("expected streaming fallback (inPlace=false) when index grew")
	}
	idxAfter, _, _ := assertArchiveSpecValid(t, archivePath, "", 2)
	if len(idxAfter) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(idxAfter))
	}
	out := filepath.Join(tmp, "out")
	if err := ExtractSingleFile(archivePath, "", "src/item.bin", out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "src/item.bin"))
	if err != nil || !bytes.Equal(got, fData) {
		t.Fatalf("extracted item.bin mismatch after index growth fallback: %v", err)
	}

	// Also verify Header magic & little-endian integrity explicitly.
	rawHdr := make([]byte, HeaderSize)
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readFullAt(f, rawHdr, 0); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	if binary.LittleEndian.Uint32(rawHdr[40:44]) != 2 {
		t.Fatalf("expected little-endian EditVersion=2 at offset 40")
	}
}

func TestZeroByteFileHandling(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	archivePath := filepath.Join(tmp, "zero.g3fc")

	writeTempFile(t, srcDir, "empty.txt", []byte{})
	nonEmpty := deterministicBytes(2048, 88)
	writeTempFile(t, srcDir, "full.bin", nonEmpty)

	// SplitSize=1024 puts empty.txt into block 0 and full.bin into block 0/1 (or block 1 if empty.txt + full.bin split).
	if err := CreateG3FCArchive(archivePath, []string{srcDir}, Config{CompressionLevel: 6, SplitSize: 1024}); err != nil {
		t.Fatal(err)
	}

	if err := DeleteFilesInArchive(archivePath, "", []string{"src/full.bin"}); err != nil {
		t.Fatal(err)
	}
	if err := PurgeArchive(archivePath, "", nil, 6); err != nil {
		t.Fatal(err)
	}
	idx, _, _ := assertArchiveSpecValid(t, archivePath, "", 3)
	if len(idx) != 1 || idx[0].Path != "src/empty.txt" {
		t.Fatalf("expected only empty.txt remaining, got %+v", idx)
	}
	out := filepath.Join(tmp, "out")
	if err := ExtractArchive(archivePath, out, ""); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "src/empty.txt"))
	if err != nil || len(got) != 0 {
		t.Fatalf("expected 0-byte empty.txt, got len=%d err=%v", len(got), err)
	}
}
