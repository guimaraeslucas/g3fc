package g3fc

import (
	"bytes"
	"context"
	"crypto/cipher"
	"fmt"
	"io"
	"os"
)

// Verify checks Main Header integrity, Footer integrity, File Index decoding,
// every active file's chunk AEAD tags and BLAKE3 hashes, and Reed-Solomon FEC parity.
func (a *Archive) Verify(ctx context.Context) (*VerifyReport, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		return nil, ErrClosed
	}

	report := &VerifyReport{
		HeaderValid: true,
		FooterValid: true,
		IndexValid:  true,
	}

	f, err := os.Open(a.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var dataAEAD cipher.AEAD
	if a.header.EncryptionAlgo != EncryptionNone {
		dataAEAD, err = newAEAD(a.header.EncryptionAlgo, a.dataKey)
		if err != nil {
			return nil, err
		}
	}

	vols := newVolumeReaderCache(a.path, a.header.IsSplit())
	defer vols.closeAll()

	for _, e := range a.entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if e.Status == StatusDeleted || e.Type != TypeFile {
			continue
		}
		if _, err := a.streamEntryToWriterLocked(ctx, e, io.Discard, vols, dataAEAD, a.limits); err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("file %q: %v", e.Path, err))
		}
		report.FilesChecked++
		report.ChunksChecked += uint64(len(e.Chunks))
	}

	if a.header.FECScheme == FECRSCauchy {
		if a.footer.MetadataFECLength > 0 {
			indexBytes := make([]byte, a.footer.FileIndexLength)
			if _, err := io.ReadFull(io.NewSectionReader(f, int64(a.footer.FileIndexOffset), int64(a.footer.FileIndexLength)), indexBytes); err != nil {
				v := false
				report.MetadataFECValid = &v
				report.Errors = append(report.Errors, fmt.Sprintf("metadata fec read: %v", err))
			} else {
				protectedMeta := make([]byte, MainHeaderSize+len(indexBytes))
				copy(protectedMeta[:MainHeaderSize], a.headerRaw)
				copy(protectedMeta[MainHeaderSize:], indexBytes)
				fecSec := io.NewSectionReader(f, int64(a.footer.MetadataFECOffset), int64(a.footer.MetadataFECLength))
				ok, err := verifyFECStream(bytes.NewReader(protectedMeta), fecSec, a.footer.MetadataFECLength, a.header.FECDataShards, a.header.FECParityShards)
				report.MetadataFECValid = &ok
				if err != nil || !ok {
					report.Errors = append(report.Errors, fmt.Sprintf("metadata fec verification failed: %v", err))
				}
			}
		}

		if !a.header.IsSplit() && a.header.DataFECLength > 0 {
			dataLen := a.header.DataFECOffset - MainHeaderSize
			dataSec := io.NewSectionReader(f, MainHeaderSize, int64(dataLen))
			fecSec := io.NewSectionReader(f, int64(a.header.DataFECOffset), int64(a.header.DataFECLength))
			ok, err := verifyFECStream(dataSec, fecSec, a.header.DataFECLength, a.header.FECDataShards, a.header.FECParityShards)
			report.DataFECValid = &ok
			if err != nil || !ok {
				report.Errors = append(report.Errors, fmt.Sprintf("data fec verification failed: %v", err))
			}
		} else if a.header.IsSplit() {
			volLengths := expectedSplitVolumeLengths(a.entries)
			ok, _, err := verifyOrRepairSplitDataFEC(a.path, volLengths, map[int]bool{}, a.header.FECDataShards, a.header.FECParityShards, false)
			report.DataFECValid = &ok
			if err != nil || !ok {
				report.Errors = append(report.Errors, fmt.Sprintf("split data fec verification failed: %v", err))
			}
		}
	}

	return report, nil
}

// RepairArchive opens (or recovers corrupted Main Header / File Index via Metadata FEC)
// and repairs damaged data chunks or missing split volumes using Reed-Solomon Data FEC.
func RepairArchive(ctx context.Context, archivePath string, opts OpenOptions) (*RepairReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	report := &RepairReport{}
	limits := opts.Limits.withDefaults()

	f, err := os.OpenFile(archivePath, os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	fileSize := info.Size()
	if fileSize < MainHeaderSize+FooterSize {
		_ = f.Close()
		return nil, ErrHeaderCorrupted
	}

	headerRaw := make([]byte, MainHeaderSize)
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, MainHeaderSize), headerRaw); err != nil {
		_ = f.Close()
		return nil, err
	}
	footerRaw := make([]byte, FooterSize)
	if _, err := io.ReadFull(io.NewSectionReader(f, fileSize-FooterSize, FooterSize), footerRaw); err != nil {
		_ = f.Close()
		return nil, err
	}

	header, hdrErr := ParseMainHeader(headerRaw)
	footer, ftrErr := ParseFooter(footerRaw)
	if ftrErr != nil {
		_ = f.Close()
		return nil, ftrErr
	}

	if hdrErr != nil {
		if footer.MetadataFECLength == 0 {
			_ = f.Close()
			return nil, hdrErr
		}
		if err := tryAutoRepairMetadata(archivePath, f, fileSize, &header, &headerRaw, &footer, opts, limits); err != nil {
			_ = f.Close()
			return nil, err
		}
		if _, err := f.WriteAt(headerRaw, 0); err != nil {
			_ = f.Close()
			return nil, err
		}
		report.HeaderRepaired = true
	}

	if header.FECScheme != FECRSCauchy {
		_ = f.Close()
		return nil, ErrFECUnavailable
	}

	var masterKey, indexKey, dataKey []byte
	defer func() {
		clear(masterKey)
		clear(indexKey)
		clear(dataKey)
	}()

	if header.EncryptionAlgo != EncryptionNone {
		if len(opts.Password) == 0 {
			_ = f.Close()
			return nil, ErrPasswordRequired
		}
		if err := validateKDFParams(header.KDFMemoryKiB, header.KDFIterations, header.KDFParallelism, opts.AllowInsecureKDF, limits); err != nil {
			_ = f.Close()
			return nil, err
		}
		masterKey = deriveMasterKey(opts.Password, header.KDFSalt[:], header.KDFMemoryKiB, header.KDFIterations, header.KDFParallelism)
		indexKey, dataKey, err = deriveSubkeys(masterKey, header.ContainerUUID, header.EditVersion)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
	}

	indexBytes := make([]byte, footer.FileIndexLength)
	if _, err := io.ReadFull(io.NewSectionReader(f, int64(footer.FileIndexOffset), int64(footer.FileIndexLength)), indexBytes); err != nil {
		_ = f.Close()
		return nil, err
	}

	entries, idxErr := decodeFileIndex(indexBytes, header, headerRaw, indexKey, limits)
	if idxErr != nil {
		if footer.MetadataFECLength == 0 {
			_ = f.Close()
			return nil, idxErr
		}
		repairedBytes, repairedEntries, err := recoverIndexBytesWithFEC(f, header, headerRaw, footer, indexBytes, indexKey, limits)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		if _, err := f.WriteAt(repairedBytes, int64(footer.FileIndexOffset)); err != nil {
			_ = f.Close()
			return nil, err
		}
		entries = repairedEntries
		report.IndexRepaired = true
	}

	var dataAEAD cipher.AEAD
	if header.EncryptionAlgo != EncryptionNone {
		dataAEAD, err = newAEAD(header.EncryptionAlgo, dataKey)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
	}

	if !header.IsSplit() {
		if header.DataFECLength > 0 {
			repairedShards, err := repairNonSplitDataFEC(ctx, f, header, entries, dataAEAD)
			if err != nil {
				_ = f.Close()
				return nil, err
			}
			report.DataShardsRepaired += repairedShards
		}
	} else {
		volLengths := expectedSplitVolumeLengths(entries)
		damaged := findDamagedSplitVolumes(archivePath, header, entries, volLengths, dataAEAD)
		_, rebuilt, err := verifyOrRepairSplitDataFEC(archivePath, volLengths, damaged, header.FECDataShards, header.FECParityShards, true)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		report.VolumesReconstructed += rebuilt
	}

	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	_ = f.Close()

	// Final cryptographic verification pass over the repaired archive.
	ar, err := Open(ctx, archivePath, opts)
	if err != nil {
		return nil, err
	}
	defer ar.Close()
	vr, err := ar.Verify(ctx)
	if err != nil {
		return nil, err
	}
	if !vr.Valid() {
		return nil, fmt.Errorf("%w: archive failed post-repair verification: %v", ErrTooManyMissingShards, vr.Errors)
	}
	report.EditVersion = ar.header.EditVersion
	return report, nil
}

// Repair performs Reed-Solomon recovery on the currently open Archive.
func (a *Archive) Repair(ctx context.Context) (*RepairReport, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil, ErrClosed
	}
	if a.header.FECScheme != FECRSCauchy {
		return nil, ErrFECUnavailable
	}

	report := &RepairReport{
		EditVersion: a.header.EditVersion,
	}

	f, err := os.OpenFile(a.path, os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var dataAEAD cipher.AEAD
	if a.header.EncryptionAlgo != EncryptionNone {
		dataAEAD, err = newAEAD(a.header.EncryptionAlgo, a.dataKey)
		if err != nil {
			return nil, err
		}
	}

	if !a.header.IsSplit() {
		repairedShards, err := repairNonSplitDataFEC(ctx, f, a.header, a.entries, dataAEAD)
		if err != nil {
			return nil, err
		}
		report.DataShardsRepaired = repairedShards
	} else {
		volLengths := expectedSplitVolumeLengths(a.entries)
		damaged := findDamagedSplitVolumes(a.path, a.header, a.entries, volLengths, dataAEAD)
		_, rebuilt, err := verifyOrRepairSplitDataFEC(a.path, volLengths, damaged, a.header.FECDataShards, a.header.FECParityShards, true)
		if err != nil {
			return nil, err
		}
		report.VolumesReconstructed = rebuilt
	}

	if err := f.Sync(); err != nil {
		return nil, err
	}
	return report, nil
}

func tryAutoRepairMetadata(
	archivePath string,
	f *os.File,
	fileSize int64,
	header *MainHeader,
	headerRaw *[]byte,
	footer *Footer,
	opts OpenOptions,
	limits Limits,
) error {
	if footer.FileIndexOffset < MainHeaderSize || footer.MetadataFECOffset+footer.MetadataFECLength > uint64(fileSize-FooterSize) {
		return ErrFECCorrupted
	}
	indexBytes := make([]byte, footer.FileIndexLength)
	if _, err := io.ReadFull(io.NewSectionReader(f, int64(footer.FileIndexOffset), int64(footer.FileIndexLength)), indexBytes); err != nil {
		return err
	}
	fecBytes := make([]byte, footer.MetadataFECLength)
	if _, err := io.ReadFull(io.NewSectionReader(f, int64(footer.MetadataFECOffset), int64(footer.MetadataFECLength)), fecBytes); err != nil {
		return err
	}

	protected := make([]byte, MainHeaderSize+len(indexBytes))
	copy(protected[:MainHeaderSize], *headerRaw)
	copy(protected[MainHeaderSize:], indexBytes)

	// Try candidate (k, m) starting with the header values if plausible, then defaults.
	type km struct{ k, m uint8 }
	candidates := []km{}
	if (*headerRaw)[160] >= 1 && (*headerRaw)[161] >= 1 && int((*headerRaw)[160])+int((*headerRaw)[161]) <= 255 {
		candidates = append(candidates, km{(*headerRaw)[160], (*headerRaw)[161]})
	}
	if (*headerRaw)[160] != DefaultFECDataShards || (*headerRaw)[161] != DefaultFECParityShards {
		candidates = append(candidates, km{DefaultFECDataShards, DefaultFECParityShards})
	}

	for _, c := range candidates {
		recovered, _, err := repairMetadataWithFEC(protected, fecBytes, c.k, c.m, func(cand []byte) bool {
			if len(cand) < MainHeaderSize {
				return false
			}
			_, err := ParseMainHeader(cand[:MainHeaderSize])
			return err == nil
		})
		if err == nil {
			parsedHdr, err := ParseMainHeader(recovered[:MainHeaderSize])
			if err == nil {
				*header = parsedHdr
				*headerRaw = recovered[:MainHeaderSize]
				return nil
			}
		}
	}
	return ErrHeaderCorrupted
}

func repairCorruptedIndexOnly(
	archivePath string,
	f *os.File,
	header MainHeader,
	headerRaw []byte,
	footer Footer,
	corruptedIndex []byte,
	indexKey []byte,
	limits Limits,
) ([]FileEntry, error) {
	_, entries, err := recoverIndexBytesWithFEC(f, header, headerRaw, footer, corruptedIndex, indexKey, limits)
	return entries, err
}

func recoverIndexBytesWithFEC(
	f *os.File,
	header MainHeader,
	headerRaw []byte,
	footer Footer,
	corruptedIndex []byte,
	indexKey []byte,
	limits Limits,
) ([]byte, []FileEntry, error) {
	fecBytes := make([]byte, footer.MetadataFECLength)
	if _, err := io.ReadFull(io.NewSectionReader(f, int64(footer.MetadataFECOffset), int64(footer.MetadataFECLength)), fecBytes); err != nil {
		return nil, nil, err
	}

	protected := make([]byte, MainHeaderSize+len(corruptedIndex))
	copy(protected[:MainHeaderSize], headerRaw)
	copy(protected[MainHeaderSize:], corruptedIndex)

	var decoded []FileEntry
	recovered, _, err := repairMetadataWithFEC(protected, fecBytes, header.FECDataShards, header.FECParityShards, func(cand []byte) bool {
		if len(cand) < MainHeaderSize || !bytes.Equal(cand[:MainHeaderSize], headerRaw) {
			return false
		}
		entries, err := decodeFileIndex(cand[MainHeaderSize:], header, headerRaw, indexKey, limits)
		if err != nil {
			return false
		}
		decoded = entries
		return true
	})
	if err != nil {
		return nil, nil, err
	}
	if decoded == nil {
		decoded, err = decodeFileIndex(recovered[MainHeaderSize:], header, headerRaw, indexKey, limits)
		if err != nil {
			return nil, nil, err
		}
	}
	return recovered[MainHeaderSize:], decoded, nil
}

func repairNonSplitDataFEC(ctx context.Context, f *os.File, header MainHeader, entries []FileEntry, dataAEAD cipher.AEAD) (int, error) {
	dataLen := header.DataFECOffset - MainHeaderSize
	fecBytes := make([]byte, header.DataFECLength)
	if _, err := io.ReadFull(io.NewSectionReader(f, int64(header.DataFECOffset), int64(header.DataFECLength)), fecBytes); err != nil {
		return 0, err
	}
	fecHdr, err := ParseFECHeader(fecBytes[:FECHeaderSize])
	if err != nil {
		return 0, err
	}
	if fecHdr.ProtectedLength != dataLen {
		return 0, ErrFECCorrupted
	}
	enc, err := newRSEncoder(header.FECDataShards, header.FECParityShards)
	if err != nil {
		return 0, err
	}

	s := int(fecHdr.ShardSize)
	k := int(header.FECDataShards)
	m := int(header.FECParityShards)
	stripeBytes := uint64(k) * uint64(s)
	parityBytes := uint64(m) * uint64(s)
	numStripes := uint64(0)
	if dataLen > 0 {
		numStripes = (dataLen + stripeBytes - 1) / stripeBytes
	}

	// Identify data shards containing chunks that fail cryptographic/bounds verification.
	damagedByStripe := make(map[uint64]map[int]bool)
	markByteRange := func(startAbs, length uint64) {
		if startAbs < MainHeaderSize || length == 0 {
			return
		}
		relStart := startAbs - MainHeaderSize
		relEnd := relStart + length
		for pos := relStart; pos < relEnd; {
			st := pos / stripeBytes
			shardIdx := int((pos % stripeBytes) / uint64(s))
			if damagedByStripe[st] == nil {
				damagedByStripe[st] = make(map[int]bool)
			}
			damagedByStripe[st][shardIdx] = true
			nextShardBoundary := ((pos / uint64(s)) + 1) * uint64(s)
			pos = min(nextShardBoundary, relEnd)
		}
	}

	for _, e := range entries {
		if e.Type != TypeFile {
			continue
		}
		for _, desc := range e.Chunks {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			if !verifySingleChunk(f, header, desc, dataAEAD) {
				markByteRange(desc.Offset, desc.StoredSize)
			}
		}
	}

	repairedCount := 0
	for st := range numStripes {
		if err := ctx.Err(); err != nil {
			return repairedCount, err
		}
		dataOff := st * stripeBytes
		toRead := min(stripeBytes, dataLen-dataOff)
		stripeBuf := make([]byte, stripeBytes)
		if _, err := io.ReadFull(io.NewSectionReader(f, int64(MainHeaderSize+dataOff), int64(toRead)), stripeBuf[:toRead]); err != nil {
			return repairedCount, err
		}

		shards := make([][]byte, k+m)
		for i := range k {
			shards[i] = stripeBuf[i*s : (i+1)*s]
		}
		pOff := FECHeaderSize + int(st*parityBytes)
		for i := range m {
			p := make([]byte, s)
			copy(p, fecBytes[pOff+i*s:pOff+(i+1)*s])
			shards[k+i] = p
		}

		ok, err := enc.Verify(shards)
		if err == nil && ok {
			continue
		}

		var known []int
		for idx := range damagedByStripe[st] {
			known = append(known, idx)
		}
		var stripeValidate func([]byte) bool
		if m == 1 && (len(known) == 0 || len(known) > m) && header.EncryptionAlgo == EncryptionNone {
			stripeValidate = func(candStripe []byte) bool {
				return validateCandidateDataStripe(f, header, entries, dataOff, toRead, candStripe[:toRead])
			}
		}
		repaired, err := repairStripeWithProbe(enc, shards, known, k, m, stripeValidate)
		if err != nil {
			return repairedCount, err
		}
		if repaired {
			if _, err := f.WriteAt(flattenDataShards(shards, k, s)[:toRead], int64(MainHeaderSize+dataOff)); err != nil {
				return repairedCount, err
			}
			for i := range m {
				copy(fecBytes[pOff+i*s:pOff+(i+1)*s], shards[k+i])
			}
			if _, err := f.WriteAt(fecBytes[pOff:pOff+int(parityBytes)], int64(header.DataFECOffset)+int64(pOff)); err != nil {
				return repairedCount, err
			}
			repairedCount++
		}
	}
	return repairedCount, nil
}

func validateCandidateDataStripe(f *os.File, header MainHeader, entries []FileEntry, dataOff, toRead uint64, cand []byte) bool {
	absStart := MainHeaderSize + dataOff
	absEnd := absStart + toRead
	maxDecoderMem := uint64(header.ChunkSize)*2 + (64 << 20)
	for _, e := range entries {
		if e.Type != TypeFile {
			continue
		}
		for _, desc := range e.Chunks {
			if desc.Offset+desc.StoredSize <= absStart || desc.Offset >= absEnd {
				continue
			}
			// Read chunk bytes using candidate buffer where it overlaps [absStart, absEnd).
			raw := make([]byte, desc.StoredSize)
			if _, err := io.ReadFull(io.NewSectionReader(f, int64(desc.Offset), int64(desc.StoredSize)), raw); err != nil {
				return false
			}
			ovStart := max(desc.Offset, absStart)
			ovEnd := min(desc.Offset+desc.StoredSize, absEnd)
			copy(raw[ovStart-desc.Offset:ovEnd-desc.Offset], cand[ovStart-absStart:ovEnd-absStart])

			ch, err := ParseChunkHeader(raw[:ChunkHeaderSize], header.ChunkSize)
			if err != nil {
				return false
			}
			if uint64(ChunkHeaderSize)+uint64(ch.PayloadLength()) != desc.StoredSize {
				return false
			}
			if header.CompressionAlgo == CompressionZstd {
				if _, err := decompressZstdBounded(raw[ChunkHeaderSize:], uint64(ch.UncompressedLen), maxDecoderMem, true); err != nil {
					return false
				}
			} else if uint32(len(raw[ChunkHeaderSize:])) != ch.UncompressedLen {
				return false
			}
		}
	}
	return true
}

func verifySingleChunk(r io.ReaderAt, header MainHeader, desc ChunkDescriptor, dataAEAD cipher.AEAD) bool {
	if desc.StoredSize < ChunkHeaderSize {
		return false
	}
	raw := make([]byte, desc.StoredSize)
	if _, err := io.ReadFull(io.NewSectionReader(r, int64(desc.Offset), int64(desc.StoredSize)), raw); err != nil {
		return false
	}
	ch, err := ParseChunkHeader(raw[:ChunkHeaderSize], header.ChunkSize)
	if err != nil {
		return false
	}
	if uint64(ChunkHeaderSize)+uint64(ch.PayloadLength()) != desc.StoredSize {
		return false
	}
	payload := raw[ChunkHeaderSize:]
	if header.EncryptionAlgo != EncryptionNone {
		if ch.Nonce != makeChunkNonce(desc.VolumeIdx, desc.ChunkSeqID) {
			return false
		}
		aad := makeChunkAAD(header.ContainerUUID, desc.VolumeIdx, desc.ChunkSeqID, ch.UncompressedLen)
		var decErr error
		payload, decErr = openChunk(dataAEAD, ch.Nonce, ch.AuthTag, payload, aad)
		if decErr != nil {
			return false
		}
	}
	if header.CompressionAlgo == CompressionZstd {
		maxDecoderMem := uint64(header.ChunkSize)*2 + (64 << 20)
		if _, err := decompressZstdBounded(payload, uint64(ch.UncompressedLen), maxDecoderMem, true); err != nil {
			return false
		}
	} else if uint32(len(payload)) != ch.UncompressedLen {
		return false
	}
	return true
}

func expectedSplitVolumeLengths(entries []FileEntry) []uint64 {
	maxVolIdx := uint32(0)
	volEnd := make(map[uint32]uint64)
	for _, e := range entries {
		for _, c := range e.Chunks {
			if c.VolumeIdx > maxVolIdx {
				maxVolIdx = c.VolumeIdx
			}
			end := c.Offset + c.StoredSize
			if end > volEnd[c.VolumeIdx] {
				volEnd[c.VolumeIdx] = end
			}
		}
	}
	lengths := make([]uint64, maxVolIdx+1)
	for i := range int(maxVolIdx) + 1 {
		lengths[i] = volEnd[uint32(i)]
	}
	return lengths
}

func findDamagedSplitVolumes(archivePath string, header MainHeader, entries []FileEntry, volLengths []uint64, dataAEAD cipher.AEAD) map[int]bool {
	damaged := make(map[int]bool)
	files := make(map[uint32]*os.File)
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()

	for i, expectedLen := range volLengths {
		vp := splitVolumePath(archivePath, uint32(i))
		info, err := os.Stat(vp)
		if err != nil || uint64(info.Size()) != expectedLen {
			damaged[i] = true
			continue
		}
		f, err := os.Open(vp)
		if err != nil {
			damaged[i] = true
			continue
		}
		files[uint32(i)] = f
	}

	for _, e := range entries {
		if e.Type != TypeFile {
			continue
		}
		for _, desc := range e.Chunks {
			if damaged[int(desc.VolumeIdx)] {
				continue
			}
			f := files[desc.VolumeIdx]
			if f == nil || !verifySingleChunk(f, header, desc, dataAEAD) {
				damaged[int(desc.VolumeIdx)] = true
			}
		}
	}
	return damaged
}
