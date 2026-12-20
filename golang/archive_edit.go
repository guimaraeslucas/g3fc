package g3fc

import (
	"context"
	"crypto/cipher"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"time"
)

// Add appends new files or directories to an existing G3FC v2.0 archive without moving
// existing data chunks (Section 10).
func (a *Archive) Add(ctx context.Context, inputs []string, opts AddOptions) (*ArchiveSummary, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil, ErrClosed
	}
	if opts.CompressionLevel <= 0 {
		opts.CompressionLevel = 6
	}

	items, err := collectInputItems(inputs, opts.PreserveBaseDir, opts.FollowSymlinks, opts.ArchivePrefix)
	if err != nil {
		return nil, err
	}

	updatedEntries := cloneEntries(a.entries)
	activeIndex := make(map[string]int, len(updatedEntries))
	for i, e := range updatedEntries {
		if e.Status != StatusDeleted {
			activeIndex[e.Path] = i
		}
	}

	for _, item := range items {
		if idx, exists := activeIndex[item.archivePath]; exists {
			if !opts.ReplaceExisting {
				return nil, fmt.Errorf("%w: entry %q already exists in archive", ErrInvalidArgument, item.archivePath)
			}
			updatedEntries[idx].Status = StatusDeleted
		}
	}

	nextSeqID := a.nextChunkSeqIDLocked()
	newEditVersion := a.header.EditVersion + 1
	nowTicks := timeToTicks(time.Now())

	newHeader := a.header
	newHeader.EditVersion = newEditVersion
	newHeader.ModificationTimestamp = nowTicks

	var newIndexKey []byte
	var dataAEAD cipher.AEAD
	if newHeader.EncryptionAlgo != EncryptionNone {
		var err error
		newIndexKey, _, err = deriveSubkeys(a.masterKey, newHeader.ContainerUUID, newEditVersion)
		if err != nil {
			return nil, err
		}
		defer func() {
			if newIndexKey != nil {
				clear(newIndexKey)
			}
		}()
		dataAEAD, err = newAEAD(newHeader.EncryptionAlgo, a.dataKey)
		if err != nil {
			return nil, err
		}
	}

	mainFile, err := os.OpenFile(a.path, os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	defer mainFile.Close()

	summary := &ArchiveSummary{
		ArchivePath: a.path,
		EditVersion: newEditVersion,
	}

	var mainCursor uint64
	var addedEntries []FileEntry
	var cw *chunkStreamWriter

	if !newHeader.IsSplit() {
		appendOffset := a.footer.FileIndexOffset
		if newHeader.DataFECLength > 0 {
			appendOffset = newHeader.DataFECOffset
		}
		cw, err = newChunkStreamWriter(a.path, mainFile, 0, 0, appendOffset, nextSeqID)
		if err != nil {
			return nil, err
		}
		addedEntries, err = writeInputItems(ctx, items, cw, newHeader, dataAEAD, opts.CompressionLevel, summary)
		if err != nil {
			_ = cw.closeVolumes()
			return nil, err
		}
		mainCursor = cw.mainOffset
		if newHeader.FECScheme == FECRSCauchy {
			dataLen := mainCursor - MainHeaderSize
			dataFECOffset := mainCursor
			if _, err := mainFile.Seek(int64(dataFECOffset), io.SeekStart); err != nil {
				return nil, err
			}
			secReader := io.NewSectionReader(mainFile, MainHeaderSize, int64(dataLen))
			fecLen, err := encodeFECStream(mainFile, secReader, dataLen, newHeader.FECDataShards, newHeader.FECParityShards, DefaultFECShardSize)
			if err != nil {
				return nil, err
			}
			newHeader.DataFECOffset = dataFECOffset
			newHeader.DataFECLength = fecLen
			mainCursor += fecLen
		}
	} else {
		volLengths, inferredSplit := detectSplitVolumes(a.path, updatedEntries)
		lastVolIdx := uint32(len(volLengths) - 1)
		lastVolLen := volLengths[lastVolIdx]
		cw, err = newChunkStreamWriter(a.path, mainFile, inferredSplit, lastVolIdx, lastVolLen, nextSeqID)
		if err != nil {
			return nil, err
		}
		cw.volLengths = volLengths
		addedEntries, err = writeInputItems(ctx, items, cw, newHeader, dataAEAD, opts.CompressionLevel, summary)
		if err != nil {
			_ = cw.closeVolumes()
			return nil, err
		}
		if err := cw.closeVolumes(); err != nil {
			return nil, err
		}
		summary.VolumesCreated = len(cw.volLengths)
		if newHeader.FECScheme == FECRSCauchy {
			if err := encodeSplitDataFEC(a.path, len(cw.volLengths), cw.volLengths, newHeader.FECDataShards, newHeader.FECParityShards, DefaultFECShardSize); err != nil {
				return nil, err
			}
		}
		mainCursor = MainHeaderSize
	}

	updatedEntries = append(updatedEntries, addedEntries...)
	totalChunks := countAllChunks(updatedEntries)

	headerRaw, footer, err := writeMetadataSections(mainFile, mainCursor, &newHeader, updatedEntries, newIndexKey, opts.CompressionLevel, totalChunks)
	if err != nil {
		return nil, err
	}
	if err := mainFile.Sync(); err != nil {
		return nil, err
	}

	clear(a.indexKey)
	a.header = newHeader
	a.headerRaw = headerRaw
	a.footer = footer
	a.entries = updatedEntries
	a.indexKey = newIndexKey
	newIndexKey = nil
	return summary, nil
}

// Delete marks the specified archive paths (and any children under matching directories)
// as deleted (status = 2) without moving existing data chunks.
func (a *Archive) Delete(ctx context.Context, paths []string) (int, error) {
	return a.SetStatus(ctx, paths, StatusDeleted)
}

// Restore marks specified deleted entries (or all deleted entries when restoreAll is true)
// back to normal (status = 0).
func (a *Archive) Restore(ctx context.Context, paths []string, restoreAll bool) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return 0, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !restoreAll && len(paths) == 0 {
		return 0, fmt.Errorf("%w: paths or restoreAll required", ErrInvalidArgument)
	}

	updated := cloneEntries(a.entries)
	normTargets := make([]string, len(paths))
	for i, p := range paths {
		normTargets[i] = normalizeArchiveQuery(p)
	}

	changed := 0
	for i := range updated {
		if restoreAll {
			if updated[i].Status == StatusDeleted {
				updated[i].Status = StatusNormal
				changed++
			}
			continue
		}
		if updated[i].Status == StatusDeleted && matchesAnyTarget(updated[i].Path, normTargets) {
			updated[i].Status = StatusNormal
			changed++
		}
	}
	if changed == 0 {
		return 0, nil
	}

	if err := a.commitMetadataUpdateLocked(updated); err != nil {
		return 0, err
	}
	return changed, nil
}

// SetStatus sets the lifecycle status (Normal, Hidden, Deleted) for matching archive paths.
func (a *Archive) SetStatus(ctx context.Context, paths []string, status EntryStatus) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return 0, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(paths) == 0 {
		return 0, fmt.Errorf("%w: at least one path is required", ErrInvalidArgument)
	}
	if status > StatusDeleted {
		return 0, fmt.Errorf("%w: invalid status %d", ErrInvalidArgument, status)
	}

	updated := cloneEntries(a.entries)
	normTargets := make([]string, len(paths))
	for i, p := range paths {
		normTargets[i] = normalizeArchiveQuery(p)
	}

	changed := 0
	for i := range updated {
		if matchesAnyTarget(updated[i].Path, normTargets) && updated[i].Status != status {
			updated[i].Status = status
			changed++
		}
	}
	if changed == 0 {
		return 0, nil
	}

	if err := a.commitMetadataUpdateLocked(updated); err != nil {
		return 0, err
	}
	return changed, nil
}

// Purge physically removes all entries marked as deleted (plus any entries specified in opts.Paths)
// and compacts the archive to reclaim disk space.
func (a *Archive) Purge(ctx context.Context, opts PurgeOptions) (*PurgeReport, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.CompressionLevel <= 0 {
		opts.CompressionLevel = 6
	}

	normTargets := make([]string, len(opts.Paths))
	for i, p := range opts.Paths {
		normTargets[i] = normalizeArchiveQuery(p)
	}

	kept := make([]FileEntry, 0, len(a.entries))
	removedCount := 0
	for _, e := range a.entries {
		if e.Status == StatusDeleted || (len(normTargets) > 0 && matchesAnyTarget(e.Path, normTargets)) {
			removedCount++
			continue
		}
		cp := e
		cp.Chunks = slices.Clone(e.Chunks)
		kept = append(kept, cp)
	}

	oldSize := archiveTotalDiskSize(a.path, a.header.IsSplit(), a.header.FECScheme)

	newEditVersion := a.header.EditVersion + 1
	newHeader := a.header
	newHeader.EditVersion = newEditVersion
	newHeader.ModificationTimestamp = timeToTicks(time.Now())
	newHeader.DataFECOffset = 0
	newHeader.DataFECLength = 0

	var newIndexKey []byte
	var dataAEAD cipher.AEAD
	if newHeader.EncryptionAlgo != EncryptionNone {
		var err error
		newIndexKey, _, err = deriveSubkeys(a.masterKey, newHeader.ContainerUUID, newEditVersion)
		if err != nil {
			return nil, err
		}
		defer func() {
			if newIndexKey != nil {
				clear(newIndexKey)
			}
		}()
		dataAEAD, err = newAEAD(newHeader.EncryptionAlgo, a.dataKey)
		if err != nil {
			return nil, err
		}
	}

	tmpMainPath := a.path + ".purge_tmp"
	tmpMain, err := os.OpenFile(tmpMainPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	tmpSuccess := false
	defer func() {
		_ = tmpMain.Close()
		if !tmpSuccess {
			_ = os.Remove(tmpMainPath)
		}
	}()

	if _, err := tmpMain.Write(make([]byte, MainHeaderSize)); err != nil {
		return nil, err
	}

	vols := newVolumeReaderCache(a.path, a.header.IsSplit())
	defer vols.closeAll()

	var mainCursor uint64 = MainHeaderSize
	var totalChunks uint64

	if !newHeader.IsSplit() {
		for i := range kept {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			for j := range kept[i].Chunks {
				oldDesc := kept[i].Chunks[j]
				srcFile, err := vols.get(oldDesc.VolumeIdx)
				if err != nil {
					return nil, err
				}
				rawChunk := make([]byte, oldDesc.StoredSize)
				if _, err := io.ReadFull(io.NewSectionReader(srcFile, int64(oldDesc.Offset), int64(oldDesc.StoredSize)), rawChunk); err != nil {
					return nil, err
				}
				newOff := mainCursor
				if _, err := tmpMain.Write(rawChunk); err != nil {
					return nil, err
				}
				kept[i].Chunks[j].VolumeIdx = 0
				kept[i].Chunks[j].Offset = newOff
				// Preserve ChunkSeqID so existing (Nonce, AuthTag, AAD) stay valid without re-encrypting.
				mainCursor += oldDesc.StoredSize
				totalChunks++
			}
		}

		if newHeader.FECScheme == FECRSCauchy {
			dataLen := mainCursor - MainHeaderSize
			dataFECOffset := mainCursor
			if _, err := tmpMain.Seek(int64(dataFECOffset), io.SeekStart); err != nil {
				return nil, err
			}
			secReader := io.NewSectionReader(tmpMain, MainHeaderSize, int64(dataLen))
			fecLen, err := encodeFECStream(tmpMain, secReader, dataLen, newHeader.FECDataShards, newHeader.FECParityShards, DefaultFECShardSize)
			if err != nil {
				return nil, err
			}
			newHeader.DataFECOffset = dataFECOffset
			newHeader.DataFECLength = fecLen
			mainCursor += fecLen
		}

		vols.closeAll()
		headerRaw, footer, err := writeMetadataSections(tmpMain, mainCursor, &newHeader, kept, newIndexKey, opts.CompressionLevel, totalChunks)
		if err != nil {
			return nil, err
		}
		if err := tmpMain.Sync(); err != nil {
			return nil, err
		}
		if err := tmpMain.Close(); err != nil {
			return nil, err
		}
		if err := replaceFile(tmpMainPath, a.path); err != nil {
			return nil, err
		}

		tmpSuccess = true
		clear(a.indexKey)
		a.header = newHeader
		a.headerRaw = headerRaw
		a.footer = footer
		a.entries = kept
		a.indexKey = newIndexKey
		newIndexKey = nil

		newSize := archiveTotalDiskSize(a.path, false, a.header.FECScheme)
		return &PurgeReport{
			EntriesRemoved: removedCount,
			EntriesKept:    len(kept),
			OldSize:        oldSize,
			NewSize:        newSize,
			EditVersion:    newEditVersion,
		}, nil
	}

	// Split archive compaction: assign fresh strictly monotonic seqIDs past previous max so
	// compacted volume indices never collide with prior (volume_idx, chunk_seq_id) nonces.
	oldVolLengths, splitSize := detectSplitVolumes(a.path, a.entries)
	nextSeqID := a.nextChunkSeqIDLocked()
	tmpBase := a.path + ".purge_split"
	cw, err := newChunkStreamWriter(tmpBase, tmpMain, splitSize, 0, 0, nextSeqID)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = cw.closeVolumes()
		if !tmpSuccess {
			for i := range len(cw.volLengths) {
				_ = os.Remove(splitVolumePath(tmpBase, uint32(i)))
			}
		}
	}()

	for i := range kept {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for j := range kept[i].Chunks {
			oldDesc := kept[i].Chunks[j]
			srcFile, err := vols.get(oldDesc.VolumeIdx)
			if err != nil {
				return nil, err
			}
			rawChunk := make([]byte, oldDesc.StoredSize)
			if _, err := io.ReadFull(io.NewSectionReader(srcFile, int64(oldDesc.Offset), int64(oldDesc.StoredSize)), rawChunk); err != nil {
				return nil, err
			}

			recordToWrite := rawChunk
			if newHeader.EncryptionAlgo != EncryptionNone {
				ch, err := ParseChunkHeader(rawChunk[:ChunkHeaderSize], newHeader.ChunkSize)
				if err != nil {
					return nil, err
				}
				oldAAD := makeChunkAAD(newHeader.ContainerUUID, oldDesc.VolumeIdx, oldDesc.ChunkSeqID, ch.UncompressedLen)
				inner, err := openChunk(dataAEAD, ch.Nonce, ch.AuthTag, rawChunk[ChunkHeaderSize:], oldAAD)
				if err != nil {
					return nil, err
				}

				targetVolIdx := cw.volIdx
				predictedLen := uint64(ChunkHeaderSize) + uint64(len(inner))
				if cw.volLengths[cw.volIdx] > 0 && cw.volLengths[cw.volIdx]+predictedLen > uint64(cw.splitSize) {
					targetVolIdx = cw.volIdx + 1
				}
				newSeqID := cw.nextSeqID
				newNonce := makeChunkNonce(targetVolIdx, newSeqID)
				newAAD := makeChunkAAD(newHeader.ContainerUUID, targetVolIdx, newSeqID, ch.UncompressedLen)
				ct, tag := sealChunk(dataAEAD, newNonce, inner, newAAD)

				newCH := ChunkHeader{
					StoredLength:    uint32(len(ct) + AuthTagSize),
					UncompressedLen: ch.UncompressedLen,
					Nonce:           newNonce,
					AuthTag:         tag,
				}
				recordToWrite = make([]byte, ChunkHeaderSize+len(ct))
				copy(recordToWrite[:ChunkHeaderSize], newCH.MarshalBinary())
				copy(recordToWrite[ChunkHeaderSize:], ct)
			}

			newDesc, err := cw.writeChunkRecord(recordToWrite)
			if err != nil {
				return nil, err
			}
			kept[i].Chunks[j] = newDesc
			totalChunks++
		}
	}

	vols.closeAll()
	if err := cw.closeVolumes(); err != nil {
		return nil, err
	}

	headerRaw, footer, err := writeMetadataSections(tmpMain, MainHeaderSize, &newHeader, kept, newIndexKey, opts.CompressionLevel, totalChunks)
	if err != nil {
		return nil, err
	}
	if err := tmpMain.Sync(); err != nil {
		return nil, err
	}
	if err := tmpMain.Close(); err != nil {
		return nil, err
	}

	// Remove old split volumes and old FEC volumes before renaming new ones.
	for i := range len(oldVolLengths) {
		_ = os.Remove(splitVolumePath(a.path, uint32(i)))
	}
	if a.header.FECScheme == FECRSCauchy {
		for j := range int(a.header.FECParityShards) {
			_ = os.Remove(splitFECVolumePath(a.path, j))
		}
	}

	for i := range len(cw.volLengths) {
		if err := replaceFile(splitVolumePath(tmpBase, uint32(i)), splitVolumePath(a.path, uint32(i))); err != nil {
			return nil, err
		}
	}
	if err := replaceFile(tmpMainPath, a.path); err != nil {
		return nil, err
	}
	if newHeader.FECScheme == FECRSCauchy {
		if err := encodeSplitDataFEC(a.path, len(cw.volLengths), cw.volLengths, newHeader.FECDataShards, newHeader.FECParityShards, DefaultFECShardSize); err != nil {
			return nil, err
		}
	}

	tmpSuccess = true
	clear(a.indexKey)
	a.header = newHeader
	a.headerRaw = headerRaw
	a.footer = footer
	a.entries = kept
	a.indexKey = newIndexKey
	newIndexKey = nil

	newSize := archiveTotalDiskSize(a.path, true, a.header.FECScheme)
	return &PurgeReport{
		EntriesRemoved: removedCount,
		EntriesKept:    len(kept),
		OldSize:        oldSize,
		NewSize:        newSize,
		EditVersion:    newEditVersion,
	}, nil
}

func (a *Archive) commitMetadataUpdateLocked(updated []FileEntry) error {
	newEditVersion := a.header.EditVersion + 1
	newHeader := a.header
	newHeader.EditVersion = newEditVersion
	newHeader.ModificationTimestamp = timeToTicks(time.Now())

	var newIndexKey []byte
	if newHeader.EncryptionAlgo != EncryptionNone {
		var err error
		newIndexKey, _, err = deriveSubkeys(a.masterKey, newHeader.ContainerUUID, newEditVersion)
		if err != nil {
			return err
		}
		defer func() {
			if newIndexKey != nil {
				clear(newIndexKey)
			}
		}()
	}

	mainFile, err := os.OpenFile(a.path, os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer mainFile.Close()

	headerRaw, footer, err := writeMetadataSections(mainFile, a.footer.FileIndexOffset, &newHeader, updated, newIndexKey, 6, a.footer.TotalDataChunks)
	if err != nil {
		return err
	}
	if err := mainFile.Sync(); err != nil {
		return err
	}

	clear(a.indexKey)
	a.header = newHeader
	a.headerRaw = headerRaw
	a.footer = footer
	a.entries = updated
	a.indexKey = newIndexKey
	newIndexKey = nil
	return nil
}

func writeMetadataSections(
	mainFile *os.File,
	indexOffset uint64,
	header *MainHeader,
	entries []FileEntry,
	indexKey []byte,
	compLevel int,
	totalChunks uint64,
) ([]byte, Footer, error) {
	headerRaw, err := header.MarshalBinary()
	if err != nil {
		return nil, Footer{}, err
	}
	indexBytes, err := encodeFileIndex(entries, *header, headerRaw, indexKey, compLevel)
	if err != nil {
		return nil, Footer{}, err
	}

	if _, err := mainFile.Seek(int64(indexOffset), io.SeekStart); err != nil {
		return nil, Footer{}, err
	}
	if _, err := mainFile.Write(indexBytes); err != nil {
		return nil, Footer{}, err
	}
	cursor := indexOffset + uint64(len(indexBytes))

	var metaFECOffset, metaFECLength uint64
	if header.FECScheme == FECRSCauchy {
		protectedMeta := make([]byte, MainHeaderSize+len(indexBytes))
		copy(protectedMeta[:MainHeaderSize], headerRaw)
		copy(protectedMeta[MainHeaderSize:], indexBytes)
		metaShardSize := chooseMetadataShardSize(uint64(len(protectedMeta)), header.FECDataShards, DefaultFECShardSize)
		metaFECBytes, err := encodeFECBytes(protectedMeta, header.FECDataShards, header.FECParityShards, metaShardSize)
		if err != nil {
			return nil, Footer{}, err
		}
		metaFECOffset = cursor
		metaFECLength = uint64(len(metaFECBytes))
		if _, err := mainFile.Write(metaFECBytes); err != nil {
			return nil, Footer{}, err
		}
		cursor += metaFECLength
	}

	footer := Footer{
		FileIndexOffset:   indexOffset,
		FileIndexLength:   uint64(len(indexBytes)),
		MetadataFECOffset: metaFECOffset,
		MetadataFECLength: metaFECLength,
		TotalDataChunks:   totalChunks,
		EditVersion:       header.EditVersion,
	}
	if _, err := mainFile.Write(footer.MarshalBinary()); err != nil {
		return nil, Footer{}, err
	}
	cursor += FooterSize

	if err := mainFile.Truncate(int64(cursor)); err != nil {
		return nil, Footer{}, err
	}
	if _, err := mainFile.WriteAt(headerRaw, 0); err != nil {
		return nil, Footer{}, err
	}
	return headerRaw, footer, nil
}

func (a *Archive) nextChunkSeqIDLocked() uint64 {
	nextID := a.footer.TotalDataChunks
	for _, e := range a.entries {
		for _, c := range e.Chunks {
			if c.ChunkSeqID+1 > nextID {
				nextID = c.ChunkSeqID + 1
			}
		}
	}
	return nextID
}

func countAllChunks(entries []FileEntry) uint64 {
	var total uint64
	for _, e := range entries {
		total += uint64(len(e.Chunks))
	}
	return total
}

func cloneEntries(src []FileEntry) []FileEntry {
	out := make([]FileEntry, len(src))
	for i, e := range src {
		e.Chunks = slices.Clone(e.Chunks)
		out[i] = e
	}
	return out
}

func detectSplitVolumes(archivePath string, entries []FileEntry) ([]uint64, int64) {
	maxVolIdx := uint32(0)
	volEndFromIndex := make(map[uint32]uint64)
	for _, e := range entries {
		for _, c := range e.Chunks {
			if c.VolumeIdx > maxVolIdx {
				maxVolIdx = c.VolumeIdx
			}
			end := c.Offset + c.StoredSize
			if end > volEndFromIndex[c.VolumeIdx] {
				volEndFromIndex[c.VolumeIdx] = end
			}
		}
	}
	for {
		if _, err := os.Stat(splitVolumePath(archivePath, maxVolIdx+1)); err == nil {
			maxVolIdx++
		} else {
			break
		}
	}

	lengths := make([]uint64, maxVolIdx+1)
	var inferredSplit int64
	for i := range int(maxVolIdx) + 1 {
		info, err := os.Stat(splitVolumePath(archivePath, uint32(i)))
		if err == nil {
			lengths[i] = uint64(info.Size())
		} else {
			lengths[i] = volEndFromIndex[uint32(i)]
		}
		if i < int(maxVolIdx) && int64(lengths[i]) > inferredSplit {
			inferredSplit = int64(lengths[i])
		}
	}
	if inferredSplit <= 0 {
		inferredSplit = math.MaxInt64
	}
	return lengths, inferredSplit
}

func archiveTotalDiskSize(archivePath string, isSplit bool, fecScheme FECScheme) int64 {
	var total int64
	if info, err := os.Stat(archivePath); err == nil {
		total += info.Size()
	}
	if !isSplit {
		return total
	}
	for i := 0; ; i++ {
		info, err := os.Stat(splitVolumePath(archivePath, uint32(i)))
		if err != nil {
			break
		}
		total += info.Size()
	}
	if fecScheme == FECRSCauchy {
		for j := 0; ; j++ {
			info, err := os.Stat(splitFECVolumePath(archivePath, j))
			if err != nil {
				break
			}
			total += info.Size()
		}
	}
	return total
}

func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	_ = os.Remove(dst)
	return os.Rename(src, dst)
}
