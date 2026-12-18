package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

func normalizeArchivePath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.Trim(p, "/")
	return p
}

func normalizeTargets(targets []string) []string {
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		norm := normalizeArchivePath(t)
		if norm != "" {
			out = append(out, norm)
		}
	}
	return out
}

func matchesTargetPath(entryPath string, normalizedTargets []string) bool {
	normEntry := normalizeArchivePath(entryPath)
	for _, target := range normalizedTargets {
		if normEntry == target || strings.HasPrefix(normEntry, target+"/") {
			return true
		}
	}
	return false
}

func countDistinctPaths(entries []FileEntry) int {
	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		seen[e.Path] = struct{}{}
	}
	return len(seen)
}

// DeleteFilesInArchive marks matching files or directories as deleted (status = 2)
// in the File Index per G3FC specification Section 10 without removing data blocks.
func DeleteFilesInArchive(archivePath, password string, targetPaths []string) error {
	targets := normalizeTargets(targetPaths)
	if len(targets) == 0 {
		return errors.New("at least one valid target path is required for 'delete'")
	}

	fileIndex, header, _, readKey, err := readArchiveMetadataVerified(archivePath, password)
	if err != nil {
		return fmt.Errorf("failed to read archive metadata: %w", err)
	}

	matchedEntries := 0
	var changed []FileEntry
	for i := range fileIndex {
		if matchesTargetPath(fileIndex[i].Path, targets) {
			matchedEntries++
			if fileIndex[i].Status != StatusDeleted {
				fileIndex[i].Status = StatusDeleted
				changed = append(changed, fileIndex[i])
			}
		}
	}

	if matchedEntries == 0 {
		return fmt.Errorf("no matching files or directories found in '%s'", archivePath)
	}
	if len(changed) == 0 {
		fmt.Println("All matching entries are already marked as deleted. No changes made.")
		return nil
	}

	inPlace, err := updateArchiveIndex(archivePath, header, fileIndex, readKey)
	if err != nil {
		return fmt.Errorf("failed to update archive index: %w", err)
	}

	mode := "streaming index update (data blocks untouched)"
	if inPlace {
		mode = "in-place index update (zero data blocks rewritten)"
	}
	fmt.Printf("Marked %d file/directory (%d index entries) as deleted using %s.\n",
		countDistinctPaths(changed), len(changed), mode)
	return nil
}

// RestoreFilesInArchive restores deleted files or directories (status 2 -> 0) in the File Index.
func RestoreFilesInArchive(archivePath, password string, targetPaths []string, restoreAll bool) error {
	targets := normalizeTargets(targetPaths)
	if !restoreAll && len(targets) == 0 {
		return errors.New("specify at least one path to restore or use --all")
	}

	fileIndex, header, _, readKey, err := readArchiveMetadataVerified(archivePath, password)
	if err != nil {
		return fmt.Errorf("failed to read archive metadata: %w", err)
	}

	matchedEntries := 0
	var restored []FileEntry
	for i := range fileIndex {
		if restoreAll {
			if fileIndex[i].Status == StatusDeleted {
				fileIndex[i].Status = StatusNormal
				restored = append(restored, fileIndex[i])
			}
		} else if matchesTargetPath(fileIndex[i].Path, targets) {
			matchedEntries++
			if fileIndex[i].Status == StatusDeleted {
				fileIndex[i].Status = StatusNormal
				restored = append(restored, fileIndex[i])
			}
		}
	}

	if !restoreAll && matchedEntries == 0 {
		return fmt.Errorf("no matching files or directories found in '%s'", archivePath)
	}
	if len(restored) == 0 {
		fmt.Println("No deleted entries matched for restoration. No changes made.")
		return nil
	}

	inPlace, err := updateArchiveIndex(archivePath, header, fileIndex, readKey)
	if err != nil {
		return fmt.Errorf("failed to update archive index: %w", err)
	}

	mode := "streaming index update (data blocks untouched)"
	if inPlace {
		mode = "in-place index update (zero data blocks rewritten)"
	}
	fmt.Printf("Restored %d file/directory (%d index entries) using %s.\n",
		countDistinctPaths(restored), len(restored), mode)
	return nil
}

type dataRange struct {
	oldOffset  int64
	length     int64
	entryIndex int
}

type offsetWriterAt struct {
	w      io.WriterAt
	offset int64
}

func (ow *offsetWriterAt) Write(p []byte) (int, error) {
	n, err := writeFullAt(ow.w, p, ow.offset)
	ow.offset += int64(n)
	return n, err
}

func prepareKeptRanges(entries []FileEntry, indices []int) ([]dataRange, int64, error) {
	ranges := make([]dataRange, 0, len(indices))
	for _, idx := range indices {
		if entries[idx].DataSize == 0 {
			entries[idx].DataOffset = 0
			continue
		}
		ranges = append(ranges, dataRange{
			oldOffset:  int64(entries[idx].DataOffset),
			length:     int64(entries[idx].DataSize),
			entryIndex: idx,
		})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].oldOffset == ranges[j].oldOffset {
			return ranges[i].entryIndex < ranges[j].entryIndex
		}
		return ranges[i].oldOffset < ranges[j].oldOffset
	})

	var cursor int64
	for i := range ranges {
		if ranges[i].oldOffset < 0 || ranges[i].length < 0 {
			return nil, 0, errors.New("negative data offset or size in file index")
		}
		if i > 0 && ranges[i].oldOffset < ranges[i-1].oldOffset+ranges[i-1].length {
			return nil, 0, fmt.Errorf("overlapping data ranges detected at offset %d", ranges[i].oldOffset)
		}
		entries[ranges[i].entryIndex].DataOffset = uint64(cursor)
		cursor += ranges[i].length
	}
	return ranges, cursor, nil
}

// compactDataStreamToFile copies keptRanges from [srcOffset, srcOffset+srcLen) of srcFile
// into dstFile starting at dstOffset, handling all (globalCompression, encryptionMode) modes
// in bounded O(1) memory.
func compactDataStreamToFile(
	srcFile *os.File,
	srcOffset, srcLen int64,
	dstFile *os.File,
	dstOffset int64,
	keptRanges []dataRange,
	globalComp bool,
	encMode byte,
	readKey []byte,
	compLevel int,
) (int64, error) {
	buf := make([]byte, streamCopyBufSize)

	// Fast streaming case: no global compression and no encryption -> seek directly to kept slices.
	if !globalComp && encMode == 0 {
		if len(keptRanges) == 0 {
			return 0, nil
		}
		// Merge contiguous ranges so adjacent kept files copy in a single sequential pass.
		merged := make([]dataRange, 0, len(keptRanges))
		for _, r := range keptRanges {
			if len(merged) > 0 {
				last := &merged[len(merged)-1]
				if last.oldOffset+last.length == r.oldOffset {
					last.length += r.length
					continue
				}
			}
			merged = append(merged, r)
		}

		ow := &offsetWriterAt{w: dstFile, offset: dstOffset}
		var totalWritten int64
		for _, r := range merged {
			if r.oldOffset+r.length > srcLen {
				return 0, fmt.Errorf("file entry range [%d, %d) exceeds data block size %d", r.oldOffset, r.oldOffset+r.length, srcLen)
			}
			sr := io.NewSectionReader(srcFile, srcOffset+r.oldOffset, r.length)
			n, err := io.CopyBuffer(ow, sr, buf)
			totalWritten += n
			if err != nil {
				return totalWritten, fmt.Errorf("failed copying data range: %w", err)
			}
			if n != r.length {
				return totalWritten, fmt.Errorf("short copy: copied %d of %d bytes", n, r.length)
			}
		}
		return totalWritten, nil
	}

	// Build source reader (decrypt -> optional global zstd decompress).
	var plainSrc io.Reader
	if encMode > 0 {
		decReader, err := NewAESGCMDecryptReader(srcFile, srcOffset, srcLen, readKey)
		if err != nil {
			return 0, err
		}
		plainSrc = decReader
	} else {
		plainSrc = io.NewSectionReader(srcFile, srcOffset, srcLen)
	}

	var zstdDec *zstd.Decoder
	if globalComp {
		var err error
		zstdDec, err = zstd.NewReader(plainSrc)
		if err != nil {
			return 0, err
		}
		defer zstdDec.Close()
		plainSrc = zstdDec
	}

	// Build destination writer (optional global zstd compress -> optional encrypt).
	var encWriter *AESGCMEncryptWriter
	var destBase io.Writer
	var plainOutWriter *offsetWriterAt

	if encMode > 0 {
		var err error
		encWriter, err = NewAESGCMEncryptWriter(dstFile, dstOffset, readKey)
		if err != nil {
			return 0, err
		}
		destBase = encWriter
	} else {
		plainOutWriter = &offsetWriterAt{w: dstFile, offset: dstOffset}
		destBase = plainOutWriter
	}

	var zstdEnc *zstd.Encoder
	var plainDst io.Writer = destBase
	if globalComp {
		var err error
		zstdEnc, err = zstd.NewWriter(destBase, zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(compLevel)))
		if err != nil {
			return 0, err
		}
		plainDst = zstdEnc
	}

	var cursor int64
	for _, r := range keptRanges {
		gap := r.oldOffset - cursor
		if gap < 0 {
			if zstdEnc != nil {
				zstdEnc.Close()
			}
			return 0, fmt.Errorf("non-monotonic kept range offset %d < %d", r.oldOffset, cursor)
		}
		if gap > 0 {
			if _, err := copyExactBuffer(io.Discard, plainSrc, gap, buf); err != nil {
				if zstdEnc != nil {
					zstdEnc.Close()
				}
				return 0, fmt.Errorf("failed skipping purged bytes: %w", err)
			}
			cursor += gap
		}
		if r.length > 0 {
			if _, err := copyExactBuffer(plainDst, plainSrc, r.length, buf); err != nil {
				if zstdEnc != nil {
					zstdEnc.Close()
				}
				return 0, fmt.Errorf("failed streaming kept file data: %w", err)
			}
			cursor += r.length
		}
	}

	if zstdEnc != nil {
		if err := zstdEnc.Close(); err != nil {
			return 0, fmt.Errorf("failed finalizing compressed data block: %w", err)
		}
	}
	if encWriter != nil {
		return encWriter.Close()
	}
	return plainOutWriter.offset - dstOffset, nil
}

func copyExactBuffer(dst io.Writer, src io.Reader, n int64, buf []byte) (int64, error) {
	if n == 0 {
		return 0, nil
	}
	copied, err := io.CopyBuffer(dst, io.LimitReader(src, n), buf)
	if err != nil {
		return copied, err
	}
	if copied != n {
		return copied, fmt.Errorf("unexpected EOF: expected %d bytes, got %d", n, copied)
	}
	return copied, nil
}

// PurgeArchive physically removes purged entries from the archive and reclaims disk space.
// If targetPaths is empty, all entries with status == StatusDeleted (2) are purged.
// If targetPaths is provided, only matching entries are purged (even if not yet marked deleted),
// preserving any other deleted entries for future restore.
func PurgeArchive(archivePath, password string, targetPaths []string, compressionLevel int) error {
	if compressionLevel <= 0 {
		compressionLevel = 6
	}
	if compressionLevel < 1 || compressionLevel > 22 {
		return fmt.Errorf("invalid compression level %d: must be between 1 and 22", compressionLevel)
	}

	fileIndex, header, _, readKey, err := readArchiveMetadataVerified(archivePath, password)
	if err != nil {
		return fmt.Errorf("failed to read archive metadata: %w", err)
	}

	targets := normalizeTargets(targetPaths)
	keptEntries := make([]FileEntry, 0, len(fileIndex))
	var purgedEntries []FileEntry

	if len(targets) == 0 {
		for _, entry := range fileIndex {
			if entry.Status == StatusDeleted {
				purgedEntries = append(purgedEntries, entry)
			} else {
				keptEntries = append(keptEntries, entry)
			}
		}
	} else {
		for _, entry := range fileIndex {
			if matchesTargetPath(entry.Path, targets) {
				purgedEntries = append(purgedEntries, entry)
			} else {
				keptEntries = append(keptEntries, entry)
			}
		}
		if len(purgedEntries) == 0 {
			return fmt.Errorf("no matching entries found in '%s'", archivePath)
		}
	}

	if len(purgedEntries) == 0 {
		fmt.Println("No deleted entries to purge. Archive is already compact.")
		return nil
	}

	if isSplitArchive(header) {
		return purgeSplitArchive(archivePath, header, keptEntries, purgedEntries, readKey, compressionLevel)
	}
	return purgeNonSplitArchive(archivePath, header, keptEntries, purgedEntries, readKey, compressionLevel)
}

func purgeSplitArchive(
	archivePath string,
	header MainHeader,
	keptEntries []FileEntry,
	purgedEntries []FileEntry,
	readKey []byte,
	compLevel int,
) error {
	keptByBlock := make(map[uint32][]int)
	for i, e := range keptEntries {
		keptByBlock[e.BlockFileIndex] = append(keptByBlock[e.BlockFileIndex], i)
	}
	purgedByBlock := make(map[uint32][]FileEntry)
	for _, e := range purgedEntries {
		purgedByBlock[e.BlockFileIndex] = append(purgedByBlock[e.BlockFileIndex], e)
	}

	allBlocksSet := make(map[uint32]struct{})
	for b := range keptByBlock {
		allBlocksSet[b] = struct{}{}
	}
	for b := range purgedByBlock {
		allBlocksSet[b] = struct{}{}
	}

	var allBlocks []uint32
	for b := range allBlocksSet {
		allBlocks = append(allBlocks, b)
	}
	sort.Slice(allBlocks, func(i, j int) bool { return allBlocks[i] < allBlocks[j] })

	var survivingBlocks []uint32
	var emptyBlocks []uint32
	var untouchedCount, compactedCount int
	var reclaimedBytes int64
	mixedTmpFiles := make(map[uint32]string)

	cleanupTmps := func() {
		for _, p := range mixedTmpFiles {
			os.Remove(p)
		}
	}
	defer cleanupTmps()

	dir := filepath.Dir(archivePath)
	for _, oldIdx := range allBlocks {
		blockPath := fmt.Sprintf("%s%d", archivePath, oldIdx)
		info, statErr := os.Stat(blockPath)
		var oldSize int64
		if statErr == nil {
			oldSize = info.Size()
		}

		keptIdxs := keptByBlock[oldIdx]
		if len(keptIdxs) == 0 {
			emptyBlocks = append(emptyBlocks, oldIdx)
			reclaimedBytes += oldSize
			continue
		}

		survivingBlocks = append(survivingBlocks, oldIdx)
		purgedInBlock := purgedByBlock[oldIdx]
		hasPurgedBytes := false
		for _, pe := range purgedInBlock {
			if pe.DataSize > 0 {
				hasPurgedBytes = true
				break
			}
		}
		if !hasPurgedBytes {
			untouchedCount++
			continue
		}

		// Mixed block: compact only this block in streaming mode into a temp file.
		if statErr != nil {
			return fmt.Errorf("missing split data block '%s': %w", blockPath, statErr)
		}
		ranges, _, err := prepareKeptRanges(keptEntries, keptIdxs)
		if err != nil {
			return fmt.Errorf("invalid ranges in block %d: %w", oldIdx, err)
		}

		srcFile, err := os.Open(blockPath)
		if err != nil {
			return err
		}
		tmpBlock, err := os.CreateTemp(dir, fmt.Sprintf(".g3fc-blk%d-*.tmp", oldIdx))
		if err != nil {
			srcFile.Close()
			return err
		}
		tmpBlockPath := tmpBlock.Name()
		mixedTmpFiles[oldIdx] = tmpBlockPath

		newSize, err := compactDataStreamToFile(
			srcFile, 0, oldSize,
			tmpBlock, 0,
			ranges,
			header.GlobalCompression == 1,
			header.EncryptionMode,
			readKey,
			compLevel,
		)
		srcCloseErr := srcFile.Close()
		syncErr := tmpBlock.Sync()
		dstCloseErr := tmpBlock.Close()
		if err != nil {
			return fmt.Errorf("failed compacting split block %d: %w", oldIdx, err)
		}
		if srcCloseErr != nil {
			return srcCloseErr
		}
		if syncErr != nil {
			return syncErr
		}
		if dstCloseErr != nil {
			return dstCloseErr
		}
		if oldSize > newSize {
			reclaimedBytes += oldSize - newSize
		}
		compactedCount++
	}

	// Map surviving old block indices to dense 0..k-1 and update keptEntries.
	oldToNew := make(map[uint32]uint32, len(survivingBlocks))
	for newIdx, oldIdx := range survivingBlocks {
		oldToNew[oldIdx] = uint32(newIdx)
	}
	for i := range keptEntries {
		keptEntries[i].BlockFileIndex = oldToNew[keptEntries[i].BlockFileIndex]
	}

	// Prepare new main index file in temp file before mutating disk blocks.
	uncompressedCBOR, err := SerializeIndex(keptEntries)
	if err != nil {
		return err
	}
	header.EditVersion++
	header.ModificationTimestamp = TimeToNetTicks(time.Now().UTC())
	indexBlockBytes, err := compressAndEncryptIndex(uncompressedCBOR, header, readKey)
	if err != nil {
		return err
	}
	header.FileIndexOffset = HeaderSize
	header.FileIndexLength = uint64(len(indexBlockBytes))
	header.FECDataOffset = 0
	header.FECDataLength = 0

	metadataFECBytes, err := buildMetadataFEC(header, uncompressedCBOR)
	if err != nil {
		return err
	}
	metadataFECOffset := header.FileIndexOffset + header.FileIndexLength
	_, footerBytes, err := buildFooter(header, metadataFECOffset, uint64(len(metadataFECBytes)))
	if err != nil {
		return err
	}
	headerBytes, err := finalizeHeader(&header)
	if err != nil {
		return err
	}

	tmpIdxFile, err := os.CreateTemp(dir, ".g3fc-purge-idx-*.tmp")
	if err != nil {
		return err
	}
	tmpIdxPath := tmpIdxFile.Name()
	idxCleanup := true
	defer func() {
		if idxCleanup {
			os.Remove(tmpIdxPath)
		}
	}()

	if _, err := tmpIdxFile.Write(headerBytes); err != nil {
		tmpIdxFile.Close()
		return err
	}
	if _, err := tmpIdxFile.Write(indexBlockBytes); err != nil {
		tmpIdxFile.Close()
		return err
	}
	if len(metadataFECBytes) > 0 {
		if _, err := tmpIdxFile.Write(metadataFECBytes); err != nil {
			tmpIdxFile.Close()
			return err
		}
	}
	if _, err := tmpIdxFile.Write(footerBytes); err != nil {
		tmpIdxFile.Close()
		return err
	}
	if err := tmpIdxFile.Sync(); err != nil {
		tmpIdxFile.Close()
		return err
	}
	if err := tmpIdxFile.Close(); err != nil {
		return err
	}

	// Commit phase: replace compacted blocks, remove emptied blocks, renumber surviving blocks, swap index.
	for oldIdx, tmpPath := range mixedTmpFiles {
		targetPath := fmt.Sprintf("%s%d", archivePath, oldIdx)
		if err := os.Rename(tmpPath, targetPath); err != nil {
			return fmt.Errorf("failed committing compacted block %d: %w", oldIdx, err)
		}
		delete(mixedTmpFiles, oldIdx)
	}
	for _, oldIdx := range emptyBlocks {
		blockPath := fmt.Sprintf("%s%d", archivePath, oldIdx)
		if err := os.Remove(blockPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed removing emptied block %d: %w", oldIdx, err)
		}
	}
	for newIdx, oldIdx := range survivingBlocks {
		if uint32(newIdx) != oldIdx {
			oldPath := fmt.Sprintf("%s%d", archivePath, oldIdx)
			newPath := fmt.Sprintf("%s%d", archivePath, newIdx)
			if err := os.Rename(oldPath, newPath); err != nil {
				return fmt.Errorf("failed renumbering block %d -> %d: %w", oldIdx, newIdx, err)
			}
		}
	}
	if err := os.Rename(tmpIdxPath, archivePath); err != nil {
		return fmt.Errorf("failed committing purged index file: %w", err)
	}
	idxCleanup = false

	fmt.Printf("Purged %d file(s) (%d index entries) from split archive.\n",
		countDistinctPaths(purgedEntries), len(purgedEntries))
	fmt.Printf("Blocks: %d untouched, %d compacted, %d removed. Reclaimed: %s.\n",
		untouchedCount, compactedCount, len(emptyBlocks), formatSize(uint64(max(reclaimedBytes, int64(0))), "KB"))
	return nil
}

func purgeNonSplitArchive(
	archivePath string,
	header MainHeader,
	keptEntries []FileEntry,
	purgedEntries []FileEntry,
	readKey []byte,
	compLevel int,
) error {
	srcInfo, err := os.Stat(archivePath)
	if err != nil {
		return err
	}
	oldFileSize := srcInfo.Size()
	oldDataStart := int64(header.FileIndexOffset + header.FileIndexLength)
	oldDataLen := int64(header.FECDataOffset) - oldDataStart
	if oldDataLen < 0 {
		return errors.New("invalid archive offsets: negative data block length")
	}

	// Tail-only fast path: GlobalCompression==0 && EncryptionMode==0 && FECScheme==0,
	// kept non-empty entries form a contiguous prefix starting at offset 0,
	// and the updated File Index fits in the existing slot without shifting kept bytes.
	if header.GlobalCompression == 0 && header.EncryptionMode == 0 && header.FECScheme == 0 {
		keptCopy := make([]FileEntry, len(keptEntries))
		copy(keptCopy, keptEntries)
		keptIndices := make([]int, len(keptCopy))
		for i := range keptCopy {
			keptIndices[i] = i
		}

		// Check if current offsets already form a contiguous prefix starting at 0.
		type span struct {
			off uint64
			sz  uint64
		}
		var spans []span
		for _, e := range keptCopy {
			if e.DataSize > 0 {
				spans = append(spans, span{off: e.DataOffset, sz: e.DataSize})
			}
		}
		sort.Slice(spans, func(i, j int) bool { return spans[i].off < spans[j].off })
		var prefixEnd uint64
		isContiguousPrefix := true
		for _, sp := range spans {
			if sp.off != prefixEnd {
				isContiguousPrefix = false
				break
			}
			prefixEnd += sp.sz
		}

		if isContiguousPrefix {
			for i := range keptCopy {
				if keptCopy[i].DataSize == 0 {
					keptCopy[i].DataOffset = 0
				}
			}
			uncompressedCBOR, err := SerializeIndex(keptCopy)
			if err != nil {
				return err
			}
			var exactIndexBytes []byte
			var fits bool
			if header.FileIndexCompression == 1 {
				exactIndexBytes, fits, err = encodeIndexExactSize(uncompressedCBOR, int(header.FileIndexLength))
				if err != nil {
					return err
				}
			} else if header.FileIndexCompression == 0 && uint64(len(uncompressedCBOR)) == header.FileIndexLength {
				exactIndexBytes = uncompressedCBOR
				fits = true
			}

			if fits {
				header.EditVersion++
				header.ModificationTimestamp = TimeToNetTicks(time.Now().UTC())
				newFooterOffset := int64(header.FileIndexOffset) + int64(header.FileIndexLength) + int64(prefixEnd)
				header.FECDataOffset = uint64(newFooterOffset)
				header.FECDataLength = 0

				_, footerBytes, err := buildFooter(header, uint64(newFooterOffset), 0)
				if err != nil {
					return err
				}
				headerBytes, err := finalizeHeader(&header)
				if err != nil {
					return err
				}

				f, err := os.OpenFile(archivePath, os.O_RDWR, 0)
				if err != nil {
					return err
				}
				defer f.Close()

				if _, err := writeFullAt(f, exactIndexBytes, int64(header.FileIndexOffset)); err != nil {
					return err
				}
				if _, err := writeFullAt(f, footerBytes, newFooterOffset); err != nil {
					return err
				}
				newFileSize := newFooterOffset + FooterSize
				if err := f.Truncate(newFileSize); err != nil {
					return err
				}
				if _, err := writeFullAt(f, headerBytes, 0); err != nil {
					return err
				}
				if err := f.Sync(); err != nil {
					return err
				}

				reclaimed := max(oldFileSize-newFileSize, int64(0))
				fmt.Printf("Purged %d file(s) (%d index entries) using tail-truncate fast path (zero kept bytes rewritten). Reclaimed: %s.\n",
					countDistinctPaths(purgedEntries), len(purgedEntries), formatSize(uint64(reclaimed), "KB"))
				return nil
			}
		}
	}

	// General streaming compaction path: O(1) RAM, streams kept data directly to temp file.
	keptIndices := make([]int, len(keptEntries))
	for i := range keptEntries {
		keptIndices[i] = i
	}
	keptRanges, _, err := prepareKeptRanges(keptEntries, keptIndices)
	if err != nil {
		return err
	}

	uncompressedCBOR, err := SerializeIndex(keptEntries)
	if err != nil {
		return err
	}

	header.EditVersion++
	header.ModificationTimestamp = TimeToNetTicks(time.Now().UTC())
	indexBlockBytes, err := compressAndEncryptIndex(uncompressedCBOR, header, readKey)
	if err != nil {
		return err
	}
	header.FileIndexOffset = HeaderSize
	header.FileIndexLength = uint64(len(indexBlockBytes))

	dir := filepath.Dir(archivePath)
	tmpFile, err := os.CreateTemp(dir, ".g3fc-purge-*.tmp")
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

	srcFile, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	// Write placeholder header + new compressed/encrypted index first so newDataStart is exact.
	var zeroHeader [HeaderSize]byte
	if _, err := writeFullAt(tmpFile, zeroHeader[:], 0); err != nil {
		return err
	}
	if _, err := writeFullAt(tmpFile, indexBlockBytes, HeaderSize); err != nil {
		return err
	}

	newDataStart := int64(HeaderSize) + int64(len(indexBlockBytes))
	newDataLen, err := compactDataStreamToFile(
		srcFile, oldDataStart, oldDataLen,
		tmpFile, newDataStart,
		keptRanges,
		header.GlobalCompression == 1,
		header.EncryptionMode,
		readKey,
		compLevel,
	)
	if err != nil {
		return err
	}

	// Done reading from srcFile; close it before final commit.
	if err := srcFile.Close(); err != nil {
		return err
	}

	fecDataOffset := newDataStart + newDataLen
	var fecDataLen int64
	if header.FECScheme == 1 && newDataLen > 0 {
		fecDataLen, err = WriteFECFromFile(tmpFile, newDataStart, newDataLen, fecDataOffset, header.FECLevel)
		if err != nil {
			return fmt.Errorf("failed computing Data FEC: %w", err)
		}
	}

	header.FECDataOffset = uint64(fecDataOffset)
	header.FECDataLength = uint64(fecDataLen)

	metadataFECBytes, err := buildMetadataFEC(header, uncompressedCBOR)
	if err != nil {
		return fmt.Errorf("failed computing Metadata FEC: %w", err)
	}
	metadataFECOffset := uint64(fecDataOffset + fecDataLen)
	_, footerBytes, err := buildFooter(header, metadataFECOffset, uint64(len(metadataFECBytes)))
	if err != nil {
		return err
	}
	if len(metadataFECBytes) > 0 {
		if _, err := writeFullAt(tmpFile, metadataFECBytes, int64(metadataFECOffset)); err != nil {
			return err
		}
	}
	footerOff := int64(metadataFECOffset) + int64(len(metadataFECBytes))
	if _, err := writeFullAt(tmpFile, footerBytes, footerOff); err != nil {
		return err
	}

	headerBytes, err := finalizeHeader(&header)
	if err != nil {
		return err
	}
	if _, err := writeFullAt(tmpFile, headerBytes, 0); err != nil {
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

	newFileSize := footerOff + FooterSize
	reclaimed := max(oldFileSize-newFileSize, int64(0))
	fmt.Printf("Purged %d file(s) (%d index entries) via streaming compaction. Reclaimed: %s.\n",
		countDistinctPaths(purgedEntries), len(purgedEntries), formatSize(uint64(reclaimed), "KB"))
	return nil
}
