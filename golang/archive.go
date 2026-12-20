package g3fc

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/zeebo/blake3"
)

// Archive represents an open G3FC v2.0 container ready for reading, querying,
// appending, modifying, verifying, or repairing.
type Archive struct {
	mu               sync.RWMutex
	path             string
	header           MainHeader
	headerRaw        []byte
	footer           Footer
	entries          []FileEntry
	masterKey        []byte
	indexKey         []byte
	dataKey          []byte
	limits           Limits
	allowInsecureKDF bool
	closed           bool
}

// Create builds a new G3FC v2.0 archive at archivePath from the provided files and directories.
func Create(ctx context.Context, archivePath string, inputs []string, opts CreateOptions) (*ArchiveSummary, error) {
	if opts.ZeroPassword && len(opts.Password) > 0 {
		defer clear(opts.Password)
	}
	if archivePath == "" {
		return nil, fmt.Errorf("%w: archive path is required", ErrInvalidArgument)
	}
	if opts.ChunkSize == 0 {
		opts.ChunkSize = DefaultChunkSize
	}
	if opts.ChunkSize < MinChunkSize || opts.ChunkSize > MaxChunkSize {
		return nil, fmt.Errorf("%w: %d", ErrInvalidChunkSize, opts.ChunkSize)
	}
	if opts.CompressionLevel <= 0 {
		opts.CompressionLevel = 6
	}
	if opts.Compression > CompressionZstd {
		return nil, fmt.Errorf("%w: unsupported compression %d", ErrUnsupportedVersion, opts.Compression)
	}
	if opts.Encryption > EncryptionChaCha20Poly1305 {
		return nil, fmt.Errorf("%w: unsupported encryption %d", ErrUnsupportedVersion, opts.Encryption)
	}
	if len(opts.Password) > 0 && opts.Encryption == EncryptionNone {
		opts.Encryption = EncryptionAES256GCM
	}
	if opts.Encryption != EncryptionNone && len(opts.Password) == 0 {
		return nil, ErrPasswordRequired
	}
	if opts.SplitSize < 0 {
		return nil, fmt.Errorf("%w: split size cannot be negative", ErrInvalidSplitSize)
	}
	if opts.FECScheme > FECRSCauchy {
		return nil, fmt.Errorf("%w: unsupported fec scheme %d", ErrUnsupportedVersion, opts.FECScheme)
	}

	items, err := collectInputItems(inputs, opts.PreserveBaseDir, opts.FollowSymlinks, "")
	if err != nil {
		return nil, err
	}

	nowTicks := timeToTicks(time.Now())
	var header MainHeader
	header.MagicNumber = mainMagicBytes
	header.FormatVersionMajor = FormatVersionMajor
	header.FormatVersionMinor = FormatVersionMinor
	header.ContainerUUID = uuid.New()
	header.CreationTimestamp = nowTicks
	header.ModificationTimestamp = nowTicks
	header.EditVersion = 1
	encodeFixedString(header.CreatingSystem[:], CreatingSystem)
	encodeFixedString(header.SoftwareVersion[:], SoftwareVersion)
	header.ChunkSize = opts.ChunkSize
	header.CompressionAlgo = opts.Compression
	header.EncryptionAlgo = opts.Encryption
	header.FECScheme = opts.FECScheme
	if opts.SplitSize > 0 {
		header.Flags |= FlagSplitArchive
	}

	var masterKey, indexKey, dataKey []byte
	if header.EncryptionAlgo != EncryptionNone {
		header.KDFAlgo = KDFArgon2id
		if opts.KDFMemoryKiB == 0 {
			opts.KDFMemoryKiB = RecommendedKDFMemoryKiB
		}
		if opts.KDFIterations == 0 {
			opts.KDFIterations = RecommendedKDFIterations
		}
		if opts.KDFParallelism == 0 {
			opts.KDFParallelism = RecommendedKDFParallelism
		}
		if err := validateKDFParams(opts.KDFMemoryKiB, opts.KDFIterations, opts.KDFParallelism, opts.AllowInsecureKDF, Limits{}); err != nil {
			return nil, err
		}
		salt, err := randomBytes(saltSize)
		if err != nil {
			return nil, err
		}
		copy(header.KDFSalt[:], salt)
		clear(salt)
		header.KDFMemoryKiB = opts.KDFMemoryKiB
		header.KDFIterations = opts.KDFIterations
		header.KDFParallelism = opts.KDFParallelism

		masterKey = deriveMasterKey(opts.Password, header.KDFSalt[:], header.KDFMemoryKiB, header.KDFIterations, header.KDFParallelism)
		defer clear(masterKey)
		indexKey, dataKey, err = deriveSubkeys(masterKey, header.ContainerUUID, header.EditVersion)
		if err != nil {
			return nil, err
		}
		defer clear(indexKey)
		defer clear(dataKey)
	}

	if header.FECScheme == FECRSCauchy {
		if opts.FECDataShards == 0 {
			opts.FECDataShards = DefaultFECDataShards
		}
		if opts.FECParityShards == 0 {
			opts.FECParityShards = DefaultFECParityShards
		}
		if int(opts.FECDataShards)+int(opts.FECParityShards) > 255 || opts.FECDataShards < 1 || opts.FECParityShards < 1 {
			return nil, fmt.Errorf("%w: invalid FEC shards k=%d m=%d", ErrInvalidArgument, opts.FECDataShards, opts.FECParityShards)
		}
		header.FECDataShards = opts.FECDataShards
		header.FECParityShards = opts.FECParityShards
		if opts.FECShardSize == 0 {
			opts.FECShardSize = DefaultFECShardSize
		}
	}

	if dir := filepath.Dir(archivePath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}

	mainFile, err := os.OpenFile(archivePath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		_ = mainFile.Close()
		if !success {
			_ = os.Remove(archivePath)
		}
	}()

	// Reserve space for the 256-byte Main Header; it will be finalized after Data FEC offsets are known.
	if _, err := mainFile.Write(make([]byte, MainHeaderSize)); err != nil {
		return nil, err
	}

	cw, err := newChunkStreamWriter(archivePath, mainFile, opts.SplitSize, 0, MainHeaderSize, 0)
	if err != nil {
		return nil, err
	}
	defer cw.closeVolumes()

	var dataAEAD cipher.AEAD
	if header.EncryptionAlgo != EncryptionNone {
		dataAEAD, err = newAEAD(header.EncryptionAlgo, dataKey)
		if err != nil {
			return nil, err
		}
	}

	summary := &ArchiveSummary{
		ArchivePath: archivePath,
		EditVersion: header.EditVersion,
	}

	entries, err := writeInputItems(ctx, items, cw, header, dataAEAD, opts.CompressionLevel, summary)
	if err != nil {
		return nil, err
	}

	if err := cw.closeVolumes(); err != nil {
		return nil, err
	}

	var mainCursor uint64 = MainHeaderSize
	if !header.IsSplit() {
		mainCursor = cw.mainOffset
		if header.FECScheme == FECRSCauchy {
			dataLen := mainCursor - MainHeaderSize
			dataFECOffset := mainCursor
			if _, err := mainFile.Seek(int64(dataFECOffset), io.SeekStart); err != nil {
				return nil, err
			}
			secReader := io.NewSectionReader(mainFile, MainHeaderSize, int64(dataLen))
			fecLen, err := encodeFECStream(mainFile, secReader, dataLen, header.FECDataShards, header.FECParityShards, opts.FECShardSize)
			if err != nil {
				return nil, err
			}
			header.DataFECOffset = dataFECOffset
			header.DataFECLength = fecLen
			mainCursor += fecLen
		}
	} else {
		summary.VolumesCreated = len(cw.volLengths)
		if header.FECScheme == FECRSCauchy {
			if err := encodeSplitDataFEC(archivePath, len(cw.volLengths), cw.volLengths, header.FECDataShards, header.FECParityShards, opts.FECShardSize); err != nil {
				return nil, err
			}
		}
	}

	headerRaw, err := header.MarshalBinary()
	if err != nil {
		return nil, err
	}

	indexBytes, err := encodeFileIndex(entries, header, headerRaw, indexKey, opts.CompressionLevel)
	if err != nil {
		return nil, err
	}

	if _, err := mainFile.Seek(int64(mainCursor), io.SeekStart); err != nil {
		return nil, err
	}
	fileIndexOffset := mainCursor
	if _, err := mainFile.Write(indexBytes); err != nil {
		return nil, err
	}
	mainCursor += uint64(len(indexBytes))

	var metaFECOffset, metaFECLength uint64
	if header.FECScheme == FECRSCauchy {
		protectedMeta := make([]byte, MainHeaderSize+len(indexBytes))
		copy(protectedMeta[:MainHeaderSize], headerRaw)
		copy(protectedMeta[MainHeaderSize:], indexBytes)
		metaShardSize := chooseMetadataShardSize(uint64(len(protectedMeta)), header.FECDataShards, opts.FECShardSize)
		metaFECBytes, err := encodeFECBytes(protectedMeta, header.FECDataShards, header.FECParityShards, metaShardSize)
		if err != nil {
			return nil, err
		}
		metaFECOffset = mainCursor
		metaFECLength = uint64(len(metaFECBytes))
		if _, err := mainFile.Write(metaFECBytes); err != nil {
			return nil, err
		}
		mainCursor += metaFECLength
	}

	footer := Footer{
		FileIndexOffset:   fileIndexOffset,
		FileIndexLength:   uint64(len(indexBytes)),
		MetadataFECOffset: metaFECOffset,
		MetadataFECLength: metaFECLength,
		TotalDataChunks:   cw.nextSeqID,
		EditVersion:       header.EditVersion,
	}
	if _, err := mainFile.Write(footer.MarshalBinary()); err != nil {
		return nil, err
	}
	if _, err := mainFile.WriteAt(headerRaw, 0); err != nil {
		return nil, err
	}
	if err := mainFile.Sync(); err != nil {
		return nil, err
	}

	success = true
	return summary, nil
}

// Open opens an existing G3FC v2.0 archive, verifies its Main Header and Footer,
// derives subkeys if encrypted, and loads the File Index.
func Open(ctx context.Context, archivePath string, opts OpenOptions) (*Archive, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limits := opts.Limits.withDefaults()

	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	fileSize := info.Size()
	if fileSize < MainHeaderSize+FooterSize {
		return nil, fmt.Errorf("%w: file too small (%d bytes)", ErrHeaderCorrupted, fileSize)
	}

	headerRaw := make([]byte, MainHeaderSize)
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, MainHeaderSize), headerRaw); err != nil {
		return nil, err
	}
	footerRaw := make([]byte, FooterSize)
	if _, err := io.ReadFull(io.NewSectionReader(f, fileSize-FooterSize, FooterSize), footerRaw); err != nil {
		return nil, err
	}

	header, hdrErr := ParseMainHeader(headerRaw)
	footer, ftrErr := ParseFooter(footerRaw)

	var masterKey, indexKey, dataKey []byte
	cleanupKeys := func() {
		clear(masterKey)
		clear(indexKey)
		clear(dataKey)
	}

	if hdrErr != nil || ftrErr != nil {
		if opts.AutoRepairMetadata && ftrErr == nil && footer.MetadataFECLength > 0 {
			if repErr := tryAutoRepairMetadata(archivePath, f, fileSize, &header, &headerRaw, &footer, opts, limits); repErr == nil {
				hdrErr = nil
			} else if hdrErr != nil {
				return nil, hdrErr
			}
		}
		if hdrErr != nil {
			return nil, hdrErr
		}
		if ftrErr != nil {
			return nil, ftrErr
		}
	}

	if header.EditVersion != footer.EditVersion {
		return nil, fmt.Errorf("%w: header edit_version %d != footer edit_version %d", ErrFooterCorrupted, header.EditVersion, footer.EditVersion)
	}
	if footer.FileIndexOffset < MainHeaderSize || footer.FileIndexOffset+footer.FileIndexLength > uint64(fileSize-FooterSize) {
		return nil, fmt.Errorf("%w: file index bounds out of range", ErrFooterCorrupted)
	}
	if header.CompressionAlgo == CompressionNone && limits.MaxIndexSize > 0 && footer.FileIndexLength > limits.MaxIndexSize {
		return nil, fmt.Errorf("%w: index length %d exceeds limit %d", ErrZipBomb, footer.FileIndexLength, limits.MaxIndexSize)
	}
	if limits.MaxIndexSize > 0 && footer.FileIndexLength > limits.MaxIndexSize+(64<<20) {
		return nil, fmt.Errorf("%w: raw index length %d exceeds limit", ErrZipBomb, footer.FileIndexLength)
	}

	if header.EncryptionAlgo != EncryptionNone {
		if len(opts.Password) == 0 {
			return nil, ErrPasswordRequired
		}
		if header.KDFAlgo != KDFArgon2id {
			return nil, fmt.Errorf("%w: unsupported KDF algorithm %d", ErrUnsupportedVersion, header.KDFAlgo)
		}
		if err := validateKDFParams(header.KDFMemoryKiB, header.KDFIterations, header.KDFParallelism, opts.AllowInsecureKDF, limits); err != nil {
			return nil, err
		}
		masterKey = deriveMasterKey(opts.Password, header.KDFSalt[:], header.KDFMemoryKiB, header.KDFIterations, header.KDFParallelism)
		indexKey, dataKey, err = deriveSubkeys(masterKey, header.ContainerUUID, header.EditVersion)
		if err != nil {
			cleanupKeys()
			return nil, err
		}
	}

	indexBytes := make([]byte, footer.FileIndexLength)
	if _, err := io.ReadFull(io.NewSectionReader(f, int64(footer.FileIndexOffset), int64(footer.FileIndexLength)), indexBytes); err != nil {
		cleanupKeys()
		return nil, err
	}

	entries, err := decodeFileIndex(indexBytes, header, headerRaw, indexKey, limits)
	if err != nil {
		if opts.AutoRepairMetadata && header.FECScheme == FECRSCauchy && footer.MetadataFECLength > 0 {
			if repairedEntries, repErr := repairCorruptedIndexOnly(archivePath, f, header, headerRaw, footer, indexBytes, indexKey, limits); repErr == nil {
				entries = repairedEntries
				err = nil
			}
		}
	}
	if err != nil {
		cleanupKeys()
		return nil, err
	}

	return &Archive{
		path:             archivePath,
		header:           header,
		headerRaw:        headerRaw,
		footer:           footer,
		entries:          entries,
		masterKey:        masterKey,
		indexKey:         indexKey,
		dataKey:          dataKey,
		limits:           limits,
		allowInsecureKDF: opts.AllowInsecureKDF,
	}, nil
}

// Close zeroizes derived keys in memory and marks the Archive closed.
func (a *Archive) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	clear(a.masterKey)
	clear(a.indexKey)
	clear(a.dataKey)
	a.masterKey = nil
	a.indexKey = nil
	a.dataKey = nil
	a.closed = true
	return nil
}

// Path returns the filesystem path of the main .g3fc container file.
func (a *Archive) Path() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.path
}

// Header returns a copy of the archive MainHeader.
func (a *Archive) Header() MainHeader {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.header
}

// Footer returns a copy of the archive Footer.
func (a *Archive) Footer() Footer {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.footer
}

// Entries yields a snapshot iterator over all FileEntry records in the archive.
func (a *Archive) Entries() iter.Seq[FileEntry] {
	a.mu.RLock()
	snapshot := slices.Clone(a.entries)
	a.mu.RUnlock()
	return func(yield func(FileEntry) bool) {
		for _, e := range snapshot {
			e.Chunks = slices.Clone(e.Chunks)
			if !yield(e) {
				return
			}
		}
	}
}

// List returns entries matching the provided filter options.
func (a *Archive) List(opts FindOptions) ([]FileEntry, error) {
	return a.Find(opts)
}

// Find searches archive entries by substring or regular expression.
func (a *Archive) Find(opts FindOptions) ([]FileEntry, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		return nil, ErrClosed
	}

	var re *regexp.Regexp
	if opts.Regex && opts.Pattern != "" {
		pat := opts.Pattern
		if opts.CaseInsensitive && !strings.HasPrefix(pat, "(?i)") {
			pat = "(?i)" + pat
		}
		var err error
		re, err = regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid regex: %v", ErrInvalidArgument, err)
		}
	}

	pattern := normalizeArchiveQuery(opts.Pattern)
	if opts.CaseInsensitive {
		pattern = strings.ToLower(pattern)
	}

	var matched []FileEntry
	for _, e := range a.entries {
		if e.Status == StatusDeleted && !opts.IncludeDeleted {
			continue
		}
		if e.Status == StatusHidden && !opts.IncludeHidden {
			continue
		}
		if opts.Pattern != "" {
			if re != nil {
				if !re.MatchString(e.Path) {
					continue
				}
			} else {
				target := e.Path
				if opts.CaseInsensitive {
					target = strings.ToLower(target)
				}
				if !strings.Contains(target, pattern) {
					continue
				}
			}
		}
		cp := e
		cp.Chunks = slices.Clone(e.Chunks)
		matched = append(matched, cp)
	}
	return matched, nil
}

// Info builds a structured ArchiveInfo snapshot suitable for JSON export or display.
func (a *Archive) Info() (ArchiveInfo, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		return ArchiveInfo{}, ErrClosed
	}

	var info ArchiveInfo
	u, _ := uuid.FromBytes(a.header.ContainerUUID[:])
	info.ContainerUUID = u.String()
	info.FormatVersion = fmt.Sprintf("%d.%d", a.header.FormatVersionMajor, a.header.FormatVersionMinor)
	info.CreatingSystem = decodeFixedString(a.header.CreatingSystem[:])
	info.SoftwareVersion = decodeFixedString(a.header.SoftwareVersion[:])
	info.CreationTime = ticksToTime(a.header.CreationTimestamp)
	info.ModificationTime = ticksToTime(a.header.ModificationTimestamp)
	info.EditVersion = a.header.EditVersion
	info.ChunkSize = a.header.ChunkSize
	info.Compression = a.header.CompressionAlgo.String()
	info.Encryption = a.header.EncryptionAlgo.String()
	info.KDF = a.header.KDFAlgo.String()
	if a.header.KDFAlgo == KDFArgon2id {
		info.KDFMemoryKiB = a.header.KDFMemoryKiB
		info.KDFIterations = a.header.KDFIterations
		info.KDFParallelism = a.header.KDFParallelism
	}
	info.FECScheme = a.header.FECScheme.String()
	if a.header.FECScheme == FECRSCauchy {
		info.FECDataShards = a.header.FECDataShards
		info.FECParityShards = a.header.FECParityShards
	}
	info.SplitArchive = a.header.IsSplit()
	info.TotalDataChunks = a.footer.TotalDataChunks
	info.FileIndexOffset = a.footer.FileIndexOffset
	info.FileIndexLength = a.footer.FileIndexLength
	info.DataFECOffset = a.header.DataFECOffset
	info.DataFECLength = a.header.DataFECLength
	info.MetadataFECOffset = a.footer.MetadataFECOffset
	info.MetadataFECLength = a.footer.MetadataFECLength
	info.EntryCount = len(a.entries)

	info.Entries = make([]EntryInfo, 0, len(a.entries))
	for _, e := range a.entries {
		if e.Status == StatusDeleted {
			info.DeletedEntryCount++
		} else {
			info.ActiveEntryCount++
		}
		if e.Type == TypeFile && e.Status != StatusDeleted {
			info.TotalUncompressedSize += e.UncompressedSize
		}
		eu, _ := uuid.FromBytes(e.UUID[:])
		ei := EntryInfo{
			Path:             e.Path,
			Type:             e.Type,
			UUID:             eu.String(),
			CreationTime:     ticksToTime(e.CreationTime),
			ModificationTime: ticksToTime(e.ModificationTime),
			Permissions:      fmt.Sprintf("%04o", e.Permissions),
			UID:              e.UID,
			GID:              e.GID,
			SymlinkTarget:    e.SymlinkTarget,
			Status:           e.Status.String(),
			UncompressedSize: e.UncompressedSize,
			StoredSize:       e.StoredBytes(),
			ChunkCount:       len(e.Chunks),
		}
		if e.Type == TypeFile {
			ei.BLAKE3Hash = fmt.Sprintf("%x", e.BLAKE3Hash[:])
		}
		info.Entries = append(info.Entries, ei)
	}
	return info, nil
}

// WriteInfoJSON writes ArchiveInfo formatted as indented JSON to w.
func (a *Archive) WriteInfoJSON(w io.Writer) error {
	info, err := a.Info()
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(info)
}

// ReadFile reads, decrypts, decompresses, and BLAKE3-verifies a single active regular file into memory.
func (a *Archive) ReadFile(ctx context.Context, archivePath string, limits Limits) ([]byte, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		return nil, ErrClosed
	}

	effLimits := mergeLimits(a.limits, limits)
	target := normalizeArchiveQuery(archivePath)
	entry, ok := a.findActiveEntryLocked(target)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrEntryNotFound, archivePath)
	}
	if entry.Type != TypeFile {
		return nil, fmt.Errorf("%w: %s (%s)", ErrNotAFile, archivePath, entry.Type)
	}
	if effLimits.MaxFileSize > 0 && entry.UncompressedSize > effLimits.MaxFileSize {
		return nil, fmt.Errorf("%w: file %q size %d exceeds limit %d", ErrZipBomb, entry.Path, entry.UncompressedSize, effLimits.MaxFileSize)
	}

	var buf bytes.Buffer
	if entry.UncompressedSize > 0 && entry.UncompressedSize <= 64<<20 {
		buf.Grow(int(entry.UncompressedSize))
	}
	vols := newVolumeReaderCache(a.path, a.header.IsSplit())
	defer vols.closeAll()

	var dataAEAD cipher.AEAD
	if a.header.EncryptionAlgo != EncryptionNone {
		var err error
		dataAEAD, err = newAEAD(a.header.EncryptionAlgo, a.dataKey)
		if err != nil {
			return nil, err
		}
	}

	if _, err := a.streamEntryToWriterLocked(ctx, entry, &buf, vols, dataAEAD, effLimits); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ExtractAll extracts all non-deleted entries (and hidden entries if opts.IncludeHidden is true)
// into destDir while enforcing os.Root path confinement and anti-zipbomb limits.
func (a *Archive) ExtractAll(ctx context.Context, destDir string, opts ExtractOptions) (*ExtractReport, error) {
	return a.extractSelected(ctx, destDir, nil, opts)
}

// ExtractEntries extracts specific archive paths (or directory subtrees) into destDir.
func (a *Archive) ExtractEntries(ctx context.Context, destDir string, archivePaths []string, opts ExtractOptions) (*ExtractReport, error) {
	if len(archivePaths) == 0 {
		return nil, fmt.Errorf("%w: at least one archive path is required", ErrInvalidArgument)
	}
	return a.extractSelected(ctx, destDir, archivePaths, opts)
}

func (a *Archive) extractSelected(ctx context.Context, destDir string, targets []string, opts ExtractOptions) (*ExtractReport, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		return nil, ErrClosed
	}
	if destDir == "" {
		return nil, fmt.Errorf("%w: destination directory is required", ErrInvalidArgument)
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	effLimits := mergeLimits(a.limits, opts.Limits)
	selected := make([]FileEntry, 0, len(a.entries))
	normTargets := make([]string, len(targets))
	for i, t := range targets {
		normTargets[i] = normalizeArchiveQuery(t)
	}

	for _, e := range a.entries {
		if e.Status == StatusDeleted {
			continue
		}
		if e.Status == StatusHidden && !opts.IncludeHidden {
			continue
		}
		if len(normTargets) > 0 && !matchesAnyTarget(e.Path, normTargets) {
			continue
		}
		if _, err := validateArchivePath(e.Path); err != nil {
			return nil, err
		}
		selected = append(selected, e)
	}
	if len(normTargets) > 0 && len(selected) == 0 {
		return nil, fmt.Errorf("%w: no matching entries found", ErrEntryNotFound)
	}

	var dataAEAD cipher.AEAD
	if a.header.EncryptionAlgo != EncryptionNone {
		dataAEAD, err = newAEAD(a.header.EncryptionAlgo, a.dataKey)
		if err != nil {
			return nil, err
		}
	}

	vols := newVolumeReaderCache(a.path, a.header.IsSplit())
	defer vols.closeAll()

	report := &ExtractReport{}
	var deferredSymlinks []FileEntry

	// Extract directories first, then files, then symlinks.
	for _, e := range selected {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch e.Type {
		case TypeDirectory:
			if err := root.MkdirAll(e.Path, 0o755); err != nil {
				return nil, err
			}
			if opts.PreservePermissions && e.Permissions != 0 {
				_ = root.Chmod(e.Path, os.FileMode(e.Permissions))
			}
			report.DirsCreated++
		case TypeSymlink:
			if opts.CreateSymlinks {
				if err := validateSymlinkTarget(e.Path, e.SymlinkTarget); err != nil {
					return nil, err
				}
				deferredSymlinks = append(deferredSymlinks, e)
			}
		}
	}

	for _, e := range selected {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if e.Type != TypeFile {
			continue
		}
		if effLimits.MaxFileSize > 0 && e.UncompressedSize > effLimits.MaxFileSize {
			return nil, fmt.Errorf("%w: file %q size %d exceeds limit %d", ErrZipBomb, e.Path, e.UncompressedSize, effLimits.MaxFileSize)
		}
		if effLimits.MaxTotalExtractSize > 0 && report.BytesUncompressed+e.UncompressedSize > effLimits.MaxTotalExtractSize {
			return nil, fmt.Errorf("%w: total extracted size exceeds limit %d", ErrZipBomb, effLimits.MaxTotalExtractSize)
		}

		parent := filepath.ToSlash(filepath.Dir(filepath.FromSlash(e.Path)))
		if parent != "." && parent != "" {
			if err := root.MkdirAll(parent, 0o755); err != nil {
				return nil, err
			}
		}

		flags := os.O_CREATE | os.O_WRONLY
		if opts.Overwrite {
			flags |= os.O_TRUNC
		} else {
			flags |= os.O_EXCL
		}
		outFile, err := root.OpenFile(e.Path, flags, 0o644)
		if err != nil {
			return nil, err
		}

		written, streamErr := a.streamEntryToWriterLocked(ctx, e, outFile, vols, dataAEAD, effLimits)
		closeErr := outFile.Close()
		if streamErr != nil {
			_ = root.Remove(e.Path)
			return nil, streamErr
		}
		if closeErr != nil {
			_ = root.Remove(e.Path)
			return nil, closeErr
		}
		if effLimits.MaxTotalExtractSize > 0 && report.BytesUncompressed+written > effLimits.MaxTotalExtractSize {
			_ = root.Remove(e.Path)
			return nil, fmt.Errorf("%w: total extracted size exceeds limit %d", ErrZipBomb, effLimits.MaxTotalExtractSize)
		}
		report.BytesUncompressed += written
		report.FilesExtracted++

		if opts.PreservePermissions && e.Permissions != 0 {
			_ = root.Chmod(e.Path, os.FileMode(e.Permissions))
		}
		if opts.PreserveTimestamps {
			mt := ticksToTime(e.ModificationTime)
			_ = root.Chtimes(e.Path, mt, mt)
		}
	}

	for _, e := range deferredSymlinks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		parent := filepath.ToSlash(filepath.Dir(filepath.FromSlash(e.Path)))
		if parent != "." && parent != "" {
			if err := root.MkdirAll(parent, 0o755); err != nil {
				return nil, err
			}
		}
		if opts.Overwrite {
			_ = root.Remove(e.Path)
		}
		if err := root.Symlink(filepath.FromSlash(e.SymlinkTarget), e.Path); err != nil {
			return nil, err
		}
		report.SymlinksCreated++
	}

	return report, nil
}

func (a *Archive) findActiveEntryLocked(archivePath string) (FileEntry, bool) {
	for _, e := range a.entries {
		if e.Status != StatusDeleted && e.Path == archivePath {
			return e, true
		}
	}
	return FileEntry{}, false
}

func matchesAnyTarget(entryPath string, normTargets []string) bool {
	for _, t := range normTargets {
		if entryPath == t || strings.HasPrefix(entryPath, t+"/") {
			return true
		}
	}
	return false
}

func mergeLimits(base, override Limits) Limits {
	merged := base.withDefaults()
	if override.MaxFileSize > 0 {
		merged.MaxFileSize = override.MaxFileSize
	}
	if override.MaxTotalExtractSize > 0 {
		merged.MaxTotalExtractSize = override.MaxTotalExtractSize
	}
	if override.MaxFileCount > 0 {
		merged.MaxFileCount = override.MaxFileCount
	}
	if override.MaxChunkCount > 0 {
		merged.MaxChunkCount = override.MaxChunkCount
	}
	if override.MaxIndexSize > 0 {
		merged.MaxIndexSize = override.MaxIndexSize
	}
	if override.MaxCompressionRatio > 0 {
		merged.MaxCompressionRatio = override.MaxCompressionRatio
	}
	if override.MaxKDFMemoryKiB > 0 {
		merged.MaxKDFMemoryKiB = override.MaxKDFMemoryKiB
	}
	if override.MaxKDFIterations > 0 {
		merged.MaxKDFIterations = override.MaxKDFIterations
	}
	return merged
}

func (a *Archive) streamEntryToWriterLocked(
	ctx context.Context,
	entry FileEntry,
	dst io.Writer,
	vols *volumeReaderCache,
	dataAEAD cipher.AEAD,
	limits Limits,
) (uint64, error) {
	hasher := blake3.New()
	var totalWritten uint64
	var totalStoredPayload uint64
	maxDecoderMem := uint64(a.header.ChunkSize)*2 + (64 << 20)

	for _, desc := range entry.Chunks {
		if err := ctx.Err(); err != nil {
			return totalWritten, err
		}
		if desc.StoredSize < ChunkHeaderSize {
			return totalWritten, fmt.Errorf("%w: chunk stored_size %d < %d", ErrZipBomb, desc.StoredSize, ChunkHeaderSize)
		}
		f, err := vols.get(desc.VolumeIdx)
		if err != nil {
			return totalWritten, err
		}

		hdrBuf := make([]byte, ChunkHeaderSize)
		if _, err := io.ReadFull(io.NewSectionReader(f, int64(desc.Offset), ChunkHeaderSize), hdrBuf); err != nil {
			return totalWritten, err
		}
		ch, err := ParseChunkHeader(hdrBuf, a.header.ChunkSize)
		if err != nil {
			return totalWritten, err
		}
		payloadLen := ch.PayloadLength()
		if uint64(ChunkHeaderSize)+uint64(payloadLen) != desc.StoredSize {
			return totalWritten, fmt.Errorf("%w: chunk stored_size mismatch", ErrHeaderCorrupted)
		}

		payload := make([]byte, payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(io.NewSectionReader(f, int64(desc.Offset)+ChunkHeaderSize, int64(payloadLen)), payload); err != nil {
				return totalWritten, err
			}
		}

		plainOrCompressed := payload
		if a.header.EncryptionAlgo != EncryptionNone {
			expectedNonce := makeChunkNonce(desc.VolumeIdx, desc.ChunkSeqID)
			if ch.Nonce != expectedNonce {
				return totalWritten, ErrDecryptionFailed
			}
			aad := makeChunkAAD(a.header.ContainerUUID, desc.VolumeIdx, desc.ChunkSeqID, ch.UncompressedLen)
			plainOrCompressed, err = openChunk(dataAEAD, ch.Nonce, ch.AuthTag, payload, aad)
			if err != nil {
				return totalWritten, err
			}
		}

		totalStoredPayload += uint64(len(plainOrCompressed))
		plaintext := plainOrCompressed
		if a.header.CompressionAlgo == CompressionZstd {
			plaintext, err = decompressZstdBounded(plainOrCompressed, uint64(ch.UncompressedLen), maxDecoderMem, true)
			if err != nil {
				return totalWritten, err
			}
			if err := checkCompressionRatio(uint64(ch.UncompressedLen), uint64(len(plainOrCompressed)), limits.MaxCompressionRatio); err != nil {
				return totalWritten, err
			}
		} else if uint32(len(plaintext)) != ch.UncompressedLen {
			return totalWritten, fmt.Errorf("%w: uncompressed chunk length %d != %d", ErrZipBomb, len(plaintext), ch.UncompressedLen)
		}

		if totalWritten+uint64(len(plaintext)) > entry.UncompressedSize {
			return totalWritten, fmt.Errorf("%w: decompressed file exceeds declared uncompressed_size %d", ErrZipBomb, entry.UncompressedSize)
		}
		if limits.MaxFileSize > 0 && totalWritten+uint64(len(plaintext)) > limits.MaxFileSize {
			return totalWritten, fmt.Errorf("%w: extracted bytes exceed MaxFileSize %d", ErrZipBomb, limits.MaxFileSize)
		}

		if _, err := hasher.Write(plaintext); err != nil {
			return totalWritten, err
		}
		if _, err := dst.Write(plaintext); err != nil {
			return totalWritten, err
		}
		totalWritten += uint64(len(plaintext))
	}

	if totalWritten != entry.UncompressedSize {
		return totalWritten, fmt.Errorf("%w: extracted %d bytes != declared %d", ErrZipBomb, totalWritten, entry.UncompressedSize)
	}
	if a.header.CompressionAlgo == CompressionZstd {
		if err := checkCompressionRatio(totalWritten, totalStoredPayload, limits.MaxCompressionRatio); err != nil {
			return totalWritten, err
		}
	}

	var computed [32]byte
	copy(computed[:], hasher.Sum(nil))
	if !bytes.Equal(computed[:], entry.BLAKE3Hash[:]) {
		return totalWritten, fmt.Errorf("%w: %s", ErrHashMismatch, entry.Path)
	}
	return totalWritten, nil
}

// volumeReaderCache caches open read-only *os.File handles for the main container or split volumes.
type volumeReaderCache struct {
	archivePath string
	isSplit     bool
	files       map[uint32]*os.File
}

func newVolumeReaderCache(archivePath string, isSplit bool) *volumeReaderCache {
	return &volumeReaderCache{
		archivePath: archivePath,
		isSplit:     isSplit,
		files:       make(map[uint32]*os.File),
	}
}

func (c *volumeReaderCache) get(volumeIdx uint32) (*os.File, error) {
	if f, ok := c.files[volumeIdx]; ok {
		return f, nil
	}
	path := c.archivePath
	if c.isSplit {
		path = splitVolumePath(c.archivePath, volumeIdx)
	} else if volumeIdx != 0 {
		return nil, fmt.Errorf("%w: non-zero volume_idx %d in non-split archive", ErrHeaderCorrupted, volumeIdx)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	c.files[volumeIdx] = f
	return f, nil
}

func (c *volumeReaderCache) closeAll() {
	for _, f := range c.files {
		_ = f.Close()
	}
	clear(c.files)
}

// chunkStreamWriter writes sequential chunks into either the main .g3fc file or split .g3fc<n> volumes.
type chunkStreamWriter struct {
	archivePath string
	isSplit     bool
	splitSize   int64
	mainFile    *os.File
	mainOffset  uint64
	volIdx      uint32
	volFile     *os.File
	volLengths  []uint64
	nextSeqID   uint64
}

func newChunkStreamWriter(
	archivePath string,
	mainFile *os.File,
	splitSize int64,
	startVolIdx uint32,
	startOffset uint64,
	startSeqID uint64,
) (*chunkStreamWriter, error) {
	cw := &chunkStreamWriter{
		archivePath: archivePath,
		isSplit:     splitSize > 0,
		splitSize:   splitSize,
		mainFile:    mainFile,
		mainOffset:  startOffset,
		volIdx:      startVolIdx,
		nextSeqID:   startSeqID,
	}
	if !cw.isSplit {
		if _, err := mainFile.Seek(int64(startOffset), io.SeekStart); err != nil {
			return nil, err
		}
		return cw, nil
	}

	cw.volLengths = make([]uint64, startVolIdx+1)
	if startOffset > 0 {
		vf, err := os.OpenFile(splitVolumePath(archivePath, startVolIdx), os.O_CREATE|os.O_RDWR, 0o644)
		if err != nil {
			return nil, err
		}
		if _, err := vf.Seek(int64(startOffset), io.SeekStart); err != nil {
			_ = vf.Close()
			return nil, err
		}
		cw.volFile = vf
		cw.volLengths[startVolIdx] = startOffset
	} else {
		vf, err := os.OpenFile(splitVolumePath(archivePath, startVolIdx), os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
		if err != nil {
			return nil, err
		}
		cw.volFile = vf
	}
	return cw, nil
}

func (cw *chunkStreamWriter) writeChunkRecord(record []byte) (ChunkDescriptor, error) {
	seqID := cw.nextSeqID
	cw.nextSeqID++

	if !cw.isSplit {
		off := cw.mainOffset
		if _, err := cw.mainFile.Write(record); err != nil {
			return ChunkDescriptor{}, err
		}
		cw.mainOffset += uint64(len(record))
		return ChunkDescriptor{
			VolumeIdx:  0,
			Offset:     off,
			StoredSize: uint64(len(record)),
			ChunkSeqID: seqID,
		}, nil
	}

	curLen := cw.volLengths[cw.volIdx]
	if curLen > 0 && curLen+uint64(len(record)) > uint64(cw.splitSize) {
		if err := cw.volFile.Close(); err != nil {
			return ChunkDescriptor{}, err
		}
		cw.volIdx++
		cw.volLengths = append(cw.volLengths, 0)
		vf, err := os.OpenFile(splitVolumePath(cw.archivePath, cw.volIdx), os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
		if err != nil {
			return ChunkDescriptor{}, err
		}
		cw.volFile = vf
		curLen = 0
	}

	if _, err := cw.volFile.Write(record); err != nil {
		return ChunkDescriptor{}, err
	}
	cw.volLengths[cw.volIdx] = curLen + uint64(len(record))
	return ChunkDescriptor{
		VolumeIdx:  cw.volIdx,
		Offset:     curLen,
		StoredSize: uint64(len(record)),
		ChunkSeqID: seqID,
	}, nil
}

func (cw *chunkStreamWriter) closeVolumes() error {
	var errs []error
	if cw.volFile != nil {
		if err := cw.volFile.Sync(); err != nil {
			errs = append(errs, err)
		}
		if err := cw.volFile.Close(); err != nil {
			errs = append(errs, err)
		}
		cw.volFile = nil
	}
	return errors.Join(errs...)
}

func writeInputItems(
	ctx context.Context,
	items []inputItem,
	cw *chunkStreamWriter,
	header MainHeader,
	dataAEAD cipher.AEAD,
	compLevel int,
	summary *ArchiveSummary,
) ([]FileEntry, error) {
	entries := make([]FileEntry, 0, len(items))
	plainBuf := make([]byte, header.ChunkSize)

	for _, item := range items {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry := FileEntry{
			Path:             item.archivePath,
			Type:             item.entryType,
			UUID:             uuid.New(),
			CreationTime:     item.meta.creationTime,
			ModificationTime: item.meta.modTime,
			Permissions:      item.meta.permissions,
			UID:              item.meta.uid,
			GID:              item.meta.gid,
			SymlinkTarget:    item.symlinkTarget,
			Status:           StatusNormal,
		}

		switch item.entryType {
		case TypeDirectory:
			summary.DirsAdded++
		case TypeSymlink:
			summary.SymlinksAdded++
		case TypeFile:
			f, err := os.Open(item.localPath)
			if err != nil {
				return nil, err
			}
			hasher := blake3.New()
			var fileSize uint64
			var chunks []ChunkDescriptor

			for {
				if err := ctx.Err(); err != nil {
					_ = f.Close()
					return nil, err
				}
				n, readErr := io.ReadFull(f, plainBuf)
				if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
					_ = f.Close()
					return nil, readErr
				}
				if n == 0 {
					break
				}
				chunkPlain := plainBuf[:n]
				_, _ = hasher.Write(chunkPlain)
				fileSize += uint64(n)

				payload := chunkPlain
				if header.CompressionAlgo == CompressionZstd {
					payload, err = compressZstd(chunkPlain, compLevel)
					if err != nil {
						_ = f.Close()
						return nil, err
					}
				}

				volIdx := uint32(0)
				if cw.isSplit {
					// Predict if this chunk will roll over to the next volume BEFORE computing nonce/AAD.
					predictedTotal := uint64(ChunkHeaderSize) + uint64(len(payload))
					if cw.volLengths[cw.volIdx] > 0 && cw.volLengths[cw.volIdx]+predictedTotal > uint64(cw.splitSize) {
						volIdx = cw.volIdx + 1
					} else {
						volIdx = cw.volIdx
					}
				}

				seqID := cw.nextSeqID
				var nonce [NonceSize]byte
				var tag [AuthTagSize]byte
				if header.EncryptionAlgo != EncryptionNone {
					nonce = makeChunkNonce(volIdx, seqID)
					aad := makeChunkAAD(header.ContainerUUID, volIdx, seqID, uint32(n))
					payload, tag = sealChunk(dataAEAD, nonce, payload, aad)
				}

				ch := ChunkHeader{
					StoredLength:    uint32(len(payload) + AuthTagSize),
					UncompressedLen: uint32(n),
					Nonce:           nonce,
					AuthTag:         tag,
				}
				record := make([]byte, ChunkHeaderSize+len(payload))
				copy(record[:ChunkHeaderSize], ch.MarshalBinary())
				copy(record[ChunkHeaderSize:], payload)

				desc, err := cw.writeChunkRecord(record)
				if err != nil {
					_ = f.Close()
					return nil, err
				}
				chunks = append(chunks, desc)
				summary.ChunksWritten++
				summary.BytesStored += desc.StoredSize

				if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
					break
				}
			}
			_ = f.Close()

			entry.UncompressedSize = fileSize
			copy(entry.BLAKE3Hash[:], hasher.Sum(nil))
			entry.Chunks = chunks
			summary.FilesAdded++
			summary.BytesOriginal += fileSize
		}

		entries = append(entries, entry)
	}
	return entries, nil
}
