// Command g3fc provides the CLI frontend for G3PIX G3FC Archiver 2.0.
// All archive logic is delegated directly to package github.com/guimaraeslucas/g3fc/golang/v2.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"

	g3fc "github.com/guimaraeslucas/g3fc/golang/v2"
	"github.com/spf13/pflag"
	"golang.org/x/term"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches parsed CLI commands to the g3fc library and returns a process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		printHelp(stdout)
		return 0
	}

	cmd := args[0]
	rest := args[1:]

	if cmd == "help" || cmd == "h" {
		if len(rest) == 0 {
			printHelp(stdout)
			return 0
		}
		cmd = rest[0]
		rest = []string{"--help"}
	}
	if slices.Contains(rest, "--help") || slices.Contains(rest, "-h") {
		// Route flag usage text to stdout so `g3fc <cmd> --help` behaves identically to `g3fc help <cmd>`.
		stderr = stdout
	}

	var err error
	switch cmd {
	case "create", "c":
		err = cmdCreate(ctx, rest, stdout, stderr)
	case "add", "a":
		err = cmdAdd(ctx, rest, stdout, stderr)
	case "extract", "x":
		err = cmdExtract(ctx, rest, stdout, stderr)
	case "get", "g":
		err = cmdGet(ctx, rest, stdout, stderr)
	case "list", "l":
		err = cmdList(ctx, rest, stdout, stderr)
	case "find", "f":
		err = cmdFind(ctx, rest, stdout, stderr)
	case "info", "i":
		err = cmdInfo(ctx, rest, stdout, stderr)
	case "delete", "d":
		err = cmdDelete(ctx, rest, stdout, stderr)
	case "restore", "r":
		err = cmdRestore(ctx, rest, stdout, stderr)
	case "status", "s":
		err = cmdStatus(ctx, rest, stdout, stderr)
	case "purge", "p":
		err = cmdPurge(ctx, rest, stdout, stderr)
	case "verify", "v":
		err = cmdVerify(ctx, rest, stdout, stderr)
	case "repair", "R":
		err = cmdRepair(ctx, rest, stdout, stderr)
	case "version", "V":
		_, _ = fmt.Fprintf(stdout, "%s (%s)\n", g3fc.CreatingSystem, g3fc.SoftwareVersion)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "Error: unknown command %q\n\n", cmd)
		printHelp(stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return 0
		}
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

type commonAuthFlags struct {
	password         string
	promptPassword   bool
	allowInsecureKDF bool
}

// registerAuthFlags attaches password and KDF override flags to fs.
func registerAuthFlags(fs *pflag.FlagSet, a *commonAuthFlags) {
	fs.StringVarP(&a.password, "password", "p", "", "Archive password (or set G3FC_PASSWORD)")
	fs.BoolVar(&a.promptPassword, "prompt-password", false, "Prompt interactively for password without echo")
	fs.BoolVar(&a.allowInsecureKDF, "allow-insecure-kdf", false, "Allow Argon2id parameters below RFC minimums")
}

// resolvePassword loads the archive password from --password, interactive prompt, or G3FC_PASSWORD.
func (a *commonAuthFlags) resolvePassword(stderr io.Writer) ([]byte, error) {
	if a.password != "" {
		pw := []byte(a.password)
		a.password = ""
		return pw, nil
	}
	if a.promptPassword {
		_, _ = fmt.Fprint(stderr, "Password: ")
		pw, err := term.ReadPassword(int(os.Stdin.Fd()))
		_, _ = fmt.Fprintln(stderr)
		if err != nil {
			return nil, err
		}
		return pw, nil
	}
	if env := os.Getenv("G3FC_PASSWORD"); env != "" {
		return []byte(env), nil
	}
	return nil, nil
}

type commonOpenFlags struct {
	commonAuthFlags
	autoRepairMetadata bool
	maxFileSizeStr     string
	maxTotalSizeStr    string
	maxFileCount       int
	maxChunkCount      uint64
	maxIndexSizeStr    string
	maxRatio           float64
	maxKDFMemory       uint32
	maxKDFIterations   uint32
}

// registerOpenFlags attaches all OpenOptions and anti-zipbomb Limits flags to fs.
func registerOpenFlags(fs *pflag.FlagSet, o *commonOpenFlags) {
	registerAuthFlags(fs, &o.commonAuthFlags)
	fs.BoolVar(&o.autoRepairMetadata, "auto-repair-metadata", false, "Attempt Metadata FEC recovery automatically on open")
	fs.StringVar(&o.maxFileSizeStr, "max-file-size", "", "Anti-zipbomb single-file uncompressed limit (e.g. 1GiB)")
	fs.StringVar(&o.maxTotalSizeStr, "max-total-size", "", "Anti-zipbomb total extraction size limit (e.g. 4GiB)")
	fs.IntVar(&o.maxFileCount, "max-file-count", 0, "Anti-zipbomb maximum entry count in File Index (0 uses default)")
	fs.Uint64Var(&o.maxChunkCount, "max-chunk-count", 0, "Anti-zipbomb maximum total chunk count (0 uses default)")
	fs.StringVar(&o.maxIndexSizeStr, "max-index-size", "", "Anti-zipbomb decompressed File Index size limit (e.g. 64MiB)")
	fs.Float64Var(&o.maxRatio, "max-ratio", 0, "Anti-zipbomb maximum compression ratio (0 disables)")
	fs.Uint32Var(&o.maxKDFMemory, "max-kdf-memory", 0, "Anti-DoS Argon2id maximum memory KiB on open (0 uses default)")
	fs.Uint32Var(&o.maxKDFIterations, "max-kdf-iterations", 0, "Anti-DoS Argon2id maximum iterations on open (0 uses default)")
}

// toLimits parses human-readable limit strings into a g3fc.Limits struct.
func (o *commonOpenFlags) toLimits() (g3fc.Limits, error) {
	maxFile, err := parseSize(o.maxFileSizeStr)
	if err != nil {
		return g3fc.Limits{}, fmt.Errorf("invalid --max-file-size: %w", err)
	}
	maxTotal, err := parseSize(o.maxTotalSizeStr)
	if err != nil {
		return g3fc.Limits{}, fmt.Errorf("invalid --max-total-size: %w", err)
	}
	maxIndex, err := parseSize(o.maxIndexSizeStr)
	if err != nil {
		return g3fc.Limits{}, fmt.Errorf("invalid --max-index-size: %w", err)
	}
	if maxFile < 0 || maxTotal < 0 || maxIndex < 0 {
		return g3fc.Limits{}, fmt.Errorf("size limits cannot be negative")
	}
	return g3fc.Limits{
		MaxFileSize:         uint64(maxFile),
		MaxTotalExtractSize: uint64(maxTotal),
		MaxFileCount:        o.maxFileCount,
		MaxChunkCount:       o.maxChunkCount,
		MaxIndexSize:        uint64(maxIndex),
		MaxCompressionRatio: o.maxRatio,
		MaxKDFMemoryKiB:     o.maxKDFMemory,
		MaxKDFIterations:    o.maxKDFIterations,
	}, nil
}

// openArchive opens archivePath using parsed OpenOptions and returns the open Archive and Limits.
func (o *commonOpenFlags) openArchive(ctx context.Context, archivePath string, stderr io.Writer) (*g3fc.Archive, g3fc.Limits, error) {
	limits, err := o.toLimits()
	if err != nil {
		return nil, g3fc.Limits{}, err
	}
	pw, err := o.resolvePassword(stderr)
	if err != nil {
		return nil, g3fc.Limits{}, err
	}
	defer clear(pw)

	ar, err := g3fc.Open(ctx, archivePath, g3fc.OpenOptions{
		Password:           pw,
		AllowInsecureKDF:   o.allowInsecureKDF,
		AutoRepairMetadata: o.autoRepairMetadata,
		Limits:             limits,
	})
	if err != nil {
		return nil, g3fc.Limits{}, err
	}
	return ar, limits, nil
}

// newFlagSet builds a pflag.FlagSet configured to return errors instead of exiting directly.
func newFlagSet(name string, stderr io.Writer) *pflag.FlagSet {
	fs := pflag.NewFlagSet(name, pflag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// cmdCreate routes 'create' ('c') flags and input paths to g3fc.Create.
func cmdCreate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("create", stderr)
	var auth commonAuthFlags
	registerAuthFlags(fs, &auth)

	output := fs.StringP("output", "o", "", "Output .g3fc archive path (required)")
	encName := fs.String("encryption", "auto", "Encryption cipher: auto, none, aes, chacha")
	compName := fs.String("compression", "zstd", "Compression algorithm: none, zstd")
	compLevel := fs.IntP("compression-level", "c", 6, "Zstandard compression level (1-22)")
	chunkSizeStr := fs.String("chunk-size", "4MiB", "Plaintext chunk size (64KiB-64MiB)")
	kdfMem := fs.Uint32("kdf-memory", g3fc.RecommendedKDFMemoryKiB, "Argon2id memory cost in KiB")
	kdfIter := fs.Uint32("kdf-iterations", g3fc.RecommendedKDFIterations, "Argon2id time cost")
	kdfPar := fs.Uint32("kdf-parallelism", g3fc.RecommendedKDFParallelism, "Argon2id parallelism lanes")
	fecEnabled := fs.Bool("fec", false, "Enable Reed-Solomon GF(2^8) Cauchy FEC")
	fecSchemeName := fs.String("fec-scheme", "none", "Forward Error Correction scheme: none, rs-cauchy")
	fecData := fs.Uint8("fec-data", g3fc.DefaultFECDataShards, "Reed-Solomon data shards k (1-254)")
	fecParity := fs.Uint8("fec-parity", g3fc.DefaultFECParityShards, "Reed-Solomon parity shards m (1-254)")
	fecShardStr := fs.String("fec-shard-size", "64KiB", "Reed-Solomon shard length S")
	splitStr := fs.String("split", "", "Split data volume size (e.g. 100MB, 2GiB)")
	followSymlinks := fs.Bool("follow-symlinks", false, "Archive symlink targets instead of symlink entries")
	preserveBaseDir := fs.Bool("preserve-base-dir", true, "Preserve top-level directory name for directory inputs")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *output == "" || fs.NArg() == 0 {
		return fmt.Errorf("create requires --output and at least one input path")
	}

	pw, err := auth.resolvePassword(stderr)
	if err != nil {
		return err
	}
	defer clear(pw)

	chunkSize, err := parseSize(*chunkSizeStr)
	if err != nil {
		return fmt.Errorf("invalid --chunk-size: %w", err)
	}
	fecShardSize, err := parseSize(*fecShardStr)
	if err != nil {
		return fmt.Errorf("invalid --fec-shard-size: %w", err)
	}
	splitSize, err := parseSize(*splitStr)
	if err != nil {
		return fmt.Errorf("invalid --split: %w", err)
	}

	compAlgo, err := parseCompression(*compName)
	if err != nil {
		return err
	}
	encAlgo, err := parseEncryption(*encName, len(pw) > 0)
	if err != nil {
		return err
	}
	fecScheme, err := parseFECScheme(*fecSchemeName)
	if err != nil {
		return err
	}

	fecParamsChanged := fs.Changed("fec-data") || fs.Changed("fec-parity") || fs.Changed("fec-shard-size")
	if *fecEnabled || fecParamsChanged {
		if fs.Changed("fec-scheme") && fecScheme == g3fc.FECNone {
			return fmt.Errorf("--fec-scheme=none conflicts with --fec or FEC shard flags")
		}
		fecScheme = g3fc.FECRSCauchy
	}

	opts := g3fc.DefaultCreateOptions()
	opts.ChunkSize = uint32(chunkSize)
	opts.Compression = compAlgo
	opts.CompressionLevel = *compLevel
	opts.Encryption = encAlgo
	opts.Password = pw
	opts.ZeroPassword = true
	opts.KDFMemoryKiB = *kdfMem
	opts.KDFIterations = *kdfIter
	opts.KDFParallelism = *kdfPar
	opts.AllowInsecureKDF = auth.allowInsecureKDF
	opts.FECScheme = fecScheme
	if fecScheme == g3fc.FECRSCauchy {
		opts.FECDataShards = *fecData
		opts.FECParityShards = *fecParity
		opts.FECShardSize = uint32(fecShardSize)
	}
	opts.SplitSize = splitSize
	opts.FollowSymlinks = *followSymlinks
	opts.PreserveBaseDir = *preserveBaseDir

	summary, err := g3fc.Create(ctx, *output, fs.Args(), opts)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Created %s (edit v%d): %d files, %d dirs, %d symlinks, %d chunks (%d -> %d bytes)\n",
		summary.ArchivePath, summary.EditVersion, summary.FilesAdded, summary.DirsAdded,
		summary.SymlinksAdded, summary.ChunksWritten, summary.BytesOriginal, summary.BytesStored)
	return nil
}

// cmdAdd routes 'add' ('a') flags and paths to (*g3fc.Archive).Add.
func cmdAdd(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("add", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)
	compLevel := fs.IntP("compression-level", "c", 6, "Zstandard compression level (1-22)")
	followSymlinks := fs.Bool("follow-symlinks", false, "Archive symlink targets instead of symlink entries")
	preserveBaseDir := fs.Bool("preserve-base-dir", true, "Preserve top-level directory name for directory inputs")
	replace := fs.Bool("replace", false, "Mark existing active entries with matching paths as deleted before appending")
	prefix := fs.String("prefix", "", "Optional directory prefix inside the archive")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return fmt.Errorf("add requires <archive_path> and at least one <input_path>")
	}

	ar, _, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	summary, err := ar.Add(ctx, fs.Args()[1:], g3fc.AddOptions{
		CompressionLevel: *compLevel,
		FollowSymlinks:   *followSymlinks,
		PreserveBaseDir:  *preserveBaseDir,
		ReplaceExisting:  *replace,
		ArchivePrefix:    *prefix,
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Appended to %s (edit v%d): %d files, %d dirs, %d symlinks, %d chunks\n",
		summary.ArchivePath, summary.EditVersion, summary.FilesAdded, summary.DirsAdded, summary.SymlinksAdded, summary.ChunksWritten)
	return nil
}

// cmdExtract routes 'extract' ('x') flags to (*g3fc.Archive).ExtractAll or ExtractEntries.
func cmdExtract(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("extract", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)
	output := fs.StringP("output", "o", ".", "Destination directory")
	overwrite := fs.Bool("overwrite", false, "Overwrite existing files")
	preservePerm := fs.Bool("preserve-permissions", false, "Apply stored POSIX mode bits")
	preserveTime := fs.Bool("preserve-timestamps", false, "Apply stored modification timestamps")
	includeHidden := fs.Bool("include-hidden", false, "Include hidden entries")
	createSymlinks := fs.Bool("create-symlinks", false, "Recreate validated symbolic links")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("extract requires <archive_path> [paths_in_archive...]")
	}

	ar, limits, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	extOpts := g3fc.ExtractOptions{
		Overwrite:           *overwrite,
		PreservePermissions: *preservePerm,
		PreserveTimestamps:  *preserveTime,
		IncludeHidden:       *includeHidden,
		CreateSymlinks:      *createSymlinks,
		Limits:              limits,
	}

	var report *g3fc.ExtractReport
	if fs.NArg() > 1 {
		report, err = ar.ExtractEntries(ctx, *output, fs.Args()[1:], extOpts)
	} else {
		report, err = ar.ExtractAll(ctx, *output, extOpts)
	}
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Extracted %d files, %d dirs, %d symlinks (%d bytes) to %s\n",
		report.FilesExtracted, report.DirsCreated, report.SymlinksCreated, report.BytesUncompressed, *output)
	return nil
}

// cmdGet routes 'get' ('g') flags to (*g3fc.Archive).ReadFile, writing bytes to -o or stdout.
func cmdGet(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("get", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)
	output := fs.StringP("output", "o", "", "Write file bytes to path instead of stdout")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return fmt.Errorf("get requires <archive_path> <path_in_archive>")
	}

	ar, limits, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	data, err := ar.ReadFile(ctx, fs.Arg(1), limits)
	if err != nil {
		return err
	}
	if *output != "" {
		return os.WriteFile(*output, data, 0o644)
	}
	_, err = stdout.Write(data)
	return err
}

// cmdList routes 'list' ('l') flags to (*g3fc.Archive).List.
func cmdList(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("list", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)
	details := fs.Bool("details", false, "Show permissions, status, timestamp, and BLAKE3 hash")
	showHidden := fs.Bool("show-hidden", false, "Include hidden entries")
	showDeleted := fs.Bool("show-deleted", false, "Include deleted entries")
	unit := fs.String("unit", "KB", "Display size unit: B, KB, MB, GB, TB")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("list requires <archive_path>")
	}

	ar, _, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	entries, err := ar.List(g3fc.FindOptions{
		IncludeHidden:  *showHidden,
		IncludeDeleted: *showDeleted,
	})
	if err != nil {
		return err
	}
	printEntries(stdout, entries, *unit, *details)
	return nil
}

// cmdFind routes 'find' ('f') flags to (*g3fc.Archive).Find.
func cmdFind(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("find", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)
	useRegex := fs.Bool("regex", false, "Treat pattern as a regular expression")
	ignoreCase := fs.BoolP("ignore-case", "i", false, "Case-insensitive matching")
	details := fs.Bool("details", false, "Show detailed entry metadata")
	showHidden := fs.Bool("show-hidden", false, "Include hidden entries")
	showDeleted := fs.Bool("show-deleted", false, "Include deleted entries")
	unit := fs.String("unit", "KB", "Display size unit: B, KB, MB, GB, TB")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return fmt.Errorf("find requires <archive_path> <pattern>")
	}

	ar, _, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	entries, err := ar.Find(g3fc.FindOptions{
		Pattern:         fs.Arg(1),
		Regex:           *useRegex,
		CaseInsensitive: *ignoreCase,
		IncludeHidden:   *showHidden,
		IncludeDeleted:  *showDeleted,
	})
	if err != nil {
		return err
	}
	printEntries(stdout, entries, *unit, *details)
	return nil
}

// cmdInfo routes 'info' ('i') flags to (*g3fc.Archive).Info or WriteInfoJSON.
func cmdInfo(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("info", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)
	output := fs.StringP("output", "o", "", "Write metadata JSON to file")
	jsonOut := fs.Bool("json", false, "Print metadata as JSON to stdout")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("info requires <archive_path>")
	}

	ar, _, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := ar.WriteInfoJSON(f); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "Wrote archive info JSON to %s\n", *output)
		return nil
	}
	if *jsonOut {
		return ar.WriteInfoJSON(stdout)
	}

	info, err := ar.Info()
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Container UUID:   %s\n", info.ContainerUUID)
	_, _ = fmt.Fprintf(stdout, "Format Version:   %s (edit v%d)\n", info.FormatVersion, info.EditVersion)
	_, _ = fmt.Fprintf(stdout, "Created By:       %s (%s)\n", info.CreatingSystem, info.SoftwareVersion)
	_, _ = fmt.Fprintf(stdout, "Chunk Size:       %d bytes\n", info.ChunkSize)
	_, _ = fmt.Fprintf(stdout, "Compression:      %s\n", info.Compression)
	_, _ = fmt.Fprintf(stdout, "Encryption / KDF: %s / %s\n", info.Encryption, info.KDF)
	_, _ = fmt.Fprintf(stdout, "FEC Scheme:       %s (k=%d, m=%d)\n", info.FECScheme, info.FECDataShards, info.FECParityShards)
	_, _ = fmt.Fprintf(stdout, "Split Archive:    %v\n", info.SplitArchive)
	_, _ = fmt.Fprintf(stdout, "Entries:          %d total (%d active, %d deleted), %d bytes uncompressed\n",
		info.EntryCount, info.ActiveEntryCount, info.DeletedEntryCount, info.TotalUncompressedSize)
	return nil
}

// cmdDelete routes 'delete' ('d') flags and paths to (*g3fc.Archive).Delete.
func cmdDelete(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("delete", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return fmt.Errorf("delete requires <archive_path> and at least one <path_in_archive>")
	}

	ar, _, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	n, err := ar.Delete(ctx, fs.Args()[1:])
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Deleted %d entries (edit v%d)\n", n, ar.Header().EditVersion)
	return nil
}

// cmdRestore routes 'restore' ('r') flags and paths to (*g3fc.Archive).Restore.
func cmdRestore(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("restore", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)
	restoreAll := fs.Bool("all", false, "Restore all deleted entries")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 || (!*restoreAll && fs.NArg() < 2) {
		return fmt.Errorf("restore requires <archive_path> and either --all or paths to restore")
	}

	ar, _, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	n, err := ar.Restore(ctx, fs.Args()[1:], *restoreAll)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Restored %d entries (edit v%d)\n", n, ar.Header().EditVersion)
	return nil
}

// cmdStatus routes 'status' ('s') flags and paths to (*g3fc.Archive).SetStatus.
func cmdStatus(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("status", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)
	targetStatus := fs.String("set", "", "Target entry status: normal, hidden, deleted (required)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *targetStatus == "" || fs.NArg() < 2 {
		return fmt.Errorf("status requires --set <normal|hidden|deleted>, <archive_path>, and at least one <path_in_archive>")
	}

	status, err := parseEntryStatus(*targetStatus)
	if err != nil {
		return err
	}

	ar, _, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	n, err := ar.SetStatus(ctx, fs.Args()[1:], status)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Updated %d entries to %s (edit v%d)\n", n, status.String(), ar.Header().EditVersion)
	return nil
}

// cmdPurge routes 'purge' ('p') flags and optional paths to (*g3fc.Archive).Purge.
func cmdPurge(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("purge", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)
	compLevel := fs.IntP("compression-level", "c", 6, "Zstandard compression level for compacted index (1-22)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("purge requires <archive_path>")
	}

	ar, _, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	rep, err := ar.Purge(ctx, g3fc.PurgeOptions{
		Paths:            fs.Args()[1:],
		CompressionLevel: *compLevel,
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Purged %d entries (%d kept), size %d -> %d bytes (edit v%d)\n",
		rep.EntriesRemoved, rep.EntriesKept, rep.OldSize, rep.NewSize, rep.EditVersion)
	return nil
}

// cmdVerify routes 'verify' ('v') flags to (*g3fc.Archive).Verify.
func cmdVerify(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("verify", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("verify requires <archive_path>")
	}

	ar, _, err := openFlags.openArchive(ctx, fs.Arg(0), stderr)
	if err != nil {
		return err
	}
	defer ar.Close()

	rep, err := ar.Verify(ctx)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Verified %d files (%d chunks): valid=%v\n", rep.FilesChecked, rep.ChunksChecked, rep.Valid())
	for _, e := range rep.Errors {
		_, _ = fmt.Fprintf(stderr, "  - %s\n", e)
	}
	if !rep.Valid() {
		return fmt.Errorf("archive verification failed")
	}
	return nil
}

// cmdRepair routes 'repair' ('R') flags to g3fc.RepairArchive.
func cmdRepair(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("repair", stderr)
	var openFlags commonOpenFlags
	registerOpenFlags(fs, &openFlags)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("repair requires <archive_path>")
	}

	limits, err := openFlags.toLimits()
	if err != nil {
		return err
	}
	pw, err := openFlags.resolvePassword(stderr)
	if err != nil {
		return err
	}
	defer clear(pw)

	rep, err := g3fc.RepairArchive(ctx, fs.Arg(0), g3fc.OpenOptions{
		Password:           pw,
		AllowInsecureKDF:   openFlags.allowInsecureKDF,
		AutoRepairMetadata: true,
		Limits:             limits,
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Repair complete (edit v%d): header=%v index=%v data_shards=%d volumes_rebuilt=%d\n",
		rep.EditVersion, rep.HeaderRepaired, rep.IndexRepaired, rep.DataShardsRepaired, rep.VolumesReconstructed)
	return nil
}

// printEntries formats archive entries for terminal display.
func printEntries(w io.Writer, entries []g3fc.FileEntry, unit string, details bool) {
	for _, e := range entries {
		sizeStr := formatSize(e.UncompressedSize, unit)
		if !details {
			_, _ = fmt.Fprintf(w, "[%-9s] %10s  %s\n", e.Type, sizeStr, e.Path)
			continue
		}
		_, _ = fmt.Fprintf(w, "[%-9s] %-7s %04o %10s  %s  %s\n",
			e.Type, e.Status.String(), e.Permissions, sizeStr, e.Path, fmt.Sprintf("%x", e.BLAKE3Hash[:8]))
	}
}

// formatSize converts a byte count into the requested display unit.
func formatSize(bytes uint64, unit string) string {
	switch strings.ToUpper(unit) {
	case "B":
		return fmt.Sprintf("%d B", bytes)
	case "MB":
		return fmt.Sprintf("%.2f MB", float64(bytes)/(1024*1024))
	case "GB":
		return fmt.Sprintf("%.2f GB", float64(bytes)/(1024*1024*1024))
	case "TB":
		return fmt.Sprintf("%.2f TB", float64(bytes)/(1024*1024*1024*1024))
	default:
		return fmt.Sprintf("%.2f KB", float64(bytes)/1024)
	}
}

// parseSize parses human-readable byte sizes such as 64KiB, 100MB, or 2GiB.
func parseSize(raw string) (int64, error) {
	s := strings.TrimSpace(strings.ToUpper(raw))
	if s == "" {
		return 0, nil
	}
	type suffix struct {
		suf  string
		mult int64
	}
	suffixes := []suffix{
		{"TIB", 1024 * 1024 * 1024 * 1024},
		{"TB", 1000 * 1000 * 1000 * 1000},
		{"GIB", 1024 * 1024 * 1024},
		{"GB", 1000 * 1000 * 1000},
		{"MIB", 1024 * 1024},
		{"MB", 1000 * 1000},
		{"KIB", 1024},
		{"KB", 1000},
		{"B", 1},
	}
	for _, x := range suffixes {
		if before, ok := strings.CutSuffix(s, x.suf); ok {
			num := strings.TrimSpace(before)
			v, err := strconv.ParseInt(num, 10, 64)
			if err != nil {
				return 0, err
			}
			return v * x.mult, nil
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

// parseCompression parses a compression algorithm name into g3fc.CompressionAlgorithm.
func parseCompression(name string) (g3fc.CompressionAlgorithm, error) {
	switch strings.ToLower(name) {
	case "none", "0":
		return g3fc.CompressionNone, nil
	case "zstd", "1", "":
		return g3fc.CompressionZstd, nil
	default:
		return 0, fmt.Errorf("unknown compression %q (expected none or zstd)", name)
	}
}

// parseEncryption parses an encryption cipher name into g3fc.EncryptionAlgorithm.
func parseEncryption(name string, hasPassword bool) (g3fc.EncryptionAlgorithm, error) {
	switch strings.ToLower(name) {
	case "auto", "":
		if hasPassword {
			return g3fc.EncryptionAES256GCM, nil
		}
		return g3fc.EncryptionNone, nil
	case "none", "0":
		return g3fc.EncryptionNone, nil
	case "aes", "aes-256-gcm", "1":
		return g3fc.EncryptionAES256GCM, nil
	case "chacha", "chacha20", "chacha20-poly1305", "2":
		return g3fc.EncryptionChaCha20Poly1305, nil
	default:
		return 0, fmt.Errorf("unknown encryption %q (expected auto, none, aes, or chacha)", name)
	}
}

// parseFECScheme parses a Forward Error Correction scheme name into g3fc.FECScheme.
func parseFECScheme(name string) (g3fc.FECScheme, error) {
	switch strings.ToLower(name) {
	case "none", "0", "":
		return g3fc.FECNone, nil
	case "rs-cauchy", "cauchy", "rs", "1":
		return g3fc.FECRSCauchy, nil
	default:
		return 0, fmt.Errorf("unknown fec-scheme %q (expected none or rs-cauchy)", name)
	}
}

// parseEntryStatus parses a lifecycle status name into g3fc.EntryStatus.
func parseEntryStatus(name string) (g3fc.EntryStatus, error) {
	switch strings.ToLower(name) {
	case "normal", "0":
		return g3fc.StatusNormal, nil
	case "hidden", "1":
		return g3fc.StatusHidden, nil
	case "deleted", "2":
		return g3fc.StatusDeleted, nil
	default:
		return 0, fmt.Errorf("unknown status %q (expected normal, hidden, or deleted)", name)
	}
}

// printHelp prints the top-level CLI command summary to w.
func printHelp(w io.Writer) {
	_, _ = fmt.Fprintf(w, "%s (%s)\n", g3fc.CreatingSystem, g3fc.SoftwareVersion)
	_, _ = fmt.Fprintln(w, "Usage: g3fc <command> [flags] <arguments...>")
	_, _ = fmt.Fprintln(w, "\nCommands (long, short):")
	_, _ = fmt.Fprintln(w, "  create,  c   Create a new G3FC v2.0 archive from files or folders")
	_, _ = fmt.Fprintln(w, "  add,     a   Fast-append files or folders to an existing archive")
	_, _ = fmt.Fprintln(w, "  extract, x   Extract all or selected entries from an archive")
	_, _ = fmt.Fprintln(w, "  get,     g   Read a single file from an archive to stdout or -o")
	_, _ = fmt.Fprintln(w, "  list,    l   List entries in an archive")
	_, _ = fmt.Fprintln(w, "  find,    f   Search entries by substring or regular expression")
	_, _ = fmt.Fprintln(w, "  info,    i   Display or export archive metadata as JSON")
	_, _ = fmt.Fprintln(w, "  delete,  d   Mark entries as deleted (status=2)")
	_, _ = fmt.Fprintln(w, "  restore, r   Restore deleted entries (status=0)")
	_, _ = fmt.Fprintln(w, "  status,  s   Set entry status (normal, hidden, or deleted)")
	_, _ = fmt.Fprintln(w, "  purge,   p   Physically remove deleted entries and reclaim space")
	_, _ = fmt.Fprintln(w, "  verify,  v   Verify header, footer, index, chunks, BLAKE3, and FEC")
	_, _ = fmt.Fprintln(w, "  repair,  R   Recover corrupted metadata, chunks, or split volumes via FEC")
	_, _ = fmt.Fprintln(w, "  version, V   Print archiver version")
	_, _ = fmt.Fprintln(w, "  help,    h   Show help or 'g3fc help <command>' for command flags")
}
