package g3fc

import (
	"bytes"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// zstdLevelToOption maps an integer level (1..22) onto klauspost/zstd EncoderLevel.
func zstdLevelToOption(level int) zstd.EncoderLevel {
	switch {
	case level <= 1:
		return zstd.SpeedFastest
	case level <= 4:
		return zstd.SpeedDefault
	case level <= 9:
		return zstd.SpeedBetterCompression
	default:
		return zstd.SpeedBestCompression
	}
}

// compressZstd compresses src using Zstandard at the specified level (1..22).
func compressZstd(src []byte, level int) ([]byte, error) {
	if level <= 0 {
		level = 6
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstdLevelToOption(level)), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	return enc.EncodeAll(src, make([]byte, 0, len(src)/2+64)), nil
}

// decompressZstdBounded decompresses src while strictly enforcing maxBytes to defeat zipbombs.
// When exactMatch is true, the output length MUST equal maxBytes.
func decompressZstdBounded(src []byte, maxBytes uint64, maxDecoderMem uint64, exactMatch bool) ([]byte, error) {
	if maxDecoderMem == 0 {
		maxDecoderMem = 128 << 20
	}
	dec, err := zstd.NewReader(
		bytes.NewReader(src),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxMemory(maxDecoderMem),
	)
	if err != nil {
		return nil, err
	}
	defer dec.Close()

	limited := io.LimitReader(dec, int64(maxBytes)+1)
	out, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if uint64(len(out)) > maxBytes {
		return nil, fmt.Errorf("%w: zstd output exceeds %d bytes", ErrZipBomb, maxBytes)
	}
	if exactMatch && uint64(len(out)) != maxBytes {
		return nil, fmt.Errorf("%w: zstd output length %d != declared %d", ErrZipBomb, len(out), maxBytes)
	}
	return out, nil
}

// checkCompressionRatio enforces Limits.MaxCompressionRatio when configured (> 0).
func checkCompressionRatio(uncompressed, compressed uint64, maxRatio float64) error {
	if maxRatio <= 0 || uncompressed == 0 {
		return nil
	}
	if compressed == 0 {
		return fmt.Errorf("%w: zero compressed size for %d uncompressed bytes", ErrZipBomb, uncompressed)
	}
	ratio := float64(uncompressed) / float64(compressed)
	if ratio > maxRatio {
		return fmt.Errorf("%w: compression ratio %.2fx exceeds limit %.2fx", ErrZipBomb, ratio, maxRatio)
	}
	return nil
}
