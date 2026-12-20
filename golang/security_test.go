package g3fc_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	g3fc "github.com/guimaraeslucas/g3fc/golang/v2"
	"github.com/zeebo/blake3"
)

func TestSecurityHeaderAndChunkTamperDetection(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	f1 := filepath.Join(tmp, "a.txt")
	f2 := filepath.Join(tmp, "b.txt")
	_ = os.WriteFile(f1, bytes.Repeat([]byte("A"), 70*1024), 0o644)
	_ = os.WriteFile(f2, bytes.Repeat([]byte("B"), 70*1024), 0o644)

	arcPath := filepath.Join(tmp, "tamper.g3fc")
	opts := testCreateOpts("strong-pw", g3fc.EncryptionAES256GCM)
	opts.ChunkSize = g3fc.MinChunkSize
	if _, err := g3fc.Create(ctx, arcPath, []string{f1, f2}, opts); err != nil {
		t.Fatal(err)
	}

	// Wrong password must fail with ErrDecryptionFailed.
	if _, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte("wrong")}); !errors.Is(err, g3fc.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed, got %v", err)
	}

	// Tamper header timestamp AND recompute header_hash — File Index AAD must still reject it!
	raw, err := os.ReadFile(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	tamperedHdr := append([]byte(nil), raw...)
	tamperedHdr[24] ^= 0x01
	sum := blake3.Sum256(tamperedHdr[:g3fc.MainHeaderHashOffset])
	copy(tamperedHdr[180:212], sum[:])
	hdrTamperPath := filepath.Join(tmp, "hdr_tamper.g3fc")
	_ = os.WriteFile(hdrTamperPath, tamperedHdr, 0o644)
	if _, err := g3fc.Open(ctx, hdrTamperPath, g3fc.OpenOptions{Password: []byte("strong-pw")}); !errors.Is(err, g3fc.ErrDecryptionFailed) {
		t.Fatalf("expected Index AAD failure on modified header, got %v", err)
	}

	// Tamper uncompressed_len inside chunk header: Data Chunk AAD must fail!
	ar, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte("strong-pw")})
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := ar.List(g3fc.FindOptions{})
	firstChunkOff := entries[0].Chunks[0].Offset
	_ = ar.Close()

	tamperedChunk := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(tamperedChunk[firstChunkOff+4:firstChunkOff+8], 1234)
	chunkTamperPath := filepath.Join(tmp, "chunk_tamper.g3fc")
	_ = os.WriteFile(chunkTamperPath, tamperedChunk, 0o644)

	arT, err := g3fc.Open(ctx, chunkTamperPath, g3fc.OpenOptions{Password: []byte("strong-pw")})
	if err != nil {
		t.Fatal(err)
	}
	defer arT.Close()
	if _, err := arT.ReadFile(ctx, "a.txt", g3fc.Limits{}); !errors.Is(err, g3fc.ErrDecryptionFailed) {
		t.Fatalf("expected chunk AAD failure on altered uncompressed_len, got %v", err)
	}
}

func TestSecurityKDFMinimumAndDoSProtection(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	src := filepath.Join(tmp, "kdf.txt")
	_ = os.WriteFile(src, []byte("kdf test"), 0o644)
	arcPath := filepath.Join(tmp, "weak_kdf.g3fc")

	opts := g3fc.DefaultCreateOptions()
	opts.Password = []byte("pw")
	opts.Encryption = g3fc.EncryptionAES256GCM
	opts.KDFMemoryKiB = 1024 // Below RFC 65536 KiB minimum.
	opts.KDFIterations = 1
	opts.KDFParallelism = 1

	if _, err := g3fc.Create(ctx, arcPath, []string{src}, opts); !errors.Is(err, g3fc.ErrInsecureKDF) {
		t.Fatalf("expected ErrInsecureKDF without override, got %v", err)
	}

	opts.AllowInsecureKDF = true
	if _, err := g3fc.Create(ctx, arcPath, []string{src}, opts); err != nil {
		t.Fatalf("Create with AllowInsecureKDF failed: %v", err)
	}

	if _, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte("pw")}); !errors.Is(err, g3fc.ErrInsecureKDF) {
		t.Fatalf("expected Open to reject weak KDF, got %v", err)
	}
	ar, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{
		Password:         []byte("pw"),
		AllowInsecureKDF: true,
	})
	if err != nil {
		t.Fatalf("Open with AllowInsecureKDF failed: %v", err)
	}
	_ = ar.Close()

	// Reject excessive KDF memory limit (DoS defense).
	if _, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{
		Password:         []byte("pw"),
		AllowInsecureKDF: true,
		Limits:           g3fc.Limits{MaxKDFMemoryKiB: 512},
	}); !errors.Is(err, g3fc.ErrExcessiveKDF) {
		t.Fatalf("expected ErrExcessiveKDF, got %v", err)
	}
}

func TestSecurityZipBombMitigations(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Highly compressible 512 KiB file of zeros to test ratio & extraction limits.
	bombSrc := filepath.Join(tmp, "zeros.bin")
	if err := os.WriteFile(bombSrc, make([]byte, 512*1024), 0o644); err != nil {
		t.Fatal(err)
	}

	arcPath := filepath.Join(tmp, "bomb.g3fc")
	opts := testCreateOpts("", g3fc.EncryptionNone)
	opts.ChunkSize = g3fc.MinChunkSize
	if _, err := g3fc.Create(ctx, arcPath, []string{bombSrc}, opts); err != nil {
		t.Fatal(err)
	}

	// 1. MaxCompressionRatio rejects extreme compression ratio.
	ar, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ar.ReadFile(ctx, "zeros.bin", g3fc.Limits{MaxCompressionRatio: 50}); !errors.Is(err, g3fc.ErrZipBomb) {
		t.Fatalf("expected ErrZipBomb for compression ratio > 50, got %v", err)
	}

	// 2. MaxFileSize and MaxTotalExtractSize reject oversized extraction.
	if _, err := ar.ExtractAll(ctx, filepath.Join(tmp, "out1"), g3fc.ExtractOptions{
		Limits: g3fc.Limits{MaxFileSize: 100 * 1024},
	}); !errors.Is(err, g3fc.ErrZipBomb) {
		t.Fatalf("expected ErrZipBomb for MaxFileSize, got %v", err)
	}
	if _, err := ar.ExtractAll(ctx, filepath.Join(tmp, "out2"), g3fc.ExtractOptions{
		Limits: g3fc.Limits{MaxTotalExtractSize: 100 * 1024},
	}); !errors.Is(err, g3fc.ErrZipBomb) {
		t.Fatalf("expected ErrZipBomb for MaxTotalExtractSize, got %v", err)
	}

	entries, _ := ar.List(g3fc.FindOptions{})
	firstChunkOff := entries[0].Chunks[0].Offset
	_ = ar.Close()

	// 3. Forged chunk uncompressed_len > chunk_size must be rejected before decompression.
	raw, _ := os.ReadFile(arcPath)
	forgedLen := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(forgedLen[firstChunkOff+4:firstChunkOff+8], g3fc.MaxChunkSize+1)
	forgedLenPath := filepath.Join(tmp, "forged_len.g3fc")
	_ = os.WriteFile(forgedLenPath, forgedLen, 0o644)

	arLen, err := g3fc.Open(ctx, forgedLenPath, g3fc.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := arLen.ReadFile(ctx, "zeros.bin", g3fc.Limits{}); !errors.Is(err, g3fc.ErrZipBomb) {
		t.Fatalf("expected ErrZipBomb when chunk uncompressed_len > chunk_size, got %v", err)
	}
	_ = arLen.Close()

	// 4. Crafted Zstd stream whose actual output exceeds declared chunk uncompressed_len.
	// Lowering uncompressed_len in an unencrypted chunk simulates a compressed payload expanding
	// past its declared uncompressed_len.
	forgedExpand := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(forgedExpand[firstChunkOff+4:firstChunkOff+8], 16)
	forgedExpandPath := filepath.Join(tmp, "forged_expand.g3fc")
	_ = os.WriteFile(forgedExpandPath, forgedExpand, 0o644)

	arExp, err := g3fc.Open(ctx, forgedExpandPath, g3fc.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := arExp.ReadFile(ctx, "zeros.bin", g3fc.Limits{}); !errors.Is(err, g3fc.ErrZipBomb) {
		t.Fatalf("expected ErrZipBomb when Zstd stream exceeds declared uncompressed_len, got %v", err)
	}
	_ = arExp.Close()

	// 5. Out-of-bounds MainHeader chunk_size (> 64 MiB) must be rejected immediately on Open.
	forgedHdr := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(forgedHdr[108:112], g3fc.MaxChunkSize+1)
	sum := blake3.Sum256(forgedHdr[:g3fc.MainHeaderHashOffset])
	copy(forgedHdr[180:212], sum[:])
	forgedHdrPath := filepath.Join(tmp, "forged_hdr.g3fc")
	_ = os.WriteFile(forgedHdrPath, forgedHdr, 0o644)
	if _, err := g3fc.Open(ctx, forgedHdrPath, g3fc.OpenOptions{}); !errors.Is(err, g3fc.ErrInvalidChunkSize) {
		t.Fatalf("expected ErrInvalidChunkSize, got %v", err)
	}
}

func TestSecurityPathTraversalAndSymlinks(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Test symlink creation and escape rejection.
	srcDir := filepath.Join(tmp, "symtest")
	_ = os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755)
	_ = os.WriteFile(filepath.Join(srcDir, "sub", "target.txt"), []byte("inside"), 0o644)

	// Escaping symlink (../../outside escapes symtest/ and the extraction root).
	escapeLink := filepath.Join(srcDir, "escape")
	if err := os.Symlink("../../outside", escapeLink); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("skipping OS symlink test on Windows without symlink privilege: %v", err)
		}
		t.Fatal(err)
	}

	arcPath := filepath.Join(tmp, "escape.g3fc")
	if _, err := g3fc.Create(ctx, arcPath, []string{srcDir}, testCreateOpts("", g3fc.EncryptionNone)); !errors.Is(err, g3fc.ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal for escaping symlink, got %v", err)
	}

	// Safe relative symlink inside the archive tree.
	_ = os.Remove(escapeLink)
	safeLink := filepath.Join(srcDir, "link.txt")
	if err := os.Symlink("sub/target.txt", safeLink); err != nil {
		t.Fatal(err)
	}
	safeArc := filepath.Join(tmp, "safe_sym.g3fc")
	if _, err := g3fc.Create(ctx, safeArc, []string{srcDir}, testCreateOpts("", g3fc.EncryptionNone)); err != nil {
		t.Fatalf("Create with safe symlink failed: %v", err)
	}
	ar, err := g3fc.Open(ctx, safeArc, g3fc.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

	outDir := filepath.Join(tmp, "sym_out")
	rep, err := ar.ExtractAll(ctx, outDir, g3fc.ExtractOptions{CreateSymlinks: true})
	if err != nil {
		t.Fatalf("ExtractAll with safe symlink failed: %v", err)
	}
	if rep.SymlinksCreated != 1 {
		t.Fatalf("expected 1 symlink created, got %d", rep.SymlinksCreated)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "symtest", "link.txt"))
	if err != nil || strings.TrimSpace(string(got)) != "inside" {
		t.Fatalf("reading through extracted symlink failed: %q err=%v", got, err)
	}
}
