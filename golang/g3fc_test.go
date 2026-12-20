package g3fc_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	g3fc "github.com/guimaraeslucas/g3fc/golang/v2"
)

func testCreateOpts(pw string, enc g3fc.EncryptionAlgorithm) g3fc.CreateOptions {
	opts := g3fc.DefaultCreateOptions()
	opts.KDFMemoryKiB = g3fc.MinKDFMemoryKiB
	opts.KDFIterations = g3fc.MinKDFIterations
	opts.KDFParallelism = 1
	opts.Encryption = enc
	if pw != "" {
		opts.Password = []byte(pw)
	}
	return opts
}

func TestBinaryFormatOffsetsAndMagic(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	src := filepath.Join(tmp, "hello.txt")
	if err := os.WriteFile(src, []byte("G3FC v2 binary format test"), 0o644); err != nil {
		t.Fatal(err)
	}

	arcPath := filepath.Join(tmp, "out.g3fc")
	if _, err := g3fc.Create(ctx, arcPath, []string{src}, testCreateOpts("pw", g3fc.EncryptionAES256GCM)); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < g3fc.MainHeaderSize+g3fc.FooterSize {
		t.Fatalf("archive too small: %d", len(raw))
	}
	if string(raw[0:4]) != "G3FC" {
		t.Fatalf("unexpected header magic: %q", raw[0:4])
	}
	if string(raw[len(raw)-4:]) != "G3CE" {
		t.Fatalf("unexpected footer magic: %q", raw[len(raw)-4:])
	}

	hdr, err := g3fc.ParseMainHeader(raw[:g3fc.MainHeaderSize])
	if err != nil {
		t.Fatalf("ParseMainHeader: %v", err)
	}
	if hdr.FormatVersionMajor != 2 || hdr.FormatVersionMinor != 0 {
		t.Fatalf("unexpected version %d.%d", hdr.FormatVersionMajor, hdr.FormatVersionMinor)
	}
	if hdr.EditVersion != 1 {
		t.Fatalf("expected edit_version 1, got %d", hdr.EditVersion)
	}
	ftr, err := g3fc.ParseFooter(raw[len(raw)-g3fc.FooterSize:])
	if err != nil {
		t.Fatalf("ParseFooter: %v", err)
	}
	if ftr.EditVersion != hdr.EditVersion {
		t.Fatalf("footer edit_version %d != header %d", ftr.EditVersion, hdr.EditVersion)
	}
}

func TestSingleFileAndDirectoryRoundTrip(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	singleFile := filepath.Join(tmp, "single.bin")
	singleData := make([]byte, 150*1024)
	if _, err := rand.Read(singleData); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singleFile, singleData, 0o644); err != nil {
		t.Fatal(err)
	}

	folder := filepath.Join(tmp, "project")
	emptyDir := filepath.Join(folder, "empty_sub")
	nestedDir := filepath.Join(folder, "nested", "deep")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(folder, "zero.txt")
	if err := os.WriteFile(emptyFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	nestedFile := filepath.Join(nestedDir, "notes.txt")
	nestedContent := []byte(strings.Repeat("G3PIX G3FC Archiver 2.0!\n", 500))
	if err := os.WriteFile(nestedFile, nestedContent, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		comp g3fc.CompressionAlgorithm
		enc  g3fc.EncryptionAlgorithm
		pw   string
	}{
		{"plain", g3fc.CompressionNone, g3fc.EncryptionNone, ""},
		{"zstd_plain", g3fc.CompressionZstd, g3fc.EncryptionNone, ""},
		{"zstd_aes", g3fc.CompressionZstd, g3fc.EncryptionAES256GCM, "secret-aes-pass"},
		{"zstd_chacha", g3fc.CompressionZstd, g3fc.EncryptionChaCha20Poly1305, "secret-chacha-pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arcPath := filepath.Join(tmp, tc.name+".g3fc")
			opts := testCreateOpts(tc.pw, tc.enc)
			opts.Compression = tc.comp
			opts.ChunkSize = g3fc.MinChunkSize // 64 KiB so single.bin spans 3 chunks.

			sum, err := g3fc.Create(ctx, arcPath, []string{singleFile, folder}, opts)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if sum.FilesAdded != 3 || sum.DirsAdded != 4 {
				t.Fatalf("unexpected summary counts: %+v", sum)
			}

			ar, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte(tc.pw)})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer ar.Close()

			// Verify Entries() iterator and ReadFile().
			var count int
			for range ar.Entries() {
				count++
			}
			if count != 7 {
				t.Fatalf("expected 7 entries, got %d", count)
			}

			gotSingle, err := ar.ReadFile(ctx, "single.bin", g3fc.Limits{})
			if err != nil || !bytes.Equal(gotSingle, singleData) {
				t.Fatalf("ReadFile single.bin mismatch: err=%v", err)
			}
			gotZero, err := ar.ReadFile(ctx, "project/zero.txt", g3fc.Limits{})
			if err != nil || len(gotZero) != 0 {
				t.Fatalf("ReadFile zero.txt mismatch: len=%d err=%v", len(gotZero), err)
			}

			outDir := filepath.Join(tmp, "out_"+tc.name)
			rep, err := ar.ExtractAll(ctx, outDir, g3fc.ExtractOptions{
				PreserveTimestamps: true,
			})
			if err != nil {
				t.Fatalf("ExtractAll: %v", err)
			}
			if rep.FilesExtracted != 3 {
				t.Fatalf("expected 3 extracted files, got %d", rep.FilesExtracted)
			}

			gotNested, err := os.ReadFile(filepath.Join(outDir, "project", "nested", "deep", "notes.txt"))
			if err != nil || !bytes.Equal(gotNested, nestedContent) {
				t.Fatalf("extracted nested notes.txt mismatch: err=%v", err)
			}
			if st, err := os.Stat(filepath.Join(outDir, "project", "empty_sub")); err != nil || !st.IsDir() {
				t.Fatalf("empty_sub dir missing: err=%v", err)
			}

			vr, err := ar.Verify(ctx)
			if err != nil || !vr.Valid() {
				t.Fatalf("Verify failed: valid=%v errs=%v err=%v", vr.Valid(), vr.Errors, err)
			}
		})
	}
}

func TestFastAppendFindDeleteRestorePurge(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	f1 := filepath.Join(tmp, "alpha.txt")
	f2 := filepath.Join(tmp, "beta.log")
	f3 := filepath.Join(tmp, "gamma.txt")
	if err := os.WriteFile(f1, bytes.Repeat([]byte("ALPHA-"), 2000), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, bytes.Repeat([]byte("BETA-"), 5000), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f3, []byte("GAMMA-APPENDED"), 0o644); err != nil {
		t.Fatal(err)
	}

	arcPath := filepath.Join(tmp, "lifecycle.g3fc")
	if _, err := g3fc.Create(ctx, arcPath, []string{f1, f2}, testCreateOpts("pw123", g3fc.EncryptionChaCha20Poly1305)); err != nil {
		t.Fatal(err)
	}

	ar, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte("pw123")})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

	// Record initial data region bytes (MainHeaderSize .. FileIndexOffset) to assert fast append
	// does NOT move or rewrite existing data chunks.
	origIndexOff := ar.Footer().FileIndexOffset
	origArchiveBytes, err := os.ReadFile(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	origDataSlice := append([]byte(nil), origArchiveBytes[g3fc.MainHeaderSize:origIndexOff]...)

	if _, err := ar.Add(ctx, []string{f3}, g3fc.AddOptions{ArchivePrefix: "added"}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if ar.Header().EditVersion != 2 {
		t.Fatalf("expected edit_version 2 after Add, got %d", ar.Header().EditVersion)
	}

	afterAddBytes, err := os.ReadFile(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterAddBytes[g3fc.MainHeaderSize:origIndexOff], origDataSlice) {
		t.Fatal("fast append modified existing data chunks")
	}

	// Find tests: substring, case-insensitive, regex.
	foundSub, err := ar.Find(g3fc.FindOptions{Pattern: "BETA", CaseInsensitive: true})
	if err != nil || len(foundSub) != 1 || foundSub[0].Path != "beta.log" {
		t.Fatalf("case-insensitive Find failed: %+v err=%v", foundSub, err)
	}
	foundRe, err := ar.Find(g3fc.FindOptions{Pattern: `\.txt$`, Regex: true})
	if err != nil || len(foundRe) != 2 {
		t.Fatalf("regex Find expected 2 entries, got %d (err=%v)", len(foundRe), err)
	}

	// Info JSON export.
	var jsonBuf bytes.Buffer
	if err := ar.WriteInfoJSON(&jsonBuf); err != nil {
		t.Fatal(err)
	}
	var parsedInfo g3fc.ArchiveInfo
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsedInfo); err != nil {
		t.Fatalf("invalid Info JSON: %v", err)
	}
	if parsedInfo.EntryCount != 3 || parsedInfo.EditVersion != 2 {
		t.Fatalf("unexpected Info: %+v", parsedInfo)
	}

	// Hide / Unhide.
	if n, err := ar.SetStatus(ctx, []string{"added/gamma.txt"}, g3fc.StatusHidden); err != nil || n != 1 {
		t.Fatalf("Hide failed: n=%d err=%v", n, err)
	}
	listedVisible, _ := ar.List(g3fc.FindOptions{})
	if len(listedVisible) != 2 {
		t.Fatalf("expected 2 visible entries, got %d", len(listedVisible))
	}
	if n, err := ar.SetStatus(ctx, []string{"added/gamma.txt"}, g3fc.StatusNormal); err != nil || n != 1 {
		t.Fatalf("Unhide failed: n=%d err=%v", n, err)
	}

	// Delete & Restore.
	if n, err := ar.Delete(ctx, []string{"beta.log"}); err != nil || n != 1 {
		t.Fatalf("Delete failed: n=%d err=%v", n, err)
	}
	if _, err := ar.ReadFile(ctx, "beta.log", g3fc.Limits{}); !errors.Is(err, g3fc.ErrEntryNotFound) {
		t.Fatalf("expected ErrEntryNotFound for deleted entry, got %v", err)
	}
	if n, err := ar.Restore(ctx, []string{"beta.log"}, false); err != nil || n != 1 {
		t.Fatalf("Restore failed: n=%d err=%v", n, err)
	}
	if data, err := ar.ReadFile(ctx, "beta.log", g3fc.Limits{}); err != nil || len(data) != 25000 {
		t.Fatalf("ReadFile after restore failed: len=%d err=%v", len(data), err)
	}

	// Delete again and Purge to physically reclaim space.
	if _, err := ar.Delete(ctx, []string{"beta.log"}); err != nil {
		t.Fatal(err)
	}
	pur, err := ar.Purge(ctx, g3fc.PurgeOptions{})
	if err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if pur.EntriesRemoved != 1 || pur.EntriesKept != 2 || pur.NewSize >= pur.OldSize {
		t.Fatalf("unexpected PurgeReport: %+v", pur)
	}

	// Verify and reopen from disk to confirm persisted state.
	_ = ar.Close()
	ar2, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte("pw123")})
	if err != nil {
		t.Fatalf("reopen after purge: %v", err)
	}
	defer ar2.Close()

	vr, err := ar2.Verify(ctx)
	if err != nil || !vr.Valid() {
		t.Fatalf("verify after purge failed: %v %v", err, vr.Errors)
	}
	gotGamma, err := ar2.ReadFile(ctx, "added/gamma.txt", g3fc.Limits{})
	if err != nil || string(gotGamma) != "GAMMA-APPENDED" {
		t.Fatalf("gamma mismatch after purge: %q err=%v", gotGamma, err)
	}
}

func TestSplitArchiveFullLifecycle(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	p1 := filepath.Join(tmp, "part1.bin")
	p2 := filepath.Join(tmp, "part2.bin")
	p3 := filepath.Join(tmp, "part3.bin")
	d1 := make([]byte, 140*1024)
	d2 := make([]byte, 140*1024)
	d3 := make([]byte, 90*1024)
	_, _ = rand.Read(d1)
	_, _ = rand.Read(d2)
	_, _ = rand.Read(d3)
	_ = os.WriteFile(p1, d1, 0o644)
	_ = os.WriteFile(p2, d2, 0o644)
	_ = os.WriteFile(p3, d3, 0o644)

	arcPath := filepath.Join(tmp, "split.g3fc")
	opts := testCreateOpts("split-pw", g3fc.EncryptionAES256GCM)
	opts.ChunkSize = g3fc.MinChunkSize
	opts.SplitSize = 100 * 1024

	sum, err := g3fc.Create(ctx, arcPath, []string{p1, p2}, opts)
	if err != nil {
		t.Fatalf("Create split: %v", err)
	}
	if sum.VolumesCreated < 3 {
		t.Fatalf("expected >= 3 split volumes, got %d", sum.VolumesCreated)
	}
	if _, err := os.Stat(arcPath + "0"); err != nil {
		t.Fatalf("expected %s0 to exist: %v", arcPath, err)
	}

	ar, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte("split-pw")})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

	if _, err := ar.Add(ctx, []string{p3}, g3fc.AddOptions{}); err != nil {
		t.Fatalf("Add to split archive: %v", err)
	}

	got1, err := ar.ReadFile(ctx, "part1.bin", g3fc.Limits{})
	if err != nil || !bytes.Equal(got1, d1) {
		t.Fatalf("part1 mismatch: err=%v", err)
	}
	got3, err := ar.ReadFile(ctx, "part3.bin", g3fc.Limits{})
	if err != nil || !bytes.Equal(got3, d3) {
		t.Fatalf("part3 mismatch: err=%v", err)
	}

	// Delete part1 and Purge to compact volumes cleanly.
	if _, err := ar.Delete(ctx, []string{"part1.bin"}); err != nil {
		t.Fatal(err)
	}
	pur, err := ar.Purge(ctx, g3fc.PurgeOptions{})
	if err != nil {
		t.Fatalf("Purge split: %v", err)
	}
	if pur.EntriesRemoved != 1 || pur.NewSize >= pur.OldSize {
		t.Fatalf("unexpected split purge report: %+v", pur)
	}

	outDir := filepath.Join(tmp, "split_out")
	if _, err := ar.ExtractAll(ctx, outDir, g3fc.ExtractOptions{}); err != nil {
		t.Fatalf("ExtractAll split after purge: %v", err)
	}
	ext2, _ := os.ReadFile(filepath.Join(outDir, "part2.bin"))
	ext3, _ := os.ReadFile(filepath.Join(outDir, "part3.bin"))
	if !bytes.Equal(ext2, d2) || !bytes.Equal(ext3, d3) {
		t.Fatal("extracted split files mismatch after purge")
	}
}
