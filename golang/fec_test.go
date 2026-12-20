package g3fc_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	g3fc "github.com/guimaraeslucas/g3fc/golang/v2"
)

func TestNonSplitDataAndMetadataFECRepair(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	src := filepath.Join(tmp, "payload.bin")
	orig := make([]byte, 200*1024)
	if _, err := rand.Read(orig); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, orig, 0o644); err != nil {
		t.Fatal(err)
	}

	arcPath := filepath.Join(tmp, "fec.g3fc")
	opts := testCreateOpts("fec-pw", g3fc.EncryptionAES256GCM)
	opts.ChunkSize = g3fc.MinChunkSize
	opts.FECScheme = g3fc.FECRSCauchy
	opts.FECDataShards = 6
	opts.FECParityShards = 2
	opts.FECShardSize = 4096

	if _, err := g3fc.Create(ctx, arcPath, []string{src}, opts); err != nil {
		t.Fatalf("Create with FEC: %v", err)
	}

	// Corrupt a byte inside the Data Block, a byte inside the encrypted File Index,
	// and a byte inside the Main Header (container UUID byte).
	raw, err := os.ReadFile(arcPath)
	if err != nil {
		t.Fatal(err)
	}
	ar0, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte("fec-pw")})
	if err != nil {
		t.Fatal(err)
	}
	idxOff := ar0.Footer().FileIndexOffset
	_ = ar0.Close()

	// Bit-rot in Main Header (byte 12 inside container_uuid).
	raw[12] ^= 0xFF
	// Bit-rot in Encrypted File Index (first payload byte).
	raw[idxOff+5] ^= 0xA5
	// Bit-rot in Data Block (inside first chunk payload).
	raw[g3fc.MainHeaderSize+g3fc.ChunkHeaderSize+100] ^= 0x5A
	if err := os.WriteFile(arcPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	// Opening without repair must fail due to corrupted Main Header.
	if _, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte("fec-pw")}); err == nil {
		t.Fatal("expected Open to fail on corrupted Main Header")
	}

	rep, err := g3fc.RepairArchive(ctx, arcPath, g3fc.OpenOptions{
		Password:           []byte("fec-pw"),
		AutoRepairMetadata: true,
	})
	if err != nil {
		t.Fatalf("RepairArchive: %v", err)
	}
	if !rep.HeaderRepaired || !rep.IndexRepaired || rep.DataShardsRepaired == 0 {
		t.Fatalf("unexpected RepairReport: %+v", rep)
	}

	ar, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte("fec-pw")})
	if err != nil {
		t.Fatalf("Open after repair: %v", err)
	}
	defer ar.Close()

	got, err := ar.ReadFile(ctx, "payload.bin", g3fc.Limits{})
	if err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("recovered payload mismatch: err=%v", err)
	}
	vr, err := ar.Verify(ctx)
	if err != nil || !vr.Valid() {
		t.Fatalf("Verify after repair failed: valid=%v errs=%v err=%v", vr.Valid(), vr.Errors, err)
	}
}

func TestSplitArchiveMissingVolumeFECRepair(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	src := filepath.Join(tmp, "big.bin")
	orig := make([]byte, 320*1024)
	if _, err := rand.Read(orig); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, orig, 0o644); err != nil {
		t.Fatal(err)
	}

	arcPath := filepath.Join(tmp, "split_fec.g3fc")
	opts := testCreateOpts("split-fec-pw", g3fc.EncryptionChaCha20Poly1305)
	opts.ChunkSize = g3fc.MinChunkSize
	opts.SplitSize = 80 * 1024
	opts.FECScheme = g3fc.FECRSCauchy
	opts.FECDataShards = 4
	opts.FECParityShards = 2
	opts.FECShardSize = 4096

	sum, err := g3fc.Create(ctx, arcPath, []string{src}, opts)
	if err != nil {
		t.Fatalf("Create split FEC: %v", err)
	}
	if sum.VolumesCreated < 3 {
		t.Fatalf("expected >= 3 volumes, got %d", sum.VolumesCreated)
	}

	// Delete volume 1 completely and corrupt volume 2.
	if err := os.Remove(arcPath + "1"); err != nil {
		t.Fatal(err)
	}
	vol2, err := os.ReadFile(arcPath + "2")
	if err != nil {
		t.Fatal(err)
	}
	vol2[len(vol2)/2] ^= 0xFF
	if err := os.WriteFile(arcPath+"2", vol2, 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := g3fc.RepairArchive(ctx, arcPath, g3fc.OpenOptions{
		Password: []byte("split-fec-pw"),
	})
	if err != nil {
		t.Fatalf("RepairArchive split: %v", err)
	}
	if rep.VolumesReconstructed != 2 {
		t.Fatalf("expected 2 volumes reconstructed, got %d", rep.VolumesReconstructed)
	}

	ar, err := g3fc.Open(ctx, arcPath, g3fc.OpenOptions{Password: []byte("split-fec-pw")})
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

	got, err := ar.ReadFile(ctx, "big.bin", g3fc.Limits{})
	if err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("recovered split payload mismatch: err=%v", err)
	}
}
