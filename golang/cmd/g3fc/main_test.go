package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	g3fc "github.com/guimaraeslucas/g3fc/golang/v2"
)

func TestCLICommandsAndFlags(t *testing.T) {
	tmp := t.TempDir()
	f1 := filepath.Join(tmp, "one.txt")
	f2 := filepath.Join(tmp, "two.txt")
	_ = os.WriteFile(f1, []byte("first file content"), 0o644)
	_ = os.WriteFile(f2, []byte("second file content"), 0o644)

	arcPath := filepath.Join(tmp, "cli.g3fc")
	outDir := filepath.Join(tmp, "extracted")
	infoJSON := filepath.Join(tmp, "info.json")
	gotOut := filepath.Join(tmp, "got_two.txt")

	execCLI := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != 0 {
			t.Fatalf("cli %v failed (exit %d):\nstdout: %s\nstderr: %s", args, code, out.String(), errBuf.String())
		}
		return out.String()
	}

	expectFail := func(expectedCode int, args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		if code != expectedCode {
			t.Fatalf("cli %v expected exit %d, got %d:\nstdout: %s\nstderr: %s", args, expectedCode, code, out.String(), errBuf.String())
		}
		return errBuf.String()
	}

	// Verify 1-long / 1-short version and help commands.
	if ver := execCLI("V"); !strings.Contains(ver, "G3PIX G3FC Archiver 2.0") {
		t.Fatalf("unexpected V output: %q", ver)
	}
	if helpOut := execCLI("h", "create"); !strings.Contains(helpOut, "--fec-scheme") || !strings.Contains(helpOut, "--fec-shard-size") {
		t.Fatalf("help create missing FEC flags:\n%s", helpOut)
	}
	if helpFlagOut := execCLI("extract", "--help"); !strings.Contains(helpFlagOut, "--max-ratio") {
		t.Fatalf("extract --help missing --max-ratio:\n%s", helpFlagOut)
	}

	// Verify removed duplicate aliases are rejected.
	for _, removed := range []string{"del", "rm", "compact", "undelete", "xs", "extract-single", "hide", "unhide"} {
		expectFail(2, removed)
	}

	// Conflicting FEC flags must return an error.
	expectFail(1, "create", "-o", arcPath, "--fec-scheme", "none", "--fec-data", "4", f1)

	// Create with explicit FEC scheme and shard parameters via short command 'c'.
	execCLI("c", "-o", arcPath, "-p", "clipw",
		"--kdf-memory", "65536", "--kdf-iterations", "3", "--kdf-parallelism", "1",
		"--fec-scheme", "rs-cauchy", "--fec-data", "4", "--fec-parity", "2", "--fec-shard-size", "4KiB",
		f1)

	// Append via short command 'a'.
	execCLI("a", "-p", "clipw", arcPath, f2)

	// Verify FEC parameters persisted via 'info --json'.
	infoRaw := execCLI("i", "-p", "clipw", "--json", arcPath)
	var parsedInfo g3fc.ArchiveInfo
	if err := json.Unmarshal([]byte(infoRaw), &parsedInfo); err != nil {
		t.Fatalf("invalid info JSON: %v", err)
	}
	if parsedInfo.FECDataShards != 4 || parsedInfo.FECParityShards != 2 || parsedInfo.FECScheme != "rs-gf256-cauchy" {
		t.Fatalf("unexpected FEC info: %+v", parsedInfo)
	}

	// Export JSON file via long command 'info'.
	execCLI("info", "-p", "clipw", "-o", infoJSON, arcPath)
	if _, err := os.Stat(infoJSON); err != nil {
		t.Fatalf("info JSON not created: %v", err)
	}

	// Status ('s') hide/unhide + list ('l') + find ('f').
	execCLI("s", "-p", "clipw", "--set", "hidden", arcPath, "one.txt")
	if visible := execCLI("l", "-p", "clipw", arcPath); strings.Contains(visible, "one.txt") {
		t.Fatalf("hidden entry appeared in default list:\n%s", visible)
	}
	if withHidden := execCLI("l", "-p", "clipw", "--show-hidden", "--details", arcPath); !strings.Contains(withHidden, "one.txt") {
		t.Fatalf("hidden entry missing with --show-hidden:\n%s", withHidden)
	}
	execCLI("status", "-p", "clipw", "--set", "normal", arcPath, "one.txt")

	found := execCLI("f", "-p", "clipw", "--regex", arcPath, `^two\.txt$`)
	if !strings.Contains(found, "two.txt") || strings.Contains(found, "one.txt") {
		t.Fatalf("find unexpected output:\n%s", found)
	}

	// Get ('g') to stdout and to file.
	if stdoutBytes := execCLI("g", "-p", "clipw", arcPath, "two.txt"); stdoutBytes != "second file content" {
		t.Fatalf("get stdout mismatch: %q", stdoutBytes)
	}
	execCLI("get", "-p", "clipw", "-o", gotOut, arcPath, "two.txt")
	if data, err := os.ReadFile(gotOut); err != nil || string(data) != "second file content" {
		t.Fatalf("get -o mismatch: %q err=%v", data, err)
	}

	// Delete ('d'), Restore ('r'), Delete ('d'), Purge ('p'), Verify ('v').
	execCLI("d", "-p", "clipw", arcPath, "one.txt")
	execCLI("r", "-p", "clipw", arcPath, "one.txt")
	execCLI("d", "-p", "clipw", arcPath, "one.txt")
	execCLI("p", "-p", "clipw", arcPath)

	verified := execCLI("v", "-p", "clipw", arcPath)
	if !strings.Contains(verified, "valid=true") {
		t.Fatalf("verify output unexpected: %s", verified)
	}

	// Limits flags must enforce anti-zipbomb caps via CLI.
	expectFail(1, "x", "-o", outDir, "-p", "clipw", "--max-file-size", "5B", arcPath)

	// Extract ('x') normally.
	execCLI("x", "-o", outDir, "-p", "clipw", arcPath)
	got, err := os.ReadFile(filepath.Join(outDir, "two.txt"))
	if err != nil || string(got) != "second file content" {
		t.Fatalf("extracted two.txt mismatch: %q err=%v", got, err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "one.txt")); !os.IsNotExist(err) {
		t.Fatalf("purged file one.txt should not exist after extraction")
	}

	// Corrupt header and repair via short command 'R'.
	raw, _ := os.ReadFile(arcPath)
	raw[10] ^= 0xFF
	_ = os.WriteFile(arcPath, raw, 0o644)
	repaired := execCLI("R", "-p", "clipw", arcPath)
	if !strings.Contains(repaired, "header=true") {
		t.Fatalf("expected header=true in repair output: %s", repaired)
	}

	// Verify auto-enabling FEC when only --fec-data / --fec-parity are supplied.
	fecAutoArc := filepath.Join(tmp, "fec_auto.g3fc")
	execCLI("c", "-o", fecAutoArc, "--fec-data", "5", "--fec-parity", "2", f1)
	autoInfoRaw := execCLI("i", "--json", fecAutoArc)
	var autoInfo g3fc.ArchiveInfo
	if err := json.Unmarshal([]byte(autoInfoRaw), &autoInfo); err != nil {
		t.Fatal(err)
	}
	if autoInfo.FECScheme != "rs-gf256-cauchy" || autoInfo.FECDataShards != 5 || autoInfo.FECParityShards != 2 {
		t.Fatalf("expected auto-enabled FEC 5+2, got %+v", autoInfo)
	}
}
