# G3PIX G3FC Archiver 2.0 (Go)

This directory contains the Go 1.27 reference library (`package g3fc`) and thin CLI frontend (`cmd/g3fc`) implementing the **G3FC v2.0** (`g3fc-spec-02`) binary container format.

## Features

- **Memory-hard encryption**: Argon2id key derivation (`>= 64 MiB`, `>= 3` iterations), HKDF-SHA256 domain-separated subkeys (`index_key`, `data_key`), and chunked AEAD encryption (`AES-256-GCM` and `ChaCha20-Poly1305`) with deterministic nonces and strict AAD.
- **Fast append & O(1) indexing**: End-of-archive CBOR File Index + 80-byte Footer allow instant listing, searching, single-file reads, and fast append without rewriting existing data blocks.
- **Zstandard compression**: Per-chunk independent compression applied before encryption.
- **BLAKE3-256 integrity**: Cryptographic hashes on Main Header, Footer, and every uncompressed file.
- **Interoperable Reed-Solomon FEC**: GF(2^8) (`0x11D`) systematic Cauchy Reed-Solomon parity for both Metadata (Main Header + encrypted File Index) and File Data (non-split and `.g3fc.fec<n>` split volumes).
- **Split archives**: Multi-volume `.g3fc0`, `.g3fc1`, ... containers with optional per-volume parity recovery.
- **Zipbomb & path-traversal defenses**: Enforces `chunk_size` bounds `[64 KiB, 64 MiB]`, per-chunk `uncompressed_len <= chunk_size`, bounded Zstd stream decoding, configurable `Limits`, `os.Root` extraction confinement, and symlink escape validation.

## Using the Go Library

Import `github.com/guimaraeslucas/g3fc/golang/v2`:

```go
package main

import (
	"context"
	"log"

	g3fc "github.com/guimaraeslucas/g3fc/golang/v2"
)

func main() {
	ctx := context.Background()

	opts := g3fc.DefaultCreateOptions()
	opts.Password = []byte("correct-horse-battery-staple")
	opts.Encryption = g3fc.EncryptionAES256GCM
	opts.FECScheme = g3fc.FECRSCauchy

	if _, err := g3fc.Create(ctx, "backup.g3fc", []string{"./docs"}, opts); err != nil {
		log.Fatal(err)
	}

	ar, err := g3fc.Open(ctx, "backup.g3fc", g3fc.OpenOptions{
		Password: []byte("correct-horse-battery-staple"),
	})
	if err != nil {
		log.Fatal(err)
	}
	defer ar.Close()

	if _, err := ar.ExtractAll(ctx, "./restored", g3fc.ExtractOptions{Overwrite: true}); err != nil {
		log.Fatal(err)
	}
}
```

## Building and Running the CLI

```bash
go mod tidy
go build -o g3fc ./cmd/g3fc
```

Common CLI commands (each command has one long name and one short alias):

```bash
# Create an encrypted archive with custom Reed-Solomon FEC (4 data + 2 parity shards)
./g3fc create -o backup.g3fc -p "secret" --fec-scheme rs-cauchy --fec-data 4 --fec-parity 2 --fec-shard-size 64KiB ./docs ./notes.txt

# Append a file without rewriting existing data chunks (alias: a)
./g3fc add -p "secret" backup.g3fc ./extra.pdf

# List, search, read a single file, and export metadata JSON (aliases: l, f, g, i)
./g3fc list -p "secret" --details backup.g3fc
./g3fc find -p "secret" --regex backup.g3fc '\.txt$'
./g3fc get -p "secret" backup.g3fc "notes.txt"
./g3fc info -p "secret" -o meta.json backup.g3fc

# Soft-delete, restore, change status, and physically compact (aliases: d, r, s, p)
./g3fc delete -p "secret" backup.g3fc "notes.txt"
./g3fc restore -p "secret" backup.g3fc "notes.txt"
./g3fc status -p "secret" --set hidden backup.g3fc "notes.txt"
./g3fc purge -p "secret" backup.g3fc

# Verify integrity and repair bit-rot or missing split volumes (aliases: v, R)
./g3fc verify -p "secret" backup.g3fc
./g3fc repair -p "secret" backup.g3fc

# Extract all or specific entries with anti-zipbomb caps (alias: x)
./g3fc extract -o ./out -p "secret" --max-file-size 1GiB --max-ratio 500 backup.g3fc

# Show command-specific flags
./g3fc help create
```

## Running Tests

```bash
go test -v -race ./...
```
