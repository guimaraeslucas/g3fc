// Package g3fc implements the G3FC (G3 File Container) v2.0 archive format
// ("G3PIX G3FC Archiver 2.0").
//
// G3FC v2.0 stores files, directories, and symbolic links in a single .g3fc
// container or across split volume files (.g3fc0, .g3fc1, ...). It supports:
//
//   - Memory-hard password key derivation via Argon2id (RFC 9106) and
//     domain-separated subkey derivation via HKDF-SHA256 (RFC 5869).
//   - Chunked Authenticated Encryption with Associated Data (AEAD) using
//     AES-256-GCM or ChaCha20-Poly1305 with deterministic nonces and strict AAD.
//   - Independent per-chunk Zstandard compression (RFC 8878).
//   - End-of-archive CBOR File Index (RFC 8949) for O(1) listing and fast append.
//   - BLAKE3-256 integrity verification for headers, footers, and file contents.
//   - Interoperable Reed-Solomon GF(2^8) Cauchy Forward Error Correction (FEC)
//     for both file data and archive metadata, including split-volume parity.
//   - Built-in defenses against path traversal, symlink escapes, and
//     decompression bombs (zipbombs).
//
// Basic usage:
//
//	opts := g3fc.DefaultCreateOptions()
//	opts.Password = []byte("correct-horse-battery-staple")
//	summary, err := g3fc.Create(ctx, "backup.g3fc", []string{"./docs"}, opts)
//
//	ar, err := g3fc.Open(ctx, "backup.g3fc", g3fc.OpenOptions{
//		Password: []byte("correct-horse-battery-staple"),
//	})
//	defer ar.Close()
//	report, err := ar.ExtractAll(ctx, "./out", g3fc.ExtractOptions{})
package g3fc
