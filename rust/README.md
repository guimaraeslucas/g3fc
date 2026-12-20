# G3PIX G3FC Archiver 2.0 (Rust)

This directory contains the Rust library crate (`g3fc`) and thin `clap` CLI frontend (`src/bin/g3fc.rs`) implementing the **G3FC v2.0** (`g3fc-spec-02`) container format, interoperable byte-for-byte with the Go reference implementation.

## Using the Rust Library

Add `g3fc` to your `Cargo.toml` (disable default features if you only need the library without CLI dependencies):

```toml
[dependencies]
g3fc = { path = "../g3fc/rust", default-features = false }
```

Example usage:

```rust
use std::path::PathBuf;
use g3fc::{Archive, CreateOptions, ExtractOptions, OpenOptions};

fn main() -> g3fc::Result<()> {
    let mut opts = CreateOptions::default();
    opts.password = b"correct-horse-battery-staple".to_vec();
    opts.fec_scheme = g3fc::FecScheme::RsCauchy;
    g3fc::create("backup.g3fc", &[PathBuf::from("./docs")], opts)?;

    let ar = Archive::open("backup.g3fc", OpenOptions {
        password: b"correct-horse-battery-staple".to_vec(),
        ..Default::default()
    })?;
    ar.extract_all("./restored", ExtractOptions::default())?;
    Ok(())
}
```

## Building and Running the CLI

```bash
cargo build --release
```

Common CLI commands (every command has strictly one long name and one short alias):

```bash
# Create an encrypted archive with custom Reed-Solomon FEC (4 data + 2 parity shards)
g3fc create -o backup.g3fc -p "secret" --fec-scheme rs-cauchy --fec-data 4 --fec-parity 2 --fec-shard-size 64KiB ./docs ./notes.txt

# Append a file without rewriting existing data chunks (alias: a)
g3fc add -p "secret" backup.g3fc ./extra.pdf

# List, search, read a single file, and export metadata JSON (aliases: l, f, g, i)
g3fc list -p "secret" --details backup.g3fc
g3fc find -p "secret" --regex backup.g3fc '\.txt$'
g3fc get -p "secret" backup.g3fc "notes.txt"
g3fc info -p "secret" -o meta.json backup.g3fc

# Soft-delete, restore, change status, and physically compact (aliases: d, r, s, p)
g3fc delete -p "secret" backup.g3fc "notes.txt"
g3fc restore -p "secret" backup.g3fc "notes.txt"
g3fc status -p "secret" --set hidden backup.g3fc "notes.txt"
g3fc purge -p "secret" backup.g3fc

# Verify integrity and repair bit-rot or missing split volumes (aliases: v, R)
g3fc verify -p "secret" backup.g3fc
g3fc repair -p "secret" backup.g3fc

# Extract all or specific entries with anti-zipbomb caps (alias: x)
g3fc extract -o ./out -p "secret" --max-file-size 1GiB --max-ratio 500 backup.g3fc

# Show command-specific flags
g3fc help create
```

## Building and Running the Slint Desktop GUI

Build and launch the WinZip/WinRAR-style Slint GUI (`g3fc-gui`), backed directly by the `g3fc` library:

```bash
cargo run --features gui --bin g3fc-gui
# Or build an optimized release binary:
cargo build --release --features gui
```

GUI features:
- Classic WinZip/WinRAR menu bar, action toolbar, right-click entry context menu, and sortable/filterable file table.
- Full creation dialog (Zstd/None, AES-256-GCM/ChaCha20-Poly1305, Argon2id costs, Reed-Solomon FEC `k`/`m`/`S`, split archives).
- Entry properties editor (change status `normal`/`hidden`/`deleted`, octal POSIX permissions, UID/GID, and modification timestamp).
- Special tools: Verify integrity, Reed-Solomon FEC repair, Purge/compact, JSON metadata export, and configurable anti-zipbomb limits.
- Drag & drop: drop files/folders onto the window to compress or append; drop `.g3fc` archives to open or quick-extract.

## Running Tests

```bash
cargo test --all-features
```
