//! CBOR File Index serialization, compression, and authenticated encryption (Section 5).

use std::io::Cursor;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::compress::{check_compression_ratio, compress_zstd, decompress_zstd_bounded};
use crate::crypto::{make_index_aad, open_aead, random_bytes, seal_aead};
use crate::error::{G3fcError, Result};
use crate::format::{AUTH_TAG_SIZE, MainHeader, NONCE_SIZE};
use crate::options::{
    CompressionAlgorithm, EncryptionAlgorithm, EntryStatus, Limits, TYPE_DIRECTORY, TYPE_FILE,
    TYPE_SYMLINK,
};
use crate::path::{validate_archive_path, validate_symlink_target};

/// Locates one stored data chunk inside the main container or a split volume.
///
/// Wire format is a 4-element CBOR array `[volume_idx, offset, stored_size, chunk_seq_id]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkDescriptor {
    pub volume_idx: u32,
    pub offset: u64,
    pub stored_size: u64,
    pub chunk_seq_id: u64,
}

impl Serialize for ChunkDescriptor {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        (
            self.volume_idx,
            self.offset,
            self.stored_size,
            self.chunk_seq_id,
        )
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ChunkDescriptor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let (volume_idx, offset, stored_size, chunk_seq_id) =
            <(u32, u64, u64, u64)>::deserialize(deserializer)?;
        Ok(Self {
            volume_idx,
            offset,
            stored_size,
            chunk_seq_id,
        })
    }
}

/// Metadata record for one file, directory, or symbolic link in the File Index.
#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: String,
    pub entry_type: String,
    pub uuid: [u8; 16],
    pub creation_time: i64,
    pub modification_time: i64,
    pub permissions: u16,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub symlink_target: Option<String>,
    pub status: EntryStatus,
    pub uncompressed_size: u64,
    pub blake3_hash: [u8; 32],
    pub chunks: Vec<ChunkDescriptor>,
}

impl FileEntry {
    /// Returns the total on-disk byte footprint of all chunks referenced by this entry.
    pub fn stored_bytes(&self) -> u64 {
        self.chunks.iter().map(|c| c.stored_size).sum()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CborFileEntry {
    path: String,
    #[serde(rename = "type")]
    entry_type: String,
    #[serde(with = "serde_bytes")]
    uuid: Vec<u8>,
    creation_time: i64,
    modification_time: i64,
    permissions: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    symlink_target: Option<String>,
    status: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uncompressed_size: Option<u64>,
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    blake3_hash: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chunks: Option<Vec<ChunkDescriptor>>,
}

impl From<&FileEntry> for CborFileEntry {
    fn from(e: &FileEntry) -> Self {
        let is_file = e.entry_type == TYPE_FILE;
        Self {
            path: e.path.clone(),
            entry_type: e.entry_type.clone(),
            uuid: e.uuid.to_vec(),
            creation_time: e.creation_time,
            modification_time: e.modification_time,
            permissions: e.permissions,
            uid: e.uid,
            gid: e.gid,
            symlink_target: e.symlink_target.clone(),
            status: e.status as u8,
            uncompressed_size: if is_file {
                Some(e.uncompressed_size)
            } else {
                None
            },
            blake3_hash: if is_file {
                Some(e.blake3_hash.to_vec())
            } else {
                None
            },
            chunks: if is_file {
                Some(e.chunks.clone())
            } else {
                None
            },
        }
    }
}

impl TryFrom<CborFileEntry> for FileEntry {
    type Error = G3fcError;

    fn try_from(in_entry: CborFileEntry) -> Result<Self> {
        let clean_path = validate_archive_path(&in_entry.path)?;
        if in_entry.uuid.len() != 16 {
            return Err(G3fcError::HeaderCorrupted(format!(
                "entry {clean_path:?} invalid uuid length {}",
                in_entry.uuid.len()
            )));
        }
        let status = EntryStatus::from_u8(in_entry.status).ok_or_else(|| {
            G3fcError::HeaderCorrupted(format!(
                "entry {clean_path:?} invalid status {}",
                in_entry.status
            ))
        })?;

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&in_entry.uuid);

        let mut blake3_hash = [0u8; 32];
        let mut uncompressed_size = 0;
        let mut chunks = Vec::new();

        match in_entry.entry_type.as_str() {
            TYPE_FILE => {
                uncompressed_size = in_entry.uncompressed_size.unwrap_or(0);
                let hash_bytes = in_entry.blake3_hash.ok_or_else(|| {
                    G3fcError::HeaderCorrupted(format!("file {clean_path:?} missing blake3_hash"))
                })?;
                if hash_bytes.len() != 32 {
                    return Err(G3fcError::HeaderCorrupted(format!(
                        "file {clean_path:?} invalid blake3_hash length {}",
                        hash_bytes.len()
                    )));
                }
                blake3_hash.copy_from_slice(&hash_bytes);
                chunks = in_entry.chunks.unwrap_or_default();
            }
            TYPE_DIRECTORY => {}
            TYPE_SYMLINK => {
                let target = in_entry.symlink_target.as_deref().unwrap_or("");
                validate_symlink_target(&clean_path, target)?;
            }
            other => {
                return Err(G3fcError::HeaderCorrupted(format!(
                    "unsupported entry type {other:?}"
                )));
            }
        }

        Ok(Self {
            path: clean_path,
            entry_type: in_entry.entry_type,
            uuid,
            creation_time: in_entry.creation_time,
            modification_time: in_entry.modification_time,
            permissions: in_entry.permissions,
            uid: in_entry.uid,
            gid: in_entry.gid,
            symlink_target: in_entry.symlink_target,
            status,
            uncompressed_size,
            blake3_hash,
            chunks,
        })
    }
}

/// Serializes entries as CBOR, compresses with Zstd when active, and encrypts with
/// wire prefix `Nonce (12B) || Auth Tag (16B) || Ciphertext`.
pub fn encode_file_index(
    entries: &[FileEntry],
    header: &MainHeader,
    header_raw: &[u8],
    index_key: &[u8],
    comp_level: i32,
) -> Result<Vec<u8>> {
    let wire: Vec<CborFileEntry> = entries.iter().map(CborFileEntry::from).collect();
    let mut cbor_bytes = Vec::new();
    ciborium::ser::into_writer(&wire, &mut cbor_bytes)
        .map_err(|e| G3fcError::Cbor(e.to_string()))?;

    let payload = if header.compression_algo == CompressionAlgorithm::Zstd {
        compress_zstd(&cbor_bytes, comp_level)?
    } else {
        cbor_bytes
    };

    if header.encryption_algo == EncryptionAlgorithm::None {
        return Ok(payload);
    }

    let nonce_vec = random_bytes(NONCE_SIZE)?;
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&nonce_vec);

    let aad = make_index_aad(header_raw, header.edit_version);
    let (ciphertext, tag) = seal_aead(header.encryption_algo, index_key, &nonce, &payload, &aad)?;

    // Section 5 exact prefix: Nonce (12B) || Auth Tag (16B) || Ciphertext.
    let mut out = Vec::with_capacity(NONCE_SIZE + AUTH_TAG_SIZE + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts (if encrypted), decompresses with zipbomb bounds, and decodes the CBOR File Index.
pub fn decode_file_index(
    raw: &[u8],
    header: &MainHeader,
    header_raw: &[u8],
    index_key: &[u8],
    limits: Limits,
) -> Result<Vec<FileEntry>> {
    let limits = limits.with_defaults();
    let mut payload = if header.encryption_algo != EncryptionAlgorithm::None {
        if raw.len() < NONCE_SIZE + AUTH_TAG_SIZE {
            return Err(G3fcError::DecryptionFailed);
        }
        let mut nonce = [0u8; NONCE_SIZE];
        let mut tag = [0u8; AUTH_TAG_SIZE];
        nonce.copy_from_slice(&raw[..NONCE_SIZE]);
        tag.copy_from_slice(&raw[NONCE_SIZE..NONCE_SIZE + AUTH_TAG_SIZE]);
        let ciphertext = &raw[NONCE_SIZE + AUTH_TAG_SIZE..];
        let aad = make_index_aad(header_raw, header.edit_version);
        open_aead(
            header.encryption_algo,
            index_key,
            &nonce,
            &tag,
            ciphertext,
            &aad,
        )?
    } else {
        raw.to_vec()
    };

    if header.compression_algo == CompressionAlgorithm::Zstd {
        let compressed_len = payload.len() as u64;
        let decompressed = decompress_zstd_bounded(&payload, limits.max_index_size, false)?;
        check_compression_ratio(
            decompressed.len() as u64,
            compressed_len,
            limits.max_compression_ratio,
        )?;
        payload = decompressed;
    } else if (payload.len() as u64) > limits.max_index_size {
        return Err(G3fcError::ZipBomb(format!(
            "file index size {} exceeds limit {}",
            payload.len(),
            limits.max_index_size
        )));
    }

    let wire: Vec<CborFileEntry> = ciborium::de::from_reader(Cursor::new(&payload))
        .map_err(|e| G3fcError::Cbor(format!("invalid CBOR file index: {e}")))?;
    if limits.max_file_count > 0 && wire.len() > limits.max_file_count {
        return Err(G3fcError::ZipBomb(format!(
            "entry count {} exceeds limit {}",
            wire.len(),
            limits.max_file_count
        )));
    }

    let mut entries = Vec::with_capacity(wire.len());
    let mut total_chunks: u64 = 0;
    for w in wire {
        let e = FileEntry::try_from(w)?;
        total_chunks = total_chunks.saturating_add(e.chunks.len() as u64);
        if limits.max_chunk_count > 0 && total_chunks > limits.max_chunk_count {
            return Err(G3fcError::ZipBomb(format!(
                "chunk count {total_chunks} exceeds limit {}",
                limits.max_chunk_count
            )));
        }
        entries.push(e);
    }
    Ok(entries)
}
