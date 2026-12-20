//! Binary wire codecs and validators for G3FC v2.0 headers, chunks, footers, and FEC blocks.

use std::path::PathBuf;

use chrono::{DateTime, TimeZone, Utc};

use crate::error::{G3fcError, Result};
use crate::options::{
    CompressionAlgorithm, EncryptionAlgorithm, FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR,
    FecScheme, KdfAlgorithm, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE,
};

/// Fixed byte length of the Main Header at offset 0 (Section 3).
pub const MAIN_HEADER_SIZE: usize = 256;
/// Byte offset of `header_hash` and end of hashed prefix `0..179`.
pub const MAIN_HEADER_HASH_OFFSET: usize = 180;
/// Fixed byte length of the Footer at EOF (Section 9).
pub const FOOTER_SIZE: usize = 80;
/// Byte offset inside the Footer where `footer_hash` begins (`0..43` are hashed).
pub const FOOTER_HASH_OFFSET: usize = 44;
/// Fixed byte length of a chunk record header before payload (Section 4.1).
pub const CHUNK_HEADER_SIZE: usize = 36;
/// Fixed byte length of a Reed-Solomon FEC header (Section 7.2).
pub const FEC_HEADER_SIZE: usize = 16;
/// Fixed 128-bit AEAD authentication tag size.
pub const AUTH_TAG_SIZE: usize = 16;
/// Fixed 96-bit AEAD nonce size.
pub const NONCE_SIZE: usize = 12;

/// `MainHeader.flags` bit 0 indicating a split container.
pub const FLAG_SPLIT_ARCHIVE: u16 = 1 << 0;

/// Number of 100-nanosecond intervals between `0001-01-01T00:00:00Z` and `1970-01-01T00:00:00Z`.
const DOTNET_EPOCH_TICKS: i64 = 621_355_968_000_000_000;

/// Main header magic signature `"G3FC"`.
pub const MAIN_MAGIC: [u8; 4] = *b"G3FC";
/// Footer magic signature `"G3CE"`.
pub const FOOTER_MAGIC: [u8; 4] = *b"G3CE";
/// FEC block magic signature `"G3RS"`.
pub const FEC_MAGIC: [u8; 4] = *b"G3RS";

/// Fixed 256-byte Main Header stored unencrypted at offset 0 of a `.g3fc` file.
#[derive(Debug, Clone)]
pub struct MainHeader {
    pub magic_number: [u8; 4],
    pub format_version_major: u16,
    pub format_version_minor: u16,
    pub container_uuid: [u8; 16],
    pub creation_timestamp: i64,
    pub modification_timestamp: i64,
    pub edit_version: u32,
    pub creating_system: [u8; 32],
    pub software_version: [u8; 32],
    pub chunk_size: u32,
    pub compression_algo: CompressionAlgorithm,
    pub encryption_algo: EncryptionAlgorithm,
    pub kdf_algo: KdfAlgorithm,
    pub fec_scheme: FecScheme,
    pub kdf_salt: [u8; 32],
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    pub fec_data_shards: u8,
    pub fec_parity_shards: u8,
    pub flags: u16,
    pub data_fec_offset: u64,
    pub data_fec_length: u64,
    pub header_hash: [u8; 32],
    pub reserved: [u8; 44],
}

impl MainHeader {
    /// Returns `true` when bit 0 (`FLAG_SPLIT_ARCHIVE`) is set in `flags`.
    pub fn is_split(&self) -> bool {
        self.flags & FLAG_SPLIT_ARCHIVE != 0
    }

    /// Serializes `MainHeader` to its 256-byte Little Endian wire format and updates `header_hash`.
    pub fn marshal_binary(&mut self) -> Result<[u8; MAIN_HEADER_SIZE]> {
        if self.chunk_size < MIN_CHUNK_SIZE || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(G3fcError::InvalidChunkSize(self.chunk_size));
        }
        let mut buf = [0u8; MAIN_HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.magic_number);
        buf[4..6].copy_from_slice(&self.format_version_major.to_le_bytes());
        buf[6..8].copy_from_slice(&self.format_version_minor.to_le_bytes());
        buf[8..24].copy_from_slice(&self.container_uuid);
        buf[24..32].copy_from_slice(&self.creation_timestamp.to_le_bytes());
        buf[32..40].copy_from_slice(&self.modification_timestamp.to_le_bytes());
        buf[40..44].copy_from_slice(&self.edit_version.to_le_bytes());
        buf[44..76].copy_from_slice(&self.creating_system);
        buf[76..108].copy_from_slice(&self.software_version);
        buf[108..112].copy_from_slice(&self.chunk_size.to_le_bytes());
        buf[112] = self.compression_algo as u8;
        buf[113] = self.encryption_algo as u8;
        buf[114] = self.kdf_algo as u8;
        buf[115] = self.fec_scheme as u8;
        buf[116..148].copy_from_slice(&self.kdf_salt);
        buf[148..152].copy_from_slice(&self.kdf_memory_kib.to_le_bytes());
        buf[152..156].copy_from_slice(&self.kdf_iterations.to_le_bytes());
        buf[156..160].copy_from_slice(&self.kdf_parallelism.to_le_bytes());
        buf[160] = self.fec_data_shards;
        buf[161] = self.fec_parity_shards;
        buf[162..164].copy_from_slice(&self.flags.to_le_bytes());
        buf[164..172].copy_from_slice(&self.data_fec_offset.to_le_bytes());
        buf[172..180].copy_from_slice(&self.data_fec_length.to_le_bytes());

        let hash = blake3::hash(&buf[..MAIN_HEADER_HASH_OFFSET]);
        self.header_hash = *hash.as_bytes();
        buf[180..212].copy_from_slice(&self.header_hash);
        Ok(buf)
    }

    /// Parses and validates a 256-byte Main Header, verifying magic, BLAKE3 hash, version, and bounds.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != MAIN_HEADER_SIZE {
            return Err(G3fcError::HeaderCorrupted(format!(
                "expected {MAIN_HEADER_SIZE} bytes, got {}",
                raw.len()
            )));
        }
        let mut magic_number = [0u8; 4];
        magic_number.copy_from_slice(&raw[0..4]);
        if magic_number != MAIN_MAGIC {
            return Err(G3fcError::InvalidMagic);
        }

        let mut header_hash = [0u8; 32];
        header_hash.copy_from_slice(&raw[180..212]);
        let expected_hash = blake3::hash(&raw[..MAIN_HEADER_HASH_OFFSET]);
        if header_hash != *expected_hash.as_bytes() {
            return Err(G3fcError::HeaderCorrupted(
                "header_hash verification failed".into(),
            ));
        }

        let format_version_major = u16::from_le_bytes(raw[4..6].try_into().unwrap());
        let format_version_minor = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        if format_version_major != FORMAT_VERSION_MAJOR
            || format_version_minor != FORMAT_VERSION_MINOR
        {
            return Err(G3fcError::UnsupportedVersion(format!(
                "{format_version_major}.{format_version_minor}"
            )));
        }

        let chunk_size = u32::from_le_bytes(raw[108..112].try_into().unwrap());
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(G3fcError::InvalidChunkSize(chunk_size));
        }

        let compression_algo = CompressionAlgorithm::from_u8(raw[112]).ok_or_else(|| {
            G3fcError::UnsupportedVersion(format!("compression algorithm {}", raw[112]))
        })?;
        let encryption_algo = EncryptionAlgorithm::from_u8(raw[113]).ok_or_else(|| {
            G3fcError::UnsupportedVersion(format!("encryption algorithm {}", raw[113]))
        })?;
        let kdf_algo = KdfAlgorithm::from_u8(raw[114])
            .ok_or_else(|| G3fcError::UnsupportedVersion(format!("kdf algorithm {}", raw[114])))?;
        let fec_scheme = FecScheme::from_u8(raw[115])
            .ok_or_else(|| G3fcError::UnsupportedVersion(format!("fec scheme {}", raw[115])))?;

        let flags = u16::from_le_bytes(raw[162..164].try_into().unwrap());
        if flags & !FLAG_SPLIT_ARCHIVE != 0 {
            return Err(G3fcError::HeaderCorrupted(format!(
                "unsupported header flags 0x{flags:04x}"
            )));
        }

        let mut container_uuid = [0u8; 16];
        container_uuid.copy_from_slice(&raw[8..24]);
        let mut creating_system = [0u8; 32];
        creating_system.copy_from_slice(&raw[44..76]);
        let mut software_version = [0u8; 32];
        software_version.copy_from_slice(&raw[76..108]);
        let mut kdf_salt = [0u8; 32];
        kdf_salt.copy_from_slice(&raw[116..148]);
        let mut reserved = [0u8; 44];
        reserved.copy_from_slice(&raw[212..256]);

        Ok(Self {
            magic_number,
            format_version_major,
            format_version_minor,
            container_uuid,
            creation_timestamp: i64::from_le_bytes(raw[24..32].try_into().unwrap()),
            modification_timestamp: i64::from_le_bytes(raw[32..40].try_into().unwrap()),
            edit_version: u32::from_le_bytes(raw[40..44].try_into().unwrap()),
            creating_system,
            software_version,
            chunk_size,
            compression_algo,
            encryption_algo,
            kdf_algo,
            fec_scheme,
            kdf_salt,
            kdf_memory_kib: u32::from_le_bytes(raw[148..152].try_into().unwrap()),
            kdf_iterations: u32::from_le_bytes(raw[152..156].try_into().unwrap()),
            kdf_parallelism: u32::from_le_bytes(raw[156..160].try_into().unwrap()),
            fec_data_shards: raw[160],
            fec_parity_shards: raw[161],
            flags,
            data_fec_offset: u64::from_le_bytes(raw[164..172].try_into().unwrap()),
            data_fec_length: u64::from_le_bytes(raw[172..180].try_into().unwrap()),
            header_hash,
            reserved,
        })
    }
}

/// Fixed 80-byte Footer located at the exact end of a `.g3fc` file.
#[derive(Debug, Clone)]
pub struct Footer {
    pub file_index_offset: u64,
    pub file_index_length: u64,
    pub metadata_fec_offset: u64,
    pub metadata_fec_length: u64,
    pub total_data_chunks: u64,
    pub edit_version: u32,
    pub footer_hash: [u8; 32],
    pub footer_magic: [u8; 4],
}

impl Footer {
    /// Serializes `Footer` into its 80-byte Little Endian wire format and updates `footer_hash`.
    pub fn marshal_binary(&mut self) -> [u8; FOOTER_SIZE] {
        let mut buf = [0u8; FOOTER_SIZE];
        buf[0..8].copy_from_slice(&self.file_index_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&self.file_index_length.to_le_bytes());
        buf[16..24].copy_from_slice(&self.metadata_fec_offset.to_le_bytes());
        buf[24..32].copy_from_slice(&self.metadata_fec_length.to_le_bytes());
        buf[32..40].copy_from_slice(&self.total_data_chunks.to_le_bytes());
        buf[40..44].copy_from_slice(&self.edit_version.to_le_bytes());

        let hash = blake3::hash(&buf[..FOOTER_HASH_OFFSET]);
        self.footer_hash = *hash.as_bytes();
        self.footer_magic = FOOTER_MAGIC;
        buf[44..76].copy_from_slice(&self.footer_hash);
        buf[76..80].copy_from_slice(&FOOTER_MAGIC);
        buf
    }

    /// Parses and validates an 80-byte Footer, verifying `"G3CE"` magic and `footer_hash`.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != FOOTER_SIZE {
            return Err(G3fcError::FooterCorrupted(format!(
                "expected {FOOTER_SIZE} bytes, got {}",
                raw.len()
            )));
        }
        let mut footer_magic = [0u8; 4];
        footer_magic.copy_from_slice(&raw[76..80]);
        if footer_magic != FOOTER_MAGIC {
            return Err(G3fcError::FooterCorrupted("invalid footer magic".into()));
        }
        let mut footer_hash = [0u8; 32];
        footer_hash.copy_from_slice(&raw[44..76]);
        let expected = blake3::hash(&raw[..FOOTER_HASH_OFFSET]);
        if footer_hash != *expected.as_bytes() {
            return Err(G3fcError::FooterCorrupted(
                "footer_hash verification failed".into(),
            ));
        }

        Ok(Self {
            file_index_offset: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            file_index_length: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            metadata_fec_offset: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
            metadata_fec_length: u64::from_le_bytes(raw[24..32].try_into().unwrap()),
            total_data_chunks: u64::from_le_bytes(raw[32..40].try_into().unwrap()),
            edit_version: u32::from_le_bytes(raw[40..44].try_into().unwrap()),
            footer_hash,
            footer_magic,
        })
    }
}

/// 36-byte metadata prefix of a stored data chunk (Section 4.1).
#[derive(Debug, Clone, Copy)]
pub struct ChunkHeader {
    /// Byte length of `payload + auth_tag` (at least `AUTH_TAG_SIZE`).
    pub stored_length: u32,
    /// Plaintext byte length of this chunk.
    pub uncompressed_len: u32,
    /// 96-bit AEAD nonce (zero if unencrypted).
    pub nonce: [u8; NONCE_SIZE],
    /// 128-bit AEAD authentication tag (zero if unencrypted).
    pub auth_tag: [u8; AUTH_TAG_SIZE],
}

impl ChunkHeader {
    /// Encodes `ChunkHeader` into its 36-byte Little Endian wire format.
    pub fn marshal_binary(&self) -> [u8; CHUNK_HEADER_SIZE] {
        let mut buf = [0u8; CHUNK_HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.stored_length.to_le_bytes());
        buf[4..8].copy_from_slice(&self.uncompressed_len.to_le_bytes());
        buf[8..20].copy_from_slice(&self.nonce);
        buf[20..36].copy_from_slice(&self.auth_tag);
        buf
    }

    /// Parses a 36-byte chunk header and validates `stored_length` and `uncompressed_len`.
    pub fn parse(raw: &[u8], max_chunk_size: u32) -> Result<Self> {
        if raw.len() != CHUNK_HEADER_SIZE {
            return Err(G3fcError::DecryptionFailed);
        }
        let stored_length = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let uncompressed_len = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        if stored_length < AUTH_TAG_SIZE as u32 {
            return Err(G3fcError::ZipBomb(format!(
                "chunk stored_length {stored_length} < {AUTH_TAG_SIZE}"
            )));
        }
        if uncompressed_len > max_chunk_size {
            return Err(G3fcError::ZipBomb(format!(
                "chunk uncompressed_len {uncompressed_len} exceeds chunk_size {max_chunk_size}"
            )));
        }
        let mut nonce = [0u8; NONCE_SIZE];
        nonce.copy_from_slice(&raw[8..20]);
        let mut auth_tag = [0u8; AUTH_TAG_SIZE];
        auth_tag.copy_from_slice(&raw[20..36]);
        Ok(Self {
            stored_length,
            uncompressed_len,
            nonce,
            auth_tag,
        })
    }

    /// Returns the byte length of the payload immediately following the 36-byte header.
    pub fn payload_length(&self) -> u32 {
        self.stored_length - AUTH_TAG_SIZE as u32
    }
}

/// 16-byte header at the start of a Reed-Solomon FEC block (Section 7.2).
#[derive(Debug, Clone, Copy)]
pub struct FecHeader {
    pub magic: [u8; 4],
    pub shard_size: u32,
    pub protected_length: u64,
}

impl FecHeader {
    /// Encodes `FecHeader` into its 16-byte Little Endian wire format.
    pub fn marshal_binary(&self) -> [u8; FEC_HEADER_SIZE] {
        let mut buf = [0u8; FEC_HEADER_SIZE];
        buf[0..4].copy_from_slice(&FEC_MAGIC);
        buf[4..8].copy_from_slice(&self.shard_size.to_le_bytes());
        buf[8..16].copy_from_slice(&self.protected_length.to_le_bytes());
        buf
    }

    /// Parses and validates a 16-byte `FecHeader`.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != FEC_HEADER_SIZE {
            return Err(G3fcError::FecCorrupted(format!(
                "expected {FEC_HEADER_SIZE} bytes, got {}",
                raw.len()
            )));
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != FEC_MAGIC {
            return Err(G3fcError::FecCorrupted("invalid FEC magic".into()));
        }
        let shard_size = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let protected_length = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        if shard_size == 0 {
            return Err(G3fcError::FecCorrupted("zero shard_size".into()));
        }
        Ok(Self {
            magic,
            shard_size,
            protected_length,
        })
    }
}

/// Copies UTF-8 `src` into `dst`, truncating cleanly on char boundaries and padding with `0x00`.
pub fn encode_fixed_string(dst: &mut [u8], src: &str) {
    dst.fill(0);
    let bytes = src.as_bytes();
    let len = bytes.len().min(dst.len());
    dst[..len].copy_from_slice(&bytes[..len]);
}

/// Extracts a UTF-8 string from a null-padded fixed byte slice.
pub fn decode_fixed_string(src: &[u8]) -> String {
    let end = src.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    String::from_utf8_lossy(&src[..end]).into_owned()
}

/// Converts a UTC timestamp into 100-nanosecond intervals since `0001-01-01T00:00:00Z`.
pub fn time_to_ticks(dt: DateTime<Utc>) -> i64 {
    let secs = dt.timestamp();
    let sub_ticks = i64::from(dt.timestamp_subsec_nanos() / 100);
    secs.saturating_mul(10_000_000)
        .saturating_add(sub_ticks)
        .saturating_add(DOTNET_EPOCH_TICKS)
}

/// Converts 100-nanosecond Gregorian ticks since `0001-01-01T00:00:00Z` into `DateTime<Utc>`.
pub fn ticks_to_datetime(ticks: i64) -> DateTime<Utc> {
    let unix_ticks = ticks.saturating_sub(DOTNET_EPOCH_TICKS);
    let sec = unix_ticks.div_euclid(10_000_000);
    let rem = unix_ticks.rem_euclid(10_000_000) as u32;
    Utc.timestamp_opt(sec, rem * 100)
        .single()
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

/// Returns the split data volume path `<archive><volume_idx>` (e.g. `my.g3fc0`).
pub fn split_volume_path(archive_path: &std::path::Path, volume_idx: u32) -> PathBuf {
    let mut os = archive_path.as_os_str().to_os_string();
    os.push(volume_idx.to_string());
    PathBuf::from(os)
}

/// Returns the split Data FEC parity volume path `<archive>.fec<parity_idx>` (e.g. `my.g3fc.fec0`).
pub fn split_fec_volume_path(archive_path: &std::path::Path, parity_idx: usize) -> PathBuf {
    let mut os = archive_path.as_os_str().to_os_string();
    os.push(format!(".fec{parity_idx}"));
    PathBuf::from(os)
}
