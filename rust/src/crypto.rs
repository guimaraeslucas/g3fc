//! Argon2id key derivation, HKDF-SHA256 subkeys, and chunked AEAD encryption.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{G3fcError, Result};
use crate::format::{AUTH_TAG_SIZE, MAIN_HEADER_HASH_OFFSET, NONCE_SIZE};
use crate::options::{EncryptionAlgorithm, Limits, MIN_KDF_ITERATIONS, MIN_KDF_MEMORY_KIB};

pub const SUBKEY_SIZE: usize = 32;
pub const SALT_SIZE: usize = 32;

/// Validates Argon2id cost parameters against RFC 9106 / G3FC Section 8.1 minimums and DoS caps.
pub fn validate_kdf_params(
    mem_kib: u32,
    iters: u32,
    parallel: u32,
    allow_insecure: bool,
    limits: Limits,
) -> Result<()> {
    if parallel == 0 || parallel > 255 {
        return Err(G3fcError::InsecureKdf(format!(
            "parallelism {parallel} must be in [1, 255]"
        )));
    }
    if !allow_insecure {
        if mem_kib < MIN_KDF_MEMORY_KIB {
            return Err(G3fcError::InsecureKdf(format!(
                "kdf_memory_kib {mem_kib} < minimum {MIN_KDF_MEMORY_KIB}"
            )));
        }
        if iters < MIN_KDF_ITERATIONS {
            return Err(G3fcError::InsecureKdf(format!(
                "kdf_iterations {iters} < minimum {MIN_KDF_ITERATIONS}"
            )));
        }
    } else {
        if mem_kib < 8 {
            return Err(G3fcError::InsecureKdf(format!(
                "kdf_memory_kib {mem_kib} too small"
            )));
        }
        if iters < 1 {
            return Err(G3fcError::InsecureKdf(format!(
                "kdf_iterations {iters} must be >= 1"
            )));
        }
    }

    if limits.max_kdf_memory_kib > 0 && mem_kib > limits.max_kdf_memory_kib {
        return Err(G3fcError::ExcessiveKdf(format!(
            "kdf_memory_kib {mem_kib} > limit {}",
            limits.max_kdf_memory_kib
        )));
    }
    if limits.max_kdf_iterations > 0 && iters > limits.max_kdf_iterations {
        return Err(G3fcError::ExcessiveKdf(format!(
            "kdf_iterations {iters} > limit {}",
            limits.max_kdf_iterations
        )));
    }
    Ok(())
}

/// Derives the 32-byte Master Key (`MK`) using Argon2id (Section 8.1).
pub fn derive_master_key(
    password: &[u8],
    salt: &[u8],
    mem_kib: u32,
    iters: u32,
    parallel: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let params = Params::new(mem_kib, iters, parallel, Some(SUBKEY_SIZE))
        .map_err(|e| G3fcError::InsecureKdf(format!("invalid Argon2id params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut mk = Zeroizing::new(vec![0u8; SUBKEY_SIZE]);
    argon
        .hash_password_into(password, salt, &mut mk)
        .map_err(|e| G3fcError::InsecureKdf(format!("Argon2id derivation failed: {e}")))?;
    Ok(mk)
}

/// Domain-separated `(index_key, data_key)` subkeys derived via HKDF-SHA256.
pub type DerivedSubkeys = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// Derives the domain-separated 32-byte `index_key` and `data_key` via HKDF-SHA256 (Section 8.2).
pub fn derive_subkeys(
    master_key: &[u8],
    container_uuid: &[u8; 16],
    edit_version: u32,
) -> Result<DerivedSubkeys> {
    let hk = Hkdf::<Sha256>::new(Some(container_uuid), master_key);

    let mut index_info = Vec::with_capacity(17 + 4);
    index_info.extend_from_slice(b"g3fc-v2-index-key");
    index_info.extend_from_slice(&edit_version.to_le_bytes());

    let mut index_key = Zeroizing::new(vec![0u8; SUBKEY_SIZE]);
    hk.expand(&index_info, &mut index_key)
        .map_err(|_| G3fcError::DecryptionFailed)?;

    let mut data_key = Zeroizing::new(vec![0u8; SUBKEY_SIZE]);
    hk.expand(b"g3fc-v2-data-key", &mut data_key)
        .map_err(|_| G3fcError::DecryptionFailed)?;

    Ok((index_key, data_key))
}

/// Fills a new byte vector of length `len` using the OS CSPRNG.
pub fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf)
        .map_err(|e| G3fcError::InvalidArgument(format!("csprng error: {e}")))?;
    Ok(buf)
}

/// Constructs the deterministic 96-bit chunk nonce (Section 8.3):
/// `volume_idx (4B LE) || chunk_seq_id (8B LE)`.
pub fn make_chunk_nonce(volume_idx: u32, chunk_seq_id: u64) -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    nonce[0..4].copy_from_slice(&volume_idx.to_le_bytes());
    nonce[4..12].copy_from_slice(&chunk_seq_id.to_le_bytes());
    nonce
}

/// Builds the File Index Additional Authenticated Data (Section 8.4):
/// `Main_Header[0..179] || "INDEX" || edit_version (4B LE)`.
pub fn make_index_aad(header_raw: &[u8], edit_version: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(MAIN_HEADER_HASH_OFFSET + 5 + 4);
    aad.extend_from_slice(&header_raw[..MAIN_HEADER_HASH_OFFSET]);
    aad.extend_from_slice(b"INDEX");
    aad.extend_from_slice(&edit_version.to_le_bytes());
    aad
}

/// Builds the Data Chunk Additional Authenticated Data (Section 8.4):
/// `container_uuid (16B) || "CHUNK" || volume_idx (4B LE) || chunk_seq_id (8B LE) || uncompressed_len (4B LE)`.
pub fn make_chunk_aad(
    container_uuid: &[u8; 16],
    volume_idx: u32,
    chunk_seq_id: u64,
    uncompressed_len: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 5 + 4 + 8 + 4);
    aad.extend_from_slice(container_uuid);
    aad.extend_from_slice(b"CHUNK");
    aad.extend_from_slice(&volume_idx.to_le_bytes());
    aad.extend_from_slice(&chunk_seq_id.to_le_bytes());
    aad.extend_from_slice(&uncompressed_len.to_le_bytes());
    aad
}

/// Encrypts `plaintext` with `algo` and `key`, returning `(ciphertext, 16-byte tag)`.
pub fn seal_aead(
    algo: EncryptionAlgorithm,
    key: &[u8],
    nonce: &[u8; NONCE_SIZE],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; AUTH_TAG_SIZE])> {
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    let sealed = match algo {
        EncryptionAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| G3fcError::DecryptionFailed)?;
            cipher
                .encrypt(AesNonce::from_slice(nonce), payload)
                .map_err(|_| G3fcError::DecryptionFailed)?
        }
        EncryptionAlgorithm::ChaCha20Poly1305 => {
            let cipher =
                ChaCha20Poly1305::new_from_slice(key).map_err(|_| G3fcError::DecryptionFailed)?;
            cipher
                .encrypt(ChaChaNonce::from_slice(nonce), payload)
                .map_err(|_| G3fcError::DecryptionFailed)?
        }
        EncryptionAlgorithm::None => {
            return Err(G3fcError::InvalidArgument(
                "seal_aead called with EncryptionNone".into(),
            ));
        }
    };

    let ct_len = sealed.len() - AUTH_TAG_SIZE;
    let mut tag = [0u8; AUTH_TAG_SIZE];
    tag.copy_from_slice(&sealed[ct_len..]);
    Ok((sealed[..ct_len].to_vec(), tag))
}

/// Authenticates and decrypts `ciphertext` + `tag` using `algo` and `key`.
pub fn open_aead(
    algo: EncryptionAlgorithm,
    key: &[u8],
    nonce: &[u8; NONCE_SIZE],
    tag: &[u8; AUTH_TAG_SIZE],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let mut combined = Vec::with_capacity(ciphertext.len() + AUTH_TAG_SIZE);
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(tag);

    let payload = Payload {
        msg: &combined,
        aad,
    };
    match algo {
        EncryptionAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| G3fcError::DecryptionFailed)?;
            cipher
                .decrypt(AesNonce::from_slice(nonce), payload)
                .map_err(|_| G3fcError::DecryptionFailed)
        }
        EncryptionAlgorithm::ChaCha20Poly1305 => {
            let cipher =
                ChaCha20Poly1305::new_from_slice(key).map_err(|_| G3fcError::DecryptionFailed)?;
            cipher
                .decrypt(ChaChaNonce::from_slice(nonce), payload)
                .map_err(|_| G3fcError::DecryptionFailed)
        }
        EncryptionAlgorithm::None => Err(G3fcError::InvalidArgument(
            "open_aead called with EncryptionNone".into(),
        )),
    }
}
