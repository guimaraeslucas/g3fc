use aes::Aes256;
use aes_gcm::aead::OsRng;
use anyhow::{Result, bail};
use cipher::{BlockEncrypt, KeyInit as CipherKeyInit, KeyIvInit, StreamCipher};
use ctr::Ctr32BE;
use ghash::GHash;
use ghash::universal_hash::{KeyInit as HashKeyInit, UniversalHash};
use rand::RngCore;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use subtle::ConstantTimeEq;

use crate::constants;
use crate::stream_fec::{read_exact_at, write_all_at};

const GCM_BLOCK_SIZE: usize = 16;
const GCM_VERIFY_BUF_SIZE: usize = 1024 * 1024;
const GCM_WRITE_BUF_SIZE: usize = 64 * 1024;
// NIST SP 800-38D limit per nonce: 2^39 - 256 bits = 2^36 - 32 bytes.
pub const GCM_MAX_CIPHERTEXT_BYTES: u64 = (1u64 << 36) - 32;

pub struct StreamGHash {
    hash: GHash,
    partial: [u8; GCM_BLOCK_SIZE],
    partial_len: usize,
}

impl StreamGHash {
    pub fn new(cipher: &Aes256) -> Self {
        let mut h = cipher::generic_array::GenericArray::default();
        cipher.encrypt_block(&mut h);
        Self {
            hash: <GHash as HashKeyInit>::new(&h),
            partial: [0u8; GCM_BLOCK_SIZE],
            partial_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.partial_len > 0 {
            let take = (GCM_BLOCK_SIZE - self.partial_len).min(data.len());
            self.partial[self.partial_len..self.partial_len + take].copy_from_slice(&data[..take]);
            self.partial_len += take;
            data = &data[take..];
            if self.partial_len == GCM_BLOCK_SIZE {
                let block = cipher::generic_array::GenericArray::from(self.partial);
                self.hash.update(&[block]);
                self.partial_len = 0;
            }
        }
        if data.len() >= GCM_BLOCK_SIZE {
            let full_len = data.len() & !(GCM_BLOCK_SIZE - 1);
            self.hash.update_padded(&data[..full_len]);
            data = &data[full_len..];
        }
        if !data.is_empty() {
            self.partial[..data.len()].copy_from_slice(data);
            self.partial_len = data.len();
        }
    }

    pub fn finalize_tag(mut self, ciphertext_len_bytes: u64, tag_mask: [u8; GCM_BLOCK_SIZE]) -> [u8; GCM_BLOCK_SIZE] {
        if self.partial_len > 0 {
            self.hash.update_padded(&self.partial[..self.partial_len]);
        }
        let mut len_block = [0u8; GCM_BLOCK_SIZE];
        len_block[8..].copy_from_slice(&(ciphertext_len_bytes * 8).to_be_bytes());
        self.hash.update(&[cipher::generic_array::GenericArray::from(len_block)]);
        let raw_tag = self.hash.finalize();
        let mut tag = [0u8; GCM_BLOCK_SIZE];
        for i in 0..GCM_BLOCK_SIZE {
            tag[i] = raw_tag[i] ^ tag_mask[i];
        }
        tag
    }
}

fn derive_gcm_masks(cipher: &Aes256, nonce: &[u8; constants::AES_NONCE_SIZE]) -> ([u8; GCM_BLOCK_SIZE], [u8; GCM_BLOCK_SIZE]) {
    let mut j0 = [0u8; GCM_BLOCK_SIZE];
    j0[..constants::AES_NONCE_SIZE].copy_from_slice(nonce);
    j0[15] = 1;
    let mut tag_mask_ga = cipher::generic_array::GenericArray::from(j0);
    cipher.encrypt_block(&mut tag_mask_ga);
    let mut tag_mask = [0u8; GCM_BLOCK_SIZE];
    tag_mask.copy_from_slice(&tag_mask_ga);

    let mut initial_iv = [0u8; GCM_BLOCK_SIZE];
    initial_iv[..constants::AES_NONCE_SIZE].copy_from_slice(nonce);
    initial_iv[15] = 2;
    (tag_mask, initial_iv)
}

pub fn verify_aes_gcm_stream(
    file: &mut File,
    offset: u64,
    total_len: u64,
    key: &[u8; 32],
) -> Result<[u8; constants::AES_NONCE_SIZE]> {
    let overhead = (constants::AES_NONCE_SIZE + constants::AES_TAG_SIZE) as u64;
    if total_len < overhead {
        bail!("Invalid encrypted payload: too short.");
    }
    let ciphertext_len = total_len - overhead;
    if ciphertext_len > GCM_MAX_CIPHERTEXT_BYTES {
        bail!("Invalid encrypted payload: exceeds AES-GCM maximum length.");
    }

    let mut header_buf = [0u8; constants::AES_NONCE_SIZE + constants::AES_TAG_SIZE];
    read_exact_at(file, offset, &mut header_buf)?;
    let mut nonce = [0u8; constants::AES_NONCE_SIZE];
    nonce.copy_from_slice(&header_buf[..constants::AES_NONCE_SIZE]);
    let expected_tag = &header_buf[constants::AES_NONCE_SIZE..];

    let aes = <Aes256 as CipherKeyInit>::new(key.into());
    let (tag_mask, _) = derive_gcm_masks(&aes, &nonce);
    let mut gh = StreamGHash::new(&aes);

    let mut buf = vec![0u8; GCM_VERIFY_BUF_SIZE];
    let mut pos = offset + overhead;
    let mut remaining = ciphertext_len;
    while remaining > 0 {
        let chunk = (remaining as usize).min(buf.len());
        read_exact_at(file, pos, &mut buf[..chunk])?;
        gh.update(&buf[..chunk]);
        pos += chunk as u64;
        remaining -= chunk as u64;
    }

    let computed_tag = gh.finalize_tag(ciphertext_len, tag_mask);
    if !bool::from(computed_tag.ct_eq(expected_tag)) {
        bail!("Decryption failed: password may be incorrect or data is corrupt.");
    }
    Ok(nonce)
}

pub struct AesGcmDecryptReader<'a> {
    file: &'a mut File,
    remaining: u64,
    ctr: Ctr32BE<Aes256>,
}

impl<'a> AesGcmDecryptReader<'a> {
    pub fn new(file: &'a mut File, offset: u64, total_len: u64, key: &[u8; 32]) -> Result<Self> {
        let nonce = verify_aes_gcm_stream(file, offset, total_len, key)?;
        let aes = <Aes256 as CipherKeyInit>::new(key.into());
        let (_, initial_iv) = derive_gcm_masks(&aes, &nonce);
        let ctr = Ctr32BE::<Aes256>::new(key.into(), &initial_iv.into());
        let overhead = (constants::AES_NONCE_SIZE + constants::AES_TAG_SIZE) as u64;
        let remaining = total_len - overhead;
        file.seek(SeekFrom::Start(offset + overhead))?;
        Ok(Self {
            file,
            remaining,
            ctr,
        })
    }
}

impl<'a> Read for AesGcmDecryptReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max_read = (self.remaining as usize).min(buf.len());
        let n = self.file.read(&mut buf[..max_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading encrypted payload",
            ));
        }
        self.ctr.apply_keystream(&mut buf[..n]);
        self.remaining -= n as u64;
        Ok(n)
    }
}

pub struct AesGcmEncryptWriter<'a> {
    file: &'a mut File,
    start_offset: u64,
    write_offset: u64,
    written: u64,
    ctr: Ctr32BE<Aes256>,
    gh: StreamGHash,
    tag_mask: [u8; GCM_BLOCK_SIZE],
    buf: Vec<u8>,
}

impl<'a> AesGcmEncryptWriter<'a> {
    pub fn new(file: &'a mut File, start_offset: u64, key: &[u8; 32]) -> Result<Self> {
        let mut nonce = [0u8; constants::AES_NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce);

        let mut placeholder = [0u8; constants::AES_NONCE_SIZE + constants::AES_TAG_SIZE];
        placeholder[..constants::AES_NONCE_SIZE].copy_from_slice(&nonce);
        write_all_at(file, start_offset, &placeholder)?;

        let aes = <Aes256 as CipherKeyInit>::new(key.into());
        let (tag_mask, initial_iv) = derive_gcm_masks(&aes, &nonce);
        let ctr = Ctr32BE::<Aes256>::new(key.into(), &initial_iv.into());
        let gh = StreamGHash::new(&aes);

        Ok(Self {
            file,
            start_offset,
            write_offset: start_offset + (constants::AES_NONCE_SIZE + constants::AES_TAG_SIZE) as u64,
            written: 0,
            ctr,
            gh,
            tag_mask,
            buf: vec![0u8; GCM_WRITE_BUF_SIZE],
        })
    }

    pub fn finish(self) -> Result<u64> {
        let tag = self.gh.finalize_tag(self.written, self.tag_mask);
        write_all_at(self.file, self.start_offset + constants::AES_NONCE_SIZE as u64, &tag)?;
        Ok((constants::AES_NONCE_SIZE + constants::AES_TAG_SIZE) as u64 + self.written)
    }
}

impl<'a> Write for AesGcmEncryptWriter<'a> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.written + data.len() as u64 > GCM_MAX_CIPHERTEXT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ciphertext exceeds AES-GCM maximum length",
            ));
        }
        let mut offset = 0;
        while offset < data.len() {
            let chunk = (data.len() - offset).min(self.buf.len());
            self.buf[..chunk].copy_from_slice(&data[offset..offset + chunk]);
            self.ctr.apply_keystream(&mut self.buf[..chunk]);
            self.gh.update(&self.buf[..chunk]);
            write_all_at(self.file, self.write_offset, &self.buf[..chunk])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            self.write_offset += chunk as u64;
            self.written += chunk as u64;
            offset += chunk;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
