//! Systematic Cauchy Reed-Solomon erasure coding over GF(2^8) with primitive
//! polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`), matching G3FC v2.0 Section 7.2
//! and `klauspost/reedsolomon` `WithCauchyMatrix()` byte-for-byte.

use crate::error::{G3fcError, Result};

/// Primitive polynomial `0x11D` reduced modulo `x^8` (`0x1D`).
const GF_POLY: u16 = 0x11D;

const fn gf_mul_raw(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u16 = 0;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            acc ^= a as u16;
        }
        let carry = (a & 0x80) != 0;
        a <<= 1;
        if carry {
            a ^= (GF_POLY & 0xFF) as u8;
        }
        b >>= 1;
        i += 1;
    }
    acc as u8
}

const fn build_mul_table() -> [[u8; 256]; 256] {
    let mut tbl = [[0u8; 256]; 256];
    let mut a = 0usize;
    while a < 256 {
        let mut b = 0usize;
        while b < 256 {
            tbl[a][b] = gf_mul_raw(a as u8, b as u8);
            b += 1;
        }
        a += 1;
    }
    tbl
}

const fn build_inv_table() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut a = 1usize;
    while a < 256 {
        // By Fermat's Little Theorem in GF(2^8), a^(-1) = a^254.
        let mut pow = 1u8;
        let mut base = a as u8;
        let mut exp = 254u8;
        while exp > 0 {
            if (exp & 1) != 0 {
                pow = gf_mul_raw(pow, base);
            }
            base = gf_mul_raw(base, base);
            exp >>= 1;
        }
        inv[a] = pow;
        a += 1;
    }
    inv
}

static MUL_TABLE: [[u8; 256]; 256] = build_mul_table();
static INV_TABLE: [u8; 256] = build_inv_table();

/// Systematic Cauchy Reed-Solomon encoder/decoder over `GF(2^8)` (`0x11D`).
#[derive(Debug, Clone)]
pub struct CauchyReedSolomon {
    data_shards: usize,
    parity_shards: usize,
    total_shards: usize,
    /// Full `(k + m) x k` encoding matrix: top `k` rows = identity, bottom `m` rows = Cauchy `1 / (r ^ c)`.
    matrix: Vec<Vec<u8>>,
}

impl CauchyReedSolomon {
    /// Constructs a systematic Cauchy RS codec for `data_shards` (`k >= 1`) and
    /// `parity_shards` (`m >= 1`) with `k + m <= 255`.
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self> {
        if data_shards < 1 || parity_shards < 1 || data_shards + parity_shards > 255 {
            return Err(G3fcError::InvalidArgument(format!(
                "invalid RS shard counts k={data_shards} m={parity_shards}"
            )));
        }
        let total_shards = data_shards + parity_shards;
        let mut matrix = vec![vec![0u8; data_shards]; total_shards];
        for (r, row) in matrix.iter_mut().enumerate() {
            if r < data_shards {
                row[r] = 1;
            } else {
                for (c, cell) in row.iter_mut().enumerate() {
                    *cell = INV_TABLE[r ^ c];
                }
            }
        }
        Ok(Self {
            data_shards,
            parity_shards,
            total_shards,
            matrix,
        })
    }

    /// Computes parity shards `shards[k..k+m]` in place from data shards `shards[0..k]`.
    pub fn encode(&self, shards: &mut [Vec<u8>]) -> Result<()> {
        if shards.len() != self.total_shards {
            return Err(G3fcError::FecCorrupted(format!(
                "expected {} shards, got {}",
                self.total_shards,
                shards.len()
            )));
        }
        let shard_len = shards[0].len();
        for s in shards.iter() {
            if s.len() != shard_len {
                return Err(G3fcError::FecCorrupted("inconsistent shard lengths".into()));
            }
        }

        let (data_part, parity_part) = shards.split_at_mut(self.data_shards);
        for (p_idx, parity_shard) in parity_part.iter_mut().enumerate() {
            parity_shard.fill(0);
            let row = &self.matrix[self.data_shards + p_idx];
            for (c, data_shard) in data_part.iter().enumerate() {
                let coeff = row[c];
                if coeff == 0 {
                    continue;
                }
                let mul_row = &MUL_TABLE[coeff as usize];
                for (dst, &src) in parity_shard.iter_mut().zip(data_shard.iter()) {
                    *dst ^= mul_row[src as usize];
                }
            }
        }
        Ok(())
    }

    /// Returns `true` when parity shards match the encoded data shards.
    pub fn verify(&self, shards: &[Vec<u8>]) -> Result<bool> {
        if shards.len() != self.total_shards {
            return Err(G3fcError::FecCorrupted(format!(
                "expected {} shards, got {}",
                self.total_shards,
                shards.len()
            )));
        }
        let shard_len = shards[0].len();
        for s in shards {
            if s.len() != shard_len {
                return Err(G3fcError::FecCorrupted("inconsistent shard lengths".into()));
            }
        }

        let mut expected_parity = vec![0u8; shard_len];
        for p_idx in 0..self.parity_shards {
            expected_parity.fill(0);
            let row = &self.matrix[self.data_shards + p_idx];
            for (c, data_shard) in shards[..self.data_shards].iter().enumerate() {
                let coeff = row[c];
                if coeff == 0 {
                    continue;
                }
                let mul_row = &MUL_TABLE[coeff as usize];
                for (dst, &src) in expected_parity.iter_mut().zip(data_shard.iter()) {
                    *dst ^= mul_row[src as usize];
                }
            }
            if expected_parity != shards[self.data_shards + p_idx] {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Reconstructs missing (`None`) data shards (and parity shards if `!data_only`).
    pub fn reconstruct(&self, shards: &mut [Option<Vec<u8>>], data_only: bool) -> Result<()> {
        if shards.len() != self.total_shards {
            return Err(G3fcError::FecCorrupted(format!(
                "expected {} shards, got {}",
                self.total_shards,
                shards.len()
            )));
        }

        let mut present = Vec::with_capacity(self.data_shards);
        let mut shard_len = None;
        for (idx, slot) in shards.iter().enumerate() {
            if let Some(buf) = slot {
                match shard_len {
                    None => shard_len = Some(buf.len()),
                    Some(l) if l != buf.len() => {
                        return Err(G3fcError::FecCorrupted("inconsistent shard lengths".into()));
                    }
                    _ => {}
                }
                if present.len() < self.data_shards {
                    present.push(idx);
                }
            }
        }

        if present.len() < self.data_shards {
            return Err(G3fcError::TooManyMissingShards(format!(
                "need {} shards, only {} present",
                self.data_shards,
                present.len()
            )));
        }
        let shard_len = shard_len.unwrap_or(0);

        let all_data_present = (0..self.data_shards).all(|i| shards[i].is_some());
        if !all_data_present {
            let mut sub = Vec::with_capacity(self.data_shards);
            for &idx in &present {
                sub.push(self.matrix[idx].clone());
            }
            let inv = invert_square_matrix(sub)?;

            for c in 0..self.data_shards {
                if shards[c].is_some() {
                    continue;
                }
                let mut recovered = vec![0u8; shard_len];
                let inv_row = &inv[c];
                for (j, &src_idx) in present.iter().enumerate() {
                    let coeff = inv_row[j];
                    if coeff == 0 {
                        continue;
                    }
                    let mul_row = &MUL_TABLE[coeff as usize];
                    let src = shards[src_idx].as_ref().unwrap();
                    for (dst, &b) in recovered.iter_mut().zip(src.iter()) {
                        *dst ^= mul_row[b as usize];
                    }
                }
                shards[c] = Some(recovered);
            }
        }

        if !data_only {
            for p_idx in 0..self.parity_shards {
                let target_idx = self.data_shards + p_idx;
                if shards[target_idx].is_some() {
                    continue;
                }
                let mut parity = vec![0u8; shard_len];
                let row = &self.matrix[target_idx];
                for (c, slot) in shards[..self.data_shards].iter().enumerate() {
                    let coeff = row[c];
                    if coeff == 0 {
                        continue;
                    }
                    let mul_row = &MUL_TABLE[coeff as usize];
                    let data = slot.as_ref().unwrap();
                    for (dst, &b) in parity.iter_mut().zip(data.iter()) {
                        *dst ^= mul_row[b as usize];
                    }
                }
                shards[target_idx] = Some(parity);
            }
        }

        Ok(())
    }
}

/// Inverts an `n x n` matrix over `GF(2^8)` using Gauss-Jordan elimination.
fn invert_square_matrix(mut left: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
    let n = left.len();
    let mut right = vec![vec![0u8; n]; n];
    for (i, row) in right.iter_mut().enumerate() {
        row[i] = 1;
    }

    for r in 0..n {
        if left[r][r] == 0 {
            let found = left
                .iter()
                .enumerate()
                .skip(r + 1)
                .find_map(|(below, row)| (row[r] != 0).then_some(below));
            let swap_row = found.ok_or_else(|| {
                G3fcError::FecCorrupted("singular Reed-Solomon decoding matrix".into())
            })?;
            left.swap(r, swap_row);
            right.swap(r, swap_row);
        }

        let pivot = left[r][r];
        if pivot != 1 {
            let scale = INV_TABLE[pivot as usize];
            let mul_row = &MUL_TABLE[scale as usize];
            for c in 0..n {
                left[r][c] = mul_row[left[r][c] as usize];
                right[r][c] = mul_row[right[r][c] as usize];
            }
        }

        for row_idx in 0..n {
            if row_idx == r || left[row_idx][r] == 0 {
                continue;
            }
            let scale = left[row_idx][r];
            let mul_row = &MUL_TABLE[scale as usize];
            for c in 0..n {
                left[row_idx][c] ^= mul_row[left[r][c] as usize];
                right[row_idx][c] ^= mul_row[right[r][c] as usize];
            }
        }
    }

    Ok(right)
}
