//! RS256 (RSASSA-PKCS1-v1_5 with SHA-256): the check of a signature only, which is what most
//! login services sign with. There is no private key here, so nothing has to run in constant
//! time. The whole padded block is built and compared; nothing of the signature is parsed.

use sha2::{Digest, Sha256};
use std::cmp::Ordering;

/// The DER words "this is a SHA-256 digest" (RFC 8017, 9.2).
const SHA256_INFO: [u8; 19] = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];

/// Numbers are lists of 64-bit words, the lowest first.
#[derive(Debug, Clone)]
pub struct RsaKey {
    n: Vec<u64>,
    e: u64,
    bytes: usize,
    /// -n^-1 mod 2^64, and R^2 mod n for R = 2^(64 * words).
    n0: u64,
    r2: Vec<u64>,
}

fn words_of(bytes: &[u8], words: usize) -> Vec<u64> {
    let mut out = vec![0u64; words];
    for (i, b) in bytes.iter().rev().enumerate() {
        out[i / 8] |= u64::from(*b) << (8 * (i % 8));
    }
    out
}

fn compare(a: &[u64], b: &[u64]) -> Ordering {
    a.iter().rev().cmp(b.iter().rev())
}

fn take_away(a: &mut [u64], b: &[u64]) {
    let mut borrow = false;
    for (x, y) in a.iter_mut().zip(b) {
        let (d, b1) = x.overflowing_sub(*y);
        let (d, b2) = d.overflowing_sub(u64::from(borrow));
        *x = d;
        borrow = b1 || b2;
    }
}

const fn split(v: u128) -> (u64, u64) {
    (v as u64, (v >> 64) as u64)
}

impl RsaKey {
    /// From the "n" and "e" of a JWK. None: not a key of 2048 to 8192 bits that can be used.
    pub fn new(n: &[u8], e: &[u8]) -> Option<Self> {
        let skip = n.iter().take_while(|b| **b == 0).count();
        let n = &n[skip..];
        let bits = n.len() * 8 - n.first().map_or(0, |b| b.leading_zeros() as usize);
        let e_skip = e.iter().take_while(|b| **b == 0).count();
        let e = &e[e_skip..];
        if !(2048..=8192).contains(&bits) || n.last().is_none_or(|b| b % 2 == 0) || e.is_empty() || e.len() > 8 {
            return None;
        }
        let e = e.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b));
        if e < 3 || e % 2 == 0 {
            return None;
        }
        let words = n.len().div_ceil(8);
        let bytes = n.len();
        let n = words_of(n, words);
        let mut inverse = 1u64;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inverse)));
        }
        let mut r2 = vec![0u64; words];
        r2[0] = 1;
        for _ in 0..words * 128 {
            let mut carry = 0;
            for w in &mut r2 {
                let next = *w >> 63;
                *w = (*w << 1) | carry;
                carry = next;
            }
            if carry == 1 || compare(&r2, &n) != Ordering::Less {
                take_away(&mut r2, &n);
            }
        }
        Some(Self { n, e, bytes, n0: inverse.wrapping_neg(), r2 })
    }

    /// a * b / R mod n (Montgomery), for a and b below n.
    fn mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let k = self.n.len();
        let mut t = vec![0u64; k + 2];
        for y in b {
            let mut carry = 0;
            for j in 0..k {
                (t[j], carry) = split(u128::from(t[j]) + u128::from(a[j]) * u128::from(*y) + u128::from(carry));
            }
            (t[k], t[k + 1]) = split(u128::from(t[k]) + u128::from(carry));
            let m = t[0].wrapping_mul(self.n0);
            (_, carry) = split(u128::from(t[0]) + u128::from(m) * u128::from(self.n[0]));
            for j in 1..k {
                (t[j - 1], carry) = split(u128::from(t[j]) + u128::from(m) * u128::from(self.n[j]) + u128::from(carry));
            }
            let (low, high) = split(u128::from(t[k]) + u128::from(carry));
            t[k - 1] = low;
            t[k] = t[k + 1] + high;
        }
        let over = t[k] != 0;
        t.truncate(k);
        if over || compare(&t, &self.n) != Ordering::Less {
            take_away(&mut t, &self.n);
        }
        t
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.bytes {
            return false;
        }
        let k = self.n.len();
        let s = words_of(signature, k);
        if compare(&s, &self.n) != Ordering::Less {
            return false;
        }
        let base = self.mul(&s, &self.r2);
        let mut power = base.clone();
        for bit in (0..self.e.ilog2()).rev() {
            power = self.mul(&power, &power);
            if (self.e >> bit) & 1 == 1 {
                power = self.mul(&power, &base);
            }
        }
        let mut one = vec![0u64; k];
        one[0] = 1;
        let opened = self.mul(&power, &one);

        let mut block = vec![0xff; self.bytes];
        let tail = self.bytes - SHA256_INFO.len() - 32;
        block[0] = 0;
        block[1] = 1;
        block[tail - 1] = 0;
        block[tail..tail + SHA256_INFO.len()].copy_from_slice(&SHA256_INFO);
        block[tail + SHA256_INFO.len()..].copy_from_slice(&Sha256::digest(message));
        opened == words_of(&block, k)
    }
}
