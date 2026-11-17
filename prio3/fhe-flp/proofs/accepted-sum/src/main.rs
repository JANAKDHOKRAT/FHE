//! Intermediate proof of the fresh, full-modulus sum, before masking or reduction.
//! Journal inputs must be reconstructed from the collector's authenticated state.
use risc0_zkvm::{guest::env, sha::{Impl, Sha256}};
use std::io::Read;

fn main() {
    let mut input = env::stdin();
    let mut word = [0u8; 8];
    let mut read_word = || {
        input.read_exact(&mut word).unwrap();
        u64::from_le_bytes(word)
    };
    let ring = usize::try_from(read_word()).unwrap();
    let blocks = usize::try_from(read_word()).unwrap();
    let count = usize::try_from(read_word()).unwrap();
    assert!(ring.is_power_of_two() && ring >= 8 && blocks > 0 && count > 0);
    let moduli = [read_word(), read_word(), read_word()];
    assert!(moduli.iter().all(|&q| (2..1 << 62).contains(&q)));
    let widths = moduli.map(|q| (q - 1).ilog2() as usize + 1);
    let bytes_per = widths.iter().sum::<usize>().checked_mul(ring).unwrap() / 8;
    let mut raw = vec![0; bytes_per.checked_mul(2).unwrap().checked_mul(blocks).unwrap()];
    let mut sum = vec![0u64; ring.checked_mul(6).unwrap().checked_mul(blocks).unwrap()];
    let mut statement = b"PINE fresh accepted gradient sum v1".to_vec();
    for v in [ring as u64, blocks as u64, count as u64].into_iter().chain(moduli) {
        statement.extend(v.to_le_bytes());
    }
    for _ in 0..count {
        input.read_exact(&mut raw).unwrap();
        statement.extend(Impl::hash_bytes(&raw).as_bytes());
        let mut bytes = raw.iter();
        let mut bits = 0u128;
        let mut held = 0;
        for (i, tower) in sum.chunks_exact_mut(ring).enumerate() {
            let modulus = moduli[i % 3];
            let width = widths[i % 3];
            for out in tower {
                while held < width {
                    bits |= u128::from(*bytes.next().unwrap()) << held;
                    held += 8;
                }
                let v = (bits & ((1u128 << width) - 1)) as u64;
                assert!(v < modulus);
                bits >>= width;
                held -= width;
                let s = *out + v;
                *out = if s >= modulus { s - modulus } else { s };
            }
        }
        assert!(held == 0 && bytes.next().is_none());
    }
    let mut sum_bytes = Vec::with_capacity(sum.len().checked_mul(8).unwrap());
    for residue in sum {
        sum_bytes.extend(residue.to_le_bytes());
    }
    statement.extend(Impl::hash_bytes(&sum_bytes).as_bytes());
    env::commit_slice(Impl::hash_bytes(&statement).as_bytes());
}
