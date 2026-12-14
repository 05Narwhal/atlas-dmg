// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! CRC-32 as zlib and UDIF use it (polynomial `0xEDB88320`, reflected), with
//! what a writer needs to keep a checksum right without reading the data
//! again.
//!
//! The register of a CRC is a remainder of polynomial division, so the CRC of
//! bytes that change is changed by a value that depends on the *difference*
//! only: for two messages of equal length, `crc(a) ^ crc(b)` is the same as
//! the CRC register of `a ^ b` started from zero ([`raw`]), pushed along by
//! the zero bytes that follow ([`shift`]). That is how a 512-byte change in
//! the middle of a 100 GiB image updates the image's checksum in a few
//! microseconds ([`changed`]), and how appended bytes extend one
//! ([`combine`]).

/// The reflected polynomial.
const POLY: u32 = 0xEDB8_8320;

/// Slicing-by-8 tables: `TABLES[0]` is the byte table.
static TABLES: [[u32; 256]; 8] = tables();

#[allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
const fn tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut i = 0;
    while i < 256 {
        let mut s = 1;
        while s < 8 {
            let prev = t[s - 1][i];
            t[s][i] = (prev >> 8) ^ t[0][(prev & 0xFF) as usize];
            s += 1;
        }
        i += 1;
    }
    t
}

fn table(slice: usize, index: u32) -> u32 {
    TABLES
        .get(slice)
        .and_then(|t| t.get((index & 0xFF) as usize))
        .copied()
        .unwrap_or(0)
}

/// Runs `data` through a CRC register that holds `state`.
#[must_use]
pub fn update(mut state: u32, data: &[u8]) -> u32 {
    let (blocks, rest) = data.as_chunks::<8>();
    for b in blocks {
        let lo = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) ^ state;
        let hi = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        state = table(7, lo)
            ^ table(6, lo >> 8)
            ^ table(5, lo >> 16)
            ^ table(4, lo >> 24)
            ^ table(3, hi)
            ^ table(2, hi >> 8)
            ^ table(1, hi >> 16)
            ^ table(0, hi >> 24);
    }
    for &byte in rest {
        state = table(0, state ^ u32::from(byte)) ^ (state >> 8);
    }
    state
}

/// The CRC-32 of `data`.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    !update(!0, data)
}

/// The register after `data`, started from zero and not inverted at the
/// end: the part of a CRC that depends on the bytes alone.
#[must_use]
pub fn raw(data: &[u8]) -> u32 {
    update(0, data)
}

/// Multiplies two elements of the CRC's field (`x^0` is bit 31).
fn mul(a: u32, b: u32) -> u32 {
    let mut a = a;
    let mut r = 0u32;
    for i in 0..32u32 {
        if (b >> 31u32.saturating_sub(i)) & 1 != 0 {
            r ^= a;
        }
        a = (a >> 1) ^ if a & 1 != 0 { POLY } else { 0 };
    }
    r
}

/// `x^(8 * 2^k)` for k in 0..64: what `2^k` zero bytes multiply a register by.
fn powers() -> &'static [u32; 64] {
    static POWERS: std::sync::OnceLock<[u32; 64]> = std::sync::OnceLock::new();
    POWERS.get_or_init(|| {
        let mut p = [0u32; 64];
        // x^8: one zero byte.
        let mut cur = 1u32 << 23;
        for slot in &mut p {
            *slot = cur;
            cur = mul(cur, cur);
        }
        p
    })
}

/// Pushes a register (or a CRC) along `zeros` zero bytes.
#[must_use]
pub fn shift(value: u32, zeros: u64) -> u32 {
    let mut r = value;
    let mut n = zeros;
    for p in powers() {
        if n == 0 {
            break;
        }
        if n & 1 != 0 {
            r = mul(r, *p);
        }
        n >>= 1;
    }
    r
}

/// The CRC of `a` followed by `b`, from their CRCs and the length of `b`.
#[must_use]
pub fn combine(crc_a: u32, crc_b: u32, len_b: u64) -> u32 {
    shift(crc_a, len_b) ^ crc_b
}

/// The CRC of a message after a part of it changed.
///
/// `crc` is the CRC of the whole message before. The changed part held bytes
/// whose [`raw`] value was `old_raw` and holds bytes whose value is
/// `new_raw`, and `bytes_after` bytes follow it.
#[must_use]
pub fn changed(crc: u32, old_raw: u32, new_raw: u32, bytes_after: u64) -> u32 {
    crc ^ shift(old_raw ^ new_raw, bytes_after)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(len: usize, seed: u32) -> Vec<u8> {
        let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(7);
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 8) as u8
            })
            .collect()
    }

    #[test]
    fn the_check_value_and_the_empty_message() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn slicing_agrees_with_the_byte_at_a_time_form() {
        for len in [0usize, 1, 7, 8, 9, 63, 64, 65, 1000, 4097] {
            let d = noise(len, len as u32);
            let mut s = !0u32;
            for &b in &d {
                s = table(0, s ^ u32::from(b)) ^ (s >> 8);
            }
            assert_eq!(crc32(&d), !s, "len {len}");
        }
    }

    #[test]
    fn combine_joins_two_crcs() {
        let d = noise(5000, 3);
        for cut in [0usize, 1, 8, 777, 4999, 5000] {
            let (a, b) = d.split_at(cut);
            assert_eq!(
                combine(crc32(a), crc32(b), b.len() as u64),
                crc32(&d),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn a_change_in_the_middle_updates_the_crc_without_the_rest() {
        let mut d = noise(100_000, 9);
        let before = crc32(&d);
        for (at, len) in [(0usize, 512usize), (777, 4096), (99_488, 512), (50_000, 1)] {
            let old_raw = raw(&d[at..at + len]);
            let new = noise(len, at as u32 + 1);
            let new_raw = raw(&new);
            let after_bytes = (d.len() - at - len) as u64;
            let want = {
                let mut e = d.clone();
                e[at..at + len].copy_from_slice(&new);
                crc32(&e)
            };
            let got = changed(crc32(&d), old_raw, new_raw, after_bytes);
            assert_eq!(got, want, "at {at} len {len}");
        }
        d[0] ^= 1;
        assert_ne!(crc32(&d), before);
    }

    #[test]
    fn shifting_by_a_huge_length_is_bounded() {
        // Does not loop over the length: 64 steps at most.
        let _ = shift(0x1234_5678, u64::MAX);
        assert_eq!(shift(0, 123_456_789), 0);
    }
}
