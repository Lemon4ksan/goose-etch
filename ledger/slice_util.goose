// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Neutral zero-copy slice helpers, checked arithmetic, synchsafe decoding, and PRNG.
namespace etch_ledger;

import std;

const FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV_PRIME:        u64 = 0x0000_0100_0000_01B3;
const U64_MAX_VAL:      u64 = 0xFFFF_FFFF_FFFF_FFFF;

// Returns a checked sub-slice `src[start..end]`, or empty when out of range.
checkfree inline fn sub_bytes(src: const u8[:], start: i64, end: i64) -> const u8[:] {
    guard start >= 0 && start <= end && end <= src.len else {
        return src[..0];
    }
    return src[start..end];
}

// Checks `off + len <= limit` in u64 without wrap-around overflow.
// Defense(integer-overflow): uses subtraction against limit rather than addition. Cost: adding off and len directly wraps u64 on adversarial headers and admits out-of-bounds spans.
checkfree inline fn span_fits_u64(off: u64, len: u64, limit: u64) -> bool {
    guard off <= limit else { return false; }
    return len <= limit - off;
}

// Checks a u32 offset/length span against a slice length.
checkfree inline fn span_in_bounds(off: u32, len: u32, src_len: i64) -> bool {
    guard src_len >= 0 else { return false; }
    return span_fits_u64(off, len, src_len as! u64);
}

// Adds two u64 values, returning `(0, false)` on overflow.
checkfree fn add_u64_checked(a: u64, b: u64) -> u64, bool {
    guard a <= U64_MAX_VAL - b else { return 0, false; }
    return a + b, true;
}

// Mixes a single u64 word into an FNV-1a running hash.
checkfree inline fn hash_mix_u64(h: u64, v: u64) -> u64 {
    var acc = if h == 0 { FNV_OFFSET_BASIS } else { h };
    for shift in 8 {
        let b = (v >> ((shift * 8) as! u32)) & 0xFF;
        acc ^= b;
        acc *= FNV_PRIME;
    }
    return acc;
}

// Decodes a 4-byte ID3v2 synchsafe integer while rejecting any byte with MSB set.
// Defense(malformed-synchsafe): checks bit 7 on every byte before shifting. Cost: masking off bit 7 silently aliases corrupt frame lengths into valid ranges.
checkfree fn decode_synchsafe_strict(b0: u8, b1: u8, b2: u8, b3: u8) -> u32, bool {
    if ((b0 | b1 | b2 | b3) & 0x80) != 0 {
        return 0, false;
    }
    let val: u32 = ((b0 as u32) << 21)
        | ((b1 as u32) << 14)
        | ((b2 as u32) << 7)
        | b3;
    return val, true;
}

// Deterministic SplitMix64 PRNG state for seeded fuzzing and simulations.
struct RngState {
    s: u64 = 0,
}

// Initializes SplitMix64 state from a caller-provided seed.
checkfree inline fn rng_init(seed: u64) -> RngState {
    return RngState { s: seed };
}

// Advances SplitMix64 and returns the next pseudo-random u64.
fn rng_next_u64(r: RngState&) -> u64 {
    r.s += 0x9E37_79B9_7F4A_7C15;
    var z = r.s;
    z = (z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9;
    z = (z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB;
    return z ^ (z >> 31);
}

// Returns a pseudo-random integer in `[0, bound)` (returns 0 if `bound == 0`).
fn rng_range(r: RngState&, bound: u64) -> u64 {
    if bound == 0 { return 0; }
    return rng_next_u64(r) % bound;
}

// Writes a big-endian u32 into `dst` at `off`, returning false if out of bounds.
checkfree fn put_u32be(dst: u8[:], off: i64, v: u32) -> bool {
    guard off >= 0 && dst.len >= 4 && off <= dst.len - 4 else { return false; }
    dst[off] = ((v >> 24) & 0xFF) as! u8;
    dst[off + 1] = ((v >> 16) & 0xFF) as! u8;
    dst[off + 2] = ((v >> 8) & 0xFF) as! u8;
    dst[off + 3] = (v & 0xFF) as! u8;
    return true;
}

// Appends `n` zero bytes into caller buffer `out` if capacity permits.
fn append_zeros<B>(out: B&, n: i64) -> bool {
    guard n >= 0 && n <= out.cap - out.len else { return false; }
    for _ in n {
        out.push(0);
    }
    return true;
}

// Returns true when `needle` occurs anywhere inside `hay` (empty needle returns false).
checkfree fn bytes_contains(hay: const u8[:], needle: const u8[:]) -> bool {
    guard needle.len > 0 && hay.len >= needle.len else { return false; }
    let limit = hay.len - needle.len + 1;
    for i in limit {
        let seg = sub_bytes(hay, i, i + needle.len);
        if seg.len == needle.len && seg == needle {
            return true;
        }
    }
    return false;
}
