// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Freestanding, zero-heap RFC 1950 (zlib) and RFC 1951 (DEFLATE) bounded inflater.
namespace etch;

import std;
import core.types;
import core.encoding;

const ZLIB_MIN_LEN:    i64 = 6;
const ZLIB_CM_DEFLATE: u8  = 8;
const ZLIB_MAX_CINFO:  u8  = 7;
const ZLIB_FDICT_MASK: u8  = 0x20;
const ADLER_MOD:       u32 = 65521;
const ADLER_NMAX:      i64 = 5552;

const HUFF_MAX_BITS:       i64 = 15;
const HUFF_MAX_LITLEN:     i64 = 288;
const HUFF_MAX_DYN_LITLEN: i64 = 286;
const HUFF_MAX_DIST:       i64 = 32;
const HUFF_MAX_CL:         i64 = 19;

const CL_ORDER: u8[19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

const LEN_BASE: u16[29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13,
    15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
    67, 83, 99, 115, 131, 163, 195, 227, 258,
];

const LEN_EXTRA: u8[29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
    1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
    4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: u16[30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25,
    33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DIST_EXTRA: u8[30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3,
    4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
    9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];

// Computes the RFC 1950 Adler-32 checksum of `data` ("Wikipedia" -> 0x11E60398).
checkfree fn adler32(data: const u8[:]) -> u32 {
    var s1: u32 = 1;
    var s2: u32 = 0;
    let num_chunks = (data.len + ADLER_NMAX - 1) / ADLER_NMAX;
    for c in num_chunks {
        let pos = c * ADLER_NMAX;
        let end = min(pos + ADLER_NMAX, data.len);
        guard pos >= 0 && pos <= end && end <= data.len else { break; }
        for &b in data[pos..end] {
            s1 += b;
            s2 += s1;
        }
        s1 %= ADLER_MOD;
        s2 %= ADLER_MOD;
    }
    return (s2 << 16) | s1;
}

struct BitReader {
    pos:     i64 = 0,
    bit_buf: u64 = 0,
    bit_cnt: u32 = 0,
}

fn ensure_bits(br: BitReader&, src: const u8[:], n: u32) -> bool {
    var p = br.pos;
    while br.bit_cnt < n {
        guard p >= 0 && p < src.len else {
            br.pos = p;
            return false;
        }
        let b: u64 = src[p];
        br.bit_buf |= b << br.bit_cnt;
        br.bit_cnt += 8;
        p += 1;
    }
    br.pos = p;
    return true;
}

fn read_bits(br: BitReader&, src: const u8[:], n: u32) -> u32, bool {
    if n == 0 {
        return 0, true;
    }
    guard br.ensure_bits(src, n) else { return 0, false; }
    let mask: u64 = ((1 as u64) << n) - 1;
    let val:  u32 = (br.bit_buf & mask) as! u32;
    br.bit_buf >>= n;
    br.bit_cnt -= n;
    return val, true;
}

fn align_to_byte(br: BitReader&) {
    let drop: u32 = br.bit_cnt & 7;
    br.bit_buf >>= drop;
    br.bit_cnt -= drop;
    let unconsumed: i64 = br.bit_cnt >> 3;
    br.pos -= unconsumed;
    br.bit_buf = 0;
    br.bit_cnt = 0;
}

inline fn byte_pos(br: const BitReader&) -> i64 {
    return br.pos - (br.bit_cnt >> 3);
}

struct HuffTable {
    counts:  u16[16]  = [0; 16],
    symbols: u16[288] = [0; 288],
}

fn huff_build(h: HuffTable&, lengths: const u8[:], num_syms: i64) -> i32, i32, bool {
    guard num_syms >= 0 && num_syms <= lengths.len && num_syms <= h.symbols.len else {
        return 0, 0, false;
    }
    for i in 16 {
        h.counts[i] = 0;
    }
    var non_zero: i32 = 0;
    for i in num_syms {
        let l: i64 = lengths[i];
        guard l >= 0 && l < 16 else { return 0, 0, false; }
        h.counts[l] += 1;
        if l > 0 {
            non_zero += 1;
        }
    }

    if non_zero == 0 {
        return 1, 0, true;
    }

    var left: i32 = 1;
    for len in 1..16 {
        left <<= 1;
        left -= h.counts[len];
        if left < 0 {
            return left, non_zero, false;
        }
    }

    var offsets: u16[16] = [0; 16];
    for len in 1..15 {
        offsets[len + 1] = offsets[len] + h.counts[len];
    }

    for sym in num_syms {
        let l: i64 = lengths[sym];
        guard l >= 0 && l < 16 else { return left, non_zero, false; }
        if l != 0 {
            let off: i64 = offsets[l];
            guard off >= 0 && off < h.symbols.len else { return left, non_zero, false; }
            h.symbols[off] = sym as! u16;
            offsets[l] += 1;
        }
    }
    return left, non_zero, true;
}

fn huff_decode(h: const HuffTable&, br: BitReader&, src: const u8[:]) -> u16, Status {
    var code:  i32 = 0;
    var first: i32 = 0;
    var index: i32 = 0;
    for len in 1..16 {
        let bit, ok = br.read_bits(src, 1);
        guard ok else { return 0, Status.NeedMore; }
        code |= (bit as! i32);
        let count = h.counts[len] as i32;
        if code - count < first {
            let sym_idx: i64 = index + (code - first);
            guard sym_idx >= 0 && sym_idx < h.symbols.len else {
                return 0, Status.CorruptedData;
            }
            return h.symbols[sym_idx], Status.Ok;
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return 0, Status.CorruptedData;
}

fn huff_init_fixed(litlen: HuffTable&, dist: HuffTable&) {
    var lens: u8[288] = [0; 288];
    for i in 0..144 {
        lens[i] = 8;
    }
    for i in 144..256 {
        lens[i] = 9;
    }
    for i in 256..280 {
        lens[i] = 7;
    }
    for i in 280..288 {
        lens[i] = 8;
    }
    let _, _, _ = litlen.huff_build(lens[..], HUFF_MAX_LITLEN);

    var dlens: u8[32] = [5; 32];
    let _, _, _ = dist.huff_build(dlens[..], HUFF_MAX_DIST);
}

fn inflate_stored<B>(br: BitReader&, src: const u8[:], out: B&, limit_len: i64) -> Status {
    br.align_to_byte();
    guard br.pos >= 0 && src.len >= 4 && br.pos <= src.len - 4 else {
        return Status.NeedMore;
    }
    let len_u16, _ = read_u16le(src, br.pos);
    let nlen_u16, _ = read_u16le(src, br.pos + 2);
    br.pos += 4;
    guard (len_u16 ^ 0xFFFF) == nlen_u16 else { return Status.CorruptedData; }

    let len: i64 = len_u16;
    guard len <= limit_len - out.len else { return Status.BufferTooSmall; }
    let p = br.pos;
    guard p >= 0 && len <= src.len - p else { return Status.NeedMore; }
    if len > 0 {
        let end = p + len;
        guard p <= end && end <= src.len else { return Status.NeedMore; }
        out.append(src[p..end]);
        br.pos = end;
    }
    return Status.Ok;
}

fn inflate_dynamic_tables(
    br:     BitReader&,
    src:    const u8[:],
    litlen: HuffTable&,
    dist:   HuffTable&,
) -> Status {
    let hlit_bits, ok1 = br.read_bits(src, 5);
    guard ok1 else { return Status.NeedMore; }
    let hdist_bits, ok2 = br.read_bits(src, 5);
    guard ok2 else { return Status.NeedMore; }
    let hclen_bits, ok3 = br.read_bits(src, 4);
    guard ok3 else { return Status.NeedMore; }

    let hlit:  i64 = (hlit_bits as i64) + 257;
    let hdist: i64 = (hdist_bits as i64) + 1;
    let hclen: i64 = (hclen_bits as i64) + 4;
    guard hlit <= HUFF_MAX_DYN_LITLEN && hdist <= HUFF_MAX_DIST && hclen <= HUFF_MAX_CL else {
        return Status.CorruptedData;
    }

    var cl_lens: u8[19] = [0; 19];
    for i in hclen {
        let v, ok = br.read_bits(src, 3);
        guard ok else { return Status.NeedMore; }
        let ord: i64 = CL_ORDER[i];
        guard ord >= 0 && ord < 19 else { return Status.CorruptedData; }
        cl_lens[ord] = v as! u8;
    }

    var cl = HuffTable { .. };
    let cl_left, cl_nz, cl_ok = cl.huff_build(cl_lens[..], HUFF_MAX_CL);
    guard cl_ok && cl_nz > 0 && (cl_left == 0 || cl_nz == 1) else {
        return Status.CorruptedData;
    }

    var lens: u8[320] = [0; 320];
    let total_lens: i64 = hlit + hdist;
    var idx: i64 = 0;
    while idx < total_lens {
        let sym, cst = cl.huff_decode(br, src);
        guard cst.ok() else { return cst; }
        if sym < 16 {
            guard idx >= 0 && idx < 320 else { return Status.CorruptedData; }
            lens[idx] = sym as! u8;
            idx += 1;
        } else {
            var rep_val: u8  = 0;
            var rep_cnt: i64 = 0;
            if sym == 16 {
                guard idx > 0 && idx - 1 < 320 else { return Status.CorruptedData; }
                rep_val = lens[idx - 1];
                let extra, ok = br.read_bits(src, 2);
                guard ok else { return Status.NeedMore; }
                rep_cnt = 3 + (extra as i64);
            } else if sym == 17 {
                let extra, ok = br.read_bits(src, 3);
                guard ok else { return Status.NeedMore; }
                rep_cnt = 3 + (extra as i64);
            } else if sym == 18 {
                let extra, ok = br.read_bits(src, 7);
                guard ok else { return Status.NeedMore; }
                rep_cnt = 11 + (extra as i64);
            } else {
                return Status.CorruptedData;
            }
            guard idx + rep_cnt <= total_lens && idx + rep_cnt <= 320 else {
                return Status.CorruptedData;
            }
            for _ in rep_cnt {
                guard idx >= 0 && idx < 320 else { return Status.CorruptedData; }
                lens[idx] = rep_val;
                idx += 1;
            }
        }
    }

    guard lens[256] > 0 else { return Status.CorruptedData; }
    guard hlit >= 0 && hlit <= total_lens && total_lens <= 320 else {
        return Status.CorruptedData;
    }

    let ll_left, ll_nz, ll_ok = litlen.huff_build(lens[..hlit], hlit);
    guard ll_ok && ll_nz > 0 && (ll_left == 0 || ll_nz == 1) else {
        return Status.CorruptedData;
    }

    let d_left, d_nz, d_ok = dist.huff_build(lens[hlit..total_lens], hdist);
    guard d_ok && (d_left == 0 || d_nz <= 1) else {
        return Status.CorruptedData;
    }
    return Status.Ok;
}

fn inflate_huffman_block<B>(
    br:        BitReader&,
    src:       const u8[:],
    litlen:    const HuffTable&,
    dist:      const HuffTable&,
    out:       B&,
    saved_len: i64,
    limit_len: i64,
) -> Status {
    loop {
        let sym, st = litlen.huff_decode(br, src);
        guard st.ok() else { return st; }

        if sym < 256 {
            guard 1 <= limit_len - out.len else { return Status.BufferTooSmall; }
            out.push(sym as! u8);
            continue;
        }
        if sym == 256 {
            return Status.Ok;
        }

        let lidx: i64 = (sym as i64) - 257;
        guard lidx >= 0 && lidx < 29 else { return Status.CorruptedData; }
        let lextra: u32 = LEN_EXTRA[lidx];
        let lbits, ok_l = br.read_bits(src, lextra);
        guard ok_l else { return Status.NeedMore; }
        let match_len: i64 = (LEN_BASE[lidx] as i64) + (lbits as i64);

        let dsym, dst_st = dist.huff_decode(br, src);
        guard dst_st.ok() else { return dst_st; }
        let didx: i64 = dsym;
        guard didx >= 0 && didx < 30 else { return Status.CorruptedData; }
        let dextra: u32 = DIST_EXTRA[didx];
        let dbits, ok_d = br.read_bits(src, dextra);
        guard ok_d else { return Status.NeedMore; }
        let match_dist: i64 = (DIST_BASE[didx] as i64) + (dbits as i64);

        guard match_dist > 0 && match_dist <= out.len - saved_len else {
            return Status.CorruptedData;
        }
        guard match_len <= limit_len - out.len else { return Status.BufferTooSmall; }

        for _ in match_len {
            let src_i = out.len - match_dist;
            guard src_i >= 0 && src_i >= saved_len && src_i < out.len && out.len < out.cap else {
                return Status.CorruptedData;
            }
            out.push(out[src_i]);
        }
    }
    return Status.Ok;
}

fn inflate_deflate_blocks<B>(
    src:       const u8[:],
    out:       B&,
    saved_len: i64,
    limit_len: i64,
) -> i64, Status {
    var br = BitReader { .. };
    var litlen = HuffTable { .. };
    var dist = HuffTable { .. };

    loop {
        let bfinal, ok_f = br.read_bits(src, 1);
        guard ok_f else { return 0, Status.NeedMore; }
        let btype, ok_t = br.read_bits(src, 2);
        guard ok_t else { return 0, Status.NeedMore; }

        var st = Status.Ok;
        if btype == 0 {
            st = inflate_stored(br, src, out, limit_len);
        } else if btype == 1 {
            huff_init_fixed(litlen, dist);
            st = inflate_huffman_block(br, src, litlen, dist, out, saved_len, limit_len);
        } else if btype == 2 {
            st = inflate_dynamic_tables(br, src, litlen, dist);
            if st.ok() {
                st = inflate_huffman_block(br, src, litlen, dist, out, saved_len, limit_len);
            }
        } else {
            return 0, Status.CorruptedData;
        }

        guard st.ok() else { return 0, st; }
        if bfinal != 0 {
            break;
        }
    }
    return br.byte_pos(), Status.Ok;
}

checkfree fn zlib_check_header(cmf: u8, flg: u8) -> Status {
    let hdr: u16 = ((cmf as u16) << 8) | flg;
    guard (hdr % 31) == 0 else { return Status.InvalidFormat; }
    let cm = cmf & 0x0F;
    guard cm == ZLIB_CM_DEFLATE else { return Status.UnsupportedFormat; }
    let cinfo = cmf >> 4;
    guard cinfo <= ZLIB_MAX_CINFO else { return Status.InvalidFormat; }
    guard (flg & ZLIB_FDICT_MASK) == 0 else { return Status.UnsupportedFormat; }
    return Status.Ok;
}

// Decompresses a raw RFC 1951 DEFLATE stream (`src`) into `out`,
// enforcing `max_out` and `out.cap` (bomb protection -> `Status.BufferTooSmall`).
// Rolls back `out` via `defer` on any error.
//
// Example:
//   // Stored block [0x01, 0x05, 0x00, 0xFA, 0xFF, 'h', 'e', 'l', 'l', 'o'] -> appends "hello", Status.Ok
fn deflate_inflate<B>(src: const u8[:], out: B&, max_out: i64) -> Status {
    guard max_out >= 0 else { return Status.BufferTooSmall; }
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    let limit_len = saved_len + min(out.cap - saved_len, max_out);
    let _, st = inflate_deflate_blocks(src, out, saved_len, limit_len);
    guard st.ok() else { return st; }

    committed = true;
    return Status.Ok;
}

// Decompresses an RFC 1950 zlib stream (CMF/FLG header + DEFLATE + Adler-32 trailer) into `out`,
// enforcing `max_out` and `out.cap` (bomb protection -> `Status.BufferTooSmall`).
// Rolls back `out` via `defer` on any error.
//
// Example:
//   // zlib("hello") -> appends "hello", verifies Adler-32, returns Status.Ok
fn zlib_inflate<B>(src: const u8[:], out: B&, max_out: i64) -> Status {
    guard max_out >= 0 else { return Status.BufferTooSmall; }
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    guard src.len >= ZLIB_MIN_LEN else {
        if src.len >= 2 {
            let hdr_st = zlib_check_header(src[0], src[1]);
            if !hdr_st.ok() {
                return hdr_st;
            }
        }
        return Status.NeedMore;
    }

    let hdr_st = zlib_check_header(src[0], src[1]);
    guard hdr_st.ok() else { return hdr_st; }

    let limit_len = saved_len + min(out.cap - saved_len, max_out);
    let end_off, st = inflate_deflate_blocks(src[2..], out, saved_len, limit_len);
    guard st.ok() else { return st; }

    let adler_off = 2 + end_off;
    guard adler_off >= 2 && src.len >= 4 && adler_off <= src.len - 4 else {
        return Status.NeedMore;
    }
    let expected, _ = read_u32be(src, adler_off);
    guard saved_len >= 0 && saved_len <= out.len else { return Status.CorruptedData; }
    let actual = adler32(out[saved_len..]);
    guard actual == expected else { return Status.CorruptedData; }

    committed = true;
    return Status.Ok;
}
