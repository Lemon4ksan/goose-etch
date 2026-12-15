// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Freestanding character encodings, synchsafe integers, BE/LE binary helpers,
// slice/streaming Base64, and IEEE + Ogg CRC-32 lookup tables.
namespace etch;

import std;
import core.types;

const CP1251_ASCII_LIMIT:      u8  = 0x80;
const CP1251_HIGH_MASK:        u8  = 0x7F;
const CP1251_CYRILLIC_MIN:     u8  = 0xC0;
const CP1251_IO_UPPER:         u8  = 0xA8;
const CP1251_IO_LOWER:         u8  = 0xB8;
const CP1251_REPLACEMENT_CHAR: u16 = 0xFFFD;

const UTF8_2BYTE_MAX:        u16 = 0x07FF;
const UTF8_2BYTE_LEAD:       u8  = 0xC0;
const UTF8_3BYTE_LEAD:       u8  = 0xE0;
const UTF8_4BYTE_LEAD:       u8  = 0xF0;
const UTF8_CONT_TAG:         u8  = 0x80;
const UTF8_DATA_MASK:        u16 = 0x3F;
const UTF8_LATIN1_LEAD_LO:   u8  = 0xC2;
const UTF8_LATIN1_LEAD_HI:   u8  = 0xC3;
const UTF8_LATIN1_LEAD_MASK: u8  = 0x03;

const UTF8_STATE_ACCEPT: u8 = 0;
const UTF8_STATE_TAIL1:  u8 = 1;
const UTF8_STATE_TAIL2:  u8 = 2;
const UTF8_STATE_TAIL3:  u8 = 3;
const UTF8_STATE_E0:     u8 = 4;
const UTF8_STATE_ED:     u8 = 5;
const UTF8_STATE_F0:     u8 = 6;
const UTF8_STATE_F4:     u8 = 7;
const UTF8_STATE_ERROR:  u8 = 8;
const UTF8_STATE_MASK:   u8 = 0x07;

const MOJIBAKE_MIN_ADJACENT_RUN:  i64 = 2;
const MOJIBAKE_MIN_CLUSTER_COUNT: i64 = 3;

const SYNCHSAFE_MAX_U32:   u32 = 0x0FFFFFFF;
const SYNCHSAFE_MSB_MASK:  u8  = 0x80;
const SYNCHSAFE_DATA_MASK: u32 = 0x7F;

// Official Windows-1251 mapping for bytes 0x80..0xFF to Unicode BMP code points.
// Undefined slot 0x98 maps to U+FFFD (REPLACEMENT CHARACTER).
const CP1251_TO_UNICODE: u16[128] = [
    // 0x80..0x8F
    0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021,
    0x20AC, 0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F,
    // 0x90..0x9F (0x98 undefined -> U+FFFD)
    0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    CP1251_REPLACEMENT_CHAR, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F,
    // 0xA0..0xAF (0xA8 = Ё, 0xAB = «)
    0x00A0, 0x040E, 0x045E, 0x0408, 0x00A4, 0x0490, 0x00A6, 0x00A7,
    0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
    // 0xB0..0xBF (0xB8 = ё, 0xBB = »)
    0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7,
    0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455, 0x0457,
    // 0xC0..0xCF (А..П)
    0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417,
    0x0418, 0x0419, 0x041A, 0x041B, 0x041C, 0x041D, 0x041E, 0x041F,
    // 0xD0..0xDF (Р..Я)
    0x0420, 0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427,
    0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F,
    // 0xE0..0xEF (а..п)
    0x0430, 0x0431, 0x0432, 0x0433, 0x0434, 0x0435, 0x0436, 0x0437,
    0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F,
    // 0xF0..0xFF (р..я)
    0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447,
    0x0448, 0x0449, 0x044A, 0x044B, 0x044C, 0x044D, 0x044E, 0x044F,
];

// RFC 3629 lead-byte transition table for bytes 0x80..0xFF.
const UTF8_LEAD_STATE: u8[128] = [
    // 0x80..0xBF: unexpected continuation bytes
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    // 0xC0..0xC1: overlong 2-byte leads; 0xC2..0xDF: valid 2-byte leads
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1,
    UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1,
    UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1,
    UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1,
    UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1,
    UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1,
    UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1,
    UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL1,
    // 0xE0..0xEF: 3-byte leads
    UTF8_STATE_E0, UTF8_STATE_TAIL2, UTF8_STATE_TAIL2, UTF8_STATE_TAIL2,
    UTF8_STATE_TAIL2, UTF8_STATE_TAIL2, UTF8_STATE_TAIL2, UTF8_STATE_TAIL2,
    UTF8_STATE_TAIL2, UTF8_STATE_TAIL2, UTF8_STATE_TAIL2, UTF8_STATE_TAIL2,
    UTF8_STATE_TAIL2, UTF8_STATE_ED, UTF8_STATE_TAIL2, UTF8_STATE_TAIL2,
    // 0xF0..0xF4: 4-byte leads; 0xF5..0xFF: above U+10FFFF
    UTF8_STATE_F0, UTF8_STATE_TAIL3, UTF8_STATE_TAIL3, UTF8_STATE_TAIL3,
    UTF8_STATE_F4, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
    UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR, UTF8_STATE_ERROR,
];

const UTF8_CONT_LO: u8[8] = [0x00, 0x80, 0x80, 0x80, 0xA0, 0x80, 0x90, 0x80];
const UTF8_CONT_HI: u8[8] = [0x7F, 0xBF, 0xBF, 0xBF, 0xBF, 0x9F, 0xBF, 0x8F];
const UTF8_CONT_NEXT: u8[8] = [
    UTF8_STATE_ACCEPT, UTF8_STATE_ACCEPT, UTF8_STATE_TAIL1, UTF8_STATE_TAIL2,
    UTF8_STATE_TAIL1, UTF8_STATE_TAIL1, UTF8_STATE_TAIL2, UTF8_STATE_TAIL2,
];

enum Utf16Endian {
    Little,
    Big,
}

enum Utf16Bom {
    Auto,
    Omit,
    Write,
}

enum Utf16Null {
    Omit,
    Write,
}

// Converts an ASCII uppercase byte to lowercase; returns all other bytes unchanged.
checkfree inline fn ascii_lower(b: u8) -> u8 {
    if b >= 'A' && b <= 'Z' {
        return b + 32;
    }
    return b;
}

// Returns true iff `a` and `b` match case-insensitively across ASCII letters.
checkfree fn ascii_ieq(a: const u8[:], b: const u8[:]) -> bool {
    guard a.len == b.len else { return false; }
    for i in a.len {
        if ascii_lower(a[i]) != ascii_lower(b[i]) {
            return false;
        }
    }
    return true;
}

// Truncates `s` before its first NUL (0x00) byte.
checkfree fn trim_before_nul(s: const u8[:]) -> const u8[:] {
    for i in s.len {
        if s[i] == 0 {
            return s[..i];
        }
    }
    return s;
}

// Cuts `s` at its first NUL (0x00) byte and trims leading and trailing ASCII whitespace.
//
// Example:
//   trim_ascii_nul("  Artist \r\n\0junk") == "Artist"
checkfree fn trim_ascii_nul(s: const u8[:]) -> const u8[:] {
    let before_nul = trim_before_nul(s);
    var start: i64 = 0;
    for i in before_nul.len {
        let ch = before_nul[i];
        if ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' {
            break;
        }
        start = i + 1;
    }
    var end = before_nul.len;
    for i in before_nul.len {
        let idx = before_nul.len - 1 - i;
        guard idx >= start && idx < before_nul.len else { break; }
        let ch = before_nul[idx];
        if ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' {
            break;
        }
        end = idx;
    }
    guard start >= 0 && start <= end && end <= before_nul.len else { return ""; }
    return before_nul[start..end];
}

// Returns true when `s` contains any non-ASCII byte (>= 0x80).
checkfree fn has_non_ascii(s: const u8[:]) -> bool {
    for b in s {
        if b >= 0x80 {
            return true;
        }
    }
    return false;
}

// Returns true when `buf` starts with `prefix`.
checkfree fn has_prefix(buf: const u8[:], prefix: const u8[:]) -> bool {
    guard buf.len >= prefix.len else { return false; }
    for i in prefix.len {
        if buf[i] != prefix[i] {
            return false;
        }
    }
    return true;
}

// Returns true when non-empty `buf` is strictly shorter than `sig` and matches its prefix.
checkfree fn is_partial_prefix(buf: const u8[:], sig: const u8[:]) -> bool {
    guard buf.len > 0 && buf.len < sig.len else { return false; }
    for i in buf.len {
        if buf[i] != sig[i] {
            return false;
        }
    }
    return true;
}

// Parses ASCII unsigned decimal integer clamped to 0..65535 from `s` starting at `pos`.
fn parse_u16_dec(s: const u8[:], pos: i64&) -> u16, bool {
    let p: i64 = pos;
    var i = if p < 0 { 0 } else { min(p, s.len) };
    for k in i..s.len {
        let b = s[k];
        if b != ' ' && b != '\t' {
            break;
        }
        i = k + 1;
    }
    var val: u32 = 0;
    var saw = false;
    for k in i..s.len {
        let b = s[k];
        if b < '0' || b > '9' {
            break;
        }
        saw = true;
        val = val * 10 + (b - '0');
        if val > 65535 {
            val = 65535;
        }
        i = k + 1;
    }
    pos = i;
    guard saw else { return 0, false; }
    return val as! u16, true;
}

// Parses `"num/total"` or `"num"` ASCII unsigned integer pairs clamped to `u16`.
fn parse_u16_pair(s: const u8[:]) -> u16, u16, bool {
    var pos: i64 = 0;
    let first, ok1 = parse_u16_dec(s, pos);
    guard ok1 else { return 0, 0, false; }
    let start = if pos < 0 { 0 } else { min(pos, s.len) };
    var sep_pos = start;
    for k in start..s.len {
        let b = s[k];
        if b != ' ' && b != '\t' {
            break;
        }
        sep_pos = k + 1;
    }
    var second: u16 = 0;
    if sep_pos >= 0 && sep_pos < s.len && s[sep_pos] == '/' {
        pos = sep_pos + 1;
        let s2, ok2 = parse_u16_dec(s, pos);
        if ok2 {
            second = s2;
        }
    }
    return first, second, true;
}

// Appends unsigned decimal representation of `v` into bounded buffer `out`.
fn push_u16_dec<B>(out: B&, v: u16) -> bool {
    if v == 0 {
        guard out.cap - out.len >= 1 else { return false; }
        out.push('0');
        return true;
    }
    var tmp: u8[5] = [0; 5];
    var len: i64   = 0;
    var n:   u16   = v;
    while n > 0 && len < 5 {
        tmp[len] = ('0' + (n % 10)) as! u8;
        n /= 10;
        len += 1;
    }
    guard out.cap - out.len >= len else { return false; }
    for i in len {
        let idx = len - 1 - i;
        guard idx >= 0 && idx < 5 else { return false; }
        out.push(tmp[idx]);
    }
    return true;
}

// Formats `"num/total"` (or `"num"` if `total == 0`) into cleared bounded buffer `out`.
fn format_u16_pair<B>(out: B&, num: u16, total: u16) -> bool {
    out.clear();
    guard push_u16_dec(out, num) else { return false; }
    if total > 0 {
        guard out.cap - out.len >= 1 else {
            out.clear();
            return false;
        }
        out.push('/');
        guard push_u16_dec(out, total) else {
            out.clear();
            return false;
        }
    }
    return true;
}

// Validates that `src` is strict RFC 3629 UTF-8.
// Rejects overlong sequences, UTF-16 surrogates (U+D800..U+DFFF), code points > U+10FFFF,
// unexpected continuation bytes, and truncated multi-byte sequences.
//
// Example:
//   is_valid_utf8("Привет")                == true
//   is_valid_utf8([0xED, 0xA0, 0x80])      == false  // U+D800 surrogate
//   is_valid_utf8([0xC0, 0xAF])            == false  // overlong '/'
//   is_valid_utf8([0xF4, 0x90, 0x80, 0x80]) == false // > U+10FFFF
checkfree fn is_valid_utf8(src: const u8[:]) -> bool {
    var state: u8 = UTF8_STATE_ACCEPT;
    for b in src {
        if state == UTF8_STATE_ACCEPT {
            if b < CP1251_ASCII_LIMIT {
                continue;
            }
            state = UTF8_LEAD_STATE[b & CP1251_HIGH_MASK];
            if state == UTF8_STATE_ERROR {
                return false;
            }
        } else {
            if b < UTF8_CONT_LO[state & UTF8_STATE_MASK] || b > UTF8_CONT_HI[state & UTF8_STATE_MASK] {
                return false;
            }
            state = UTF8_CONT_NEXT[state & UTF8_STATE_MASK];
        }
    }
    return state == UTF8_STATE_ACCEPT;
}

// Encodes Unicode scalar `cp` as UTF-8 and appends it to bounded buffer `out`.
// Surrogates (U+D800..U+DFFF) are replaced with U+FFFD; values > U+10FFFF return false.
fn push_codepoint_utf8<B>(var cp: u32, out: B&) -> bool {
    if cp >= 0xD800 && cp <= 0xDFFF {
        cp = 0xFFFD;
    }
    if cp <= 0x7F {
        guard out.cap - out.len >= 1 else { return false; }
        out.push(cp as! u8);
        return true;
    }
    if cp <= 0x7FF {
        guard out.cap - out.len >= 2 else { return false; }
        out.push((0xC0 | (cp >> 6)) as! u8);
        out.push((0x80 | (cp & 0x3F)) as! u8);
        return true;
    }
    if cp <= 0xFFFF {
        guard out.cap - out.len >= 3 else { return false; }
        out.push((0xE0 | (cp >> 12)) as! u8);
        out.push((0x80 | ((cp >> 6) & 0x3F)) as! u8);
        out.push((0x80 | (cp & 0x3F)) as! u8);
        return true;
    }
    guard cp <= 0x10FFFF else { return false; }
    guard out.cap - out.len >= 4 else { return false; }
    out.push((0xF0 | (cp >> 18)) as! u8);
    out.push((0x80 | ((cp >> 12) & 0x3F)) as! u8);
    out.push((0x80 | ((cp >> 6) & 0x3F)) as! u8);
    out.push((0x80 | (cp & 0x3F)) as! u8);
    return true;
}

// Decodes ISO-8859-1 (Latin-1) bytes `src` to UTF-8 and appends to `out`.
// Rolls back `out` via `defer` if `out.cap` would be exceeded.
//
// Example:
//   // [0x43, 0x61, 0x66, 0xE9] -> appends "Café", returns true
fn latin1_to_utf8<B>(src: const u8[:], out: B&) -> bool {
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }
    for b in src {
        if b < 0x80 {
            guard out.cap - out.len >= 1 else { return false; }
            out.push(b);
        } else {
            guard out.cap - out.len >= 2 else { return false; }
            out.push(0xC0 | (b >> 6));
            out.push(0x80 | (b & 0x3F));
        }
    }
    committed = true;
    return true;
}

// Encodes a 28-bit unsigned integer into 4 synchsafe bytes (MSB clear in every byte).
// Returns `false` if `val > SYNCHSAFE_MAX_U32`.
//
// Example:
//   let raw, ok = synchsafe_encode_u32(257); // ok == true, raw == [0x00, 0x00, 0x02, 0x01]
checkfree fn synchsafe_encode_u32(val: u32) -> u8[4], bool {
    guard val <= SYNCHSAFE_MAX_U32 else { return [0, 0, 0, 0], false; }
    let b0: u8 = ((val >> 21) & SYNCHSAFE_DATA_MASK) as! u8;
    let b1: u8 = ((val >> 14) & SYNCHSAFE_DATA_MASK) as! u8;
    let b2: u8 = ((val >> 7) & SYNCHSAFE_DATA_MASK) as! u8;
    let b3: u8 = (val & SYNCHSAFE_DATA_MASK) as! u8;
    return [b0, b1, b2, b3], true;
}

// Decodes a 4-byte 28-bit synchsafe integer from `b[0..4]`.
// Returns `false` if `b.len < 4` or any byte has bit 7 set.
checkfree fn synchsafe_decode_u32(b: const u8[:]) -> u32, bool {
    guard b.len >= 4 else { return 0, false; }
    let b0 = b[0];
    let b1 = b[1];
    let b2 = b[2];
    let b3 = b[3];
    guard ((b0 | b1 | b2 | b3) & SYNCHSAFE_MSB_MASK) == 0 else { return 0, false; }
    let w0: u32 = b0;
    let w1: u32 = b1;
    let w2: u32 = b2;
    let w3: u32 = b3;
    return (w0 << 21) | (w1 << 14) | (w2 << 7) | w3, true;
}

checkfree fn read_u16be(buf: const u8[:], off: i64) -> u16, bool {
    guard off >= 0 && buf.len >= 2 && off <= buf.len - 2 else { return 0, false; }
    let b0: u16 = buf[off];
    let b1: u16 = buf[off + 1];
    return (b0 << 8) | b1, true;
}

checkfree fn read_u16le(buf: const u8[:], off: i64) -> u16, bool {
    guard off >= 0 && buf.len >= 2 && off <= buf.len - 2 else { return 0, false; }
    let b0: u16 = buf[off];
    let b1: u16 = buf[off + 1];
    return b0 | (b1 << 8), true;
}

checkfree fn read_u24be(buf: const u8[:], off: i64) -> u32, bool {
    guard off >= 0 && buf.len >= 3 && off <= buf.len - 3 else { return 0, false; }
    let b0: u32 = buf[off];
    let b1: u32 = buf[off + 1];
    let b2: u32 = buf[off + 2];
    return (b0 << 16) | (b1 << 8) | b2, true;
}

checkfree fn read_u32be(buf: const u8[:], off: i64) -> u32, bool {
    guard off >= 0 && buf.len >= 4 && off <= buf.len - 4 else { return 0, false; }
    let b0: u32 = buf[off];
    let b1: u32 = buf[off + 1];
    let b2: u32 = buf[off + 2];
    let b3: u32 = buf[off + 3];
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3, true;
}

checkfree fn read_u32le(buf: const u8[:], off: i64) -> u32, bool {
    guard off >= 0 && buf.len >= 4 && off <= buf.len - 4 else { return 0, false; }
    let b0: u32 = buf[off];
    let b1: u32 = buf[off + 1];
    let b2: u32 = buf[off + 2];
    let b3: u32 = buf[off + 3];
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24), true;
}

checkfree fn read_u64be(buf: const u8[:], off: i64) -> u64, bool {
    guard off >= 0 && buf.len >= 8 && off <= buf.len - 8 else { return 0, false; }
    let hi, _ = read_u32be(buf, off);
    let lo, _ = read_u32be(buf, off + 4);
    return ((hi as u64) << 32) | lo, true;
}

checkfree fn read_u64le(buf: const u8[:], off: i64) -> u64, bool {
    guard off >= 0 && buf.len >= 8 && off <= buf.len - 8 else { return 0, false; }
    let lo, _ = read_u32le(buf, off);
    let hi, _ = read_u32le(buf, off + 4);
    return lo | ((hi as u64) << 32), true;
}

checkfree fn patch_u16be(buf: u8[:], off: i64, val: u16) -> bool {
    guard off >= 0 && buf.len >= 2 && off <= buf.len - 2 else { return false; }
    buf[off] = ((val >> 8) & 0xFF) as! u8;
    buf[off + 1] = (val & 0xFF) as! u8;
    return true;
}

checkfree fn patch_u16le(buf: u8[:], off: i64, val: u16) -> bool {
    guard off >= 0 && buf.len >= 2 && off <= buf.len - 2 else { return false; }
    buf[off] = (val & 0xFF) as! u8;
    buf[off + 1] = ((val >> 8) & 0xFF) as! u8;
    return true;
}

checkfree fn patch_u24be(buf: u8[:], off: i64, val: u32) -> bool {
    guard val <= 0xFFFFFF else { return false; }
    guard off >= 0 && buf.len >= 3 && off <= buf.len - 3 else { return false; }
    buf[off] = ((val >> 16) & 0xFF) as! u8;
    buf[off + 1] = ((val >> 8) & 0xFF) as! u8;
    buf[off + 2] = (val & 0xFF) as! u8;
    return true;
}

checkfree fn patch_u32be(buf: u8[:], off: i64, val: u32) -> bool {
    guard off >= 0 && buf.len >= 4 && off <= buf.len - 4 else { return false; }
    let _ = patch_u16be(buf, off, ((val >> 16) & 0xFFFF) as! u16);
    let _ = patch_u16be(buf, off + 2, (val & 0xFFFF) as! u16);
    return true;
}

checkfree fn patch_u32le(buf: u8[:], off: i64, val: u32) -> bool {
    guard off >= 0 && buf.len >= 4 && off <= buf.len - 4 else { return false; }
    let _ = patch_u16le(buf, off, (val & 0xFFFF) as! u16);
    let _ = patch_u16le(buf, off + 2, ((val >> 16) & 0xFFFF) as! u16);
    return true;
}

checkfree fn patch_u64be(buf: u8[:], off: i64, val: u64) -> bool {
    guard off >= 0 && buf.len >= 8 && off <= buf.len - 8 else { return false; }
    let _ = patch_u32be(buf, off, ((val >> 32) & 0xFFFFFFFF) as! u32);
    let _ = patch_u32be(buf, off + 4, (val & 0xFFFFFFFF) as! u32);
    return true;
}

checkfree fn patch_u64le(buf: u8[:], off: i64, val: u64) -> bool {
    guard off >= 0 && buf.len >= 8 && off <= buf.len - 8 else { return false; }
    let _ = patch_u32le(buf, off, (val & 0xFFFFFFFF) as! u32);
    let _ = patch_u32le(buf, off + 4, ((val >> 32) & 0xFFFFFFFF) as! u32);
    return true;
}

fn write_u16be<B>(out: B&, val: u16) -> bool {
    guard out.cap - out.len >= 2 else { return false; }
    out.push(((val >> 8) & 0xFF) as! u8);
    out.push((val & 0xFF) as! u8);
    return true;
}

fn write_u16le<B>(out: B&, val: u16) -> bool {
    guard out.cap - out.len >= 2 else { return false; }
    out.push((val & 0xFF) as! u8);
    out.push(((val >> 8) & 0xFF) as! u8);
    return true;
}

fn write_u24be<B>(out: B&, val: u32) -> bool {
    guard val <= 0xFFFFFF && out.cap - out.len >= 3 else { return false; }
    out.push(((val >> 16) & 0xFF) as! u8);
    out.push(((val >> 8) & 0xFF) as! u8);
    out.push((val & 0xFF) as! u8);
    return true;
}

fn write_u32be<B>(out: B&, val: u32) -> bool {
    guard out.cap - out.len >= 4 else { return false; }
    let _ = write_u16be(out, ((val >> 16) & 0xFFFF) as! u16);
    let _ = write_u16be(out, (val & 0xFFFF) as! u16);
    return true;
}

fn write_u32le<B>(out: B&, val: u32) -> bool {
    guard out.cap - out.len >= 4 else { return false; }
    let _ = write_u16le(out, (val & 0xFFFF) as! u16);
    let _ = write_u16le(out, ((val >> 16) & 0xFFFF) as! u16);
    return true;
}

fn write_u64be<B>(out: B&, val: u64) -> bool {
    guard out.cap - out.len >= 8 else { return false; }
    let _ = write_u32be(out, ((val >> 32) & 0xFFFFFFFF) as! u32);
    let _ = write_u32be(out, (val & 0xFFFFFFFF) as! u32);
    return true;
}

fn write_u64le<B>(out: B&, val: u64) -> bool {
    guard out.cap - out.len >= 8 else { return false; }
    let _ = write_u32le(out, (val & 0xFFFFFFFF) as! u32);
    let _ = write_u32le(out, ((val >> 32) & 0xFFFFFFFF) as! u32);
    return true;
}

inline fn read_u16_endian_at(buf: const u8[:], off: i64, endian: Utf16Endian) -> u16 {
    guard off >= 0 && buf.len >= 2 && off <= buf.len - 2 else { return 0; }
    let b0: u16 = buf[off];
    let b1: u16 = buf[off + 1];
    if endian == Utf16Endian.Little {
        return b0 | (b1 << 8);
    }
    return (b0 << 8) | b1;
}

inline fn write_u16_endian<B>(out: B&, val: u16, endian: Utf16Endian) -> bool {
    if endian == Utf16Endian.Little {
        return write_u16le(out, val);
    }
    return write_u16be(out, val);
}

// Decodes UTF-16LE/BE bytes up to the first U+0000 NUL code unit into UTF-8 in `out`.
// Handles BOM (`FF FE` / `FE FF`), BOM-less heuristic when `bom == Utf16Bom.Auto`,
// and surrogate pairs. Rolls back `out` via `defer` if `out.cap` would be exceeded.
//
// Example:
//   // [0xFF, 0xFE, 0x41, 0x00] with Utf16Bom.Auto -> appends "A", returns true
fn utf16_to_utf8<B>(
    raw:            const u8[:],
    default_endian: Utf16Endian,
    bom:            Utf16Bom,
    out:            B&,
) -> bool {
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    var pos: i64 = 0;
    var endian = default_endian;
    if bom == Utf16Bom.Auto && raw.len >= 2 {
        if raw[0] == 0xFF && raw[1] == 0xFE {
            endian = Utf16Endian.Little;
            pos = 2;
        } else if raw[0] == 0xFE && raw[1] == 0xFF {
            endian = Utf16Endian.Big;
            pos = 2;
        } else if raw[0] == 0 && raw[1] != 0 {
            endian = Utf16Endian.Big;
        } else if raw[1] == 0 && raw[0] != 0 {
            endian = Utf16Endian.Little;
        }
    }

    loop {
        guard pos >= 0 && pos + 2 <= raw.len else { break; }
        let u0 = read_u16_endian_at(raw, pos, endian);
        if u0 == 0 {
            break;
        }
        var cp: u32 = u0;
        pos += 2;
        if u0 >= 0xD800 && u0 <= 0xDBFF {
            if pos + 2 <= raw.len {
                let u1 = read_u16_endian_at(raw, pos, endian);
                if u1 >= 0xDC00 && u1 <= 0xDFFF {
                    let hi: u32 = u0 - 0xD800;
                    let lo: u32 = u1 - 0xDC00;
                    cp = 0x10000 + ((hi << 10) | lo);
                    pos += 2;
                } else {
                    cp = 0xFFFD;
                }
            } else {
                cp = 0xFFFD;
            }
        } else if u0 >= 0xDC00 && u0 <= 0xDFFF {
            cp = 0xFFFD;
        }
        guard push_codepoint_utf8(cp, out) else { return false; }
    }
    committed = true;
    return true;
}

// Encodes strict RFC 3629 UTF-8 bytes `utf8` into UTF-16 (`endian`), optionally prepending
// BOM (`Utf16Bom.Write`) and trailing NUL (`Utf16Null.Write`).
// Returns `false` and rolls back `out` via `defer` on invalid UTF-8 or buffer overflow.
//
// Example:
//   // "A" with Utf16Endian.Little, Utf16Bom.Write, Utf16Null.Write -> [FF FE 41 00 00 00]
fn utf8_to_utf16<B>(
    utf8:     const u8[:],
    endian:   Utf16Endian,
    bom:      Utf16Bom,
    nul_term: Utf16Null,
    out:      B&,
) -> bool {
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    if bom == Utf16Bom.Write {
        guard write_u16_endian(out, 0xFEFF, endian) else { return false; }
    }

    var pos: i64 = 0;
    loop {
        guard pos >= 0 && pos < utf8.len else { break; }
        let b0 = utf8[pos];
        var cp: u32 = 0;
        if b0 < 0x80 {
            cp = b0;
            pos += 1;
        } else {
            let lead_st = UTF8_LEAD_STATE[b0 & CP1251_HIGH_MASK];
            guard lead_st != UTF8_STATE_ERROR else { return false; }
            if b0 <= 0xDF {
                guard pos + 1 < utf8.len else { return false; }
                let b1 = utf8[pos + 1];
                guard b1 >= 0x80 && b1 <= 0xBF else { return false; }
                cp = (((b0 & 0x1F) as u32) << 6) | ((b1 & 0x3F) as u32);
                pos += 2;
            } else if b0 <= 0xEF {
                guard pos + 2 < utf8.len else { return false; }
                let b1 = utf8[pos + 1];
                let b2 = utf8[pos + 2];
                guard b1 >= UTF8_CONT_LO[lead_st & UTF8_STATE_MASK]
                    && b1 <= UTF8_CONT_HI[lead_st & UTF8_STATE_MASK]
                    && b2 >= 0x80 && b2 <= 0xBF else {
                    return false;
                }
                cp = (((b0 & 0x0F) as u32) << 12) | (((b1 & 0x3F) as u32) << 6) | ((b2 & 0x3F) as u32);
                pos += 3;
            } else {
                guard pos + 3 < utf8.len else { return false; }
                let b1 = utf8[pos + 1];
                let b2 = utf8[pos + 2];
                let b3 = utf8[pos + 3];
                guard b1 >= UTF8_CONT_LO[lead_st & UTF8_STATE_MASK]
                    && b1 <= UTF8_CONT_HI[lead_st & UTF8_STATE_MASK]
                    && b2 >= 0x80 && b2 <= 0xBF
                    && b3 >= 0x80 && b3 <= 0xBF else {
                    return false;
                }
                cp = (((b0 & 0x07) as u32) << 18)
                    | (((b1 & 0x3F) as u32) << 12)
                    | (((b2 & 0x3F) as u32) << 6)
                    | ((b3 & 0x3F) as u32);
                pos += 4;
            }
        }

        if cp <= 0xFFFF {
            guard write_u16_endian(out, cp as! u16, endian) else { return false; }
        } else {
            let u = cp - 0x10000;
            let hi: u16 = (0xD800 + (u >> 10)) as! u16;
            let lo: u16 = (0xDC00 + (u & 0x3FF)) as! u16;
            guard write_u16_endian(out, hi, endian) else { return false; }
            guard write_u16_endian(out, lo, endian) else { return false; }
        }
    }

    if nul_term == Utf16Null.Write {
        guard write_u16_endian(out, 0, endian) else { return false; }
    }
    committed = true;
    return true;
}

inline fn cp1251_is_cyrillic_byte(c: u8) -> bool {
    return c >= CP1251_CYRILLIC_MIN || c == CP1251_IO_UPPER || c == CP1251_IO_LOWER;
}

inline fn cp1251_is_ascii_letter(c: u8) -> bool {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

// Encodes one raw Windows-1251 byte into UTF-8 and appends it to bounded buffer `out`.
fn cp1251_push_byte_utf8<B>(b: u8, out: B&) -> bool {
    if b < CP1251_ASCII_LIMIT {
        guard out.cap - out.len >= 1 else { return false; }
        out.push(b);
        return true;
    }
    let cp: u16 = CP1251_TO_UNICODE[b & CP1251_HIGH_MASK];
    if cp <= UTF8_2BYTE_MAX {
        guard out.cap - out.len >= 2 else { return false; }
        out.push(UTF8_2BYTE_LEAD | ((cp >> 6) as u8));
        out.push(UTF8_CONT_TAG | ((cp & UTF8_DATA_MASK) as u8));
        return true;
    }
    guard out.cap - out.len >= 3 else { return false; }
    out.push(UTF8_3BYTE_LEAD | ((cp >> 12) as u8));
    out.push(UTF8_CONT_TAG | (((cp >> 6) & UTF8_DATA_MASK) as u8));
    out.push(UTF8_CONT_TAG | ((cp & UTF8_DATA_MASK) as u8));
    return true;
}

// Decodes raw Windows-1251 bytes `src` into UTF-8 and appends them to bounded buffer `out`.
// Rolls back `out` via `defer` if `out.cap` would be exceeded.
//
// Example:
//   // [0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2] -> appends "Привет", returns true
fn cp1251_decode_to_utf8<B>(src: const u8[:], out: B&) -> bool {
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }
    for b in src {
        guard cp1251_push_byte_utf8(b, out) else { return false; }
    }
    committed = true;
    return true;
}

// Detects UTF-8 text produced by misinterpreting Windows-1251 bytes as ISO-8859-1
// and re-encoding them as UTF-8, while preserving European diacritics ("Café", "Röyksopp").
//
// Example:
//   cp1251_looks_like_mojibake("Röyksopp")               == false
//   cp1251_looks_like_mojibake([0xC3, 0x90, 0xC3, 0xA0]) == true // "Ра" mojibake
checkfree fn cp1251_looks_like_mojibake(utf8_src: const u8[:]) -> bool {
    guard is_valid_utf8(utf8_src) else { return false; }
    var pending_lead:  u8  = 0;
    var cyr_count:     i64 = 0;
    var ascii_letters: i64 = 0;
    var cur_run:       i64 = 0;
    var max_run:       i64 = 0;
    for b in utf8_src {
        if pending_lead != 0 {
            let c: u8 = ((pending_lead & UTF8_LATIN1_LEAD_MASK) << 6) | (b & (UTF8_DATA_MASK as! u8));
            pending_lead = 0;
            if cp1251_is_cyrillic_byte(c) {
                cyr_count += 1;
                cur_run += 1;
                if cur_run > max_run {
                    max_run = cur_run;
                }
            } else {
                cur_run = 0;
            }
            continue;
        }
        if b < CP1251_ASCII_LIMIT {
            cur_run = 0;
            if cp1251_is_ascii_letter(b) {
                ascii_letters += 1;
            }
            continue;
        }
        if b != UTF8_LATIN1_LEAD_LO && b != UTF8_LATIN1_LEAD_HI {
            return false;
        }
        pending_lead = b;
    }
    if max_run >= MOJIBAKE_MIN_ADJACENT_RUN {
        return true;
    }
    let total_letters: i64 = cyr_count + ascii_letters;
    return cyr_count >= MOJIBAKE_MIN_CLUSTER_COUNT && cyr_count * 2 >= total_letters;
}

// Streams Latin-1-encoded UTF-8 (`<= U+00FF`) back to original bytes and decodes them as CP1251.
// Rolls back `out` via `defer` on capacity overflow or invalid non-Latin-1 input.
fn cp1251_repair_mojibake<B>(utf8_src: const u8[:], out: B&) -> bool {
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }
    var pending_lead: u8 = 0;
    for b in utf8_src {
        if pending_lead != 0 {
            let latin1_byte: u8 = ((pending_lead & UTF8_LATIN1_LEAD_MASK) << 6) | (b & (UTF8_DATA_MASK as! u8));
            pending_lead = 0;
            guard cp1251_push_byte_utf8(latin1_byte, out) else { return false; }
            continue;
        }
        if b < CP1251_ASCII_LIMIT {
            guard cp1251_push_byte_utf8(b, out) else { return false; }
            continue;
        }
        guard b == UTF8_LATIN1_LEAD_LO || b == UTF8_LATIN1_LEAD_HI else { return false; }
        pending_lead = b;
    }
    guard pending_lead == 0 else { return false; }
    committed = true;
    return true;
}

// Normalizes raw metadata text into clean UTF-8 appended to bounded buffer `out`:
// - Invalid UTF-8 bytes are decoded as Windows-1251.
// - Valid UTF-8 matching Latin-1-over-CP1251 mojibake is repaired back to UTF-8 Cyrillic.
// - All other valid UTF-8 (ASCII, real Cyrillic, European diacritics, emoji) is copied verbatim.
// Rolls back `out` via `defer` if `out.cap` would be exceeded.
//
// Example:
//   // Raw CP1251 "Привет"    -> appends UTF-8 "Привет", returns true
//   // Double-encoded "Радио" -> appends UTF-8 "Радио", returns true
//   // Valid UTF-8 "Björk"    -> appends UTF-8 "Björk", returns true
fn cp1251_normalize_text<B>(raw: const u8[:], out: B&) -> bool {
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }
    if !is_valid_utf8(raw) {
        guard cp1251_decode_to_utf8(raw, out) else { return false; }
        committed = true;
        return true;
    }
    if cp1251_looks_like_mojibake(raw) {
        guard cp1251_repair_mojibake(raw, out) else { return false; }
        committed = true;
        return true;
    }
    guard out.cap - out.len >= raw.len else { return false; }
    out.append(raw);
    committed = true;
    return true;
}

checkfree inline fn b64_symbol(v: u8) -> u8 {
    if v < 26 { return 'A' + v; }
    if v < 52 { return 'a' + (v - 26); }
    if v < 62 { return '0' + (v - 52); }
    if v == 62 { return '+'; }
    return '/';
}

checkfree fn b64_val(b: u8) -> u8, bool {
    if b >= 'A' && b <= 'Z' { return b - 'A', true; }
    if b >= 'a' && b <= 'z' { return (b - 'a') + 26, true; }
    if b >= '0' && b <= '9' { return (b - '0') + 52, true; }
    if b == '+' { return 62, true; }
    if b == '/' { return 63, true; }
    return 0, false;
}

checkfree inline fn b64_is_ws(b: u8) -> bool {
    return b == ' ' || b == '\t' || b == '\r' || b == '\n';
}

// Encodes `src` as standard RFC 4648 Base64 with '=' padding into bounded buffer `out`.
// Returns `false` leaving `out` unchanged if `out.cap` is insufficient.
fn b64_encode<B>(src: const u8[:], out: B&) -> bool {
    let enc_len = ((src.len + 2) / 3) * 4;
    guard enc_len <= out.cap - out.len else { return false; }

    let full_groups = src.len / 3;
    for g in full_groups {
        let base = g * 3;
        guard base >= 0 && src.len >= 3 && base <= src.len - 3 else { return false; }
        let a = src[base];
        let b = src[base + 1];
        let c = src[base + 2];
        out.push(b64_symbol(a >> 2));
        out.push(b64_symbol(((a & 0x03) << 4) | (b >> 4)));
        out.push(b64_symbol(((b & 0x0F) << 2) | (c >> 6)));
        out.push(b64_symbol(c & 0x3F));
    }
    let rem_off = full_groups * 3;
    let rem = src.len - rem_off;
    if rem == 1 {
        guard rem_off >= 0 && rem_off < src.len else { return false; }
        let a = src[rem_off];
        out.push(b64_symbol(a >> 2));
        out.push(b64_symbol((a & 0x03) << 4));
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        guard rem_off >= 0 && src.len >= 2 && rem_off <= src.len - 2 else { return false; }
        let a = src[rem_off];
        let b = src[rem_off + 1];
        out.push(b64_symbol(a >> 2));
        out.push(b64_symbol(((a & 0x03) << 4) | (b >> 4)));
        out.push(b64_symbol((b & 0x0F) << 2));
        out.push('=');
    }
    return true;
}

// Streaming RFC 4648 Base64 decoder that tolerates ASCII whitespace across chunk boundaries.
struct B64Decoder {
    q:         u8[4] = [0; 4],
    q_len:     u8    = 0,
    pad_count: u8    = 0,
    saw_pad:   bool  = false,
    error:     bool  = false,
}

inline fn reset(dec: B64Decoder&) {
    dec = B64Decoder { .. };
}

// Feeds a Base64 chunk into streaming decoder `dec`, appending decoded bytes to `out`.
// Rolls back `out` and `dec` via `defer` on capacity overflow or syntax error.
//
// Example:
//   var dec = B64Decoder { .. };
//   let ok = dec.feed("SGVs", out) && dec.feed("bG8=", out) && dec.finish(out); // "Hello"
fn feed<B>(dec: B64Decoder&, chunk: const u8[:], out: B&) -> bool {
    guard !dec.error else { return false; }
    let saved_dec = dec;
    let saved_len: i64 = out.len;
    var syntax_err = false;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
        dec = saved_dec;
        if syntax_err {
            dec.error = true;
        }
    }

    for b in chunk {
        if b64_is_ws(b) {
            continue;
        }
        let q_idx = dec.q_len as i64;
        guard q_idx >= 0 && q_idx < 4 else {
            syntax_err = true;
            return false;
        }
        if b == '=' {
            guard q_idx >= 2 && dec.pad_count < 2 else {
                syntax_err = true;
                return false;
            }
            dec.saw_pad = true;
            dec.pad_count += 1;
            dec.q[q_idx] = 0;
            dec.q_len += 1;
        } else {
            guard !dec.saw_pad else {
                syntax_err = true;
                return false;
            }
            let v, ok = b64_val(b);
            guard ok else {
                syntax_err = true;
                return false;
            }
            dec.q[q_idx] = v;
            dec.q_len += 1;
        }

        if dec.q_len == 4 {
            let need: i64 = 3 - (dec.pad_count as i64);
            guard out.cap - out.len >= need else { return false; }
            let v0: u32 = dec.q[0];
            let v1: u32 = dec.q[1];
            let v2: u32 = dec.q[2];
            let v3: u32 = dec.q[3];
            out.push(((v0 << 2) | (v1 >> 4)) as! u8);
            if dec.pad_count < 2 {
                out.push((((v1 & 0x0F) << 4) | (v2 >> 2)) as! u8);
            }
            if dec.pad_count == 0 {
                out.push((((v2 & 0x03) << 6) | v3) as! u8);
            }
            dec.q_len = 0;
            dec.pad_count = 0;
        }
    }
    committed = true;
    return true;
}

// Flushes any unpadded trailing Base64 quantum (2 or 3 chars) into `out`.
fn finish<B>(dec: B64Decoder&, out: B&) -> bool {
    guard !dec.error else { return false; }
    if dec.q_len == 0 {
        return true;
    }
    guard !dec.saw_pad && (dec.q_len == 2 || dec.q_len == 3) else {
        dec.error = true;
        return false;
    }
    let need: i64 = if dec.q_len == 3 { 2 } else { 1 };
    guard out.cap - out.len >= need else { return false; }
    let v0: u32 = dec.q[0];
    let v1: u32 = dec.q[1];
    out.push(((v0 << 2) | (v1 >> 4)) as! u8);
    if dec.q_len == 3 {
        let v2: u32 = dec.q[2];
        out.push((((v1 & 0x0F) << 4) | (v2 >> 2)) as! u8);
    }
    dec.q_len = 0;
    return true;
}

// Decodes a complete Base64 slice `src` (ignoring ASCII whitespace) into `out`.
// Rolls back `out` via `defer` on invalid Base64 or capacity overflow.
fn b64_decode<B>(src: const u8[:], out: B&) -> bool {
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }
    var dec = B64Decoder { .. };
    guard dec.feed(src, out) && dec.finish(out) else { return false; }
    committed = true;
    return true;
}

const CRC32_IEEE_INIT: u32 = 0xFFFFFFFF;
const CRC32_OGG_INIT:  u32 = 0;

// Reflected IEEE / PNG / zlib CRC-32 lookup table (polynomial 0xEDB88320).
const CRC32_IEEE_TABLE: u32[256] = [
    0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA, 0x076DC419, 0x706AF48F, 0xE963A535, 0x9E6495A3,
    0x0EDB8832, 0x79DCB8A4, 0xE0D5E91E, 0x97D2D988, 0x09B64C2B, 0x7EB17CBD, 0xE7B82D07, 0x90BF1D91,
    0x1DB71064, 0x6AB020F2, 0xF3B97148, 0x84BE41DE, 0x1ADAD47D, 0x6DDDE4EB, 0xF4D4B551, 0x83D385C7,
    0x136C9856, 0x646BA8C0, 0xFD62F97A, 0x8A65C9EC, 0x14015C4F, 0x63066CD9, 0xFA0F3D63, 0x8D080DF5,
    0x3B6E20C8, 0x4C69105E, 0xD56041E4, 0xA2677172, 0x3C03E4D1, 0x4B04D447, 0xD20D85FD, 0xA50AB56B,
    0x35B5A8FA, 0x42B2986C, 0xDBBBC9D6, 0xACBCF940, 0x32D86CE3, 0x45DF5C75, 0xDCD60DCF, 0xABD13D59,
    0x26D930AC, 0x51DE003A, 0xC8D75180, 0xBFD06116, 0x21B4F4B5, 0x56B3C423, 0xCFBA9599, 0xB8BDA50F,
    0x2802B89E, 0x5F058808, 0xC60CD9B2, 0xB10BE924, 0x2F6F7C87, 0x58684C11, 0xC1611DAB, 0xB6662D3D,
    0x76DC4190, 0x01DB7106, 0x98D220BC, 0xEFD5102A, 0x71B18589, 0x06B6B51F, 0x9FBFE4A5, 0xE8B8D433,
    0x7807C9A2, 0x0F00F934, 0x9609A88E, 0xE10E9818, 0x7F6A0DBB, 0x086D3D2D, 0x91646C97, 0xE6635C01,
    0x6B6B51F4, 0x1C6C6162, 0x856530D8, 0xF262004E, 0x6C0695ED, 0x1B01A57B, 0x8208F4C1, 0xF50FC457,
    0x65B0D9C6, 0x12B7E950, 0x8BBEB8EA, 0xFCB9887C, 0x62DD1DDF, 0x15DA2D49, 0x8CD37CF3, 0xFBD44C65,
    0x4DB26158, 0x3AB551CE, 0xA3BC0074, 0xD4BB30E2, 0x4ADFA541, 0x3DD895D7, 0xA4D1C46D, 0xD3D6F4FB,
    0x4369E96A, 0x346ED9FC, 0xAD678846, 0xDA60B8D0, 0x44042D73, 0x33031DE5, 0xAA0A4C5F, 0xDD0D7CC9,
    0x5005713C, 0x270241AA, 0xBE0B1010, 0xC90C2086, 0x5768B525, 0x206F85B3, 0xB966D409, 0xCE61E49F,
    0x5EDEF90E, 0x29D9C998, 0xB0D09822, 0xC7D7A8B4, 0x59B33D17, 0x2EB40D81, 0xB7BD5C3B, 0xC0BA6CAD,
    0xEDB88320, 0x9ABFB3B6, 0x03B6E20C, 0x74B1D29A, 0xEAD54739, 0x9DD277AF, 0x04DB2615, 0x73DC1683,
    0xE3630B12, 0x94643B84, 0x0D6D6A3E, 0x7A6A5AA8, 0xE40ECF0B, 0x9309FF9D, 0x0A00AE27, 0x7D079EB1,
    0xF00F9344, 0x8708A3D2, 0x1E01F268, 0x6906C2FE, 0xF762575D, 0x806567CB, 0x196C3671, 0x6E6B06E7,
    0xFED41B76, 0x89D32BE0, 0x10DA7A5A, 0x67DD4ACC, 0xF9B9DF6F, 0x8EBEEFF9, 0x17B7BE43, 0x60B08ED5,
    0xD6D6A3E8, 0xA1D1937E, 0x38D8C2C4, 0x4FDFF252, 0xD1BB67F1, 0xA6BC5767, 0x3FB506DD, 0x48B2364B,
    0xD80D2BDA, 0xAF0A1B4C, 0x36034AF6, 0x41047A60, 0xDF60EFC3, 0xA867DF55, 0x316E8EEF, 0x4669BE79,
    0xCB61B38C, 0xBC66831A, 0x256FD2A0, 0x5268E236, 0xCC0C7795, 0xBB0B4703, 0x220216B9, 0x5505262F,
    0xC5BA3BBE, 0xB2BD0B28, 0x2BB45A92, 0x5CB36A04, 0xC2D7FFA7, 0xB5D0CF31, 0x2CD99E8B, 0x5BDEAE1D,
    0x9B64C2B0, 0xEC63F226, 0x756AA39C, 0x026D930A, 0x9C0906A9, 0xEB0E363F, 0x72076785, 0x05005713,
    0x95BF4A82, 0xE2B87A14, 0x7BB12BAE, 0x0CB61B38, 0x92D28E9B, 0xE5D5BE0D, 0x7CDCEFB7, 0x0BDBDF21,
    0x86D3D2D4, 0xF1D4E242, 0x68DDB3F8, 0x1FDA836E, 0x81BE16CD, 0xF6B9265B, 0x6FB077E1, 0x18B74777,
    0x88085AE6, 0xFF0F6A70, 0x66063BCA, 0x11010B5C, 0x8F659EFF, 0xF862AE69, 0x616BFFD3, 0x166CCF45,
    0xA00AE278, 0xD70DD2EE, 0x4E048354, 0x3903B3C2, 0xA7672661, 0xD06016F7, 0x4969474D, 0x3E6E77DB,
    0xAED16A4A, 0xD9D65ADC, 0x40DF0B66, 0x37D83BF0, 0xA9BCAE53, 0xDEBB9EC5, 0x47B2CF7F, 0x30B5FFE9,
    0xBDBDF21C, 0xCABAC28A, 0x53B39330, 0x24B4A3A6, 0xBAD03605, 0xCDD70693, 0x54DE5729, 0x23D967BF,
    0xB3667A2E, 0xC4614AB8, 0x5D681B02, 0x2A6F2B94, 0xB40BBE37, 0xC30C8EA1, 0x5A05DF1B, 0x2D02EF8D,
];

// Updates a running reflected IEEE CRC-32 state (start with CRC32_IEEE_INIT).
checkfree fn crc32_ieee_update(state: u32, data: const u8[:]) -> u32 {
    var crc: u32 = state;
    for b in data {
        let idx: i64 = (crc ^ b) & 0xFF;
        crc = CRC32_IEEE_TABLE[idx % 256] ^ (crc >> 8);
    }
    return crc;
}

// Finalizes an IEEE CRC-32 state by inverting all bits.
checkfree inline fn crc32_ieee_finish(state: u32) -> u32 {
    return state ^ 0xFFFFFFFF;
}

// Computes the reflected IEEE / PNG CRC-32 of `data` ("123456789" -> 0xCBF43926).
checkfree fn crc32_ieee(data: const u8[:]) -> u32 {
    return crc32_ieee_finish(crc32_ieee_update(CRC32_IEEE_INIT, data));
}

// RFC 3533 direct MSB-first CRC-32 lookup table (polynomial 0x04C11DB7, init 0, final XOR 0).
const CRC32_OGG_TABLE: u32[256] = [
    0x00000000, 0x04C11DB7, 0x09823B6E, 0x0D4326D9, 0x130476DC, 0x17C56B6B, 0x1A864DB2, 0x1E475005,
    0x2608EDB8, 0x22C9F00F, 0x2F8AD6D6, 0x2B4BCB61, 0x350C9B64, 0x31CD86D3, 0x3C8EA00A, 0x384FBDBD,
    0x4C11DB70, 0x48D0C6C7, 0x4593E01E, 0x4152FDA9, 0x5F15ADAC, 0x5BD4B01B, 0x569796C2, 0x52568B75,
    0x6A1936C8, 0x6ED82B7F, 0x639B0DA6, 0x675A1011, 0x791D4014, 0x7DDC5DA3, 0x709F7B7A, 0x745E66CD,
    0x9823B6E0, 0x9CE2AB57, 0x91A18D8E, 0x95609039, 0x8B27C03C, 0x8FE6DD8B, 0x82A5FB52, 0x8664E6E5,
    0xBE2B5B58, 0xBAEA46EF, 0xB7A96036, 0xB3687D81, 0xAD2F2D84, 0xA9EE3033, 0xA4AD16EA, 0xA06C0B5D,
    0xD4326D90, 0xD0F37027, 0xDDB056FE, 0xD9714B49, 0xC7361B4C, 0xC3F706FB, 0xCEB42022, 0xCA753D95,
    0xF23A8028, 0xF6FB9D9F, 0xFBB8BB46, 0xFF79A6F1, 0xE13EF6F4, 0xE5FFEB43, 0xE8BCCD9A, 0xEC7DD02D,
    0x34867077, 0x30476DC0, 0x3D044B19, 0x39C556AE, 0x278206AB, 0x23431B1C, 0x2E003DC5, 0x2AC12072,
    0x128E9DCF, 0x164F8078, 0x1B0CA6A1, 0x1FCDBB16, 0x018AEB13, 0x054BF6A4, 0x0808D07D, 0x0CC9CDCA,
    0x7897AB07, 0x7C56B6B0, 0x71159069, 0x75D48DDE, 0x6B93DDDB, 0x6F52C06C, 0x6211E6B5, 0x66D0FB02,
    0x5E9F46BF, 0x5A5E5B08, 0x571D7DD1, 0x53DC6066, 0x4D9B3063, 0x495A2DD4, 0x44190B0D, 0x40D816BA,
    0xACA5C697, 0xA864DB20, 0xA527FDF9, 0xA1E6E04E, 0xBFA1B04B, 0xBB60ADFC, 0xB6238B25, 0xB2E29692,
    0x8AAD2B2F, 0x8E6C3698, 0x832F1041, 0x87EE0DF6, 0x99A95DF3, 0x9D684044, 0x902B669D, 0x94EA7B2A,
    0xE0B41DE7, 0xE4750050, 0xE9362689, 0xEDF73B3E, 0xF3B06B3B, 0xF771768C, 0xFA325055, 0xFEF34DE2,
    0xC6BCF05F, 0xC27DEDE8, 0xCF3ECB31, 0xCBFFD686, 0xD5B88683, 0xD1799B34, 0xDC3ABDED, 0xD8FBA05A,
    0x690CE0EE, 0x6DCDFD59, 0x608EDB80, 0x644FC637, 0x7A089632, 0x7EC98B85, 0x738AAD5C, 0x774BB0EB,
    0x4F040D56, 0x4BC510E1, 0x46863638, 0x42472B8F, 0x5C007B8A, 0x58C1663D, 0x558240E4, 0x51435D53,
    0x251D3B9E, 0x21DC2629, 0x2C9F00F0, 0x285E1D47, 0x36194D42, 0x32D850F5, 0x3F9B762C, 0x3B5A6B9B,
    0x0315D626, 0x07D4CB91, 0x0A97ED48, 0x0E56F0FF, 0x1011A0FA, 0x14D0BD4D, 0x19939B94, 0x1D528623,
    0xF12F560E, 0xF5EE4BB9, 0xF8AD6D60, 0xFC6C70D7, 0xE22B20D2, 0xE6EA3D65, 0xEBA91BBC, 0xEF68060B,
    0xD727BBB6, 0xD3E6A601, 0xDEA580D8, 0xDA649D6F, 0xC423CD6A, 0xC0E2D0DD, 0xCDA1F604, 0xC960EBB3,
    0xBD3E8D7E, 0xB9FF90C9, 0xB4BCB610, 0xB07DABA7, 0xAE3AFBA2, 0xAAFBE615, 0xA7B8C0CC, 0xA379DD7B,
    0x9B3660C6, 0x9FF77D71, 0x92B45BA8, 0x9675461F, 0x8832161A, 0x8CF30BAD, 0x81B02D74, 0x857130C3,
    0x5D8A9099, 0x594B8D2E, 0x5408ABF7, 0x50C9B640, 0x4E8EE645, 0x4A4FFBF2, 0x470CDD2B, 0x43CDC09C,
    0x7B827D21, 0x7F436096, 0x7200464F, 0x76C15BF8, 0x68860BFD, 0x6C47164A, 0x61043093, 0x65C52D24,
    0x119B4BE9, 0x155A565E, 0x18197087, 0x1CD86D30, 0x029F3D35, 0x065E2082, 0x0B1D065B, 0x0FDC1BEC,
    0x3793A651, 0x3352BBE6, 0x3E119D3F, 0x3AD08088, 0x2497D08D, 0x2056CD3A, 0x2D15EBE3, 0x29D4F654,
    0xC5A92679, 0xC1683BCE, 0xCC2B1D17, 0xC8EA00A0, 0xD6AD50A5, 0xD26C4D12, 0xDF2F6BCB, 0xDBEE767C,
    0xE3A1CBC1, 0xE760D676, 0xEA23F0AF, 0xEEE2ED18, 0xF0A5BD1D, 0xF464A0AA, 0xF9278673, 0xFDE69BC4,
    0x89B8FD09, 0x8D79E0BE, 0x803AC667, 0x84FBDBD0, 0x9ABC8BD5, 0x9E7D9662, 0x933EB0BB, 0x97FFAD0C,
    0xAFB010B1, 0xAB710D06, 0xA6322BDF, 0xA2F33668, 0xBCB4666D, 0xB8757BDA, 0xB5365D03, 0xB1F740B4,
];

// Updates a running direct MSB-first Ogg CRC-32 state (start with CRC32_OGG_INIT).
checkfree fn crc32_ogg_update(state: u32, data: const u8[:]) -> u32 {
    var crc: u32 = state;
    for b in data {
        let idx: i64 = (crc >> 24) ^ b;
        crc = (crc << 8) ^ CRC32_OGG_TABLE[idx % 256];
    }
    return crc;
}

// Finalizes an Ogg CRC-32 state (identity under RFC 3533).
checkfree inline fn crc32_ogg_finish(state: u32) -> u32 {
    return state;
}

// Computes the RFC 3533 direct MSB-first CRC-32 of `data` ("OggS" -> 0x5FB0A94F, "123456789" -> 0x89A1897F).
checkfree fn crc32_ogg(data: const u8[:]) -> u32 {
    return crc32_ogg_finish(crc32_ogg_update(CRC32_OGG_INIT, data));
}

// Sniffs JPEG, PNG, WebP, GIF, or BMP magic bytes from image payload `data`.
checkfree fn sniff_picture_mime(data: const u8[:]) -> PictureMime {
    if data.len >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
        return PictureMime.Jpeg;
    }
    if data.len >= 8
        && data[0] == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G'
        && data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A
    {
        return PictureMime.Png;
    }
    if data.len >= 12
        && data[0] == 'R' && data[1] == 'I' && data[2] == 'F' && data[3] == 'F'
        && data[8] == 'W' && data[9] == 'E' && data[10] == 'B' && data[11] == 'P'
    {
        return PictureMime.Webp;
    }
    if data.len >= 6
        && data[0] == 'G' && data[1] == 'I' && data[2] == 'F'
        && data[3] == '8' && (data[4] == '7' || data[4] == '9') && data[5] == 'a'
    {
        return PictureMime.Gif;
    }
    if data.len >= 2 && data[0] == 'B' && data[1] == 'M' {
        return PictureMime.Bmp;
    }
    return PictureMime.Other;
}

// Resolves embedded picture MIME from an explicit header MIME string or magic-byte sniffing.
fn resolve_picture_mime(mime_raw: const u8[:], img_bytes: const u8[:]) -> PictureMime {
    if ascii_ieq(mime_raw, "image/jpeg")
        || ascii_ieq(mime_raw, "image/jpg")
        || ascii_ieq(mime_raw, "jpg")
        || ascii_ieq(mime_raw, "jpeg")
    {
        return PictureMime.Jpeg;
    }
    if ascii_ieq(mime_raw, "image/png") || ascii_ieq(mime_raw, "png") {
        return PictureMime.Png;
    }
    if ascii_ieq(mime_raw, "image/webp") || ascii_ieq(mime_raw, "webp") {
        return PictureMime.Webp;
    }
    if ascii_ieq(mime_raw, "image/gif") || ascii_ieq(mime_raw, "gif") {
        return PictureMime.Gif;
    }
    if ascii_ieq(mime_raw, "image/bmp")
        || ascii_ieq(mime_raw, "image/x-ms-bmp")
        || ascii_ieq(mime_raw, "bmp")
    {
        return PictureMime.Bmp;
    }
    if ascii_ieq(mime_raw, "image/svg+xml") || ascii_ieq(mime_raw, "svg") {
        return PictureMime.Svg;
    }
    return sniff_picture_mime(img_bytes);
}
