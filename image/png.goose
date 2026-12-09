// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose PNG chunk metadata reader (IHDR, tEXt, iTXt, zTXt, eXIf, iCCP)
// with IEEE CRC-32 verification, text chunk writer, and lossless privacy stripper.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import image.exif;

const PNG_SIG:            u8[8] = [0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'];
const PNG_SIG_LEN:        i64   = 8;
const PNG_CHUNK_OVERHEAD: i64   = 12;
const PNG_IHDR_LEN:       i64   = 13;
const PNG_MAX_CHUNK_LEN:  i64   = 0x7FFFFFFF;
const PNG_MAX_KW_LEN:     i64   = 79;

struct PngChunk {
    raw_off:  i64 = 0,
    type_off: i64 = 0,
    data_off: i64 = 0,
    data_len: i64 = 0,
}

checkfree fn png_check_sig(src: const u8[:]) -> Status {
    let n = min(src.len, PNG_SIG_LEN);
    for i in n {
        if src[i] != PNG_SIG[i] {
            return Status.InvalidFormat;
        }
    }
    if src.len < PNG_SIG_LEN {
        return Status.NeedMore;
    }
    return Status.Ok;
}

checkfree fn png_type_is(src: const u8[:], type_off: i64, tag: const u8[:]) -> bool {
    guard tag.len == 4 && type_off >= 0 && src.len >= 4 && type_off <= src.len - 4 else {
        return false;
    }
    return src[type_off] == tag[0]
        && src[type_off + 1] == tag[1]
        && src[type_off + 2] == tag[2]
        && src[type_off + 3] == tag[3];
}

fn png_next_chunk(src: const u8[:], pos: i64&) -> PngChunk, Status {
    guard pos >= 0 && src.len >= PNG_CHUNK_OVERHEAD && pos <= src.len - PNG_CHUNK_OVERHEAD else {
        return PngChunk { .. }, Status.NeedMore;
    }
    let clen_u32, _ = read_u32be(src, pos);
    let clen: i64 = clen_u32;
    guard clen <= PNG_MAX_CHUNK_LEN else { return PngChunk { .. }, Status.CorruptedData; }
    guard clen <= src.len - (pos + PNG_CHUNK_OVERHEAD) else {
        return PngChunk { .. }, Status.NeedMore;
    }

    let type_off = pos + 4;
    let data_off = pos + 8;
    let crc_off = data_off + clen;
    let calc_crc = crc32_ieee(src[type_off..crc_off]);
    let file_crc, _ = read_u32be(src, crc_off);
    guard calc_crc == file_crc else { return PngChunk { .. }, Status.CorruptedData; }

    let raw_off = pos;
    pos = crc_off + 4;
    return PngChunk {
        raw_off:  raw_off,
        type_off: type_off,
        data_off: data_off,
        data_len: clen,
    }, Status.Ok;
}

checkfree fn png_find_nul(data: const u8[:], start: i64) -> i64, bool {
    guard start >= 0 else { return -1, false; }
    var i = start;
    while i < data.len {
        if data[i] == 0 {
            return i, true;
        }
        i += 1;
    }
    return -1, false;
}

fn png_decode_text(raw: const u8[:], out: u8[..256]&) -> bool {
    out.clear();
    let trimmed = trim_before_nul(raw);
    guard trimmed.len > 0 else { return false; }
    let capped = trimmed[..min(trimmed.len, 256)];
    if is_valid_utf8(capped) {
        out.append(capped);
        return true;
    }
    let l1 = capped[..min(capped.len, 128)];
    return latin1_to_utf8(l1, out) && out.len > 0;
}
fn png_apply_text_kv(kw: const u8[:], val: const u8[:], bag: TagBag&, meta: TagMeta&) {
    if ascii_ieq(kw, "XML:com.adobe.xmp") {
        meta.has_xmp = true;
        meta.found = true;
        let _ = bag.set_text("XMP", "present");
        exif_extract_xmp_summary(val, bag, meta);
        return;
    }
    let _ = bag.set_text(kw, val);
    if ascii_ieq(kw, "Title") {
        if meta.title_len == 0 { meta.set_title(val); }
    } else if ascii_ieq(kw, "Artist") {
        meta.set_artist(val);
    } else if ascii_ieq(kw, "Author") {
        if meta.artist_len == 0 { meta.set_artist(val); }
    } else if ascii_ieq(kw, "Comment") || ascii_ieq(kw, "Description") {
        if meta.comment_len == 0 { meta.set_comment(val); }
    } else if ascii_ieq(kw, "Software") {
        if meta.encoder_len == 0 { meta.set_encoder(val); }
    } else if ascii_ieq(kw, "Creation Time") {
        if meta.year_len == 0 { meta.set_year(val); }
    }
    meta.found = true;
}

fn png_handle_text(data: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let nul, ok = png_find_nul(data, 0);
    guard ok && nul >= 1 && nul <= PNG_MAX_KW_LEN else { return Status.CorruptedData; }
    let kw = data[..nul];
    let raw = data[nul + 1..];
    if ascii_ieq(kw, "XML:com.adobe.xmp") {
        meta.has_xmp = true;
        meta.found = true;
        let _ = bag.set_text("XMP", "present");
        exif_extract_xmp_summary(raw, bag, meta);
        return Status.Ok;
    }
    var buf: u8[..256] = [];
    if png_decode_text(raw, buf) {
        png_apply_text_kv(kw, buf[..], bag, meta);
    }
    return Status.Ok;
}

fn png_handle_itxt(data: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let nul, ok1 = png_find_nul(data, 0);
    guard ok1 && nul >= 1 && nul <= PNG_MAX_KW_LEN else { return Status.CorruptedData; }
    guard nul + 3 <= data.len else { return Status.CorruptedData; }
    let kw = data[..nul];
    let comp_flag = data[nul + 1];
    let lang_end, ok2 = png_find_nul(data, nul + 3);
    guard ok2 else { return Status.CorruptedData; }
    let trans_end, ok3 = png_find_nul(data, lang_end + 1);
    guard ok3 else { return Status.CorruptedData; }
    let text_raw = data[trans_end + 1..];

    if comp_flag != 0 {
        if ascii_ieq(kw, "XML:com.adobe.xmp") {
            meta.has_xmp = true;
        }
        let _ = bag.set_text(kw, "<compressed>");
        meta.found = true;
        return Status.Ok;
    }
    if ascii_ieq(kw, "XML:com.adobe.xmp") {
        meta.has_xmp = true;
        meta.found = true;
        let _ = bag.set_text("XMP", "present");
        exif_extract_xmp_summary(text_raw, bag, meta);
        return Status.Ok;
    }
    var buf: u8[..256] = [];
    if png_decode_text(text_raw, buf) {
        png_apply_text_kv(kw, buf[..], bag, meta);
    }
    return Status.Ok;
}

fn png_handle_ztxt(data: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let nul, ok = png_find_nul(data, 0);
    guard ok && nul >= 1 && nul <= PNG_MAX_KW_LEN && nul + 2 <= data.len else {
        return Status.CorruptedData;
    }
    let kw = data[..nul];
    if ascii_ieq(kw, "XML:com.adobe.xmp") {
        meta.has_xmp = true;
    }
    let _ = bag.set_text(kw, "<compressed>");
    meta.found = true;
    return Status.Ok;
}

// Walks PNG chunks from signature through IEND (scanning both pre-IDAT and post-IDAT chunks)
// while verifying every chunk's IEEE CRC-32. Extracts IHDR dims, tEXt/iTXt/zTXt, iCCP, and eXIf.
// Rolls back `meta` via `defer` on CRC mismatch, truncation, or forged EXIF IFDs.
//
// Example:
//   // \x89PNG\r\n\x1a\n + IHDR + tEXt + IDAT + eXIf + IEND -> Status.Ok, ContainerKind.Png
fn png_read_into(src: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let s_st = png_check_sig(src);
    guard s_st.ok() else { return s_st; }

    let saved_meta = meta;
    var committed = false;
    defer if !committed {
        meta = saved_meta;
    }

    var pos: i64 = PNG_SIG_LEN;
    let ihdr, st0 = png_next_chunk(src, pos);
    guard st0.ok() else { return st0; }
    guard png_type_is(src, ihdr.type_off, "IHDR") && ihdr.data_len == PNG_IHDR_LEN else {
        return Status.CorruptedData;
    }
    let w, _ = read_u32be(src, ihdr.data_off);
    let h, _ = read_u32be(src, ihdr.data_off + 4);
    guard w > 0 && h > 0 else { return Status.CorruptedData; }
    meta.width = w;
    meta.height = h;
    meta.container = ContainerKind.Png;
    meta.media_kind = MediaKind.Image;
    meta.found = true;
    loop {
        let ch, st = png_next_chunk(src, pos);
        guard st.ok() else { return st; }
        if png_type_is(src, ch.type_off, "IEND") {
            guard ch.data_len == 0 else { return Status.CorruptedData; }
            break;
        }
        let data = src[ch.data_off..ch.data_off + ch.data_len];
        if png_type_is(src, ch.type_off, "tEXt") {
            let tst = png_handle_text(data, bag, meta);
            guard tst.ok() else { return tst; }
        } else if png_type_is(src, ch.type_off, "iTXt") {
            let ist = png_handle_itxt(data, bag, meta);
            guard ist.ok() else { return ist; }
        } else if png_type_is(src, ch.type_off, "zTXt") {
            let zst = png_handle_ztxt(data, bag, meta);
            guard zst.ok() else { return zst; }
        } else if png_type_is(src, ch.type_off, "eXIf") {
            let est = exif_read_into(data, bag, meta);
            guard est.ok() else { return est; }
        } else if png_type_is(src, ch.type_off, "iCCP") {
            let nul, ok = png_find_nul(data, 0);
            guard ok && nul >= 1 && nul + 2 <= data.len else { return Status.CorruptedData; }
            meta.has_icc = true;
            meta.found = true;
        }
    }

    committed = true;
    return Status.Ok;
}

// Appends a complete PNG chunk (`length + type + data + IEEE CRC-32`) into bounded buffer `out`.
// Rolls back `out` via `defer` on invalid chunk type/length or buffer overflow.
fn png_write_chunk<B>(chunk_type: const u8[:], data: const u8[:], out: B&) -> Status {
    guard chunk_type.len == 4 && data.len <= PNG_MAX_CHUNK_LEN else {
        return Status.InvalidFormat;
    }
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    guard out.cap - out.len >= PNG_CHUNK_OVERHEAD + data.len else {
        return Status.BufferTooSmall;
    }
    let _ = write_u32be(out, data.len as! u32);
    let crc_start = out.len;
    out.append(chunk_type);
    out.append(data);
    let crc = crc32_ieee(out[crc_start..out.len]);
    let _ = write_u32be(out, crc);

    committed = true;
    return Status.Ok;
}

checkfree fn png_valid_keyword(kw: const u8[:]) -> bool {
    guard kw.len >= 1 && kw.len <= PNG_MAX_KW_LEN else { return false; }
    if kw[0] == ' ' || kw[kw.len - 1] == ' ' { return false; }
    var prev_space = false;
    for b in kw {
        let ok_byte = (b >= 0x20 && b <= 0x7E) || (b >= 0xA1);
        guard ok_byte else { return false; }
        if b == ' ' {
            if prev_space { return false; }
            prev_space = true;
        } else {
            prev_space = false;
        }
    }
    return true;
}

// Appends a PNG `tEXt` chunk (`keyword + 0x00 + text`) with IEEE CRC-32 into bounded buffer `out`.
// Rolls back `out` via `defer` on invalid keyword, embedded NUL in `text`, or overflow.
//
// Example:
//   // png_write_text("Title", "Sunset", out) -> writes valid tEXt chunk with CRC-32
fn png_write_text<B>(keyword: const u8[:], text: const u8[:], out: B&) -> Status {
    guard png_valid_keyword(keyword) else { return Status.InvalidFormat; }
    for b in text {
        guard b != 0 else { return Status.InvalidFormat; }
    }
    let total_data = keyword.len + 1 + text.len;
    guard total_data <= PNG_MAX_CHUNK_LEN else { return Status.InvalidFormat; }

    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }
    guard out.cap - out.len >= PNG_CHUNK_OVERHEAD + total_data else {
        return Status.BufferTooSmall;
    }

    let _ = write_u32be(out, total_data as! u32);
    let crc_start = out.len;
    out.append("tEXt");
    out.append(keyword);
    out.push(0);
    out.append(text);
    let crc = crc32_ieee(out[crc_start..out.len]);
    let _ = write_u32be(out, crc);

    committed = true;
    return Status.Ok;
}
checkfree fn png_is_safe_chunk(src: const u8[:], type_off: i64) -> bool {
    return png_type_is(src, type_off, "IHDR")
        || png_type_is(src, type_off, "PLTE")
        || png_type_is(src, type_off, "IDAT")
        || png_type_is(src, type_off, "IEND")
        || png_type_is(src, type_off, "iCCP")
        || png_type_is(src, type_off, "sRGB")
        || png_type_is(src, type_off, "gAMA")
        || png_type_is(src, type_off, "cHRM")
        || png_type_is(src, type_off, "pHYs")
        || png_type_is(src, type_off, "tRNS");
}

checkfree fn png_is_privacy_chunk(src: const u8[:], type_off: i64) -> bool {
    return png_type_is(src, type_off, "tEXt")
        || png_type_is(src, type_off, "zTXt")
        || png_type_is(src, type_off, "iTXt")
        || png_type_is(src, type_off, "tIME");
}

fn png_write_stripped_exif<B>(data: const u8[:], opts: WriteOpts, out: B&) -> Status {
    let c_start = out.len;
    guard out.cap - out.len >= 8 else { return Status.BufferTooSmall; }
    let _ = write_u32be(out, 0);
    out.append("eXIf");

    let est = exif_strip_tiff(data, opts, out);
    guard est.ok() else { return est; }

    let dlen = out.len - (c_start + 8);
    if dlen == 0 {
        out.resize(c_start);
        return Status.Ok;
    }
    guard dlen <= PNG_MAX_CHUNK_LEN && out.cap - out.len >= 4 else {
        return Status.BufferTooSmall;
    }
    let _ = patch_u32be(out[..], c_start, dlen as! u32);
    let crc = crc32_ieee(out[c_start + 4..out.len]);
    let _ = write_u32be(out, crc);
    return Status.Ok;
}

// Losslessly strips privacy chunks (tEXt, zTXt, iTXt, tIME) and sanitizes eXIf via
// `exif_strip_tiff` while preserving critical (IHDR/PLTE/IDAT/IEND) and safe colorimetry
// (iCCP/sRGB/gAMA/cHRM/pHYs/tRNS) chunks bit-exact with verified CRC-32.
// Rolls back `out` via `defer` on CRC mismatch, truncation, or buffer overflow.
//
// Example:
//   // WriteOpts { strip_privacy: true, .. } -> drops tEXt/iTXt/tIME, preserves IDAT & iCCP
fn png_strip_privacy<B>(src: const u8[:], opts: WriteOpts, out: B&) -> Status {
    let s_st = png_check_sig(src);
    guard s_st.ok() else { return s_st; }

    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    guard out.cap - out.len >= PNG_SIG_LEN else { return Status.BufferTooSmall; }
    out.append(PNG_SIG[..]);

    var pos: i64 = PNG_SIG_LEN;
    var first = true;
    loop {
        let ch, st = png_next_chunk(src, pos);
        guard st.ok() else { return st; }
        if first {
            guard png_type_is(src, ch.type_off, "IHDR") && ch.data_len == PNG_IHDR_LEN else {
                return Status.CorruptedData;
            }
            first = false;
        }
        let is_iend = png_type_is(src, ch.type_off, "IEND");
        if is_iend {
            guard ch.data_len == 0 else { return Status.CorruptedData; }
        }

        if png_is_safe_chunk(src, ch.type_off) {
            let raw_len = pos - ch.raw_off;
            guard out.cap - out.len >= raw_len else { return Status.BufferTooSmall; }
            out.append(src[ch.raw_off..pos]);
        } else if png_type_is(src, ch.type_off, "eXIf") {
            if !opts.strip_privacy && !opts.strip_gps_only {
                let raw_len = pos - ch.raw_off;
                guard out.cap - out.len >= raw_len else { return Status.BufferTooSmall; }
                out.append(src[ch.raw_off..pos]);
            } else {
                let est = png_write_stripped_exif(src[ch.data_off..ch.data_off + ch.data_len], opts, out);
                guard est.ok() else { return est; }
            }
        } else if !opts.strip_privacy && (png_is_privacy_chunk(src, ch.type_off) || opts.preserve_unknown) {
            let raw_len = pos - ch.raw_off;
            guard out.cap - out.len >= raw_len else { return Status.BufferTooSmall; }
            out.append(src[ch.raw_off..pos]);
        }

        if is_iend {
            break;
        }
    }

    committed = true;
    return Status.Ok;
}
