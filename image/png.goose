// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose PNG chunk metadata reader (IHDR, tEXt, iTXt, zTXt, eXIf, iCCP)
// with IEEE CRC-32 verification, text chunk writer, and lossless privacy stripper.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import core.inflate;
import image.exif;

const PNG_SIG:              u8[8] = [0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'];
const PNG_SIG_LEN:          i64   = 8;
const PNG_CHUNK_OVERHEAD:   i64   = 12;
const PNG_IHDR_LEN:         i64   = 13;
const PNG_MAX_CHUNK_LEN:    i64   = 0x7FFFFFFF;
const PNG_MAX_KW_LEN:       i64   = 79;
const PNG_ZLIB_SCRATCH_CAP: i64   = 16384;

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

checkfree fn png_slice(src: const u8[:], start: i64, end: i64) -> const u8[:] {
    guard start >= 0 && start <= end && end <= src.len else { return ""; }
    return src[start..end];
}

fn png_next_chunk(src: const u8[:], pos: i64&) -> PngChunk, Status {
    let p = pos;
    guard p >= 0 && src.len >= PNG_CHUNK_OVERHEAD && p <= src.len - PNG_CHUNK_OVERHEAD else {
        return PngChunk { .. }, Status.NeedMore;
    }
    let rem = src[p..];
    let clen_u32, _ = read_u32be(rem, 0);
    let clen: i64 = clen_u32;
    guard clen <= PNG_MAX_CHUNK_LEN else { return PngChunk { .. }, Status.CorruptedData; }
    let crc_rel = 8 + clen;
    guard crc_rel >= 8 && crc_rel <= rem.len - 4 else { return PngChunk { .. }, Status.NeedMore; }
    let calc_crc = crc32_ieee(rem[4..crc_rel]);
    let file_crc, _ = read_u32be(rem, crc_rel);
    guard calc_crc == file_crc else { return PngChunk { .. }, Status.CorruptedData; }

    pos = p + crc_rel + 4;
    return PngChunk {
        raw_off:  p,
        type_off: p + 4,
        data_off: p + 8,
        data_len: clen,
    }, Status.Ok;
}

checkfree fn png_find_nul(data: const u8[:], start: i64) -> i64, bool {
    guard start >= 0 && start <= data.len else { return -1, false; }
    let tail = data[start..];
    for &b, idx in tail {
        if b == 0 {
            return start + idx, true;
        }
    }
    return -1, false;
}

fn png_decode_text(raw: const u8[:], out: u8[..256]&) -> bool {
    out.clear();
    let trimmed = trim_before_nul(raw);
    guard trimmed.len > 0 else { return false; }
    if is_valid_utf8(trimmed) {
        let cap_len = if trimmed.len > 256 { utf8_trunc_len(trimmed, 256) } else { trimmed.len };
        guard cap_len > 0 && cap_len <= trimmed.len else { return false; }
        out.append(trimmed[..cap_len]);
        return true;
    }
    let l1 = if trimmed.len > 128 { trimmed[..128] } else { trimmed };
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
    guard ok && nul >= 1 && nul <= PNG_MAX_KW_LEN && nul < data.len else {
        return Status.CorruptedData;
    }
    let kw = data[..nul];
    let raw = data[nul + 1..];
    if ascii_ieq(kw, "XML:com.adobe.xmp") {
        png_apply_text_kv(kw, raw, bag, meta);
        return Status.Ok;
    }
    var buf: u8[..256] = [];
    if png_decode_text(raw, buf) {
        png_apply_text_kv(kw, buf[..], bag, meta);
    }
    return Status.Ok;
}

fn png_apply_compressed_text(
    kw:        const u8[:],
    comp_data: const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
) -> Status {
    var scratch: u8[..16384] = [];
    let st = zlib_inflate(comp_data, scratch, PNG_ZLIB_SCRATCH_CAP);
    guard st.ok() else {
        return if st == Status.NeedMore { Status.CorruptedData } else { st };
    }
    if ascii_ieq(kw, "XML:com.adobe.xmp") {
        png_apply_text_kv(kw, scratch[..], bag, meta);
        return Status.Ok;
    }
    var buf: u8[..256] = [];
    if png_decode_text(scratch[..], buf) {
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
    let comp_method = data[nul + 2];
    let lang_end, ok2 = png_find_nul(data, nul + 3);
    guard ok2 else { return Status.CorruptedData; }
    let trans_end, ok3 = png_find_nul(data, lang_end + 1);
    guard ok3 && trans_end >= 0 && trans_end < data.len else { return Status.CorruptedData; }
    let text_raw = data[trans_end + 1..];

    if comp_flag != 0 {
        guard comp_flag == 1 else { return Status.CorruptedData; }
        guard comp_method == 0 else { return Status.UnsupportedFormat; }
        return png_apply_compressed_text(kw, text_raw, bag, meta);
    }
    if ascii_ieq(kw, "XML:com.adobe.xmp") {
        png_apply_text_kv(kw, text_raw, bag, meta);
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
    let comp_method = data[nul + 1];
    guard comp_method == 0 else { return Status.UnsupportedFormat; }
    return png_apply_compressed_text(kw, data[nul + 2..], bag, meta);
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
        let data = png_slice(src, ch.data_off, ch.data_off + ch.data_len);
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
        if b == ' ' && prev_space { return false; }
        prev_space = b == ' ';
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

// Appends an uncompressed UTF-8 PNG `iTXt` chunk (`keyword\0\0\0\0\0text`) with IEEE CRC-32 into `out`.
// Rolls back `out` via `defer` on invalid keyword, invalid UTF-8, embedded NUL, or overflow.
//
// Example:
//   // png_write_itxt("Title", "Привет", out) -> writes valid uncompressed UTF-8 iTXt chunk
fn png_write_itxt<B>(keyword: const u8[:], text: const u8[:], out: B&) -> Status {
    guard png_valid_keyword(keyword) else { return Status.InvalidFormat; }
    guard is_valid_utf8(text) else { return Status.InvalidFormat; }
    for b in text {
        guard b != 0 else { return Status.InvalidFormat; }
    }
    let total_data = keyword.len + 5 + text.len;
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
    out.append("iTXt");
    out.append(keyword);
    out.push(0);
    out.push(0);
    out.push(0);
    out.push(0);
    out.push(0);
    out.append(text);
    let crc = crc32_ieee(out[crc_start..out.len]);
    let _ = write_u32be(out, crc);

    committed = true;
    return Status.Ok;
}

// Appends a `tEXt` chunk when `text` is pure ASCII, or an uncompressed UTF-8 `iTXt` chunk otherwise.
fn png_write_text_auto<B>(keyword: const u8[:], text: const u8[:], out: B&) -> Status {
    if !has_non_ascii(text) {
        return png_write_text(keyword, text, out);
    }
    return png_write_itxt(keyword, text, out);
}

// Validates `exif_bytes` as TIFF/EXIF and appends a PNG `eXIf` chunk with IEEE CRC-32 into `out`.
fn png_write_exif<B>(exif_bytes: const u8[:], out: B&) -> Status {
    let _, st = exif_validate_tiff(exif_bytes);
    guard st.ok() else { return st; }
    return png_write_chunk("eXIf", exif_bytes, out);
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
    let out_bytes = out[..];
    let crc_off = c_start + 4;
    guard crc_off >= 0 && crc_off <= out_bytes.len else { return Status.CorruptedData; }
    let _ = patch_u32be(out_bytes, c_start, dlen as! u32);
    let crc = crc32_ieee(out_bytes[crc_off..]);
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

        let is_exif = png_type_is(src, ch.type_off, "eXIf");
        if is_exif && (opts.strip_privacy || opts.strip_gps_only) {
            let est = png_write_stripped_exif(png_slice(src, ch.data_off, ch.data_off + ch.data_len), opts, out);
            guard est.ok() else { return est; }
        } else if png_is_safe_chunk(src, ch.type_off)
            || is_exif
            || (!opts.strip_privacy && (png_is_privacy_chunk(src, ch.type_off) || opts.preserve_unknown))
        {
            let raw_chunk = png_slice(src, ch.raw_off, pos);
            guard out.cap - out.len >= raw_chunk.len else { return Status.BufferTooSmall; }
            out.append(raw_chunk);
        }

        if is_iend {
            break;
        }
    }

    committed = true;
    return Status.Ok;
}

fn png_pick_meta_or_bag(
    meta_val: const u8[:],
    bag:      const TagBag&,
    k0:       const u8[:],
    k1:       const u8[:] = "",
    k2:       const u8[:] = "",
    k3:       const u8[:] = "",
) -> const u8[:] {
    let m = trim_before_nul(meta_val);
    if m.len > 0 { return m; }
    let v0, ok0 = bag.get_text(k0);
    if ok0 {
        let t0 = trim_before_nul(v0);
        if t0.len > 0 { return t0; }
    }
    if k1.len > 0 {
        let v1, ok1 = bag.get_text(k1);
        if ok1 {
            let t1 = trim_before_nul(v1);
            if t1.len > 0 { return t1; }
        }
    }
    if k2.len > 0 {
        let v2, ok2 = bag.get_text(k2);
        if ok2 {
            let t2 = trim_before_nul(v2);
            if t2.len > 0 { return t2; }
        }
    }
    if k3.len > 0 {
        let v3, ok3 = bag.get_text(k3);
        if ok3 {
            let t3 = trim_before_nul(v3);
            if t3.len > 0 { return t3; }
        }
    }
    return "";
}

fn png_is_mapped_key(k: const u8[:]) -> bool {
    return ascii_ieq(k, "Title") || ascii_ieq(k, "TIT2")
        || ascii_ieq(k, "Artist") || ascii_ieq(k, "Author") || ascii_ieq(k, "TPE1")
        || ascii_ieq(k, "Comment") || ascii_ieq(k, "Description") || ascii_ieq(k, "COMM")
        || ascii_ieq(k, "Software") || ascii_ieq(k, "Encoder") || ascii_ieq(k, "TENC")
        || ascii_ieq(k, "Creation Time") || ascii_ieq(k, "Date") || ascii_ieq(k, "Year") || ascii_ieq(k, "TDRC");
}

fn png_emit_bag_texts<B>(
    bag:  const TagBag&,
    meta: const TagMeta&,
    opts: WriteOpts,
    out:  B&,
) -> Status {
    let title = png_pick_meta_or_bag(meta.title_slice(), bag, "Title", "TITLE", "TIT2");
    if title.len > 0 {
        let st = png_write_text_auto("Title", title, out);
        guard st.ok() else { return st; }
    }
    let artist = png_pick_meta_or_bag(meta.artist_slice(), bag, "Artist", "Author", "ARTIST", "TPE1");
    if artist.len > 0 {
        let st = png_write_text_auto("Artist", artist, out);
        guard st.ok() else { return st; }
    }
    let comment = png_pick_meta_or_bag(meta.comment_slice(), bag, "Comment", "Description", "COMMENT", "COMM");
    if comment.len > 0 {
        let st = png_write_text_auto("Comment", comment, out);
        guard st.ok() else { return st; }
    }
    let sw = png_pick_meta_or_bag(meta.encoder_slice(), bag, "Software", "Encoder", "ENCODER", "TENC");
    if sw.len > 0 {
        let st = png_write_text_auto("Software", sw, out);
        guard st.ok() else { return st; }
    }
    let year = png_pick_meta_or_bag(meta.year_slice(), bag, "Creation Time", "DATE", "YEAR", "TDRC");
    if year.len > 0 {
        let st = png_write_text_auto("Creation Time", year, out);
        guard st.ok() else { return st; }
    }

    if opts.preserve_unknown {
        for i in bag.count() {
            let k = bag.key_at(i);
            let v = trim_before_nul(bag.val_at(i));
            if v.len == 0 || png_is_mapped_key(k) || !png_valid_keyword(k) {
                continue;
            }
            if ascii_ieq(k, "XMP") && v == "present" {
                continue;
            }
            let st = png_write_text_auto(k, v, out);
            guard st.ok() else { return st; }
        }
    }
    return Status.Ok;
}

// Rewrites PNG metadata from `bag` and `meta` into `out`, preserving critical and safe
// colorimetry chunks bit-exact while emitting `tEXt`/`iTXt` (via `png_write_text_auto`) and
// optional `eXIf`. Rolls back `out` via `defer` on malformed PNG or overflow.
//
// Example:
//   // png_write_metadata(src, bag, meta, WriteOpts { .. }, out) -> preserves IDAT/iCCP, writes tEXt/iTXt + eXIf
fn png_write_metadata<B>(
    src:  const u8[:],
    bag:  const TagBag&,
    meta: const TagMeta&,
    opts: WriteOpts,
    out:  B&,
) -> Status {
    if opts.strip_privacy {
        return png_strip_privacy(src, opts, out);
    }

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
    let ihdr, st0 = png_next_chunk(src, pos);
    guard st0.ok() else { return st0; }
    guard png_type_is(src, ihdr.type_off, "IHDR") && ihdr.data_len == PNG_IHDR_LEN else {
        return Status.CorruptedData;
    }
    let ihdr_raw = png_slice(src, ihdr.raw_off, pos);
    guard out.cap - out.len >= ihdr_raw.len else { return Status.BufferTooSmall; }
    out.append(ihdr_raw);

    var text_emitted = false;
    var saw_exif = false;
    loop {
        let ch, st = png_next_chunk(src, pos);
        guard st.ok() else { return st; }
        let is_iend = png_type_is(src, ch.type_off, "IEND");
        if is_iend {
            guard ch.data_len == 0 else { return Status.CorruptedData; }
        }
        let is_idat = png_type_is(src, ch.type_off, "IDAT");
        if !text_emitted && (is_idat || is_iend) {
            let tst = png_emit_bag_texts(bag, meta, opts, out);
            guard tst.ok() else { return tst; }
            text_emitted = true;
        }
        if is_iend && !saw_exif && (meta.has_exif || (meta.orientation >= 1 && meta.orientation <= 8)) {
            var exif_buf: u8[..2048] = [];
            let bst = exif_build_from_meta(bag, meta, true, exif_buf);
            guard bst.ok() else { return bst; }
            if exif_buf.len > 0 {
                let est = png_write_exif(exif_buf[..], out);
                guard est.ok() else { return est; }
            }
        }

        let is_txt = png_type_is(src, ch.type_off, "tEXt")
            || png_type_is(src, ch.type_off, "iTXt")
            || png_type_is(src, ch.type_off, "zTXt");
        let is_exif = png_type_is(src, ch.type_off, "eXIf");
        if is_exif {
            saw_exif = true;
            if opts.strip_gps_only {
                let est = png_write_stripped_exif(
                    png_slice(src, ch.data_off, ch.data_off + ch.data_len), opts, out,
                );
                guard est.ok() else { return est; }
            } else {
                let raw_chunk = png_slice(src, ch.raw_off, pos);
                guard out.cap - out.len >= raw_chunk.len else { return Status.BufferTooSmall; }
                out.append(raw_chunk);
            }
        } else if !is_txt && (png_is_safe_chunk(src, ch.type_off) || opts.preserve_unknown) {
            let raw_chunk = png_slice(src, ch.raw_off, pos);
            guard out.cap - out.len >= raw_chunk.len else { return Status.BufferTooSmall; }
            out.append(raw_chunk);
        }

        if is_iend {
            break;
        }
    }

    committed = true;
    return Status.Ok;
}
