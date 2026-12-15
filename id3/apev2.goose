// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose zero-allocation APEv2 (APETAGEX v2000) reader, writer, rewriter, and stripper.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import id3.id3v1;

const APEV2_MAGIC:           const u8[:] = "APETAGEX";
const APEV2_HEADER_LEN:      i64         = 32;
const APEV2_ITEM_HEADER_LEN: i64         = 8;
const APEV2_VERSION:         u32         = 2000;
const APEV2_V1_VERSION:      u32         = 1000;
const APEV2_MIN_KEY_LEN:     i64         = 1;
const APEV2_MIN_WRITE_KEY:   i64         = 2;
const APEV2_MAX_KEY_LEN:     i64         = 255;
const APEV2_MIN_ITEM_BYTES:  i64         = 10; // 8-byte header + >=1-byte key + NUL

const APEV2_FLAG_HAS_HEADER: u32 = 0x80000000;
const APEV2_FLAG_NO_FOOTER:  u32 = 0x40000000;
const APEV2_FLAG_IS_HEADER:  u32 = 0x20000000;

const APEV2_ITEM_TYPE_MASK: u32 = 0x00000006;
const APEV2_ITEM_UTF8:      u32 = 0x00000000;
const APEV2_ITEM_BINARY:    u32 = 0x00000002;
const APEV2_ITEM_EXTERNAL:  u32 = 0x00000004;

const APEV2_COVER_FRONT_KEY: const u8[:] = "Cover Art (Front)";
const APEV2_COVER_BACK_KEY:  const u8[:] = "Cover Art (Back)";
const APEV2_COVER_PREFIX:    const u8[:] = "Cover Art (";

struct ApeHeader {
    version:    u32 = 0,
    tag_size:   u32 = 0,
    item_count: u32 = 0,
    flags:      u32 = 0,
}

struct ApeSpanInfo {
    start:      i64  = 0,
    end:        i64  = 0,
    items_off:  i64  = 0,
    items_end:  i64  = 0,
    item_count: u32  = 0,
    found:      bool = false,
}

struct ApeReadState {
    artist_primary: bool = false,
    year_primary:   bool = false,
    cover_is_front: bool = false,
    items_parsed:   i64  = 0,
}

fn apev2_parse_header_at(src: const u8[:], off: i64) -> ApeHeader, bool {
    guard off >= 0 && src.len >= APEV2_HEADER_LEN && off <= src.len - APEV2_HEADER_LEN else {
        return ApeHeader { .. }, false;
    }
    guard src[off..off + 8] == APEV2_MAGIC else {
        return ApeHeader { .. }, false;
    }
    let ver, ok_v = read_u32le(src, off + 8);
    let tsz, ok_s = read_u32le(src, off + 12);
    let cnt, ok_c = read_u32le(src, off + 16);
    let flg, ok_f = read_u32le(src, off + 20);
    guard ok_v && ok_s && ok_c && ok_f else {
        return ApeHeader { .. }, false;
    }
    return ApeHeader {
        version:    ver,
        tag_size:   tsz,
        item_count: cnt,
        flags:      flg,
    }, true;
}

fn apev2_check_tail_at(src: const u8[:], tail_end: i64) -> ApeSpanInfo {
    guard tail_end >= APEV2_HEADER_LEN && tail_end <= src.len else {
        return ApeSpanInfo { .. };
    }
    let ftr_off = tail_end - APEV2_HEADER_LEN;
    let ftr, ok = apev2_parse_header_at(src, ftr_off);
    guard ok && ftr.version == APEV2_VERSION else {
        return ApeSpanInfo { .. };
    }
    guard (ftr.flags & APEV2_FLAG_IS_HEADER) == 0 && (ftr.flags & APEV2_FLAG_NO_FOOTER) == 0 else {
        return ApeSpanInfo { .. };
    }
    let tag_sz: i64 = ftr.tag_size;
    guard tag_sz >= APEV2_HEADER_LEN && tag_sz <= tail_end else {
        return ApeSpanInfo { .. };
    }
    let items_start = tail_end - tag_sz;
    if (ftr.flags & APEV2_FLAG_HAS_HEADER) != 0 {
        guard items_start >= APEV2_HEADER_LEN else {
            return ApeSpanInfo { .. };
        }
        let hdr_off = items_start - APEV2_HEADER_LEN;
        let hdr, hok = apev2_parse_header_at(src, hdr_off);
        guard hok
            && hdr.version == APEV2_VERSION
            && (hdr.flags & APEV2_FLAG_IS_HEADER) != 0
            && hdr.tag_size == ftr.tag_size
            && hdr.item_count == ftr.item_count else {
            return ApeSpanInfo { .. };
        }
        return ApeSpanInfo {
            start:      hdr_off,
            end:        tail_end,
            items_off:  items_start,
            items_end:  ftr_off,
            item_count: ftr.item_count,
            found:      true,
        };
    }
    return ApeSpanInfo {
        start:      items_start,
        end:        tail_end,
        items_off:  items_start,
        items_end:  ftr_off,
        item_count: ftr.item_count,
        found:      true,
    };
}

fn apev2_check_head(src: const u8[:]) -> ApeSpanInfo {
    let hdr, ok = apev2_parse_header_at(src, 0);
    guard ok && hdr.version == APEV2_VERSION && (hdr.flags & APEV2_FLAG_IS_HEADER) != 0 else {
        return ApeSpanInfo { .. };
    }
    let has_footer = (hdr.flags & APEV2_FLAG_NO_FOOTER) == 0;
    let tag_sz: i64 = hdr.tag_size;
    if has_footer {
        guard tag_sz >= APEV2_HEADER_LEN else { return ApeSpanInfo { .. }; }
    }
    guard tag_sz <= src.len - APEV2_HEADER_LEN else { return ApeSpanInfo { .. }; }
    let total_end = APEV2_HEADER_LEN + tag_sz;
    if has_footer {
        let ftr_off = total_end - APEV2_HEADER_LEN;
        let ftr, fok = apev2_parse_header_at(src, ftr_off);
        guard fok
            && ftr.version == APEV2_VERSION
            && (ftr.flags & APEV2_FLAG_IS_HEADER) == 0
            && ftr.tag_size == hdr.tag_size
            && ftr.item_count == hdr.item_count else {
            return ApeSpanInfo { .. };
        }
        return ApeSpanInfo {
            start:      0,
            end:        total_end,
            items_off:  APEV2_HEADER_LEN,
            items_end:  ftr_off,
            item_count: hdr.item_count,
            found:      true,
        };
    }
    return ApeSpanInfo {
        start:      0,
        end:        total_end,
        items_off:  APEV2_HEADER_LEN,
        items_end:  total_end,
        item_count: hdr.item_count,
        found:      true,
    };
}

fn apev2_locate_span(src: const u8[:]) -> ApeSpanInfo {
    let eof_span = apev2_check_tail_at(src, src.len);
    if eof_span.found {
        return eof_span;
    }
    if id3v1_has_footer(src) {
        let pre_v1_span = apev2_check_tail_at(src, src.len - ID3V1_TAG_LEN);
        if pre_v1_span.found {
            return pre_v1_span;
        }
    }
    return apev2_check_head(src);
}

// Detects an APEv2 (`APETAGEX`, version 2000) tag span `[start, end)` at EOF,
// immediately before a trailing 128-byte ID3v1 `"TAG"` footer, or at the start of `src`.
//
// Example:
//   let start, end, ok = apev2_find_span(audio_with_ape);
fn apev2_find_span(src: const u8[:]) -> i64, i64, bool {
    let info = apev2_locate_span(src);
    return info.start, info.end, info.found;
}

fn apev2_diagnose_missing(src: const u8[:]) -> Status {
    if src.len == 0 {
        return Status.InvalidFormat;
    }
    if src.len < APEV2_MAGIC.len && is_partial_prefix(src, APEV2_MAGIC) {
        return Status.NeedMore;
    }
    if src.len >= APEV2_MAGIC.len && has_prefix(src, APEV2_MAGIC) {
        if src.len < APEV2_HEADER_LEN {
            return Status.NeedMore;
        }
        let hdr, ok = apev2_parse_header_at(src, 0);
        if !ok { return Status.CorruptedData; }
        if hdr.version == APEV2_V1_VERSION { return Status.UnsupportedFormat; }
        if hdr.version != APEV2_VERSION { return Status.CorruptedData; }
        let tag_sz: i64 = hdr.tag_size;
        if (hdr.flags & APEV2_FLAG_IS_HEADER) != 0 {
            if (hdr.flags & APEV2_FLAG_NO_FOOTER) == 0 && tag_sz < APEV2_HEADER_LEN {
                return Status.CorruptedData;
            }
            if tag_sz > src.len - APEV2_HEADER_LEN {
                return Status.NeedMore;
            }
        }
        return Status.CorruptedData;
    }

    let tail_end = id3v1_strip_len(src);
    if tail_end >= APEV2_HEADER_LEN && tail_end <= src.len {
        let ftr_off = tail_end - APEV2_HEADER_LEN;
        let ftr, ok = apev2_parse_header_at(src, ftr_off);
        if ok {
            return if ftr.version == APEV2_V1_VERSION { Status.UnsupportedFormat } else { Status.CorruptedData };
        }
    }
    if src.len >= APEV2_HEADER_LEN {
        let ftr, ok = apev2_parse_header_at(src, src.len - APEV2_HEADER_LEN);
        if ok {
            return if ftr.version == APEV2_V1_VERSION { Status.UnsupportedFormat } else { Status.CorruptedData };
        }
    }
    return Status.InvalidFormat;
}

checkfree fn apev2_is_valid_read_key(key: const u8[:]) -> bool {
    guard key.len >= APEV2_MIN_KEY_LEN && key.len <= APEV2_MAX_KEY_LEN else { return false; }
    for b in key {
        if b < 0x20 || b > 0x7E {
            return false;
        }
    }
    return true;
}

checkfree fn apev2_is_valid_write_key(key: const u8[:]) -> bool {
    guard key.len >= APEV2_MIN_WRITE_KEY && key.len <= APEV2_MAX_KEY_LEN else { return false; }
    for b in key {
        if b < 0x20 || b > 0x7E {
            return false;
        }
    }
    if key == "ID3" || key == "TAG" || key == "OggS" || key == "MP+" {
        return false;
    }
    return true;
}

fn apev2_find_nul(src: const u8[:], start: i64, end: i64) -> i64 {
    guard start >= 0 && start <= end && end <= src.len else { return -1; }
    for &b, i in src[start..end] {
        if b == 0 {
            return start + i;
        }
    }
    return -1;
}

fn apev2_normalize_text(raw: const u8[:], scratch: u8[..1024]&) -> const u8[:] {
    scratch.clear();
    let trimmed = trim_before_nul(raw);
    if trimmed.len == 0 {
        return "";
    }
    if is_valid_utf8(trimmed) {
        if cp1251_looks_like_mojibake(trimmed) {
            let take = min(trimmed.len, 1024);
            guard take >= 0 && take <= trimmed.len else { return ""; }
            if cp1251_repair_mojibake(trimmed[..take], scratch) {
                return scratch[..];
            }
            return "";
        }
        let n = utf8_trunc_len(trimmed, scratch.cap);
        if n > 0 && n <= trimmed.len {
            scratch.append(trimmed[..n]);
            return scratch[..];
        }
        return "";
    }
    let take = min(trimmed.len, 340);
    guard take >= 0 && take <= trimmed.len else { return ""; }
    if cp1251_decode_to_utf8(trimmed[..take], scratch) {
        return scratch[..];
    }
    return "";
}

fn apev2_apply_text_kv(
    key:      const u8[:],
    val:      const u8[:],
    is_first: bool,
    bag:      TagBag&,
    meta:     TagMeta&,
    state:    ApeReadState&,
) {
    let _ = bag.add_text(key, val);
    state.items_parsed += 1;
    meta.found = true;
    if !is_first {
        return;
    }

    if ascii_ieq(key, "TITLE") {
        if meta.title_len == 0 { meta.set_title(val); }
    } else if ascii_ieq(key, "ARTIST") {
        if !state.artist_primary {
            meta.set_artist(val);
            state.artist_primary = true;
        }
    } else if ascii_ieq(key, "ALBUMARTIST") || ascii_ieq(key, "ALBUM ARTIST") {
        if meta.album_artist_len == 0 { meta.set_album_artist(val); }
        if !state.artist_primary && meta.artist_len == 0 {
            meta.set_artist(val);
        }
    } else if ascii_ieq(key, "ALBUM") {
        if meta.album_len == 0 { meta.set_album(val); }
    } else if ascii_ieq(key, "YEAR") {
        if !state.year_primary {
            meta.set_year(val);
            state.year_primary = true;
        }
    } else if ascii_ieq(key, "DATE") {
        if !state.year_primary && meta.year_len == 0 {
            meta.set_year(val);
        }
    } else if ascii_ieq(key, "GENRE") {
        if meta.genre_len == 0 { meta.set_genre(val); }
    } else if ascii_ieq(key, "COMMENT") {
        if meta.comment_len == 0 { meta.set_comment(val); }
    } else if ascii_ieq(key, "ENCODER") || ascii_ieq(key, "TOOL") {
        if meta.encoder_len == 0 { meta.set_encoder(val); }
    } else if ascii_ieq(key, "STATION") {
        if meta.station_len == 0 { meta.set_station(val); }
    } else if ascii_ieq(key, "TRACK") || ascii_ieq(key, "TRACKNUMBER") {
        let num, total, ok = parse_u16_pair(val);
        if ok && num > 0 && meta.track_num == 0 { meta.track_num = num; }
        if ok && total > 0 && meta.track_total == 0 { meta.track_total = total; }
    } else if ascii_ieq(key, "DISC") || ascii_ieq(key, "DISCNUMBER") || ascii_ieq(key, "MEDIA") {
        let num, total, ok = parse_u16_pair(val);
        if ok && num > 0 && meta.disc_num == 0 { meta.disc_num = num; }
        if ok && total > 0 && meta.disc_total == 0 { meta.disc_total = total; }
    } else if ascii_ieq(key, "BPM") {
        let bpm, _, ok = parse_u16_pair(val);
        if ok && bpm > 0 && meta.bpm == 0 { meta.bpm = bpm; }
    }
}

fn apev2_ends_with_ieq(s: const u8[:], suffix: const u8[:]) -> bool {
    guard s.len >= suffix.len else { return false; }
    let off = s.len - suffix.len;
    guard off >= 0 && off <= s.len else { return false; }
    return ascii_ieq(s[off..], suffix);
}

fn apev2_resolve_cover_mime(filename: const u8[:], img: const u8[:]) -> PictureMime {
    let sniffed = sniff_picture_mime(img);
    if sniffed != PictureMime.Other {
        return sniffed;
    }
    if apev2_ends_with_ieq(filename, ".jpg") || apev2_ends_with_ieq(filename, ".jpeg") {
        return PictureMime.Jpeg;
    }
    if apev2_ends_with_ieq(filename, ".png") { return PictureMime.Png; }
    if apev2_ends_with_ieq(filename, ".webp") { return PictureMime.Webp; }
    if apev2_ends_with_ieq(filename, ".gif") { return PictureMime.Gif; }
    if apev2_ends_with_ieq(filename, ".bmp") { return PictureMime.Bmp; }
    if apev2_ends_with_ieq(filename, ".svg") { return PictureMime.Svg; }
    return PictureMime.Other;
}

fn apev2_cover_pic_type(key: const u8[:]) -> u8, bool {
    if ascii_ieq(key, APEV2_COVER_FRONT_KEY) {
        return PIC_FRONT_COVER, true;
    }
    if ascii_ieq(key, APEV2_COVER_BACK_KEY) {
        return PIC_BACK_COVER, true;
    }
    if key.len > APEV2_COVER_PREFIX.len && ascii_ieq(key[..APEV2_COVER_PREFIX.len], APEV2_COVER_PREFIX) {
        return PIC_OTHER, true;
    }
    return 0, false;
}

fn apev2_read_cover_item<B>(
    key:       const u8[:],
    val:       const u8[:],
    val_off:   i64,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     ApeReadState&,
) {
    let pic_type, is_cover = apev2_cover_pic_type(key);
    guard is_cover else { return; }
    let nul_idx = apev2_find_nul(val, 0, val.len);
    guard nul_idx >= 0 && nul_idx < val.len else { return; }
    let img_start = nul_idx + 1;
    guard img_start < val.len else { return; }
    let filename = val[..nul_idx];
    let img = val[img_start..];

    state.items_parsed += 1;
    if state.cover_is_front { return; }
    if meta.has_picture && pic_type != PIC_FRONT_COVER { return; }

    if img.len > cover_out.cap {
        cover_out.resize(0);
        meta.has_picture = false;
        meta.picture_mime = PictureMime.None;
        bag.clear_pictures();
        if pic_type == PIC_FRONT_COVER {
            state.cover_is_front = true;
        }
        return;
    }

    cover_out.resize(0);
    cover_out.append(img);
    let pm = apev2_resolve_cover_mime(filename, img);
    meta.picture_mime = pm;
    meta.has_picture = true;
    meta.found = true;
    if pic_type == PIC_FRONT_COVER {
        state.cover_is_front = true;
    }
    let _ = bag.set_picture(PicMeta {
        mime:     pm,
        pic_type: pic_type,
        data_off: val_off + img_start,
        data_len: img.len,
        ..
    });
}

// Parses an APEv2 (`APETAGEX`, version 2000) tag from `src` (at EOF, before ID3v1, or at start)
// into `bag`, `meta`, and `cover_out`.
// Supports multi-value NUL-separated UTF-8 items via `bag.add_text` and binary
// `Cover Art (Front)` / `Cover Art (Back)` (`filename\0<image_bytes>`).
// Sets `ContainerKind.Ape` and `MediaKind.Audio`.
//
// Example:
//   let st = apev2_read_into(ape_bytes, bag, meta, cover_out);
fn apev2_read_into<B>(
    src:       const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> Status {
    let span = apev2_locate_span(src);
    if !span.found {
        return apev2_diagnose_missing(src);
    }

    guard span.items_off >= 0 && span.items_off <= span.items_end && span.items_end <= src.len else {
        return Status.CorruptedData;
    }
    let items_avail = span.items_end - span.items_off;
    let item_cnt: i64 = span.item_count;
    guard item_cnt <= items_avail / APEV2_MIN_ITEM_BYTES else {
        return Status.CorruptedData;
    }

    let saved_meta = meta;
    let saved_cov = cover_out.len;
    var committed = false;
    defer if !committed {
        meta = saved_meta;
        cover_out.resize(saved_cov);
    }

    meta.container = ContainerKind.Ape;
    meta.media_kind = MediaKind.Audio;

    var pos = span.items_off;
    var state = ApeReadState { .. };
    var scratch: u8[..1024] = [];

    for _ in item_cnt {
        guard pos >= span.items_off && span.items_end - pos >= APEV2_ITEM_HEADER_LEN else {
            return Status.CorruptedData;
        }
        let val_len_u32, ok_vl = read_u32le(src, pos);
        let item_flags, ok_fl = read_u32le(src, pos + 4);
        guard ok_vl && ok_fl else { return Status.CorruptedData; }

        let key_start = pos + APEV2_ITEM_HEADER_LEN;
        let nul_pos = apev2_find_nul(src, key_start, span.items_end);
        guard key_start >= 0 && nul_pos > key_start && nul_pos < span.items_end && nul_pos <= src.len else {
            return Status.CorruptedData;
        }
        let key = src[key_start..nul_pos];
        guard apev2_is_valid_read_key(key) else {
            return Status.CorruptedData;
        }

        let val_start = nul_pos + 1;
        let val_len: i64 = val_len_u32;
        guard val_start >= 0 && val_len >= 0 && val_len <= span.items_end - val_start else {
            return Status.CorruptedData;
        }
        let val_end = val_start + val_len;
        guard val_end >= val_start && val_end <= src.len else {
            return Status.CorruptedData;
        }
        let val = src[val_start..val_end];
        pos = val_end;

        let item_type = item_flags & APEV2_ITEM_TYPE_MASK;
        if item_type == APEV2_ITEM_UTF8 {
            var seg_pos: i64 = 0;
            var is_first = true;
            for b, i in val {
                if b == 0 {
                    guard seg_pos >= 0 && seg_pos <= i && i <= val.len else { break; }
                    if i > seg_pos {
                        let norm = apev2_normalize_text(val[seg_pos..i], scratch);
                        if norm.len > 0 {
                            apev2_apply_text_kv(key, norm, is_first, bag, meta, state);
                            is_first = false;
                        }
                    }
                    seg_pos = i + 1;
                }
            }
            if seg_pos >= 0 && seg_pos < val.len {
                let norm = apev2_normalize_text(val[seg_pos..], scratch);
                if norm.len > 0 {
                    apev2_apply_text_kv(key, norm, is_first, bag, meta, state);
                }
            }
        } else if item_type == APEV2_ITEM_BINARY {
            apev2_read_cover_item(key, val, val_start, bag, meta, cover_out, state);
        }
    }

    if state.items_parsed > 0 {
        meta.found = true;
    }
    committed = true;
    return Status.Ok;
}

fn apev2_write_header_block<B>(
    tag_size:   u32,
    item_count: u32,
    flags:      u32,
    out:        B&,
) -> bool {
    guard APEV2_HEADER_LEN <= out.cap - out.len else { return false; }
    out.append(APEV2_MAGIC);
    guard write_u32le(out, APEV2_VERSION) else { return false; }
    guard write_u32le(out, tag_size) else { return false; }
    guard write_u32le(out, item_count) else { return false; }
    guard write_u32le(out, flags) else { return false; }
    for _ in 8 {
        out.push(0);
    }
    return true;
}

fn apev2_append_item_raw<B>(
    key:   const u8[:],
    flags: u32,
    val:   const u8[:],
    out:   B&,
) -> bool {
    guard apev2_is_valid_write_key(key) else { return false; }
    let need = APEV2_ITEM_HEADER_LEN + key.len + 1 + val.len;
    guard need <= out.cap - out.len else { return false; }
    guard write_u32le(out, val.len as! u32) else { return false; }
    guard write_u32le(out, flags) else { return false; }
    out.append(key);
    out.push(0);
    if val.len > 0 {
        out.append(val);
    }
    return true;
}

fn apev2_append_text_item<B>(
    key:   const u8[:],
    val:   const u8[:],
    count: u32&,
    out:   B&,
) -> bool {
    if val.len == 0 { return true; }
    guard apev2_append_item_raw(key, APEV2_ITEM_UTF8, val, out) else { return false; }
    count += 1;
    return true;
}

fn apev2_append_bag_key_multi<B>(
    out_key: const u8[:],
    bag:     const TagBag&,
    bag_key: const u8[:],
    count:   u32&,
    out:     B&,
) -> bool {
    let n = bag.count_key(bag_key);
    guard n > 0 else { return true; }
    if n == 1 {
        let v, _ = bag.get_text_nth(bag_key, 0);
        return apev2_append_text_item(out_key, v, count, out);
    }
    guard apev2_is_valid_write_key(out_key) else { return false; }

    var val_len:   i64 = 0;
    var non_empty: i64 = 0;
    for i in n {
        let v, ok = bag.get_text_nth(bag_key, i);
        if ok && v.len > 0 {
            val_len += if non_empty > 0 { 1 + v.len } else { v.len };
            non_empty += 1;
        }
    }
    if non_empty == 0 { return true; }

    let total_need = APEV2_ITEM_HEADER_LEN + out_key.len + 1 + val_len;
    guard total_need <= out.cap - out.len else { return false; }
    guard write_u32le(out, val_len as! u32) else { return false; }
    guard write_u32le(out, APEV2_ITEM_UTF8) else { return false; }
    out.append(out_key);
    out.push(0);
    var wrote: i64 = 0;
    for i in n {
        let v, ok = bag.get_text_nth(bag_key, i);
        if ok && v.len > 0 {
            if wrote > 0 { out.push(0); }
            out.append(v);
            wrote += 1;
        }
    }
    count += 1;
    return true;
}

fn apev2_append_primary_text<B>(
    out_key:  const u8[:],
    meta_val: const u8[:],
    bag:      const TagBag&,
    k0:       const u8[:],
    k1:       const u8[:],
    k2:       const u8[:],
    k3:       const u8[:],
    count:    u32&,
    out:      B&,
) -> bool {
    let keys: const u8[:][4] = [k0, k1, k2, k3];
    for &k in keys {
        if k.len == 0 { continue; }
        let cnt = bag.count_key(k);
        if cnt > 1 {
            let first, ok = bag.get_text_nth(k, 0);
            if ok && (meta_val.len == 0 || meta_val == first) {
                return apev2_append_bag_key_multi(out_key, bag, k, count, out);
            }
        }
    }
    let val = if meta_val.len > 0 { meta_val } else { bag.first_nonempty(k0, k1, k2, k3) };
    return apev2_append_text_item(out_key, val, count, out);
}

fn apev2_is_mapped_key(k: const u8[:]) -> bool {
    return ascii_ieq(k, "TITLE") || ascii_ieq(k, "TIT2") || ascii_ieq(k, "TT2")
        || ascii_ieq(k, "ARTIST") || ascii_ieq(k, "TPE1") || ascii_ieq(k, "TP1")
        || ascii_ieq(k, "ALBUM ARTIST") || ascii_ieq(k, "ALBUMARTIST") || ascii_ieq(k, "TPE2") || ascii_ieq(k, "TP2")
        || ascii_ieq(k, "ALBUM") || ascii_ieq(k, "TALB") || ascii_ieq(k, "TAL")
        || ascii_ieq(k, "YEAR") || ascii_ieq(k, "DATE") || ascii_ieq(k, "TDRC") || ascii_ieq(k, "TYER") || ascii_ieq(k, "TYE")
        || ascii_ieq(k, "GENRE") || ascii_ieq(k, "TCON") || ascii_ieq(k, "TCO")
        || ascii_ieq(k, "COMMENT") || ascii_ieq(k, "DESCRIPTION") || ascii_ieq(k, "COMM") || ascii_ieq(k, "COM")
        || ascii_ieq(k, "ENCODER") || ascii_ieq(k, "TOOL") || ascii_ieq(k, "TENC") || ascii_ieq(k, "TEN")
        || ascii_ieq(k, "STATION") || ascii_ieq(k, "TRSN")
        || ascii_ieq(k, "TRACK") || ascii_ieq(k, "TRACKNUMBER") || ascii_ieq(k, "TRCK") || ascii_ieq(k, "TRK")
        || ascii_ieq(k, "DISC") || ascii_ieq(k, "DISCNUMBER") || ascii_ieq(k, "MEDIA") || ascii_ieq(k, "TPOS") || ascii_ieq(k, "TPA")
        || ascii_ieq(k, "BPM") || ascii_ieq(k, "TBPM") || ascii_ieq(k, "TBP");
}

fn apev2_seen_key_earlier(bag: const TagBag&, idx: i64, key: const u8[:]) -> bool {
    for j in idx {
        if ascii_ieq(bag.key_at(j), key) {
            return true;
        }
    }
    return false;
}

fn apev2_cover_filename(pm: PictureMime) -> const u8[:] {
    return match pm {
        Jpeg => "cover.jpg",
        Png => "cover.png",
        Webp => "cover.webp",
        Gif => "cover.gif",
        Bmp => "cover.bmp",
        Svg => "cover.svg",
        _ => "cover.bin",
    };
}

fn apev2_append_cover_item<B>(
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    count:       u32&,
    out:         B&,
) -> bool {
    if cover_bytes.len == 0 { return true; }
    var eff_mime = cover_mime;
    if eff_mime == PictureMime.None || eff_mime == PictureMime.Other {
        eff_mime = sniff_picture_mime(cover_bytes);
    }
    let fname = apev2_cover_filename(eff_mime);
    let val_len = fname.len + 1 + cover_bytes.len;
    let total_need = APEV2_ITEM_HEADER_LEN + APEV2_COVER_FRONT_KEY.len + 1 + val_len;
    guard total_need <= out.cap - out.len else { return false; }

    guard write_u32le(out, val_len as! u32) else { return false; }
    guard write_u32le(out, APEV2_ITEM_BINARY) else { return false; }
    out.append(APEV2_COVER_FRONT_KEY);
    out.push(0);
    out.append(fname);
    out.push(0);
    out.append(cover_bytes);
    count += 1;
    return true;
}

fn apev2_append_preserved_items<B>(
    src:       const u8[:],
    span:      ApeSpanInfo,
    bag:       const TagBag&,
    has_cover: bool,
    count:     u32&,
    out:       B&,
) -> bool {
    guard span.found else { return true; }
    guard span.items_off >= 0 && span.items_off <= span.items_end && span.items_end <= src.len else {
        return true;
    }
    let item_cnt: i64 = span.item_count;
    guard item_cnt <= (span.items_end - span.items_off) / APEV2_MIN_ITEM_BYTES else {
        return true;
    }

    var pos = span.items_off;
    for _ in item_cnt {
        guard pos >= span.items_off && span.items_end - pos >= APEV2_ITEM_HEADER_LEN else { break; }
        let val_len_u32, ok_vl = read_u32le(src, pos);
        let item_flags, ok_fl = read_u32le(src, pos + 4);
        guard ok_vl && ok_fl else { break; }
        let key_start = pos + APEV2_ITEM_HEADER_LEN;
        let nul_pos = apev2_find_nul(src, key_start, span.items_end);
        guard key_start >= 0 && nul_pos > key_start && nul_pos < span.items_end && nul_pos <= src.len else {
            break;
        }
        let key = src[key_start..nul_pos];
        let val_start = nul_pos + 1;
        let val_len: i64 = val_len_u32;
        guard val_start >= 0 && val_len >= 0 && val_len <= span.items_end - val_start else { break; }
        let val_end = val_start + val_len;
        guard val_end >= val_start && val_end <= src.len else { break; }
        let val = src[val_start..val_end];
        pos = val_end;

        guard apev2_is_valid_write_key(key) else { continue; }
        let item_type = item_flags & APEV2_ITEM_TYPE_MASK;
        if item_type == APEV2_ITEM_BINARY {
            if has_cover && ascii_ieq(key, APEV2_COVER_FRONT_KEY) {
                continue;
            }
            guard apev2_append_item_raw(key, item_flags, val, out) else { return false; }
            count += 1;
        } else if item_type == APEV2_ITEM_UTF8 {
            if apev2_is_mapped_key(key) || bag.has_any(key) {
                continue;
            }
            if ascii_ieq(key, "LYRICS") && bag.has_any("LYRICS", "USLT") {
                continue;
            }
            guard apev2_append_item_raw(key, item_flags, val, out) else { return false; }
            count += 1;
        }
    }
    return true;
}

fn apev2_write_tag_with_preserved<B>(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    src:         const u8[:],
    span:        ApeSpanInfo,
    out:         B&,
) -> Status {
    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    guard apev2_write_header_block(0, 0, APEV2_FLAG_HAS_HEADER | APEV2_FLAG_IS_HEADER, out) else {
        return Status.BufferTooSmall;
    }

    let items_start = out.len;
    var count: u32 = 0;

    guard apev2_append_primary_text("Title", meta.title_slice(), bag, "TITLE", "TIT2", "TT2", "", count, out) else {
        return Status.BufferTooSmall;
    }
    guard apev2_append_primary_text("Artist", meta.artist_slice(), bag, "ARTIST", "TPE1", "TP1", "", count, out) else {
        return Status.BufferTooSmall;
    }
    guard apev2_append_primary_text("Album Artist", meta.album_artist_slice(), bag, "ALBUM ARTIST", "ALBUMARTIST", "TPE2", "TP2", count, out) else {
        return Status.BufferTooSmall;
    }
    guard apev2_append_primary_text("Album", meta.album_slice(), bag, "ALBUM", "TALB", "TAL", "", count, out) else {
        return Status.BufferTooSmall;
    }
    guard apev2_append_primary_text("Year", meta.year_slice(), bag, "YEAR", "DATE", "TDRC", "TYER", count, out) else {
        return Status.BufferTooSmall;
    }
    guard apev2_append_primary_text("Genre", meta.genre_slice(), bag, "GENRE", "TCON", "TCO", "", count, out) else {
        return Status.BufferTooSmall;
    }
    guard apev2_append_primary_text("Comment", meta.comment_slice(), bag, "COMMENT", "DESCRIPTION", "COMM", "COM", count, out) else {
        return Status.BufferTooSmall;
    }
    guard apev2_append_primary_text("Encoder", meta.encoder_slice(), bag, "ENCODER", "TOOL", "TENC", "TEN", count, out) else {
        return Status.BufferTooSmall;
    }
    guard apev2_append_primary_text("Station", meta.station_slice(), bag, "STATION", "TRSN", "", "", count, out) else {
        return Status.BufferTooSmall;
    }

    var num_buf: u8[..16] = [];
    if meta.track_num > 0 || meta.track_total > 0 {
        let _ = format_u16_pair(num_buf, meta.track_num, meta.track_total);
        guard apev2_append_text_item("Track", num_buf[..], count, out) else { return Status.BufferTooSmall; }
    } else {
        let trk = bag.first_nonempty("TRACK", "TRACKNUMBER", "TRCK", "TRK");
        guard apev2_append_text_item("Track", trk, count, out) else { return Status.BufferTooSmall; }
    }

    if meta.disc_num > 0 || meta.disc_total > 0 {
        let _ = format_u16_pair(num_buf, meta.disc_num, meta.disc_total);
        guard apev2_append_text_item("Disc", num_buf[..], count, out) else { return Status.BufferTooSmall; }
    } else {
        let dsc = bag.first_nonempty("DISC", "DISCNUMBER", "MEDIA", "TPOS");
        guard apev2_append_text_item("Disc", dsc, count, out) else { return Status.BufferTooSmall; }
    }

    if meta.bpm > 0 {
        let _ = format_u16_pair(num_buf, meta.bpm, 0);
        guard apev2_append_text_item("BPM", num_buf[..], count, out) else { return Status.BufferTooSmall; }
    } else {
        let bpm_s = bag.first_nonempty("BPM", "TBPM", "TBP");
        guard apev2_append_text_item("BPM", bpm_s, count, out) else { return Status.BufferTooSmall; }
    }

    if !opts.strip_privacy {
        for i in bag.count() {
            let k = bag.key_at(i);
            let v = bag.val_at(i);
            if v.len == 0 || apev2_is_mapped_key(k) { continue; }
            if apev2_seen_key_earlier(bag, i, k) { continue; }
            if ascii_ieq(k, "USLT") || ascii_ieq(k, "ULT") {
                if !bag.has_any("LYRICS") {
                    guard apev2_append_text_item("Lyrics", v, count, out) else { return Status.BufferTooSmall; }
                }
                continue;
            }
            if k.len > 5 && ascii_ieq(k[..5], "TXXX:") {
                let desc = k[5..];
                if desc.len > 11 && ascii_ieq(desc[..11], "REPLAYGAIN_") && bag.has_any(desc) {
                    continue;
                }
                if opts.preserve_unknown && apev2_is_valid_write_key(desc) {
                    guard apev2_append_text_item(desc, v, count, out) else { return Status.BufferTooSmall; }
                }
                continue;
            }
            let is_rg = k.len > 11 && ascii_ieq(k[..11], "REPLAYGAIN_");
            let is_lyrics = ascii_ieq(k, "LYRICS");
            if (is_rg || is_lyrics || opts.preserve_unknown) && apev2_is_valid_write_key(k) {
                guard apev2_append_bag_key_multi(k, bag, k, count, out) else { return Status.BufferTooSmall; }
            }
        }
    }

    guard apev2_append_cover_item(cover_mime, cover_bytes, count, out) else {
        return Status.BufferTooSmall;
    }

    if opts.preserve_unknown && !opts.strip_privacy && span.found {
        guard apev2_append_preserved_items(src, span, bag, cover_bytes.len > 0, count, out) else {
            return Status.BufferTooSmall;
        }
    }

    let tag_size_i64 = (out.len - items_start) + APEV2_HEADER_LEN;
    guard tag_size_i64 >= APEV2_HEADER_LEN && tag_size_i64 <= 0xFFFFFFFF else {
        return Status.UnsupportedFormat;
    }
    let tag_size: u32 = tag_size_i64 as! u32;
    guard apev2_write_header_block(tag_size, count, APEV2_FLAG_HAS_HEADER, out) else {
        return Status.BufferTooSmall;
    }

    guard start_len >= 0 && out.len >= APEV2_HEADER_LEN && start_len <= out.len - APEV2_HEADER_LEN else {
        return Status.BufferTooSmall;
    }
    let out_slice = out[..];
    guard patch_u32le(out_slice, start_len + 12, tag_size) else { return Status.BufferTooSmall; }
    guard patch_u32le(out_slice, start_len + 16, count) else { return Status.BufferTooSmall; }

    committed = true;
    return Status.Ok;
}

// Writes a complete APEv2 (`APETAGEX`, version 2000) tag with header, UTF-8 items, optional
// binary `Cover Art (Front)`, and footer into `out`.
// Rolls `out` back via `defer` on any error.
//
// Example:
//   let st = apev2_write_tag(bag, meta, PictureMime.Png, png, WriteOpts { .. }, out);
fn apev2_write_tag<B>(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    let empty_src: const u8[:] = "";
    return apev2_write_tag_with_preserved(
        bag,
        meta,
        cover_mime,
        cover_bytes,
        opts,
        empty_src,
        ApeSpanInfo { .. },
        out,
    );
}

// Rewrites an APEv2 tag inside `src`, preserving audio data and any trailing ID3v1 `"TAG"` footer
// bit-exact. Places the tag in its existing location (or before ID3v1 / at EOF if absent).
// Preserves secondary binary items (`Cover Art (Back)`) and unmapped items when
// `opts.preserve_unknown && !opts.strip_privacy`; strips APEv2 when `opts.strip_privacy`.
//
// Example:
//   let st = apev2_rewrite(src, bag, meta, PictureMime.Jpeg, jpg, opts, out);
fn apev2_rewrite<B>(
    src:         const u8[:],
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    if opts.strip_privacy {
        return apev2_strip(src, out);
    }

    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    let span = apev2_locate_span(src);
    let insert_pos = if span.found { span.start } else { id3v1_strip_len(src) };
    let tail_pos = if span.found { span.end } else { insert_pos };
    guard insert_pos >= 0 && insert_pos <= tail_pos && tail_pos <= src.len else {
        return Status.CorruptedData;
    }

    if insert_pos > 0 {
        guard insert_pos <= out.cap - out.len else { return Status.BufferTooSmall; }
        out.append(src[..insert_pos]);
    }

    let wst = apev2_write_tag_with_preserved(bag, meta, cover_mime, cover_bytes, opts, src, span, out);
    guard wst.ok() else { return wst; }

    let tail_len = src.len - tail_pos;
    if tail_len > 0 {
        guard tail_len <= out.cap - out.len else { return Status.BufferTooSmall; }
        out.append(src[tail_pos..]);
    }

    committed = true;
    return Status.Ok;
}

// Losslessly strips any APEv2 (`APETAGEX`, version 2000) tag from `src` into `out`,
// preserving surrounding audio data and any 128-byte trailing ID3v1 `"TAG"` footer.
// Rolls `out` back via `defer` on capacity overflow.
//
// Example:
//   let st = apev2_strip(src, out);
fn apev2_strip<B>(src: const u8[:], out: B&) -> Status {
    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    let span = apev2_locate_span(src);
    if !span.found {
        guard src.len <= out.cap - out.len else { return Status.BufferTooSmall; }
        out.append(src);
        committed = true;
        return Status.Ok;
    }

    let s = span.start;
    let e = span.end;
    guard s >= 0 && s <= e && e <= src.len else {
        return Status.CorruptedData;
    }
    let kept_len = s + (src.len - e);
    guard kept_len <= out.cap - out.len else { return Status.BufferTooSmall; }
    if s > 0 {
        out.append(src[..s]);
    }
    if e < src.len {
        out.append(src[e..]);
    }

    committed = true;
    return Status.Ok;
}
