// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose zero-allocation ASF / WMA metadata reader, writer, and stripper.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;

const ASF_OBJ_HDR_SIZE:              i64 = 24;
const ASF_HEADER_MIN_SIZE:           i64 = 30;
const ASF_FILE_PROPS_MIN_SIZE:       i64 = 104;
const ASF_STREAM_PROPS_MIN_SIZE:     i64 = 78;
const ASF_CONTENT_DESC_MIN_SIZE:     i64 = 34;
const ASF_EXT_CONTENT_DESC_MIN_SIZE: i64 = 26;
const ASF_HEADER_EXT_MIN_SIZE:       i64 = 46;
const ASF_METADATA_MIN_SIZE:         i64 = 26;
const ASF_METADATA_REC_HDR_SIZE:     i64 = 12;
const ASF_WAVEFORMATEX_MIN_SIZE:     i64 = 16;
const ASF_MAX_I64_U64:               u64 = 9_223_372_036_854_775_807;
const ASF_100NS_PER_MS:              u64 = 10_000;

const ASF_TYPE_UNICODE: u16 = 0;
const ASF_TYPE_BYTES:   u16 = 1;
const ASF_TYPE_BOOL:    u16 = 2;
const ASF_TYPE_DWORD:   u16 = 3;
const ASF_TYPE_QWORD:   u16 = 4;
const ASF_TYPE_WORD:    u16 = 5;

const ASF_HEADER_RES1: u8 = 0x01;
const ASF_HEADER_RES2: u8 = 0x02;

// ASF 16-byte GUIDs in Microsoft mixed-endian wire representation.
const ASF_GUID_HEADER: u8[16] = [
    0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11,
    0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C,
];
const ASF_GUID_FILE_PROPS: u8[16] = [
    0xA1, 0xDC, 0xAB, 0x8C, 0x47, 0xA9, 0xCF, 0x11,
    0x8E, 0xE4, 0x00, 0xC0, 0x0C, 0x20, 0x53, 0x65,
];
const ASF_GUID_STREAM_PROPS: u8[16] = [
    0x91, 0x07, 0xDC, 0xB7, 0xB7, 0xA9, 0xCF, 0x11,
    0x8E, 0xE6, 0x00, 0xC0, 0x0C, 0x20, 0x53, 0x65,
];
const ASF_GUID_HEADER_EXT: u8[16] = [
    0xB5, 0x03, 0xBF, 0x5F, 0x2E, 0xA9, 0xCF, 0x11,
    0x8E, 0xE3, 0x00, 0xC0, 0x0C, 0x20, 0x53, 0x65,
];
const ASF_GUID_CONTENT_DESC: u8[16] = [
    0x33, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11,
    0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C,
];
const ASF_GUID_EXT_CONTENT_DESC: u8[16] = [
    0x40, 0xA4, 0xD0, 0xD2, 0x07, 0xE3, 0xD2, 0x11,
    0x97, 0xF0, 0x00, 0xA0, 0xC9, 0x5E, 0xA8, 0x50,
];
const ASF_GUID_METADATA: u8[16] = [
    0xEA, 0xCB, 0xF8, 0xC5, 0xAF, 0x5B, 0x77, 0x48,
    0x84, 0x67, 0xAA, 0x8C, 0x44, 0xFA, 0x4C, 0xCA,
];
const ASF_GUID_METADATA_LIBRARY: u8[16] = [
    0x94, 0x1C, 0x23, 0x44, 0x98, 0x94, 0xD1, 0x49,
    0xA1, 0x41, 0x1D, 0x13, 0x4E, 0x45, 0x70, 0x54,
];
const ASF_GUID_AUDIO_MEDIA: u8[16] = [
    0x40, 0x9E, 0x69, 0xF8, 0x4D, 0x5B, 0xCF, 0x11,
    0xA8, 0xFD, 0x00, 0x80, 0x5F, 0x5C, 0x44, 0x2B,
];

enum AsfBuildMode {
    Rewrite,
    Strip,
}

struct AsfReadState {
    artist_primary: bool = false,
    cover_is_front: bool = false,
}

checkfree fn asf_guid_eq(src: const u8[:], off: i64, guid: const u8[:]) -> bool {
    guard guid.len == 16 && off >= 0 && src.len >= 16 && off <= src.len - 16 else {
        return false;
    }
    return src[off..off + 16] == guid;
}

// Returns true when `src` begins with the 16-byte ASF Header Object GUID.
//
// Example:
//   if asf_detect(file_bytes) { ... }
checkfree fn asf_detect(src: const u8[:]) -> bool {
    return asf_guid_eq(src, 0, ASF_GUID_HEADER[..]);
}

fn asf_decode_utf16le(raw: const u8[:], out: u8[..1024]&) -> const u8[:] {
    out.clear();
    guard raw.len >= 2 else { return ""; }
    var start: i64 = 0;
    if raw[0] == 0xFF && raw[1] == 0xFE {
        start = 2;
    }
    guard start >= 0 && start < raw.len else { return ""; }
    let _ = utf16_to_utf8(raw[start..], Utf16Endian.Little, Utf16Bom.Omit, out);
    return out[..];
}

fn asf_push_u64_dec(out: u8[..1024]&, v: u64) {
    out.clear();
    if v == 0 {
        out.push('0');
        return;
    }
    var tmp: u8[20] = [0; 20];
    var len: i64    = 0;
    var n = v;
    while n > 0 && len < 20 {
        tmp[len] = '0' + ((n % 10) as! u8);
        n /= 10;
        len += 1;
    }
    for i in len {
        let idx = len - 1 - i;
        guard idx >= 0 && idx < 20 else { return; }
        out.push(tmp[idx]);
    }
}

checkfree fn asf_find_utf16_nul(buf: const u8[:], start: i64) -> i64, bool {
    guard start >= 0 && start <= buf.len else { return start, false; }
    var pos = start;
    loop {
        guard pos >= 0 && buf.len >= 2 && pos <= buf.len - 2 else { break; }
        if buf[pos] == 0 && buf[pos + 1] == 0 {
            return pos, true;
        }
        pos += 2;
    }
    return start, false;
}

fn asf_parse_wm_picture<B>(
    val:       const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     AsfReadState&,
) {
    guard val.len >= 5 else { return; }
    let pic_type = val[0];
    let img_len_u32, _ = read_u32le(val, 1);
    let img_len: i64 = img_len_u32;

    let mime_end, ok1 = asf_find_utf16_nul(val, 5);
    guard ok1 && mime_end >= 5 && mime_end <= val.len else { return; }
    var mime_buf: u8[..64] = [];
    if mime_end > 5 {
        let _ = utf16_to_utf8(val[5..mime_end], Utf16Endian.Little, Utf16Bom.Omit, mime_buf);
    }

    let desc_start = mime_end + 2;
    let desc_end, ok2 = asf_find_utf16_nul(val, desc_start);
    guard ok2 else { return; }
    let img_off = desc_end + 2;
    let img_end = img_off + img_len;
    guard img_len > 0 && img_off >= 0 && img_off <= img_end && img_end <= val.len else {
        return;
    }
    let img = val[img_off..img_end];
    let pm = resolve_picture_mime(mime_buf[..], img);

    if state.cover_is_front { return; }
    if meta.has_picture && pic_type != PIC_FRONT_COVER { return; }

    if img_len > cover_out.cap {
        cover_out.resize(0);
        meta.has_picture = false;
        meta.picture_mime = PictureMime.None;
        bag.clear_pictures();
        if pic_type == PIC_FRONT_COVER {
            state.cover_is_front = true;
        }
        meta.found = true;
        return;
    }

    cover_out.resize(0);
    cover_out.append(img);
    meta.picture_mime = pm;
    meta.has_picture = true;
    meta.found = true;
    if pic_type == PIC_FRONT_COVER {
        bag.clear_pictures();
        state.cover_is_front = true;
    }
    let _ = bag.set_picture(PicMeta {
        mime:     pm,
        pic_type: pic_type,
        data_off: 0,
        data_len: img_len,
        ..
    });
}

fn asf_decode_descriptor_val(
    dtype:       u16,
    val:         const u8[:],
    bool_is_u16: bool,
    out:         u8[..1024]&,
) -> const u8[:] {
    out.clear();
    if dtype == ASF_TYPE_UNICODE {
        return asf_decode_utf16le(val, out);
    }
    if dtype == ASF_TYPE_BOOL {
        if bool_is_u16 {
            guard val.len >= 2 else { return ""; }
            let b, _ = read_u16le(val, 0);
            out.push(if b != 0 { '1' } else { '0' });
            return out[..];
        }
        guard val.len >= 4 else { return ""; }
        let b, _ = read_u32le(val, 0);
        out.push(if b != 0 { '1' } else { '0' });
        return out[..];
    }
    if dtype == ASF_TYPE_DWORD {
        guard val.len >= 4 else { return ""; }
        let v, _ = read_u32le(val, 0);
        asf_push_u64_dec(out, v);
        return out[..];
    }
    if dtype == ASF_TYPE_QWORD {
        guard val.len >= 8 else { return ""; }
        let v, _ = read_u64le(val, 0);
        asf_push_u64_dec(out, v);
        return out[..];
    }
    if dtype == ASF_TYPE_WORD {
        guard val.len >= 2 else { return ""; }
        let v, _ = read_u16le(val, 0);
        asf_push_u64_dec(out, v);
        return out[..];
    }
    return "";
}

fn asf_apply_descriptor<B>(
    name:        const u8[:],
    dtype:       u16,
    val:         const u8[:],
    bool_is_u16: bool,
    bag:         TagBag&,
    meta:        TagMeta&,
    cover_out:   B&,
    state:       AsfReadState&,
) {
    guard name.len > 0 else { return; }
    if dtype == ASF_TYPE_BYTES {
        if ascii_ieq(name, "WM/Picture") {
            asf_parse_wm_picture(val, bag, meta, cover_out, state);
        }
        return;
    }

    var val_buf: u8[..1024] = [];
    let text = asf_decode_descriptor_val(dtype, val, bool_is_u16, val_buf);
    guard text.len > 0 else { return; }

    let _, has_k = bag.get_text(name);
    if !has_k {
        let _ = bag.set_text(name, text);
    }

    if ascii_ieq(name, "WM/AlbumTitle") {
        if meta.album_len == 0 {
            meta.set_album(text);
        }
        meta.found = true;
    } else if ascii_ieq(name, "WM/AlbumArtist") {
        if meta.album_artist_len == 0 {
            meta.set_album_artist(text);
        }
        if !state.artist_primary && meta.artist_len == 0 {
            meta.set_artist(text);
        }
        meta.found = true;
    } else if ascii_ieq(name, "WM/Genre") {
        if meta.genre_len == 0 {
            meta.set_genre(text);
        }
        meta.found = true;
    } else if ascii_ieq(name, "WM/Year") {
        if meta.year_len == 0 {
            meta.set_year(text);
        }
        meta.found = true;
    } else if ascii_ieq(name, "WM/TrackNumber") {
        let num, total, ok = parse_u16_pair(text);
        if ok && num > 0 && meta.track_num == 0 {
            meta.track_num = num;
        }
        if ok && total > 0 && meta.track_total == 0 {
            meta.track_total = total;
        }
        meta.found = true;
    } else if ascii_ieq(name, "WM/PartOfSet") {
        let num, total, ok = parse_u16_pair(text);
        if ok && num > 0 && meta.disc_num == 0 {
            meta.disc_num = num;
        }
        if ok && total > 0 && meta.disc_total == 0 {
            meta.disc_total = total;
        }
        meta.found = true;
    } else if ascii_ieq(name, "WM/BeatsPerMinute") {
        let bpm, _, ok = parse_u16_pair(text);
        if ok && bpm > 0 && meta.bpm == 0 {
            meta.bpm = bpm;
        }
        meta.found = true;
    } else if ascii_ieq(name, "WM/ToolName") || ascii_ieq(name, "WM/EncodedBy") {
        if meta.encoder_len == 0 {
            meta.set_encoder(text);
        }
        meta.found = true;
    } else if ascii_ieq(name, "Title") {
        if meta.title_len == 0 {
            meta.set_title(text);
        }
        meta.found = true;
    } else if ascii_ieq(name, "Author") {
        if !state.artist_primary {
            meta.set_artist(text);
            state.artist_primary = true;
        }
        meta.found = true;
    } else if ascii_ieq(name, "Description") {
        if meta.comment_len == 0 {
            meta.set_comment(text);
        }
        meta.found = true;
    } else {
        meta.found = true;
    }
}

fn asf_parse_file_props(src: const u8[:], off: i64, size: i64, meta: TagMeta&) -> Status {
    guard size >= ASF_FILE_PROPS_MIN_SIZE && off >= 0 && off <= src.len - size else {
        return Status.CorruptedData;
    }
    let play_100ns, _ = read_u64le(src, off + 64);
    let preroll_ms, _ = read_u64le(src, off + 80);
    let max_bitrate, _ = read_u32le(src, off + 100);

    let play_ms = play_100ns / ASF_100NS_PER_MS;
    if play_ms > preroll_ms {
        meta.duration_ms = play_ms - preroll_ms;
    }
    if max_bitrate > 0 {
        meta.bitrate_kbps = max_bitrate / 1000;
    }
    meta.found = true;
    return Status.Ok;
}

fn asf_parse_stream_props(src: const u8[:], off: i64, size: i64, meta: TagMeta&) -> Status {
    guard size >= ASF_STREAM_PROPS_MIN_SIZE && off >= 0 && off <= src.len - size else {
        return Status.CorruptedData;
    }
    guard asf_guid_eq(src, off + 24, ASF_GUID_AUDIO_MEDIA[..]) else {
        return Status.Ok;
    }
    let type_len_u32, _ = read_u32le(src, off + 64);
    let type_len: i64 = type_len_u32;
    let wfx_off = off + ASF_STREAM_PROPS_MIN_SIZE;
    guard type_len <= size - ASF_STREAM_PROPS_MIN_SIZE else {
        return Status.CorruptedData;
    }
    if type_len >= ASF_WAVEFORMATEX_MIN_SIZE && meta.sample_rate_hz == 0 {
        let ch, _ = read_u16le(src, wfx_off + 2);
        let sr, _ = read_u32le(src, wfx_off + 4);
        let avg_bps, _ = read_u32le(src, wfx_off + 8);
        let bps, _ = read_u16le(src, wfx_off + 14);
        if sr > 0 && ch > 0 {
            meta.sample_rate_hz = sr;
            meta.channels = min(ch as i64, 255) as! u8;
            meta.bit_depth = min(bps as i64, 255) as! u8;
            if meta.bitrate_kbps == 0 && avg_bps > 0 {
                meta.bitrate_kbps = (((avg_bps as u64) * 8) / 1000) as! u32;
            }
            meta.found = true;
        }
    }
    return Status.Ok;
}

fn asf_parse_content_desc(
    src:   const u8[:],
    off:   i64,
    size:  i64,
    bag:   TagBag&,
    meta:  TagMeta&,
    state: AsfReadState&,
) -> Status {
    guard size >= ASF_CONTENT_DESC_MIN_SIZE && off >= 0 && off <= src.len - size else {
        return Status.CorruptedData;
    }
    let obj_end = off + size;
    let t_len_u16, _ = read_u16le(src, off + 24);
    let a_len_u16, _ = read_u16le(src, off + 26);
    let c_len_u16, _ = read_u16le(src, off + 28);
    let d_len_u16, _ = read_u16le(src, off + 30);
    let r_len_u16, _ = read_u16le(src, off + 32);

    let lens: i64[5] = [
        t_len_u16,
        a_len_u16,
        c_len_u16,
        d_len_u16,
        r_len_u16,
    ];
    var cur = off + ASF_CONTENT_DESC_MIN_SIZE;
    var tmp: u8[..1024] = [];
    for idx in 5 {
        let flen = lens[idx];
        let fend = cur + flen;
        guard flen >= 0 && cur >= 0 && cur <= fend && fend <= obj_end && fend <= src.len else {
            return Status.CorruptedData;
        }
        let text = asf_decode_utf16le(src[cur..fend], tmp);
        if text.len > 0 {
            meta.found = true;
            if idx == 0 {
                if meta.title_len == 0 { meta.set_title(text); }
                let _, has_k = bag.get_text("Title");
                if !has_k { let _ = bag.set_text("Title", text); }
            } else if idx == 1 {
                if !state.artist_primary {
                    meta.set_artist(text);
                    state.artist_primary = true;
                }
                let _, has_k = bag.get_text("Author");
                if !has_k { let _ = bag.set_text("Author", text); }
            } else if idx == 2 {
                let _, has_k = bag.get_text("Copyright");
                if !has_k { let _ = bag.set_text("Copyright", text); }
            } else if idx == 3 {
                if meta.comment_len == 0 { meta.set_comment(text); }
                let _, has_k = bag.get_text("Description");
                if !has_k { let _ = bag.set_text("Description", text); }
            } else if idx == 4 {
                let _, has_k = bag.get_text("Rating");
                if !has_k { let _ = bag.set_text("Rating", text); }
            }
        }
        cur += flen;
    }
    return Status.Ok;
}

fn asf_parse_ext_content_desc<B>(
    src:       const u8[:],
    off:       i64,
    size:      i64,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     AsfReadState&,
) -> Status {
    guard size >= ASF_EXT_CONTENT_DESC_MIN_SIZE && off >= 0 && off <= src.len - size else {
        return Status.CorruptedData;
    }
    let obj_end = off + size;
    let count_u16, _ = read_u16le(src, off + 24);
    let count: i64 = count_u16;
    var cur = off + ASF_EXT_CONTENT_DESC_MIN_SIZE;
    var name_buf: u8[..1024] = [];

    for _ in count {
        guard cur >= off + ASF_EXT_CONTENT_DESC_MIN_SIZE && obj_end - cur >= 2
            && cur <= src.len - 2 else {
            return Status.CorruptedData;
        }
        let nlen_u16, _ = read_u16le(src, cur);
        let nlen: i64 = nlen_u16;
        cur += 2;
        let nend = cur + nlen;
        guard nlen >= 0 && cur >= 0 && cur <= nend && nend <= obj_end - 4 && nend <= src.len - 4 else {
            return Status.CorruptedData;
        }
        let name = asf_decode_utf16le(src[cur..nend], name_buf);
        cur = nend;

        let dtype, _ = read_u16le(src, cur);
        let vlen_u16, _ = read_u16le(src, cur + 2);
        let vlen: i64 = vlen_u16;
        cur += 4;
        let vend = cur + vlen;
        guard vlen >= 0 && cur >= 0 && cur <= vend && vend <= obj_end && vend <= src.len else {
            return Status.CorruptedData;
        }
        asf_apply_descriptor(name, dtype, src[cur..vend], false, bag, meta, cover_out, state);
        cur = vend;
    }
    return Status.Ok;
}

fn asf_parse_metadata_obj<B>(
    src:       const u8[:],
    off:       i64,
    size:      i64,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     AsfReadState&,
) -> Status {
    guard size >= ASF_METADATA_MIN_SIZE && off >= 0 && off <= src.len - size else {
        return Status.CorruptedData;
    }
    let obj_end = off + size;
    let count_u16, _ = read_u16le(src, off + 24);
    let count: i64 = count_u16;
    var cur = off + ASF_METADATA_MIN_SIZE;
    var name_buf: u8[..1024] = [];

    for _ in count {
        guard cur >= off + ASF_METADATA_MIN_SIZE && obj_end - cur >= ASF_METADATA_REC_HDR_SIZE
            && cur <= src.len - ASF_METADATA_REC_HDR_SIZE else {
            return Status.CorruptedData;
        }
        let nlen_u16, _ = read_u16le(src, cur + 4);
        let dtype, _ = read_u16le(src, cur + 6);
        let dlen_u32, _ = read_u32le(src, cur + 8);
        let nlen: i64 = nlen_u16;
        let dlen: i64 = dlen_u32;
        cur += ASF_METADATA_REC_HDR_SIZE;
        let nend = cur + nlen;
        guard nlen >= 0 && dlen >= 0 && cur >= 0 && cur <= nend && nend <= obj_end && nend <= src.len else {
            return Status.CorruptedData;
        }
        let name = asf_decode_utf16le(src[cur..nend], name_buf);
        cur = nend;
        let dend = cur + dlen;
        guard cur >= 0 && cur <= dend && dend <= obj_end && dend <= src.len else {
            return Status.CorruptedData;
        }
        asf_apply_descriptor(name, dtype, src[cur..dend], true, bag, meta, cover_out, state);
        cur = dend;
    }
    return Status.Ok;
}

fn asf_parse_header_ext<B>(
    src:       const u8[:],
    off:       i64,
    size:      i64,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     AsfReadState&,
) -> Status {
    guard size >= ASF_HEADER_EXT_MIN_SIZE && off >= 0 && off <= src.len - size else {
        return Status.CorruptedData;
    }
    let ext_sz_u32, _ = read_u32le(src, off + 42);
    let ext_sz: i64 = ext_sz_u32;
    let ext_start = off + ASF_HEADER_EXT_MIN_SIZE;
    guard ext_sz >= 0 && ext_sz <= (off + size) - ext_start else {
        return Status.CorruptedData;
    }
    let ext_end = ext_start + ext_sz;
    var pos = ext_start;

    loop {
        guard pos >= ext_start && pos < ext_end else { break; }
        guard ext_end - pos >= ASF_OBJ_HDR_SIZE && pos <= src.len - ASF_OBJ_HDR_SIZE else {
            return Status.CorruptedData;
        }
        let child_u64, _ = read_u64le(src, pos + 16);
        guard child_u64 >= (ASF_OBJ_HDR_SIZE as u64) && child_u64 <= ASF_MAX_I64_U64 else {
            return Status.CorruptedData;
        }
        let child_sz = child_u64 as! i64;
        guard child_sz <= ext_end - pos else { return Status.CorruptedData; }

        if asf_guid_eq(src, pos, ASF_GUID_METADATA[..])
            || asf_guid_eq(src, pos, ASF_GUID_METADATA_LIBRARY[..])
        {
            let mst = asf_parse_metadata_obj(src, pos, child_sz, bag, meta, cover_out, state);
            guard mst.ok() else { return mst; }
        }
        pos += child_sz;
    }
    return Status.Ok;
}

fn asf_validate_header(src: const u8[:]) -> i64, u32, Status {
    if src.len == 0 {
        return 0, 0, Status.InvalidFormat;
    }
    if src.len < 16 {
        if is_partial_prefix(src, ASF_GUID_HEADER[..]) {
            return 0, 0, Status.NeedMore;
        }
        return 0, 0, Status.InvalidFormat;
    }
    guard asf_detect(src) else { return 0, 0, Status.InvalidFormat; }
    guard src.len >= ASF_HEADER_MIN_SIZE else { return 0, 0, Status.NeedMore; }

    let hdr_u64, _ = read_u64le(src, 16);
    guard hdr_u64 >= (ASF_HEADER_MIN_SIZE as u64) && hdr_u64 <= ASF_MAX_I64_U64 else {
        return 0, 0, Status.CorruptedData;
    }
    let hdr_len = hdr_u64 as! i64;
    guard src.len >= hdr_len else { return 0, 0, Status.NeedMore; }

    let num_objs, _ = read_u32le(src, 24);
    let max_objs = (hdr_len - ASF_HEADER_MIN_SIZE) / ASF_OBJ_HDR_SIZE;
    guard num_objs <= max_objs else { return 0, 0, Status.CorruptedData; }
    return hdr_len, num_objs, Status.Ok;
}

// Parses an ASF / WMA Header Object into `bag`, `meta`, and `cover_out`.
// Extracts File Properties (`duration_ms`, `bitrate_kbps`), Audio Stream Properties (`WAVEFORMATEX`),
// Content Description, Extended Content Description (`WM/*` + `WM/Picture`), and Header Extension
// `Metadata` / `Metadata Library` objects.
//
// Example:
//   let st = asf_read_into(wma_bytes, bag, meta, cover_out);
fn asf_read_into<B>(
    src:       const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> Status {
    bag.clear();
    meta.clear();
    cover_out.resize(0);
    var committed = false;
    defer if !committed {
        bag.clear();
        meta.clear();
        cover_out.resize(0);
    }

    let hdr_len, num_objs, hst = asf_validate_header(src);
    guard hst.ok() else { return hst; }

    var state = AsfReadState { .. };
    var pos = ASF_HEADER_MIN_SIZE;
    for _ in (num_objs as i64) {
        guard pos >= ASF_HEADER_MIN_SIZE && hdr_len - pos >= ASF_OBJ_HDR_SIZE
            && pos <= src.len - ASF_OBJ_HDR_SIZE else {
            return Status.CorruptedData;
        }
        let obj_u64, _ = read_u64le(src, pos + 16);
        guard obj_u64 >= (ASF_OBJ_HDR_SIZE as u64) && obj_u64 <= ASF_MAX_I64_U64 else {
            return Status.CorruptedData;
        }
        let obj_sz = obj_u64 as! i64;
        guard obj_sz <= hdr_len - pos else { return Status.CorruptedData; }

        var st = Status.Ok;
        if asf_guid_eq(src, pos, ASF_GUID_FILE_PROPS[..]) {
            st = asf_parse_file_props(src, pos, obj_sz, meta);
        } else if asf_guid_eq(src, pos, ASF_GUID_STREAM_PROPS[..]) {
            st = asf_parse_stream_props(src, pos, obj_sz, meta);
        } else if asf_guid_eq(src, pos, ASF_GUID_CONTENT_DESC[..]) {
            st = asf_parse_content_desc(src, pos, obj_sz, bag, meta, state);
        } else if asf_guid_eq(src, pos, ASF_GUID_EXT_CONTENT_DESC[..]) {
            st = asf_parse_ext_content_desc(src, pos, obj_sz, bag, meta, cover_out, state);
        } else if asf_guid_eq(src, pos, ASF_GUID_HEADER_EXT[..]) {
            st = asf_parse_header_ext(src, pos, obj_sz, bag, meta, cover_out, state);
        }
        guard st.ok() else { return st; }
        pos += obj_sz;
    }

    meta.container = ContainerKind.Asf;
    meta.media_kind = MediaKind.Audio;
    committed = true;
    return Status.Ok;
}

fn asf_header_ext_has_metadata(src: const u8[:], off: i64, size: i64) -> bool, Status {
    guard size >= ASF_HEADER_EXT_MIN_SIZE && off >= 0 && off <= src.len - size else {
        return false, Status.CorruptedData;
    }
    let ext_sz_u32, _ = read_u32le(src, off + 42);
    let ext_sz: i64 = ext_sz_u32;
    let ext_start = off + ASF_HEADER_EXT_MIN_SIZE;
    guard ext_sz >= 0 && ext_sz <= (off + size) - ext_start else {
        return false, Status.CorruptedData;
    }
    let ext_end = ext_start + ext_sz;
    var pos = ext_start;
    var has_meta = false;

    loop {
        guard pos >= ext_start && pos < ext_end else { break; }
        guard ext_end - pos >= ASF_OBJ_HDR_SIZE && pos <= src.len - ASF_OBJ_HDR_SIZE else {
            return false, Status.CorruptedData;
        }
        let child_u64, _ = read_u64le(src, pos + 16);
        guard child_u64 >= (ASF_OBJ_HDR_SIZE as u64) && child_u64 <= ASF_MAX_I64_U64 else {
            return false, Status.CorruptedData;
        }
        let child_sz = child_u64 as! i64;
        guard child_sz <= ext_end - pos else { return false, Status.CorruptedData; }
        if asf_guid_eq(src, pos, ASF_GUID_METADATA[..])
            || asf_guid_eq(src, pos, ASF_GUID_METADATA_LIBRARY[..])
        {
            has_meta = true;
        }
        pos += child_sz;
    }
    return has_meta, Status.Ok;
}

fn asf_copy_header_ext<B>(src: const u8[:], off: i64, size: i64, out: B&) -> Status {
    let has_meta, chk_st = asf_header_ext_has_metadata(src, off, size);
    guard chk_st.ok() else { return chk_st; }
    let obj_end = off + size;
    guard off >= 0 && size >= ASF_HEADER_EXT_MIN_SIZE && off <= obj_end && obj_end <= src.len else {
        return Status.CorruptedData;
    }
    if !has_meta {
        guard size <= out.cap - out.len else { return Status.BufferTooSmall; }
        out.append(src[off..obj_end]);
        return Status.Ok;
    }

    let ext_start_out = out.len;
    let ext_hdr_end = off + ASF_HEADER_EXT_MIN_SIZE;
    guard ext_hdr_end <= src.len && ASF_HEADER_EXT_MIN_SIZE <= out.cap - out.len else {
        return Status.BufferTooSmall;
    }
    out.append(src[off..ext_hdr_end]);

    let ext_sz_u32, _ = read_u32le(src, off + 42);
    let ext_sz: i64 = ext_sz_u32;
    let ext_start = off + ASF_HEADER_EXT_MIN_SIZE;
    let ext_end = ext_start + ext_sz;
    guard ext_start >= 0 && ext_start <= ext_end && ext_end <= obj_end else {
        return Status.CorruptedData;
    }
    var pos = ext_start;

    loop {
        guard pos >= ext_start && pos < ext_end else { break; }
        guard ext_end - pos >= ASF_OBJ_HDR_SIZE && pos <= src.len - ASF_OBJ_HDR_SIZE else {
            return Status.CorruptedData;
        }
        let child_u64, _ = read_u64le(src, pos + 16);
        guard child_u64 >= (ASF_OBJ_HDR_SIZE as u64) && child_u64 <= ASF_MAX_I64_U64 else {
            return Status.CorruptedData;
        }
        let child_sz = child_u64 as! i64;
        let child_end = pos + child_sz;
        guard child_sz >= ASF_OBJ_HDR_SIZE && pos <= child_end && child_end <= ext_end
            && child_end <= src.len else {
            return Status.CorruptedData;
        }
        if !asf_guid_eq(src, pos, ASF_GUID_METADATA[..])
            && !asf_guid_eq(src, pos, ASF_GUID_METADATA_LIBRARY[..])
        {
            guard child_sz <= out.cap - out.len else { return Status.BufferTooSmall; }
            out.append(src[pos..child_end]);
        }
        pos = child_end;
    }

    let new_total = out.len - ext_start_out;
    let new_ext_sz = new_total - ASF_HEADER_EXT_MIN_SIZE;
    let max_u32: i64 = 0xFFFFFFFF;
    guard new_ext_sz <= max_u32 else { return Status.UnsupportedFormat; }
    let _ = patch_u64le(out[..], ext_start_out + 16, new_total as u64);
    let _ = patch_u32le(out[..], ext_start_out + 42, new_ext_sz as! u32);
    return Status.Ok;
}

fn asf_write_utf16_field_len<B>(s: const u8[:], out: B&) -> u16, Status {
    if s.len == 0 {
        return 0, Status.Ok;
    }
    let before = out.len;
    guard utf8_to_utf16(s, Utf16Endian.Little, Utf16Bom.Omit, Utf16Null.Write, out) else {
        return 0, if is_valid_utf8(s) { Status.BufferTooSmall } else { Status.CorruptedData };
    }
    let byte_len = out.len - before;
    guard byte_len <= 65535 else { return 0, Status.UnsupportedFormat; }
    return byte_len as! u16, Status.Ok;
}

fn asf_write_content_desc<B>(
    bag:  const TagBag&,
    meta: const TagMeta&,
    out:  B&,
) -> bool, Status {
    let title = if meta.title_len > 0 { meta.title_slice() } else { bag.first_nonempty("Title", "TITLE", "TIT2", "INAM") };
    let author = if meta.artist_len > 0 { meta.artist_slice() } else { bag.first_nonempty("Author", "ARTIST", "TPE1", "IART") };
    let copyright = bag.first_nonempty("Copyright", "TCOP", "(c) ");
    let desc = if meta.comment_len > 0 { meta.comment_slice() } else { bag.first_nonempty("Description", "COMMENT", "COMM", "ICMT") };
    let rating = bag.first_nonempty("Rating");

    if title.len == 0 && author.len == 0 && copyright.len == 0 && desc.len == 0 && rating.len == 0 {
        return false, Status.Ok;
    }

    let obj_off = out.len;
    guard ASF_CONTENT_DESC_MIN_SIZE <= out.cap - out.len else {
        return false, Status.BufferTooSmall;
    }
    out.append(ASF_GUID_CONTENT_DESC[..]);
    let _ = write_u64le(out, 0);
    for _ in 10 { out.push(0); }

    let t_len, st0 = asf_write_utf16_field_len(title, out);
    guard st0.ok() else { return false, st0; }
    let a_len, st1 = asf_write_utf16_field_len(author, out);
    guard st1.ok() else { return false, st1; }
    let c_len, st2 = asf_write_utf16_field_len(copyright, out);
    guard st2.ok() else { return false, st2; }
    let d_len, st3 = asf_write_utf16_field_len(desc, out);
    guard st3.ok() else { return false, st3; }
    let r_len, st4 = asf_write_utf16_field_len(rating, out);
    guard st4.ok() else { return false, st4; }

    let obj_sz = out.len - obj_off;
    let _ = patch_u64le(out[..], obj_off + 16, obj_sz as u64);
    let _ = patch_u16le(out[..], obj_off + 24, t_len);
    let _ = patch_u16le(out[..], obj_off + 26, a_len);
    let _ = patch_u16le(out[..], obj_off + 28, c_len);
    let _ = patch_u16le(out[..], obj_off + 30, d_len);
    let _ = patch_u16le(out[..], obj_off + 32, r_len);
    return true, Status.Ok;
}

fn asf_append_ext_str_desc<B>(
    name:  const u8[:],
    val:   const u8[:],
    out:   B&,
    count: u16&,
) -> Status {
    if val.len == 0 { return Status.Ok; }
    let name_len_off = out.len;
    guard 2 <= out.cap - out.len else { return Status.BufferTooSmall; }
    let _ = write_u16le(out, 0);
    let n_len, n_st = asf_write_utf16_field_len(name, out);
    guard n_st.ok() else { return n_st; }
    let _ = patch_u16le(out[..], name_len_off, n_len);

    guard 4 <= out.cap - out.len else { return Status.BufferTooSmall; }
    let _ = write_u16le(out, ASF_TYPE_UNICODE);
    let val_len_off = out.len;
    let _ = write_u16le(out, 0);
    let v_len, v_st = asf_write_utf16_field_len(val, out);
    guard v_st.ok() else { return v_st; }
    let _ = patch_u16le(out[..], val_len_off, v_len);

    guard count < 65535 else { return Status.UnsupportedFormat; }
    count += 1;
    return Status.Ok;
}

fn asf_append_ext_picture_desc<B>(
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    out:         B&,
    count:       u16&,
) -> Status {
    if cover_bytes.len == 0 || cover_mime == PictureMime.None {
        return Status.Ok;
    }
    var mime = mime_str(cover_mime);
    if mime.len == 0 {
        mime = mime_str(sniff_picture_mime(cover_bytes));
    }

    let name_len_off = out.len;
    guard 2 <= out.cap - out.len else { return Status.BufferTooSmall; }
    let _ = write_u16le(out, 0);
    let n_len, n_st = asf_write_utf16_field_len("WM/Picture", out);
    guard n_st.ok() else { return n_st; }
    let _ = patch_u16le(out[..], name_len_off, n_len);

    guard 4 <= out.cap - out.len else { return Status.BufferTooSmall; }
    let _ = write_u16le(out, ASF_TYPE_BYTES);
    let val_len_off = out.len;
    let _ = write_u16le(out, 0);

    let pic_start = out.len;
    let max_u32: i64 = 0xFFFFFFFF;
    guard cover_bytes.len <= max_u32 else { return Status.UnsupportedFormat; }
    guard 5 <= out.cap - out.len else { return Status.BufferTooSmall; }
    out.push(PIC_FRONT_COVER);
    let _ = write_u32le(out, cover_bytes.len as! u32);

    let _, m_st = asf_write_utf16_field_len(mime, out);
    guard m_st.ok() else { return m_st; }
    guard 2 <= out.cap - out.len else { return Status.BufferTooSmall; }
    let _ = write_u16le(out, 0); // empty UTF-16LE NUL-terminated description
    guard cover_bytes.len <= out.cap - out.len else { return Status.BufferTooSmall; }
    out.append(cover_bytes);

    let v_len = out.len - pic_start;
    guard v_len <= 65535 else { return Status.UnsupportedFormat; }
    let _ = patch_u16le(out[..], val_len_off, v_len as! u16);

    guard count < 65535 else { return Status.UnsupportedFormat; }
    count += 1;
    return Status.Ok;
}

fn asf_is_mapped_key(k: const u8[:]) -> bool {
    return ascii_ieq(k, "Title") || ascii_ieq(k, "TIT2") || ascii_ieq(k, "TT2") || ascii_ieq(k, "INAM")
        || ascii_ieq(k, "Author") || ascii_ieq(k, "ARTIST") || ascii_ieq(k, "TPE1") || ascii_ieq(k, "TP1") || ascii_ieq(k, "IART")
        || ascii_ieq(k, "Copyright") || ascii_ieq(k, "TCOP") || ascii_ieq(k, "(c) ")
        || ascii_ieq(k, "Description") || ascii_ieq(k, "COMMENT") || ascii_ieq(k, "COMM") || ascii_ieq(k, "COM") || ascii_ieq(k, "ICMT") || ascii_ieq(k, "ANNO")
        || ascii_ieq(k, "Rating")
        || ascii_ieq(k, "WM/AlbumTitle") || ascii_ieq(k, "ALBUM") || ascii_ieq(k, "TALB") || ascii_ieq(k, "TAL") || ascii_ieq(k, "IPRD")
        || ascii_ieq(k, "WM/AlbumArtist") || ascii_ieq(k, "ALBUMARTIST") || ascii_ieq(k, "ALBUM ARTIST") || ascii_ieq(k, "TPE2") || ascii_ieq(k, "TP2")
        || ascii_ieq(k, "WM/Genre") || ascii_ieq(k, "GENRE") || ascii_ieq(k, "TCON") || ascii_ieq(k, "TCO") || ascii_ieq(k, "IGNR")
        || ascii_ieq(k, "WM/Year") || ascii_ieq(k, "DATE") || ascii_ieq(k, "YEAR") || ascii_ieq(k, "TDRC") || ascii_ieq(k, "TYER") || ascii_ieq(k, "TYE") || ascii_ieq(k, "ICRD")
        || ascii_ieq(k, "WM/TrackNumber") || ascii_ieq(k, "TRACKNUMBER") || ascii_ieq(k, "TRCK") || ascii_ieq(k, "TRK") || ascii_ieq(k, "ITRK") || ascii_ieq(k, "IPRT")
        || ascii_ieq(k, "WM/PartOfSet") || ascii_ieq(k, "DISCNUMBER") || ascii_ieq(k, "TPOS") || ascii_ieq(k, "TPA")
        || ascii_ieq(k, "WM/BeatsPerMinute") || ascii_ieq(k, "BPM") || ascii_ieq(k, "TBPM") || ascii_ieq(k, "TBP")
        || ascii_ieq(k, "WM/ToolName") || ascii_ieq(k, "WM/EncodedBy") || ascii_ieq(k, "ENCODER") || ascii_ieq(k, "TENC") || ascii_ieq(k, "TEN") || ascii_ieq(k, "ISFT")
        || ascii_ieq(k, "WM/Lyrics") || ascii_ieq(k, "LYRICS") || ascii_ieq(k, "USLT");
}

fn asf_write_ext_content_desc<B>(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> bool, Status {
    let obj_off = out.len;
    guard ASF_EXT_CONTENT_DESC_MIN_SIZE <= out.cap - out.len else {
        return false, Status.BufferTooSmall;
    }
    out.append(ASF_GUID_EXT_CONTENT_DESC[..]);
    let _ = write_u64le(out, 0);
    let _ = write_u16le(out, 0);

    var count: u16 = 0;

    let album = if meta.album_len > 0 { meta.album_slice() } else { bag.first_nonempty("WM/AlbumTitle", "ALBUM", "TALB", "TAL") };
    let album_artist = if meta.album_artist_len > 0 { meta.album_artist_slice() } else { bag.first_nonempty("WM/AlbumArtist", "ALBUMARTIST", "ALBUM ARTIST", "TPE2") };
    let genre = if meta.genre_len > 0 { meta.genre_slice() } else { bag.first_nonempty("WM/Genre", "GENRE", "TCON", "TCO") };
    let year = if meta.year_len > 0 { meta.year_slice() } else { bag.first_nonempty("WM/Year", "DATE", "YEAR", "TDRC", "TYER") };
    let tool = if meta.encoder_len > 0 { meta.encoder_slice() } else { bag.first_nonempty("WM/ToolName", "WM/EncodedBy", "ENCODER", "TENC", "ISFT") };
    let lyrics = bag.first_nonempty("WM/Lyrics", "LYRICS", "USLT");

    var num_buf: u8[..16] = [];
    let track_str: const u8[:] = if meta.track_num > 0 || meta.track_total > 0 {
        let _ = format_u16_pair(num_buf, meta.track_num, meta.track_total);
        num_buf[..]
    } else {
        bag.first_nonempty("WM/TrackNumber", "TRACKNUMBER", "TRCK", "TRK")
    };

    var disc_buf: u8[..16] = [];
    let disc_str: const u8[:] = if meta.disc_num > 0 || meta.disc_total > 0 {
        let _ = format_u16_pair(disc_buf, meta.disc_num, meta.disc_total);
        disc_buf[..]
    } else {
        bag.first_nonempty("WM/PartOfSet", "DISCNUMBER", "TPOS", "TPA")
    };

    var bpm_buf: u8[..16] = [];
    let bpm_str: const u8[:] = if meta.bpm > 0 {
        let _ = format_u16_pair(bpm_buf, meta.bpm, 0);
        bpm_buf[..]
    } else {
        bag.first_nonempty("WM/BeatsPerMinute", "BPM", "TBPM", "TBP")
    };

    var st = asf_append_ext_str_desc("WM/AlbumTitle", album, out, count);
    guard st.ok() else { return false, st; }
    st = asf_append_ext_str_desc("WM/AlbumArtist", album_artist, out, count);
    guard st.ok() else { return false, st; }
    st = asf_append_ext_str_desc("WM/Genre", genre, out, count);
    guard st.ok() else { return false, st; }
    st = asf_append_ext_str_desc("WM/Year", year, out, count);
    guard st.ok() else { return false, st; }
    st = asf_append_ext_str_desc("WM/TrackNumber", track_str, out, count);
    guard st.ok() else { return false, st; }
    st = asf_append_ext_str_desc("WM/PartOfSet", disc_str, out, count);
    guard st.ok() else { return false, st; }
    st = asf_append_ext_str_desc("WM/BeatsPerMinute", bpm_str, out, count);
    guard st.ok() else { return false, st; }
    st = asf_append_ext_str_desc("WM/ToolName", tool, out, count);
    guard st.ok() else { return false, st; }
    st = asf_append_ext_str_desc("WM/Lyrics", lyrics, out, count);
    guard st.ok() else { return false, st; }
    st = asf_append_ext_picture_desc(cover_mime, cover_bytes, out, count);
    guard st.ok() else { return false, st; }

    if opts.preserve_unknown {
        for i in bag.count() {
            let k = bag.key_at(i);
            let v = trim_before_nul(bag.val_at(i));
            if v.len > 0 && !asf_is_mapped_key(k) {
                st = asf_append_ext_str_desc(k, v, out, count);
                guard st.ok() else { return false, st; }
            }
        }
    }

    if count == 0 {
        out.resize(obj_off);
        return false, Status.Ok;
    }

    let obj_sz = out.len - obj_off;
    let _ = patch_u64le(out[..], obj_off + 16, obj_sz as u64);
    let _ = patch_u16le(out[..], obj_off + 24, count);
    return true, Status.Ok;
}

fn asf_rebuild<B>(
    src:         const u8[:],
    mode:        AsfBuildMode,
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    let hdr_len, num_objs, hst = asf_validate_header(src);
    guard hst.ok() else { return hst; }

    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    guard ASF_HEADER_MIN_SIZE <= out.cap - out.len else { return Status.BufferTooSmall; }
    out.append(ASF_GUID_HEADER[..]);
    let _ = write_u64le(out, 0);
    let _ = write_u32le(out, 0);
    out.push(ASF_HEADER_RES1);
    out.push(ASF_HEADER_RES2);

    var out_objs: u32 = 0;
    var pos = ASF_HEADER_MIN_SIZE;
    for _ in (num_objs as i64) {
        guard pos >= ASF_HEADER_MIN_SIZE && hdr_len - pos >= ASF_OBJ_HDR_SIZE
            && pos <= src.len - ASF_OBJ_HDR_SIZE else {
            return Status.CorruptedData;
        }
        let obj_u64, _ = read_u64le(src, pos + 16);
        guard obj_u64 >= (ASF_OBJ_HDR_SIZE as u64) && obj_u64 <= ASF_MAX_I64_U64 else {
            return Status.CorruptedData;
        }
        let obj_sz = obj_u64 as! i64;
        let obj_end = pos + obj_sz;
        guard pos <= obj_end && obj_end <= hdr_len && obj_end <= src.len else {
            return Status.CorruptedData;
        }

        if asf_guid_eq(src, pos, ASF_GUID_CONTENT_DESC[..])
            || asf_guid_eq(src, pos, ASF_GUID_EXT_CONTENT_DESC[..])
        {
            pos = obj_end;
            continue;
        }
        if asf_guid_eq(src, pos, ASF_GUID_HEADER_EXT[..]) {
            let ext_st = asf_copy_header_ext(src, pos, obj_sz, out);
            guard ext_st.ok() else { return ext_st; }
        } else {
            guard obj_sz <= out.cap - out.len else { return Status.BufferTooSmall; }
            out.append(src[pos..obj_end]);
        }
        out_objs += 1;
        pos = obj_end;
    }

    if mode == AsfBuildMode.Rewrite && !opts.strip_privacy {
        let wrote_cd, cd_st = asf_write_content_desc(bag, meta, out);
        guard cd_st.ok() else { return cd_st; }
        if wrote_cd { out_objs += 1; }

        let wrote_ecd, ecd_st = asf_write_ext_content_desc(bag, meta, cover_mime, cover_bytes, opts, out);
        guard ecd_st.ok() else { return ecd_st; }
        if wrote_ecd { out_objs += 1; }
    }

    let new_hdr_len = out.len - start_len;
    let _ = patch_u64le(out[..], start_len + 16, new_hdr_len as u64);
    let _ = patch_u32le(out[..], start_len + 24, out_objs);

    guard hdr_len >= ASF_HEADER_MIN_SIZE && hdr_len <= src.len else { return Status.CorruptedData; }
    let tail_len = src.len - hdr_len;
    if tail_len > 0 {
        guard tail_len <= out.cap - out.len else { return Status.BufferTooSmall; }
        out.append(src[hdr_len..]);
    }

    committed = true;
    return Status.Ok;
}

// Rebuilds an ASF / WMA Header Object updating Content Description and Extended Content
// Description objects while preserving File, Stream, Codec, Header Extension properties,
// and Data/Index objects bit-exact. Rolls `out` back via `defer` on error.
//
// Example:
//   let st = asf_rewrite_tags(wma, bag, meta, PictureMime.Png, png, WriteOpts { .. }, out);
fn asf_rewrite_tags<B>(
    src:         const u8[:],
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    return asf_rebuild(
        src,
        AsfBuildMode.Rewrite,
        bag,
        meta,
        cover_mime,
        cover_bytes,
        opts,
        out,
    );
}

// Strips Content Description, Extended Content Description, and Header Extension Metadata
// objects from an ASF / WMA stream while preserving File/Stream/Data/Index objects bit-exact.
//
// Example:
//   let st = asf_strip_tags(wma, out);
fn asf_strip_tags<B>(src: const u8[:], out: B&) -> Status {
    let empty_bag = TagBag { .. };
    let empty_meta = TagMeta { .. };
    let opts = WriteOpts { strip_privacy: true, .. };
    return asf_rebuild(
        src,
        AsfBuildMode.Strip,
        empty_bag,
        empty_meta,
        PictureMime.None,
        "",
        opts,
        out,
    );
}
