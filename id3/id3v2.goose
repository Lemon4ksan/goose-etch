// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose zero-allocation ID3v2 (v2.2 / v2.3 / v2.4) reader, writer, and prefix stripper.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import id3.id3v1;

const ID3V2_HEADER_LEN:       i64 = 10;
const ID3V2_FRAME_HEADER_LEN: i64 = 10;
const ID3V2_V22_HEADER_LEN:   i64 = 6;
const ID3V2_FOOTER_LEN:       i64 = 10;

const ID3V2_ENC_LATIN1:    u8 = 0;
const ID3V2_ENC_UTF16_BOM: u8 = 1;
const ID3V2_ENC_UTF16BE:   u8 = 2;
const ID3V2_ENC_UTF8:      u8 = 3;

const ID3V2_MAX_SYNCHSAFE: u32 = 0x0FFFFFFF;

const ID3V2_MAGIC_0:          u8 = 'I';
const ID3V2_MAGIC_1:          u8 = 'D';
const ID3V2_MAGIC_2:          u8 = '3';
const ID3V2_VERSION_MAJOR_22: u8 = 2;
const ID3V2_VERSION_MAJOR_23: u8 = 3;
const ID3V2_VERSION_MAJOR_24: u8 = 4;
const ID3V2_VERSION_REV_0:    u8 = 0;
const ID3V2_VERSION_INVALID:  u8 = 0xFF;

const ID3V2_FLAG_NONE:         u8 = 0x00;
const ID3V2_FLAG_UNSYNC:       u8 = 0x80;
const ID3V2_FLAG_EXT_HDR:      u8 = 0x40;
const ID3V2_FLAG_EXPERIMENTAL: u8 = 0x20;
const ID3V2_FLAG_FOOTER:       u8 = 0x10;

const ID3V23_COMPRESS: u8 = 0x80;
const ID3V23_ENCRYPT:  u8 = 0x40;
const ID3V23_GROUP:    u8 = 0x20;

const ID3V24_GROUP:    u8 = 0x40;
const ID3V24_COMPRESS: u8 = 0x08;
const ID3V24_ENCRYPT:  u8 = 0x04;
const ID3V24_UNSYNC:   u8 = 0x02;
const ID3V24_DATA_LEN: u8 = 0x01;

const ID3V2_APIC_FIXED_LEN: i64 = 4;
const ID3V2_COMM_FIXED_LEN: i64 = 5;

const ID3V2_FRAME_TITLE:          const u8[:] = "TIT2";
const ID3V2_FRAME_ARTIST:         const u8[:] = "TPE1";
const ID3V2_FRAME_ALBUM_ARTIST:   const u8[:] = "TPE2";
const ID3V2_FRAME_ALBUM:          const u8[:] = "TALB";
const ID3V2_FRAME_STATION:        const u8[:] = "TRSN";
const ID3V2_FRAME_RECORDING_TIME: const u8[:] = "TDRC";
const ID3V2_FRAME_ENCODER:        const u8[:] = "TENC";
const ID3V2_FRAME_GENRE:          const u8[:] = "TCON";
const ID3V2_FRAME_TRACK:          const u8[:] = "TRCK";
const ID3V2_FRAME_DISC:           const u8[:] = "TPOS";
const ID3V2_FRAME_BPM:            const u8[:] = "TBPM";
const ID3V2_FRAME_COMMENT:        const u8[:] = "COMM";
const ID3V2_FRAME_APIC:           const u8[:] = "APIC";

// Parsed 10-byte ID3v2 header metadata.
struct Id3v2Header {
    major:        u8  = 0,
    revision:     u8  = 0,
    flags:        u8  = 0,
    payload_size: u32 = 0,
    total_size:   i64 = 0,
}

// Returns true iff `b` is an ASCII uppercase letter ('A'..'Z') or digit ('0'..'9').
checkfree fn id3v2_is_frame_id_char(b: u8) -> bool {
    return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9');
}

// Validates that `frame_id` is a 4-byte ID3v2.3/v2.4 identifier of uppercase ASCII letters/digits.
checkfree fn id3v2_is_valid_frame_id(frame_id: const u8[:]) -> bool {
    guard frame_id.len == 4 else { return false; }
    return id3v2_is_frame_id_char(frame_id[0])
        && id3v2_is_frame_id_char(frame_id[1])
        && id3v2_is_frame_id_char(frame_id[2])
        && id3v2_is_frame_id_char(frame_id[3]);
}

checkfree fn id3v2_is_valid_v22_id(frame_id: const u8[:]) -> bool {
    guard frame_id.len == 3 else { return false; }
    return id3v2_is_frame_id_char(frame_id[0])
        && id3v2_is_frame_id_char(frame_id[1])
        && id3v2_is_frame_id_char(frame_id[2]);
}

// Parses and validates a 10-byte ID3v2 header at the start of `src`.
// Adds `ID3V2_FOOTER_LEN` (10) to `total_size` when footer flag `0x10` is set;
// rejects `0xFF` major/revision bytes and non-synchsafe payload sizes.
//
// Example:
//   let hdr, ok = id3v2_parse_header(buf);
fn id3v2_parse_header(src: const u8[:]) -> Id3v2Header, bool {
    guard src.len >= ID3V2_HEADER_LEN else { return Id3v2Header { .. }, false; }
    guard src[0] == ID3V2_MAGIC_0
        && src[1] == ID3V2_MAGIC_1
        && src[2] == ID3V2_MAGIC_2 else {
        return Id3v2Header { .. }, false;
    }

    let major = src[3];
    let revision = src[4];
    guard major != ID3V2_VERSION_INVALID && revision != ID3V2_VERSION_INVALID else {
        return Id3v2Header { .. }, false;
    }

    let flags = src[5];
    let payload_size, ok = synchsafe_decode_u32(src[6..10]);
    guard ok else { return Id3v2Header { .. }, false; }

    let footer_len:  i64 = if (flags & ID3V2_FLAG_FOOTER) != 0 { ID3V2_FOOTER_LEN } else { 0 };
    let payload_i64: i64 = payload_size;
    let total_size = ID3V2_HEADER_LEN + payload_i64 + footer_len;

    return Id3v2Header {
        major:        major,
        revision:     revision,
        flags:        flags,
        payload_size: payload_size,
        total_size:   total_size,
    }, true;
}

// Returns the declared total byte length of a leading ID3v2 tag header, or 0 if invalid.
// Works on a 10-byte prefix alone for streaming frame-sync callers.
//
// Example:
//   let skip = id3v2_skip_prefix(hdr_bytes);
fn id3v2_skip_prefix(src: const u8[:]) -> i64 {
    let hdr, ok = id3v2_parse_header(src);
    guard ok else { return 0; }
    return hdr.total_size;
}

// Returns the start offset after a complete valid ID3v2 header and tag payload inside `src`,
// or 0 if `src` has no complete leading ID3v2.2/v2.3/v2.4 tag.
fn id3v2_strip(src: const u8[:]) -> i64 {
    let hdr, ok = id3v2_parse_header(src);
    guard ok && hdr.major >= ID3V2_VERSION_MAJOR_22 && hdr.major <= ID3V2_VERSION_MAJOR_24 else {
        return 0;
    }
    guard hdr.total_size <= src.len else { return 0; }
    return hdr.total_size;
}

struct Id3UnsyncReader {
    pos:     i64  = 0,
    unsync:  bool = false,
    prev_ff: bool = false,
}

fn next_byte(r: Id3UnsyncReader&, src: const u8[:]) -> u8, bool {
    while r.pos < src.len {
        let b = src[r.pos];
        r.pos += 1;
        if r.unsync && r.prev_ff && b == 0 {
            r.prev_ff = false;
            continue;
        }
        r.prev_ff = (b == 0xFF);
        return b, true;
    }
    return 0, false;
}

struct Id3ParseState {
    artist_primary: bool = false,
    year_primary:   bool = false,
    comment_plain:  bool = false,
    cover_is_front: bool = false,
    frames_parsed:  i64  = 0,
}

checkfree fn id3v2_sniff_picture_mime(data: const u8[:]) -> PictureMime {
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
    if data.len >= 6 && data[0] == 'G' && data[1] == 'I' && data[2] == 'F' {
        return PictureMime.Gif;
    }
    if data.len >= 2 && data[0] == 'B' && data[1] == 'M' {
        return PictureMime.Bmp;
    }
    return PictureMime.Other;
}

fn id3v2_resolve_picture_mime(mime_raw: const u8[:], img_bytes: const u8[:]) -> PictureMime {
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
    if ascii_ieq(mime_raw, "image/bmp") || ascii_ieq(mime_raw, "image/x-ms-bmp") || ascii_ieq(mime_raw, "bmp") {
        return PictureMime.Bmp;
    }
    if ascii_ieq(mime_raw, "image/svg+xml") || ascii_ieq(mime_raw, "svg") {
        return PictureMime.Svg;
    }
    return id3v2_sniff_picture_mime(img_bytes);
}

fn id3v2_decode_text_bytes(enc: u8, body: const u8[:], out: u8[..1536]&) {
    out.clear();
    if enc == ID3V2_ENC_LATIN1 || enc == ID3V2_ENC_UTF8 {
        let trimmed = trim_before_nul(body);
        if trimmed.len == 0 {
            return;
        }
        if is_valid_utf8(trimmed) {
            if cp1251_looks_like_mojibake(trimmed) {
                let _ = cp1251_repair_mojibake(trimmed[..min(trimmed.len, 1024)], out);
            } else {
                let n = utf8_trunc_len(trimmed, out.cap);
                out.append(trimmed[..n]);
            }
        } else {
            let _ = cp1251_decode_to_utf8(trimmed[..min(trimmed.len, 512)], out);
        }
        return;
    }
    if enc == ID3V2_ENC_UTF16_BOM {
        let take = min(body.len, 1024) & ~1;
        let _ = utf16_to_utf8(body[..take], Utf16Endian.Little, Utf16Bom.Auto, out);
        return;
    }
    if enc == ID3V2_ENC_UTF16BE {
        let slice = if body.len >= 2 && body[0] == 0xFE && body[1] == 0xFF { body[2..] } else { body };
        let take = min(slice.len, 1024) & ~1;
        let _ = utf16_to_utf8(slice[..take], Utf16Endian.Big, Utf16Bom.Omit, out);
    }
}

fn id3v2_read_unsync_rest(
    r:    Id3UnsyncReader&,
    src:  const u8[:],
    enc:  u8,
    work: u8[..1024]&,
) {
    work.clear();
    while work.len < work.cap {
        let b, ok = r.next_byte(src);
        if !ok { break; }
        work.push(b);
    }
    if (enc == ID3V2_ENC_UTF16_BOM || enc == ID3V2_ENC_UTF16BE) && (work.len & 1) != 0 {
        work.resize(work.len - 1);
    }
}

fn id3v2_decode_text_frame(payload: const u8[:], unsync: bool, out: u8[..1536]&) {
    out.clear();
    guard payload.len >= 2 else { return; }
    let enc = payload[0];
    if !unsync {
        id3v2_decode_text_bytes(enc, payload[1..], out);
        return;
    }
    var r = Id3UnsyncReader { pos: 1, unsync: true, .. };
    var work: u8[..1024] = [];
    id3v2_read_unsync_rest(r, payload, enc, work);
    id3v2_decode_text_bytes(enc, work[..], out);
}

fn id3v2_skip_nul_in_reader(r: Id3UnsyncReader&, src: const u8[:], enc: u8) -> bool, bool {
    var empty_desc = true;
    if enc == ID3V2_ENC_UTF16_BOM || enc == ID3V2_ENC_UTF16BE {
        loop {
            let b0, ok0 = r.next_byte(src);
            guard ok0 else { return false, empty_desc; }
            let b1, ok1 = r.next_byte(src);
            guard ok1 else { return false, empty_desc; }
            if b0 == 0 && b1 == 0 {
                return true, empty_desc;
            }
            if !(empty_desc && ((b0 == 0xFF && b1 == 0xFE) || (b0 == 0xFE && b1 == 0xFF))) {
                empty_desc = false;
            }
        }
    }
    loop {
        let b, ok = r.next_byte(src);
        guard ok else { return false, empty_desc; }
        if b == 0 {
            return true, empty_desc;
        }
        empty_desc = false;
    }
}

fn id3v2_decode_comm_frame(payload: const u8[:], unsync: bool, out: u8[..1536]&) -> bool, bool {
    out.clear();
    guard payload.len >= 4 else { return false, false; }
    var r = Id3UnsyncReader { pos: 0, unsync: unsync, .. };
    let enc, ok_e = r.next_byte(payload);
    guard ok_e else { return false, false; }
    for _ in 3 {
        let _, ok_l = r.next_byte(payload);
        guard ok_l else { return false, false; }
    }
    let nul_ok, empty_desc = id3v2_skip_nul_in_reader(r, payload, enc);
    guard nul_ok else { return false, false; }
    if !unsync {
        id3v2_decode_text_bytes(enc, payload[r.pos..], out);
    } else {
        var work: u8[..1024] = [];
        id3v2_read_unsync_rest(r, payload, enc, work);
        id3v2_decode_text_bytes(enc, work[..], out);
    }
    return out.len > 0, empty_desc;
}

fn id3v2_normalize_tcon(buf: u8[..1536]&) {
    if buf.len >= 2 && buf[0] == '(' && buf[1] == '(' {
        for i in 1..buf.len {
            buf[i - 1] = buf[i];
        }
        buf.resize(buf.len - 1);
        return;
    }
    if buf.len >= 3 && buf[0] == '(' && buf[1] >= '0' && buf[1] <= '9' {
        var close: i64 = 1;
        var num:   i64 = 0;
        while close < buf.len && buf[close] >= '0' && buf[close] <= '9' {
            num = num * 10 + (buf[close] - '0');
            if num > 1000 { break; }
            close += 1;
        }
        if close < buf.len && buf[close] == ')' {
            if close + 1 < buf.len {
                let tail_len = buf.len - (close + 1);
                for i in tail_len {
                    buf[i] = buf[close + 1 + i];
                }
                buf.resize(tail_len);
                return;
            }
            if num >= 0 && num <= ID3V1_GENRE_MAX {
                buf.clear();
                buf.append(ID3V1_GENRES[num]);
            }
        }
    }
}

fn id3v2_parse_u16_pair(s: const u8[:]) -> u16, u16, bool {
    var i: i64 = 0;
    while i < s.len && (s[i] == ' ' || s[i] == '\t') {
        i += 1;
    }
    var first: u32 = 0;
    var saw1 = false;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        saw1 = true;
        first = min(first * 10 + (s[i] - '0'), 65535);
        i += 1;
    }
    guard saw1 else { return 0, 0, false; }
    while i < s.len && (s[i] == ' ' || s[i] == '\t') {
        i += 1;
    }
    var second: u32 = 0;
    if i < s.len && s[i] == '/' {
        i += 1;
        while i < s.len && (s[i] == ' ' || s[i] == '\t') {
            i += 1;
        }
        while i < s.len && s[i] >= '0' && s[i] <= '9' {
            second = min(second * 10 + (s[i] - '0'), 65535);
            i += 1;
        }
    }
    return first as! u16, second as! u16, true;
}

fn id3v2_read_apic_frame<B>(
    payload:     const u8[:],
    ver:         Id3TagVersion,
    unsync_mode: Id3UnsyncMode,
    bag:         TagBag&,
    meta:        TagMeta&,
    cover_out:   B&,
    state:       Id3ParseState&,
) {
    let is_v22 = ver == Id3TagVersion.V22;
    let unsync = unsync_mode == Id3UnsyncMode.Unsync;
    var r = Id3UnsyncReader { pos: 0, unsync: unsync, .. };
    let enc, ok_e = r.next_byte(payload);
    guard ok_e else { return; }

    var mime_buf: u8[..64] = [];
    if is_v22 {
        for _ in 3 {
            let b, ok_m = r.next_byte(payload);
            guard ok_m else { return; }
            mime_buf.push(b);
        }
    } else {
        var found_nul = false;
        loop {
            let b, ok_m = r.next_byte(payload);
            if !ok_m { break; }
            if b == 0 {
                found_nul = true;
                break;
            }
            if mime_buf.len < mime_buf.cap {
                mime_buf.push(b);
            }
        }
        guard found_nul else { return; }
    }
    let pic_type, ok_pt = r.next_byte(payload);
    guard ok_pt else { return; }

    let nul_ok, _ = id3v2_skip_nul_in_reader(r, payload, enc);
    guard nul_ok else { return; }
    guard !ascii_ieq(mime_buf[..], "-->") else { return; }

    var img_len: i64 = 0;
    if !unsync {
        img_len = payload.len - r.pos;
    } else {
        var count_r = r;
        loop {
            let _, ok_b = count_r.next_byte(payload);
            if !ok_b { break; }
            img_len += 1;
        }
    }
    guard img_len > 0 else { return; }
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
        return;
    }

    cover_out.resize(0);
    var pic_committed = false;
    defer if !pic_committed {
        cover_out.resize(0);
        meta.has_picture = false;
        meta.picture_mime = PictureMime.None;
    }

    if !unsync {
        cover_out.append(payload[r.pos..]);
    } else {
        loop {
            let b, ok_b = r.next_byte(payload);
            if !ok_b { break; }
            cover_out.push(b);
        }
    }

    let pm = id3v2_resolve_picture_mime(mime_buf[..], cover_out[..]);
    meta.picture_mime = pm;
    meta.has_picture = true;
    meta.found = true;
    if pic_type == PIC_FRONT_COVER {
        state.cover_is_front = true;
    }
    let _ = bag.set_picture(PicMeta {
        mime:     pm,
        pic_type: pic_type,
        data_off: 0,
        data_len: cover_out.len,
        ..
    });
    pic_committed = true;
}

enum Id3TagVersion {
    V22,
    V23,
    V24,
}

enum Id3UnsyncMode {
    Raw,
    Unsync,
}

fn id3v2_apply_frame<B>(
    frame_id:    const u8[:],
    payload:     const u8[:],
    ver:         Id3TagVersion,
    unsync_mode: Id3UnsyncMode,
    bag:         TagBag&,
    meta:        TagMeta&,
    cover_out:   B&,
    state:       Id3ParseState&,
) {
    let unsync = unsync_mode == Id3UnsyncMode.Unsync;
    if frame_id == "APIC" || frame_id == "PIC" {
        id3v2_read_apic_frame(payload, ver, unsync_mode, bag, meta, cover_out, state);
        state.frames_parsed += 1;
        return;
    }
    if frame_id == "USLT" || frame_id == "ULT" {
        state.frames_parsed += 1;
        return;
    }
    var text_buf: u8[..1536] = [];
    if frame_id == "COMM" || frame_id == "COM" {
        let ok_c, empty_desc = id3v2_decode_comm_frame(payload, unsync, text_buf);
        if ok_c {
            state.frames_parsed += 1;
            if empty_desc || !state.comment_plain {
                if !state.comment_plain || meta.comment_len == 0 {
                    meta.set_comment(text_buf[..]);
                    meta.found = true;
                    let _ = bag.set_text(frame_id, text_buf[..]);
                    if empty_desc {
                        state.comment_plain = true;
                    }
                }
            }
        }
        return;
    }
    id3v2_decode_text_frame(payload, unsync, text_buf);
    if text_buf.len == 0 {
        return;
    }
    if frame_id == "TCON" || frame_id == "TCO" {
        id3v2_normalize_tcon(text_buf);
        if text_buf.len == 0 {
            return;
        }
    }

    let text = text_buf[..];
    if frame_id == "TIT2" || frame_id == "TT2" {
        meta.set_title(text);
        meta.found = true;
    } else if frame_id == "TPE1" || frame_id == "TP1" {
        meta.set_artist(text);
        state.artist_primary = true;
        meta.found = true;
    } else if frame_id == "TPE2" || frame_id == "TP2" {
        meta.set_album_artist(text);
        if !state.artist_primary && meta.artist_len == 0 {
            meta.set_artist(text);
        }
        meta.found = true;
    } else if frame_id == "TALB" || frame_id == "TAL" {
        meta.set_album(text);
        meta.found = true;
    } else if frame_id == "TDRC" {
        meta.set_year(text);
        state.year_primary = true;
        meta.found = true;
    } else if frame_id == "TYER" || frame_id == "TYE" {
        if !state.year_primary && meta.year_len == 0 {
            meta.set_year(text);
        }
        meta.found = true;
    } else if frame_id == "TRCK" || frame_id == "TRK" {
        let num, total, ok = id3v2_parse_u16_pair(text);
        if ok && num > 0 {
            meta.track_num = num;
            meta.found = true;
        }
        if ok && total > 0 {
            meta.track_total = total;
            meta.found = true;
        }
    } else if frame_id == "TPOS" || frame_id == "TPA" {
        let num, total, ok = id3v2_parse_u16_pair(text);
        if ok && num > 0 {
            meta.disc_num = num;
            meta.found = true;
        }
        if ok && total > 0 {
            meta.disc_total = total;
            meta.found = true;
        }
    } else if frame_id == "TCON" || frame_id == "TCO" {
        meta.set_genre(text);
        meta.found = true;
    } else if frame_id == "TRSN" {
        meta.set_station(text);
        meta.found = true;
    } else if frame_id == "TENC" || frame_id == "TEN" {
        meta.set_encoder(text);
        meta.found = true;
    } else if frame_id == "TBPM" || frame_id == "TBP" {
        let bpm, _, ok = id3v2_parse_u16_pair(text);
        if ok && bpm > 0 {
            meta.bpm = bpm;
            meta.found = true;
        }
    }

    if frame_id[0] == 'T' && frame_id != "TXXX" {
        let _ = bag.set_text(frame_id, text);
        state.frames_parsed += 1;
    }
}

fn id3v2_frame_boundary_ok(src: const u8[:], end_pos: i64, tag_end: i64) -> bool {
    guard end_pos >= 0 && end_pos <= tag_end else { return false; }
    if end_pos == tag_end {
        return true;
    }
    if src[end_pos] == 0 {
        return true;
    }
    if end_pos + ID3V2_FRAME_HEADER_LEN <= tag_end && id3v2_is_valid_frame_id(src[end_pos..end_pos + 4]) {
        let avail = tag_end - (end_pos + ID3V2_FRAME_HEADER_LEN);
        let cand_sync, sync_ok = synchsafe_decode_u32(src[end_pos + 4..end_pos + 8]);
        if sync_ok && cand_sync <= avail {
            return true;
        }
        let cand_raw, raw_ok = read_u32be(src, end_pos + 4);
        if raw_ok && cand_raw <= avail {
            return true;
        }
    }
    return false;
}

fn id3v2_resolve_v24_frame_size(src: const u8[:], pos: i64, tag_end: i64) -> i64, bool {
    let raw_u32, ok_raw = read_u32be(src, pos + 4);
    guard ok_raw else { return 0, false; }
    let raw_sz: i64 = raw_u32;
    let sync_u32, sync_ok = synchsafe_decode_u32(src[pos + 4..pos + 8]);
    let payload_start = pos + ID3V2_FRAME_HEADER_LEN;

    if !sync_ok {
        guard raw_sz >= 0 && raw_sz <= tag_end - payload_start else { return 0, false; }
        return raw_sz, true;
    }
    let sync_sz: i64 = sync_u32;
    if sync_sz == raw_sz {
        guard sync_sz <= tag_end - payload_start else { return 0, false; }
        return sync_sz, true;
    }
    if sync_sz <= tag_end - payload_start && id3v2_frame_boundary_ok(src, payload_start + sync_sz, tag_end) {
        return sync_sz, true;
    }
    if raw_sz >= 0 && raw_sz <= tag_end - payload_start && id3v2_frame_boundary_ok(src, payload_start + raw_sz, tag_end) {
        return raw_sz, true;
    }
    guard sync_sz <= tag_end - payload_start else { return 0, false; }
    return sync_sz, true;
}

// Reads ID3v2.2 / v2.3 / v2.4 frames from `src` into `bag`, `meta`, and `cover_out`.
// Handles tag/frame unsynchronisation, extended headers, v2.4 non-synchsafe >127 fallback,
// UTF-16LE/BE surrogates, CP1251/mojibake normalization, precedence (`TPE1>TPE2`, `TDRC>TYER`,
// `PIC_FRONT_COVER`), and cover capacity overflow without discarding text fields.
//
// Example:
//   let st = id3v2_read_into(mp3_bytes, bag, meta, cover_out);
fn id3v2_read_into<B>(
    src:       const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> Status {
    if src.len == 0 {
        return Status.InvalidFormat;
    }
    if src.len < 3 {
        if src == "ID3"[..src.len] {
            return Status.NeedMore;
        }
        return Status.InvalidFormat;
    }
    guard src[0] == ID3V2_MAGIC_0
        && src[1] == ID3V2_MAGIC_1
        && src[2] == ID3V2_MAGIC_2 else {
        return Status.InvalidFormat;
    }
    guard src.len >= ID3V2_HEADER_LEN else { return Status.NeedMore; }

    let hdr, hdr_ok = id3v2_parse_header(src);
    guard hdr_ok else { return Status.CorruptedData; }
    guard hdr.major >= ID3V2_VERSION_MAJOR_22 && hdr.major <= ID3V2_VERSION_MAJOR_24 else {
        return Status.UnsupportedFormat;
    }

    meta.container = ContainerKind.Id3v2;
    meta.media_kind = MediaKind.Audio;

    if hdr.major == ID3V2_VERSION_MAJOR_22 && (hdr.flags & ID3V2_FLAG_EXT_HDR) != 0 {
        if src.len < hdr.total_size { return Status.NeedMore; }
        return Status.UnsupportedFormat;
    }

    let tag_unsync = (hdr.flags & ID3V2_FLAG_UNSYNC) != 0;
    let tag_unsync_mode = if tag_unsync { Id3UnsyncMode.Unsync } else { Id3UnsyncMode.Raw };
    let ver = if hdr.major == ID3V2_VERSION_MAJOR_22 {
        Id3TagVersion.V22
    } else if hdr.major == ID3V2_VERSION_MAJOR_23 {
        Id3TagVersion.V23
    } else {
        Id3TagVersion.V24
    };

    let payload_i64: i64 = hdr.payload_size;
    let tag_end = min(src.len, ID3V2_HEADER_LEN + payload_i64);
    var pos = ID3V2_HEADER_LEN;

    if (hdr.flags & ID3V2_FLAG_EXT_HDR) != 0 {
        if hdr.major == ID3V2_VERSION_MAJOR_23 {
            guard tag_end - pos >= 4 else {
                return if src.len < hdr.total_size { Status.NeedMore } else { Status.Ok };
            }
            let ext_u32, _ = read_u32be(src, pos);
            let ext_sz: i64 = ext_u32;
            guard ext_sz >= 6 && 4 + ext_sz <= tag_end - pos else {
                return if src.len < hdr.total_size { Status.NeedMore } else { Status.Ok };
            }
            pos += 4 + ext_sz;
        } else if hdr.major == ID3V2_VERSION_MAJOR_24 {
            guard tag_end - pos >= 4 else {
                return if src.len < hdr.total_size { Status.NeedMore } else { Status.Ok };
            }
            let ext_u32, ext_ok = synchsafe_decode_u32(src[pos..pos + 4]);
            let ext_sz: i64 = ext_u32;
            guard ext_ok && ext_sz >= 6 && ext_sz <= tag_end - pos else {
                return if src.len < hdr.total_size { Status.NeedMore } else { Status.Ok };
            }
            pos += ext_sz;
        }
    }

    var state = Id3ParseState { .. };
    while pos < tag_end {
        if src[pos] == 0 {
            break;
        }
        if hdr.major == ID3V2_VERSION_MAJOR_22 {
            guard tag_end - pos >= ID3V2_V22_HEADER_LEN else { break; }
            let fid = src[pos..pos + 3];
            guard id3v2_is_valid_v22_id(fid) else { break; }
            let fsize_u32, _ = read_u24be(src, pos + 3);
            let fsize: i64 = fsize_u32;
            let fstart = pos + ID3V2_V22_HEADER_LEN;
            guard fsize >= 0 && fsize <= tag_end - fstart else { break; }
            id3v2_apply_frame(fid, src[fstart..fstart + fsize], ver, tag_unsync_mode, bag, meta, cover_out, state);
            pos = fstart + fsize;
            continue;
        }

        guard tag_end - pos >= ID3V2_FRAME_HEADER_LEN else { break; }
        let fid = src[pos..pos + 4];
        guard id3v2_is_valid_frame_id(fid) else { break; }
        var fsize: i64 = 0;
        if hdr.major == ID3V2_VERSION_MAJOR_23 {
            let fsz_u32, _ = read_u32be(src, pos + 4);
            fsize = fsz_u32 as i64;
            guard fsize >= 0 && fsize <= tag_end - (pos + ID3V2_FRAME_HEADER_LEN) else { break; }
        } else {
            let sz, ok_sz = id3v2_resolve_v24_frame_size(src, pos, tag_end);
            guard ok_sz else { break; }
            fsize = sz;
        }

        let flag1 = src[pos + 9];
        var fstart = pos + ID3V2_FRAME_HEADER_LEN;
        let fend = fstart + fsize;
        pos = fend;

        var skip_frame = false;
        var frame_unsync = tag_unsync_mode;
        if hdr.major == ID3V2_VERSION_MAJOR_23 {
            if (flag1 & (ID3V23_COMPRESS | ID3V23_ENCRYPT)) != 0 {
                skip_frame = true;
            } else if (flag1 & ID3V23_GROUP) != 0 {
                if fend - fstart >= 1 { fstart += 1; } else { skip_frame = true; }
            }
        } else {
            if (flag1 & (ID3V24_COMPRESS | ID3V24_ENCRYPT)) != 0 {
                skip_frame = true;
            } else {
                if (flag1 & ID3V24_GROUP) != 0 {
                    if fend - fstart >= 1 { fstart += 1; } else { skip_frame = true; }
                }
                if !skip_frame && (flag1 & ID3V24_DATA_LEN) != 0 {
                    if fend - fstart >= 4 { fstart += 4; } else { skip_frame = true; }
                }
                if (flag1 & ID3V24_UNSYNC) != 0 {
                    frame_unsync = Id3UnsyncMode.Unsync;
                }
            }
        }

        if !skip_frame && fstart < fend {
            id3v2_apply_frame(fid, src[fstart..fend], ver, frame_unsync, bag, meta, cover_out, state);
        }
    }

    if state.frames_parsed > 0 {
        meta.found = true;
    }
    if src.len < hdr.total_size {
        return Status.NeedMore;
    }
    return Status.Ok;
}

fn id3v2_has_nul(src: const u8[:]) -> bool {
    for b in src {
        if b == 0 { return true; }
    }
    return false;
}

fn id3v2_len_to_synchsafe(n: i64) -> u8[4], bool {
    let max_len: i64 = ID3V2_MAX_SYNCHSAFE;
    guard n >= 0 && n <= max_len else { return [0, 0, 0, 0], false; }
    return synchsafe_encode_u32(n as! u32);
}

fn id3v2_write_frame_header<B>(frame_id: const u8[:], payload_len: i64, out: B&) -> bool {
    guard id3v2_is_valid_frame_id(frame_id) else { return false; }
    let enc_size, ok = id3v2_len_to_synchsafe(payload_len);
    guard ok else { return false; }
    guard ID3V2_FRAME_HEADER_LEN <= out.cap - out.len else { return false; }

    out.append(frame_id);
    out.append(enc_size);
    out.push(ID3V2_FLAG_NONE);
    out.push(ID3V2_FLAG_NONE);
    return true;
}

// Appends a UTF-8 ID3v2.4 text frame (`frame_id`, synchsafe size `1 + text.len`, flags `0x0000`,
// encoding `0x03`, `text`) to `out`. Skips empty `text` and returns `true` without writing.
// Rolls `out` back via `defer` on overflow or invalid `frame_id`.
//
// Example:
//   let ok = id3v2_append_text_frame("TIT2", "Комета", out);
fn id3v2_append_text_frame<B>(frame_id: const u8[:], text: const u8[:], out: B&) -> bool {
    guard id3v2_is_valid_frame_id(frame_id) else { return false; }
    if text.len == 0 { return true; }

    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    let max_payload: i64 = ID3V2_MAX_SYNCHSAFE;
    guard text.len <= max_payload - 1 else { return false; }
    let payload_len = 1 + text.len;
    let total_len = ID3V2_FRAME_HEADER_LEN + payload_len;
    guard total_len <= out.cap - out.len else { return false; }

    guard id3v2_write_frame_header(frame_id, payload_len, out) else { return false; }
    out.push(ID3V2_ENC_UTF8);
    out.append(text);

    committed = true;
    return true;
}

fn id3v2_apic_payload_len(mime_len: i64, desc_len: i64, image_len: i64) -> i64, bool {
    let max_payload: i64 = ID3V2_MAX_SYNCHSAFE;
    guard mime_len >= 0 && mime_len <= max_payload - ID3V2_APIC_FIXED_LEN else { return 0, false; }
    let rem_after_mime = max_payload - ID3V2_APIC_FIXED_LEN - mime_len;
    guard desc_len >= 0 && desc_len <= rem_after_mime else { return 0, false; }
    let rem_after_desc = rem_after_mime - desc_len;
    guard image_len > 0 && image_len <= rem_after_desc else { return 0, false; }
    return ID3V2_APIC_FIXED_LEN + mime_len + desc_len + image_len, true;
}

// Appends a UTF-8 ID3v2.4 `APIC` attached picture frame to `out`.
// Rejects empty `image_bytes`, embedded NULs in `mime_type`/`desc`, or capacity overflow,
// rolling `out` back via `defer`.
//
// Example:
//   let ok = id3v2_append_apic_frame("image/jpeg", PIC_FRONT_COVER, "", jpg, out);
fn id3v2_append_apic_frame<B>(
    mime_type:    const u8[:],
    picture_type: u8,
    desc:         const u8[:],
    image_bytes:  const u8[:],
    out:          B&,
) -> bool {
    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    guard !id3v2_has_nul(mime_type) && !id3v2_has_nul(desc) else { return false; }
    let payload_len, size_ok = id3v2_apic_payload_len(mime_type.len, desc.len, image_bytes.len);
    guard size_ok else { return false; }

    let total_len = ID3V2_FRAME_HEADER_LEN + payload_len;
    guard total_len <= out.cap - out.len else { return false; }

    guard id3v2_write_frame_header(ID3V2_FRAME_APIC, payload_len, out) else { return false; }
    out.push(ID3V2_ENC_UTF8);
    out.append(mime_type);
    out.push(0);
    out.push(picture_type);
    out.append(desc);
    out.push(0);
    out.append(image_bytes);

    committed = true;
    return true;
}

fn id3v2_append_comm_frame<B>(text: const u8[:], out: B&) -> bool {
    if text.len == 0 { return true; }
    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    let max_payload: i64 = ID3V2_MAX_SYNCHSAFE;
    guard text.len <= max_payload - ID3V2_COMM_FIXED_LEN else { return false; }
    let payload_len = ID3V2_COMM_FIXED_LEN + text.len;
    let total_len = ID3V2_FRAME_HEADER_LEN + payload_len;
    guard total_len <= out.cap - out.len else { return false; }

    guard id3v2_write_frame_header(ID3V2_FRAME_COMMENT, payload_len, out) else { return false; }
    out.push(ID3V2_ENC_UTF8);
    out.append("eng");
    out.push(0);
    out.append(text);

    committed = true;
    return true;
}

fn id3v2_bag_first(
    bag: const TagBag&,
    k0:  const u8[:],
    k1:  const u8[:] = "",
    k2:  const u8[:] = "",
    k3:  const u8[:] = "",
    k4:  const u8[:] = "",
) -> const u8[:] {
    let v0, ok0 = bag.get_text(k0);
    if ok0 && v0.len > 0 { return v0; }
    if k1.len > 0 {
        let v1, ok1 = bag.get_text(k1);
        if ok1 && v1.len > 0 { return v1; }
    }
    if k2.len > 0 {
        let v2, ok2 = bag.get_text(k2);
        if ok2 && v2.len > 0 { return v2; }
    }
    if k3.len > 0 {
        let v3, ok3 = bag.get_text(k3);
        if ok3 && v3.len > 0 { return v3; }
    }
    if k4.len > 0 {
        let v4, ok4 = bag.get_text(k4);
        if ok4 && v4.len > 0 { return v4; }
    }
    return "";
}

fn id3v2_push_u16_dec(v: u16, out: u8[..16]&) {
    if v == 0 {
        out.push('0');
        return;
    }
    var tmp: u8[..8] = [];
    var n:   u16     = v;
    while n > 0 {
        tmp.push(('0' + (n % 10)) as! u8);
        n /= 10;
    }
    var j = tmp.len - 1;
    while j >= 0 {
        out.push(tmp[j]);
        j -= 1;
    }
}

fn id3v2_format_pair(num: u16, total: u16, out: u8[..16]&) {
    out.clear();
    id3v2_push_u16_dec(num, out);
    if total > 0 {
        out.push('/');
        id3v2_push_u16_dec(total, out);
    }
}

fn id3v2_is_mapped_frame_id(k: const u8[:]) -> bool {
    return ascii_ieq(k, "TIT2")
        || ascii_ieq(k, "TPE1")
        || ascii_ieq(k, "TPE2")
        || ascii_ieq(k, "TALB")
        || ascii_ieq(k, "TRSN")
        || ascii_ieq(k, "TDRC")
        || ascii_ieq(k, "TYER")
        || ascii_ieq(k, "TENC")
        || ascii_ieq(k, "TCON")
        || ascii_ieq(k, "TRCK")
        || ascii_ieq(k, "TPOS")
        || ascii_ieq(k, "TBPM")
        || ascii_ieq(k, "TXXX");
}

// Writes a complete ID3v2.4.0 tag header and metadata frames from `meta` / `bag` into `out`,
// backpatching the 28-bit synchsafe header size and appending optional `opts.id3_padding` zeros.
// Appends cleanly onto non-empty `out` and emits `TENC` only when non-empty.
// Rolls `out` back via `defer` on any error.
//
// Example:
//   let st = id3v2_write_v24(bag, meta, "", PictureMime.Jpeg, jpg, WriteOpts { .. }, out);
fn id3v2_write_v24<B>(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    encoder:     const u8[:],
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    guard ID3V2_HEADER_LEN <= out.cap - out.len else { return Status.BufferTooSmall; }

    out.push(ID3V2_MAGIC_0);
    out.push(ID3V2_MAGIC_1);
    out.push(ID3V2_MAGIC_2);
    out.push(ID3V2_VERSION_MAJOR_24);
    out.push(ID3V2_VERSION_REV_0);
    out.push(ID3V2_FLAG_NONE);
    out.push(0);
    out.push(0);
    out.push(0);
    out.push(0);

    let payload_start = out.len;

    let title = if meta.title_len > 0 { meta.title_slice() } else { id3v2_bag_first(bag, "TIT2", "TT2", "TITLE") };
    let artist = if meta.artist_len > 0 { meta.artist_slice() } else { id3v2_bag_first(bag, "TPE1", "TP1", "ARTIST") };
    let album_artist = if meta.album_artist_len > 0 { meta.album_artist_slice() } else { id3v2_bag_first(bag, "TPE2", "TP2", "ALBUMARTIST", "ALBUM ARTIST") };
    let album = if meta.album_len > 0 { meta.album_slice() } else { id3v2_bag_first(bag, "TALB", "TAL", "ALBUM") };
    let station = if meta.station_len > 0 { meta.station_slice() } else { id3v2_bag_first(bag, "TRSN", "STATION") };
    let year = if meta.year_len > 0 { meta.year_slice() } else { id3v2_bag_first(bag, "TDRC", "DATE", "TYER", "TYE", "YEAR") };
    let enc_val = if encoder.len > 0 { encoder } else if meta.encoder_len > 0 { meta.encoder_slice() } else { id3v2_bag_first(bag, "TENC", "TEN", "ENCODER") };
    let genre = if meta.genre_len > 0 { meta.genre_slice() } else { id3v2_bag_first(bag, "TCON", "TCO", "GENRE") };
    let comment = if meta.comment_len > 0 { meta.comment_slice() } else { id3v2_bag_first(bag, "COMM", "COM", "COMMENT", "DESCRIPTION") };

    guard id3v2_append_text_frame(ID3V2_FRAME_TITLE, title, out) else { return Status.BufferTooSmall; }
    guard id3v2_append_text_frame(ID3V2_FRAME_ARTIST, artist, out) else { return Status.BufferTooSmall; }
    guard id3v2_append_text_frame(ID3V2_FRAME_ALBUM_ARTIST, album_artist, out) else { return Status.BufferTooSmall; }
    guard id3v2_append_text_frame(ID3V2_FRAME_ALBUM, album, out) else { return Status.BufferTooSmall; }
    guard id3v2_append_text_frame(ID3V2_FRAME_STATION, station, out) else { return Status.BufferTooSmall; }
    guard id3v2_append_text_frame(ID3V2_FRAME_RECORDING_TIME, year, out) else { return Status.BufferTooSmall; }
    guard id3v2_append_text_frame(ID3V2_FRAME_ENCODER, enc_val, out) else { return Status.BufferTooSmall; }
    guard id3v2_append_text_frame(ID3V2_FRAME_GENRE, genre, out) else { return Status.BufferTooSmall; }

    var num_buf: u8[..16] = [];
    if meta.track_num > 0 || meta.track_total > 0 {
        id3v2_format_pair(meta.track_num, meta.track_total, num_buf);
        guard id3v2_append_text_frame(ID3V2_FRAME_TRACK, num_buf[..], out) else { return Status.BufferTooSmall; }
    } else {
        let trk = id3v2_bag_first(bag, "TRCK", "TRK", "TRACKNUMBER");
        guard id3v2_append_text_frame(ID3V2_FRAME_TRACK, trk, out) else { return Status.BufferTooSmall; }
    }

    if meta.disc_num > 0 || meta.disc_total > 0 {
        id3v2_format_pair(meta.disc_num, meta.disc_total, num_buf);
        guard id3v2_append_text_frame(ID3V2_FRAME_DISC, num_buf[..], out) else { return Status.BufferTooSmall; }
    } else {
        let dsc = id3v2_bag_first(bag, "TPOS", "TPA", "DISCNUMBER");
        guard id3v2_append_text_frame(ID3V2_FRAME_DISC, dsc, out) else { return Status.BufferTooSmall; }
    }

    if meta.bpm > 0 {
        id3v2_format_pair(meta.bpm, 0, num_buf);
        guard id3v2_append_text_frame(ID3V2_FRAME_BPM, num_buf[..], out) else { return Status.BufferTooSmall; }
    } else {
        let bpm_s = id3v2_bag_first(bag, "TBPM", "TBP", "BPM");
        guard id3v2_append_text_frame(ID3V2_FRAME_BPM, bpm_s, out) else { return Status.BufferTooSmall; }
    }

    guard id3v2_append_comm_frame(comment, out) else { return Status.BufferTooSmall; }

    if opts.preserve_unknown {
        for i in bag.count() {
            let k = bag.key_at(i);
            let v = bag.val_at(i);
            if k.len == 4 && k[0] == 'T' && id3v2_is_valid_frame_id(k) && !id3v2_is_mapped_frame_id(k) {
                guard id3v2_append_text_frame(k, v, out) else { return Status.BufferTooSmall; }
            }
        }
    }

    if cover_bytes.len > 0 && cover_mime != PictureMime.None {
        var mime = mime_str(cover_mime);
        if mime.len == 0 {
            mime = mime_str(id3v2_sniff_picture_mime(cover_bytes));
        }
        guard id3v2_append_apic_frame(mime, PIC_FRONT_COVER, "", cover_bytes, out) else { return Status.BufferTooSmall; }
    }

    if opts.id3_padding > 0 {
        guard opts.id3_padding <= out.cap - out.len else { return Status.BufferTooSmall; }
        for _ in opts.id3_padding {
            out.push(0);
        }
    }

    let payload_len = out.len - payload_start;
    let enc_size, sz_ok = id3v2_len_to_synchsafe(payload_len);
    guard sz_ok else { return Status.UnsupportedFormat; }
    out[start_len + 6] = enc_size[0];
    out[start_len + 7] = enc_size[1];
    out[start_len + 8] = enc_size[2];
    out[start_len + 9] = enc_size[3];

    committed = true;
    return Status.Ok;
}
