// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose zero-allocation ID3v2 (v2.2 / v2.3 / v2.4) reader, writer, and prefix stripper.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.inflate;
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

const ID3V2_APIC_FIXED_LEN:     i64 = 4;
const ID3V2_COMM_FIXED_LEN:     i64 = 5;
const ID3V2_MAX_DECOMPRESS_LEN: i64 = 16384;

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
const ID3V2_FRAME_LYRICS:         const u8[:] = "USLT";
const ID3V2_FRAME_TXXX:           const u8[:] = "TXXX";
const ID3V2_FRAME_APIC:           const u8[:] = "APIC";
const ID3V2_TXXX_PREFIX:          const u8[:] = "TXXX:";
const ID3V2_REPLAYGAIN_PREFIX:    const u8[:] = "REPLAYGAIN_";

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
    loop {
        let idx = r.pos;
        guard idx >= 0 && idx < src.len else { break; }
        let b = src[idx];
        r.pos = idx + 1;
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
    lyrics_plain:   bool = false,
    cover_is_front: bool = false,
    frames_parsed:  i64  = 0,
}

checkfree inline fn id3v2_ascii_upper(b: u8) -> u8 {
    if b >= 'a' && b <= 'z' {
        return b - 32;
    }
    return b;
}

fn id3v2_decode_text_bytes<B>(enc: u8, body: const u8[:], out: B&) {
    out.clear();
    if enc == ID3V2_ENC_LATIN1 || enc == ID3V2_ENC_UTF8 {
        let trimmed = trim_before_nul(body);
        if trimmed.len == 0 {
            return;
        }
        if is_valid_utf8(trimmed) {
            if cp1251_looks_like_mojibake(trimmed) {
                let take = min(trimmed.len, 1024);
                guard take >= 0 && take <= trimmed.len else { return; }
                let _ = cp1251_repair_mojibake(trimmed[..take], out);
            } else {
                let n = utf8_trunc_len(trimmed, out.cap);
                if n > 0 && n <= trimmed.len {
                    out.append(trimmed[..n]);
                }
            }
        } else {
            let take = min(trimmed.len, 512);
            guard take >= 0 && take <= trimmed.len else { return; }
            let _ = cp1251_decode_to_utf8(trimmed[..take], out);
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
    for _ in work.cap {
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
        let rem_off = r.pos;
        guard rem_off >= 0 && rem_off <= payload.len else { return false, empty_desc; }
        id3v2_decode_text_bytes(enc, payload[rem_off..], out);
    } else {
        var work: u8[..1024] = [];
        id3v2_read_unsync_rest(r, payload, enc, work);
        id3v2_decode_text_bytes(enc, work[..], out);
    }
    return out.len > 0, empty_desc;
}

fn id3v2_decode_txxx_frame(
    payload:  const u8[:],
    unsync:   bool,
    desc_out: u8[..256]&,
    val_out:  u8[..1536]&,
) -> bool {
    desc_out.clear();
    val_out.clear();
    guard payload.len >= 2 else { return false; }
    var r = Id3UnsyncReader { pos: 0, unsync: unsync, .. };
    let enc, ok_e = r.next_byte(payload);
    guard ok_e else { return false; }

    var raw_desc: u8[..512] = [];
    var found_nul = false;
    if enc == ID3V2_ENC_UTF16_BOM || enc == ID3V2_ENC_UTF16BE {
        loop {
            let b0, ok0 = r.next_byte(payload);
            guard ok0 else { break; }
            let b1, ok1 = r.next_byte(payload);
            guard ok1 else { break; }
            if b0 == 0 && b1 == 0 {
                found_nul = true;
                break;
            }
            if raw_desc.cap - raw_desc.len >= 2 {
                raw_desc.push(b0);
                raw_desc.push(b1);
            }
        }
    } else {
        loop {
            let b, ok_b = r.next_byte(payload);
            guard ok_b else { break; }
            if b == 0 {
                found_nul = true;
                break;
            }
            if raw_desc.len < raw_desc.cap {
                raw_desc.push(b);
            }
        }
    }
    guard found_nul else { return false; }
    id3v2_decode_text_bytes(enc, raw_desc[..], desc_out);

    if !unsync {
        let rem_off = r.pos;
        guard rem_off >= 0 && rem_off <= payload.len else { return false; }
        id3v2_decode_text_bytes(enc, payload[rem_off..], val_out);
    } else {
        var work: u8[..1024] = [];
        id3v2_read_unsync_rest(r, payload, enc, work);
        id3v2_decode_text_bytes(enc, work[..], val_out);
    }
    return val_out.len > 0;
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
        for idx in 1..buf.len {
            let b = buf[idx];
            if b < '0' || b > '9' {
                break;
            }
            num = num * 10 + (b - '0');
            if num > 1000 { break; }
            close = idx + 1;
        }
        if close < buf.len && buf[close] == ')' {
            if close + 1 < buf.len {
                let tail_len = buf.len - (close + 1);
                for i in tail_len {
                    let src_idx = close + 1 + i;
                    guard i >= 0 && i < buf.len && src_idx >= 0 && src_idx < buf.len else { return; }
                    buf[i] = buf[src_idx];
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
        let img_off = r.pos;
        guard img_off >= 0 && img_off <= payload.len else { return; }
        cover_out.append(payload[img_off..]);
    } else {
        loop {
            let b, ok_b = r.next_byte(payload);
            if !ok_b { break; }
            cover_out.push(b);
        }
    }

    let pm = resolve_picture_mime(mime_buf[..], cover_out[..]);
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

fn id3v2_apply_text_value(
    frame_id: const u8[:],
    text:     const u8[:],
    is_first: bool,
    use_add:  bool,
    bag:      TagBag&,
    meta:     TagMeta&,
    state:    Id3ParseState&,
) {
    if is_first {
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
            let num, total, ok = parse_u16_pair(text);
            if ok && num > 0 {
                meta.track_num = num;
                meta.found = true;
            }
            if ok && total > 0 {
                meta.track_total = total;
                meta.found = true;
            }
        } else if frame_id == "TPOS" || frame_id == "TPA" {
            let num, total, ok = parse_u16_pair(text);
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
            let bpm, _, ok = parse_u16_pair(text);
            if ok && bpm > 0 {
                meta.bpm = bpm;
                meta.found = true;
            }
        }
    }

    if frame_id[0] == 'T' && frame_id != "TXXX" {
        if use_add {
            let _ = bag.add_text(frame_id, text);
        } else {
            let _ = bag.set_text(frame_id, text);
        }
        state.frames_parsed += 1;
    }
}

fn id3v2_apply_v24_text_bytes(
    frame_id: const u8[:],
    enc:      u8,
    raw_body: const u8[:],
    bag:      TagBag&,
    meta:     TagMeta&,
    state:    Id3ParseState&,
) {
    var text_buf: u8[..1536] = [];
    var is_first = true;
    let is_tcon = (frame_id == "TCON");

    if enc == ID3V2_ENC_UTF16_BOM || enc == ID3V2_ENC_UTF16BE {
        let even_len = raw_body.len & ~1;
        var default_endian = if enc == ID3V2_ENC_UTF16BE { Utf16Endian.Big } else { Utf16Endian.Little };
        let bom_mode = if enc == ID3V2_ENC_UTF16BE { Utf16Bom.Omit } else { Utf16Bom.Auto };
        var pos: i64 = 0;
        while pos <= even_len - 2 {
            var end = pos;
            while end <= even_len - 2 {
                if raw_body[end] == 0 && raw_body[end + 1] == 0 {
                    break;
                }
                end += 2;
            }
            guard pos >= 0 && pos <= end && end <= raw_body.len else { break; }
            let seg = raw_body[pos..end];
            if seg.len > 0 {
                if enc == ID3V2_ENC_UTF16_BOM && is_first && seg.len >= 2 {
                    if seg[0] == 0xFE && seg[1] == 0xFF {
                        default_endian = Utf16Endian.Big;
                    } else if seg[0] == 0xFF && seg[1] == 0xFE {
                        default_endian = Utf16Endian.Little;
                    }
                }
                text_buf.clear();
                if enc == ID3V2_ENC_UTF16BE {
                    let s = if seg.len >= 2 && seg[0] == 0xFE && seg[1] == 0xFF { seg[2..] } else { seg };
                    let t2 = min(s.len, 1024) & ~1;
                    guard t2 >= 0 && t2 <= s.len else { break; }
                    let _ = utf16_to_utf8(s[..t2], Utf16Endian.Big, Utf16Bom.Omit, text_buf);
                } else {
                    let t2 = min(seg.len, 1024) & ~1;
                    guard t2 >= 0 && t2 <= seg.len else { break; }
                    let _ = utf16_to_utf8(seg[..t2], default_endian, bom_mode, text_buf);
                }
                if is_tcon {
                    id3v2_normalize_tcon(text_buf);
                }
                if text_buf.len > 0 {
                    id3v2_apply_text_value(frame_id, text_buf[..], is_first, true, bag, meta, state);
                    is_first = false;
                }
            }
            pos = end + 2;
        }
        return;
    }

    var seg_start: i64 = 0;
    for b, i in raw_body {
        if b == 0 {
            guard seg_start >= 0 && seg_start <= i && i <= raw_body.len else { break; }
            if i > seg_start {
                id3v2_decode_text_bytes(enc, raw_body[seg_start..i], text_buf);
                if is_tcon {
                    id3v2_normalize_tcon(text_buf);
                }
                if text_buf.len > 0 {
                    id3v2_apply_text_value(frame_id, text_buf[..], is_first, true, bag, meta, state);
                    is_first = false;
                }
            }
            seg_start = i + 1;
        }
    }
    if seg_start >= 0 && seg_start < raw_body.len {
        id3v2_decode_text_bytes(enc, raw_body[seg_start..], text_buf);
        if is_tcon {
            id3v2_normalize_tcon(text_buf);
        }
        if text_buf.len > 0 {
            id3v2_apply_text_value(frame_id, text_buf[..], is_first, true, bag, meta, state);
        }
    }
}

fn id3v2_apply_v24_text_frame(
    frame_id: const u8[:],
    payload:  const u8[:],
    unsync:   bool,
    bag:      TagBag&,
    meta:     TagMeta&,
    state:    Id3ParseState&,
) {
    guard payload.len >= 2 else { return; }
    let enc = payload[0];
    if !unsync {
        id3v2_apply_v24_text_bytes(frame_id, enc, payload[1..], bag, meta, state);
        return;
    }
    var work: u8[..1024] = [];
    var r = Id3UnsyncReader { pos: 1, unsync: true, .. };
    id3v2_read_unsync_rest(r, payload, enc, work);
    id3v2_apply_v24_text_bytes(frame_id, enc, work[..], bag, meta, state);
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
    var text_buf: u8[..1536] = [];
    if frame_id == "USLT" || frame_id == "ULT" {
        let ok_u, empty_desc = id3v2_decode_comm_frame(payload, unsync, text_buf);
        if ok_u {
            state.frames_parsed += 1;
            if empty_desc || !state.lyrics_plain {
                if !state.lyrics_plain || !bag.has_any("LYRICS") {
                    let _ = bag.set_text("LYRICS", text_buf[..]);
                    let _ = bag.set_text("USLT", text_buf[..]);
                    if empty_desc {
                        state.lyrics_plain = true;
                    }
                }
            }
        }
        return;
    }
    if frame_id == "TXXX" || frame_id == "TXX" {
        var desc_buf: u8[..256] = [];
        if id3v2_decode_txxx_frame(payload, unsync, desc_buf, text_buf) {
            var key_buf: u8[..264] = [];
            if ID3V2_TXXX_PREFIX.len + desc_buf.len <= key_buf.cap {
                key_buf.append(ID3V2_TXXX_PREFIX);
                key_buf.append(desc_buf[..]);
                let _ = bag.set_text(key_buf[..], text_buf[..]);
            }
            if desc_buf.len > ID3V2_REPLAYGAIN_PREFIX.len
                && ascii_ieq(desc_buf[..ID3V2_REPLAYGAIN_PREFIX.len], ID3V2_REPLAYGAIN_PREFIX)
                && desc_buf.len <= 128
            {
                var rg_key: u8[..128] = [];
                for b in desc_buf[..] {
                    rg_key.push(id3v2_ascii_upper(b));
                }
                let _ = bag.set_text(rg_key[..], text_buf[..]);
            }
            state.frames_parsed += 1;
        }
        return;
    }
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
    if ver == Id3TagVersion.V24 && frame_id[0] == 'T' {
        id3v2_apply_v24_text_frame(frame_id, payload, unsync, bag, meta, state);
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
    id3v2_apply_text_value(frame_id, text_buf[..], true, false, bag, meta, state);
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
    let sz_off = pos + 4;
    guard sz_off >= 0 && src.len >= 4 && sz_off <= src.len - 4 else { return 0, false; }
    let raw_u32, ok_raw = read_u32be(src, sz_off);
    guard ok_raw else { return 0, false; }
    let raw_sz: i64 = raw_u32;
    let sync_u32, sync_ok = synchsafe_decode_u32(src[sz_off..sz_off + 4]);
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

fn id3v2_skip_ext_header(src: const u8[:], hdr: Id3v2Header, tag_end: i64) -> i64, bool {
    var pos = ID3V2_HEADER_LEN;
    if (hdr.flags & ID3V2_FLAG_EXT_HDR) == 0 {
        return pos, true;
    }
    if hdr.major == ID3V2_VERSION_MAJOR_23 {
        guard tag_end - pos >= 4 else { return pos, false; }
        let ext_u32, _ = read_u32be(src, pos);
        let ext_sz: i64 = ext_u32;
        guard ext_sz >= 6 && 4 + ext_sz <= tag_end - pos else { return pos, false; }
        return pos + 4 + ext_sz, true;
    }
    if hdr.major == ID3V2_VERSION_MAJOR_24 {
        guard pos >= ID3V2_HEADER_LEN && tag_end >= pos && tag_end - pos >= 4 else { return pos, false; }
        guard pos <= src.len - 4 else { return pos, false; }
        let ext_u32, ext_ok = synchsafe_decode_u32(src[pos..pos + 4]);
        let ext_sz: i64 = ext_u32;
        guard ext_ok && ext_sz >= 6 && ext_sz <= tag_end - pos else { return pos, false; }
        return pos + ext_sz, true;
    }
    return pos, true;
}

fn id3v2_deunsync_slice(src: const u8[:], out: u8[..16384]&) -> bool {
    out.clear();
    var prev_ff = false;
    for b in src {
        if prev_ff && b == 0 {
            prev_ff = false;
            continue;
        }
        guard out.len < out.cap else { return false; }
        out.push(b);
        prev_ff = (b == 0xFF);
    }
    return true;
}

fn id3v2_inflate_frame_data(
    data:       const u8[:],
    major:      u8,
    flag1:      u8,
    decomp_buf: u8[..16384]&,
) -> bool {
    var off:     i64 = 0;
    var max_out: i64 = ID3V2_MAX_DECOMPRESS_LEN;
    if major == ID3V2_VERSION_MAJOR_23 {
        guard data.len >= 4 else { return false; }
        let uncomp_u32, _ = read_u32be(data, 0);
        let uncomp_len: i64 = uncomp_u32;
        guard uncomp_len > 0 && uncomp_len <= ID3V2_MAX_DECOMPRESS_LEN else { return false; }
        max_out = uncomp_len;
        off = 4;
        if (flag1 & ID3V23_GROUP) != 0 {
            guard data.len - off >= 1 else { return false; }
            off += 1;
        }
    } else {
        if (flag1 & ID3V24_GROUP) != 0 {
            guard data.len - off >= 1 else { return false; }
            off += 1;
        }
        if (flag1 & ID3V24_DATA_LEN) != 0 {
            guard off >= 0 && data.len >= 4 && off <= data.len - 4 else { return false; }
            let dli_u32, dli_ok = synchsafe_decode_u32(data[off..off + 4]);
            guard dli_ok else { return false; }
            let dli_len: i64 = dli_u32;
            guard dli_len > 0 && dli_len <= ID3V2_MAX_DECOMPRESS_LEN else { return false; }
            max_out = dli_len;
            off += 4;
        }
    }
    guard off >= 0 && off < data.len else { return false; }
    decomp_buf.clear();
    let zst = zlib_inflate(data[off..], decomp_buf, max_out);
    return zst.ok() && decomp_buf.len > 0;
}

fn id3v2_inflate_unsynced_frame(
    raw:        const u8[:],
    major:      u8,
    flag1:      u8,
    decomp_buf: u8[..16384]&,
) -> bool {
    var work: u8[..16384] = [];
    guard id3v2_deunsync_slice(raw, work) else { return false; }
    return id3v2_inflate_frame_data(work[..], major, flag1, decomp_buf);
}

// Resolves frame flags, strips group/data-len bytes, and decompresses zlib-compressed frames.
// Returns `(raw_start, raw_end, rem_unsync, use_decomp, ok)`.
fn id3v2_prepare_frame(
    raw:        const u8[:],
    major:      u8,
    flag1:      u8,
    tag_unsync: bool,
    decomp_buf: u8[..16384]&,
) -> i64, i64, Id3UnsyncMode, bool, bool {
    let base_unsync = if tag_unsync { Id3UnsyncMode.Unsync } else { Id3UnsyncMode.Raw };
    if major == ID3V2_VERSION_MAJOR_23 {
        if (flag1 & ID3V23_ENCRYPT) != 0 {
            return 0, 0, Id3UnsyncMode.Raw, false, false;
        }
        if (flag1 & ID3V23_COMPRESS) != 0 {
            let ok = if tag_unsync {
                id3v2_inflate_unsynced_frame(raw, major, flag1, decomp_buf)
            } else {
                id3v2_inflate_frame_data(raw, major, flag1, decomp_buf)
            };
            return 0, 0, Id3UnsyncMode.Raw, true, ok;
        }
        var off: i64 = 0;
        if (flag1 & ID3V23_GROUP) != 0 {
            guard raw.len >= 1 else { return 0, 0, Id3UnsyncMode.Raw, false, false; }
            off = 1;
        }
        return off, raw.len, base_unsync, false, off < raw.len;
    }

    if (flag1 & ID3V24_ENCRYPT) != 0 {
        return 0, 0, Id3UnsyncMode.Raw, false, false;
    }
    let frame_unsync = if tag_unsync || (flag1 & ID3V24_UNSYNC) != 0 {
        Id3UnsyncMode.Unsync
    } else {
        Id3UnsyncMode.Raw
    };
    if (flag1 & ID3V24_COMPRESS) != 0 {
        let ok = if frame_unsync == Id3UnsyncMode.Unsync {
            id3v2_inflate_unsynced_frame(raw, major, flag1, decomp_buf)
        } else {
            id3v2_inflate_frame_data(raw, major, flag1, decomp_buf)
        };
        return 0, 0, Id3UnsyncMode.Raw, true, ok;
    }
    var off: i64 = 0;
    if (flag1 & ID3V24_GROUP) != 0 {
        guard raw.len >= 1 else { return 0, 0, Id3UnsyncMode.Raw, false, false; }
        off += 1;
    }
    if (flag1 & ID3V24_DATA_LEN) != 0 {
        guard raw.len - off >= 4 else { return 0, 0, Id3UnsyncMode.Raw, false, false; }
        off += 4;
    }
    return off, raw.len, frame_unsync, false, off < raw.len;
}

// Reads ID3v2.2 / v2.3 / v2.4 frames from `src` into `bag`, `meta`, and `cover_out`.
// Handles tag/frame unsynchronisation, zlib-compressed frames, extended headers, v2.4
// non-synchsafe >127 fallback, UTF-16LE/BE surrogates, CP1251/mojibake normalization,
// multi-value NUL-separated v2.4 text, `TXXX`/`REPLAYGAIN_*`, `USLT`/`LYRICS`, precedence
// (`TPE1>TPE2`, `TDRC>TYER`, `PIC_FRONT_COVER`), and cover capacity overflow without
// discarding text fields.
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
        if is_partial_prefix(src, "ID3") {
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
    guard tag_end >= ID3V2_HEADER_LEN && tag_end <= src.len else { return Status.CorruptedData; }
    var pos, ext_ok = id3v2_skip_ext_header(src, hdr, tag_end);
    guard ext_ok else {
        return if src.len < hdr.total_size { Status.NeedMore } else { Status.Ok };
    }

    var decomp_buf: u8[..16384] = [];
    var state = Id3ParseState { .. };
    loop {
        guard pos >= ID3V2_HEADER_LEN && pos < tag_end else { break; }
        if src[pos] == 0 {
            break;
        }
        if hdr.major == ID3V2_VERSION_MAJOR_22 {
            guard tag_end - pos >= ID3V2_V22_HEADER_LEN && pos <= src.len - ID3V2_V22_HEADER_LEN else { break; }
            let fid = src[pos..pos + 3];
            guard id3v2_is_valid_v22_id(fid) else { break; }
            let fsize_u32, _ = read_u24be(src, pos + 3);
            let fsize: i64 = fsize_u32;
            let fstart = pos + ID3V2_V22_HEADER_LEN;
            let fend = fstart + fsize;
            guard fsize >= 0 && fstart >= 0 && fend <= tag_end else { break; }
            id3v2_apply_frame(fid, src[fstart..fend], ver, tag_unsync_mode, bag, meta, cover_out, state);
            pos = fend;
            continue;
        }

        guard tag_end - pos >= ID3V2_FRAME_HEADER_LEN && pos <= src.len - ID3V2_FRAME_HEADER_LEN else { break; }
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
        let fstart = pos + ID3V2_FRAME_HEADER_LEN;
        let fend = fstart + fsize;
        pos = fend;

        guard fstart >= ID3V2_HEADER_LEN && fstart < fend && fend <= tag_end else { continue; }
        let raw = src[fstart..fend];
        let off_s, off_e, frame_unsync, use_decomp, frame_ok = id3v2_prepare_frame(
            raw,
            hdr.major,
            flag1,
            tag_unsync,
            decomp_buf,
        );
        if !frame_ok {
            continue;
        }
        if use_decomp {
            id3v2_apply_frame(fid, decomp_buf[..], ver, Id3UnsyncMode.Raw, bag, meta, cover_out, state);
        } else if off_s >= 0 && off_s < off_e && off_e <= raw.len {
            id3v2_apply_frame(fid, raw[off_s..off_e], ver, frame_unsync, bag, meta, cover_out, state);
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

fn id3v2_append_lang_text_frame<B>(frame_id: const u8[:], text: const u8[:], out: B&) -> bool {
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

    guard id3v2_write_frame_header(frame_id, payload_len, out) else { return false; }
    out.push(ID3V2_ENC_UTF8);
    out.append("eng");
    out.push(0);
    out.append(text);

    committed = true;
    return true;
}

fn id3v2_append_txxx_frame<B>(desc: const u8[:], val: const u8[:], out: B&) -> bool {
    if val.len == 0 { return true; }
    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    guard !id3v2_has_nul(desc) else { return false; }
    let max_payload: i64 = ID3V2_MAX_SYNCHSAFE;
    guard desc.len <= max_payload - 2 && val.len <= max_payload - 2 - desc.len else { return false; }
    let payload_len = 2 + desc.len + val.len;
    let total_len = ID3V2_FRAME_HEADER_LEN + payload_len;
    guard total_len <= out.cap - out.len else { return false; }

    guard id3v2_write_frame_header(ID3V2_FRAME_TXXX, payload_len, out) else { return false; }
    out.push(ID3V2_ENC_UTF8);
    out.append(desc);
    out.push(0);
    out.append(val);

    committed = true;
    return true;
}

fn id3v2_append_bag_key_multi<B>(frame_id: const u8[:], bag: const TagBag&, key: const u8[:], out: B&) -> bool {
    let n = bag.count_key(key);
    guard n > 0 else { return true; }
    if n == 1 {
        let v, _ = bag.get_text_nth(key, 0);
        return id3v2_append_text_frame(frame_id, v, out);
    }
    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    var payload_len: i64 = 1;
    var non_empty:   i64 = 0;
    let max_payload: i64 = ID3V2_MAX_SYNCHSAFE;
    for i in n {
        let v, ok = bag.get_text_nth(key, i);
        if ok && v.len > 0 {
            let add = if non_empty > 0 { 1 + v.len } else { v.len };
            guard add <= max_payload - payload_len else { return false; }
            payload_len += add;
            non_empty += 1;
        }
    }
    if non_empty == 0 { return true; }
    let total_len = ID3V2_FRAME_HEADER_LEN + payload_len;
    guard total_len <= out.cap - out.len else { return false; }
    guard id3v2_write_frame_header(frame_id, payload_len, out) else { return false; }
    out.push(ID3V2_ENC_UTF8);
    var wrote: i64 = 0;
    for i in n {
        let v, ok = bag.get_text_nth(key, i);
        if ok && v.len > 0 {
            if wrote > 0 { out.push(0); }
            out.append(v);
            wrote += 1;
        }
    }
    committed = true;
    return true;
}

fn id3v2_append_primary_text<B>(
    frame_id: const u8[:],
    meta_val: const u8[:],
    bag:      const TagBag&,
    k0:       const u8[:],
    k1:       const u8[:],
    k2:       const u8[:],
    out:      B&,
) -> bool {
    let keys: const u8[:][3] = [k0, k1, k2];
    for &k in keys {
        if k.len == 0 { continue; }
        let cnt = bag.count_key(k);
        if cnt > 1 {
            let first, ok = bag.get_text_nth(k, 0);
            if ok && (meta_val.len == 0 || meta_val == first) {
                return id3v2_append_bag_key_multi(frame_id, bag, k, out);
            }
        }
    }
    let val = if meta_val.len > 0 { meta_val } else { bag.first_nonempty(k0, k1, k2) };
    return id3v2_append_text_frame(frame_id, val, out);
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

fn id3v2_seen_key_earlier(bag: const TagBag&, idx: i64, key: const u8[:]) -> bool {
    for j in idx {
        if ascii_ieq(bag.key_at(j), key) {
            return true;
        }
    }
    return false;
}

fn id3v2_write_core_frames<B>(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    encoder:     const u8[:],
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    guard id3v2_append_primary_text(ID3V2_FRAME_TITLE, meta.title_slice(), bag, "TIT2", "TT2", "TITLE", out) else {
        return Status.BufferTooSmall;
    }
    guard id3v2_append_primary_text(ID3V2_FRAME_ARTIST, meta.artist_slice(), bag, "TPE1", "TP1", "ARTIST", out) else {
        return Status.BufferTooSmall;
    }
    let album_artist = if meta.album_artist_len > 0 {
        meta.album_artist_slice()
    } else {
        bag.first_nonempty("TPE2", "TP2", "ALBUMARTIST", "ALBUM ARTIST")
    };
    guard id3v2_append_text_frame(ID3V2_FRAME_ALBUM_ARTIST, album_artist, out) else { return Status.BufferTooSmall; }
    guard id3v2_append_primary_text(ID3V2_FRAME_ALBUM, meta.album_slice(), bag, "TALB", "TAL", "ALBUM", out) else {
        return Status.BufferTooSmall;
    }
    guard id3v2_append_primary_text(ID3V2_FRAME_STATION, meta.station_slice(), bag, "TRSN", "STATION", "", out) else {
        return Status.BufferTooSmall;
    }
    let year = if meta.year_len > 0 { meta.year_slice() } else { bag.first_nonempty("TDRC", "DATE", "TYER", "TYE", "YEAR") };
    guard id3v2_append_text_frame(ID3V2_FRAME_RECORDING_TIME, year, out) else { return Status.BufferTooSmall; }
    let enc_val = if encoder.len > 0 { encoder } else if meta.encoder_len > 0 { meta.encoder_slice() } else { bag.first_nonempty("TENC", "TEN", "ENCODER") };
    guard id3v2_append_text_frame(ID3V2_FRAME_ENCODER, enc_val, out) else { return Status.BufferTooSmall; }
    guard id3v2_append_primary_text(ID3V2_FRAME_GENRE, meta.genre_slice(), bag, "TCON", "TCO", "GENRE", out) else {
        return Status.BufferTooSmall;
    }

    var num_buf: u8[..16] = [];
    if meta.track_num > 0 || meta.track_total > 0 {
        let _ = format_u16_pair(num_buf, meta.track_num, meta.track_total);
        guard id3v2_append_text_frame(ID3V2_FRAME_TRACK, num_buf[..], out) else { return Status.BufferTooSmall; }
    } else {
        let trk = bag.first_nonempty("TRCK", "TRK", "TRACKNUMBER");
        guard id3v2_append_text_frame(ID3V2_FRAME_TRACK, trk, out) else { return Status.BufferTooSmall; }
    }

    if meta.disc_num > 0 || meta.disc_total > 0 {
        let _ = format_u16_pair(num_buf, meta.disc_num, meta.disc_total);
        guard id3v2_append_text_frame(ID3V2_FRAME_DISC, num_buf[..], out) else { return Status.BufferTooSmall; }
    } else {
        let dsc = bag.first_nonempty("TPOS", "TPA", "DISCNUMBER");
        guard id3v2_append_text_frame(ID3V2_FRAME_DISC, dsc, out) else { return Status.BufferTooSmall; }
    }

    if meta.bpm > 0 {
        let _ = format_u16_pair(num_buf, meta.bpm, 0);
        guard id3v2_append_text_frame(ID3V2_FRAME_BPM, num_buf[..], out) else { return Status.BufferTooSmall; }
    } else {
        let bpm_s = bag.first_nonempty("TBPM", "TBP", "BPM");
        guard id3v2_append_text_frame(ID3V2_FRAME_BPM, bpm_s, out) else { return Status.BufferTooSmall; }
    }

    let comment = if meta.comment_len > 0 { meta.comment_slice() } else { bag.first_nonempty("COMM", "COM", "COMMENT", "DESCRIPTION") };
    guard id3v2_append_lang_text_frame(ID3V2_FRAME_COMMENT, comment, out) else { return Status.BufferTooSmall; }

    if !opts.strip_privacy {
        let lyrics = bag.first_nonempty("LYRICS", "USLT", "ULT");
        guard id3v2_append_lang_text_frame(ID3V2_FRAME_LYRICS, lyrics, out) else { return Status.BufferTooSmall; }

        for i in bag.count() {
            let k = bag.key_at(i);
            let v = bag.val_at(i);
            if v.len == 0 { continue; }
            if k.len > ID3V2_TXXX_PREFIX.len && ascii_ieq(k[..ID3V2_TXXX_PREFIX.len], ID3V2_TXXX_PREFIX) {
                let desc = k[ID3V2_TXXX_PREFIX.len..];
                if desc.len > ID3V2_REPLAYGAIN_PREFIX.len
                    && ascii_ieq(desc[..ID3V2_REPLAYGAIN_PREFIX.len], ID3V2_REPLAYGAIN_PREFIX)
                    && bag.has_any(desc)
                {
                    continue;
                }
                if !id3v2_has_nul(desc) {
                    guard id3v2_append_txxx_frame(desc, v, out) else { return Status.BufferTooSmall; }
                }
            } else if k.len > ID3V2_REPLAYGAIN_PREFIX.len
                && ascii_ieq(k[..ID3V2_REPLAYGAIN_PREFIX.len], ID3V2_REPLAYGAIN_PREFIX)
            {
                if !id3v2_has_nul(k) {
                    guard id3v2_append_txxx_frame(k, v, out) else { return Status.BufferTooSmall; }
                }
            } else if opts.preserve_unknown
                && k.len == 4
                && k[0] == 'T'
                && id3v2_is_valid_frame_id(k)
                && !id3v2_is_mapped_frame_id(k)
                && !id3v2_seen_key_earlier(bag, i, k)
            {
                guard id3v2_append_bag_key_multi(k, bag, k, out) else { return Status.BufferTooSmall; }
            }
        }
    }

    if cover_bytes.len > 0 && cover_mime != PictureMime.None {
        var mime = mime_str(cover_mime);
        if mime.len == 0 {
            mime = mime_str(sniff_picture_mime(cover_bytes));
        }
        guard id3v2_append_apic_frame(mime, PIC_FRONT_COVER, "", cover_bytes, out) else { return Status.BufferTooSmall; }
    }
    return Status.Ok;
}

fn id3v2_finish_v24_tag<B>(start_len: i64, payload_start: i64, padding: i64, out: B&) -> Status {
    if padding > 0 {
        guard padding <= out.cap - out.len else { return Status.BufferTooSmall; }
        for _ in padding {
            out.push(0);
        }
    }

    let payload_len = out.len - payload_start;
    let enc_size, sz_ok = id3v2_len_to_synchsafe(payload_len);
    guard sz_ok else { return Status.UnsupportedFormat; }
    guard start_len >= 0 && out.len >= ID3V2_HEADER_LEN && start_len <= out.len - ID3V2_HEADER_LEN else {
        return Status.BufferTooSmall;
    }
    out[start_len + 6] = enc_size[0];
    out[start_len + 7] = enc_size[1];
    out[start_len + 8] = enc_size[2];
    out[start_len + 9] = enc_size[3];
    return Status.Ok;
}

fn id3v2_apic_pic_type(payload: const u8[:]) -> u8, bool {
    guard payload.len >= 3 else { return 0, false; }
    for b, i in payload[1..] {
        if b == 0 {
            let pt_idx = i + 2;
            guard pt_idx >= 0 && pt_idx < payload.len else { return 0, false; }
            return payload[pt_idx], true;
        }
    }
    return 0, false;
}

fn id3v2_write_preserved_frame<B>(fid: const u8[:], payload: const u8[:], out: B&) -> Status {
    if payload.len == 0 {
        return Status.Ok;
    }
    if fid == "APIC" {
        let pt, pt_ok = id3v2_apic_pic_type(payload);
        if !pt_ok || pt == PIC_FRONT_COVER {
            return Status.Ok;
        }
    }
    guard id3v2_write_frame_header(fid, payload.len, out) else { return Status.BufferTooSmall; }
    guard payload.len <= out.cap - out.len else { return Status.BufferTooSmall; }
    out.append(payload);
    return Status.Ok;
}

fn id3v2_append_preserved_frames<B>(src_tag: const u8[:], bag: const TagBag&, out: B&) -> Status {
    let hdr, hdr_ok = id3v2_parse_header(src_tag);
    guard hdr_ok && (hdr.major == ID3V2_VERSION_MAJOR_23 || hdr.major == ID3V2_VERSION_MAJOR_24) else {
        return Status.Ok;
    }

    let tag_unsync = (hdr.flags & ID3V2_FLAG_UNSYNC) != 0;
    let payload_i64: i64 = hdr.payload_size;
    let tag_end = min(src_tag.len, ID3V2_HEADER_LEN + payload_i64);
    guard tag_end >= ID3V2_HEADER_LEN && tag_end <= src_tag.len else { return Status.Ok; }
    var pos, ext_ok = id3v2_skip_ext_header(src_tag, hdr, tag_end);
    guard ext_ok else { return Status.Ok; }

    var decomp_buf: u8[..16384] = [];
    var work_buf:   u8[..16384] = [];

    loop {
        guard pos >= ID3V2_HEADER_LEN && pos < tag_end else { break; }
        if src_tag[pos] == 0 {
            break;
        }
        guard tag_end - pos >= ID3V2_FRAME_HEADER_LEN && pos <= src_tag.len - ID3V2_FRAME_HEADER_LEN else { break; }
        let fid = src_tag[pos..pos + 4];
        guard id3v2_is_valid_frame_id(fid) else { break; }
        var fsize: i64 = 0;
        if hdr.major == ID3V2_VERSION_MAJOR_23 {
            let fsz_u32, _ = read_u32be(src_tag, pos + 4);
            fsize = fsz_u32 as i64;
            guard fsize >= 0 && fsize <= tag_end - (pos + ID3V2_FRAME_HEADER_LEN) else { break; }
        } else {
            let sz, ok_sz = id3v2_resolve_v24_frame_size(src_tag, pos, tag_end);
            guard ok_sz else { break; }
            fsize = sz;
        }

        let flag1 = src_tag[pos + 9];
        let fstart = pos + ID3V2_FRAME_HEADER_LEN;
        let fend = fstart + fsize;
        pos = fend;

        if id3v2_is_mapped_frame_id(fid) || fid == "COMM" || fid == "USLT" {
            continue;
        }
        if fid[0] == 'T' && bag.has_any(fid) {
            continue;
        }
        guard fstart >= ID3V2_HEADER_LEN && fstart < fend && fend <= tag_end else { continue; }
        let raw = src_tag[fstart..fend];
        let off_s, off_e, frame_unsync, use_decomp, frame_ok = id3v2_prepare_frame(
            raw,
            hdr.major,
            flag1,
            tag_unsync,
            decomp_buf,
        );
        if !frame_ok {
            continue;
        }

        if use_decomp {
            let wst = id3v2_write_preserved_frame(fid, decomp_buf[..], out);
            guard wst.ok() else { return wst; }
        } else if off_s >= 0 && off_s < off_e && off_e <= raw.len {
            if frame_unsync == Id3UnsyncMode.Unsync {
                guard id3v2_deunsync_slice(raw[off_s..off_e], work_buf) else { continue; }
                let wst = id3v2_write_preserved_frame(fid, work_buf[..], out);
                guard wst.ok() else { return wst; }
            } else {
                let wst = id3v2_write_preserved_frame(fid, raw[off_s..off_e], out);
                guard wst.ok() else { return wst; }
            }
        }
    }
    return Status.Ok;
}

// Writes a complete ID3v2.4.0 tag header and metadata frames from `meta` / `bag` into `out`,
// backpatching the 28-bit synchsafe header size and appending optional `opts.id3_padding` zeros.
// Emits `TXXX` frames (for `TXXX:<desc>` / `REPLAYGAIN_*`), `USLT` (for `LYRICS`/`USLT`),
// multi-value NUL-separated text frames, and `TENC` only when non-empty.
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
    out.append("ID3");
    out.push(ID3V2_VERSION_MAJOR_24);
    out.push(ID3V2_VERSION_REV_0);
    out.push(ID3V2_FLAG_NONE);
    out.push(0);
    out.push(0);
    out.push(0);
    out.push(0);

    let payload_start = out.len;
    let core_st = id3v2_write_core_frames(bag, meta, encoder, cover_mime, cover_bytes, opts, out);
    guard core_st.ok() else { return core_st; }

    let fin_st = id3v2_finish_v24_tag(start_len, payload_start, opts.id3_padding, out);
    guard fin_st.ok() else { return fin_st; }

    committed = true;
    return Status.Ok;
}

// Rewrites an ID3v2.4.0 tag from `meta` / `bag` into `out`, preserving non-mapped raw frames
// (`PRIV`, `POPM`, `RVA2`, `WXXX`, `CHAP`, `CTOC`, `SYLT`, etc.) and secondary `APIC` frames
// (`pic_type != PIC_FRONT_COVER`) from `src_tag` when `opts.preserve_unknown && !opts.strip_privacy`.
// Converts v2.3 frame headers to v2.4 synchsafe sizes and strips v2.3/v2.4 padding/compression.
//
// Example:
//   let st = id3v2_rewrite_v24(src_tag, bag, meta, "", PictureMime.Jpeg, jpg, opts, out);
fn id3v2_rewrite_v24<B>(
    src_tag:     const u8[:],
    bag:         const TagBag&,
    meta:        const TagMeta&,
    encoder:     const u8[:],
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    if !opts.preserve_unknown || opts.strip_privacy {
        return id3v2_write_v24(bag, meta, encoder, cover_mime, cover_bytes, opts, out);
    }

    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    guard ID3V2_HEADER_LEN <= out.cap - out.len else { return Status.BufferTooSmall; }
    out.append("ID3");
    out.push(ID3V2_VERSION_MAJOR_24);
    out.push(ID3V2_VERSION_REV_0);
    out.push(ID3V2_FLAG_NONE);
    out.push(0);
    out.push(0);
    out.push(0);
    out.push(0);

    let payload_start = out.len;
    let core_st = id3v2_write_core_frames(bag, meta, encoder, cover_mime, cover_bytes, opts, out);
    guard core_st.ok() else { return core_st; }

    let pres_st = id3v2_append_preserved_frames(src_tag, bag, out);
    guard pres_st.ok() else { return pres_st; }

    let fin_st = id3v2_finish_v24_tag(start_len, payload_start, opts.id3_padding, out);
    guard fin_st.ok() else { return fin_st; }

    committed = true;
    return Status.Ok;
}
