// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose zero-allocation FLAC metadata parser, Vorbis Comment codec,
// PICTURE block parser/builder, and in-place metadata rewriter.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;

const FLAC_MAGIC:              const u8[:] = "fLaC";
const FLAC_BLK_STREAMINFO:     u8          = 0;
const FLAC_BLK_PADDING:        u8          = 1;
const FLAC_BLK_APPLICATION:    u8          = 2;
const FLAC_BLK_SEEKTABLE:      u8          = 3;
const FLAC_BLK_VORBIS_COMMENT: u8          = 4;
const FLAC_BLK_CUESHEET:       u8          = 5;
const FLAC_BLK_PICTURE:        u8          = 6;
const FLAC_BLK_INVALID:        u8          = 127;

const FLAC_BLK_HEADER_LEN:   i64         = 4;
const FLAC_STREAMINFO_LEN:   i64         = 34;
const FLAC_META_START:       i64         = 42;
const FLAC_LAST_BLOCK_FLAG:  u8          = 0x80;
const FLAC_TYPE_MASK:        u8          = 0x7F;
const FLAC_MAX_BLK_LEN:      i64         = 0xFFFFFF;
const FLAC_PIC_HEADER_FIXED: i64         = 32;
const FLAC_DEFAULT_VENDOR:   const u8[:] = "goose-etch";
const FLAC_PIC_KEY:          const u8[:] = "METADATA_BLOCK_PICTURE";

struct FlacVorbisState {
    artist_primary: bool = false,
    year_primary:   bool = false,
    cover_is_front: bool = false,
}

// Sniffs JPEG, PNG, WebP, GIF, or BMP magic bytes from image payload `data`.
fn flac_sniff_picture_mime(data: const u8[:]) -> PictureMime {
    if data.len >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
        return PictureMime.Jpeg;
    }
    if data.len >= 8
        && data[0] == 0x89
        && data[1] == 'P'
        && data[2] == 'N'
        && data[3] == 'G'
        && data[4] == 0x0D
        && data[5] == 0x0A
        && data[6] == 0x1A
        && data[7] == 0x0A
    {
        return PictureMime.Png;
    }
    if data.len >= 12
        && data[0] == 'R'
        && data[1] == 'I'
        && data[2] == 'F'
        && data[3] == 'F'
        && data[8] == 'W'
        && data[9] == 'E'
        && data[10] == 'B'
        && data[11] == 'P'
    {
        return PictureMime.Webp;
    }
    if data.len >= 6
        && data[0] == 'G'
        && data[1] == 'I'
        && data[2] == 'F'
        && data[3] == '8'
        && (data[4] == '7' || data[4] == '9')
        && data[5] == 'a'
    {
        return PictureMime.Gif;
    }
    if data.len >= 2 && data[0] == 'B' && data[1] == 'M' {
        return PictureMime.Bmp;
    }
    return PictureMime.Other;
}

fn flac_resolve_picture_mime(mime_raw: const u8[:], img_bytes: const u8[:]) -> PictureMime {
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
    let sniffed = flac_sniff_picture_mime(img_bytes);
    if sniffed != PictureMime.Other {
        return sniffed;
    }
    return PictureMime.Other;
}

// Parses a 34-byte FLAC STREAMINFO payload into `meta` (sample rate, channels, bit depth, duration).
//
// Example:
//   // si[10..14] = [0x0B, 0xB8, 0x03, 0x70] -> sample_rate_hz=48000, channels=2, bit_depth=24
fn flac_parse_streaminfo(si: const u8[:], meta: TagMeta&) -> bool {
    guard si.len >= FLAC_STREAMINFO_LEN else { return false; }
    let sr0: u32 = si[10];
    let sr1: u32 = si[11];
    let sr2: u32 = si[12];
    let sr = (sr0 << 12) | (sr1 << 4) | (sr2 >> 4);
    let ch_b = si[12];
    let bps_b = si[13];
    let ch:  u8 = ((ch_b >> 1) & 0x07) + 1;
    let bps: u8 = (((ch_b & 0x01) << 4) | (bps_b >> 4)) + 1;
    guard sr > 0 && ch > 0 else { return false; }

    let top4: u64 = si[13] & 0x0F;
    let lo32, _ = read_u32be(si, 14);
    let total_samples: u64 = (top4 << 32) | lo32;

    meta.sample_rate_hz = sr;
    meta.channels = ch;
    meta.bit_depth = bps;
    if total_samples > 0 {
        meta.duration_ms = (total_samples * 1000) / sr;
    }
    meta.found = true;
    return true;
}

fn flac_parse_u16_dec(s: const u8[:], pos: i64&) -> u16, bool {
    var i = pos;
    while i < s.len && (s[i] == ' ' || s[i] == '\t') {
        i += 1;
    }
    var val: u32 = 0;
    var saw = false;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        saw = true;
        val = val * 10 + (s[i] - '0');
        if val > 65535 {
            val = 65535;
        }
        i += 1;
    }
    pos = i;
    guard saw else { return 0, false; }
    return val as! u16, true;
}

fn flac_parse_u16_pair(s: const u8[:]) -> u16, u16, bool {
    var pos: i64 = 0;
    let first, ok1 = flac_parse_u16_dec(s, pos);
    guard ok1 else { return 0, 0, false; }
    while pos < s.len && (s[pos] == ' ' || s[pos] == '\t') {
        pos += 1;
    }
    var second: u16 = 0;
    if pos < s.len && s[pos] == '/' {
        pos += 1;
        let s2, ok2 = flac_parse_u16_dec(s, pos);
        if ok2 {
            second = s2;
        }
    }
    return first, second, true;
}

fn flac_normalize_text_slice(raw: const u8[:], scratch: u8[..1024]&) -> const u8[:] {
    scratch.clear();
    let trimmed = trim_before_nul(raw);
    if trimmed.len == 0 {
        return "";
    }
    if trimmed.len <= 340 {
        if cp1251_normalize_text(trimmed, scratch) {
            return scratch[..];
        }
        return "";
    }
    if is_valid_utf8(trimmed) && !cp1251_looks_like_mojibake(trimmed) {
        return trimmed;
    }
    if cp1251_normalize_text(trimmed[..340], scratch) {
        return scratch[..];
    }
    return "";
}

fn flac_apply_vorbis_kv(
    key:   const u8[:],
    raw:   const u8[:],
    bag:   TagBag&,
    meta:  TagMeta&,
    state: FlacVorbisState&,
) {
    var scratch: u8[..1024] = [];
    let val = flac_normalize_text_slice(raw, scratch);
    let existing, has_key = bag.get_text(key);
    if !has_key || (existing.len == 0 && val.len > 0) {
        let _ = bag.set_text(key, val);
    }
    if val.len == 0 {
        return;
    }
    if ascii_ieq(key, "TITLE") {
        if meta.title_len == 0 {
            meta.set_title(val);
            meta.found = true;
        }
    } else if ascii_ieq(key, "ARTIST") {
        if !state.artist_primary {
            meta.set_artist(val);
            state.artist_primary = true;
            meta.found = true;
        }
    } else if ascii_ieq(key, "ALBUMARTIST") || ascii_ieq(key, "ALBUM ARTIST") {
        if meta.album_artist_len == 0 {
            meta.set_album_artist(val);
            meta.found = true;
        }
        if !state.artist_primary && meta.artist_len == 0 {
            meta.set_artist(val);
            meta.found = true;
        }
    } else if ascii_ieq(key, "ALBUM") {
        if meta.album_len == 0 {
            meta.set_album(val);
            meta.found = true;
        }
    } else if ascii_ieq(key, "DATE") {
        if !state.year_primary {
            meta.set_year(val);
            state.year_primary = true;
            meta.found = true;
        }
    } else if ascii_ieq(key, "YEAR") {
        if !state.year_primary && meta.year_len == 0 {
            meta.set_year(val);
            meta.found = true;
        }
    } else if ascii_ieq(key, "GENRE") {
        if meta.genre_len == 0 {
            meta.set_genre(val);
            meta.found = true;
        }
    } else if ascii_ieq(key, "COMMENT") || ascii_ieq(key, "DESCRIPTION") {
        if meta.comment_len == 0 {
            meta.set_comment(val);
            meta.found = true;
        }
    } else if ascii_ieq(key, "ENCODER") {
        if meta.encoder_len == 0 {
            meta.set_encoder(val);
            meta.found = true;
        }
    } else if ascii_ieq(key, "STATION") {
        if meta.station_len == 0 {
            meta.set_station(val);
            meta.found = true;
        }
    } else if ascii_ieq(key, "TRACKNUMBER") {
        let num, total, ok = flac_parse_u16_pair(val);
        if ok && num > 0 && meta.track_num == 0 {
            meta.track_num = num;
            meta.found = true;
        }
        if ok && total > 0 && meta.track_total == 0 {
            meta.track_total = total;
            meta.found = true;
        }
    } else if ascii_ieq(key, "TRACKTOTAL") || ascii_ieq(key, "TOTALTRACKS") {
        let total, _, ok = flac_parse_u16_pair(val);
        if ok && total > 0 && meta.track_total == 0 {
            meta.track_total = total;
            meta.found = true;
        }
    } else if ascii_ieq(key, "DISCNUMBER") {
        let num, total, ok = flac_parse_u16_pair(val);
        if ok && num > 0 && meta.disc_num == 0 {
            meta.disc_num = num;
            meta.found = true;
        }
        if ok && total > 0 && meta.disc_total == 0 {
            meta.disc_total = total;
            meta.found = true;
        }
    } else if ascii_ieq(key, "DISCTOTAL") || ascii_ieq(key, "TOTALDISCS") {
        let total, _, ok = flac_parse_u16_pair(val);
        if ok && total > 0 && meta.disc_total == 0 {
            meta.disc_total = total;
            meta.found = true;
        }
    } else if ascii_ieq(key, "BPM") {
        let bpm, _, ok = flac_parse_u16_pair(val);
        if ok && bpm > 0 && meta.bpm == 0 {
            meta.bpm = bpm;
            meta.found = true;
        }
    }
}

enum FlacPicPhase {
    ReadPicType,
    ReadMimeLen,
    ReadMime,
    ReadDescLen,
    SkipDesc,
    ReadWidth,
    ReadHeight,
    SkipColorInfo,
    ReadDataLen,
    CopyImage,
    SkipImage,
    Done,
    Failed,
}

// Streaming RFC 9639 FLAC PICTURE block parser writing preferred cover art into `cover_out`.
struct FlacPicStreamParser {
    phase:         FlacPicPhase = FlacPicPhase.ReadPicType,
    u32_acc:       u32          = 0,
    u32_bytes:     u8           = 0,
    rem:           i64          = 0,
    bytes_seen:    i64          = 0,
    pic_type:      u32          = 0,
    width:         u32          = 0,
    height:        u32          = 0,
    mime_buf:      u8[..64]     = [],
    img_off:       i64          = 0,
    data_len:      i64          = 0,
    base_off:      i64          = 0,
    writing_cover: bool         = false,
    cover_started: bool         = false,
    rejected_url:  bool         = false,
    overflowed:    bool         = false,
}

inline fn reset(p: FlacPicStreamParser&) {
    p = FlacPicStreamParser { .. };
}

fn feed_u32(p: FlacPicStreamParser&, b: u8) -> u32, bool {
    p.u32_acc = (p.u32_acc << 8) | b;
    p.u32_bytes += 1;
    if p.u32_bytes == 4 {
        let v = p.u32_acc;
        p.u32_acc = 0;
        p.u32_bytes = 0;
        return v, true;
    }
    return 0, false;
}

fn flac_clear_cover<B>(meta: TagMeta&, cover_out: B&, state: FlacVorbisState&) {
    cover_out.resize(0);
    meta.has_picture = false;
    meta.picture_mime = PictureMime.None;
    state.cover_is_front = false;
}

fn feed<B>(
    p:         FlacPicStreamParser&,
    chunk:     const u8[:],
    meta:      TagMeta&,
    cover_out: B&,
    state:     FlacVorbisState&,
) -> bool {
    var i: i64 = 0;
    while i < chunk.len {
        match p.phase {
            ReadPicType => {
                let v, ready = p.feed_u32(chunk[i]);
                i += 1;
                p.bytes_seen += 1;
                if ready {
                    p.pic_type = v;
                    p.phase = FlacPicPhase.ReadMimeLen;
                }
            },
            ReadMimeLen => {
                let v, ready = p.feed_u32(chunk[i]);
                i += 1;
                p.bytes_seen += 1;
                if ready {
                    p.rem = v;
                    p.mime_buf.clear();
                    p.phase = if p.rem > 0 { FlacPicPhase.ReadMime } else { FlacPicPhase.ReadDescLen };
                }
            },
            ReadMime => {
                let take = min(p.rem, chunk.len - i);
                for j in take {
                    if p.mime_buf.len < p.mime_buf.cap {
                        p.mime_buf.push(chunk[i + j]);
                    }
                }
                i += take;
                p.bytes_seen += take;
                p.rem -= take;
                if p.rem == 0 {
                    p.phase = FlacPicPhase.ReadDescLen;
                }
            },
            ReadDescLen => {
                let v, ready = p.feed_u32(chunk[i]);
                i += 1;
                p.bytes_seen += 1;
                if ready {
                    p.rem = v;
                    p.phase = if p.rem > 0 { FlacPicPhase.SkipDesc } else { FlacPicPhase.ReadWidth };
                }
            },
            SkipDesc => {
                let take = min(p.rem, chunk.len - i);
                i += take;
                p.bytes_seen += take;
                p.rem -= take;
                if p.rem == 0 {
                    p.phase = FlacPicPhase.ReadWidth;
                }
            },
            ReadWidth => {
                let v, ready = p.feed_u32(chunk[i]);
                i += 1;
                p.bytes_seen += 1;
                if ready {
                    p.width = v;
                    p.phase = FlacPicPhase.ReadHeight;
                }
            },
            ReadHeight => {
                let v, ready = p.feed_u32(chunk[i]);
                i += 1;
                p.bytes_seen += 1;
                if ready {
                    p.height = v;
                    p.rem = 8;
                    p.phase = FlacPicPhase.SkipColorInfo;
                }
            },
            SkipColorInfo => {
                let take = min(p.rem, chunk.len - i);
                i += take;
                p.bytes_seen += take;
                p.rem -= take;
                if p.rem == 0 {
                    p.phase = FlacPicPhase.ReadDataLen;
                }
            },
            ReadDataLen => {
                let v, ready = p.feed_u32(chunk[i]);
                i += 1;
                p.bytes_seen += 1;
                if ready {
                    p.data_len = v;
                    p.img_off = p.base_off + p.bytes_seen;
                    let is_url = ascii_ieq(p.mime_buf[..], "-->");
                    let want = !state.cover_is_front
                        && (!meta.has_picture || p.pic_type == PIC_FRONT_COVER);
                    p.rem = p.data_len;
                    if is_url {
                        p.rejected_url = true;
                        p.phase = if p.data_len > 0 { FlacPicPhase.SkipImage } else { FlacPicPhase.Done };
                    } else if p.data_len == 0 {
                        p.phase = FlacPicPhase.Done;
                    } else if want && p.data_len > cover_out.cap {
                        p.overflowed = true;
                        flac_clear_cover(meta, cover_out, state);
                        p.phase = FlacPicPhase.SkipImage;
                    } else if want {
                        p.writing_cover = true;
                        p.cover_started = true;
                        cover_out.resize(0);
                        p.phase = FlacPicPhase.CopyImage;
                    } else {
                        p.writing_cover = false;
                        p.phase = FlacPicPhase.SkipImage;
                    }
                }
            },
            CopyImage => {
                let take = min(p.rem, chunk.len - i);
                guard cover_out.cap - cover_out.len >= take else {
                    p.phase = FlacPicPhase.Failed;
                    flac_clear_cover(meta, cover_out, state);
                    return false;
                }
                cover_out.append(chunk[i..i + take]);
                i += take;
                p.bytes_seen += take;
                p.rem -= take;
                if p.rem == 0 {
                    p.phase = FlacPicPhase.Done;
                }
            },
            SkipImage => {
                let take = min(p.rem, chunk.len - i);
                i += take;
                p.bytes_seen += take;
                p.rem -= take;
                if p.rem == 0 {
                    p.phase = FlacPicPhase.Done;
                }
            },
            Done => {
                return true;
            },
            Failed => {
                return false;
            },
        }
    }
    return true;
}

fn finish<B>(
    p:         FlacPicStreamParser&,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     FlacVorbisState&,
) -> Status {
    if p.phase != FlacPicPhase.Done {
        if p.cover_started {
            flac_clear_cover(meta, cover_out, state);
        }
        return Status.CorruptedData;
    }
    if p.rejected_url {
        return Status.UnsupportedFormat;
    }
    if p.data_len == 0 {
        return Status.UnsupportedFormat;
    }

    let img_slice: const u8[:] = if p.cover_started { cover_out[..] } else { "" };
    let resolved_mime = flac_resolve_picture_mime(p.mime_buf[..], img_slice);
    let ptype_u8: u8 = if p.pic_type <= 255 { p.pic_type as! u8 } else { PIC_OTHER };
    let _ = bag.set_picture(PicMeta {
        mime:     resolved_mime,
        pic_type: ptype_u8,
        width:    p.width,
        height:   p.height,
        data_off: p.img_off,
        data_len: p.data_len,
    });

    if p.overflowed {
        return Status.BufferTooSmall;
    }
    if p.cover_started {
        guard cover_out.len == p.data_len else {
            flac_clear_cover(meta, cover_out, state);
            return Status.CorruptedData;
        }
        meta.picture_mime = resolved_mime;
        meta.has_picture = true;
        meta.found = true;
        if p.pic_type == PIC_FRONT_COVER {
            state.cover_is_front = true;
        }
    }
    return Status.Ok;
}

fn flac_bag_has_front_pic(bag: const TagBag&) -> bool {
    for i in bag.pic_count() {
        let p, ok = bag.pic_at(i);
        if ok && p.pic_type == PIC_FRONT_COVER {
            return true;
        }
    }
    return false;
}

fn flac_init_vorbis_state(bag: const TagBag&, meta: const TagMeta&) -> FlacVorbisState {
    let _, has_art = bag.get_text("ARTIST");
    let _, has_date = bag.get_text("DATE");
    return FlacVorbisState {
        artist_primary: has_art,
        year_primary:   has_date,
        cover_is_front: meta.has_picture && flac_bag_has_front_pic(bag),
    };
}

fn flac_parse_picture_with_state<B>(
    blk:       const u8[:],
    base_off:  i64,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     FlacVorbisState&,
) -> Status {
    var p = FlacPicStreamParser { base_off: base_off, .. };
    guard p.feed(blk, meta, cover_out, state) else {
        return Status.CorruptedData;
    }
    return p.finish(bag, meta, cover_out, state);
}

// Parses a binary FLAC PICTURE block payload into `bag`, `meta`, and `cover_out`.
// Rejects `"-->"` URL pictures (`UnsupportedFormat`), prefers `PIC_FRONT_COVER` (3),
// and preserves text/audio fields on `cover_out` capacity overflow (`BufferTooSmall`).
//
// Example:
//   let st = flac_parse_picture(pic_blk, bag, meta, cover_out);
fn flac_parse_picture<B>(
    blk:       const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> Status {
    var state = flac_init_vorbis_state(bag, meta);
    return flac_parse_picture_with_state(blk, 0, bag, meta, cover_out, state);
}

fn flac_b64_feed_picture<B>(
    b64:       B64Decoder&,
    chunk:     const u8[:],
    pic:       FlacPicStreamParser&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     FlacVorbisState&,
) -> bool {
    var pos: i64       = 0;
    var dec: u8[..256] = [];
    while pos < chunk.len {
        let take = min(128, chunk.len - pos);
        dec.clear();
        guard b64.feed(chunk[pos..pos + take], dec) else { return false; }
        if dec.len > 0 {
            guard pic.feed(dec[..], meta, cover_out, state) else { return false; }
        }
        pos += take;
    }
    return true;
}

fn flac_b64_finish_picture<B>(
    b64:       B64Decoder&,
    pic:       FlacPicStreamParser&,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     FlacVorbisState&,
) -> Status {
    var dec: u8[..16] = [];
    guard b64.finish(dec) else {
        if pic.cover_started {
            flac_clear_cover(meta, cover_out, state);
        }
        return Status.CorruptedData;
    }
    if dec.len > 0 {
        guard pic.feed(dec[..], meta, cover_out, state) else {
            return Status.CorruptedData;
        }
    }
    return pic.finish(bag, meta, cover_out, state);
}

fn flac_find_eq(buf: const u8[:], start: i64, end: i64) -> i64 {
    guard start >= 0 && end >= start && end <= buf.len else { return -1; }
    for i in start..end {
        if buf[i] == '=' {
            return i;
        }
    }
    return -1;
}

fn flac_parse_vorbis_comment_with_state<B>(
    src:       const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     FlacVorbisState&,
) -> Status {
    var pos: i64 = 0;
    let vlen_u32, ok_vl = read_u32le(src, pos);
    guard ok_vl else { return Status.CorruptedData; }
    pos += 4;
    let vlen: i64 = vlen_u32;
    guard vlen <= src.len - pos else { return Status.CorruptedData; }
    pos += vlen;

    let cnt_u32, ok_cnt = read_u32le(src, pos);
    guard ok_cnt else { return Status.CorruptedData; }
    pos += 4;
    let cnt: i64 = cnt_u32;
    guard cnt <= (src.len - pos) / 4 else { return Status.CorruptedData; }

    for _ in cnt {
        let elen_u32, ok_el = read_u32le(src, pos);
        guard ok_el else { break; }
        let estart = pos + 4;
        let elen: i64 = elen_u32;
        guard elen <= src.len - estart else { break; }
        let eend = estart + elen;
        pos = eend;

        let eq = flac_find_eq(src, estart, eend);
        if eq <= estart {
            continue;
        }
        let key = src[estart..eq];
        let val = src[eq + 1..eend];
        if ascii_ieq(key, FLAC_PIC_KEY) {
            var b64 = B64Decoder { .. };
            var pic = FlacPicStreamParser { .. };
            if flac_b64_feed_picture(b64, val, pic, meta, cover_out, state) {
                let _ = flac_b64_finish_picture(b64, pic, bag, meta, cover_out, state);
            } else if pic.cover_started {
                flac_clear_cover(meta, cover_out, state);
            }
        } else {
            flac_apply_vorbis_kv(key, val, bag, meta, state);
        }
    }
    return Status.Ok;
}

// Parses a raw Vorbis Comment payload (`[vendor][comments...]`, shared by FLAC and Ogg)
// into `bag`, `meta`, and `cover_out` (decoding Base64 `METADATA_BLOCK_PICTURE` streamingly).
//
// Example:
//   let st = flac_parse_vorbis_comment(vc_payload, bag, meta, cover_out);
fn flac_parse_vorbis_comment<B>(
    src:       const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> Status {
    var state = flac_init_vorbis_state(bag, meta);
    return flac_parse_vorbis_comment_with_state(src, bag, meta, cover_out, state);
}

fn flac_pick_cover_mime_str(cover_mime: PictureMime, cover_bytes: const u8[:]) -> const u8[:] {
    let s = cover_mime.mime_str();
    if s.len > 0 {
        return s;
    }
    let sniffed = flac_sniff_picture_mime(cover_bytes).mime_str();
    if sniffed.len > 0 {
        return sniffed;
    }
    return "application/octet-stream";
}

// Encodes a binary FLAC PICTURE block payload (without the 4-byte metadata block header) into `out`.
// Rolls back `out` via `defer` on `out.cap` overflow.
//
// Example:
//   let st = flac_build_picture(PIC_FRONT_COVER, PictureMime.Png, png_bytes, out);
fn flac_build_picture<B>(
    pic_type:    u8,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    out:         B&,
) -> Status {
    guard cover_bytes.len > 0 else { return Status.InvalidFormat; }
    let mime_s = flac_pick_cover_mime_str(cover_mime, cover_bytes);
    let total = FLAC_PIC_HEADER_FIXED + mime_s.len + cover_bytes.len;
    guard total <= FLAC_MAX_BLK_LEN else { return Status.UnsupportedFormat; }
    guard out.cap - out.len >= total else { return Status.BufferTooSmall; }

    let saved = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved);
    }

    guard write_u32be(out, pic_type) else { return Status.BufferTooSmall; }
    guard write_u32be(out, mime_s.len as! u32) else { return Status.BufferTooSmall; }
    out.append(mime_s);
    guard write_u32be(out, 0) else { return Status.BufferTooSmall; } // empty UTF-8 description
    guard write_u32be(out, 0) && write_u32be(out, 0) else { return Status.BufferTooSmall; }
    guard write_u32be(out, 0) && write_u32be(out, 0) else { return Status.BufferTooSmall; }
    guard write_u32be(out, cover_bytes.len as! u32) else { return Status.BufferTooSmall; }
    out.append(cover_bytes);
    committed = true;
    return Status.Ok;
}

struct B64StreamEncoder {
    rem:   u8[3] = [0; 3],
    rem_n: u8    = 0,
}

fn feed<B>(enc: B64StreamEncoder&, src: const u8[:], out: B&) -> bool {
    var pos: i64 = 0;
    if enc.rem_n > 0 {
        while enc.rem_n < 3 && pos < src.len {
            enc.rem[enc.rem_n] = src[pos];
            enc.rem_n += 1;
            pos += 1;
        }
        if enc.rem_n == 3 {
            guard b64_encode(enc.rem[..], out) else { return false; }
            enc.rem_n = 0;
        }
    }
    let avail = src.len - pos;
    let aligned = (avail / 3) * 3;
    if aligned > 0 {
        guard b64_encode(src[pos..pos + aligned], out) else { return false; }
        pos += aligned;
    }
    while pos < src.len {
        enc.rem[enc.rem_n] = src[pos];
        enc.rem_n += 1;
        pos += 1;
    }
    return true;
}

fn finish<B>(enc: B64StreamEncoder&, out: B&) -> bool {
    if enc.rem_n == 0 {
        return true;
    }
    let n: i64 = enc.rem_n;
    enc.rem_n = 0;
    return b64_encode(enc.rem[..n], out);
}

fn flac_bag_has_any(
    bag: const TagBag&,
    a:   const u8[:],
    b:   const u8[:] = "",
    c:   const u8[:] = "",
    d:   const u8[:] = "",
    e:   const u8[:] = "",
) -> bool {
    let _, ha = bag.get_text(a);
    if ha { return true; }
    if b.len > 0 {
        let _, hb = bag.get_text(b);
        if hb { return true; }
    }
    if c.len > 0 {
        let _, hc = bag.get_text(c);
        if hc { return true; }
    }
    if d.len > 0 {
        let _, hd = bag.get_text(d);
        if hd { return true; }
    }
    if e.len > 0 {
        let _, he = bag.get_text(e);
        if he { return true; }
    }
    return false;
}

fn flac_emit_kv<B>(key: const u8[:], val: const u8[:], count: u32&, out: B&) -> bool {
    let entry_len = key.len + 1 + val.len;
    guard entry_len <= 0x7FFFFFFF else { return false; }
    guard out.cap - out.len >= 4 + entry_len else { return false; }
    guard write_u32le(out, entry_len as! u32) else { return false; }
    out.append(key);
    out.push('=');
    out.append(val);
    count += 1;
    return true;
}

fn flac_emit_u16_kv<B>(key: const u8[:], val: u16, count: u32&, out: B&) -> bool {
    var num_buf: u8[..16] = [];
    if val == 0 {
        num_buf.push('0');
    } else {
        var tmp: u8[..8] = [];
        var n:   u16     = val;
        while n > 0 {
            tmp.push(('0' + (n % 10)) as! u8);
            n /= 10;
        }
        var j = tmp.len - 1;
        while j >= 0 {
            num_buf.push(tmp[j]);
            j -= 1;
        }
    }
    return flac_emit_kv(key, num_buf[..], count, out);
}

fn flac_emit_b64_picture<B>(
    pic_type:    u8,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    count:       u32&,
    out:         B&,
) -> Status {
    let mime_s = flac_pick_cover_mime_str(cover_mime, cover_bytes);
    let bin_len = FLAC_PIC_HEADER_FIXED + mime_s.len + cover_bytes.len;
    guard bin_len <= FLAC_MAX_BLK_LEN else { return Status.UnsupportedFormat; }
    let b64_len = ((bin_len + 2) / 3) * 4;
    let entry_len = FLAC_PIC_KEY.len + 1 + b64_len;
    guard out.cap - out.len >= 4 + entry_len else { return Status.BufferTooSmall; }

    var hdr: u8[..96] = [];
    guard write_u32be(hdr, pic_type) else { return Status.UnsupportedFormat; }
    guard write_u32be(hdr, mime_s.len as! u32) else { return Status.UnsupportedFormat; }
    guard hdr.cap - hdr.len >= mime_s.len + 24 else { return Status.UnsupportedFormat; }
    hdr.append(mime_s);
    let _ = write_u32be(hdr, 0); // empty description
    let _ = write_u32be(hdr, 0);
    let _ = write_u32be(hdr, 0);
    let _ = write_u32be(hdr, 0);
    let _ = write_u32be(hdr, 0);
    let _ = write_u32be(hdr, cover_bytes.len as! u32);

    guard write_u32le(out, entry_len as! u32) else { return Status.BufferTooSmall; }
    out.append(FLAC_PIC_KEY);
    out.push('=');

    var enc = B64StreamEncoder { .. };
    guard enc.feed(hdr[..], out) && enc.feed(cover_bytes, out) && enc.finish(out) else {
        return Status.BufferTooSmall;
    }
    count += 1;
    return Status.Ok;
}

fn flac_slice_has_slash(s: const u8[:]) -> bool {
    for b in s {
        if b == '/' {
            return true;
        }
    }
    return false;
}

fn flac_key_valid(k: const u8[:]) -> bool {
    guard k.len > 0 else { return false; }
    for b in k {
        if b == '=' || b < 0x20 || b > 0x7D {
            return false;
        }
    }
    return true;
}

// Encodes a complete Vorbis Comment payload (`[vendor][comments...]`, shared by FLAC and Ogg)
// from `bag`, fallback fields of `meta`, and optional Base64 `METADATA_BLOCK_PICTURE`.
// Pass empty `cover_bytes` when emitting native FLAC (which stores cover art in `PICTURE` blocks).
//
// Example:
//   let st = flac_build_vorbis_comment(bag, meta, PictureMime.None, "", out);
fn flac_build_vorbis_comment<B>(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    out:         B&,
    vendor:      const u8[:] = FLAC_DEFAULT_VENDOR,
) -> Status {
    let saved = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved);
    }

    guard out.cap - out.len >= 8 + vendor.len else { return Status.BufferTooSmall; }
    guard write_u32le(out, vendor.len as! u32) else { return Status.BufferTooSmall; }
    out.append(vendor);

    let count_off = out.len;
    guard write_u32le(out, 0) else { return Status.BufferTooSmall; }
    var count: u32 = 0;

    for i in bag.count() {
        let k = bag.key_at(i);
        let v = bag.val_at(i);
        if cover_bytes.len > 0 && ascii_ieq(k, FLAC_PIC_KEY) {
            continue;
        }
        if !flac_key_valid(k) {
            continue;
        }
        guard flac_emit_kv(k, v, count, out) else { return Status.BufferTooSmall; }
    }

    if meta.title_len > 0 && !flac_bag_has_any(bag, "TITLE", "TIT2", "TT2", "INAM", "\xa9nam") {
        guard flac_emit_kv("TITLE", meta.title_slice(), count, out) else { return Status.BufferTooSmall; }
    }
    if meta.artist_len > 0 && !flac_bag_has_any(bag, "ARTIST", "TPE1", "TP1", "IART", "\xa9ART") {
        guard flac_emit_kv("ARTIST", meta.artist_slice(), count, out) else { return Status.BufferTooSmall; }
    }
    if meta.album_len > 0 && !flac_bag_has_any(bag, "ALBUM", "TALB", "TAL", "IPRD", "\xa9alb") {
        guard flac_emit_kv("ALBUM", meta.album_slice(), count, out) else { return Status.BufferTooSmall; }
    }
    if meta.album_artist_len > 0
        && !flac_bag_has_any(bag, "ALBUMARTIST", "ALBUM ARTIST", "TPE2", "TP2", "aART")
    {
        guard flac_emit_kv("ALBUMARTIST", meta.album_artist_slice(), count, out) else {
            return Status.BufferTooSmall;
        }
    }
    if meta.genre_len > 0 && !flac_bag_has_any(bag, "GENRE", "TCON", "TCO", "IGNR", "\xa9gen") {
        guard flac_emit_kv("GENRE", meta.genre_slice(), count, out) else { return Status.BufferTooSmall; }
    }
    if meta.year_len > 0 && !flac_bag_has_any(bag, "DATE", "YEAR", "TDRC", "TYER", "TYE") {
        guard flac_emit_kv("DATE", meta.year_slice(), count, out) else { return Status.BufferTooSmall; }
    }
    if meta.comment_len > 0
        && !flac_bag_has_any(bag, "COMMENT", "DESCRIPTION", "COMM", "ICMT", "\xa9cmt")
    {
        guard flac_emit_kv("COMMENT", meta.comment_slice(), count, out) else { return Status.BufferTooSmall; }
    }
    if meta.encoder_len > 0 && !flac_bag_has_any(bag, "ENCODER", "TENC", "TEN", "ISFT", "\xa9too") {
        guard flac_emit_kv("ENCODER", meta.encoder_slice(), count, out) else { return Status.BufferTooSmall; }
    }
    if meta.station_len > 0 && !flac_bag_has_any(bag, "STATION", "TRSN") {
        guard flac_emit_kv("STATION", meta.station_slice(), count, out) else { return Status.BufferTooSmall; }
    }

    let trk_v, has_trk = bag.get_text("TRACKNUMBER");
    if meta.track_num > 0 && !has_trk && !flac_bag_has_any(bag, "TRCK", "TRK", "ITRK", "trkn") {
        guard flac_emit_u16_kv("TRACKNUMBER", meta.track_num, count, out) else {
            return Status.BufferTooSmall;
        }
    }
    if meta.track_total > 0
        && !flac_bag_has_any(bag, "TRACKTOTAL", "TOTALTRACKS")
        && (!has_trk || !flac_slice_has_slash(trk_v))
    {
        guard flac_emit_u16_kv("TRACKTOTAL", meta.track_total, count, out) else {
            return Status.BufferTooSmall;
        }
    }

    let dsc_v, has_dsc = bag.get_text("DISCNUMBER");
    if meta.disc_num > 0 && !has_dsc && !flac_bag_has_any(bag, "TPOS", "TPA", "disk") {
        guard flac_emit_u16_kv("DISCNUMBER", meta.disc_num, count, out) else {
            return Status.BufferTooSmall;
        }
    }
    if meta.disc_total > 0
        && !flac_bag_has_any(bag, "DISCTOTAL", "TOTALDISCS")
        && (!has_dsc || !flac_slice_has_slash(dsc_v))
    {
        guard flac_emit_u16_kv("DISCTOTAL", meta.disc_total, count, out) else {
            return Status.BufferTooSmall;
        }
    }

    if meta.bpm > 0 && !flac_bag_has_any(bag, "BPM", "TBPM", "TBP", "tmpo") {
        guard flac_emit_u16_kv("BPM", meta.bpm, count, out) else { return Status.BufferTooSmall; }
    }

    if cover_bytes.len > 0 {
        let st = flac_emit_b64_picture(PIC_FRONT_COVER, cover_mime, cover_bytes, count, out);
        guard st.ok() else { return st; }
    }

    guard patch_u32le(out[..], count_off, count) else { return Status.BufferTooSmall; }
    committed = true;
    return Status.Ok;
}

// Reads a native `"fLaC"` container (`STREAMINFO`, `VORBIS_COMMENT`, `PICTURE`) into `bag`, `meta`,
// and `cover_out`. Preserves already-parsed earlier blocks when trailing blocks are truncated.
//
// Example:
//   let st = flac_read_into(flac_bytes, bag, meta, cover_out);
fn flac_read_into<B>(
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

    if src.len < FLAC_MAGIC.len {
        if src.len > 0 && src != FLAC_MAGIC[..src.len] {
            return Status.InvalidFormat;
        }
        return Status.NeedMore;
    }
    guard src[..FLAC_MAGIC.len] == FLAC_MAGIC else { return Status.InvalidFormat; }

    var pos: i64 = FLAC_MAGIC.len;
    var saw_si = false;
    var reached_audio = false;
    var audio_start: i64 = 0;
    var state = FlacVorbisState { .. };

    while pos + FLAC_BLK_HEADER_LEN <= src.len {
        let hdr0 = src[pos];
        let is_last = (hdr0 & FLAC_LAST_BLOCK_FLAG) != 0;
        let btype = hdr0 & FLAC_TYPE_MASK;
        let blen_u32, _ = read_u24be(src, pos + 1);
        let blen: i64 = blen_u32;
        let p_start = pos + FLAC_BLK_HEADER_LEN;

        if btype == FLAC_BLK_INVALID {
            guard saw_si else { return Status.CorruptedData; }
            break;
        }
        if blen > src.len - p_start {
            guard saw_si else { return Status.NeedMore; }
            break;
        }

        let blk = src[p_start..p_start + blen];
        if btype == FLAC_BLK_STREAMINFO {
            guard flac_parse_streaminfo(blk, meta) else { return Status.CorruptedData; }
            saw_si = true;
        } else if !saw_si {
            return Status.InvalidFormat;
        } else if btype == FLAC_BLK_VORBIS_COMMENT {
            let _ = flac_parse_vorbis_comment_with_state(blk, bag, meta, cover_out, state);
        } else if btype == FLAC_BLK_PICTURE {
            let _ = flac_parse_picture_with_state(blk, p_start, bag, meta, cover_out, state);
        }

        pos = p_start + blen;
        if is_last {
            reached_audio = true;
            audio_start = pos;
            break;
        }
    }

    guard saw_si else { return Status.NeedMore; }
    meta.container = ContainerKind.Flac;
    meta.media_kind = MediaKind.Audio;
    meta.found = true;
    if reached_audio && meta.duration_ms > 0 && src.len > audio_start {
        let audio_bytes: u64 = (src.len - audio_start) as! u64;
        let kbps = (audio_bytes * 8) / meta.duration_ms;
        if kbps > 0 {
            meta.bitrate_kbps = kbps as! u32;
        }
    }
    committed = true;
    return Status.Ok;
}

struct FlacLayout {
    audio_start:     i64 = 0,
    preserved_len:   i64 = 0,
    replaceable_len: i64 = 0,
}

fn flac_scan_layout(src: const u8[:], preserve_unknown: bool) -> FlacLayout, Status {
    if src.len < FLAC_MAGIC.len {
        if src.len > 0 && src != FLAC_MAGIC[..src.len] {
            return FlacLayout { .. }, Status.InvalidFormat;
        }
        return FlacLayout { .. }, Status.NeedMore;
    }
    guard src[..FLAC_MAGIC.len] == FLAC_MAGIC else { return FlacLayout { .. }, Status.InvalidFormat; }
    guard src.len >= FLAC_META_START else { return FlacLayout { .. }, Status.NeedMore; }

    let si_hdr = src[FLAC_MAGIC.len];
    let si_last = (si_hdr & FLAC_LAST_BLOCK_FLAG) != 0;
    let si_type = si_hdr & FLAC_TYPE_MASK;
    let si_len, _ = read_u24be(src, FLAC_MAGIC.len + 1);
    guard si_type == FLAC_BLK_STREAMINFO && si_len == FLAC_STREAMINFO_LEN else {
        return FlacLayout { .. }, Status.CorruptedData;
    }
    if si_last {
        return FlacLayout { audio_start: FLAC_META_START, .. }, Status.Ok;
    }

    var pos = FLAC_META_START;
    var preserved:   i64 = 0;
    var replaceable: i64 = 0;
    while pos + FLAC_BLK_HEADER_LEN <= src.len {
        let hdr0 = src[pos];
        let is_last = (hdr0 & FLAC_LAST_BLOCK_FLAG) != 0;
        let btype = hdr0 & FLAC_TYPE_MASK;
        let blen_u32, _ = read_u24be(src, pos + 1);
        let blen: i64 = blen_u32;
        let p_start = pos + FLAC_BLK_HEADER_LEN;
        guard btype != FLAC_BLK_INVALID else { return FlacLayout { .. }, Status.CorruptedData; }
        guard blen <= src.len - p_start else { return FlacLayout { .. }, Status.NeedMore; }

        let total_blk = FLAC_BLK_HEADER_LEN + blen;
        if btype == FLAC_BLK_VORBIS_COMMENT || btype == FLAC_BLK_PICTURE || btype == FLAC_BLK_PADDING {
            replaceable += total_blk;
        } else if preserve_unknown {
            preserved += total_blk;
        } else {
            replaceable += total_blk;
        }
        pos = p_start + blen;
        if is_last {
            return FlacLayout {
                audio_start:     pos,
                preserved_len:   preserved,
                replaceable_len: replaceable,
            }, Status.Ok;
        }
    }
    return FlacLayout { .. }, Status.NeedMore;
}

// Plans an in-place FLAC metadata rewrite without moving audio frames.
// Returns `(fits, meta_start, total_avail)` where `meta_start == 42` (end of STREAMINFO)
// and `total_avail` is the replaceable non-STREAMINFO metadata + PADDING byte budget.
fn flac_plan_in_place(
    src:                 const u8[:],
    new_comment_blk_len: i64,
    new_pic_blk_len:     i64,
) -> bool, i64, i64 {
    guard new_comment_blk_len >= 0 && new_pic_blk_len >= 0 else { return false, 0, 0; }
    let layout, st = flac_scan_layout(src, true);
    guard st.ok() else { return false, 0, 0; }

    let avail = layout.replaceable_len;
    let needed = new_comment_blk_len + new_pic_blk_len;
    let rem = avail - needed;
    let fits = needed <= avail && (rem == 0 || rem >= FLAC_BLK_HEADER_LEN);
    return fits, FLAC_META_START, avail;
}

fn flac_copy_preserved_blocks<B>(
    src:          const u8[:],
    audio_start:  i64,
    out:          B&,
    last_hdr_off: i64&,
) -> bool {
    var pos = FLAC_META_START;
    while pos < audio_start {
        let btype = src[pos] & FLAC_TYPE_MASK;
        let blen_u32, _ = read_u24be(src, pos + 1);
        let blen: i64 = blen_u32;
        let total_blk = FLAC_BLK_HEADER_LEN + blen;
        if btype != FLAC_BLK_VORBIS_COMMENT
            && btype != FLAC_BLK_PICTURE
            && btype != FLAC_BLK_PADDING
        {
            guard out.cap - out.len >= total_blk else { return false; }
            last_hdr_off = out.len;
            out.push(btype);
            out.append(src[pos + 1..pos + total_blk]);
        }
        pos += total_blk;
    }
    return true;
}

// Rebuilds a native FLAC file into `out` preserving `STREAMINFO` and audio frames bit-exact,
// optionally keeping unknown blocks (`SEEKTABLE`/`CUESHEET`) and padding in-place or via `opts.id3_padding`.
// Rolls back `out` via `defer` on error or capacity overflow.
//
// Example:
//   let st = flac_rewrite_metadata(src, bag, meta, PictureMime.Png, png_bytes, opts, out);
fn flac_rewrite_metadata<B>(
    src:         const u8[:],
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    let layout, scan_st = flac_scan_layout(src, opts.preserve_unknown);
    guard scan_st.ok() else { return scan_st; }

    let saved = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved);
    }

    guard out.cap - out.len >= FLAC_META_START else { return Status.BufferTooSmall; }
    out.append(FLAC_MAGIC);
    var last_hdr_off = out.len;
    out.push(FLAC_BLK_STREAMINFO);
    out.append(src[FLAC_MAGIC.len + 1..FLAC_META_START]);

    if opts.preserve_unknown && layout.preserved_len > 0 {
        guard flac_copy_preserved_blocks(src, layout.audio_start, out, last_hdr_off) else {
            return Status.BufferTooSmall;
        }
    }

    let vc_hdr_off = out.len;
    guard out.cap - out.len >= FLAC_BLK_HEADER_LEN else { return Status.BufferTooSmall; }
    out.push(FLAC_BLK_VORBIS_COMMENT);
    guard write_u24be(out, 0) else { return Status.BufferTooSmall; }
    let vc_start = out.len;
    let vc_st = flac_build_vorbis_comment(bag, meta, PictureMime.None, "", out);
    guard vc_st.ok() else { return vc_st; }
    let vc_len = out.len - vc_start;
    guard vc_len <= FLAC_MAX_BLK_LEN else { return Status.UnsupportedFormat; }
    guard patch_u24be(out[..], vc_hdr_off + 1, vc_len as! u32) else { return Status.BufferTooSmall; }
    last_hdr_off = vc_hdr_off;

    if cover_bytes.len > 0 {
        let pic_hdr_off = out.len;
        guard out.cap - out.len >= FLAC_BLK_HEADER_LEN else { return Status.BufferTooSmall; }
        out.push(FLAC_BLK_PICTURE);
        guard write_u24be(out, 0) else { return Status.BufferTooSmall; }
        let pic_start = out.len;
        let pic_st = flac_build_picture(PIC_FRONT_COVER, cover_mime, cover_bytes, out);
        guard pic_st.ok() else { return pic_st; }
        let pic_len = out.len - pic_start;
        guard pic_len <= FLAC_MAX_BLK_LEN else { return Status.UnsupportedFormat; }
        guard patch_u24be(out[..], pic_hdr_off + 1, pic_len as! u32) else {
            return Status.BufferTooSmall;
        }
        last_hdr_off = pic_hdr_off;
    }

    let var_written = out.len - (saved + FLAC_META_START + layout.preserved_len);
    let rem = layout.replaceable_len - var_written;
    let fits_in_place = opts.prefer_in_place && rem >= 0 && (rem == 0 || rem >= FLAC_BLK_HEADER_LEN);
    var pad_payload: i64 = 0;
    var emit_pad = false;
    if fits_in_place {
        if rem >= FLAC_BLK_HEADER_LEN {
            pad_payload = rem - FLAC_BLK_HEADER_LEN;
            emit_pad = true;
        }
    } else if opts.id3_padding > 0 {
        pad_payload = min(opts.id3_padding, FLAC_MAX_BLK_LEN);
        emit_pad = true;
    }
    if emit_pad {
        guard out.cap - out.len >= FLAC_BLK_HEADER_LEN + pad_payload else {
            return Status.BufferTooSmall;
        }
        last_hdr_off = out.len;
        out.push(FLAC_BLK_PADDING);
        let _ = write_u24be(out, pad_payload as! u32);
        for _ in pad_payload {
            out.push(0);
        }
    }

    out[last_hdr_off] = out[last_hdr_off] | FLAC_LAST_BLOCK_FLAG;
    let audio_len = src.len - layout.audio_start;
    guard out.cap - out.len >= audio_len else { return Status.BufferTooSmall; }
    if audio_len > 0 {
        out.append(src[layout.audio_start..]);
    }
    committed = true;
    return Status.Ok;
}
