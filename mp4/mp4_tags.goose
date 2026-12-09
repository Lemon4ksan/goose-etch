// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose ISO BMFF / MP4 / M4A / HEIF metadata parser, range prober, and tag rewriter.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;

const MP4_BOX_HDR_SIZE:       i64 = 8;
const MP4_LARGE_BOX_HDR_SIZE: i64 = 16;
const MP4_UUID_EXT_SIZE:      i64 = 16;
const MP4_FULLBOX_HDR_SIZE:   i64 = 4;
const MP4_MAX_MOOV_BYTES:     i64 = 32 * 1024 * 1024;
const MP4_MAX_I64_U64:        u64 = 9_223_372_036_854_775_807;

const MP4_BOX_FTYP: u32 = 0x66747970; // "ftyp"
const MP4_BOX_STYP: u32 = 0x73747970; // "styp"
const MP4_BOX_MOOV: u32 = 0x6D6F6F76; // "moov"
const MP4_BOX_MVHD: u32 = 0x6D766864; // "mvhd"
const MP4_BOX_TRAK: u32 = 0x7472616B; // "trak"
const MP4_BOX_MDIA: u32 = 0x6D646961; // "mdia"
const MP4_BOX_MDHD: u32 = 0x6D646864; // "mdhd"
const MP4_BOX_HDLR: u32 = 0x68646C72; // "hdlr"
const MP4_BOX_MINF: u32 = 0x6D696E66; // "minf"
const MP4_BOX_STBL: u32 = 0x7374626C; // "stbl"
const MP4_BOX_STSD: u32 = 0x73747364; // "stsd"
const MP4_BOX_STCO: u32 = 0x7374636F; // "stco"
const MP4_BOX_CO64: u32 = 0x636F3634; // "co64"
const MP4_BOX_UDTA: u32 = 0x75647461; // "udta"
const MP4_BOX_META: u32 = 0x6D657461; // "meta"
const MP4_BOX_ILST: u32 = 0x696C7374; // "ilst"
const MP4_BOX_DATA: u32 = 0x64617461; // "data"
const MP4_BOX_MEAN: u32 = 0x6D65616E; // "mean"
const MP4_BOX_NAME: u32 = 0x6E616D65; // "name"
const MP4_BOX_MDAT: u32 = 0x6D646174; // "mdat"
const MP4_BOX_FREE: u32 = 0x66726565; // "free"
const MP4_BOX_SKIP: u32 = 0x736B6970; // "skip"
const MP4_BOX_WIDE: u32 = 0x77696465; // "wide"
const MP4_BOX_MOOF: u32 = 0x6D6F6F66; // "moof"
const MP4_BOX_SIDX: u32 = 0x73696478; // "sidx"
const MP4_BOX_UUID: u32 = 0x75756964; // "uuid"

const MP4_BOX_MP4A:    u32 = 0x6D703461; // "mp4a"
const MP4_BOX_OPUS:    u32 = 0x4F707573; // "Opus"
const MP4_BOX_DOPS:    u32 = 0x644F7073; // "dOps"
const MP4_BOX_FLAC:    u32 = 0x664C6143; // "fLaC"
const MP4_BOX_DFLA:    u32 = 0x64664C61; // "dfLa"
const MP4_BOX_ALAC:    u32 = 0x616C6163; // "alac"
const MP4_BOX_DOT_MP3: u32 = 0x2E6D7033; // ".mp3"
const MP4_BOX_ESDS:    u32 = 0x65736473; // "esds"
const MP4_BOX_WAVE:    u32 = 0x77617665; // "wave"
const MP4_BOX_BTRT:    u32 = 0x62747274; // "btrt"
const MP4_BOX_ENCA:    u32 = 0x656E6361; // "enca"
const MP4_BOX_DRMS:    u32 = 0x64726D73; // "drms"
const MP4_BOX_SINF:    u32 = 0x73696E66; // "sinf"
const MP4_BOX_SCHM:    u32 = 0x7363686D; // "schm"

const MP4_BOX_PITM: u32 = 0x7069746D; // "pitm"
const MP4_BOX_IINF: u32 = 0x69696E66; // "iinf"
const MP4_BOX_INFE: u32 = 0x696E6665; // "infe"
const MP4_BOX_ILOC: u32 = 0x696C6F63; // "iloc"
const MP4_BOX_IPRP: u32 = 0x69707270; // "iprp"
const MP4_BOX_IPCO: u32 = 0x6970636F; // "ipco"
const MP4_BOX_IPMA: u32 = 0x69706D61; // "ipma"
const MP4_BOX_ISPE: u32 = 0x69737065; // "ispe"
const MP4_BOX_IDAT: u32 = 0x69646174; // "idat"
const MP4_BOX_EXIF: u32 = 0x45786966; // "Exif"

const MP4_HANDLER_SOUN: u32 = 0x736F756E; // "soun"
const MP4_HANDLER_VIDE: u32 = 0x76696465; // "vide"
const MP4_HANDLER_MDIR: u32 = 0x6D646972; // "mdir"
const MP4_HANDLER_APPL: u32 = 0x6170706C; // "appl"

const MP4_BRAND_HEIC: u32 = 0x68656963; // "heic"
const MP4_BRAND_HEIX: u32 = 0x68656978; // "heix"
const MP4_BRAND_HEVC: u32 = 0x68657663; // "hevc"
const MP4_BRAND_HEVX: u32 = 0x68657678; // "hevx"
const MP4_BRAND_AVIF: u32 = 0x61766966; // "avif"
const MP4_BRAND_AVIS: u32 = 0x61766973; // "avis"
const MP4_BRAND_MIF1: u32 = 0x6D696631; // "mif1"
const MP4_BRAND_MSF1: u32 = 0x6D736631; // "msf1"

const MP4_ATOM_NAM:  u32 = 0xA96E616D; // "©nam"
const MP4_ATOM_ART:  u32 = 0xA9415254; // "©ART"
const MP4_ATOM_AART: u32 = 0x61415254; // "aART"
const MP4_ATOM_ALB:  u32 = 0xA9616C62; // "©alb"
const MP4_ATOM_DAY:  u32 = 0xA9646179; // "©day"
const MP4_ATOM_GEN:  u32 = 0xA967656E; // "©gen"
const MP4_ATOM_CMT:  u32 = 0xA9636D74; // "©cmt"
const MP4_ATOM_TOO:  u32 = 0xA9746F6F; // "©too"
const MP4_ATOM_GNRE: u32 = 0x676E7265; // "gnre"
const MP4_ATOM_TMPO: u32 = 0x746D706F; // "tmpo"
const MP4_ATOM_TRKN: u32 = 0x74726B6E; // "trkn"
const MP4_ATOM_DISK: u32 = 0x6469736B; // "disk"
const MP4_ATOM_COVR: u32 = 0x636F7672; // "covr"
const MP4_ATOM_FREE: u32 = 0x2D2D2D2D; // "----"

const MP4_DTYPE_BINARY: u32 = 0;
const MP4_DTYPE_UTF8:   u32 = 1;
const MP4_DTYPE_UTF16:  u32 = 2;
const MP4_DTYPE_JPEG:   u32 = 13;
const MP4_DTYPE_PNG:    u32 = 14;
const MP4_DTYPE_SINT:   u32 = 21;
const MP4_DTYPE_UINT:   u32 = 22;
const MP4_DTYPE_BMP:    u32 = 27;

const MP4_ID3V1_GENRES: const u8[:][148] = [
    "Blues", "Classic Rock", "Country", "Dance", "Disco", "Funk", "Grunge", "Hip-Hop",
    "Jazz", "Metal", "New Age", "Oldies", "Other", "Pop", "R&B", "Rap",
    "Reggae", "Rock", "Techno", "Industrial", "Alternative", "Ska", "Death Metal", "Pranks",
    "Soundtrack", "Euro-Techno", "Ambient", "Trip-Hop", "Vocal", "Jazz+Funk", "Fusion", "Trance",
    "Classical", "Instrumental", "Acid", "House", "Game", "Sound Clip", "Gospel", "Noise",
    "AlternRock", "Bass", "Soul", "Punk", "Space", "Meditative", "Instrumental Pop", "Instrumental Rock",
    "Ethnic", "Gothic", "Darkwave", "Techno-Industrial", "Electronic", "Pop-Folk", "Eurodance", "Dream",
    "Southern Rock", "Comedy", "Cult", "Gangsta", "Top 40", "Christian Rap", "Pop/Funk", "Jungle",
    "Native American", "Cabaret", "New Wave", "Psychedelic", "Rave", "Showtunes", "Trailer", "Lo-Fi",
    "Tribal", "Acid Punk", "Acid Jazz", "Polka", "Retro", "Musical", "Rock & Roll", "Hard Rock",
    "Folk", "Folk-Rock", "National Folk", "Swing", "Fast Fusion", "Bebob", "Latin", "Revival",
    "Celtic", "Bluegrass", "Avantgarde", "Gothic Rock", "Progressive Rock", "Psychedelic Rock", "Symphonic Rock", "Slow Rock",
    "Big Band", "Chorus", "Easy Listening", "Acoustic", "Humour", "Speech", "Chanson", "Opera",
    "Chamber Music", "Sonata", "Symphony", "Booty Bass", "Primus", "Porn Groove", "Satire", "Slow Jam",
    "Club", "Tango", "Samba", "Folklore", "Ballad", "Power Ballad", "Rhythmic Soul", "Freestyle",
    "Duet", "Punk Rock", "Drum Solo", "A capella", "Euro-House", "Dance Hall", "Goa", "Drum & Bass",
    "Club-House", "Hardcore", "Terror", "Indie", "BritPop", "Negerpunk", "Polsk Punk", "Beat",
    "Christian Gangsta Rap", "Heavy Metal", "Black Metal", "Crossover", "Contemporary Christian", "Christian Rock", "Merengue", "Salsa",
    "Thrash Metal", "Anime", "JPop", "Synthpop",
];

// Bounds checking mode for ISO BMFF box headers.
enum Mp4BoundsMode {
    TopLevel,
    Nested,
}

// Parsed ISO BMFF box header boundaries.
struct Mp4Box {
    box_type:      u32  = 0,
    offset:        i64  = 0,
    payload_start: i64  = 0,
    end:           i64  = 0,
    box_size:      i64  = 0,
    is_large:      bool = false,
    has_uuid:      bool = false,
}

// Extracted HEIF / AVIF dimensions and TIFF EXIF slice location.
struct Mp4HeifInfo {
    width:    u32  = 0,
    height:   u32  = 0,
    exif_off: i64  = 0,
    exif_len: i64  = 0,
    has_exif: bool = false,
}

fn mp4_peek_box_header(
    buf:           const u8[:],
    pos:           i64,
    container_end: i64,
    mode:          Mp4BoundsMode,
) -> Mp4Box, Status {
    let is_top = mode == Mp4BoundsMode.TopLevel;
    let trunc_st = if is_top { Status.NeedMore } else { Status.CorruptedData };
    guard pos >= 0 && container_end >= pos && container_end <= buf.len else {
        return Mp4Box { .. }, Status.CorruptedData;
    }
    let avail = container_end - pos;
    guard avail >= MP4_BOX_HDR_SIZE else {
        return Mp4Box { .. }, trunc_st;
    }

    let size32, _ = read_u32be(buf, pos);
    let box_type, _ = read_u32be(buf, pos + 4);
    guard box_type != 0 else {
        return Mp4Box { .. }, Status.InvalidFormat;
    }

    var hdr_size = MP4_BOX_HDR_SIZE;
    var box_size: i64 = 0;
    var is_large = false;
    if size32 == 1 {
        is_large = true;
        hdr_size = MP4_LARGE_BOX_HDR_SIZE;
        guard avail >= MP4_LARGE_BOX_HDR_SIZE else {
            return Mp4Box { .. }, trunc_st;
        }
        let large, _ = read_u64be(buf, pos + MP4_BOX_HDR_SIZE);
        guard large >= (MP4_LARGE_BOX_HDR_SIZE as! u64) && large <= MP4_MAX_I64_U64 else {
            return Mp4Box { .. }, Status.CorruptedData;
        }
        box_size = large as! i64;
    } else if size32 == 0 {
        guard is_top else {
            return Mp4Box { .. }, Status.CorruptedData;
        }
        box_size = avail;
    } else {
        let s64: i64 = size32;
        guard s64 >= MP4_BOX_HDR_SIZE else {
            return Mp4Box { .. }, Status.CorruptedData;
        }
        box_size = s64;
    }

    var has_uuid = false;
    if box_type == MP4_BOX_UUID {
        has_uuid = true;
        guard box_size >= hdr_size + MP4_UUID_EXT_SIZE else {
            return Mp4Box { .. }, Status.CorruptedData;
        }
        hdr_size += MP4_UUID_EXT_SIZE;
    }

    let clamped_end = if box_size <= avail { pos + box_size } else { container_end };
    return Mp4Box {
        box_type:      box_type,
        offset:        pos,
        payload_start: pos + hdr_size,
        end:           clamped_end,
        box_size:      box_size,
        is_large:      is_large,
        has_uuid:      has_uuid,
    }, Status.Ok;
}

fn mp4_next_box(
    buf:           const u8[:],
    pos:           i64,
    container_end: i64,
    mode:          Mp4BoundsMode,
) -> Mp4Box, Status {
    let box, st = mp4_peek_box_header(buf, pos, container_end, mode);
    guard st.ok() else { return Mp4Box { .. }, st; }
    let avail = container_end - pos;
    if box.box_size > avail {
        let trunc_st = if mode == Mp4BoundsMode.TopLevel { Status.NeedMore } else { Status.CorruptedData };
        return Mp4Box { .. }, trunc_st;
    }
    return box, Status.Ok;
}

checkfree fn mp4_decode_f64_u32(buf: const u8[:], off: i64) -> u32 {
    let bits, ok = read_u64be(buf, off);
    guard ok else { return 0; }
    let sign = bits >> 63;
    let exp_raw: i64 = ((bits >> 52) & 0x7FF) as! i64;
    let exp = exp_raw - 1023;
    guard sign == 0 && exp >= 0 && exp <= 31 else { return 0; }
    let mant:  u64 = (1 << 52) | (bits & 0x000F_FFFF_FFFF_FFFF);
    let shift: u64 = (52 - exp) as! u64;
    return (mant >> shift) as! u32;
}

checkfree fn mp4_scale_duration_ms(dur: u64, timescale: u32) -> u64 {
    guard timescale > 0 && dur > 0 else { return 0; }
    let ts:      u64 = timescale;
    let max_mul: u64 = 0xFFFF_FFFF_FFFF_FFFF / 1000;
    if dur <= max_mul {
        return (dur * 1000) / ts;
    }
    return (dur / ts) * 1000 + ((dur % ts) * 1000) / ts;
}

fn mp4_read_versioned_ts_dur(src: const u8[:], box: Mp4Box) -> u32, u64, bool {
    let plen = box.end - box.payload_start;
    guard box.payload_start >= 0 && box.end <= src.len && plen >= MP4_FULLBOX_HDR_SIZE else {
        return 0, 0, false;
    }
    let ver = src[box.payload_start];
    if ver == 0 {
        guard plen >= 20 else { return 0, 0, false; }
        let ts, _ = read_u32be(src, box.payload_start + 12);
        let dur, _ = read_u32be(src, box.payload_start + 16);
        return ts, dur, true;
    }
    if ver == 1 {
        guard plen >= 32 else { return 0, 0, false; }
        let ts, _ = read_u32be(src, box.payload_start + 20);
        let dur, _ = read_u64be(src, box.payload_start + 24);
        return ts, dur, true;
    }
    return 0, 0, false;
}

struct Mp4AudioInfo {
    sample_rate_hz: u32  = 0,
    channels:       u8   = 0,
    bit_depth:      u8   = 0,
    avg_bitrate:    u32  = 0,
    max_bitrate:    u32  = 0,
    duration_ms:    u64  = 0,
    is_encrypted:   bool = false,
    valid:          bool = false,
}

fn mp4_parse_dops_box(src: const u8[:], box: Mp4Box, info: Mp4AudioInfo&) -> bool {
    let ps = box.payload_start;
    let plen = box.end - ps;
    guard ps >= 0 && box.end <= src.len && plen >= 11 else { return false; }
    let ver = src[ps];
    let ch = src[ps + 1];
    guard ver == 0 && ch >= 1 else { return false; }
    let map_fam = src[ps + 10];
    if map_fam != 0 {
        let ch_i64: i64 = ch;
        guard plen >= 13 + ch_i64 else { return false; }
        let sc = src[ps + 11];
        let cc = src[ps + 12];
        guard sc >= 1 && cc <= sc else { return false; }
    }
    info.channels = ch;
    info.sample_rate_hz = 48000;
    info.valid = true;
    return true;
}

fn mp4_parse_dfla_box(src: const u8[:], box: Mp4Box, info: Mp4AudioInfo&) -> bool {
    let plen = box.end - box.payload_start;
    guard box.payload_start >= 0 && box.end <= src.len && plen >= MP4_FULLBOX_HDR_SIZE + 38 else {
        return false;
    }
    var p = box.payload_start + MP4_FULLBOX_HDR_SIZE;
    var is_last = false;
    var first_block = true;
    while !is_last {
        guard box.end - p >= 4 else { return false; }
        let h0 = src[p];
        is_last = (h0 & 0x80) != 0;
        let btype = h0 & 0x7F;
        let blen_u, _ = read_u24be(src, p + 1);
        let blen: i64 = blen_u;
        p += 4;
        guard blen >= 0 && blen <= box.end - p else { return false; }
        if first_block {
            guard btype == 0 && blen == 34 else { return false; }
            let sr0: u32 = src[p + 10];
            let sr1: u32 = src[p + 11];
            let sr2: u32 = src[p + 12];
            let sr = (sr0 << 12) | (sr1 << 4) | (sr2 >> 4);
            let ch_b = src[p + 12];
            let bps_b = src[p + 13];
            let ch:     u8  = ((ch_b >> 1) & 0x07) + 1;
            let bps:    u8  = (((ch_b & 0x01) << 4) | (bps_b >> 4)) + 1;
            let tot_hi: u64 = bps_b & 0x0F;
            let tot_lo, _ = read_u32be(src, p + 14);
            let total_samples = (tot_hi << 32) | tot_lo;
            guard sr > 0 else { return false; }
            info.sample_rate_hz = sr;
            info.channels = ch;
            info.bit_depth = bps;
            if info.duration_ms == 0 && total_samples > 0 {
                info.duration_ms = mp4_scale_duration_ms(total_samples, sr);
            }
            info.valid = true;
            first_block = false;
        }
        p += blen;
    }
    return info.valid;
}

const MP4_ASC_SR_TABLE: u32[13] = [
    96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350,
];

fn mp4_parse_btrt_box(src: const u8[:], box: Mp4Box, info: Mp4AudioInfo&) -> bool {
    guard box.payload_start >= 0 && box.end <= src.len && box.end - box.payload_start >= 12 else {
        return false;
    }
    let max_br, _ = read_u32be(src, box.payload_start + 4);
    let avg_br, _ = read_u32be(src, box.payload_start + 8);
    if info.max_bitrate == 0 { info.max_bitrate = max_br; }
    if info.avg_bitrate == 0 { info.avg_bitrate = avg_br; }
    return true;
}

fn mp4_parse_alac_box(src: const u8[:], box: Mp4Box, info: Mp4AudioInfo&) -> bool {
    let plen = box.end - box.payload_start;
    guard plen >= 28 else { return false; }
    let p = box.payload_start + 4;
    let bps = src[p + 5];
    let ch = src[p + 9];
    let sr, _ = read_u32be(src, p + 20);
    if sr > 0 { info.sample_rate_hz = sr; }
    if ch > 0 { info.channels = ch; }
    if bps > 0 { info.bit_depth = bps; }
    info.valid = sr > 0 && ch > 0;
    return true;
}

fn mp4_read_esds_len(src: const u8[:], pos: i64&, end: i64) -> i64, bool {
    var val: i64 = 0;
    for _ in 4 {
        guard pos < end else { return 0, false; }
        let b = src[pos];
        pos += 1;
        val = (val << 7) | (b & 0x7F);
        if (b & 0x80) == 0 {
            return val, true;
        }
    }
    return val, true;
}

fn mp4_parse_asc_info(asc: const u8[:], info: Mp4AudioInfo&) {
    guard asc.len >= 2 else { return; }
    let b0: u32 = asc[0];
    var aot = b0 >> 3;
    var bit_pos: i64 = 5;
    if aot == 31 && asc.len >= 3 {
        let w, _ = read_u32be(asc, 0);
        aot = 32 + ((w >> 21) & 0x3F);
        bit_pos = 11;
    }
    let _ = aot;
    let total_bits = asc.len * 8;
    guard bit_pos + 8 <= total_bits else { return; }
    var sr_idx: u32 = 0;
    for k in 4 {
        let bp = bit_pos + k;
        let bit = (asc[bp / 8] >> ((7 - (bp % 8)) as! u32)) & 1;
        sr_idx = (sr_idx << 1) | bit;
    }
    bit_pos += 4;
    var sr: u32 = 0;
    if sr_idx == 15 {
        guard bit_pos + 24 <= total_bits else { return; }
        for k in 24 {
            let bp = bit_pos + k;
            let bit = (asc[bp / 8] >> ((7 - (bp % 8)) as! u32)) & 1;
            sr = (sr << 1) | bit;
        }
        bit_pos += 24;
    } else if (sr_idx as i64) < 13 {
        sr = MP4_ASC_SR_TABLE[sr_idx as i64];
    }
    guard bit_pos + 4 <= total_bits else { return; }
    var ch: u32 = 0;
    for k in 4 {
        let bp = bit_pos + k;
        let bit = (asc[bp / 8] >> ((7 - (bp % 8)) as! u32)) & 1;
        ch = (ch << 1) | bit;
    }
    if sr > 0 { info.sample_rate_hz = sr; }
    if ch >= 1 && ch <= 6 { info.channels = ch as! u8; }
    if ch == 7 { info.channels = 8; }
    if sr > 0 && info.channels > 0 { info.valid = true; }
}

fn mp4_parse_esds_box(src: const u8[:], box: Mp4Box, info: Mp4AudioInfo&) -> bool {
    let plen = box.end - box.payload_start;
    guard plen >= MP4_FULLBOX_HDR_SIZE + 5 else { return false; }
    var p = box.payload_start + MP4_FULLBOX_HDR_SIZE;
    if src[p] == 0x03 {
        p += 1;
        let dlen, ok = mp4_read_esds_len(src, p, box.end);
        guard ok && dlen >= 3 && p + 3 <= box.end else { return false; }
        let flags = src[p + 2];
        p += 3;
        if (flags & 0x80) != 0 { p += 2; }
        if (flags & 0x40) != 0 {
            guard p < box.end else { return false; }
            p += 1 + (src[p] as i64);
        }
        if (flags & 0x20) != 0 { p += 2; }
    }
    guard p < box.end && src[p] == 0x04 else { return true; }
    p += 1;
    let dlen, ok = mp4_read_esds_len(src, p, box.end);
    guard ok && dlen >= 13 && p + 13 <= box.end else { return false; }
    let max_br, _ = read_u32be(src, p + 5);
    let avg_br, _ = read_u32be(src, p + 9);
    if max_br > 0 && info.max_bitrate == 0 { info.max_bitrate = max_br; }
    if avg_br > 0 && info.avg_bitrate == 0 { info.avg_bitrate = avg_br; }
    p += 13;
    if p < box.end && src[p] == 0x05 {
        p += 1;
        let slen, ok2 = mp4_read_esds_len(src, p, box.end);
        if ok2 && slen >= 2 && p + slen <= box.end {
            mp4_parse_asc_info(src[p..p + slen], info);
        }
    }
    return true;
}

fn mp4_scan_wave_box(src: const u8[:], start: i64, end: i64, info: Mp4AudioInfo&) {
    var p = start;
    while p < end {
        let child, st = mp4_next_box(src, p, end, Mp4BoundsMode.Nested);
        guard st.ok() else { break; }
        if child.box_type == MP4_BOX_ESDS {
            let _ = mp4_parse_esds_box(src, child, info);
        } else if child.box_type == MP4_BOX_ALAC {
            let _ = mp4_parse_alac_box(src, child, info);
        }
        p = child.end;
    }
}

fn mp4_parse_audio_entry(src: const u8[:], entry: Mp4Box, info: Mp4AudioInfo&) -> bool {
    let ps = entry.payload_start;
    let plen = entry.end - ps;
    guard plen >= 28 else { return false; }

    let ver, _ = read_u16be(src, ps + 8);
    var hdr_len: i64 = 28;
    if ver == 0 {
        let ch, _ = read_u16be(src, ps + 16);
        let bps, _ = read_u16be(src, ps + 18);
        let sr32, _ = read_u32be(src, ps + 24);
        info.channels = ch as! u8;
        if bps > 0 && bps != 16 { info.bit_depth = bps as! u8; }
        info.sample_rate_hz = sr32 >> 16;
    } else if ver == 1 {
        guard plen >= 44 else { return false; }
        hdr_len = 44;
        let ch, _ = read_u16be(src, ps + 16);
        let sr32, _ = read_u32be(src, ps + 24);
        info.channels = ch as! u8;
        info.sample_rate_hz = sr32 >> 16;
    } else if ver == 2 {
        guard plen >= 64 else { return false; }
        hdr_len = 64;
        info.sample_rate_hz = mp4_decode_f64_u32(src, ps + 32);
        let ch32, _ = read_u32be(src, ps + 40);
        info.channels = ch32 as! u8;
    } else {
        return false;
    }

    if entry.box_type == MP4_BOX_ENCA || entry.box_type == MP4_BOX_DRMS {
        info.is_encrypted = true;
    }

    var p = ps + hdr_len;
    while p < entry.end {
        let child, st = mp4_next_box(src, p, entry.end, Mp4BoundsMode.Nested);
        guard st.ok() else { break; }
        if child.box_type == MP4_BOX_SINF || child.box_type == MP4_BOX_SCHM {
            info.is_encrypted = true;
        } else if !info.is_encrypted {
            if child.box_type == MP4_BOX_ESDS {
                let _ = mp4_parse_esds_box(src, child, info);
            } else if child.box_type == MP4_BOX_WAVE {
                mp4_scan_wave_box(src, child.payload_start, child.end, info);
            } else if child.box_type == MP4_BOX_ALAC {
                let _ = mp4_parse_alac_box(src, child, info);
            } else if child.box_type == MP4_BOX_DOPS {
                let _ = mp4_parse_dops_box(src, child, info);
            } else if child.box_type == MP4_BOX_DFLA {
                let _ = mp4_parse_dfla_box(src, child, info);
            } else if child.box_type == MP4_BOX_BTRT {
                let _ = mp4_parse_btrt_box(src, child, info);
            }
        }
        p = child.end;
    }
    if info.sample_rate_hz > 0 && info.channels > 0 {
        info.valid = true;
    }
    return true;
}

fn mp4_parse_stsd_track(
    src:     const u8[:],
    stsd:    Mp4Box,
    handler: u32,
    audio:   Mp4AudioInfo&,
    meta:    TagMeta&,
) {
    guard stsd.end - stsd.payload_start >= 8 else { return; }
    let count, _ = read_u32be(src, stsd.payload_start + 4);
    guard count > 0 else { return; }
    let entry, st = mp4_next_box(src, stsd.payload_start + 8, stsd.end, Mp4BoundsMode.Nested);
    guard st.ok() else { return; }
    if handler == MP4_HANDLER_SOUN {
        let _ = mp4_parse_audio_entry(src, entry, audio);
    } else if handler == MP4_HANDLER_VIDE {
        let plen = entry.end - entry.payload_start;
        if plen >= 32 && meta.width == 0 && meta.height == 0 {
            let w, _ = read_u16be(src, entry.payload_start + 24);
            let h, _ = read_u16be(src, entry.payload_start + 26);
            if w > 0 && h > 0 {
                meta.width = w;
                meta.height = h;
            }
        }
    }
}

fn mp4_parse_trak(src: const u8[:], trak: Mp4Box, best_audio: Mp4AudioInfo&, meta: TagMeta&) {
    var handler:    u32 = 0;
    var trk_dur_ms: u64 = 0;
    var has_stsd = false;
    var stsd_box = Mp4Box { .. };
    var p = trak.payload_start;
    while p < trak.end {
        let child, st = mp4_next_box(src, p, trak.end, Mp4BoundsMode.Nested);
        guard st.ok() else { break; }
        if child.box_type == MP4_BOX_MDIA {
            var mp = child.payload_start;
            while mp < child.end {
                let mchild, mst = mp4_next_box(src, mp, child.end, Mp4BoundsMode.Nested);
                guard mst.ok() else { break; }
                if mchild.box_type == MP4_BOX_HDLR && mchild.end - mchild.payload_start >= 12 {
                    let hval, _ = read_u32be(src, mchild.payload_start + 8);
                    handler = hval;
                } else if mchild.box_type == MP4_BOX_MDHD {
                    let ts, dur, ok_md = mp4_read_versioned_ts_dur(src, mchild);
                    if ok_md && ts > 0 && dur > 0 {
                        trk_dur_ms = mp4_scale_duration_ms(dur, ts);
                    }
                } else if mchild.box_type == MP4_BOX_MINF {
                    var ip = mchild.payload_start;
                    while ip < mchild.end {
                        let ichild, ist = mp4_next_box(src, ip, mchild.end, Mp4BoundsMode.Nested);
                        guard ist.ok() else { break; }
                        if ichild.box_type == MP4_BOX_STBL {
                            var sp = ichild.payload_start;
                            while sp < ichild.end {
                                let schild, sst = mp4_next_box(src, sp, ichild.end, Mp4BoundsMode.Nested);
                                guard sst.ok() else { break; }
                                if schild.box_type == MP4_BOX_STSD {
                                    has_stsd = true;
                                    stsd_box = schild;
                                }
                                sp = schild.end;
                            }
                        }
                        ip = ichild.end;
                    }
                }
                mp = mchild.end;
            }
        }
        p = child.end;
    }

    if handler == MP4_HANDLER_SOUN {
        meta.media_kind = MediaKind.Audio;
        var audio = Mp4AudioInfo { duration_ms: trk_dur_ms, .. };
        if has_stsd {
            mp4_parse_stsd_track(src, stsd_box, handler, audio, meta);
        }
        if !best_audio.valid || (!audio.is_encrypted && best_audio.is_encrypted) {
            best_audio = audio;
        }
    } else if handler == MP4_HANDLER_VIDE {
        if meta.media_kind == MediaKind.Unknown {
            meta.media_kind = MediaKind.Video;
        }
        if has_stsd {
            var dummy = Mp4AudioInfo { .. };
            mp4_parse_stsd_track(src, stsd_box, handler, dummy, meta);
        }
    }
}

fn mp4_sniff_pic_mime(raw: const u8[:]) -> PictureMime {
    if raw.len >= 3 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF {
        return PictureMime.Jpeg;
    }
    if raw.len >= 8
        && raw[0] == 0x89 && raw[1] == 'P' && raw[2] == 'N' && raw[3] == 'G'
        && raw[4] == 0x0D && raw[5] == 0x0A && raw[6] == 0x1A && raw[7] == 0x0A
    {
        return PictureMime.Png;
    }
    if raw.len >= 12
        && raw[0] == 'R' && raw[1] == 'I' && raw[2] == 'F' && raw[3] == 'F'
        && raw[8] == 'W' && raw[9] == 'E' && raw[10] == 'B' && raw[11] == 'P'
    {
        return PictureMime.Webp;
    }
    if raw.len >= 6
        && raw[0] == 'G' && raw[1] == 'I' && raw[2] == 'F' && raw[3] == '8'
        && (raw[4] == '7' || raw[4] == '9') && raw[5] == 'a'
    {
        return PictureMime.Gif;
    }
    if raw.len >= 2 && raw[0] == 'B' && raw[1] == 'M' {
        return PictureMime.Bmp;
    }
    return PictureMime.Other;
}

fn mp4_decode_data_text(src: const u8[:], dbox: Mp4Box, out: u8[..512]&) -> bool {
    out.clear();
    guard dbox.end - dbox.payload_start >= 8 else { return false; }
    let dtype_raw, _ = read_u32be(src, dbox.payload_start);
    let dtype = dtype_raw & 0x00FFFFFF;
    let val = src[dbox.payload_start + 8..dbox.end];
    if dtype == MP4_DTYPE_UTF16 {
        let _ = utf16_to_utf8(val, Utf16Endian.Big, Utf16Bom.Auto, out);
        return out.len > 0;
    }
    if dtype == MP4_DTYPE_UTF8 || dtype == MP4_DTYPE_BINARY {
        let trimmed = trim_before_nul(val);
        guard trimmed.len > 0 else { return false; }
        let _ = cp1251_normalize_text(trimmed, out);
        return out.len > 0;
    }
    return false;
}

fn mp4_push_u16_dec(v: u16, out: u8[..32]&) {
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

fn mp4_format_u16_pair(num: u16, total: u16, out: u8[..32]&) {
    out.clear();
    mp4_push_u16_dec(num, out);
    if total > 0 {
        out.push('/');
        mp4_push_u16_dec(total, out);
    }
}

fn mp4_parse_u16_pair_text(s: const u8[:]) -> u16, u16 {
    var i: i64 = 0;
    while i < s.len && (s[i] == ' ' || s[i] == '\t') { i += 1; }
    var n1: u32 = 0;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        n1 = min(n1 * 10 + (s[i] - '0'), 65535);
        i += 1;
    }
    var n2: u32 = 0;
    while i < s.len && (s[i] == ' ' || s[i] == '\t') { i += 1; }
    if i < s.len && s[i] == '/' {
        i += 1;
        while i < s.len && (s[i] == ' ' || s[i] == '\t') { i += 1; }
        while i < s.len && s[i] >= '0' && s[i] <= '9' {
            n2 = min(n2 * 10 + (s[i] - '0'), 65535);
            i += 1;
        }
    }
    return n1 as! u16, n2 as! u16;
}

fn mp4_fourcc_to_key(fourcc: u32, out: u8[..16]&) -> bool {
    out.clear();
    let b0 = ((fourcc >> 24) & 0xFF) as! u8;
    let b1 = ((fourcc >> 16) & 0xFF) as! u8;
    let b2 = ((fourcc >> 8) & 0xFF) as! u8;
    let b3 = (fourcc & 0xFF) as! u8;
    let bs: u8[4] = [b0, b1, b2, b3];
    for idx in 4 {
        let b = bs[idx];
        if idx == 0 && b == 0xA9 {
            out.push(0xC2);
            out.push(0xA9);
        } else if b >= 0x20 && b <= 0x7E {
            out.push(b);
        } else {
            return false;
        }
    }
    return out.len > 0;
}

struct Mp4IlstState {
    artist_primary:   bool = false,
    has_gen_atom:     bool = false,
    cover_written:    bool = false,
    cover_overflowed: bool = false,
}

fn mp4_handle_freeform_item(src: const u8[:], item: Mp4Box, bag: TagBag&) {
    var mean_slice = src[0..0];
    var has_mean = false;
    var name_slice = src[0..0];
    var val_buf: u8[..512] = [];
    var has_val = false;
    var p = item.payload_start;
    while p < item.end {
        let child, st = mp4_next_box(src, p, item.end, Mp4BoundsMode.Nested);
        guard st.ok() else { break; }
        p = child.end;
        let plen = child.end - child.payload_start;
        if child.box_type == MP4_BOX_MEAN && plen > MP4_FULLBOX_HDR_SIZE {
            mean_slice = trim_before_nul(src[child.payload_start + MP4_FULLBOX_HDR_SIZE..child.end]);
            has_mean = true;
        } else if child.box_type == MP4_BOX_NAME && plen > MP4_FULLBOX_HDR_SIZE {
            name_slice = trim_before_nul(src[child.payload_start + MP4_FULLBOX_HDR_SIZE..child.end]);
        } else if child.box_type == MP4_BOX_DATA && !has_val {
            has_val = mp4_decode_data_text(src, child, val_buf);
        }
    }
    guard has_val && name_slice.len > 0 else { return; }
    let eff_mean: const u8[:] = if has_mean && mean_slice.len > 0 { mean_slice } else { "com.apple.iTunes" };
    var key: u8[..128] = [];
    let need = 5 + eff_mean.len + 1 + name_slice.len;
    guard need <= key.cap else { return; }
    key.append("----:");
    key.append(eff_mean);
    key.push(':');
    key.append(name_slice);
    let _ = bag.set_text(key[..], val_buf[..]);
}

fn mp4_handle_covr_data<B>(
    src:       const u8[:],
    dbox:      Mp4Box,
    dtype:     u32,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     Mp4IlstState&,
) {
    let val_off = dbox.payload_start + 8;
    let val = src[val_off..dbox.end];
    guard val.len > 0 else { return; }
    let mime = if dtype == MP4_DTYPE_JPEG {
        PictureMime.Jpeg
    } else if dtype == MP4_DTYPE_PNG {
        PictureMime.Png
    } else if dtype == MP4_DTYPE_BMP {
        PictureMime.Bmp
    } else {
        mp4_sniff_pic_mime(val)
    };
    let _ = bag.set_picture(PicMeta {
        mime:     mime,
        pic_type: PIC_FRONT_COVER,
        data_off: val_off,
        data_len: val.len,
        ..
    });
    if state.cover_written || state.cover_overflowed {
        return;
    }
    if val.len > cover_out.cap {
        cover_out.resize(0);
        meta.has_picture = false;
        meta.picture_mime = PictureMime.None;
        state.cover_overflowed = true;
        return;
    }
    cover_out.resize(0);
    cover_out.append(val);
    meta.picture_mime = mime;
    meta.has_picture = true;
    meta.found = true;
    state.cover_written = true;
}

fn mp4_apply_ilst_text(
    box_type: u32,
    text:     const u8[:],
    bag:      TagBag&,
    meta:     TagMeta&,
    state:    Mp4IlstState&,
) {
    guard text.len > 0 else { return; }
    var key_buf: u8[..16] = [];
    if mp4_fourcc_to_key(box_type, key_buf) {
        let _ = bag.set_text(key_buf[..], text);
    }
    meta.found = true;
    if box_type == MP4_ATOM_NAM {
        meta.set_title(text);
    } else if box_type == MP4_ATOM_ART {
        meta.set_artist(text);
        state.artist_primary = true;
    } else if box_type == MP4_ATOM_AART {
        meta.set_album_artist(text);
        if !state.artist_primary && meta.artist_len == 0 {
            meta.set_artist(text);
        }
    } else if box_type == MP4_ATOM_ALB {
        meta.set_album(text);
    } else if box_type == MP4_ATOM_DAY {
        meta.set_year(text);
    } else if box_type == MP4_ATOM_GEN {
        meta.set_genre(text);
        state.has_gen_atom = true;
    } else if box_type == MP4_ATOM_CMT {
        meta.set_comment(text);
    } else if box_type == MP4_ATOM_TOO {
        meta.set_encoder(text);
    }
}

fn mp4_handle_ilst_pair(
    src:      const u8[:],
    box_type: u32,
    dbox:     Mp4Box,
    dtype:    u32,
    bag:      TagBag&,
    meta:     TagMeta&,
) {
    let val = src[dbox.payload_start + 8..dbox.end];
    var num:     u16       = 0;
    var tot:     u16       = 0;
    var txt_buf: u8[..512] = [];
    if dtype != MP4_DTYPE_UTF8 && dtype != MP4_DTYPE_UTF16 && val.len >= 4 {
        let n_val, _ = read_u16be(val, 2);
        num = n_val;
        if val.len >= 6 {
            let t_val, _ = read_u16be(val, 4);
            tot = t_val;
        }
        var pair_buf: u8[..32] = [];
        mp4_format_u16_pair(num, tot, pair_buf);
        let key: const u8[:] = if box_type == MP4_ATOM_TRKN { "trkn" } else { "disk" };
        let _ = bag.set_text(key, pair_buf[..]);
    } else if mp4_decode_data_text(src, dbox, txt_buf) {
        let key: const u8[:] = if box_type == MP4_ATOM_TRKN { "trkn" } else { "disk" };
        let _ = bag.set_text(key, txt_buf[..]);
        num, tot = mp4_parse_u16_pair_text(txt_buf[..]);
    }
    if box_type == MP4_ATOM_TRKN {
        if num > 0 { meta.track_num = num; meta.found = true; }
        if tot > 0 { meta.track_total = tot; meta.found = true; }
    } else {
        if num > 0 { meta.disc_num = num; meta.found = true; }
        if tot > 0 { meta.disc_total = tot; meta.found = true; }
    }
}

fn mp4_handle_gnre_or_tmpo(
    src:      const u8[:],
    box_type: u32,
    dbox:     Mp4Box,
    dtype:    u32,
    bag:      TagBag&,
    meta:     TagMeta&,
    state:    Mp4IlstState&,
) {
    let val = src[dbox.payload_start + 8..dbox.end];
    if box_type == MP4_ATOM_GNRE {
        if dtype != MP4_DTYPE_UTF8 && val.len >= 2 {
            let idx, _ = read_u16be(val, 0);
            if idx >= 1 && (idx as i64) <= 148 {
                let gstr = MP4_ID3V1_GENRES[(idx as i64) - 1];
                if !state.has_gen_atom {
                    meta.set_genre(gstr);
                    meta.found = true;
                }
                let _, has_gen = bag.get_text("©gen");
                if !has_gen {
                    let _ = bag.set_text("GENRE", gstr);
                }
            }
        }
        return;
    }

    var bpm:     u16       = 0;
    var txt_buf: u8[..512] = [];
    if dtype != MP4_DTYPE_UTF8 && dtype != MP4_DTYPE_UTF16 {
        if val.len == 1 {
            bpm = val[0];
        } else if val.len >= 2 {
            let b_val, _ = read_u16be(val, 0);
            bpm = b_val;
        }
    } else if mp4_decode_data_text(src, dbox, txt_buf) {
        let p1, _ = mp4_parse_u16_pair_text(txt_buf[..]);
        bpm = p1;
    }
    if bpm > 0 {
        var bbuf: u8[..32] = [];
        mp4_format_u16_pair(bpm, 0, bbuf);
        let _ = bag.set_text("tmpo", bbuf[..]);
        meta.bpm = bpm;
        meta.found = true;
    }
}

fn mp4_parse_ilst<B>(
    src:       const u8[:],
    ilst:      Mp4Box,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     Mp4IlstState&,
) {
    var p = ilst.payload_start;
    while p < ilst.end {
        let item, st = mp4_next_box(src, p, ilst.end, Mp4BoundsMode.Nested);
        guard st.ok() else { break; }
        p = item.end;
        if item.box_type == MP4_ATOM_FREE {
            mp4_handle_freeform_item(src, item, bag);
            continue;
        }
        var cp = item.payload_start;
        while cp < item.end {
            let dbox, dst = mp4_next_box(src, cp, item.end, Mp4BoundsMode.Nested);
            guard dst.ok() else { break; }
            cp = dbox.end;
            guard dbox.box_type == MP4_BOX_DATA && dbox.end - dbox.payload_start >= 8 else { continue; }
            let dtype_raw, _ = read_u32be(src, dbox.payload_start);
            let dtype = dtype_raw & 0x00FFFFFF;
            if item.box_type == MP4_ATOM_COVR {
                mp4_handle_covr_data(src, dbox, dtype, bag, meta, cover_out, state);
            } else if item.box_type == MP4_ATOM_TRKN || item.box_type == MP4_ATOM_DISK {
                mp4_handle_ilst_pair(src, item.box_type, dbox, dtype, bag, meta);
            } else if item.box_type == MP4_ATOM_GNRE || item.box_type == MP4_ATOM_TMPO {
                mp4_handle_gnre_or_tmpo(src, item.box_type, dbox, dtype, bag, meta, state);
            } else {
                var txt: u8[..512] = [];
                if mp4_decode_data_text(src, dbox, txt) {
                    mp4_apply_ilst_text(item.box_type, txt[..], bag, meta, state);
                }
            }
        }
    }
}

fn mp4_is_box_chain(src: const u8[:], start: i64, end: i64) -> bool {
    let first, st = mp4_next_box(src, start, end, Mp4BoundsMode.Nested);
    guard st.ok() else { return false; }
    if first.box_type == MP4_BOX_HDLR
        || first.box_type == MP4_BOX_ILST
        || first.box_type == MP4_BOX_FREE
        || first.box_type == MP4_BOX_SKIP
        || first.box_type == MP4_BOX_PITM
        || first.box_type == MP4_BOX_IINF
    {
        return true;
    }
    if first.end < end {
        let _, st2 = mp4_next_box(src, first.end, end, Mp4BoundsMode.Nested);
        return st2.ok();
    }
    return false;
}

fn mp4_meta_children_start(src: const u8[:], meta_box: Mp4Box) -> i64, bool {
    let plen = meta_box.end - meta_box.payload_start;
    if plen >= 12 && mp4_is_box_chain(src, meta_box.payload_start + MP4_FULLBOX_HDR_SIZE, meta_box.end) {
        return meta_box.payload_start + MP4_FULLBOX_HDR_SIZE, true;
    }
    if mp4_is_box_chain(src, meta_box.payload_start, meta_box.end) {
        return meta_box.payload_start, true;
    }
    return meta_box.end, false;
}

fn mp4_parse_meta_tags<B>(
    src:       const u8[:],
    meta_box:  Mp4Box,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     Mp4IlstState&,
) {
    var p, ok_chain = mp4_meta_children_start(src, meta_box);
    guard ok_chain else { return; }
    while p < meta_box.end {
        let child, st = mp4_next_box(src, p, meta_box.end, Mp4BoundsMode.Nested);
        guard st.ok() else { break; }
        if child.box_type == MP4_BOX_ILST {
            mp4_parse_ilst(src, child, bag, meta, cover_out, state);
        }
        p = child.end;
    }
}

fn mp4_parse_udta_tags<B>(
    src:       const u8[:],
    udta_box:  Mp4Box,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     Mp4IlstState&,
) {
    var p = udta_box.payload_start;
    while p < udta_box.end {
        let child, st = mp4_next_box(src, p, udta_box.end, Mp4BoundsMode.Nested);
        guard st.ok() else { break; }
        if child.box_type == MP4_BOX_META {
            mp4_parse_meta_tags(src, child, bag, meta, cover_out, state);
        }
        p = child.end;
    }
}

// Parses a complete ISO BMFF `moov` box into `bag`, `meta`, and `cover_out`.
//
// Example:
//   let st = mp4_read_moov(moov_bytes, bag, meta, cover);
fn mp4_read_moov<B>(
    moov_box:  const u8[:],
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

    guard moov_box.len >= MP4_BOX_HDR_SIZE else { return Status.NeedMore; }
    let root, st = mp4_peek_box_header(moov_box, 0, moov_box.len, Mp4BoundsMode.TopLevel);
    guard st.ok() else { return st; }
    guard root.box_type == MP4_BOX_MOOV else { return Status.InvalidFormat; }
    if root.box_size > moov_box.len {
        return Status.NeedMore;
    }

    var best_audio = Mp4AudioInfo { .. };
    var movie_dur_ms: u64 = 0;
    var ilst_state = Mp4IlstState { .. };

    var p = root.payload_start;
    while p < root.end {
        let child, cst = mp4_next_box(moov_box, p, root.end, Mp4BoundsMode.Nested);
        guard cst.ok() else { return Status.CorruptedData; }
        if child.box_type == MP4_BOX_MVHD {
            let ts, dur, ok_mv = mp4_read_versioned_ts_dur(moov_box, child);
            if ok_mv && ts > 0 && dur > 0 {
                movie_dur_ms = mp4_scale_duration_ms(dur, ts);
            }
        } else if child.box_type == MP4_BOX_TRAK {
            mp4_parse_trak(moov_box, child, best_audio, meta);
        } else if child.box_type == MP4_BOX_UDTA {
            mp4_parse_udta_tags(moov_box, child, bag, meta, cover_out, ilst_state);
        } else if child.box_type == MP4_BOX_META {
            mp4_parse_meta_tags(moov_box, child, bag, meta, cover_out, ilst_state);
        }
        p = child.end;
    }
    if movie_dur_ms > 0 {
        meta.duration_ms = movie_dur_ms;
    } else if best_audio.duration_ms > 0 {
        meta.duration_ms = best_audio.duration_ms;
    }
    if best_audio.valid {
        meta.sample_rate_hz = best_audio.sample_rate_hz;
        meta.channels = best_audio.channels;
        meta.bit_depth = best_audio.bit_depth;
        if best_audio.avg_bitrate > 0 {
            meta.bitrate_kbps = best_audio.avg_bitrate / 1000;
        } else if best_audio.max_bitrate > 0 {
            meta.bitrate_kbps = best_audio.max_bitrate / 1000;
        }
        meta.found = true;
    }
    meta.container = ContainerKind.Mp4;
    committed = true;
    return Status.Ok;
}

fn mp4_is_top_box(t: u32) -> bool {
    return t == MP4_BOX_FTYP || t == MP4_BOX_STYP || t == MP4_BOX_MOOV
        || t == MP4_BOX_MOOF || t == MP4_BOX_SIDX || t == MP4_BOX_MDAT
        || t == MP4_BOX_FREE || t == MP4_BOX_SKIP || t == MP4_BOX_WIDE
        || t == MP4_BOX_META || t == MP4_BOX_UUID;
}

// Probes an MP4/M4A/ISO BMFF prefix `head` (of total `file_size`), extracting tags when `moov`
// is present or returning `Status.NeedRange` with `range_req` when `moov` lies beyond `head.len`.
//
// Example:
//   let st = mp4_probe_tags(head, total_len, meta, req, bag, cover);
fn mp4_probe_tags<B>(
    head:      const u8[:],
    file_size: i64,
    meta:      TagMeta&,
    range_req: RangeReq&,
    bag:       TagBag&,
    cover_out: B&,
) -> Status {
    range_req = RangeReq { .. };
    bag.clear();
    meta.clear();
    cover_out.resize(0);
    var committed = false;
    defer if !committed {
        bag.clear();
        meta.clear();
        cover_out.resize(0);
    }

    if head.len < MP4_BOX_HDR_SIZE {
        if file_size >= 0 && file_size < MP4_BOX_HDR_SIZE && head.len == file_size {
            return Status.InvalidFormat;
        }
        return Status.NeedMore;
    }

    var pos: i64 = 0;
    while pos < head.len {
        let box, st = mp4_peek_box_header(head, pos, head.len, Mp4BoundsMode.TopLevel);
        guard st.ok() else {
            if pos == 0 && st == Status.CorruptedData {
                return Status.InvalidFormat;
            }
            return st;
        }
        if pos == 0 {
            guard mp4_is_top_box(box.box_type) else { return Status.InvalidFormat; }
            if (box.box_type == MP4_BOX_FTYP || box.box_type == MP4_BOX_STYP)
                && box.box_size <= head.len - pos
            {
                let plen = box.end - box.payload_start;
                guard plen >= 8 && (plen - 8) % 4 == 0 else { return Status.InvalidFormat; }
            }
        }

        if box.box_type == MP4_BOX_MOOV {
            guard box.box_size <= MP4_MAX_MOOV_BYTES else { return Status.UnsupportedFormat; }
            if file_size > 0 && pos + box.box_size > file_size {
                return Status.CorruptedData;
            }
            if pos + box.box_size > head.len {
                range_req = RangeReq { offset: pos, length: box.box_size, valid: true };
                return Status.NeedRange;
            }
            let mst = mp4_read_moov(head[pos..pos + box.box_size], bag, meta, cover_out);
            guard mst.ok() else { return mst; }
            committed = true;
            return Status.Ok;
        }

        let next_pos = pos + box.box_size;
        if file_size > 0 && next_pos > file_size {
            return Status.CorruptedData;
        }
        if next_pos >= head.len {
            if file_size > 0 && next_pos < file_size {
                let rem = file_size - next_pos;
                let req_len = if rem <= MP4_MAX_MOOV_BYTES { rem } else { 16 };
                range_req = RangeReq { offset: next_pos, length: req_len, valid: true };
                return Status.NeedRange;
            }
            if file_size < 0 && next_pos > head.len {
                range_req = RangeReq { offset: next_pos, length: 65536, valid: true };
                return Status.NeedRange;
            }
            break;
        }
        pos = next_pos;
    }

    if file_size > 0 && head.len < file_size {
        let rem = file_size - head.len;
        let req_len = if rem <= MP4_MAX_MOOV_BYTES { rem } else { 16 };
        range_req = RangeReq { offset: head.len, length: req_len, valid: true };
        return Status.NeedRange;
    }
    return Status.InvalidFormat;
}

checkfree fn mp4_is_heif_brand(b: u32) -> bool {
    return b == MP4_BRAND_HEIC || b == MP4_BRAND_HEIX
        || b == MP4_BRAND_HEVC || b == MP4_BRAND_HEVX
        || b == MP4_BRAND_AVIF || b == MP4_BRAND_AVIS
        || b == MP4_BRAND_MIF1 || b == MP4_BRAND_MSF1;
}

fn mp4_ftyp_has_heif(src: const u8[:], ftyp: Mp4Box) -> bool {
    let plen = ftyp.end - ftyp.payload_start;
    guard plen >= 8 && (plen - 8) % 4 == 0 else { return false; }
    let maj, _ = read_u32be(src, ftyp.payload_start);
    if mp4_is_heif_brand(maj) { return true; }
    var off = ftyp.payload_start + 8;
    while off + 4 <= ftyp.end {
        let cb, _ = read_u32be(src, off);
        if mp4_is_heif_brand(cb) { return true; }
        off += 4;
    }
    return false;
}

fn mp4_read_nbytes_u64(src: const u8[:], pos: i64&, sz: i64) -> u64, bool {
    if sz == 0 { return 0, true; }
    if sz == 4 {
        let v, ok = read_u32be(src, pos);
        guard ok else { return 0, false; }
        pos += 4;
        return v, true;
    }
    if sz == 8 {
        let v, ok = read_u64be(src, pos);
        guard ok else { return 0, false; }
        pos += 8;
        return v, true;
    }
    return 0, false;
}

fn mp4_heif_parse_iinf(src: const u8[:], iinf: Mp4Box) -> u32, bool {
    let ps = iinf.payload_start;
    let plen = iinf.end - ps;
    guard plen >= MP4_FULLBOX_HDR_SIZE + 2 else { return 0, false; }
    let ver = src[ps];
    var p = ps + MP4_FULLBOX_HDR_SIZE;
    var count: i64 = 0;
    if ver == 0 {
        let c16, _ = read_u16be(src, p);
        count = c16;
        p += 2;
    } else {
        guard plen >= MP4_FULLBOX_HDR_SIZE + 4 else { return 0, false; }
        let c32, _ = read_u32be(src, p);
        count = c32;
        p += 4;
    }
    for _ in count {
        guard p < iinf.end else { break; }
        let infe, st = mp4_next_box(src, p, iinf.end, Mp4BoundsMode.Nested);
        guard st.ok() else { break; }
        p = infe.end;
        guard infe.box_type == MP4_BOX_INFE else { continue; }
        let ilen = infe.end - infe.payload_start;
        guard ilen >= MP4_FULLBOX_HDR_SIZE + 6 else { continue; }
        let iver = src[infe.payload_start];
        if iver == 2 && ilen >= 12 {
            let iid, _ = read_u16be(src, infe.payload_start + 4);
            let itype, _ = read_u32be(src, infe.payload_start + 8);
            if itype == MP4_BOX_EXIF {
                return iid, true;
            }
        } else if iver == 3 && ilen >= 14 {
            let iid, _ = read_u32be(src, infe.payload_start + 4);
            let itype, _ = read_u32be(src, infe.payload_start + 10);
            if itype == MP4_BOX_EXIF {
                return iid, true;
            }
        }
    }
    return 0, false;
}

struct Mp4IspeProp {
    width:  u32 = 0,
    height: u32 = 0,
}

fn mp4_heif_parse_iprp(
    src:         const u8[:],
    iprp:        Mp4Box,
    primary_id:  u32,
    has_primary: bool,
    width:       u32&,
    height:      u32&,
) {
    var props:   Mp4IspeProp[..64] = [];
    var first_w: u32               = 0;
    var first_h: u32               = 0;
    var ipma_box = Mp4Box { .. };
    var has_ipma = false;

    var p = iprp.payload_start;
    while p < iprp.end {
        let child, st = mp4_next_box(src, p, iprp.end, Mp4BoundsMode.Nested);
        guard st.ok() else { break; }
        p = child.end;
        if child.box_type == MP4_BOX_IPCO {
            var cp = child.payload_start;
            while cp < child.end {
                let prop, pst = mp4_next_box(src, cp, child.end, Mp4BoundsMode.Nested);
                guard pst.ok() else { break; }
                cp = prop.end;
                var dims = Mp4IspeProp { .. };
                if prop.box_type == MP4_BOX_ISPE && prop.end - prop.payload_start >= 12 {
                    let iw, _ = read_u32be(src, prop.payload_start + 4);
                    let ih, _ = read_u32be(src, prop.payload_start + 8);
                    dims.width = iw;
                    dims.height = ih;
                    if first_w == 0 && dims.width > 0 && dims.height > 0 {
                        first_w = dims.width;
                        first_h = dims.height;
                    }
                }
                if props.len < props.cap {
                    props.push(dims);
                }
            }
        } else if child.box_type == MP4_BOX_IPMA {
            has_ipma = true;
            ipma_box = child;
        }
    }

    if has_ipma && has_primary && props.len > 0 {
        let ps = ipma_box.payload_start;
        let plen = ipma_box.end - ps;
        if plen >= 8 {
            let ver = src[ps];
            let flags = src[ps + 3];
            let entries, _ = read_u32be(src, ps + 4);
            var mp = ps + 8;
            for _ in entries {
                var iid: u32 = 0;
                var ac:  i64 = 0;
                if ver < 1 {
                    guard mp + 3 <= ipma_box.end else { break; }
                    let id16, _ = read_u16be(src, mp);
                    iid = id16;
                    ac = src[mp + 2];
                    mp += 3;
                } else {
                    guard mp + 5 <= ipma_box.end else { break; }
                    let id32, _ = read_u32be(src, mp);
                    iid = id32;
                    ac = src[mp + 4];
                    mp += 5;
                }
                for _ in ac {
                    var pidx: i64 = 0;
                    if (flags & 1) != 0 {
                        guard mp + 2 <= ipma_box.end else { break; }
                        let raw16, _ = read_u16be(src, mp);
                        pidx = raw16 & 0x7FFF;
                        mp += 2;
                    } else {
                        guard mp < ipma_box.end else { break; }
                        pidx = src[mp] & 0x7F;
                        mp += 1;
                    }
                    if iid == primary_id && pidx >= 1 && pidx <= props.len {
                        let d = props[pidx - 1];
                        if d.width > 0 && d.height > 0 {
                            width = d.width;
                            height = d.height;
                            return;
                        }
                    }
                }
            }
        }
    }
    if first_w > 0 && first_h > 0 {
        width = first_w;
        height = first_h;
    }
}

fn mp4_heif_parse_iloc(
    src:        const u8[:],
    iloc:       Mp4Box,
    target_id:  u32,
    idat_start: i64,
    has_idat:   bool,
) -> i64, i64, bool {
    let ps = iloc.payload_start;
    let plen = iloc.end - ps;
    guard plen >= 8 else { return 0, 0, false; }
    let ver = src[ps];
    guard ver <= 2 else { return 0, 0, false; }
    let off_sz:  i64 = (src[ps + 4] >> 4) & 0x0F;
    let len_sz:  i64 = src[ps + 4] & 0x0F;
    let base_sz: i64 = (src[ps + 5] >> 4) & 0x0F;
    let idx_sz:  i64 = if ver == 1 || ver == 2 { src[ps + 5] & 0x0F } else { 0 };
    guard (off_sz == 0 || off_sz == 4 || off_sz == 8)
        && (len_sz == 0 || len_sz == 4 || len_sz == 8)
        && (base_sz == 0 || base_sz == 4 || base_sz == 8)
        && (idx_sz == 0 || idx_sz == 4 || idx_sz == 8) else {
        return 0, 0, false;
    }

    var p = ps + 6;
    var item_count: i64 = 0;
    if ver < 2 {
        let c16, ok = read_u16be(src, p);
        guard ok else { return 0, 0, false; }
        item_count = c16;
        p += 2;
    } else {
        let c32, ok = read_u32be(src, p);
        guard ok else { return 0, 0, false; }
        item_count = c32;
        p += 4;
    }

    for _ in item_count {
        guard p < iloc.end else { break; }
        var iid: u32 = 0;
        if ver < 2 {
            let id16, ok = read_u16be(src, p);
            guard ok else { return 0, 0, false; }
            iid = id16;
            p += 2;
        } else {
            let id32, ok = read_u32be(src, p);
            guard ok else { return 0, 0, false; }
            iid = id32;
            p += 4;
        }
        var cm: u16 = 0;
        if ver == 1 || ver == 2 {
            let cm_raw, ok = read_u16be(src, p);
            guard ok else { return 0, 0, false; }
            cm = cm_raw & 0x0F;
            p += 2;
        }
        guard p + 2 <= iloc.end else { return 0, 0, false; }
        p += 2; // data_reference_index
        let base_off, ok_b = mp4_read_nbytes_u64(src, p, base_sz);
        guard ok_b else { return 0, 0, false; }
        let ext_cnt, ok_e = read_u16be(src, p);
        guard ok_e else { return 0, 0, false; }
        p += 2;

        for ext_i in ext_cnt {
            let _, ok_i = mp4_read_nbytes_u64(src, p, idx_sz);
            guard ok_i else { return 0, 0, false; }
            let ext_off, ok_o = mp4_read_nbytes_u64(src, p, off_sz);
            guard ok_o else { return 0, 0, false; }
            let ext_len, ok_l = mp4_read_nbytes_u64(src, p, len_sz);
            guard ok_l else { return 0, 0, false; }
            if iid == target_id && ext_i == 0 {
                guard base_off <= MP4_MAX_I64_U64 && ext_off <= MP4_MAX_I64_U64 && ext_len <= MP4_MAX_I64_U64 else {
                    return 0, 0, false;
                }
                let bo = base_off as! i64;
                let eo = ext_off as! i64;
                guard bo <= src.len && eo <= src.len - bo else { return 0, 0, false; }
                var total_off = bo + eo;
                if cm == 1 {
                    guard has_idat && idat_start <= src.len - total_off else { return 0, 0, false; }
                    total_off += idat_start;
                } else if cm != 0 {
                    return 0, 0, false;
                }
                let elen = ext_len as! i64;
                guard total_off <= src.len && elen <= src.len - total_off else {
                    return 0, 0, false;
                }
                return total_off, elen, true;
            }
        }
    }
    return 0, 0, false;
}

// Extracts HEIF / AVIF primary dimensions (`ispe`) and TIFF EXIF byte range (`exif_off`, `exif_len`).
//
// Example:
//   let info, st = mp4_extract_heif_exif(heic_bytes);
fn mp4_extract_heif_exif(src: const u8[:]) -> Mp4HeifInfo, Status {
    guard src.len >= MP4_BOX_HDR_SIZE else { return Mp4HeifInfo { .. }, Status.NeedMore; }
    var pos: i64 = 0;
    var is_heif = false;
    var has_meta = false;
    var meta_box = Mp4Box { .. };
    while pos < src.len {
        let box, st = mp4_next_box(src, pos, src.len, Mp4BoundsMode.TopLevel);
        guard st.ok() else {
            if pos == 0 && st == Status.CorruptedData { return Mp4HeifInfo { .. }, Status.InvalidFormat; }
            return Mp4HeifInfo { .. }, st;
        }
        if box.box_type == MP4_BOX_FTYP {
            is_heif = mp4_ftyp_has_heif(src, box);
        } else if box.box_type == MP4_BOX_META {
            has_meta = true;
            meta_box = box;
        }
        pos = box.end;
    }
    guard is_heif && has_meta else { return Mp4HeifInfo { .. }, Status.InvalidFormat; }
    return mp4_resolve_heif_meta(src, meta_box);
}

fn mp4_resolve_heif_meta(src: const u8[:], meta_box: Mp4Box) -> Mp4HeifInfo, Status {
    var p, ok_chain = mp4_meta_children_start(src, meta_box);
    guard ok_chain else { return Mp4HeifInfo { .. }, Status.CorruptedData; }

    var has_primary = false;
    var primary_id: u32 = 0;
    var has_exif_id = false;
    var exif_id: u32 = 0;
    var has_iprp = false;
    var iprp_box = Mp4Box { .. };
    var has_iloc = false;
    var iloc_box = Mp4Box { .. };
    var has_idat = false;
    var idat_start: i64 = 0;
    var info = Mp4HeifInfo { .. };

    while p < meta_box.end {
        let child, st = mp4_next_box(src, p, meta_box.end, Mp4BoundsMode.Nested);
        guard st.ok() else { return Mp4HeifInfo { .. }, Status.CorruptedData; }
        p = child.end;
        let clen = child.end - child.payload_start;
        if child.box_type == MP4_BOX_PITM && clen >= 6 {
            let ver = src[child.payload_start];
            if ver == 0 {
                let id16, _ = read_u16be(src, child.payload_start + 4);
                primary_id = id16;
                has_primary = true;
            } else if clen >= 8 {
                let id32, _ = read_u32be(src, child.payload_start + 4);
                primary_id = id32;
                has_primary = true;
            }
        } else if child.box_type == MP4_BOX_IINF {
            exif_id, has_exif_id = mp4_heif_parse_iinf(src, child);
        } else if child.box_type == MP4_BOX_IPRP {
            has_iprp = true;
            iprp_box = child;
        } else if child.box_type == MP4_BOX_ILOC {
            has_iloc = true;
            iloc_box = child;
        } else if child.box_type == MP4_BOX_IDAT {
            has_idat = true;
            idat_start = child.payload_start;
        } else if child.box_type == MP4_BOX_ISPE && clen >= 12 && info.width == 0 {
            let iw, _ = read_u32be(src, child.payload_start + 4);
            let ih, _ = read_u32be(src, child.payload_start + 8);
            info.width = iw;
            info.height = ih;
        }
    }

    if has_iprp {
        mp4_heif_parse_iprp(src, iprp_box, primary_id, has_primary, info.width, info.height);
    }
    if has_exif_id && has_iloc {
        let raw_off, raw_len, ok_loc = mp4_heif_parse_iloc(src, iloc_box, exif_id, idat_start, has_idat);
        guard ok_loc && raw_len >= 4 else { return Mp4HeifInfo { .. }, Status.CorruptedData; }
        let skip32, _ = read_u32be(src, raw_off);
        let skip: i64 = skip32;
        guard skip <= raw_len - 4 else { return Mp4HeifInfo { .. }, Status.CorruptedData; }
        let tiff_off = raw_off + 4 + skip;
        let tiff_len = raw_len - 4 - skip;
        guard tiff_len >= 8 && tiff_off >= 0 && tiff_off + tiff_len <= src.len else {
            return Mp4HeifInfo { .. }, Status.CorruptedData;
        }
        let sig, _ = read_u32be(src, tiff_off);
        guard sig == 0x4D4D002A || sig == 0x49492A00 else {
            return Mp4HeifInfo { .. }, Status.CorruptedData;
        }
        info.exif_off = tiff_off;
        info.exif_len = tiff_len;
        info.has_exif = true;
    }
    return info, Status.Ok;
}

fn mp4_bag_pick(
    bag: const TagBag&,
    k0:  const u8[:],
    k1:  const u8[:],
    k2:  const u8[:] = "",
    k3:  const u8[:] = "",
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
    return "";
}

fn mp4_is_mapped_key(k: const u8[:]) -> bool {
    return ascii_ieq(k, "©nam") || ascii_ieq(k, "\xa9nam") || ascii_ieq(k, "TITLE") || ascii_ieq(k, "TIT2")
        || ascii_ieq(k, "©ART") || ascii_ieq(k, "\xa9ART") || ascii_ieq(k, "ARTIST") || ascii_ieq(k, "TPE1")
        || ascii_ieq(k, "aART") || ascii_ieq(k, "ALBUMARTIST") || ascii_ieq(k, "ALBUM ARTIST") || ascii_ieq(k, "ALBUM_ARTIST") || ascii_ieq(k, "TPE2")
        || ascii_ieq(k, "©alb") || ascii_ieq(k, "\xa9alb") || ascii_ieq(k, "ALBUM") || ascii_ieq(k, "TALB")
        || ascii_ieq(k, "©gen") || ascii_ieq(k, "\xa9gen") || ascii_ieq(k, "GENRE") || ascii_ieq(k, "TCON")
        || ascii_ieq(k, "©day") || ascii_ieq(k, "\xa9day") || ascii_ieq(k, "DATE") || ascii_ieq(k, "YEAR") || ascii_ieq(k, "TDRC") || ascii_ieq(k, "TYER")
        || ascii_ieq(k, "©cmt") || ascii_ieq(k, "\xa9cmt") || ascii_ieq(k, "COMMENT") || ascii_ieq(k, "COMM")
        || ascii_ieq(k, "©too") || ascii_ieq(k, "\xa9too") || ascii_ieq(k, "ENCODER") || ascii_ieq(k, "TENC")
        || ascii_ieq(k, "trkn") || ascii_ieq(k, "TRACKNUMBER") || ascii_ieq(k, "TRCK")
        || ascii_ieq(k, "disk") || ascii_ieq(k, "DISCNUMBER") || ascii_ieq(k, "TPOS")
        || ascii_ieq(k, "tmpo") || ascii_ieq(k, "BPM") || ascii_ieq(k, "TBPM");
}

fn mp4_key_to_fourcc(k: const u8[:]) -> u32, bool {
    if k.len == 5 && k[0] == 0xC2 && k[1] == 0xA9 {
        let w: u32 = (0xA9 << 24) | ((k[2] as u32) << 16) | ((k[3] as u32) << 8) | k[4];
        return w, true;
    }
    if k.len == 4 && k[0] >= 0x20 && k[1] >= 0x20 && k[2] >= 0x20 && k[3] >= 0x20 {
        let w, _ = read_u32be(k, 0);
        return w, true;
    }
    return 0, false;
}

fn mp4_split_freeform_key(k: const u8[:]) -> const u8[:], const u8[:], bool {
    guard k.len > 5 && k[0] == '-' && k[1] == '-' && k[2] == '-' && k[3] == '-' && k[4] == ':' else {
        return "", "", false;
    }
    let rest = k[5..];
    for i in rest.len {
        if rest[i] == ':' {
            guard i > 0 && i + 1 < rest.len else { return "", "", false; }
            return rest[..i], rest[i + 1..], true;
        }
    }
    return "com.apple.iTunes", rest, true;
}

fn mp4_emit_data_atom<B>(atom: u32, dtype: u32, payload: const u8[:], out: B&) -> bool {
    let total = 24 + payload.len;
    guard total <= out.cap - out.len else { return false; }
    let _ = write_u32be(out, total as! u32);
    let _ = write_u32be(out, atom);
    let _ = write_u32be(out, (16 + payload.len) as! u32);
    let _ = write_u32be(out, MP4_BOX_DATA);
    let _ = write_u32be(out, dtype);
    let _ = write_u32be(out, 0);
    if payload.len > 0 {
        out.append(payload);
    }
    return true;
}

fn mp4_emit_freeform_atom<B>(
    mean_s: const u8[:],
    name_s: const u8[:],
    val_s:  const u8[:],
    out:    B&,
) -> bool {
    let total = 48 + mean_s.len + name_s.len + val_s.len;
    guard total <= out.cap - out.len else { return false; }
    let _ = write_u32be(out, total as! u32);
    let _ = write_u32be(out, MP4_ATOM_FREE);
    let _ = write_u32be(out, (12 + mean_s.len) as! u32);
    let _ = write_u32be(out, MP4_BOX_MEAN);
    let _ = write_u32be(out, 0);
    out.append(mean_s);
    let _ = write_u32be(out, (12 + name_s.len) as! u32);
    let _ = write_u32be(out, MP4_BOX_NAME);
    let _ = write_u32be(out, 0);
    out.append(name_s);
    let _ = write_u32be(out, (16 + val_s.len) as! u32);
    let _ = write_u32be(out, MP4_BOX_DATA);
    let _ = write_u32be(out, MP4_DTYPE_UTF8);
    let _ = write_u32be(out, 0);
    out.append(val_s);
    return true;
}

fn mp4_emit_free_box<B>(size: i64, out: B&) -> bool {
    if size == 0 { return true; }
    guard size >= MP4_BOX_HDR_SIZE && size <= out.cap - out.len else { return false; }
    let _ = write_u32be(out, size as! u32);
    let _ = write_u32be(out, MP4_BOX_FREE);
    for _ in size - MP4_BOX_HDR_SIZE {
        out.push(0);
    }
    return true;
}

fn mp4_pick_text(
    meta_s: const u8[:],
    bag:    const TagBag&,
    k0:     const u8[:],
    k1:     const u8[:],
    k2:     const u8[:] = "",
    k3:     const u8[:] = "",
) -> const u8[:] {
    if meta_s.len > 0 { return meta_s; }
    return mp4_bag_pick(bag, k0, k1, k2, k3);
}

fn mp4_pick_pair(
    m_num: u16,
    m_tot: u16,
    bag:   const TagBag&,
    k0:    const u8[:],
    k1:    const u8[:],
    k2:    const u8[:],
) -> u16, u16 {
    if m_num > 0 || m_tot > 0 { return m_num, m_tot; }
    let s = mp4_bag_pick(bag, k0, k1, k2);
    if s.len > 0 { return mp4_parse_u16_pair_text(s); }
    return 0, 0;
}

fn mp4_calc_ilst_size(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
) -> i64 {
    var sz: i64 = 8;
    let s_nam = mp4_pick_text(meta.title_slice(), bag, "©nam", "\xa9nam", "TITLE", "TIT2");
    let s_art = mp4_pick_text(meta.artist_slice(), bag, "©ART", "\xa9ART", "ARTIST", "TPE1");
    let s_aart = mp4_pick_text(meta.album_artist_slice(), bag, "aART", "ALBUMARTIST", "ALBUM ARTIST", "TPE2");
    let s_alb = mp4_pick_text(meta.album_slice(), bag, "©alb", "\xa9alb", "ALBUM", "TALB");
    let s_gen = mp4_pick_text(meta.genre_slice(), bag, "©gen", "\xa9gen", "GENRE", "TCON");
    let s_day = mp4_pick_text(meta.year_slice(), bag, "©day", "\xa9day", "DATE", "TDRC");
    let s_cmt = mp4_pick_text(meta.comment_slice(), bag, "©cmt", "\xa9cmt", "COMMENT", "COMM");
    let s_too = mp4_pick_text(meta.encoder_slice(), bag, "©too", "\xa9too", "ENCODER", "TENC");

    if s_nam.len > 0 { sz += 24 + s_nam.len; }
    if s_art.len > 0 { sz += 24 + s_art.len; }
    if s_aart.len > 0 { sz += 24 + s_aart.len; }
    if s_alb.len > 0 { sz += 24 + s_alb.len; }
    if s_gen.len > 0 { sz += 24 + s_gen.len; }
    if s_day.len > 0 { sz += 24 + s_day.len; }
    if s_cmt.len > 0 { sz += 24 + s_cmt.len; }
    if s_too.len > 0 { sz += 24 + s_too.len; }

    let tn, tt = mp4_pick_pair(meta.track_num, meta.track_total, bag, "trkn", "TRACKNUMBER", "TRCK");
    if tn > 0 || tt > 0 { sz += 32; }
    let dn, dt = mp4_pick_pair(meta.disc_num, meta.disc_total, bag, "disk", "DISCNUMBER", "TPOS");
    if dn > 0 || dt > 0 { sz += 30; }
    let bpm, _ = mp4_pick_pair(meta.bpm, 0, bag, "tmpo", "BPM", "TBPM");
    if bpm > 0 { sz += 26; }
    if cover_bytes.len > 0 { sz += 24 + cover_bytes.len; }

    if opts.preserve_unknown && !opts.strip_privacy {
        for i in bag.count() {
            let k = bag.key_at(i);
            let v = bag.val_at(i);
            if v.len == 0 || mp4_is_mapped_key(k) { continue; }
            let mean_s, name_s, is_ff = mp4_split_freeform_key(k);
            if is_ff {
                sz += 48 + mean_s.len + name_s.len + v.len;
            } else {
                let _, ok_4cc = mp4_key_to_fourcc(k);
                if ok_4cc {
                    sz += 24 + v.len;
                } else {
                    sz += 48 + 16 + k.len + v.len;
                }
            }
        }
    }
    return sz;
}

fn mp4_write_ilst<B>(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    ilst_sz:     i64,
    out:         B&,
) -> bool {
    guard ilst_sz <= out.cap - out.len else { return false; }
    let _ = write_u32be(out, ilst_sz as! u32);
    let _ = write_u32be(out, MP4_BOX_ILST);

    let s_nam = mp4_pick_text(meta.title_slice(), bag, "©nam", "\xa9nam", "TITLE", "TIT2");
    let s_art = mp4_pick_text(meta.artist_slice(), bag, "©ART", "\xa9ART", "ARTIST", "TPE1");
    let s_aart = mp4_pick_text(meta.album_artist_slice(), bag, "aART", "ALBUMARTIST", "ALBUM ARTIST", "TPE2");
    let s_alb = mp4_pick_text(meta.album_slice(), bag, "©alb", "\xa9alb", "ALBUM", "TALB");
    let s_gen = mp4_pick_text(meta.genre_slice(), bag, "©gen", "\xa9gen", "GENRE", "TCON");
    let s_day = mp4_pick_text(meta.year_slice(), bag, "©day", "\xa9day", "DATE", "TDRC");
    let s_cmt = mp4_pick_text(meta.comment_slice(), bag, "©cmt", "\xa9cmt", "COMMENT", "COMM");
    let s_too = mp4_pick_text(meta.encoder_slice(), bag, "©too", "\xa9too", "ENCODER", "TENC");

    if s_nam.len > 0 { guard mp4_emit_data_atom(MP4_ATOM_NAM, MP4_DTYPE_UTF8, s_nam, out) else { return false; } }
    if s_art.len > 0 { guard mp4_emit_data_atom(MP4_ATOM_ART, MP4_DTYPE_UTF8, s_art, out) else { return false; } }
    if s_aart.len > 0 { guard mp4_emit_data_atom(MP4_ATOM_AART, MP4_DTYPE_UTF8, s_aart, out) else { return false; } }
    if s_alb.len > 0 { guard mp4_emit_data_atom(MP4_ATOM_ALB, MP4_DTYPE_UTF8, s_alb, out) else { return false; } }
    if s_gen.len > 0 { guard mp4_emit_data_atom(MP4_ATOM_GEN, MP4_DTYPE_UTF8, s_gen, out) else { return false; } }
    if s_day.len > 0 { guard mp4_emit_data_atom(MP4_ATOM_DAY, MP4_DTYPE_UTF8, s_day, out) else { return false; } }
    if s_cmt.len > 0 { guard mp4_emit_data_atom(MP4_ATOM_CMT, MP4_DTYPE_UTF8, s_cmt, out) else { return false; } }
    if s_too.len > 0 { guard mp4_emit_data_atom(MP4_ATOM_TOO, MP4_DTYPE_UTF8, s_too, out) else { return false; } }

    let tn, tt = mp4_pick_pair(meta.track_num, meta.track_total, bag, "trkn", "TRACKNUMBER", "TRCK");
    if tn > 0 || tt > 0 {
        var trk: u8[8] = [0; 8];
        let _ = patch_u16be(trk[..], 2, tn);
        let _ = patch_u16be(trk[..], 4, tt);
        guard mp4_emit_data_atom(MP4_ATOM_TRKN, MP4_DTYPE_BINARY, trk[..], out) else { return false; }
    }
    let dn, dt = mp4_pick_pair(meta.disc_num, meta.disc_total, bag, "disk", "DISCNUMBER", "TPOS");
    if dn > 0 || dt > 0 {
        var dsk: u8[6] = [0; 6];
        let _ = patch_u16be(dsk[..], 2, dn);
        let _ = patch_u16be(dsk[..], 4, dt);
        guard mp4_emit_data_atom(MP4_ATOM_DISK, MP4_DTYPE_BINARY, dsk[..], out) else { return false; }
    }
    let bpm, _ = mp4_pick_pair(meta.bpm, 0, bag, "tmpo", "BPM", "TBPM");
    if bpm > 0 {
        var bb: u8[2] = [0; 2];
        let _ = patch_u16be(bb[..], 0, bpm);
        guard mp4_emit_data_atom(MP4_ATOM_TMPO, MP4_DTYPE_SINT, bb[..], out) else { return false; }
    }
    if cover_bytes.len > 0 {
        let eff_mime = if cover_mime == PictureMime.None { mp4_sniff_pic_mime(cover_bytes) } else { cover_mime };
        let dtype = match eff_mime {
            Jpeg => MP4_DTYPE_JPEG,
            Png => MP4_DTYPE_PNG,
            Bmp => MP4_DTYPE_BMP,
            _ => MP4_DTYPE_BINARY,
        };
        guard mp4_emit_data_atom(MP4_ATOM_COVR, dtype, cover_bytes, out) else { return false; }
    }
    if opts.preserve_unknown && !opts.strip_privacy {
        for i in bag.count() {
            let k = bag.key_at(i);
            let v = bag.val_at(i);
            if v.len == 0 || mp4_is_mapped_key(k) { continue; }
            let mean_s, name_s, is_ff = mp4_split_freeform_key(k);
            if is_ff {
                guard mp4_emit_freeform_atom(mean_s, name_s, v, out) else { return false; }
            } else {
                let cc, ok_4cc = mp4_key_to_fourcc(k);
                if ok_4cc {
                    guard mp4_emit_data_atom(cc, MP4_DTYPE_UTF8, v, out) else { return false; }
                } else {
                    guard mp4_emit_freeform_atom("com.apple.iTunes", k, v, out) else { return false; }
                }
            }
        }
    }
    return true;
}

fn mp4_write_meta_box<B>(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    ilst_sz:     i64,
    hdlr_pad:    i64,
    out:         B&,
) -> bool {
    let hdlr_sz = 33 + hdlr_pad;
    let total = 12 + hdlr_sz + ilst_sz;
    guard total <= out.cap - out.len else { return false; }
    let _ = write_u32be(out, total as! u32);
    let _ = write_u32be(out, MP4_BOX_META);
    let _ = write_u32be(out, 0);

    let _ = write_u32be(out, hdlr_sz as! u32);
    let _ = write_u32be(out, MP4_BOX_HDLR);
    let _ = write_u32be(out, 0);
    let _ = write_u32be(out, 0);
    let _ = write_u32be(out, MP4_HANDLER_MDIR);
    let _ = write_u32be(out, MP4_HANDLER_APPL);
    let _ = write_u32be(out, 0);
    let _ = write_u32be(out, 0);
    for _ in 1 + hdlr_pad {
        out.push(0);
    }
    return mp4_write_ilst(bag, meta, cover_mime, cover_bytes, opts, ilst_sz, out);
}

fn mp4_patch_stco_co64_box(
    buf:          u8[:],
    box:          Mp4Box,
    is_co64:      bool,
    old_moov_end: i64,
    delta:        i64,
) -> Status {
    let plen = box.end - box.payload_start;
    guard plen >= 8 else { return Status.CorruptedData; }
    let count_u, _ = read_u32be(buf, box.payload_start + 4);
    let count: i64 = count_u;
    let esize: i64 = if is_co64 { 8 } else { 4 };
    guard count <= (plen - 8) / esize else { return Status.CorruptedData; }
    var off = box.payload_start + 8;
    for _ in count {
        if !is_co64 {
            let v, _ = read_u32be(buf, off);
            let v_i64: i64 = v;
            if v_i64 >= old_moov_end {
                let nv = v_i64 + delta;
                guard nv >= 0 && nv <= 0xFFFFFFFF else { return Status.UnsupportedFormat; }
                let _ = patch_u32be(buf, off, nv as! u32);
            }
        } else {
            let v, _ = read_u64be(buf, off);
            if v <= MP4_MAX_I64_U64 && (v as! i64) >= old_moov_end {
                if delta >= 0 {
                    let add = delta as! u64;
                    guard v <= 0xFFFF_FFFF_FFFF_FFFF - add else { return Status.UnsupportedFormat; }
                    let _ = patch_u64be(buf, off, v + add);
                } else {
                    let sub = (-delta) as! u64;
                    guard v >= sub else { return Status.UnsupportedFormat; }
                    let _ = patch_u64be(buf, off, v - sub);
                }
            }
        }
        off += esize;
    }
    return Status.Ok;
}

fn mp4_patch_moov_offsets(
    buf:          u8[:],
    moov_start:   i64,
    moov_end:     i64,
    old_moov_end: i64,
    delta:        i64,
) -> Status {
    let moov, mst = mp4_next_box(buf, moov_start, moov_end, Mp4BoundsMode.Nested);
    guard mst.ok() else { return Status.CorruptedData; }
    var p = moov.payload_start;
    while p < moov.end {
        let trak, tst = mp4_next_box(buf, p, moov.end, Mp4BoundsMode.Nested);
        guard tst.ok() else { return Status.CorruptedData; }
        p = trak.end;
        if trak.box_type != MP4_BOX_TRAK { continue; }
        var tp = trak.payload_start;
        while tp < trak.end {
            let mdia, st1 = mp4_next_box(buf, tp, trak.end, Mp4BoundsMode.Nested);
            guard st1.ok() else { return Status.CorruptedData; }
            tp = mdia.end;
            if mdia.box_type != MP4_BOX_MDIA { continue; }
            var mp = mdia.payload_start;
            while mp < mdia.end {
                let minf, st2 = mp4_next_box(buf, mp, mdia.end, Mp4BoundsMode.Nested);
                guard st2.ok() else { return Status.CorruptedData; }
                mp = minf.end;
                if minf.box_type != MP4_BOX_MINF { continue; }
                var ip = minf.payload_start;
                while ip < minf.end {
                    let stbl, st3 = mp4_next_box(buf, ip, minf.end, Mp4BoundsMode.Nested);
                    guard st3.ok() else { return Status.CorruptedData; }
                    ip = stbl.end;
                    if stbl.box_type != MP4_BOX_STBL { continue; }
                    var sp = stbl.payload_start;
                    while sp < stbl.end {
                        let c, st4 = mp4_next_box(buf, sp, stbl.end, Mp4BoundsMode.Nested);
                        guard st4.ok() else { return Status.CorruptedData; }
                        sp = c.end;
                        if c.box_type == MP4_BOX_STCO || c.box_type == MP4_BOX_CO64 {
                            let pst = mp4_patch_stco_co64_box(
                                buf, c, c.box_type == MP4_BOX_CO64, old_moov_end, delta,
                            );
                            guard pst.ok() else { return pst; }
                        }
                    }
                }
            }
        }
    }
    return Status.Ok;
}

fn mp4_find_inplace_slot(
    src:          const u8[:],
    moov:         Mp4Box,
    base_meta_sz: i64,
) -> i64, i64, bool, bool {
    var udta_box = Mp4Box { .. };
    var has_udta = false;
    var moov_meta = Mp4Box { .. };
    var has_moov_meta = false;
    var p = moov.payload_start;
    while p < moov.end {
        let child, st = mp4_next_box(src, p, moov.end, Mp4BoundsMode.Nested);
        guard st.ok() else { return 0, 0, false, false; }
        if child.box_type == MP4_BOX_UDTA && !has_udta {
            has_udta = true;
            udta_box = child;
        } else if child.box_type == MP4_BOX_META && !has_moov_meta {
            has_moov_meta = true;
            moov_meta = child;
        }
        p = child.end;
    }

    if has_udta {
        var up = udta_box.payload_start;
        while up < udta_box.end {
            let uc, ust = mp4_next_box(src, up, udta_box.end, Mp4BoundsMode.Nested);
            guard ust.ok() else { break; }
            if uc.box_type == MP4_BOX_META {
                var slot_end = uc.end;
                while slot_end < udta_box.end {
                    let fc, fst = mp4_next_box(src, slot_end, udta_box.end, Mp4BoundsMode.Nested);
                    if !fst.ok() || (fc.box_type != MP4_BOX_FREE && fc.box_type != MP4_BOX_SKIP) {
                        break;
                    }
                    slot_end = fc.end;
                }
                if slot_end - uc.offset >= base_meta_sz {
                    return uc.offset, slot_end, false, true;
                }
            }
            up = uc.end;
        }
    }
    if has_moov_meta && !has_udta {
        var slot_end = moov_meta.end;
        while slot_end < moov.end {
            let fc, fst = mp4_next_box(src, slot_end, moov.end, Mp4BoundsMode.Nested);
            if !fst.ok() || (fc.box_type != MP4_BOX_FREE && fc.box_type != MP4_BOX_SKIP) {
                break;
            }
            slot_end = fc.end;
        }
        if slot_end - moov_meta.offset >= base_meta_sz {
            return moov_meta.offset, slot_end, false, true;
        }
    }
    if !has_udta && !has_moov_meta {
        var fp = moov.payload_start;
        while fp < moov.end {
            let fc, fst = mp4_next_box(src, fp, moov.end, Mp4BoundsMode.Nested);
            guard fst.ok() else { break; }
            if (fc.box_type == MP4_BOX_FREE || fc.box_type == MP4_BOX_SKIP)
                && fc.end - fc.offset >= 8 + base_meta_sz
            {
                return fc.offset, fc.end, true, true;
            }
            fp = fc.end;
        }
    }
    return 0, 0, false, false;
}

fn mp4_rewrite_udta_box<B>(
    src:         const u8[:],
    udta:        Mp4Box,
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    ilst_sz:     i64,
    out:         B&,
) -> bool {
    let udta_out_off = out.len;
    guard 8 <= out.cap - out.len else { return false; }
    let _ = write_u32be(out, 0);
    let _ = write_u32be(out, MP4_BOX_UDTA);
    if opts.preserve_unknown && !opts.strip_privacy {
        var p = udta.payload_start;
        while p < udta.end {
            let c, st = mp4_next_box(src, p, udta.end, Mp4BoundsMode.Nested);
            guard st.ok() else { return false; }
            p = c.end;
            if c.box_type == MP4_BOX_META || c.box_type == MP4_BOX_FREE || c.box_type == MP4_BOX_SKIP {
                continue;
            }
            let clen = c.end - c.offset;
            guard clen <= out.cap - out.len else { return false; }
            out.append(src[c.offset..c.end]);
        }
    }
    guard mp4_write_meta_box(bag, meta, cover_mime, cover_bytes, opts, ilst_sz, 0, out) else {
        return false;
    }
    let udta_sz = out.len - udta_out_off;
    guard udta_sz <= 0xFFFFFFFF else { return false; }
    let _ = patch_u32be(out[..], udta_out_off, udta_sz as! u32);
    return true;
}

fn mp4_append_slice<B>(dst: B&, src: const u8[:]) -> bool {
    guard src.len <= dst.cap - dst.len else { return false; }
    if src.len > 0 {
        dst.append(src);
    }
    return true;
}

// Rewrites MP4/M4A metadata (`udta`/`meta`/`ilst`), reusing `free` space in place when
// possible or shifting `stco`/`co64` chunk offsets cleanly when `moov` precedes `mdat`.
// Rolls back `out` via `defer` on capacity overflow or `stco` 32-bit overflow.
//
// Example:
//   let st = mp4_rewrite_tags(src, bag, meta, PictureMime.None, "", WriteOpts { .. }, out);
fn mp4_rewrite_tags<B>(
    src:         const u8[:],
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    guard src.len >= MP4_BOX_HDR_SIZE else { return Status.InvalidFormat; }
    var pos: i64 = 0;
    var has_moov = false;
    var moov_box = Mp4Box { .. };
    var has_after_free = false;
    var after_free = Mp4Box { .. };

    while pos < src.len {
        let box, st = mp4_next_box(src, pos, src.len, Mp4BoundsMode.TopLevel);
        guard st.ok() else {
            return if pos == 0 { Status.InvalidFormat } else { Status.CorruptedData };
        }
        if box.box_type == MP4_BOX_MOOV && !has_moov {
            has_moov = true;
            moov_box = box;
        } else if has_moov && !has_after_free && box.offset == moov_box.end
            && (box.box_type == MP4_BOX_FREE || box.box_type == MP4_BOX_SKIP)
        {
            has_after_free = true;
            after_free = box;
        }
        pos = box.end;
    }
    guard has_moov else { return Status.InvalidFormat; }

    let base = out.len;
    var committed = false;
    defer if !committed {
        out.resize(base);
    }

    let ilst_sz = mp4_calc_ilst_size(bag, meta, cover_bytes, opts);
    let base_meta_sz = 45 + ilst_sz;

    if opts.prefer_in_place {
        let s_off, s_end, wrap_udta, ok_slot = mp4_find_inplace_slot(src, moov_box, base_meta_sz);
        if ok_slot {
            let need = if wrap_udta { 8 + base_meta_sz } else { base_meta_sz };
            let slack = (s_end - s_off) - need;
            let hdlr_pad = if slack < 8 { slack } else { 0 };
            let free_sz = if slack >= 8 { slack } else { 0 };
            guard mp4_append_slice(out, src[..s_off]) else { return Status.BufferTooSmall; }
            if wrap_udta {
                guard 8 <= out.cap - out.len else { return Status.BufferTooSmall; }
                let _ = write_u32be(out, (8 + base_meta_sz + hdlr_pad) as! u32);
                let _ = write_u32be(out, MP4_BOX_UDTA);
            }
            guard mp4_write_meta_box(bag, meta, cover_mime, cover_bytes, opts, ilst_sz, hdlr_pad, out) else {
                return Status.BufferTooSmall;
            }
            guard mp4_emit_free_box(free_sz, out) else { return Status.BufferTooSmall; }
            guard mp4_append_slice(out, src[s_end..]) else { return Status.BufferTooSmall; }
            committed = true;
            return Status.Ok;
        }
    }

    guard mp4_append_slice(out, src[..moov_box.offset]) else { return Status.BufferTooSmall; }
    let new_moov_out = out.len;
    guard 8 <= out.cap - out.len else { return Status.BufferTooSmall; }
    let _ = write_u32be(out, 0);
    let _ = write_u32be(out, MP4_BOX_MOOV);

    var wrote_tags = false;
    var mp = moov_box.payload_start;
    while mp < moov_box.end {
        let child, cst = mp4_next_box(src, mp, moov_box.end, Mp4BoundsMode.Nested);
        guard cst.ok() else { return Status.CorruptedData; }
        mp = child.end;
        if child.box_type == MP4_BOX_UDTA && !wrote_tags {
            wrote_tags = true;
            guard mp4_rewrite_udta_box(
                src, child, bag, meta, cover_mime, cover_bytes, opts, ilst_sz, out,
            ) else {
                return Status.BufferTooSmall;
            }
        } else if child.box_type == MP4_BOX_META && !wrote_tags {
            wrote_tags = true;
            guard mp4_write_meta_box(bag, meta, cover_mime, cover_bytes, opts, ilst_sz, 0, out) else {
                return Status.BufferTooSmall;
            }
        } else {
            guard mp4_append_slice(out, src[child.offset..child.end]) else {
                return Status.BufferTooSmall;
            }
        }
    }
    if !wrote_tags {
        guard 8 <= out.cap - out.len else { return Status.BufferTooSmall; }
        let _ = write_u32be(out, (8 + base_meta_sz) as! u32);
        let _ = write_u32be(out, MP4_BOX_UDTA);
        guard mp4_write_meta_box(bag, meta, cover_mime, cover_bytes, opts, ilst_sz, 0, out) else {
            return Status.BufferTooSmall;
        }
    }

    let new_moov_len = out.len - new_moov_out;
    guard new_moov_len <= 0xFFFFFFFF else { return Status.UnsupportedFormat; }
    let _ = patch_u32be(out[..], new_moov_out, new_moov_len as! u32);
    let delta = new_moov_len - (moov_box.end - moov_box.offset);

    if opts.prefer_in_place && has_after_free {
        let rem_free = (after_free.end - after_free.offset) - delta;
        if rem_free == 0 || rem_free >= 8 {
            guard mp4_emit_free_box(rem_free, out) else { return Status.BufferTooSmall; }
            guard mp4_append_slice(out, src[after_free.end..]) else { return Status.BufferTooSmall; }
            committed = true;
            return Status.Ok;
        }
    }

    if delta != 0 {
        let pst = mp4_patch_moov_offsets(out[..], new_moov_out, out.len, moov_box.end, delta);
        guard pst.ok() else { return pst; }
    }
    guard mp4_append_slice(out, src[moov_box.end..]) else { return Status.BufferTooSmall; }
    committed = true;
    return Status.Ok;
}
