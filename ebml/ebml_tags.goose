// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose WebM / Matroska EBML metadata reader, SeekHead range prober, and Void tag stripper.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;

const EBML_MAX_ID_BYTES:    i64 = 4;
const EBML_MAX_SIZE_BYTES:  i64 = 8;
const EBML_MAX_TAG_DEPTH:   i64 = 4;
const EBML_DEFAULT_TC_NS:   u64 = 1_000_000;
const EBML_MAX_RANGE_BYTES: i64 = 32 * 1024 * 1024;
const EBML_MAX_I64_U64:     u64 = 9_223_372_036_854_775_807;

const EBML_ID_EBML:              u32 = 0x1A45DFA3;
const EBML_ID_DOC_TYPE:          u32 = 0x4282;
const EBML_ID_VOID:              u32 = 0xEC;
const EBML_ID_CRC32:             u32 = 0xBF;
const EBML_ID_SEGMENT:           u32 = 0x18538067;
const EBML_ID_SEEK_HEAD:         u32 = 0x114D9B74;
const EBML_ID_SEEK:              u32 = 0x4DBB;
const EBML_ID_SEEK_ID:           u32 = 0x53AB;
const EBML_ID_SEEK_POS:          u32 = 0x53AC;
const EBML_ID_INFO:              u32 = 0x1549A966;
const EBML_ID_TIMECODE_SCALE:    u32 = 0x2AD7B1;
const EBML_ID_DURATION:          u32 = 0x4489;
const EBML_ID_TITLE:             u32 = 0x7BA9;
const EBML_ID_MUXING_APP:        u32 = 0x4D80;
const EBML_ID_WRITING_APP:       u32 = 0x5741;
const EBML_ID_TRACKS:            u32 = 0x1654AE6B;
const EBML_ID_TRACK_ENTRY:       u32 = 0xAE;
const EBML_ID_TRACK_TYPE:        u32 = 0x83;
const EBML_ID_CODEC_ID:          u32 = 0x86;
const EBML_ID_CODEC_PRIVATE:     u32 = 0x63A2;
const EBML_ID_VIDEO:             u32 = 0xE0;
const EBML_ID_PIXEL_WIDTH:       u32 = 0xB0;
const EBML_ID_PIXEL_HEIGHT:      u32 = 0xBA;
const EBML_ID_AUDIO:             u32 = 0xE1;
const EBML_ID_SAMPLING_FREQ:     u32 = 0xB5;
const EBML_ID_OUT_SAMPLING_FREQ: u32 = 0x78B5;
const EBML_ID_CHANNELS:          u32 = 0x9F;
const EBML_ID_BIT_DEPTH:         u32 = 0x6264;
const EBML_ID_CLUSTER:           u32 = 0x1F43B675;
const EBML_ID_CUES:              u32 = 0x1C53BB6B;
const EBML_ID_TAGS:              u32 = 0x1254C367;
const EBML_ID_TAG:               u32 = 0x7373;
const EBML_ID_TARGETS:           u32 = 0x63C0;
const EBML_ID_TARGET_TYPE_VAL:   u32 = 0x68CA;
const EBML_ID_SIMPLE_TAG:        u32 = 0x67C8;
const EBML_ID_TAG_NAME:          u32 = 0x45A3;
const EBML_ID_TAG_STRING:        u32 = 0x4487;
const EBML_ID_ATTACHMENTS:       u32 = 0x1941A469;
const EBML_ID_ATTACHED_FILE:     u32 = 0x61A7;
const EBML_ID_FILE_NAME:         u32 = 0x466E;
const EBML_ID_FILE_MIME:         u32 = 0x4660;
const EBML_ID_FILE_DATA:         u32 = 0x465C;

const EBML_TRACK_VIDEO: u64 = 1;
const EBML_TRACK_AUDIO: u64 = 2;

enum EbmlBoundsMode {
    TopLevel,
    Nested,
}

struct EbmlElem {
    id:              u32  = 0,
    offset:          i64  = 0,
    size_vint_off:   i64  = 0,
    size_vint_len:   i64  = 0,
    payload_start:   i64  = 0,
    end:             i64  = 0,
    data_size:       u64  = 0,
    is_unknown_size: bool = false,
}

checkfree inline fn ebml_sub(src: const u8[:], start: i64, end: i64) -> const u8[:] {
    guard start >= 0 && start <= end && end <= src.len else { return src[..0]; }
    return src[start..end];
}

checkfree inline fn payload(elem: EbmlElem, src: const u8[:]) -> const u8[:] {
    return ebml_sub(src, elem.payload_start, elem.end);
}

checkfree fn ebml_vint_width(b0: u8) -> i64 {
    guard b0 != 0 else { return 0; }
    return clz(b0) - 55;
}

checkfree inline fn ebml_be_u64(sub: const u8[:]) -> u64 {
    var v = 0 as u64;
    for b in sub {
        v = (v << 8) | b;
    }
    return v;
}

fn ebml_read_vint_id(
    buf:  const u8[:],
    pos:  i64,
    end:  i64,
    mode: EbmlBoundsMode,
) -> u32, i64, Status {
    let trunc_st = if mode == EbmlBoundsMode.TopLevel { Status.NeedMore } else { Status.CorruptedData };
    guard pos >= 0 && pos <= end && end <= buf.len else { return 0, pos, Status.CorruptedData; }
    let tail = buf[pos..end];
    guard tail.len > 0 else { return 0, pos, trunc_st; }
    let w = ebml_vint_width(tail[0]);
    guard w >= 1 && w <= EBML_MAX_ID_BYTES else { return 0, pos, Status.InvalidFormat; }
    guard w <= tail.len else { return 0, pos, trunc_st; }
    let val = ebml_be_u64(tail[..w]) as! u32;
    let marker:    u32 = (1 as u32) << ((7 * w) as! u32);
    let data_mask: u32 = marker - 1;
    let data_bits = val & data_mask;
    guard data_bits != 0 && data_bits != data_mask else { return 0, pos, Status.InvalidFormat; }
    return val, pos + w, Status.Ok;
}

fn ebml_read_vint_size(
    buf:  const u8[:],
    pos:  i64,
    end:  i64,
    mode: EbmlBoundsMode,
) -> u64, bool, i64, Status {
    let trunc_st = if mode == EbmlBoundsMode.TopLevel { Status.NeedMore } else { Status.CorruptedData };
    guard pos >= 0 && pos <= end && end <= buf.len else { return 0, false, pos, Status.CorruptedData; }
    let tail = buf[pos..end];
    guard tail.len > 0 else { return 0, false, pos, trunc_st; }
    let w = ebml_vint_width(tail[0]);
    guard w >= 1 && w <= EBML_MAX_SIZE_BYTES else { return 0, false, pos, Status.InvalidFormat; }
    guard w <= tail.len else { return 0, false, pos, trunc_st; }
    let raw = ebml_be_u64(tail[..w]);
    let mask: u64 = if w == 8 {
        0x00FF_FFFF_FFFF_FFFF
    } else {
        ((1 as u64) << ((7 * w) as! u32)) - 1
    };
    let val = raw & mask;
    return val, val == mask, pos + w, Status.Ok;
}

fn ebml_peek_element(
    buf:           const u8[:],
    pos:           i64,
    container_end: i64,
    mode:          EbmlBoundsMode,
) -> EbmlElem, Status {
    let id, after_id, st1 = ebml_read_vint_id(buf, pos, container_end, mode);
    guard st1.ok() else { return EbmlElem { .. }, st1; }
    let sz, is_unk, payload_start, st2 = ebml_read_vint_size(buf, after_id, container_end, mode);
    guard st2.ok() else { return EbmlElem { .. }, st2; }

    var end_pos = container_end;
    if !is_unk {
        guard sz <= EBML_MAX_I64_U64 else { return EbmlElem { .. }, Status.CorruptedData; }
        let sz_i64 = sz as! i64;
        let avail = container_end - payload_start;
        end_pos = if sz_i64 <= avail { payload_start + sz_i64 } else { container_end };
    }
    return EbmlElem {
        id:              id,
        offset:          pos,
        size_vint_off:   after_id,
        size_vint_len:   payload_start - after_id,
        payload_start:   payload_start,
        end:             end_pos,
        data_size:       sz,
        is_unknown_size: is_unk,
    }, Status.Ok;
}

fn ebml_next_element(
    buf:           const u8[:],
    pos:           i64,
    container_end: i64,
    mode:          EbmlBoundsMode,
) -> EbmlElem, Status {
    let elem, st = ebml_peek_element(buf, pos, container_end, mode);
    guard st.ok() else { return EbmlElem { .. }, st; }
    if !elem.is_unknown_size {
        let sz_i64 = elem.data_size as! i64;
        if sz_i64 > container_end - elem.payload_start {
            let trunc_st = if mode == EbmlBoundsMode.TopLevel { Status.NeedMore } else { Status.CorruptedData };
            return EbmlElem { .. }, trunc_st;
        }
    }
    return elem, Status.Ok;
}

checkfree fn ebml_read_uint(buf: const u8[:], start: i64, end: i64) -> u64, bool {
    guard start >= 0 && end >= start && end <= buf.len && end - start <= 8 else { return 0, false; }
    return ebml_be_u64(buf[start..end]), true;
}

checkfree fn ebml_parse_float_mant_exp(buf: const u8[:], start: i64, end: i64) -> u64, i64, bool {
    guard start >= 0 && end >= start && end <= buf.len else { return 0, 0, false; }
    let n = end - start;
    if n == 0 { return 0, 0, true; }
    if n == 4 {
        let bits, ok = read_u32be(buf, start);
        guard ok else { return 0, 0, false; }
        let sign = (bits >> 31) & 1;
        let exp_raw: i64 = (bits >> 23) & 0xFF;
        let frac:    u64 = bits & 0x7F_FFFF;
        guard exp_raw != 0xFF else { return 0, 0, false; }
        if exp_raw == 0 && frac == 0 { return 0, 0, true; }
        guard sign == 0 else { return 0, 0, false; }
        if exp_raw == 0 { return frac, -149, true; }
        return ((1 as u64) << 23) | frac, exp_raw - 150, true;
    }
    if n == 8 {
        let bits, ok = read_u64be(buf, start);
        guard ok else { return 0, 0, false; }
        let sign = (bits >> 63) & 1;
        let exp_raw: i64 = ((bits >> 52) & 0x7FF) as! i64;
        let frac:    u64 = bits & 0x000F_FFFF_FFFF_FFFF;
        guard exp_raw != 0x7FF else { return 0, 0, false; }
        if exp_raw == 0 && frac == 0 { return 0, 0, true; }
        guard sign == 0 else { return 0, 0, false; }
        if exp_raw == 0 { return frac, -1074, true; }
        return ((1 as u64) << 52) | frac, exp_raw - 1075, true;
    }
    return 0, 0, false;
}

// Decodes an EBML big-endian IEEE-754 f32/f64 into a rounded integer u32 (Hz) using integer shifts only.
checkfree fn ebml_decode_float_u32(buf: const u8[:], start: i64, end: i64) -> u32, bool {
    let mant, exp2, ok = ebml_parse_float_mant_exp(buf, start, end);
    guard ok else { return 0, false; }
    if mant == 0 { return 0, true; }
    if exp2 < 0 {
        let sh: i64 = -exp2;
        if sh >= 54 { return 0, true; }
        let sh_u: u32 = sh as! u32;
        let half: u64 = (1 as u64) << (sh_u - 1);
        let rounded = (mant + half) >> sh_u;
        guard rounded <= 0xFFFFFFFF else { return 0, false; }
        return rounded as! u32, true;
    }
    guard exp2 < 32 else { return 0, false; }
    let sh_u: u32 = exp2 as! u32;
    guard (mant >> (32 - sh_u)) == 0 else { return 0, false; }
    let val = mant << sh_u;
    guard val <= 0xFFFFFFFF else { return 0, false; }
    return val as! u32, true;
}

checkfree fn ebml_mul_u64_u128(a: u64, b: u64) -> u64, u64 {
    let a0: u64 = a & 0xFFFFFFFF;
    let a1: u64 = a >> 32;
    let b0: u64 = b & 0xFFFFFFFF;
    let b1: u64 = b >> 32;

    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;

    let mid = (p00 >> 32) + (p01 & 0xFFFFFFFF) + (p10 & 0xFFFFFFFF);
    let lo = (p00 & 0xFFFFFFFF) | (mid << 32);
    let hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return hi, lo;
}

checkfree fn ebml_div_u128_u64(hi: u64, lo: u64, d: u64) -> u64, bool {
    guard d > 0 && hi < d else { return 0, false; }
    var rem = hi;
    var q = 0 as u64;
    for i in 64 {
        let bit = (lo >> ((63 - i) as! u32)) & 1;
        rem = (rem << 1) | bit;
        q <<= 1;
        if rem >= d {
            rem -= d;
            q |= 1;
        }
    }
    return q, true;
}

// Decodes EBML Duration (`mant * 2^exp2 * timecode_scale_ns`) to integer milliseconds without libm.
checkfree fn ebml_decode_duration_ms(
    buf:               const u8[:],
    start:             i64,
    end:               i64,
    timecode_scale_ns: u64,
) -> u64, bool {
    let mant, exp2, ok = ebml_parse_float_mant_exp(buf, start, end);
    guard ok else { return 0, false; }
    if mant == 0 || timecode_scale_ns == 0 { return 0, true; }

    var hi, lo = ebml_mul_u64_u128(mant, timecode_scale_ns);
    if exp2 < 0 {
        let sh = -exp2;
        if sh >= 128 { return 0, true; }
        if sh >= 64 {
            let s = (sh - 64) as! u32;
            lo = hi >> s;
            hi = 0;
        } else {
            let s = sh as! u32;
            lo = (lo >> s) | (hi << (64 - s));
            hi >>= s;
        }
    } else if exp2 > 0 {
        guard exp2 < 128 else { return 0, false; }
        if exp2 >= 64 {
            let s = (exp2 - 64) as! u32;
            guard hi == 0 && (s == 0 || (lo >> (64 - s)) == 0) else { return 0, false; }
            hi = lo << s;
            lo = 0;
        } else {
            let s = exp2 as! u32;
            guard (hi >> (64 - s)) == 0 else { return 0, false; }
            hi = (hi << s) | (lo >> (64 - s));
            lo <<= s;
        }
    }
    lo += 500_000;
    if lo < 500_000 { hi += 1; }
    return ebml_div_u128_u64(hi, lo, 1_000_000);
}

struct EbmlInfoState {
    timecode_scale_ns: u64  = EBML_DEFAULT_TC_NS,
    duration_start:    i64  = 0,
    duration_end:      i64  = 0,
    has_duration:      bool = false,
    has_info_title:    bool = false,
}

fn ebml_parse_info(
    src:   const u8[:],
    info:  EbmlElem,
    bag:   TagBag&,
    meta:  TagMeta&,
    state: EbmlInfoState&,
) -> Status {
    var p = info.payload_start;
    var mux_buf: u8[..256] = [];
    var wrt_buf: u8[..256] = [];
    while p < info.end {
        let c, st = ebml_next_element(src, p, info.end, EbmlBoundsMode.Nested);
        guard st.ok() else { return st; }
        p = c.end;
        if c.id == EBML_ID_TIMECODE_SCALE {
            let tc, ok = ebml_read_uint(src, c.payload_start, c.end);
            guard ok && tc > 0 else { return Status.CorruptedData; }
            state.timecode_scale_ns = tc;
        } else if c.id == EBML_ID_DURATION {
            state.duration_start = c.payload_start;
            state.duration_end = c.end;
            state.has_duration = true;
        } else if c.id == EBML_ID_TITLE {
            var tbuf: u8[..512] = [];
            let raw = trim_before_nul(c.payload(src));
            if raw.len > 0 && cp1251_normalize_text(raw, tbuf) && tbuf.len > 0 {
                if meta.title_len == 0 {
                    meta.set_title(tbuf[..]);
                    meta.found = true;
                }
                let _, has_t = bag.get_text("TITLE");
                if !has_t { let _ = bag.set_text("TITLE", tbuf[..]); }
                state.has_info_title = true;
            }
        } else if c.id == EBML_ID_MUXING_APP {
            let raw = trim_before_nul(c.payload(src));
            if raw.len > 0 { let _ = cp1251_normalize_text(raw, mux_buf); }
        } else if c.id == EBML_ID_WRITING_APP {
            let raw = trim_before_nul(c.payload(src));
            if raw.len > 0 { let _ = cp1251_normalize_text(raw, wrt_buf); }
        }
    }
    if state.has_duration {
        let ms, ok = ebml_decode_duration_ms(
            src, state.duration_start, state.duration_end, state.timecode_scale_ns,
        );
        if ok && ms > 0 {
            meta.duration_ms = ms;
            meta.found = true;
        }
    }
    if wrt_buf.len > 0 {
        let _ = bag.set_text("WritingApp", wrt_buf[..]);
        if meta.encoder_len == 0 { meta.set_encoder(wrt_buf[..]); meta.found = true; }
    }
    if mux_buf.len > 0 {
        let _ = bag.set_text("MuxingApp", mux_buf[..]);
        if meta.encoder_len == 0 { meta.set_encoder(mux_buf[..]); meta.found = true; }
    }
    return Status.Ok;
}

fn ebml_parse_audio_elem(
    src:     const u8[:],
    audio:   EbmlElem,
    sr_out:  u32&,
    ch_out:  u8&,
    bps_out: u8&,
) -> Status {
    var sr:     u32 = 8000;
    var out_sr: u32 = 0;
    var ch:     u8  = 1;
    var bps:    u8  = 0;
    var p = audio.payload_start;
    while p < audio.end {
        let c, st = ebml_next_element(src, p, audio.end, EbmlBoundsMode.Nested);
        guard st.ok() else { return st; }
        p = c.end;
        if c.id == EBML_ID_SAMPLING_FREQ {
            let v, ok = ebml_decode_float_u32(src, c.payload_start, c.end);
            guard ok else { return Status.CorruptedData; }
            if v > 0 { sr = v; }
        } else if c.id == EBML_ID_OUT_SAMPLING_FREQ {
            let v, ok = ebml_decode_float_u32(src, c.payload_start, c.end);
            guard ok else { return Status.CorruptedData; }
            if v > 0 { out_sr = v; }
        } else if c.id == EBML_ID_CHANNELS {
            let v, ok = ebml_read_uint(src, c.payload_start, c.end);
            guard ok && v > 0 && v <= 255 else { return Status.CorruptedData; }
            ch = v as! u8;
        } else if c.id == EBML_ID_BIT_DEPTH {
            let v, ok = ebml_read_uint(src, c.payload_start, c.end);
            guard ok && v <= 255 else { return Status.CorruptedData; }
            bps = v as! u8;
        }
    }
    sr_out = if out_sr > sr { out_sr } else { sr };
    ch_out = ch;
    bps_out = bps;
    return Status.Ok;
}

fn ebml_parse_video_elem(src: const u8[:], video: EbmlElem, meta: TagMeta&) -> Status {
    var p = video.payload_start;
    var w: u32 = 0;
    var h: u32 = 0;
    while p < video.end {
        let c, st = ebml_next_element(src, p, video.end, EbmlBoundsMode.Nested);
        guard st.ok() else { return st; }
        p = c.end;
        if c.id == EBML_ID_PIXEL_WIDTH {
            let v, ok = ebml_read_uint(src, c.payload_start, c.end);
            guard ok && v <= 0xFFFFFFFF else { return Status.CorruptedData; }
            w = v as! u32;
        } else if c.id == EBML_ID_PIXEL_HEIGHT {
            let v, ok = ebml_read_uint(src, c.payload_start, c.end);
            guard ok && v <= 0xFFFFFFFF else { return Status.CorruptedData; }
            h = v as! u32;
        }
    }
    if w > 0 && h > 0 && meta.width == 0 && meta.height == 0 {
        meta.width = w;
        meta.height = h;
        meta.found = true;
    }
    return Status.Ok;
}

fn ebml_parse_tracks(src: const u8[:], tracks: EbmlElem, meta: TagMeta&) -> Status {
    var p = tracks.payload_start;
    var has_audio = false;
    var has_video = false;
    while p < tracks.end {
        let entry, st = ebml_next_element(src, p, tracks.end, EbmlBoundsMode.Nested);
        guard st.ok() else { return st; }
        p = entry.end;
        guard entry.id == EBML_ID_TRACK_ENTRY else { continue; }

        var ttype = 0 as u64;
        var codec_id = src[0..0];
        var priv = src[0..0];
        var sr:  u32 = 0;
        var ch:  u8  = 0;
        var bps: u8  = 0;
        var has_aud_elem = false;

        var ep = entry.payload_start;
        while ep < entry.end {
            let c, est = ebml_next_element(src, ep, entry.end, EbmlBoundsMode.Nested);
            guard est.ok() else { return est; }
            ep = c.end;
            if c.id == EBML_ID_TRACK_TYPE {
                let v, ok = ebml_read_uint(src, c.payload_start, c.end);
                guard ok else { return Status.CorruptedData; }
                ttype = v;
            } else if c.id == EBML_ID_CODEC_ID {
                codec_id = trim_before_nul(c.payload(src));
            } else if c.id == EBML_ID_CODEC_PRIVATE {
                priv = c.payload(src);
            } else if c.id == EBML_ID_AUDIO {
                has_aud_elem = true;
                let ast = ebml_parse_audio_elem(src, c, sr, ch, bps);
                guard ast.ok() else { return ast; }
            } else if c.id == EBML_ID_VIDEO {
                let vst = ebml_parse_video_elem(src, c, meta);
                guard vst.ok() else { return vst; }
            }
        }

        if ttype == EBML_TRACK_AUDIO {
            has_audio = true;
            if ascii_ieq(codec_id, "A_FLAC") && priv.len >= 42
                && priv[0] == 'f' && priv[1] == 'L' && priv[2] == 'a' && priv[3] == 'C'
                && (priv[4] & 0x7F) == 0
            {
                let si = priv[8..42];
                let fsr:  u32 = ((si[10] as u32) << 12) | ((si[11] as u32) << 4) | ((si[12] as u32) >> 4);
                let fch:  u8  = ((si[12] >> 1) & 0x07) + 1;
                let fbps: u8  = (((si[12] & 0x01) << 4) | (si[13] >> 4)) + 1;
                if sr == 0 { sr = fsr; }
                if ch == 0 { ch = fch; }
                if bps == 0 { bps = fbps; }
            }
            if meta.sample_rate_hz == 0 && (has_aud_elem || sr > 0) {
                meta.sample_rate_hz = sr;
                meta.channels = ch;
                meta.bit_depth = bps;
                meta.found = true;
            }
        } else if ttype == EBML_TRACK_VIDEO {
            has_video = true;
        }
    }
    if has_video {
        meta.media_kind = MediaKind.Video;
    } else if has_audio {
        meta.media_kind = MediaKind.Audio;
    }
    return Status.Ok;
}

struct EbmlTagState {
    artist_primary:   bool = false,
    year_primary:     bool = false,
    best_cover_prio:  i64  = -1,
    cover_overflowed: bool = false,
}

fn ebml_apply_simple_tag(
    raw_key: const u8[:],
    raw_val: const u8[:],
    bag:     TagBag&,
    meta:    TagMeta&,
    state:   EbmlTagState&,
) {
    let k = trim_ascii_nul(raw_key);
    let v_raw = trim_before_nul(raw_val);
    guard k.len > 0 && v_raw.len > 0 else { return; }

    var vbuf: u8[..512] = [];
    guard cp1251_normalize_text(v_raw, vbuf) && vbuf.len > 0 else { return; }
    let val = vbuf[..];
    let _ = bag.set_text(k, val);
    meta.found = true;

    if ascii_ieq(k, "TITLE") {
        meta.set_title(val);
    } else if ascii_ieq(k, "ARTIST") {
        meta.set_artist(val);
        state.artist_primary = true;
    } else if ascii_ieq(k, "ALBUM_ARTIST") || ascii_ieq(k, "ALBUMARTIST") || ascii_ieq(k, "ALBUM ARTIST") {
        meta.set_album_artist(val);
        if !state.artist_primary && meta.artist_len == 0 {
            meta.set_artist(val);
        }
    } else if ascii_ieq(k, "ALBUM") {
        meta.set_album(val);
    } else if ascii_ieq(k, "DATE_RECORDED") || ascii_ieq(k, "DATE") {
        meta.set_year(val);
        state.year_primary = true;
    } else if ascii_ieq(k, "YEAR") || ascii_ieq(k, "DATE_RELEASED") {
        if !state.year_primary && meta.year_len == 0 {
            meta.set_year(val);
        }
    } else if ascii_ieq(k, "GENRE") {
        meta.set_genre(val);
    } else if ascii_ieq(k, "COMMENT") || ascii_ieq(k, "DESCRIPTION") {
        meta.set_comment(val);
    } else if ascii_ieq(k, "ENCODER") {
        meta.set_encoder(val);
    } else if ascii_ieq(k, "PART_NUMBER") || ascii_ieq(k, "TRACKNUMBER") || ascii_ieq(k, "TRACK") {
        let tn, tt, _ = parse_u16_pair(val);
        if tn > 0 { meta.track_num = tn; }
        if tt > 0 { meta.track_total = tt; }
    } else if ascii_ieq(k, "DISCNUMBER") {
        let dn, dt, _ = parse_u16_pair(val);
        if dn > 0 { meta.disc_num = dn; }
        if dt > 0 { meta.disc_total = dt; }
    } else if ascii_ieq(k, "BPM") {
        let bpm, _, _ = parse_u16_pair(val);
        if bpm > 0 { meta.bpm = bpm; }
    }
}

struct EbmlSimpleFrame {
    pos:        i64 = 0,
    end:        i64 = 0,
    name_start: i64 = 0,
    name_end:   i64 = 0,
    val_start:  i64 = 0,
    val_end:    i64 = 0,
}

fn ebml_parse_simple_tag_tree(
    src:   const u8[:],
    root:  EbmlElem,
    bag:   TagBag&,
    meta:  TagMeta&,
    state: EbmlTagState&,
) -> Status {
    var stack: EbmlSimpleFrame[..5] = [];
    stack.push(EbmlSimpleFrame { pos: root.payload_start, end: root.end, .. });
    let max_steps = max(root.end - root.payload_start, 0) * 2 + 2;
    for _ in max_steps {
        guard stack.len > 0 else { break; }
        let idx = stack.len - 1;
        if stack[idx].pos >= stack[idx].end {
            let f = stack[idx];
            ebml_apply_simple_tag(
                ebml_sub(src, f.name_start, f.name_end),
                ebml_sub(src, f.val_start, f.val_end),
                bag,
                meta,
                state,
            );
            stack.resize(idx);
            continue;
        }
        let c, st = ebml_next_element(src, stack[idx].pos, stack[idx].end, EbmlBoundsMode.Nested);
        guard st.ok() else { return st; }
        stack[idx].pos = c.end;
        if c.id == EBML_ID_TAG_NAME {
            stack[idx].name_start = c.payload_start;
            stack[idx].name_end = c.end;
        } else if c.id == EBML_ID_TAG_STRING {
            stack[idx].val_start = c.payload_start;
            stack[idx].val_end = c.end;
        } else if c.id == EBML_ID_SIMPLE_TAG && stack.len < EBML_MAX_TAG_DEPTH {
            stack.push(EbmlSimpleFrame { pos: c.payload_start, end: c.end, .. });
        }
    }
    return Status.Ok;
}

fn ebml_parse_tags_elem(
    src:   const u8[:],
    tags:  EbmlElem,
    bag:   TagBag&,
    meta:  TagMeta&,
    state: EbmlTagState&,
) -> Status {
    var p = tags.payload_start;
    while p < tags.end {
        let tag_elem, st = ebml_next_element(src, p, tags.end, EbmlBoundsMode.Nested);
        guard st.ok() else { return st; }
        p = tag_elem.end;
        guard tag_elem.id == EBML_ID_TAG else { continue; }
        var tp = tag_elem.payload_start;
        while tp < tag_elem.end {
            let child, cst = ebml_next_element(src, tp, tag_elem.end, EbmlBoundsMode.Nested);
            guard cst.ok() else { return cst; }
            tp = child.end;
            if child.id == EBML_ID_SIMPLE_TAG {
                let sst = ebml_parse_simple_tag_tree(src, child, bag, meta, state);
                guard sst.ok() else { return sst; }
            }
        }
    }
    return Status.Ok;
}

checkfree fn ebml_contains_ci(hay: const u8[:], needle: const u8[:]) -> bool {
    guard needle.len > 0 && hay.len >= needle.len else { return false; }
    let limit = hay.len - needle.len + 1;
    for i in limit {
        let end_i = i + needle.len;
        guard end_i >= i && end_i <= hay.len else { return false; }
        if ascii_ieq(hay[i..end_i], needle) {
            return true;
        }
    }
    return false;
}

fn ebml_resolve_mime(mime_raw: const u8[:], data: const u8[:]) -> PictureMime {
    if ascii_ieq(mime_raw, "image/jpeg") || ascii_ieq(mime_raw, "image/jpg") {
        return PictureMime.Jpeg;
    }
    if ascii_ieq(mime_raw, "image/png") { return PictureMime.Png; }
    if ascii_ieq(mime_raw, "image/webp") { return PictureMime.Webp; }
    if ascii_ieq(mime_raw, "image/gif") { return PictureMime.Gif; }
    if ascii_ieq(mime_raw, "image/bmp") { return PictureMime.Bmp; }
    if ascii_ieq(mime_raw, "image/svg+xml") { return PictureMime.Svg; }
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
    if mime_raw.len >= 6
        && ascii_lower(mime_raw[0]) == 'i' && ascii_lower(mime_raw[1]) == 'm'
        && ascii_lower(mime_raw[2]) == 'a' && ascii_lower(mime_raw[3]) == 'g'
        && ascii_lower(mime_raw[4]) == 'e' && mime_raw[5] == '/'
    {
        return PictureMime.Other;
    }
    return PictureMime.None;
}

fn ebml_cover_heuristic(fname: const u8[:]) -> u8, i64 {
    if ebml_contains_ci(fname, "cover.") || ebml_contains_ci(fname, "front.") {
        if ebml_contains_ci(fname, "small") { return PIC_FRONT_COVER, 2; }
        return PIC_FRONT_COVER, 3;
    }
    if ebml_contains_ci(fname, "cover")
        || ebml_contains_ci(fname, "front")
        || ebml_contains_ci(fname, "folder")
        || ebml_contains_ci(fname, "poster")
    {
        return PIC_FRONT_COVER, 1;
    }
    if ebml_contains_ci(fname, "back") {
        return PIC_BACK_COVER, 0;
    }
    return PIC_OTHER, 0;
}

fn ebml_parse_attachments<B>(
    src:       const u8[:],
    atts:      EbmlElem,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     EbmlTagState&,
) -> Status {
    var p = atts.payload_start;
    while p < atts.end {
        let af, st = ebml_next_element(src, p, atts.end, EbmlBoundsMode.Nested);
        guard st.ok() else { return st; }
        p = af.end;
        guard af.id == EBML_ID_ATTACHED_FILE else { continue; }

        var fname = src[0..0];
        var fmime = src[0..0];
        var fdata = src[0..0];
        var foff: i64 = 0;

        var ap = af.payload_start;
        while ap < af.end {
            let c, ast = ebml_next_element(src, ap, af.end, EbmlBoundsMode.Nested);
            guard ast.ok() else { return ast; }
            ap = c.end;
            if c.id == EBML_ID_FILE_NAME {
                fname = trim_before_nul(c.payload(src));
            } else if c.id == EBML_ID_FILE_MIME {
                fmime = trim_before_nul(c.payload(src));
            } else if c.id == EBML_ID_FILE_DATA {
                foff = c.payload_start;
                fdata = c.payload(src);
            }
        }
        guard fdata.len > 0 else { continue; }
        let mime = ebml_resolve_mime(fmime, fdata);
        guard mime != PictureMime.None else { continue; }

        let pic_type, prio = ebml_cover_heuristic(fname);
        let _ = bag.set_picture(PicMeta {
            mime:     mime,
            pic_type: pic_type,
            data_off: foff,
            data_len: fdata.len,
            ..
        });
        if prio > state.best_cover_prio {
            if fdata.len > cover_out.cap {
                cover_out.resize(0);
                meta.has_picture = false;
                meta.picture_mime = PictureMime.None;
                state.best_cover_prio = prio;
                state.cover_overflowed = true;
            } else if !state.cover_overflowed || prio > state.best_cover_prio {
                cover_out.resize(0);
                cover_out.append(fdata);
                meta.picture_mime = mime;
                meta.has_picture = true;
                meta.found = true;
                state.best_cover_prio = prio;
                state.cover_overflowed = false;
            }
        }
    }
    return Status.Ok;
}

struct EbmlSeekHints {
    tags_off: i64 = -1,
    atts_off: i64 = -1,
}

fn ebml_parse_seek_head(
    src:       const u8[:],
    seek_head: EbmlElem,
    seg_start: i64,
    hints:     EbmlSeekHints&,
) -> Status {
    var p = seek_head.payload_start;
    while p < seek_head.end {
        let sk, st = ebml_next_element(src, p, seek_head.end, EbmlBoundsMode.Nested);
        guard st.ok() else { return st; }
        p = sk.end;
        guard sk.id == EBML_ID_SEEK else { continue; }
        var sid:  u32 = 0;
        var spos: i64 = -1;
        var has_id = false;
        var sp = sk.payload_start;
        while sp < sk.end {
            let c, cst = ebml_next_element(src, sp, sk.end, EbmlBoundsMode.Nested);
            guard cst.ok() else { return cst; }
            sp = c.end;
            if c.id == EBML_ID_SEEK_ID {
                let pay = c.payload(src);
                if pay.len >= 1 && pay.len <= 4 {
                    sid = ebml_be_u64(pay) as! u32;
                    has_id = true;
                }
            } else if c.id == EBML_ID_SEEK_POS {
                let v, ok = ebml_read_uint(src, c.payload_start, c.end);
                if ok {
                    spos = if v <= EBML_MAX_I64_U64 { v as! i64 } else { -1 };
                }
            }
        }
        if has_id && spos >= 0 && spos <= (EBML_MAX_I64_U64 as! i64) - seg_start {
            let abs_off = seg_start + spos;
            if sid == EBML_ID_TAGS && hints.tags_off < 0 {
                hints.tags_off = abs_off;
            } else if sid == EBML_ID_ATTACHMENTS && hints.atts_off < 0 {
                hints.atts_off = abs_off;
            }
        }
    }
    return Status.Ok;
}

// Parses standalone Segment-level EBML elements (`Tags`, `Attachments`, `Info`, `Tracks`)
// from a fetched chunk (such as the range returned by `Status.NeedRange`) into `bag`/`meta`/`cover_out`.
//
// Example:
//   let st = ebml_read_elements(tail_chunk, bag, meta, cover);
fn ebml_read_elements<B>(
    chunk:     const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> Status {
    guard chunk.len > 0 else { return Status.NeedMore; }
    var state = EbmlTagState { .. };
    var info_state = EbmlInfoState { .. };
    var p: i64 = 0;
    for _ in chunk.len {
        guard p < chunk.len else { break; }
        let elem, st = ebml_next_element(chunk, p, chunk.len, EbmlBoundsMode.TopLevel);
        guard st.ok() else { return st; }
        p = elem.end;
        if elem.id == EBML_ID_INFO {
            let ist = ebml_parse_info(chunk, elem, bag, meta, info_state);
            guard ist.ok() else { return ist; }
        } else if elem.id == EBML_ID_TRACKS {
            let tst = ebml_parse_tracks(chunk, elem, meta);
            guard tst.ok() else { return tst; }
        } else if elem.id == EBML_ID_TAGS {
            let gst = ebml_parse_tags_elem(chunk, elem, bag, meta, state);
            guard gst.ok() else { return gst; }
        } else if elem.id == EBML_ID_ATTACHMENTS {
            let ast = ebml_parse_attachments(chunk, elem, bag, meta, cover_out, state);
            guard ast.ok() else { return ast; }
        }
        if elem.is_unknown_size { break; }
    }
    meta.container = ContainerKind.Webm;
    return Status.Ok;
}

fn ebml_open_segment(src: const u8[:]) -> i64, i64, Status {
    guard src.len >= 4 else { return 0, 0, Status.NeedMore; }
    let hdr, st = ebml_next_element(src, 0, src.len, EbmlBoundsMode.TopLevel);
    guard st.ok() else { return 0, 0, st; }
    guard hdr.id == EBML_ID_EBML else { return 0, 0, Status.InvalidFormat; }

    var hp = hdr.payload_start;
    while hp < hdr.end {
        let sub, sst = ebml_next_element(src, hp, hdr.end, EbmlBoundsMode.Nested);
        guard sst.ok() else { return 0, 0, Status.InvalidFormat; }
        hp = sub.end;
        if sub.id == EBML_ID_DOC_TYPE {
            let dt = trim_before_nul(sub.payload(src));
            guard dt.len == 0 || ascii_ieq(dt, "webm") || ascii_ieq(dt, "matroska") else {
                return 0, 0, Status.UnsupportedFormat;
            }
        }
    }

    var p = hdr.end;
    for _ in src.len {
        guard p < src.len else { break; }
        let seg, est = ebml_peek_element(src, p, src.len, EbmlBoundsMode.TopLevel);
        guard est.ok() else { return 0, 0, est; }
        if seg.id == EBML_ID_SEGMENT {
            return seg.payload_start, seg.end, Status.Ok;
        }
        if seg.id != EBML_ID_VOID && seg.id != EBML_ID_CRC32 {
            return 0, 0, Status.InvalidFormat;
        }
        p = seg.end;
    }
    return 0, 0, Status.NeedMore;
}

// Probes a WebM / Matroska EBML prefix `head` (of total `file_size`), extracting `Info`,
// `Tracks`, `Tags`, and `Attachments`. Returns `Status.NeedRange` if `SeekHead` indexes
// `Tags` or `Attachments` beyond `head.len`.
//
// Example:
//   let st = ebml_probe_tags(head, total_len, meta, req, bag, cover);
fn ebml_probe_tags<B>(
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

    if head.len < 4 && file_size >= 0 && file_size < 4 && head.len == file_size {
        return Status.InvalidFormat;
    }
    let seg_start, seg_end, seg_st = ebml_open_segment(head);
    guard seg_st.ok() else { return seg_st; }

    var seek_hints = EbmlSeekHints { .. };
    var info_state = EbmlInfoState { .. };
    var tag_state = EbmlTagState { .. };
    var seen_tags = false;
    var seen_atts = false;
    var trunc_off: i64 = -1;
    var trunc_len: i64 = 0;

    var p = seg_start;
    while p < seg_end {
        let elem, est = ebml_peek_element(head, p, seg_end, EbmlBoundsMode.TopLevel);
        if !est.ok() { break; }
        if !elem.is_unknown_size && (elem.data_size as! i64) > seg_end - elem.payload_start {
            if elem.id == EBML_ID_TAGS || elem.id == EBML_ID_ATTACHMENTS {
                let tot = (elem.payload_start - elem.offset) + (elem.data_size as! i64);
                if tot <= EBML_MAX_RANGE_BYTES {
                    trunc_off = elem.offset;
                    trunc_len = tot;
                }
            }
            break;
        }

        if elem.id == EBML_ID_SEEK_HEAD {
            let sh_st = ebml_parse_seek_head(head, elem, seg_start, seek_hints);
            guard sh_st.ok() else { return sh_st; }
        } else if elem.id == EBML_ID_INFO {
            let i_st = ebml_parse_info(head, elem, bag, meta, info_state);
            guard i_st.ok() else { return i_st; }
        } else if elem.id == EBML_ID_TRACKS {
            let t_st = ebml_parse_tracks(head, elem, meta);
            guard t_st.ok() else { return t_st; }
        } else if elem.id == EBML_ID_TAGS {
            let g_st = ebml_parse_tags_elem(head, elem, bag, meta, tag_state);
            guard g_st.ok() else { return g_st; }
            seen_tags = true;
        } else if elem.id == EBML_ID_ATTACHMENTS {
            let a_st = ebml_parse_attachments(head, elem, bag, meta, cover_out, tag_state);
            guard a_st.ok() else { return a_st; }
            seen_atts = true;
        }

        if elem.is_unknown_size { break; }
        p = elem.end;
    }

    meta.container = ContainerKind.Webm;
    if trunc_off >= 0 && (file_size <= 0 || trunc_off + trunc_len <= file_size) {
        range_req = RangeReq { offset: trunc_off, length: trunc_len, valid: true };
        committed = true;
        return Status.NeedRange;
    }
    var miss_off: i64 = -1;
    if !seen_tags && seek_hints.tags_off >= head.len {
        miss_off = seek_hints.tags_off;
    }
    if !seen_atts && seek_hints.atts_off >= head.len {
        if miss_off < 0 || seek_hints.atts_off < miss_off {
            miss_off = seek_hints.atts_off;
        }
    }
    if miss_off >= 0 && (file_size <= 0 || miss_off < file_size) {
        let rlen = if file_size > 0 { min(file_size - miss_off, EBML_MAX_RANGE_BYTES) } else { 65536 };
        range_req = RangeReq { offset: miss_off, length: rlen, valid: true };
        committed = true;
        return Status.NeedRange;
    }

    committed = true;
    return Status.Ok;
}

// Collects byte spans for top-level Segment `Tags` and `Attachments` elements into `spans_out`.
// Rolls back `spans_out` via `defer` on capacity overflow or invalid EBML input.
//
// Example:
//   var spans: PatchSpan[..8] = [];
//   let st = ebml_find_tag_spans(mkv_bytes, spans);
fn ebml_find_tag_spans<S>(src: const u8[:], spans_out: S&) -> Status {
    let saved_len = spans_out.len;
    var committed = false;
    defer if !committed {
        spans_out.resize(saved_len);
    }

    let seg_start, seg_end, seg_st = ebml_open_segment(src);
    guard seg_st.ok() else { return seg_st; }

    var p = seg_start;
    while p < seg_end {
        let elem, est = ebml_next_element(src, p, seg_end, EbmlBoundsMode.Nested);
        guard est.ok() else { return est; }
        if elem.id == EBML_ID_TAGS || elem.id == EBML_ID_ATTACHMENTS {
            guard spans_out.len < spans_out.cap else { return Status.BufferTooSmall; }
            spans_out.push(PatchSpan {
                offset:   elem.offset,
                old_len:  elem.end - elem.offset,
                data_off: elem.payload_start,
                data_len: elem.end - elem.payload_start,
            });
        }
        if elem.is_unknown_size { break; }
        p = elem.end;
    }

    committed = true;
    return Status.Ok;
}

fn ebml_void_elem(buf: u8[:], elem: EbmlElem) -> Status {
    let elem_off = elem.offset;
    let elem_end = elem.end;
    guard elem_off >= 0 && elem_end - elem_off >= 2 && elem_end <= buf.len else {
        return Status.CorruptedData;
    }
    var span = buf[elem_off..elem_end];
    let id_len = max(elem.size_vint_off - elem_off, 1);
    let vw = if span.len <= 128 {
        1
    } else {
        min(elem.size_vint_len + id_len - 1, EBML_MAX_SIZE_BYTES)
    };
    guard vw >= 1 && span.len >= 1 + vw else {
        return Status.CorruptedData;
    }
    let void_payload: u64 = (span.len - 1 - vw) as! u64;
    span[0] = EBML_ID_VOID as! u8;
    var vint = span[1..1 + vw];
    for &b, k in vint {
        let shift = ((vw - 1 - k) * 8) as! u32;
        b = ((void_payload >> shift) & 0xFF) as! u8;
    }
    let marker: u8 = (0x80 >> ((vw - 1) as! u32)) as! u8;
    span[1] |= marker;
    for &b in span[1 + vw..] {
        b = 0;
    }
    return Status.Ok;
}

fn ebml_strip_info_in_place(buf: u8[:], info: EbmlElem) -> Status {
    var has_priv = false;
    var p = info.payload_start;
    while p < info.end {
        let c, cst = ebml_next_element(buf, p, info.end, EbmlBoundsMode.Nested);
        guard cst.ok() else {
            return cst;
        }
        if c.id == EBML_ID_TITLE || c.id == EBML_ID_MUXING_APP || c.id == EBML_ID_WRITING_APP {
            has_priv = true;
        }
        p = c.end;
    }
    if !has_priv {
        return Status.Ok;
    }
    p = info.payload_start;
    while p < info.end {
        let c, _ = ebml_next_element(buf, p, info.end, EbmlBoundsMode.Nested);
        let next_p = c.end;
        if c.id == EBML_ID_TITLE || c.id == EBML_ID_MUXING_APP || c.id == EBML_ID_WRITING_APP || c.id == EBML_ID_CRC32 {
            let vst = ebml_void_elem(buf, c);
            guard vst.ok() else {
                return vst;
            }
        }
        p = next_p;
    }
    return Status.Ok;
}

// Marks top-level Segment `Tags` and `Attachments` elements (plus `Info` title/app tags) in `buf`
// as EBML `Void` (`0xEC`) and zeros their payload bytes in place without shifting Cluster offsets.
//
// Example:
//   let st = ebml_strip_tags_in_place(mkv_buf[..]);
fn ebml_strip_tags_in_place(buf: u8[:]) -> Status {
    let seg_start, seg_end, seg_st = ebml_open_segment(buf);
    guard seg_st.ok() else { return seg_st; }

    // Validate full sibling chain (and Info children) before mutating so truncated elements fail closed cleanly.
    var p = seg_start;
    while p < seg_end {
        let elem, est = ebml_next_element(buf, p, seg_end, EbmlBoundsMode.Nested);
        guard est.ok() else { return est; }
        if elem.id == EBML_ID_INFO {
            var ip = elem.payload_start;
            while ip < elem.end {
                let ic, icst = ebml_next_element(buf, ip, elem.end, EbmlBoundsMode.Nested);
                guard icst.ok() else { return icst; }
                ip = ic.end;
            }
        }
        if elem.is_unknown_size { break; }
        p = elem.end;
    }

    p = seg_start;
    while p < seg_end {
        let elem, _ = ebml_next_element(buf, p, seg_end, EbmlBoundsMode.Nested);
        let elem_end = elem.end;
        if elem.id == EBML_ID_TAGS || elem.id == EBML_ID_ATTACHMENTS {
            let vst = ebml_void_elem(buf, elem);
            guard vst.ok() else { return vst; }
        } else if elem.id == EBML_ID_INFO {
            let ist = ebml_strip_info_in_place(buf, elem);
            guard ist.ok() else { return ist; }
        }
        if elem.is_unknown_size { break; }
        p = elem_end;
    }
    return Status.Ok;
}
