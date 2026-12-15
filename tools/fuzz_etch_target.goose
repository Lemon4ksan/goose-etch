// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Hostile batch fuzz target for pure-Goose `etch` container detection, tag readers,
// tag writers, privacy strippers, Sans-IO `ProbeSession`, base64, encodings, and `TagBag`.
import std;
import os;
import etch from "..";

const MAX_PROBE_STEPS: i64 = 16;
const MAX_BAG_OPS:     i64 = 32;
const MAX_BATCH_COUNT: u32 = 4096;

var g_bag = etch::TagBag { .. };
var g_meta = etch::TagMeta { .. };
var g_ps = etch::ProbeSession { .. };
var g_out_a: u8[..32768] = [];
var g_out_b: u8[..32768] = [];
var g_cover: u8[..16384] = [];
var g_path:  u8[..1024]  = [];
var g_batch: u8[>..]     = [];

fn fuzz_read_u32(buf: const u8[:], pos: i64&) -> u32, bool {
    guard pos >= 0 && pos <= buf.len - 4 else { return 0, false; }
    let v: u32 = buf[pos] | ((buf[pos + 1] as u32) << 8) | ((buf[pos + 2] as u32) << 16) | ((buf[pos + 3] as u32) << 24);
    pos += 4;
    return v, true;
}

fn make_write_opts(sel: u8) -> etch::WriteOpts {
    let pad_mul: i64 = sel >> 5;
    return etch::WriteOpts {
        preserve_unknown: (sel & 1) != 0,
        strip_privacy:    (sel & 2) != 0,
        strip_gps_only:   (sel & 4) != 0,
        prefer_in_place:  (sel & 8) != 0,
        id3_padding:      if (sel & 16) != 0 { 0 } else { pad_mul * 64 },
    };
}

inline fn reset_all() {
    g_bag.clear();
    g_meta.clear();
    g_cover.clear();
}

fn fuzz_detect_read(payload: const u8[:]) {
    let _ck, _mk = etch::detect(payload);
    reset_all();
    let _ = etch::read_bag(payload, g_bag, g_meta, g_cover);
    let _ = g_bag.to_meta();
    g_meta.clear();
    g_cover.clear();
    let _ = etch::read(payload, g_meta, g_cover);
}

fn fuzz_read_write(payload: const u8[:]) {
    reset_all();
    let _ = etch::read_bag(payload, g_bag, g_meta, g_cover);
    let sel: u8 = if payload.len > 0 { payload[0] } else { 0 };
    let t_end = min(payload.len, 48);
    g_meta.set_title(if t_end > 0 { payload[..t_end] } else { "FuzzTitle" });
    let a_off = min(payload.len, 8);
    let a_end = min(payload.len, a_off + 32);
    g_meta.set_artist(if a_end > a_off { payload[a_off..a_end] } else { "FuzzArtist" });
    let trk: u16 = sel;
    g_meta.track_num = trk + 1;
    g_meta.track_total = 99;
    if (sel & 32) != 0 { let _ = g_bag.from_meta(g_meta); }

    let use_cov = (sel & 64) != 0 && g_cover.len > 0;
    let pm = if use_cov { g_meta.picture_mime } else { etch::PictureMime.None };
    let cov = if use_cov { g_cover[..] } else { payload[..0] };
    g_out_a.clear();
    if etch::write(payload, g_bag, g_meta, pm, cov, make_write_opts(sel), g_out_a).ok() {
        reset_all();
        g_out_b.clear();
        let _ = etch::read_bag(g_out_a[..], g_bag, g_meta, g_out_b);
    }
}

fn fuzz_strip_privacy(payload: const u8[:]) {
    let sel: u8 = if payload.len > 0 { payload[0] } else { 0 };
    let opts = make_write_opts(sel);
    g_out_a.clear();
    if etch::strip_privacy(payload, opts, g_out_a).ok() {
        reset_all();
        g_out_b.clear();
        let _ = etch::read_bag(g_out_a[..], g_bag, g_meta, g_out_b);
        if (sel & 32) != 0 {
            g_bag.clear_pictures();
            g_out_b.clear();
            let _ = etch::write(g_out_a[..], g_bag, g_meta, etch::PictureMime.None, payload[..0], opts, g_out_b);
        }
    }
}

fn fuzz_probe_session(payload: const u8[:]) {
    let sel:       u8  = if payload.len > 0 { payload[0] } else { 0 };
    let file_size: i64 = if (sel & 1) != 0 { -1 } else { payload.len };
    let sel_off:   i64 = sel >> 1;
    let head_len:  i64 = if payload.len <= 1 { payload.len } else { 1 + (sel_off % payload.len) };
    reset_all();
    g_ps.begin(file_size);
    var req, st = g_ps.feed_head(payload[..head_len], g_bag, g_meta, g_cover);
    for _ in MAX_PROBE_STEPS {
        if st != etch::Status.NeedRange || g_ps.done || !req.valid || payload.len == 0 { break; }
        let lo:   i64 = if req.offset >= 0 && req.offset < payload.len { req.offset } else { (req.offset & 0x7FFF_FFFF) % payload.len };
        let want: i64 = if req.length > 0 { min(req.length, payload.len - lo) } else { payload.len - lo };
        let hi:   i64 = lo + max(want, 0);
        guard lo >= 0 && hi >= lo && hi <= payload.len else { break; }
        st = g_ps.feed_range(payload[lo..hi], g_bag, g_meta, g_cover);
        req = g_ps.pending_req;
    }
}

fn fuzz_base64(payload: const u8[:]) {
    g_out_a.clear();
    if etch::b64_decode(payload, g_out_a) {
        g_out_b.clear();
        let _ = etch::b64_encode(g_out_a[..], g_out_b);
    }
    g_out_a.clear();
    if etch::b64_encode(payload[..min(payload.len, 8192)], g_out_a) {
        g_out_b.clear();
        let _ = etch::b64_decode(g_out_a[..], g_out_b);
    }
    var dec = etch::B64Decoder { .. };
    dec.reset();
    g_out_b.clear();
    let mid = payload.len / 2;
    if dec.feed(payload[..mid], g_out_b) && dec.feed(payload[mid..], g_out_b) {
        let _ = dec.finish(g_out_b);
    }
}

fn fuzz_encoding(payload: const u8[:]) {
    g_out_a.clear();
    let _ = etch::cp1251_decode_to_utf8(payload, g_out_a);
    g_out_b.clear();
    let _ = etch::cp1251_repair_mojibake(payload, g_out_b);
    g_out_a.clear();
    let _ = etch::cp1251_normalize_text(payload, g_out_a);
    g_out_b.clear();
    let _ = etch::latin1_to_utf8(payload, g_out_b);
    g_out_a.clear();
    let _ = etch::utf16_to_utf8(payload, etch::Utf16Endian.Little, etch::Utf16Bom.Auto, g_out_a);
    g_out_b.clear();
    let _ = etch::utf16_to_utf8(payload, etch::Utf16Endian.Big, etch::Utf16Bom.Omit, g_out_b);
    g_out_b.clear();
    let _ = etch::utf8_to_utf16(g_out_a[..], etch::Utf16Endian.Little, etch::Utf16Bom.Omit, etch::Utf16Null.Omit, g_out_b);
    g_out_b.clear();
    let _ = etch::utf8_to_utf16(payload[..min(payload.len, 4096)], etch::Utf16Endian.Big, etch::Utf16Bom.Omit, etch::Utf16Null.Write, g_out_b);
}

fn fuzz_compound(payload: const u8[:]) {
    let sel: u8 = if payload.len > 0 { payload[0] } else { 0 };
    let opts = make_write_opts(sel);
    reset_all();
    let _ = etch::read_bag(payload, g_bag, g_meta, g_cover);
    g_meta.set_title("CompoundFuzz");
    g_out_a.clear();
    let wst = etch::write(payload, g_bag, g_meta, etch::PictureMime.None, payload[..0], opts, g_out_a);
    let stage = if wst.ok() { g_out_a[..] } else { payload };
    g_out_b.clear();
    if etch::strip_privacy(stage, opts, g_out_b).ok() {
        reset_all();
        let _ = etch::read_bag(g_out_b[..], g_bag, g_meta, g_cover);
    }
}

fn fuzz_tag_bag(payload: const u8[:]) {
    g_bag.clear();
    g_meta.clear();
    var pos: i64 = 0;
    for step in MAX_BAG_OPS {
        if pos + 2 >= payload.len { break; }
        let op = payload[pos];
        let klen: i64 = payload[pos + 1] & 31;
        let vlen: i64 = payload[pos + 2] & 127;
        pos += 3;
        let kend = min(payload.len, pos + klen);
        let key = payload[pos..kend];
        let vend = min(payload.len, kend + vlen);
        let val = payload[kend..vend];
        pos = vend;
        match op & 3 {
            0 => { let _ = g_bag.set_text(key, val); },
            1 => {
                let _v, _ok = g_bag.get_text(key);
                let _f = g_bag.first_nonempty(key, "TITLE", "ARTIST");
            },
            2 => { let _ = g_bag.remove_key(key); },
            _ => {
                var pm = etch::PicMeta { .. };
                pm.mime = etch::PictureMime.Jpeg;
                pm.pic_type = (step & 7) as u8;
                pm.data_len = val.len;
                let _ = g_bag.set_picture(pm);
            },
        }
    }
    g_meta = g_bag.to_meta();
    let _ = g_bag.from_meta(g_meta);
}

fn main() {
    guard arg_count() >= 2 else { exit(2); }
    g_batch.clear();
    arg(1, g_batch);
    guard g_batch.len <= 1024 else { exit(2); }
    g_path.clear();
    for &b in g_batch[..] { g_path.push(b); }
    g_batch.clear();
    guard read_file(g_path[..], g_batch) else { exit(2); }
    var pos: i64 = 0;
    let count, ok_c = fuzz_read_u32(g_batch[..], pos);
    guard ok_c && count <= MAX_BATCH_COUNT else { exit(3); }
    for _ in count {
        guard pos >= 0 && pos < g_batch.len else { exit(3); }
        let kind = g_batch[pos];
        pos += 1;
        let plen_u32, ok_l = fuzz_read_u32(g_batch[..], pos);
        let plen: i64 = plen_u32;
        guard ok_l && plen >= 0 && pos >= 0 && plen <= g_batch.len - pos else { exit(3); }
        let end_pos = pos + plen;
        guard pos >= 0 && end_pos >= pos && end_pos <= g_batch.len else { exit(3); }
        let payload = g_batch[pos..end_pos];
        pos = end_pos;
        match kind & 7 {
            0 => fuzz_detect_read(payload),
            1 => fuzz_read_write(payload),
            2 => fuzz_strip_privacy(payload),
            3 => fuzz_probe_session(payload),
            4 => fuzz_base64(payload),
            5 => fuzz_encoding(payload),
            6 => fuzz_compound(payload),
            _ => fuzz_tag_bag(payload),
        }
    }
}
