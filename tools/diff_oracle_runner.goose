// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Differential metadata oracle CLI runner for pure-Goose `etch`
// (`read` | `write` | `strip` | `strip_gps` | `probe`).
import std;
import os;
import etch from "..";

const MAX_PROBE_STEPS: i64 = 16;

var g_bag = etch::TagBag { .. };
var g_meta = etch::TagMeta { .. };
var g_ps = etch::ProbeSession { .. };
var g_in:    u8[>..]       = [];
var g_cover: u8[..1048576] = [];
var g_out:   u8[..4194304] = [];

inline fn reset_state() {
    g_bag.clear();
    g_meta.clear();
    g_cover.clear();
}

fn print_meta(st: etch::Status, det_c: etch::ContainerKind, det_m: etch::MediaKind) {
    let c = if g_meta.container != etch::ContainerKind.Unknown { g_meta.container } else { det_c };
    let m = if g_meta.media_kind != etch::MediaKind.Unknown { g_meta.media_kind } else { det_m };
    print("status=", st, "\n");
    print("container=", c, "\n");
    print("media=", m, "\n");
    print("title=", g_meta.title_slice(), "\n");
    print("artist=", g_meta.artist_slice(), "\n");
    print("album=", g_meta.album_slice(), "\n");
    print("album_artist=", g_meta.album_artist_slice(), "\n");
    print("genre=", g_meta.genre_slice(), "\n");
    print("year=", g_meta.year_slice(), "\n");
    print("comment=", g_meta.comment_slice(), "\n");
    print("encoder=", g_meta.encoder_slice(), "\n");
    print("track_num=", g_meta.track_num, "\n");
    print("track_total=", g_meta.track_total, "\n");
    print("width=", g_meta.width, "\n");
    print("height=", g_meta.height, "\n");
    print("has_picture=", g_meta.has_picture, "\n");
    print("picture_mime=", g_meta.picture_mime.mime_str(), "\n");
    print("cover_len=", g_cover.len, "\n");
    print("has_exif=", g_meta.has_exif, "\n");
    print("has_gps=", g_meta.has_gps, "\n");
    print("has_xmp=", g_meta.has_xmp, "\n");
    print("has_icc=", g_meta.has_icc, "\n");
}

fn run_read() {
    reset_state();
    let det_c, det_m = etch::detect(g_in[..]);
    let st = etch::read_bag(g_in[..], g_bag, g_meta, g_cover);
    print_meta(st, det_c, det_m);
}

fn run_probe(head_len_arg: i64) {
    reset_state();
    let head_len = min(max(head_len_arg, 1), g_in.len);
    g_ps.begin(g_in.len);
    var req, st = g_ps.feed_head(g_in[..head_len], g_bag, g_meta, g_cover);
    var need_ranges: i64 = 0;
    for _ in MAX_PROBE_STEPS {
        if st != etch::Status.NeedRange || g_ps.done || !req.valid {
            break;
        }
        need_ranges += 1;
        guard req.offset >= 0 && req.offset <= g_in.len else {
            st = etch::Status.CorruptedData;
            break;
        }
        let avail = g_in.len - req.offset;
        let want = if req.length > 0 { min(req.length, avail) } else { avail };
        let hi = req.offset + max(want, 0);
        guard hi >= req.offset && hi <= g_in.len else {
            st = etch::Status.CorruptedData;
            break;
        }
        st = g_ps.feed_range(g_in[req.offset..hi], g_bag, g_meta, g_cover);
        req = g_ps.pending_req;
    }
    print("need_ranges=", need_ranges, "\n");
    print_meta(st, g_ps.container, g_ps.media_kind);
}

fn run_write(out_path: const u8[:], title: const u8[:], artist: const u8[:], album: const u8[:]) {
    reset_state();
    let _ = etch::read_bag(g_in[..], g_bag, g_meta, g_cover);
    g_meta.set_title(title);
    g_meta.set_artist(artist);
    g_meta.set_album(album);
    let _ = g_bag.from_meta(g_meta);
    let has_cov = g_meta.has_picture && g_cover.len > 0;
    let pm = if has_cov { g_meta.picture_mime } else { etch::PictureMime.None };
    let cov: const u8[:] = if has_cov { g_cover[..] } else { "" };
    g_out.clear();
    let st = etch::write(g_in[..], g_bag, g_meta, pm, cov, etch::WriteOpts { .. }, g_out);
    print("status=", st, "\n");
    guard st.ok() && write_file(out_path, g_out[..]) else { exit(1); }
}

fn run_strip(out_path: const u8[:], gps_only: bool) {
    g_out.clear();
    let opts = etch::WriteOpts {
        strip_privacy:  !gps_only,
        strip_gps_only: gps_only,
        ..
    };
    let st = etch::strip_privacy(g_in[..], opts, g_out);
    print("status=", st, "\n");
    guard st.ok() && write_file(out_path, g_out[..]) else { exit(1); }
}

fn parse_dec(s: const u8[:]) -> i64 {
    var acc: i64 = 0;
    for b in s {
        guard b >= '0' && b <= '9' else { return -1; }
        acc = acc * 10 + ((b - '0') as i64);
    }
    return acc;
}

fn main() {
    guard arg_count() >= 3 else { exit(2); }
    var mode: u8[>..] = [];
    var path: u8[>..] = [];
    arg(1, mode);
    arg(2, path);
    g_in.clear();
    guard read_file(path[..], g_in) else { exit(2); }
    if mode[..] == "read" {
        run_read();
    } else if mode[..] == "probe" && arg_count() >= 4 {
        var hlen_s: u8[>..] = [];
        arg(3, hlen_s);
        let hlen = parse_dec(hlen_s[..]);
        guard hlen > 0 else { exit(2); }
        run_probe(hlen);
    } else if mode[..] == "write" && arg_count() >= 7 {
        var out_p: u8[>..] = [];
        var t:     u8[>..] = [];
        var ar:    u8[>..] = [];
        var al:    u8[>..] = [];
        arg(3, out_p);
        arg(4, t);
        arg(5, ar);
        arg(6, al);
        run_write(out_p[..], t[..], ar[..], al[..]);
    } else if (mode[..] == "strip" || mode[..] == "strip_gps") && arg_count() >= 4 {
        var out_p: u8[>..] = [];
        arg(3, out_p);
        run_strip(out_p[..], mode[..] == "strip_gps");
    } else {
        exit(2);
    }
}
