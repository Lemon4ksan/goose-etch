// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Differential metadata oracle CLI runner for pure-Goose `etch` (`read` | `write` | `strip`).
import std;
import os;
import etch from "..";

var g_bag = etch::TagBag { .. };
var g_meta = etch::TagMeta { .. };
var g_in:    u8[>..]       = [];
var g_cover: u8[..1048576] = [];
var g_out:   u8[..4194304] = [];

inline fn reset_state() {
    g_bag.clear();
    g_meta.clear();
    g_cover.clear();
}

fn run_read() {
    reset_state();
    let det_c, det_m = etch::detect(g_in[..]);
    let st = etch::read_bag(g_in[..], g_bag, g_meta, g_cover);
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
    print("track_num=", g_meta.track_num, "\n");
    print("track_total=", g_meta.track_total, "\n");
    print("has_picture=", g_meta.has_picture, "\n");
    print("picture_mime=", g_meta.picture_mime.mime_str(), "\n");
    print("cover_len=", g_cover.len, "\n");
    print("has_exif=", g_meta.has_exif, "\n");
    print("has_gps=", g_meta.has_gps, "\n");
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

fn run_strip(out_path: const u8[:]) {
    g_out.clear();
    let st = etch::strip_privacy(g_in[..], etch::WriteOpts { strip_privacy: true, .. }, g_out);
    print("status=", st, "\n");
    guard st.ok() && write_file(out_path, g_out[..]) else { exit(1); }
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
    } else if mode[..] == "strip" && arg_count() >= 4 {
        var out_p: u8[>..] = [];
        arg(3, out_p);
        run_strip(out_p[..]);
    } else {
        exit(2);
    }
}
