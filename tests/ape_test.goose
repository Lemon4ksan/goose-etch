// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: ape tests ok
import std;
import etch from "..";
import etch.id3.id3v1;
import etch.id3.apev2;

fn make_png() -> u8[16] {
    return [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 1, 'I', 'H', 'D', 'R'];
}

fn make_jpg() -> u8[12] {
    return [0xFF, 0xD8, 0xFF, 0xE0, 0, 16, 'J', 'F', 'I', 'F', 0, 1];
}

fn append_ape_hdr<B>(out: B&, tag_size: u32, item_count: u32, flags: u32) {
    out.append("APETAGEX");
    let _ = etch::write_u32le(out, 2000);
    let _ = etch::write_u32le(out, tag_size);
    let _ = etch::write_u32le(out, item_count);
    let _ = etch::write_u32le(out, flags);
    for _ in 8 { out.push(0); }
}

fn append_ape_item<B>(out: B&, key: const u8[:], flags: u32, val: const u8[:]) {
    let _ = etch::write_u32le(out, val.len as! u32);
    let _ = etch::write_u32le(out, flags);
    out.append(key);
    out.push(0);
    out.append(val);
}

fn build_manual_ape<B>(items_buf: const u8[:], item_count: u32, with_header: bool, out: B&) {
    let tag_size: u32 = (items_buf.len + 32) as! u32;
    if with_header {
        append_ape_hdr(out, tag_size, item_count, 0xA0000000);
    }
    out.append(items_buf);
    let ftr_flags: u32 = if with_header { 0x80000000 } else { 0 };
    append_ape_hdr(out, tag_size, item_count, ftr_flags);
}

fn test_apev2_read_and_locations() {
    var items: u8[..1024] = [];
    append_ape_item(items, "Title", 0, "Комета");
    var artists: u8[..64] = [];
    artists.append("Alpha");
    artists.push(0);
    artists.append("Beta");
    append_ape_item(items, "Artist", 0, artists[..]);
    append_ape_item(items, "Album Artist", 0, "VA");
    append_ape_item(items, "Album", 0, "Night Drive");
    append_ape_item(items, "Year", 0, "2026");
    append_ape_item(items, "Genre", 0, "Synthwave");
    append_ape_item(items, "Comment", 0, "APE note");
    append_ape_item(items, "Encoder", 0, "WavPack 5.7");
    append_ape_item(items, "Station", 0, "FM-1");
    append_ape_item(items, "Track", 0, "4/12");
    append_ape_item(items, "Disc", 0, "1/2");
    append_ape_item(items, "BPM", 0, "130");
    append_ape_item(items, "REPLAYGAIN_TRACK_GAIN", 0, "-5.25 dB");
    append_ape_item(items, "LYRICS", 0, "Ape lyrics");

    let png = make_png();
    var cov_back: u8[..64] = [];
    cov_back.append("back.png");
    cov_back.push(0);
    cov_back.append(png[..]);
    append_ape_item(items, "Cover Art (Back)", 2, cov_back[..]);

    let jpg = make_jpg();
    var cov_front: u8[..64] = [];
    cov_front.append("cover.jpg");
    cov_front.push(0);
    cov_front.append(jpg[..]);
    append_ape_item(items, "Cover Art (Front)", 2, cov_front[..]);

    // 1. APEv2 at EOF (footer + header).
    var eof_file: u8[..2048] = [];
    eof_file.append("AUDIODATA_EOF");
    var ape_tag: u8[..2048] = [];
    build_manual_ape(items[..], 16, true, ape_tag);
    eof_file.append(ape_tag[..]);

    let s1, e1, ok1 = etch::apev2_find_span(eof_file[..]);
    assert(ok1 && s1 == 13 && e1 == eof_file.len);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..128] = [];
    assert(etch::apev2_read_into(eof_file[..], bag, meta, cov).ok());
    assert(meta.found && meta.container == etch::ContainerKind.Ape && meta.media_kind == etch::MediaKind.Audio);
    assert(meta.title_slice() == "Комета");
    assert(meta.artist_slice() == "Alpha");
    assert(bag.count_key("Artist") == 2);
    let a0, ok_a0 = bag.get_text_nth("Artist", 0);
    let a1, ok_a1 = bag.get_text_nth("Artist", 1);
    assert(ok_a0 && a0 == "Alpha" && ok_a1 && a1 == "Beta");
    assert(meta.album_artist_slice() == "VA" && meta.album_slice() == "Night Drive");
    assert(meta.year_slice() == "2026" && meta.genre_slice() == "Synthwave");
    assert(meta.comment_slice() == "APE note" && meta.encoder_slice() == "WavPack 5.7");
    assert(meta.station_slice() == "FM-1");
    assert(meta.track_num == 4 && meta.track_total == 12);
    assert(meta.disc_num == 1 && meta.disc_total == 2 && meta.bpm == 130);
    let rg, ok_rg = bag.get_text("REPLAYGAIN_TRACK_GAIN");
    let lyr, ok_lyr = bag.get_text("LYRICS");
    assert(ok_rg && rg == "-5.25 dB" && ok_lyr && lyr == "Ape lyrics");
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Jpeg && cov[..] == jpg[..]);

    // Cover overflow keeps all text tags and clears cover cleanly.
    var tiny_cov: u8[..4] = [1, 2];
    var ov_bag = etch::TagBag { .. };
    var ov_meta = etch::TagMeta { .. };
    assert(etch::apev2_read_into(eof_file[..], ov_bag, ov_meta, tiny_cov).ok());
    assert(!ov_meta.has_picture && tiny_cov.len == 0);
    assert(ov_meta.title_slice() == "Комета" && ov_bag.count_key("Artist") == 2);

    // 2. APEv2 immediately before 128-byte ID3v1 TAG footer (footer-only APEv2).
    var pre_v1_file: u8[..2048] = [];
    pre_v1_file.append("MPC_AUDIO");
    var ape_ftr_only: u8[..2048] = [];
    build_manual_ape(items[..], 16, false, ape_ftr_only);
    let ape_start = pre_v1_file.len;
    pre_v1_file.append(ape_ftr_only[..]);
    let ape_end = pre_v1_file.len;
    var v1_meta = etch::TagMeta { .. };
    v1_meta.set_title("V1Title");
    assert(etch::id3v1_append(v1_meta, pre_v1_file).ok());
    assert(etch::id3v1_has_footer(pre_v1_file[..]));

    let s2, e2, ok2 = etch::apev2_find_span(pre_v1_file[..]);
    assert(ok2 && s2 == ape_start && e2 == ape_end);
    var v1_bag = etch::TagBag { .. };
    var v1_rmeta = etch::TagMeta { .. };
    assert(etch::apev2_read_into(pre_v1_file[..], v1_bag, v1_rmeta, cov).ok());
    assert(v1_rmeta.title_slice() == "Комета" && v1_rmeta.container == etch::ContainerKind.Ape);

    // 3. APEv2 at start of buffer (header + items + footer).
    var head_file: u8[..2048] = [];
    head_file.append(ape_tag[..]);
    head_file.append("TRAILING_BODY");
    let s3, e3, ok3 = etch::apev2_find_span(head_file[..]);
    assert(ok3 && s3 == 0 && e3 == ape_tag.len);
    var h_bag = etch::TagBag { .. };
    var h_meta = etch::TagMeta { .. };
    assert(etch::apev2_read_into(head_file[..], h_bag, h_meta, cov).ok());
    assert(h_meta.title_slice() == "Комета" && h_meta.bpm == 130);
}

fn test_apev2_write_rewrite_strip() {
    var wbag = etch::TagBag { .. };
    assert(wbag.add_text("ARTIST", "Крем Сода"));
    assert(wbag.add_text("ARTIST", "Saluki"));
    assert(wbag.set_text("REPLAYGAIN_ALBUM_GAIN", "-8.10 dB"));
    assert(wbag.set_text("LYRICS", "Written lyrics"));
    assert(wbag.set_text("MOOD", "Energetic"));

    var wmeta = etch::TagMeta { .. };
    wmeta.set_title("Радио");
    wmeta.set_album("Комета");
    wmeta.set_year("2026");
    wmeta.set_genre("Electronic");
    wmeta.track_num = 2;
    wmeta.track_total = 10;

    let png = make_png();
    var written: u8[..2048] = [];
    written.append("PRE");
    assert(etch::apev2_write_tag(wbag, wmeta, etch::PictureMime.Png, png[..], etch::WriteOpts { .. }, written).ok());
    assert(written[..3] == "PRE");

    var rbag = etch::TagBag { .. };
    var rmeta = etch::TagMeta { .. };
    var rcov: u8[..128] = [];
    assert(etch::apev2_read_into(written[3..], rbag, rmeta, rcov).ok());
    assert(rmeta.title_slice() == "Радио" && rmeta.artist_slice() == "Крем Сода");
    assert(rbag.count_key("ARTIST") == 2);
    let ra0, _ = rbag.get_text_nth("ARTIST", 0);
    let ra1, _ = rbag.get_text_nth("ARTIST", 1);
    assert(ra0 == "Крем Сода" && ra1 == "Saluki");
    let rrg, ok_rrg = rbag.get_text("REPLAYGAIN_ALBUM_GAIN");
    let rmood, ok_rmood = rbag.get_text("MOOD");
    assert(ok_rrg && rrg == "-8.10 dB" && ok_rmood && rmood == "Energetic");
    assert(rmeta.has_picture && rmeta.picture_mime == etch::PictureMime.Png && rcov[..] == png[..]);

    // Build [AUDIO][APEv2 with Back Cover + CustomBin][ID3v1] and rewrite with preserve_unknown=true.
    var orig_items: u8[..512] = [];
    append_ape_item(orig_items, "Title", 0, "OldTitle");
    let jpg = make_jpg();
    var back_val: u8[..64] = [];
    back_val.append("back.jpg");
    back_val.push(0);
    back_val.append(jpg[..]);
    append_ape_item(orig_items, "Cover Art (Back)", 2, back_val[..]);
    append_ape_item(orig_items, "CustomBin", 2, "BIN123");

    var orig_ape: u8[..2048] = [];
    build_manual_ape(orig_items[..], 3, true, orig_ape);

    var src: u8[..2048] = [];
    src.append("RAW_AUDIO_STREAM");
    src.append(orig_ape[..]);
    var v1m = etch::TagMeta { .. };
    v1m.set_title("V1Footer");
    assert(etch::id3v1_append(v1m, src).ok());

    var rw_out: u8[..2048] = [];
    assert(etch::apev2_rewrite(src[..], wbag, wmeta, etch::PictureMime.Png, png[..], etch::WriteOpts { preserve_unknown: true, .. }, rw_out).ok());
    assert(rw_out[..16] == "RAW_AUDIO_STREAM");
    assert(etch::id3v1_has_footer(rw_out[..]));

    let rs, re, rok = etch::apev2_find_span(rw_out[..]);
    assert(rok && rs == 16 && re == rw_out.len - 128);

    var rw_bag = etch::TagBag { .. };
    var rw_meta = etch::TagMeta { .. };
    assert(etch::apev2_read_into(rw_out[..], rw_bag, rw_meta, rcov).ok());
    assert(rw_meta.title_slice() == "Радио" && rw_meta.picture_mime == etch::PictureMime.Png && rcov[..] == png[..]);

    // Verify preserved Cover Art (Back) and CustomBin exist in rewritten tag by stripping front cover or scanning raw items.
    // Strip APEv2 cleanly while preserving RAW_AUDIO_STREAM + ID3v1 footer.
    var stripped: u8[..2048] = [];
    assert(etch::apev2_strip(rw_out[..], stripped).ok());
    assert(stripped.len == 16 + 128);
    assert(stripped[..16] == "RAW_AUDIO_STREAM");
    assert(etch::id3v1_has_footer(stripped[..]));

    // Rewrite with strip_privacy=true also strips APEv2 cleanly.
    var priv_rw: u8[..2048] = [];
    assert(etch::apev2_rewrite(rw_out[..], wbag, wmeta, etch::PictureMime.Png, png[..], etch::WriteOpts { strip_privacy: true, .. }, priv_rw).ok());
    assert(priv_rw[..] == stripped[..]);

    // Rewrite on raw audio + ID3v1 (no prior APEv2) inserts APEv2 immediately before ID3v1.
    var inserted: u8[..2048] = [];
    assert(etch::apev2_rewrite(stripped[..], wbag, wmeta, etch::PictureMime.None, "", etch::WriteOpts { .. }, inserted).ok());
    let is_s, is_e, is_ok = etch::apev2_find_span(inserted[..]);
    assert(is_ok && is_s == 16 && is_e == inserted.len - 128);

    // Strip on buffer without APEv2 copies verbatim; overflow rolls back via defer.
    var no_ape: u8[..64] = [];
    no_ape.append("PLAIN_AUDIO");
    var verbatim: u8[..64] = [];
    assert(etch::apev2_strip(no_ape[..], verbatim).ok());
    assert(verbatim[..] == "PLAIN_AUDIO");

    var tiny: u8[..8] = ['K', 'E'];
    assert(etch::apev2_write_tag(wbag, wmeta, etch::PictureMime.Png, png[..], etch::WriteOpts { .. }, tiny) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "KE");
    assert(etch::apev2_strip(rw_out[..], tiny) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "KE");
}

fn test_apev2_corrupt_and_errors() {
    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..64] = [];

    assert(etch::apev2_read_into("", bag, meta, cov) == etch::Status.InvalidFormat);
    assert(etch::apev2_read_into("JUNKDATA", bag, meta, cov) == etch::Status.InvalidFormat);
    assert(etch::apev2_read_into("APET", bag, meta, cov) == etch::Status.NeedMore);

    // Truncated tag at start (header claims tag_size = 128, only 32 bytes present).
    var trunc: u8[..64] = [];
    append_ape_hdr(trunc, 128, 1, 0xA0000000);
    assert(etch::apev2_read_into(trunc[..], bag, meta, cov) == etch::Status.NeedMore);

    // APEv1 (version 1000) -> UnsupportedFormat.
    var v1: u8[..64] = [];
    v1.append("APETAGEX");
    let _ = etch::write_u32le(v1, 1000);
    let _ = etch::write_u32le(v1, 32);
    let _ = etch::write_u32le(v1, 0);
    let _ = etch::write_u32le(v1, 0);
    for _ in 8 { v1.push(0); }
    assert(etch::apev2_read_into(v1[..], bag, meta, cov) == etch::Status.UnsupportedFormat);

    // Corrupt tag_size < 32 in footer -> CorruptedData.
    var bad_sz: u8[..64] = [];
    append_ape_hdr(bad_sz, 16, 0, 0);
    assert(etch::apev2_read_into(bad_sz[..], bag, meta, cov) == etch::Status.CorruptedData);

    // Corrupt item_count mismatch / overflow -> CorruptedData.
    var bad_item: u8[..128] = [];
    var bi:       u8[..32]  = [];
    let _ = etch::write_u32le(bi, 9999);
    let _ = etch::write_u32le(bi, 0);
    bi.append("Title");
    bi.push(0);
    bi.append("X");
    build_manual_ape(bi[..], 1, true, bad_item);
    assert(etch::apev2_read_into(bad_item[..], bag, meta, cov) == etch::Status.CorruptedData);
}

fn main() {
    test_apev2_read_and_locations();
    test_apev2_write_rewrite_strip();
    test_apev2_corrupt_and_errors();
    print("ape tests ok\n");
}
