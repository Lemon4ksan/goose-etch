// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: riff tests ok
import std;
import etch from "..";
import etch.id3.id3v2;
import etch.riff.riff_tags;

fn push_le16<B>(out: B&, v: u16) {
    let _ = etch::write_u16le(out, v);
}

fn push_le32<B>(out: B&, v: u32) {
    let _ = etch::write_u32le(out, v);
}

fn push_le24<B>(out: B&, v: u32) {
    out.push((v & 0xFF) as! u8);
    out.push(((v >> 8) & 0xFF) as! u8);
    out.push(((v >> 16) & 0xFF) as! u8);
}

fn append_riff<B>(out: B&, cid: const u8[:], payload: const u8[:]) {
    out.append(cid);
    push_le32(out, payload.len as! u32);
    out.append(payload);
    if (payload.len & 1) != 0 {
        out.push(0);
    }
}

fn make_png() -> u8[16] {
    return [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 1, 'I', 'H', 'D', 'R'];
}

fn test_wav_read_merge() {
    var list_body: u8[..512] = [];
    list_body.append("INFO");
    // Odd-sized chunks test csz & 1 padding!
    append_riff(list_body, "INAM", "WavListTitle\x00"); // len 13 (odd -> +1 pad)
    // CP1251 "Кино" (0xCA 0xE8 0xED 0xEE) + NUL (len 5 odd!)
    let iart_1251: u8[5] = [0xCA, 0xE8, 0xED, 0xEE, 0];
    append_riff(list_body, "IART", iart_1251[..]);
    append_riff(list_body, "IPRD", "WavAlbum\x00"); // len 9 (odd)
    append_riff(list_body, "ICRD", "2020\x00"); // len 5 (odd)
    append_riff(list_body, "ITRK", "8/12\x00");
    append_riff(list_body, "IGNR", "Rock\x00");
    append_riff(list_body, "ICMT", "WavNote\x00");
    append_riff(list_body, "ISFT", "WavTool\x00");

    // Embedded ID3v2.4 tag overriding only TIT2 + providing PNG APIC.
    var id3_meta = etch::TagMeta { .. };
    id3_meta.set_title("WavId3Override");
    var id3_bag = etch::TagBag { .. };
    var id3_chunk: u8[..256] = [];
    let png = make_png();
    assert(etch::id3v2_write_v24(
        id3_bag,
        id3_meta,
        "",
        etch::PictureMime.Png,
        png[..],
        etch::WriteOpts { id3_padding: 0, .. },
        id3_chunk,
    ).ok());

    var fmt: u8[..16] = [];
    push_le16(fmt, 1); // PCM
    push_le16(fmt, 2); // 2ch
    push_le32(fmt, 48000);
    push_le32(fmt, 192000); // byte_rate
    push_le16(fmt, 4);
    push_le16(fmt, 16);

    var pcm_data: u8[..256] = [];
    for i in 192 { pcm_data.push((i & 0xFF) as! u8); }

    var wav: u8[..1536] = [];
    wav.append("RIFF");
    push_le32(wav, 0);
    wav.append("WAVE");
    append_riff(wav, "fmt ", fmt[..]);
    append_riff(wav, "LIST", list_body[..]);
    append_riff(wav, "id3 ", id3_chunk[..]);
    append_riff(wav, "data", pcm_data[..]);
    assert(etch::patch_u32le(wav[..], 4, (wav.len - 8) as! u32));

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..128] = [];
    assert(etch::riff_read_wav(wav[..], bag, meta, cov).ok());
    assert(meta.found && meta.container == etch::ContainerKind.Wav);
    assert(meta.sample_rate_hz == 48000 && meta.channels == 2 && meta.bit_depth == 16);
    assert(meta.bitrate_kbps == 1536 && meta.duration_ms == 1);
    assert(meta.title_slice() == "WavId3Override");
    assert(meta.artist_slice() == "Кино");
    assert(meta.album_slice() == "WavAlbum" && meta.year_slice() == "2020");
    assert(meta.track_num == 8 && meta.track_total == 12);
    assert(meta.genre_slice() == "Rock" && meta.comment_slice() == "WavNote");
    assert(meta.encoder_slice() == "WavTool");
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Png && cov[..] == png[..]);

    // Order independence: embedded id3 chunk appearing BEFORE LIST/INFO still overrides INAM.
    var wav_rev: u8[..1536] = [];
    wav_rev.append("RIFF");
    push_le32(wav_rev, 0);
    wav_rev.append("WAVE");
    append_riff(wav_rev, "fmt ", fmt[..]);
    append_riff(wav_rev, "id3 ", id3_chunk[..]);
    append_riff(wav_rev, "LIST", list_body[..]);
    append_riff(wav_rev, "data", pcm_data[..]);
    assert(etch::patch_u32le(wav_rev[..], 4, (wav_rev.len - 8) as! u32));
    var rev_bag = etch::TagBag { .. };
    var rev_meta = etch::TagMeta { .. };
    var rev_cov: u8[..128] = [];
    assert(etch::riff_read_wav(wav_rev[..], rev_bag, rev_meta, rev_cov).ok());
    assert(rev_meta.title_slice() == "WavId3Override" && rev_meta.artist_slice() == "Кино");
}

fn test_wav_rewrite_strip_and_errors() {
    var fmt: u8[..16] = [];
    push_le16(fmt, 1);
    push_le16(fmt, 1);
    push_le32(fmt, 44100);
    push_le32(fmt, 88200);
    push_le16(fmt, 2);
    push_le16(fmt, 16);

    var pcm:     u8[8]     = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    var src_wav: u8[..512] = [];
    src_wav.append("RIFF");
    push_le32(src_wav, 0);
    src_wav.append("WAVE");
    append_riff(src_wav, "fmt ", fmt[..]);
    append_riff(src_wav, "data", pcm[..]);
    assert(etch::patch_u32le(src_wav[..], 4, (src_wav.len - 8) as! u32));

    var new_meta = etch::TagMeta { .. };
    new_meta.set_title("Комета");
    new_meta.set_artist("Крем Сода");
    new_meta.set_album("Комета EP");
    new_meta.set_year("2026");
    new_meta.set_genre("Electronic");
    new_meta.track_num = 3;
    new_meta.track_total = 11;
    let new_bag = etch::TagBag { .. };
    let png = make_png();

    var rewritten: u8[..1024] = [];
    assert(etch::riff_rewrite_wav_info(
        src_wav[..],
        new_bag,
        new_meta,
        "etch-wav",
        etch::PictureMime.Png,
        png[..],
        etch::WriteOpts { .. },
        rewritten,
    ).ok());

    var rt_bag = etch::TagBag { .. };
    var rt_meta = etch::TagMeta { .. };
    var rt_cov: u8[..64] = [];
    assert(etch::riff_read_wav(rewritten[..], rt_bag, rt_meta, rt_cov).ok());
    assert(rt_meta.title_slice() == "Комета" && rt_meta.artist_slice() == "Крем Сода");
    assert(rt_meta.track_num == 3 && rt_meta.track_total == 11);
    let iprt_val, has_iprt = rt_bag.get_text("IPRT");
    assert(has_iprt && iprt_val == "3/11");
    assert(rt_meta.encoder_slice() == "etch-wav");
    assert(rt_meta.has_picture && rt_cov[..] == png[..]);

    // Cover overflow on WAV keeps text/audio fields intact and returns Ok.
    var tiny_cov: u8[..4] = [0xAA];
    var ov_bag = etch::TagBag { .. };
    var ov_meta = etch::TagMeta { .. };
    assert(etch::riff_read_wav(rewritten[..], ov_bag, ov_meta, tiny_cov).ok());
    assert(!ov_meta.has_picture && tiny_cov.len == 0);
    assert(ov_meta.title_slice() == "Комета" && ov_meta.sample_rate_hz == 44100);

    // Strip WAV metadata chunks and confirm audio chunks remain bit-exact.
    var stripped: u8[..512] = [];
    assert(etch::riff_strip_wav_tags(rewritten[..], stripped).ok());
    assert(stripped[..] == src_wav[..]);

    // Overflow rollback check on rewrite.
    var small_out: u8[..32] = [];
    small_out.append("KEEP");
    assert(etch::riff_rewrite_wav_info(
        src_wav[..],
        new_bag,
        new_meta,
        "etch-wav",
        etch::PictureMime.Png,
        png[..],
        etch::WriteOpts { .. },
        small_out,
    ) == etch::Status.BufferTooSmall);
    assert(small_out[..] == "KEEP");

    // Truncated WAV fails closed.
    let trunc_wav: u8[16] = ['R', 'I', 'F', 'F', 100, 0, 0, 0, 'W', 'A', 'V', 'E', 'f', 'm', 't', ' '];
    assert(!etch::riff_read_wav(trunc_wav[..], rt_bag, rt_meta, rt_cov).ok());
}

fn build_vp8_payload(w: u16, h: u16) -> u8[10] {
    let wl = (w & 0xFF) as! u8;
    let wh = ((w >> 8) & 0x3F) as! u8;
    let hl = (h & 0xFF) as! u8;
    let hh = ((h >> 8) & 0x3F) as! u8;
    return [0x10, 0x00, 0x00, 0x9D, 0x01, 0x2A, wl, wh, hl, hh];
}

fn test_webp_inspect_and_strip() {
    // 1. Simple VP8 keyframe (640x480).
    var w_vp8: u8[..64] = [];
    w_vp8.append("RIFF");
    push_le32(w_vp8, 0);
    w_vp8.append("WEBP");
    let vp8_pay = build_vp8_payload(640, 480);
    append_riff(w_vp8, "VP8 ", vp8_pay[..]);
    assert(etch::patch_u32le(w_vp8[..], 4, (w_vp8.len - 8) as! u32));

    let i1, st1 = etch::riff_inspect_webp(w_vp8[..]);
    assert(st1.ok() && i1.width == 640 && i1.height == 480);
    assert(!i1.has_exif && !i1.has_xmp && !i1.has_icc);

    // 2. Simple VP8L lossless (1920x1080).
    var w_vp8l: u8[..64] = [];
    w_vp8l.append("RIFF");
    push_le32(w_vp8l, 0);
    w_vp8l.append("WEBP");
    let bits: u32 = ((1080 - 1) << 14) | (1920 - 1);
    var vp8l_pay: u8[..8] = [0x2F];
    push_le32(vp8l_pay, bits);
    append_riff(w_vp8l, "VP8L", vp8l_pay[..]);
    assert(etch::patch_u32le(w_vp8l[..], 4, (w_vp8l.len - 8) as! u32));

    let i2, st2 = etch::riff_inspect_webp(w_vp8l[..]);
    assert(st2.ok() && i2.width == 1920 && i2.height == 1080);

    // 3. Extended VP8X (4000x3000) with ICCP (0x20) + ALPHA (0x10) + EXIF (0x08) + XMP (0x04).
    var vp8x_pay: u8[..16] = [];
    push_le32(vp8x_pay, 0x3C);
    push_le24(vp8x_pay, 4000 - 1);
    push_le24(vp8x_pay, 3000 - 1);
    let icc_pay:  u8[4]  = ['I', 'C', 'C', '1'];
    let alph_pay: u8[4]  = [0x01, 0x02, 0x03, 0x04];
    let exif_pay: u8[11] = ['I', 'I', '*', 0, 8, 0, 0, 0, 0, 0, 9];
    let xmp_pay = "<x:xmpmeta/>";

    var w_ext: u8[..256] = [];
    w_ext.append("RIFF");
    push_le32(w_ext, 0);
    w_ext.append("WEBP");
    append_riff(w_ext, "VP8X", vp8x_pay[..]);
    append_riff(w_ext, "ICCP", icc_pay[..]);
    append_riff(w_ext, "ALPH", alph_pay[..]);
    append_riff(w_ext, "VP8 ", vp8_pay[..]);
    append_riff(w_ext, "EXIF", exif_pay[..]);
    append_riff(w_ext, "XMP ", xmp_pay);
    assert(etch::patch_u32le(w_ext[..], 4, (w_ext.len - 8) as! u32));

    let i3, st3 = etch::riff_inspect_webp(w_ext[..]);
    assert(st3.ok() && i3.width == 4000 && i3.height == 3000);
    assert(i3.has_icc && i3.has_exif && i3.has_xmp);
    assert(w_ext[i3.exif_off..i3.exif_off + i3.exif_len] == exif_pay[..]);

    // Strip EXIF + XMP while keeping ICCP + ALPHA + VP8 bit-exact.
    var stripped: u8[..256] = [];
    assert(etch::webp_strip_chunks(
        w_ext[..],
        "",
        etch::WebpXmpMode.Strip,
        etch::WebpIccMode.Keep,
        stripped,
    ).ok());
    let i_s, st_s = etch::riff_inspect_webp(stripped[..]);
    assert(st_s.ok() && i_s.width == 4000 && i_s.height == 3000);
    assert(!i_s.has_exif && !i_s.has_xmp && i_s.has_icc);
    // Verify VP8X flags cleared EXIF/XMP (0x08/0x04) and kept ICCP/ALPHA (0x20/0x10 = 0x30).
    let flags_s, _ = etch::read_u32le(stripped[..], 20);
    assert(flags_s == 0x30);

    // Replace EXIF with sanitized EXIF and strip XMP + ICCP (keeping ALPHA 0x10 + EXIF 0x08 = 0x18).
    let clean_exif: u8[8] = ['M', 'M', 0, '*', 0, 0, 0, 8];
    var replaced: u8[..256] = [];
    assert(etch::webp_strip_chunks(
        w_ext[..],
        clean_exif[..],
        etch::WebpXmpMode.Strip,
        etch::WebpIccMode.Strip,
        replaced,
    ).ok());
    let i_r, st_r = etch::riff_inspect_webp(replaced[..]);
    assert(st_r.ok() && i_r.has_exif && !i_r.has_xmp && !i_r.has_icc);
    assert(replaced[i_r.exif_off..i_r.exif_off + i_r.exif_len] == clean_exif[..]);
    let flags_r, _ = etch::read_u32le(replaced[..], 20);
    assert(flags_r == 0x18);

    // Strip EXIF while keeping XMP, ICCP, ALPHA, VP8 bit-exact (0x34 = 0x20 + 0x10 + 0x04).
    var keep_xmp: u8[..256] = [];
    assert(etch::webp_strip_chunks(
        w_ext[..],
        "",
        etch::WebpXmpMode.Keep,
        etch::WebpIccMode.Keep,
        keep_xmp,
    ).ok());
    let i_kx, st_kx = etch::riff_inspect_webp(keep_xmp[..]);
    assert(st_kx.ok() && !i_kx.has_exif && i_kx.has_xmp && i_kx.has_icc);
    let flags_kx, _ = etch::read_u32le(keep_xmp[..], 20);
    assert(flags_kx == 0x34);

    // Overflow rollback check on WebP strip.
    var tiny: u8[..16] = [];
    tiny.append("KEEP");
    assert(etch::webp_strip_chunks(
        w_ext[..],
        "",
        etch::WebpXmpMode.Strip,
        etch::WebpIccMode.Strip,
        tiny,
    ) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "KEEP");

    // 4. webp_write_exif: upgrade simple VP8 (640x480) to extended VP8X + odd-sized EXIF.
    let odd_exif: u8[9] = ['I', 'I', '*', 0, 8, 0, 0, 0, 0x77];
    var up_vp8: u8[..128] = [];
    assert(etch::webp_write_exif(w_vp8[..], odd_exif[..], etch::WebpXmpMode.Keep, up_vp8).ok());
    assert((up_vp8.len & 1) == 0);
    let i_uv8, st_uv8 = etch::riff_inspect_webp(up_vp8[..]);
    assert(st_uv8.ok() && i_uv8.width == 640 && i_uv8.height == 480 && i_uv8.has_exif);
    assert(!i_uv8.has_xmp && !i_uv8.has_icc);
    let uv8_flags, _ = etch::read_u32le(up_vp8[..], 20);
    assert(uv8_flags == 0x08);
    let uv8_wm1, _ = etch::riff_read_u24le(up_vp8[..], 24);
    let uv8_hm1, _ = etch::riff_read_u24le(up_vp8[..], 27);
    assert(uv8_wm1 == 639 && uv8_hm1 == 479);
    let ex_s = i_uv8.exif_off;
    let ex_e = ex_s + 9;
    assert(ex_s >= 0 && i_uv8.exif_len == 9 && ex_e <= up_vp8.len);
    assert(up_vp8[ex_s..ex_e] == odd_exif[..]);

    // 5. webp_write_exif: upgrade simple VP8L with alpha bit (1920x1080) -> VP8X with ALPHA | EXIF (0x18).
    var w_vp8l_alpha: u8[..64] = [];
    w_vp8l_alpha.append("RIFF");
    push_le32(w_vp8l_alpha, 0);
    w_vp8l_alpha.append("WEBP");
    let bits_a: u32 = (1 << 28) | ((1080 - 1) << 14) | (1920 - 1);
    var vp8l_a_pay: u8[..8] = [0x2F];
    push_le32(vp8l_a_pay, bits_a);
    append_riff(w_vp8l_alpha, "VP8L", vp8l_a_pay[..]);
    assert(etch::patch_u32le(w_vp8l_alpha[..], 4, (w_vp8l_alpha.len - 8) as! u32));

    var up_vp8l: u8[..128] = [];
    assert(etch::webp_write_exif(w_vp8l_alpha[..], clean_exif[..], etch::WebpXmpMode.Strip, up_vp8l).ok());
    let i_uvl, st_uvl = etch::riff_inspect_webp(up_vp8l[..]);
    assert(st_uvl.ok() && i_uvl.width == 1920 && i_uvl.height == 1080 && i_uvl.has_exif);
    let uvl_flags, _ = etch::read_u32le(up_vp8l[..], 20);
    assert(uvl_flags == 0x18);

    // 6. webp_write_exif on existing VP8X: replace EXIF while keeping XMP, ICCP, ALPHA (0x3C).
    var ext_rep_keep: u8[..256] = [];
    assert(etch::webp_write_exif(w_ext[..], clean_exif[..], etch::WebpXmpMode.Keep, ext_rep_keep).ok());
    let i_ek, st_ek = etch::riff_inspect_webp(ext_rep_keep[..]);
    assert(st_ek.ok() && i_ek.has_exif && i_ek.has_xmp && i_ek.has_icc);
    let flags_ek, _ = etch::read_u32le(ext_rep_keep[..], 20);
    assert(flags_ek == 0x3C);

    // Same VP8X with WebpXmpMode.Strip drops XMP and clears 0x04 (0x38).
    var ext_rep_strip: u8[..256] = [];
    assert(etch::webp_write_exif(w_ext[..], clean_exif[..], etch::WebpXmpMode.Strip, ext_rep_strip).ok());
    let i_es, st_es = etch::riff_inspect_webp(ext_rep_strip[..]);
    assert(st_es.ok() && i_es.has_exif && !i_es.has_xmp && i_es.has_icc);
    let flags_es, _ = etch::read_u32le(ext_rep_strip[..], 20);
    assert(flags_es == 0x38);
}

fn main() {
    test_wav_read_merge();
    test_wav_rewrite_strip_and_errors();
    test_webp_inspect_and_strip();
    print("riff tests ok\n");
}
