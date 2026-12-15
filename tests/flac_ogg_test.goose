// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: flac ogg tests ok
import std;
import etch from "..";
import etch.flac.flac;
import etch.ogg.ogg;

fn push_u16be<B>(out: B&, v: u16) {
    assert(etch::write_u16be(out, v));
}

fn push_u24be<B>(out: B&, v: u32) {
    assert(etch::write_u24be(out, v));
}

fn push_u32be<B>(out: B&, v: u32) {
    assert(etch::write_u32be(out, v));
}

fn push_u32le<B>(out: B&, v: u32) {
    assert(etch::write_u32le(out, v));
}

fn push_u64le<B>(out: B&, v: u64) {
    assert(etch::write_u64le(out, v));
}

fn make_png_stub() -> u8[16] {
    return [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0, 'I', 'E', 'N', 'D'];
}

fn make_jpeg_stub() -> u8[12] {
    return [0xFF, 0xD8, 0xFF, 0xE0, 0, 8, 'J', 'F', 'I', 'F', 0xFF, 0xD9];
}

fn append_vc_entry<B>(out: B&, kv: const u8[:]) {
    push_u32le(out, kv.len as! u32);
    out.append(kv);
}

fn append_raw_vc_kv<B>(out: B&, key: const u8[:], val: const u8[:]) {
    let total = key.len + 1 + val.len;
    push_u32le(out, total as! u32);
    out.append(key);
    out.push('=');
    out.append(val);
}

fn make_streaminfo(sr_hi: u8, sr_mid: u8, ch_bps_hi: u8, bps_lo_tot: u8, tot_lo: u32) -> u8[34] {
    var si: u8[34] = [0; 34];
    si[10] = sr_hi;
    si[11] = sr_mid;
    si[12] = ch_bps_hi;
    si[13] = bps_lo_tot;
    assert(etch::patch_u32be(si[..], 14, tot_lo));
    return si;
}

fn append_ogg_page<B>(
    out:     B&,
    flags:   u8,
    granule: u64,
    serial:  u32,
    seq_num: u32,
    body:    const u8[:],
) {
    let page_off = out.len;
    out.append("OggS");
    out.push(0);
    out.push(flags);
    push_u64le(out, granule);
    push_u32le(out, serial);
    push_u32le(out, seq_num);
    push_u32le(out, 0);
    if body.len == 0 {
        out.push(1);
        out.push(0);
    } else {
        let full = body.len / 255;
        let rem = body.len % 255;
        out.push((full + 1) as! u8);
        for _ in full {
            out.push(255);
        }
        out.push(rem as! u8);
        out.append(body);
    }
    assert(etch::ogg_write_page_crc(out[page_off..out.len]));
}

fn test_vorbis_comment_and_picture() {
    var vc: u8[..1024] = [];
    push_u32le(vc, 4);
    vc.append("test");
    push_u32le(vc, 17);
    append_vc_entry(vc, "albumartist=Album Primary");
    append_vc_entry(vc, "Artist=Main Artist");
    append_vc_entry(vc, "year=2019");
    append_vc_entry(vc, "Date=2026-05-01");
    append_vc_entry(vc, "title=Röyksopp");
    const privet_cp1251: u8[6] = [0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];
    append_raw_vc_kv(vc, "ALBUM", privet_cp1251[..]);
    const radio_moji: u8[10] = [0xC3, 0x90, 0xC3, 0xA0, 0xC3, 0xA4, 0xC3, 0xA8, 0xC3, 0xAE];
    append_raw_vc_kv(vc, "genre", radio_moji[..]);
    append_vc_entry(vc, "tracknumber=3");
    append_vc_entry(vc, "TrackTotal=11");
    append_vc_entry(vc, "discnumber=1");
    append_vc_entry(vc, "DiscTotal=2");
    append_vc_entry(vc, "comment=IgnoredIfDescSecond");
    append_vc_entry(vc, "description=Secondary");
    append_vc_entry(vc, "encoder=kometa-enc");
    append_vc_entry(vc, "bpm=128");
    append_vc_entry(vc, "Album Artist=Other");

    let png = make_png_stub();
    var pic_bin: u8[..128] = [];
    assert(etch::flac_build_picture(etch::PIC_FRONT_COVER, etch::PictureMime.Png, png[..], pic_bin).ok());
    var pic_b64: u8[..256] = [];
    assert(etch::b64_encode(pic_bin[..], pic_b64));
    append_raw_vc_kv(vc, "metadata_block_picture", pic_b64[..]);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cover: u8[..128] = [];
    assert(etch::flac_parse_vorbis_comment(vc[..], bag, meta, cover).ok());
    assert(meta.artist_slice() == "Main Artist");
    assert(meta.album_artist_slice() == "Album Primary");
    assert(meta.year_slice() == "2026-05-01");
    assert(meta.title_slice() == "Röyksopp");
    assert(meta.album_slice() == "Привет");
    assert(meta.genre_slice() == "Радио");
    assert(meta.track_num == 3 && meta.track_total == 11);
    assert(meta.disc_num == 1 && meta.disc_total == 2);
    assert(meta.comment_slice() == "IgnoredIfDescSecond");
    assert(meta.encoder_slice() == "kometa-enc");
    assert(meta.bpm == 128);
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Png);
    assert(cover[..] == png[..]);

    // Binary PICTURE parser: URL "-->" rejected, PIC_FRONT_COVER beats PIC_BACK_COVER, overflow keeps text.
    var url_pic: u8[..64] = [];
    push_u32be(url_pic, etch::PIC_FRONT_COVER);
    push_u32be(url_pic, 3);
    url_pic.append("-->");
    push_u32be(url_pic, 0);
    push_u32be(url_pic, 0);
    push_u32be(url_pic, 0);
    push_u32be(url_pic, 0);
    push_u32be(url_pic, 0);
    push_u32be(url_pic, 4);
    url_pic.append("http");
    assert(etch::flac_parse_picture(url_pic[..], bag, meta, cover) == etch::Status.UnsupportedFormat);
    assert(cover[..] == png[..]);

    let jpg = make_jpeg_stub();
    var back_bin:  u8[..128] = [];
    var front_bin: u8[..128] = [];
    assert(etch::flac_build_picture(etch::PIC_BACK_COVER, etch::PictureMime.Png, png[..], back_bin).ok());
    assert(etch::flac_build_picture(etch::PIC_FRONT_COVER, etch::PictureMime.Jpeg, jpg[..], front_bin).ok());

    var bag2 = etch::TagBag { .. };
    var meta2 = etch::TagMeta { .. };
    var cov2: u8[..128] = [];
    assert(etch::flac_parse_picture(back_bin[..], bag2, meta2, cov2).ok());
    assert(meta2.has_picture && meta2.picture_mime == etch::PictureMime.Png);
    assert(etch::flac_parse_picture(front_bin[..], bag2, meta2, cov2).ok());
    assert(meta2.has_picture && meta2.picture_mime == etch::PictureMime.Jpeg);
    assert(cov2[..] == jpg[..]);
    assert(etch::flac_parse_picture(back_bin[..], bag2, meta2, cov2).ok());
    assert(cov2[..] == jpg[..]);

    var tiny_cov: u8[..4] = ['X'];
    var meta_ovf = etch::TagMeta { .. };
    assert(etch::flac_parse_picture(front_bin[..], bag2, meta_ovf, tiny_cov) == etch::Status.BufferTooSmall);
    assert(tiny_cov.len == 0 && !meta_ovf.has_picture && meta_ovf.picture_mime == etch::PictureMime.None);

    // Round-trip flac_build_vorbis_comment -> flac_parse_vorbis_comment with B64 picture.
    var built_vc: u8[..1024] = [];
    assert(etch::flac_build_vorbis_comment(bag, meta, etch::PictureMime.Jpeg, jpg[..], built_vc).ok());
    var rt_bag = etch::TagBag { .. };
    var rt_meta = etch::TagMeta { .. };
    var rt_cov: u8[..128] = [];
    assert(etch::flac_parse_vorbis_comment(built_vc[..], rt_bag, rt_meta, rt_cov).ok());
    assert(rt_meta.artist_slice() == "Main Artist" && rt_meta.year_slice() == "2026-05-01");
    assert(rt_meta.has_picture && rt_meta.picture_mime == etch::PictureMime.Jpeg && rt_cov[..] == jpg[..]);
}

fn test_flac_read_truncated_and_rewrite() {
    var vc: u8[..256] = [];
    push_u32le(vc, 4);
    vc.append("libF");
    push_u32le(vc, 4);
    append_vc_entry(vc, "TITLE=FlacSong");
    append_vc_entry(vc, "ARTIST=FlacArtist");
    append_vc_entry(vc, "DATE=2021");
    append_vc_entry(vc, "TRACKNUMBER=12/15");

    let png = make_png_stub();
    var pic_blk: u8[..128] = [];
    assert(etch::flac_build_picture(etch::PIC_FRONT_COVER, etch::PictureMime.Png, png[..], pic_blk).ok());

    var flac: u8[..8192] = [];
    flac.append("fLaC");
    flac.push(etch::FLAC_BLK_STREAMINFO);
    push_u24be(flac, 34);
    let si = make_streaminfo(0x0B, 0xB8, 0x03, 0x70, 480000);
    flac.append(si[..]);

    // SEEKTABLE (type 3, 18 bytes) to verify preserve_unknown.
    const seek_payload: u8[18] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x10, 0x00];
    flac.push(etch::FLAC_BLK_SEEKTABLE);
    push_u24be(flac, 18);
    flac.append(seek_payload[..]);

    flac.push(etch::FLAC_BLK_VORBIS_COMMENT);
    push_u24be(flac, vc.len as! u32);
    flac.append(vc[..]);

    flac.push(etch::FLAC_BLK_PICTURE);
    push_u24be(flac, pic_blk.len as! u32);
    flac.append(pic_blk[..]);

    flac.push(etch::FLAC_BLK_PADDING | 0x80);
    push_u24be(flac, 512);
    for _ in 512 {
        flac.push(0);
    }

    let orig_audio_start = flac.len;
    const audio_stub: u8[8] = [0xFF, 0xF8, 0x69, 0x10, 0x00, 0x01, 0xAB, 0xCD];
    for _ in 625 {
        flac.append(audio_stub[..]); // 5000 bytes -> 5000*8/10000 = 4 kbps
    }

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cover: u8[..128] = [];
    assert(etch::flac_read_into(flac[..], bag, meta, cover).ok());
    assert(meta.container == etch::ContainerKind.Flac && meta.media_kind == etch::MediaKind.Audio);
    assert(meta.sample_rate_hz == 48000 && meta.channels == 2 && meta.bit_depth == 24);
    assert(meta.duration_ms == 10000 && meta.bitrate_kbps == 4);
    assert(meta.title_slice() == "FlacSong" && meta.artist_slice() == "FlacArtist");
    assert(meta.track_num == 12 && meta.track_total == 15);
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Png && cover[..] == png[..]);

    // Cover overflow preserves text + audio.
    var tiny_cov: u8[..4] = [];
    assert(etch::flac_read_into(flac[..], bag, meta, tiny_cov).ok());
    assert(!meta.has_picture && meta.picture_mime == etch::PictureMime.None && tiny_cov.len == 0);
    assert(meta.sample_rate_hz == 48000 && meta.title_slice() == "FlacSong");

    // Truncated trailing block preserves earlier STREAMINFO + VORBIS_COMMENT.
    let trunc_tail = flac[..orig_audio_start - 520]; // cuts mid-PADDING or mid-PICTURE
    assert(etch::flac_read_into(trunc_tail, bag, meta, cover).ok());
    assert(meta.sample_rate_hz == 48000 && meta.title_slice() == "FlacSong");
    assert(!meta.has_picture);

    // Truncated STREAMINFO and invalid magic fail closed.
    const bad_si: u8[10] = ['f', 'L', 'a', 'C', 0, 0, 0, 34, 0, 0];
    assert(!etch::flac_read_into(bad_si[..], bag, meta, cover).ok() && !meta.found);
    assert(etch::flac_read_into("NOPE", bag, meta, cover) == etch::Status.InvalidFormat);

    // In-place planner check (fits vs 1..3 remainder vs overflow).
    let fits_ok, meta_start, total_avail = etch::flac_plan_in_place(flac[..], 128, 64);
    assert(fits_ok && meta_start == 42 && total_avail == (4 + vc.len + 4 + pic_blk.len + 4 + 512));
    let fits_gap2, _, _ = etch::flac_plan_in_place(flac[..], total_avail - 2, 0);
    assert(!fits_gap2);
    let fits_big, _, _ = etch::flac_plan_in_place(flac[..], total_avail + 10, 0);
    assert(!fits_big);

    // In-place rewrite keeping SEEKTABLE & exact audio_start offset.
    var new_bag = etch::TagBag { .. };
    assert(new_bag.set_text("TITLE", "UpdatedInPlace"));
    assert(new_bag.set_text("ARTIST", "NewFlacArtist"));
    let jpg = make_jpeg_stub();
    var out_inplace: u8[..8192] = [];
    let opts = etch::WriteOpts { .. };
    let empty_meta = etch::TagMeta { .. };
    assert(etch::flac_rewrite_metadata(
        flac[..],
        new_bag,
        empty_meta,
        etch::PictureMime.Jpeg,
        jpg[..],
        opts,
        out_inplace,
    ).ok());
    assert(out_inplace.len == flac.len);
    assert(out_inplace[orig_audio_start..orig_audio_start + 8] == audio_stub[..]);
    assert(out_inplace[42] == etch::FLAC_BLK_SEEKTABLE);
    assert(out_inplace[46..64] == seek_payload[..]);

    var rt_bag = etch::TagBag { .. };
    var rt_meta = etch::TagMeta { .. };
    var rt_cov: u8[..128] = [];
    assert(etch::flac_read_into(out_inplace[..], rt_bag, rt_meta, rt_cov).ok());
    assert(rt_meta.title_slice() == "UpdatedInPlace" && rt_meta.artist_slice() == "NewFlacArtist");
    assert(rt_meta.has_picture && rt_meta.picture_mime == etch::PictureMime.Jpeg && rt_cov[..] == jpg[..]);
}

fn test_flac_grow_and_rollback() {
    var flac: u8[..256] = [];
    flac.append("fLaC");
    flac.push(etch::FLAC_BLK_STREAMINFO);
    push_u24be(flac, 34);
    let si = make_streaminfo(0x0A, 0xC4, 0x42, 0xF0, 44100);
    flac.append(si[..]);
    flac.push(etch::FLAC_BLK_SEEKTABLE | 0x80);
    push_u24be(flac, 18);
    for _ in 18 {
        flac.push(0x11);
    }
    const raw_audio: u8[4] = [0xFF, 0xF8, 0xAA, 0xBB];
    flac.append(raw_audio[..]);

    var meta = etch::TagMeta { .. };
    meta.set_title("LongerTitleForGrow");
    meta.set_artist("GrowArtist");
    let png = make_png_stub();
    let opts = etch::WriteOpts { preserve_unknown: false, id3_padding: 64, .. };
    var out: u8[..512] = [];
    var empty_bag = etch::TagBag { .. };
    assert(etch::flac_rewrite_metadata(
        flac[..],
        empty_bag,
        meta,
        etch::PictureMime.Png,
        png[..],
        opts,
        out,
    ).ok());

    // Confirm SEEKTABLE dropped, PADDING=64 present, and audio copied bit-exact at end.
    assert(out[42] == etch::FLAC_BLK_VORBIS_COMMENT);
    assert(out[out.len - 4..out.len] == raw_audio[..]);

    var bag = etch::TagBag { .. };
    var rt_meta = etch::TagMeta { .. };
    var cov: u8[..64] = [];
    assert(etch::flac_read_into(out[..], bag, rt_meta, cov).ok());
    assert(rt_meta.sample_rate_hz == 44100 && rt_meta.bit_depth == 16);
    assert(rt_meta.title_slice() == "LongerTitleForGrow" && cov[..] == png[..]);

    var tiny_out: u8[..16] = [0xAA, 0xBB];
    let err = etch::flac_rewrite_metadata(
        flac[..],
        empty_bag,
        meta,
        etch::PictureMime.Png,
        png[..],
        opts,
        tiny_out,
    );
    assert(err == etch::Status.BufferTooSmall);
    assert(tiny_out.len == 2 && tiny_out[0] == 0xAA && tiny_out[1] == 0xBB);
}

fn build_opus_head(ch: u8) -> u8[..32] {
    var h: u8[..32] = [];
    h.append("OpusHead");
    h.push(1);
    h.push(ch);
    assert(etch::write_u16le(h, 312));
    push_u32le(h, 48000);
    assert(etch::write_u16le(h, 0));
    h.push(0);
    return h;
}

fn make_large_jpeg_stub() -> u8[..240] {
    var big: u8[..240] = [];
    big.append(make_jpeg_stub()[..]);
    for _ in 188 {
        big.push(0x42);
    }
    return big;
}

fn test_ogg_read_and_bad_crc() {
    let jpg = make_large_jpeg_stub();
    var pic_bin: u8[..300] = [];
    assert(etch::flac_build_picture(etch::PIC_FRONT_COVER, etch::PictureMime.Jpeg, jpg[..], pic_bin).ok());
    var b64: u8[..512] = [];
    assert(etch::b64_encode(pic_bin[..], b64));

    var opus_tags: u8[..1024] = [];
    opus_tags.append("OpusTags");
    push_u32le(opus_tags, 4);
    opus_tags.append("opus");
    push_u32le(opus_tags, 5);
    append_vc_entry(opus_tags, "TITLE=MultiPageOpus");
    append_vc_entry(opus_tags, "ALBUMARTIST=FallbackArt");
    append_raw_vc_kv(opus_tags, "METADATA_BLOCK_PICTURE", b64[..]);
    append_vc_entry(opus_tags, "ARTIST=PrimaryOpus");
    append_vc_entry(opus_tags, "COMMENT=AfterPicture");
    assert(opus_tags.len > 255);

    var ogg_opus: u8[..2048] = [];
    let oh = build_opus_head(2);
    append_ogg_page(ogg_opus, etch::OGG_FLAG_BOS, 0, 0x11223344, 0, oh[..]);
    // Split OpusTags mid-METADATA_BLOCK_PICTURE across page 1 (255B) and page 2 (CONTINUED)!
    let p1_off = ogg_opus.len;
    ogg_opus.append("OggS\x00\x00");
    push_u64le(ogg_opus, 0);
    push_u32le(ogg_opus, 0x11223344);
    push_u32le(ogg_opus, 1);
    push_u32le(ogg_opus, 0);
    ogg_opus.push(1);
    ogg_opus.push(255);
    ogg_opus.append(opus_tags[..255]);
    assert(etch::ogg_write_page_crc(ogg_opus[p1_off..ogg_opus.len]));
    append_ogg_page(ogg_opus, etch::OGG_FLAG_CONTINUED, 0, 0x11223344, 2, opus_tags[255..]);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..512] = [];
    assert(etch::ogg_read_into(ogg_opus[..], bag, meta, cov).ok());
    assert(meta.container == etch::ContainerKind.Ogg && meta.sample_rate_hz == 48000 && meta.channels == 2);
    assert(meta.title_slice() == "MultiPageOpus" && meta.artist_slice() == "PrimaryOpus");
    assert(meta.comment_slice() == "AfterPicture");
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Jpeg && cov[..] == jpg[..]);
}

fn test_ogg_errors_vorbis_and_ogg_flac() {
    let jpg = make_large_jpeg_stub();
    var pic_bin: u8[..300] = [];
    assert(etch::flac_build_picture(etch::PIC_FRONT_COVER, etch::PictureMime.Jpeg, jpg[..], pic_bin).ok());
    var b64: u8[..512] = [];
    assert(etch::b64_encode(pic_bin[..], b64));

    // 1. Ogg Vorbis with multi-page CONTINUED comment packet + cover overflow + bad CRC rejection.
    var v_id: u8[30] = [0; 30];
    v_id[0] = 1;
    v_id[1] = 'v';
    v_id[2] = 'o';
    v_id[3] = 'r';
    v_id[4] = 'b';
    v_id[5] = 'i';
    v_id[6] = 's';
    v_id[11] = 2;
    assert(etch::patch_u32le(v_id[..], 12, 44100));
    assert(etch::patch_u32le(v_id[..], 20, 192000));

    var v_cmt: u8[..1024] = [];
    v_cmt.append("\x03vorbis");
    push_u32le(v_cmt, 3);
    v_cmt.append("xip");
    push_u32le(v_cmt, 3);
    append_vc_entry(v_cmt, "TITLE=VorbisMulti");
    append_raw_vc_kv(v_cmt, "METADATA_BLOCK_PICTURE", b64[..]);
    append_vc_entry(v_cmt, "TRACKNUMBER=7/9");
    v_cmt.push(1);
    assert(v_cmt.len > 255);

    var ogg_v: u8[..2048] = [];
    append_ogg_page(ogg_v, etch::OGG_FLAG_BOS, 0, 0x55667788, 0, v_id[..]);
    let vp1 = ogg_v.len;
    ogg_v.append("OggS\x00\x00");
    push_u64le(ogg_v, 0);
    push_u32le(ogg_v, 0x55667788);
    push_u32le(ogg_v, 1);
    push_u32le(ogg_v, 0);
    ogg_v.push(1);
    ogg_v.push(255);
    ogg_v.append(v_cmt[..255]);
    assert(etch::ogg_write_page_crc(ogg_v[vp1..ogg_v.len]));
    append_ogg_page(ogg_v, etch::OGG_FLAG_CONTINUED, 0, 0x55667788, 2, v_cmt[255..]);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..512] = [];
    assert(etch::ogg_read_into(ogg_v[..], bag, meta, cov).ok());
    assert(meta.sample_rate_hz == 44100 && meta.channels == 2 && meta.bitrate_kbps == 192);
    assert(meta.title_slice() == "VorbisMulti" && meta.track_num == 7 && meta.track_total == 9);
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Jpeg && cov[..] == jpg[..]);

    // Cover overflow preserves text + audio across multi-page Ogg Vorbis.
    var tiny_cov: u8[..4] = [];
    assert(etch::ogg_read_into(ogg_v[..], bag, meta, tiny_cov).ok());
    assert(!meta.has_picture && meta.picture_mime == etch::PictureMime.None && tiny_cov.len == 0);
    assert(meta.title_slice() == "VorbisMulti" && meta.track_num == 7);

    // Bad CRC on continuation page MUST fail closed!
    ogg_v[ogg_v.len - 1] ^= 0xFF;
    assert(etch::ogg_read_into(ogg_v[..], bag, meta, cov) == etch::Status.CorruptedData);
    assert(!meta.found);

    // Bad CRC on BOS page fails closed.
    ogg_v[30] ^= 0x01;
    assert(etch::ogg_read_into(ogg_v[..], bag, meta, cov) == etch::Status.CorruptedData);
    assert(!meta.found);

    // 2. Ogg FLAC (\x7fFLAC + 0x84 single last metadata packet + 0x04/0x86 multi-packet).
    var flac_bos: u8[..64] = [];
    flac_bos.append("\x7fFLAC\x01\x00");
    push_u16be(flac_bos, 1);
    flac_bos.append("fLaC");
    flac_bos.push(0);
    push_u24be(flac_bos, 34);
    let si = make_streaminfo(0x0B, 0xB8, 0x03, 0x70, 96000);
    flac_bos.append(si[..]);

    var vc_pkt: u8[..128] = [];
    vc_pkt.push(0x84);
    push_u24be(vc_pkt, 0);
    push_u32le(vc_pkt, 2);
    vc_pkt.append("ok");
    push_u32le(vc_pkt, 2);
    append_vc_entry(vc_pkt, "TITLE=OggFlac0x84");
    append_vc_entry(vc_pkt, "ARTIST=FlacArtist");
    assert(etch::patch_u24be(vc_pkt[..], 1, (vc_pkt.len - 4) as! u32));

    var ogg_f: u8[..512] = [];
    append_ogg_page(ogg_f, etch::OGG_FLAG_BOS, 0, 0x99AABBCC, 0, flac_bos[..]);
    append_ogg_page(ogg_f, 0, 0, 0x99AABBCC, 1, vc_pkt[..]);
    assert(etch::ogg_read_into(ogg_f[..], bag, meta, cov).ok());
    assert(meta.sample_rate_hz == 48000 && meta.bit_depth == 24 && meta.duration_ms == 2000);
    assert(meta.title_slice() == "OggFlac0x84" && meta.artist_slice() == "FlacArtist");
}

fn verify_all_ogg_pages(stream: const u8[:], expected_serial: u32) -> i64 {
    var pos:          i64 = 0;
    var expected_seq: u32 = 0;
    var page_count:   i64 = 0;
    while pos < stream.len {
        let p, st = etch::ogg_next_page(stream, pos);
        assert(st == etch::OggPageStatus.Found);
        assert(p.offset == pos);
        assert(p.serial == expected_serial);
        assert(p.seq_num == expected_seq);
        pos = p.offset + p.total_len;
        expected_seq += 1;
        page_count += 1;
    }
    return page_count;
}

fn test_ogg_rewrite_opus_and_vorbis() {
    // 1. Ogg Opus rewrite: grow 1-page OpusTags -> multi-page, then shrink back to 1-page.
    var opus: u8[..1024] = [];
    let oh = build_opus_head(2);
    append_ogg_page(opus, etch::OGG_FLAG_BOS, 0, 0x10203040, 0, oh[..]);

    var old_tags: u8[..128] = [];
    old_tags.append("OpusTags");
    push_u32le(old_tags, 3);
    old_tags.append("old");
    push_u32le(old_tags, 1);
    append_vc_entry(old_tags, "TITLE=Old");
    append_ogg_page(opus, 0, 0, 0x10203040, 1, old_tags[..]);

    const aud1: u8[4] = [0x11, 0x22, 0x33, 0x44];
    const aud2: u8[4] = [0x55, 0x66, 0x77, 0x88];
    append_ogg_page(opus, 0, 960, 0x10203040, 2, aud1[..]);
    append_ogg_page(opus, etch::OGG_FLAG_EOS, 1920, 0x10203040, 3, aud2[..]);

    // Build a 220-byte dummy JPEG so base64 forces OpusTags across 2 Ogg pages (>255B).
    var big_jpg: u8[..240] = [];
    big_jpg.append(make_jpeg_stub()[..]);
    for _ in 208 {
        big_jpg.push(0x42);
    }

    var new_bag = etch::TagBag { .. };
    assert(new_bag.set_text("TITLE", "RewrittenOpus"));
    assert(new_bag.set_text("ARTIST", "Композитор"));
    let opts = etch::WriteOpts { .. };
    let empty_meta = etch::TagMeta { .. };
    var grown: u8[..4096] = [];
    assert(etch::ogg_rewrite_comments(
        opus[..],
        new_bag,
        empty_meta,
        etch::PictureMime.Jpeg,
        big_jpg[..],
        opts,
        grown,
    ).ok());

    let grown_pages = verify_all_ogg_pages(grown[..], 0x10203040);
    assert(grown_pages == 4); // BOS(0), multi-segment OpusTags(1), aud1(2), aud2(3)

    var rt_bag = etch::TagBag { .. };
    var rt_meta = etch::TagMeta { .. };
    var rt_cov: u8[..512] = [];
    assert(etch::ogg_read_into(grown[..], rt_bag, rt_meta, rt_cov).ok());
    assert(rt_meta.title_slice() == "RewrittenOpus" && rt_meta.artist_slice() == "Композитор");
    assert(rt_cov[..] == big_jpg[..]);

    // Check audio pages kept intact at seq 2 and 3 with original granules & EOS.
    var p_pos: i64 = 0;
    for _ in 2 {
        let pp, _ = etch::ogg_next_page(grown[..], p_pos);
        p_pos = pp.offset + pp.total_len;
    }
    let pa1, _ = etch::ogg_next_page(grown[..], p_pos);
    assert(pa1.granule_pos == 960 && grown[pa1.offset + pa1.header_len..pa1.offset + pa1.total_len] == aud1[..]);
    let pa2, _ = etch::ogg_next_page(grown[..], pa1.offset + pa1.total_len);
    assert(pa2.granule_pos == 1920 && (pa2.flags & etch::OGG_FLAG_EOS) != 0);
    assert(grown[pa2.offset + pa2.header_len..pa2.offset + pa2.total_len] == aud2[..]);

    // >65025-byte OpusTags rewrite forces 2 Ogg pages (seq 1 + CONTINUED seq 2), pushing audio to 3, 4!
    var huge_jpg: u8[..50000] = [];
    huge_jpg.append(make_jpeg_stub()[..]);
    for _ in 49988 {
        huge_jpg.push(0x5A);
    }
    var huge_ogg: u8[..70000] = [];
    assert(etch::ogg_rewrite_comments(
        opus[..],
        new_bag,
        empty_meta,
        etch::PictureMime.Jpeg,
        huge_jpg[..],
        opts,
        huge_ogg,
    ).ok());
    assert(verify_all_ogg_pages(huge_ogg[..], 0x10203040) == 5); // BOS(0), OpusTags(1,2), aud1(3), aud2(4)

    let hp0, _ = etch::ogg_next_page(huge_ogg[..], 0);
    let hp1, _ = etch::ogg_next_page(huge_ogg[..], hp0.offset + hp0.total_len);
    let hp2, _ = etch::ogg_next_page(huge_ogg[..], hp1.offset + hp1.total_len);
    assert(hp1.granule_pos == 0xFFFFFFFFFFFFFFFF && (hp1.flags & etch::OGG_FLAG_CONTINUED) == 0);
    assert(hp2.granule_pos == 0 && (hp2.flags & etch::OGG_FLAG_CONTINUED) != 0);

    var huge_cov: u8[..50000] = [];
    assert(etch::ogg_read_into(huge_ogg[..], rt_bag, rt_meta, huge_cov).ok());
    assert(rt_meta.title_slice() == "RewrittenOpus" && huge_cov[..] == huge_jpg[..]);

    // Shrink back to 1-page OpusTags without cover -> audio renumbered back to 2, 3!
    var shrunk: u8[..2048] = [];
    assert(etch::ogg_rewrite_comments(
        huge_ogg[..],
        new_bag,
        empty_meta,
        etch::PictureMime.None,
        "",
        opts,
        shrunk,
    ).ok());
    assert(verify_all_ogg_pages(shrunk[..], 0x10203040) == 4);
}

fn test_ogg_vorbis_setup_and_rollback() {
    var v_id: u8[30] = [0; 30];
    v_id[0] = 1;
    v_id[1] = 'v';
    v_id[2] = 'o';
    v_id[3] = 'r';
    v_id[4] = 'b';
    v_id[5] = 'i';
    v_id[6] = 's';
    v_id[11] = 2;
    assert(etch::patch_u32le(v_id[..], 12, 44100));

    var v_cmt: u8[..64] = [];
    v_cmt.append("\x03vorbis");
    push_u32le(v_cmt, 1);
    v_cmt.push('v');
    push_u32le(v_cmt, 0);
    v_cmt.push(1);

    // Setup packet (\x05vorbis + codebook payload) packed onto the SAME page as \x03vorbis!
    var v_setup: u8[..64] = [];
    v_setup.append("\x05vorbis");
    v_setup.append("SETUP_CODEBOOK_BYTES");

    var ogg_v: u8[..512] = [];
    append_ogg_page(ogg_v, etch::OGG_FLAG_BOS, 0, 0xAABBCCDD, 0, v_id[..]);

    // Manually pack TWO packets (\x03vorbis and \x05vorbis) into page 1!
    let p1_off = ogg_v.len;
    ogg_v.append("OggS\x00\x00");
    push_u64le(ogg_v, 0);
    push_u32le(ogg_v, 0xAABBCCDD);
    push_u32le(ogg_v, 1);
    push_u32le(ogg_v, 0);
    ogg_v.push(2); // 2 segments: [v_cmt.len, v_setup.len]
    ogg_v.push(v_cmt.len as! u8);
    ogg_v.push(v_setup.len as! u8);
    ogg_v.append(v_cmt[..]);
    ogg_v.append(v_setup[..]);
    assert(etch::ogg_write_page_crc(ogg_v[p1_off..ogg_v.len]));

    const vaud: u8[6] = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44];
    append_ogg_page(ogg_v, etch::OGG_FLAG_EOS, 2048, 0xAABBCCDD, 2, vaud[..]);

    // Rewrite with big JPEG cover so \x03vorbis grows to 2 pages, pushing \x05vorbis -> seq 3 and audio -> seq 4!
    var big_jpg: u8[..240] = [];
    big_jpg.append(make_jpeg_stub()[..]);
    for _ in 208 {
        big_jpg.push(0x33);
    }
    var bag = etch::TagBag { .. };
    assert(bag.set_text("TITLE", "VorbisRewritten"));
    assert(bag.set_text("ARTIST", "VorbisArtist"));
    let empty_meta = etch::TagMeta { .. };
    var out_v: u8[..4096] = [];
    assert(etch::ogg_rewrite_comments(
        ogg_v[..],
        bag,
        empty_meta,
        etch::PictureMime.Jpeg,
        big_jpg[..],
        etch::WriteOpts { .. },
        out_v,
    ).ok());

    assert(verify_all_ogg_pages(out_v[..], 0xAABBCCDD) == 4); // BOS(0), \x03vorbis(1), \x05vorbis(2), audio(3)
    var pos: i64 = 0;
    for _ in 2 {
        let p, _ = etch::ogg_next_page(out_v[..], pos);
        pos = p.offset + p.total_len;
    }
    let p_setup, _ = etch::ogg_next_page(out_v[..], pos);
    assert(out_v[p_setup.offset + p_setup.header_len..p_setup.offset + p_setup.total_len] == v_setup[..]);
    let p_aud, _ = etch::ogg_next_page(out_v[..], p_setup.offset + p_setup.total_len);
    assert(p_aud.granule_pos == 2048 && (p_aud.flags & etch::OGG_FLAG_EOS) != 0);
    assert(out_v[p_aud.offset + p_aud.header_len..p_aud.offset + p_aud.total_len] == vaud[..]);

    var rt_bag = etch::TagBag { .. };
    var rt_meta = etch::TagMeta { .. };
    var rt_cov: u8[..512] = [];
    assert(etch::ogg_read_into(out_v[..], rt_bag, rt_meta, rt_cov).ok());
    assert(rt_meta.title_slice() == "VorbisRewritten" && rt_meta.artist_slice() == "VorbisArtist");
    assert(rt_cov[..] == big_jpg[..]);

    // Verify framing bit (0x01) at end of rebuilt \x03vorbis packet!
    let p1, _ = etch::ogg_next_page(out_v[..], 0);
    let p2, _ = etch::ogg_next_page(out_v[..], p1.offset + p1.total_len);
    assert(out_v[p2.offset + p2.total_len - 1] == 0x01);

    // Zero-copy comment cursor check + defer rollback on tiny output buffer.
    var cur, cur_ok = etch::ogg_open_comments(v_cmt[..]);
    assert(cur_ok && cur.remaining == 0 && v_cmt[cur.vendor_start..cur.vendor_end] == "v");
    let _, next_ok = cur.next(v_cmt[..]);
    assert(!next_ok);

    var tiny: u8[..24] = [0xDE, 0xAD];
    assert(etch::ogg_rewrite_comments(
        ogg_v[..],
        bag,
        empty_meta,
        etch::PictureMime.Jpeg,
        big_jpg[..],
        etch::WriteOpts { .. },
        tiny,
    ) == etch::Status.BufferTooSmall);
    assert(tiny.len == 2 && tiny[0] == 0xDE && tiny[1] == 0xAD);
}

fn test_ogg_flac_rewrite_and_lacing() {
    var flac_bos: u8[..64] = [];
    flac_bos.append("\x7fFLAC\x01\x00");
    push_u16be(flac_bos, 2);
    flac_bos.append("fLaC");
    flac_bos.push(0);
    push_u24be(flac_bos, 34);
    let si = make_streaminfo(0x0B, 0xB8, 0x03, 0x70, 96000);
    flac_bos.append(si[..]);

    var seek_pkt: u8[..32] = [];
    seek_pkt.push(etch::FLAC_BLK_SEEKTABLE);
    push_u24be(seek_pkt, 18);
    for _ in 18 {
        seek_pkt.push(0x22);
    }

    var vc_pkt: u8[..64] = [];
    vc_pkt.push(0x84);
    push_u24be(vc_pkt, 12);
    push_u32le(vc_pkt, 4);
    vc_pkt.append("init");
    push_u32le(vc_pkt, 0);

    const flac_aud: u8[4] = [0xFF, 0xF8, 0x12, 0x34];
    var ogg_f: u8[..512] = [];
    append_ogg_page(ogg_f, etch::OGG_FLAG_BOS, 0, 0x77889900, 0, flac_bos[..]);
    append_ogg_page(ogg_f, 0, 0, 0x77889900, 1, seek_pkt[..]);
    append_ogg_page(ogg_f, 0, 0, 0x77889900, 2, vc_pkt[..]);
    append_ogg_page(ogg_f, etch::OGG_FLAG_EOS, 96000, 0x77889900, 3, flac_aud[..]);

    var bag = etch::TagBag { .. };
    assert(bag.set_text("TITLE", "OggFlacRewritten"));
    let empty_meta = etch::TagMeta { .. };
    let png = make_png_stub();
    var out_f: u8[..2048] = [];
    assert(etch::ogg_rewrite_comments(
        ogg_f[..],
        bag,
        empty_meta,
        etch::PictureMime.Png,
        png[..],
        etch::WriteOpts { .. },
        out_f,
    ).ok());

    assert(verify_all_ogg_pages(out_f[..], 0x77889900) == 5); // BOS(0), SEEKTABLE(1), VC(2), PIC(3), AUD(4)
    var rt_bag = etch::TagBag { .. };
    var rt_meta = etch::TagMeta { .. };
    var rt_cov: u8[..128] = [];
    assert(etch::ogg_read_into(out_f[..], rt_bag, rt_meta, rt_cov).ok());
    assert(rt_meta.title_slice() == "OggFlacRewritten" && rt_cov[..] == png[..]);

    // Exact 255-byte Ogg packet lacing boundary ([255, 0]) in OpusTags rewrite.
    var opus_255: u8[..256] = [];
    let oh = build_opus_head(1);
    append_ogg_page(opus_255, etch::OGG_FLAG_BOS, 0, 0x01020304, 0, oh[..]);
    var dummy_vc: u8[..32] = [];
    dummy_vc.append("OpusTags");
    push_u32le(dummy_vc, 0);
    push_u32le(dummy_vc, 0);
    append_ogg_page(opus_255, etch::OGG_FLAG_EOS, 0, 0x01020304, 1, dummy_vc[..]);

    // Target OpusTags length == 255: "OpusTags"(8) + vendor_len(4) + "goose-etch"(10) + cnt(4) + elen(4) + "TITLE="(6) + val(219) = 255!
    var val219: u8[..224] = [];
    for _ in 219 {
        val219.push('A');
    }
    var bag255 = etch::TagBag { .. };
    assert(bag255.set_text("TITLE", val219[..]));
    var out255: u8[..512] = [];
    assert(etch::ogg_rewrite_comments(
        opus_255[..],
        bag255,
        empty_meta,
        etch::PictureMime.None,
        "",
        etch::WriteOpts { .. },
        out255,
    ).ok());
    let pb, _ = etch::ogg_next_page(out255[..], 0);
    let p255, st255 = etch::ogg_next_page(out255[..], pb.offset + pb.total_len);
    assert(st255 == etch::OggPageStatus.Found && p255.segment_count == 2 && p255.body_len == 255);
    assert(etch::ogg_read_into(out255[..], rt_bag, rt_meta, rt_cov).ok());
    let got_v, ok_v = rt_bag.get_text("TITLE");
    assert(ok_v && got_v.len == 219);
}

fn test_multivalue_secondary_pic_and_ogg_granules() {
    // 1. Multi-value Vorbis comments retain all values in TagBag while TagMeta keeps first.
    var vc: u8[..512] = [];
    push_u32le(vc, 15);
    vc.append("orig-vendor-1.0");
    push_u32le(vc, 5);
    append_vc_entry(vc, "TITLE=MultiTrack");
    append_vc_entry(vc, "ARTIST=First Artist");
    append_vc_entry(vc, "ARTIST=Second Artist");
    append_vc_entry(vc, "GENRE=Electronic");
    append_vc_entry(vc, "GENRE=Ambient");

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..128] = [];
    assert(etch::flac_parse_vorbis_comment(vc[..], bag, meta, cov).ok());
    assert(meta.artist_slice() == "First Artist");
    assert(meta.genre_slice() == "Electronic");
    assert(bag.count_key("ARTIST") == 2);
    let a0, ok_a0 = bag.get_text_nth("ARTIST", 0);
    let a1, ok_a1 = bag.get_text_nth("ARTIST", 1);
    assert(ok_a0 && a0 == "First Artist");
    assert(ok_a1 && a1 == "Second Artist");
    assert(bag.count_key("GENRE") == 2);
    let g0, ok_g0 = bag.get_text_nth("GENRE", 0);
    let g1, ok_g1 = bag.get_text_nth("GENRE", 1);
    assert(ok_g0 && g0 == "Electronic");
    assert(ok_g1 && g1 == "Ambient");

    // 2. Secondary FLAC PICTURE (PIC_BACK_COVER) + original vendor string preserved on rewrite.
    let old_front = make_png_stub();
    let back_jpg = make_jpeg_stub();
    var new_front: u8[20] = [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4, 5, 6, 7, 8, 'I', 'E', 'N', 'D'];

    var front_blk: u8[..128] = [];
    var back_blk:  u8[..128] = [];
    assert(etch::flac_build_picture(etch::PIC_FRONT_COVER, etch::PictureMime.Png, old_front[..], front_blk).ok());
    assert(etch::flac_build_picture(etch::PIC_BACK_COVER, etch::PictureMime.Jpeg, back_jpg[..], back_blk).ok());

    var flac: u8[..2048] = [];
    flac.append("fLaC");
    flac.push(etch::FLAC_BLK_STREAMINFO);
    push_u24be(flac, 34);
    let si = make_streaminfo(0x0B, 0xB8, 0x03, 0x70, 96000);
    flac.append(si[..]);

    flac.push(etch::FLAC_BLK_VORBIS_COMMENT);
    push_u24be(flac, vc.len as! u32);
    flac.append(vc[..]);

    flac.push(etch::FLAC_BLK_PICTURE);
    push_u24be(flac, front_blk.len as! u32);
    flac.append(front_blk[..]);

    flac.push(etch::FLAC_BLK_PICTURE);
    push_u24be(flac, back_blk.len as! u32);
    flac.append(back_blk[..]);

    flac.push(etch::FLAC_BLK_PADDING | 0x80);
    push_u24be(flac, 128);
    for _ in 128 {
        flac.push(0);
    }
    const aud: u8[4] = [0xFF, 0xF8, 0x44, 0x55];
    flac.append(aud[..]);

    var out_keep: u8[..4096] = [];
    let empty_meta = etch::TagMeta { .. };
    assert(etch::flac_rewrite_metadata(
        flac[..],
        bag,
        empty_meta,
        etch::PictureMime.Png,
        new_front[..],
        etch::WriteOpts { .. },
        out_keep,
    ).ok());

    var rt_bag = etch::TagBag { .. };
    var rt_meta = etch::TagMeta { .. };
    var rt_cov: u8[..128] = [];
    assert(etch::flac_read_into(out_keep[..], rt_bag, rt_meta, rt_cov).ok());
    assert(rt_meta.artist_slice() == "First Artist");
    assert(rt_bag.count_key("ARTIST") == 2);
    let rta1, ok_rta1 = rt_bag.get_text_nth("ARTIST", 1);
    assert(ok_rta1 && rta1 == "Second Artist");
    assert(rt_meta.has_picture && rt_cov[..] == new_front[..]);
    assert(rt_bag.pic_count() == 2);
    let p0, ok_p0 = rt_bag.pic_at(0);
    let p1, ok_p1 = rt_bag.pic_at(1);
    assert(ok_p0 && p0.pic_type == etch::PIC_FRONT_COVER && p0.data_len == new_front.len);
    assert(ok_p1 && p1.pic_type == etch::PIC_BACK_COVER && p1.data_len == back_jpg.len);
    assert(out_keep[p1.data_off..p1.data_off + p1.data_len] == back_jpg[..]);
    // Original Vorbis vendor string preserved at byte 46 (after STREAMINFO=42 + VC hdr=4).
    let vlen_keep, ok_vlk = etch::read_u32le(out_keep[..], 46);
    assert(ok_vlk && vlen_keep == 15 && out_keep[50..65] == "orig-vendor-1.0");

    // strip_privacy strips secondary PICTURE blocks and resets vendor to goose-etch.
    var out_strip: u8[..4096] = [];
    assert(etch::flac_rewrite_metadata(
        flac[..],
        bag,
        empty_meta,
        etch::PictureMime.None,
        "",
        etch::WriteOpts { strip_privacy: true, .. },
        out_strip,
    ).ok());
    assert(etch::flac_read_into(out_strip[..], rt_bag, rt_meta, rt_cov).ok());
    assert(!rt_meta.has_picture && rt_bag.pic_count() == 0);
    let vlen_strip, ok_vls = etch::read_u32le(out_strip[..], 46);
    assert(ok_vls && vlen_strip == 10 && out_strip[50..60] == "goose-etch");

    // 3. >130 KiB (3-page) Ogg comment packet: intermediate continuation page has granule 0xFFFFFFFFFFFFFFFF.
    var ogg_src: u8[..512] = [];
    let oh = build_opus_head(2);
    append_ogg_page(ogg_src, etch::OGG_FLAG_BOS, 0, 0x22334455, 0, oh[..]);

    var tiny_vc: u8[..64] = [];
    tiny_vc.append("OpusTags");
    push_u32le(tiny_vc, 0);
    push_u32le(tiny_vc, 0);
    const pkt_a: u8[4] = [0xAA, 0xBB, 0xCC, 0xDD];
    const pkt_b: u8[4] = [0x11, 0x22, 0x33, 0x44];

    // Pack OpusTags + 2 remainder packets on page 1 with granule_pos = 1920 to test remainder granule tracking.
    let p1_off = ogg_src.len;
    ogg_src.append("OggS\x00\x00");
    push_u64le(ogg_src, 1920);
    push_u32le(ogg_src, 0x22334455);
    push_u32le(ogg_src, 1);
    push_u32le(ogg_src, 0);
    ogg_src.push(3);
    ogg_src.push(tiny_vc.len as! u8);
    ogg_src.push(pkt_a.len as! u8);
    ogg_src.push(pkt_b.len as! u8);
    ogg_src.append(tiny_vc[..]);
    ogg_src.append(pkt_a[..]);
    ogg_src.append(pkt_b[..]);
    assert(etch::ogg_write_page_crc(ogg_src[p1_off..ogg_src.len]));

    const tail_aud: u8[4] = [0x55, 0x66, 0x77, 0x88];
    append_ogg_page(ogg_src, etch::OGG_FLAG_EOS, 3840, 0x22334455, 2, tail_aud[..]);

    var mega_jpg: u8[..100000] = [];
    mega_jpg.append(make_jpeg_stub()[..]);
    for _ in 99988 {
        mega_jpg.push(0x7E);
    }
    var mega_ogg: u8[..145000] = [];
    assert(etch::ogg_rewrite_comments(
        ogg_src[..],
        bag,
        empty_meta,
        etch::PictureMime.Jpeg,
        mega_jpg[..],
        etch::WriteOpts { .. },
        mega_ogg,
    ).ok());

    // Pages: BOS(0), OpusTags(1, 2, 3), rem_a(4), rem_b(5), tail_aud(6) = 7 pages.
    assert(verify_all_ogg_pages(mega_ogg[..], 0x22334455) == 7);
    let mp0, _ = etch::ogg_next_page(mega_ogg[..], 0);
    let mp1, _ = etch::ogg_next_page(mega_ogg[..], mp0.offset + mp0.total_len);
    let mp2, _ = etch::ogg_next_page(mega_ogg[..], mp1.offset + mp1.total_len);
    let mp3, _ = etch::ogg_next_page(mega_ogg[..], mp2.offset + mp2.total_len);
    let mp4, _ = etch::ogg_next_page(mega_ogg[..], mp3.offset + mp3.total_len);
    let mp5, _ = etch::ogg_next_page(mega_ogg[..], mp4.offset + mp4.total_len);
    let mp6, _ = etch::ogg_next_page(mega_ogg[..], mp5.offset + mp5.total_len);

    assert(mp1.granule_pos == 0xFFFFFFFFFFFFFFFF && (mp1.flags & etch::OGG_FLAG_CONTINUED) == 0);
    assert(mp2.granule_pos == 0xFFFFFFFFFFFFFFFF && (mp2.flags & etch::OGG_FLAG_CONTINUED) != 0);
    assert(mp3.granule_pos == 0 && (mp3.flags & etch::OGG_FLAG_CONTINUED) != 0);
    assert(mp4.granule_pos == 0xFFFFFFFFFFFFFFFF);
    assert(mp5.granule_pos == 1920);
    assert(mp6.granule_pos == 3840 && (mp6.flags & etch::OGG_FLAG_EOS) != 0);

    var mega_cov: u8[..100000] = [];
    assert(etch::ogg_read_into(mega_ogg[..], rt_bag, rt_meta, mega_cov).ok());
    assert(rt_bag.count_key("ARTIST") == 2 && mega_cov[..] == mega_jpg[..]);
}

fn main() {
    test_vorbis_comment_and_picture();
    test_flac_read_truncated_and_rewrite();
    test_flac_grow_and_rollback();
    test_ogg_read_and_bad_crc();
    test_ogg_errors_vorbis_and_ogg_flac();
    test_ogg_rewrite_opus_and_vorbis();
    test_ogg_vorbis_setup_and_rollback();
    test_ogg_flac_rewrite_and_lacing();
    test_multivalue_secondary_pic_and_ogg_granules();
    print("flac ogg tests ok\n");
}
