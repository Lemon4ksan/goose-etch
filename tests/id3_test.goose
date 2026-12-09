// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: id3 tests ok
import std;
import etch from "..";
import etch.id3.id3v1;
import etch.id3.id3v2;

fn push_be16<B>(out: B&, v: u16) {
    let _ = etch::write_u16be(out, v);
}

fn push_be24<B>(out: B&, v: u32) {
    let _ = etch::write_u24be(out, v);
}

fn push_be32<B>(out: B&, v: u32) {
    let _ = etch::write_u32be(out, v);
}

fn push_sync<B>(out: B&, v: u32) {
    let enc, ok = etch::synchsafe_encode_u32(v);
    assert(ok);
    out.append(enc[..]);
}

fn append_v2_frame<B>(out: B&, ver: u8, fid: const u8[:], payload: const u8[:], flags1: u8 = 0) {
    out.append(fid);
    if ver == 2 {
        push_be24(out, payload.len as! u32);
    } else if ver == 3 {
        push_be32(out, payload.len as! u32);
        out.push(0);
        out.push(flags1);
    } else {
        push_sync(out, payload.len as! u32);
        out.push(0);
        out.push(flags1);
    }
    out.append(payload);
}

fn make_png() -> u8[16] {
    return [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 1, 'I', 'H', 'D', 'R'];
}

fn make_jpg() -> u8[12] {
    return [0xFF, 0xD8, 0xFF, 0xE0, 0, 16, 'J', 'F', 'I', 'F', 0, 1];
}

fn test_id3v1() {
    var mp3: u8[..512] = [];
    mp3.append("AUDIODATA");
    assert(!etch::id3v1_has_footer(mp3[..]));
    assert(etch::id3v1_strip_len(mp3[..]) == 9);

    mp3.append("TAG");
    // Title: CP1251 "Трек" + 26 spaces
    mp3.push(0xD2);
    mp3.push(0xF0);
    mp3.push(0xE5);
    mp3.push(0xEA);
    for _ in 26 { mp3.push(' '); }
    // Artist: mojibake "Радио" (10 bytes) + 20 NULs
    let moji: u8[10] = [0xC3, 0x90, 0xC3, 0xA0, 0xC3, 0xA4, 0xC3, 0xA8, 0xC3, 0xAE];
    mp3.append(moji[..]);
    for _ in 20 { mp3.push(0); }
    mp3.append("AlbName");
    for _ in 23 { mp3.push(' '); }
    mp3.append("1995");
    mp3.append("CommentText");
    for _ in 17 { mp3.push(0); }
    mp3.push(0); // ID3v1.1 marker
    mp3.push(9); // track 9
    mp3.push(186); // Podcast

    assert(etch::id3v1_has_footer(mp3[..]));
    assert(etch::id3v1_strip_len(mp3[..]) == 9);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    assert(etch::id3v1_parse_into(mp3[..], bag, meta).ok());
    assert(meta.found);
    assert(meta.container == etch::ContainerKind.Id3v1);
    assert(meta.title_slice() == "Трек");
    assert(meta.artist_slice() == "Радио");
    assert(meta.album_slice() == "AlbName");
    assert(meta.year_slice() == "1995");
    assert(meta.comment_slice() == "CommentText");
    assert(meta.track_num == 9);
    assert(meta.genre_slice() == "Podcast");
    // Higher-precedence tags already set must NOT be overwritten; only missing fields fill.
    var hi_bag = etch::TagBag { .. };
    var hi_meta = etch::TagMeta { .. };
    hi_meta.set_title("PrimaryV2Title");
    hi_meta.container = etch::ContainerKind.Id3v2;
    assert(hi_bag.set_text("TIT2", "PrimaryV2Title"));
    assert(etch::id3v1_parse_into(mp3[..], hi_bag, hi_meta).ok());
    assert(hi_meta.title_slice() == "PrimaryV2Title");
    assert(hi_meta.artist_slice() == "Радио");
    assert(hi_meta.container == etch::ContainerKind.Id3v2);
    let bag_t, bag_ok = hi_bag.get_text("TIT2");
    assert(bag_ok && bag_t == "PrimaryV2Title");

    // id3v1_append roundtrip + overflow rollback.
    var v1_out: u8[..256] = [];
    v1_out.append("PREFIX");
    assert(etch::id3v1_append(meta, v1_out).ok());
    assert(v1_out.len == 6 + 128);
    var rt_bag = etch::TagBag { .. };
    var rt_meta = etch::TagMeta { .. };
    assert(etch::id3v1_parse_into(v1_out[..], rt_bag, rt_meta).ok());
    assert(rt_meta.title_slice() == "Трек");
    assert(rt_meta.album_slice() == "AlbName");
    assert(rt_meta.track_num == 9);
    assert(rt_meta.genre_slice() == "Podcast");

    var tiny: u8[..100] = [];
    tiny.append("KEEP");
    assert(etch::id3v1_append(meta, tiny) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "KEEP");
}

fn test_id3v2_header_and_v22() {
    assert(etch::id3v2_is_frame_id_char('A') && etch::id3v2_is_frame_id_char('9'));
    assert(!etch::id3v2_is_frame_id_char('a') && !etch::id3v2_is_frame_id_char('-'));
    assert(etch::id3v2_is_valid_frame_id("TIT2") && !etch::id3v2_is_valid_frame_id("tit2"));

    let hdr_f: u8[10] = ['I', 'D', '3', 4, 0, 0x10, 0, 0, 2, 1];
    let h, ok = etch::id3v2_parse_header(hdr_f);
    assert(ok && h.payload_size == 257 && h.total_size == 277);
    assert(etch::id3v2_skip_prefix(hdr_f) == 277);
    assert(etch::id3v2_strip(hdr_f) == 0);

    let bad_ff: u8[10] = ['I', 'D', '3', 0xFF, 0, 0, 0, 0, 0, 0];
    let _, bad1 = etch::id3v2_parse_header(bad_ff);
    let bad_ss: u8[10] = ['I', 'D', '3', 4, 0, 0, 0, 0, 0x80, 0];
    let _, bad2 = etch::id3v2_parse_header(bad_ss);
    assert(!bad1 && !bad2);

    // ID3v2.2 with TT2/TP1/TP2/TAL/TYE/TRK/TCO("(17)")/COM/PIC("JPG").
    var b22: u8[..512] = [];
    var tt2: u8[..32]  = [0];
    tt2.append("V22Title");
    append_v2_frame(b22, 2, "TT2", tt2[..]);
    var tp2: u8[..32] = [0];
    tp2.append("AlbumBand");
    append_v2_frame(b22, 2, "TP2", tp2[..]);
    var tp1: u8[..32] = [0];
    tp1.append("LeadArtist");
    append_v2_frame(b22, 2, "TP1", tp1[..]);
    var tal: u8[..32] = [0];
    tal.append("V22Album");
    append_v2_frame(b22, 2, "TAL", tal[..]);
    var tye: u8[..16] = [0];
    tye.append("1999");
    append_v2_frame(b22, 2, "TYE", tye[..]);
    var trk: u8[..16] = [0];
    trk.append("7/14");
    append_v2_frame(b22, 2, "TRK", trk[..]);
    var tco: u8[..16] = [0];
    tco.append("(17)");
    append_v2_frame(b22, 2, "TCO", tco[..]);
    var com: u8[..32] = [0, 'e', 'n', 'g', 0];
    com.append("V22Note");
    append_v2_frame(b22, 2, "COM", com[..]);

    let jpg = make_jpg();
    var pic: u8[..64] = [0];
    pic.append("JPG");
    pic.push(etch::PIC_FRONT_COVER);
    pic.push(0);
    pic.append(jpg[..]);
    append_v2_frame(b22, 2, "PIC", pic[..]);

    var tag22: u8[..1024] = [];
    tag22.append("ID3");
    tag22.push(2);
    tag22.push(0);
    tag22.push(0);
    push_sync(tag22, b22.len as! u32);
    tag22.append(b22[..]);
    let tag22_len = tag22.len;
    tag22.append("MP3AUDIO");
    assert(etch::id3v2_strip(tag22[..]) == tag22_len);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..128] = [];
    assert(etch::id3v2_read_into(tag22[..], bag, meta, cov).ok());
    assert(meta.found && meta.title_slice() == "V22Title");
    assert(meta.artist_slice() == "LeadArtist" && meta.album_artist_slice() == "AlbumBand");
    assert(meta.album_slice() == "V22Album" && meta.year_slice() == "1999");
    assert(meta.track_num == 7 && meta.track_total == 14);
    assert(meta.genre_slice() == "Rock" && meta.comment_slice() == "V22Note");
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Jpeg && cov[..] == jpg[..]);
}

fn test_id3v2_v23_encodings_ext_unsync() {
    // ID3v2.3 with extended header (0x40), enc=0 CP1251, enc=1 UTF-16LE BOM+surrogate,
    // enc=2 UTF-16BE, enc=3 mojibake + diacritic, USLT skip, URL APIC skip, front>back APIC.
    var b23: u8[..1024] = [];
    // Extended header (v2.3: 4-byte BE32 size=6 + 6 bytes)
    push_be32(b23, 6);
    for _ in 6 { b23.push(0); }

    // TIT2: enc=0 CP1251 "Привет"
    let tit2: u8[7] = [0, 0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];
    append_v2_frame(b23, 3, "TIT2", tit2[..]);
    // TPE1: enc=1 UTF-16LE BOM + surrogate pair "A😀"
    let tpe1: u8[9] = [1, 0xFF, 0xFE, 'A', 0x00, 0x3D, 0xD8, 0x00, 0xDE];
    append_v2_frame(b23, 3, "TPE1", tpe1[..]);
    // TPE2 after TPE1 must NOT overwrite artist
    var tpe2: u8[..32] = [3];
    tpe2.append("FallbackBand");
    append_v2_frame(b23, 3, "TPE2", tpe2[..]);
    // TALB: enc=2 UTF-16BE "Кино" (041A 0438 043D 043E)
    let talb: u8[9] = [2, 0x04, 0x1A, 0x04, 0x38, 0x04, 0x3D, 0x04, 0x3E];
    append_v2_frame(b23, 3, "TALB", talb[..]);
    // TCON: enc=3 mojibake "Радио"
    let tcon: u8[11] = [3, 0xC3, 0x90, 0xC3, 0xA0, 0xC3, 0xA4, 0xC3, 0xA8, 0xC3, 0xAE];
    append_v2_frame(b23, 3, "TCON", tcon[..]);
    // TRSN: enc=3 diacritic "Röyksopp" must stay intact
    var trsn: u8[..32] = [3];
    trsn.append("Röyksopp");
    append_v2_frame(b23, 3, "TRSN", trsn[..]);
    // USLT skipped cleanly
    var uslt: u8[..32] = [3, 'e', 'n', 'g', 0];
    uslt.append("Lyrics body");
    append_v2_frame(b23, 3, "USLT", uslt[..]);

    // URL picture "-->" must be ignored
    var apic_url: u8[..64] = [0];
    apic_url.append("-->");
    apic_url.push(0);
    apic_url.push(etch::PIC_FRONT_COVER);
    apic_url.push(0);
    apic_url.append("https://example.com/cover.jpg");
    append_v2_frame(b23, 3, "APIC", apic_url[..]);

    // Back cover PNG, then Front cover JPEG (front must win)
    let png = make_png();
    var apic_b: u8[..64] = [0];
    apic_b.append("image/png");
    apic_b.push(0);
    apic_b.push(etch::PIC_BACK_COVER);
    apic_b.push(0);
    apic_b.append(png[..]);
    append_v2_frame(b23, 3, "APIC", apic_b[..]);

    let jpg = make_jpg();
    var apic_f: u8[..64] = [0];
    apic_f.append("image/jpeg");
    apic_f.push(0);
    apic_f.push(etch::PIC_FRONT_COVER);
    apic_f.push(0);
    apic_f.append(jpg[..]);
    append_v2_frame(b23, 3, "APIC", apic_f[..]);

    var tag23: u8[..1200] = [];
    tag23.append("ID3");
    tag23.push(3);
    tag23.push(0);
    tag23.push(etch::ID3V2_FLAG_EXT_HDR);
    push_sync(tag23, b23.len as! u32);
    tag23.append(b23[..]);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..128] = [];
    assert(etch::id3v2_read_into(tag23[..], bag, meta, cov).ok());
    assert(meta.title_slice() == "Привет");
    assert(meta.artist_slice() == "A😀");
    assert(meta.album_artist_slice() == "FallbackBand");
    assert(meta.album_slice() == "Кино");
    assert(meta.genre_slice() == "Радио");
    assert(meta.station_slice() == "Röyksopp");
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Jpeg && cov[..] == jpg[..]);
}

fn test_id3v2_v24_unsync_fallback_overflow() {
    // ID3v2.4 with:
    // - synchsafe extended header (0x40)
    // - non-synchsafe >127 frame size (0x88 = 136 bytes AND 0x00000100 = 256 bytes)
    // - TYER after TDRC (TDRC must win)
    // - v2.4 frame-level unsync (0x02) on both UTF-16 BOM text and JPEG APIC!
    var b24: u8[..1536] = [];
    // v2.4 ext header: 4-byte synchsafe size = 6, 1 flag byte count, 1 flag byte
    push_sync(b24, 6);
    b24.push(1);
    b24.push(0);

    // Non-synchsafe frame #1: 136 bytes (0x88 has MSB set!)
    b24.append("TALB");
    push_be32(b24, 136);
    push_be16(b24, 0);
    b24.push(3);
    for _ in 135 { b24.push('B'); }

    // Non-synchsafe frame #2: 256 bytes (0x00000100: synchsafe=128 fails boundary, raw BE32=256 lands on TDRC!)
    b24.append("TIT2");
    push_be32(b24, 256);
    push_be16(b24, 0);
    b24.push(3);
    for _ in 255 { b24.push('T'); }

    // TDRC before TYER (TDRC wins)
    var tdrc: u8[..16] = [3];
    tdrc.append("2026-05-01");
    append_v2_frame(b24, 4, "TDRC", tdrc[..]);
    var tyer: u8[..16] = [3];
    tyer.append("1990");
    append_v2_frame(b24, 4, "TYER", tyer[..]);

    // TRCK, TPOS, TBPM, COMM, TENC
    var trck: u8[..16] = [3];
    trck.append("3/11");
    append_v2_frame(b24, 4, "TRCK", trck[..]);
    var tpos: u8[..16] = [3];
    tpos.append("2/3");
    append_v2_frame(b24, 4, "TPOS", tpos[..]);
    var tbpm: u8[..16] = [3];
    tbpm.append("128");
    append_v2_frame(b24, 4, "TBPM", tbpm[..]);
    var comm: u8[..32] = [3, 'e', 'n', 'g', 0];
    comm.append("LiveCut");
    append_v2_frame(b24, 4, "COMM", comm[..]);

    // Frame-unsynced UTF-16LE BOM TPE1: [1, 0xFF, 0x00, 0xFE, 'K', 0, 'i', 0] -> "Ki"
    let unsync_tpe1: u8[8] = [1, 0xFF, 0x00, 0xFE, 'K', 0x00, 'i', 0x00];
    append_v2_frame(b24, 4, "TPE1", unsync_tpe1[..], etch::ID3V24_UNSYNC);

    // Frame-unsynced APIC JPEG
    var uapic: u8[..64] = [0];
    uapic.append("image/jpeg");
    uapic.push(0);
    uapic.push(etch::PIC_FRONT_COVER);
    uapic.push(0);
    let raw_unsync_jpg: u8[14] = [0xFF, 0x00, 0xD8, 0xFF, 0x00, 0xE0, 0, 16, 'J', 'F', 'I', 'F', 0, 1];
    uapic.append(raw_unsync_jpg[..]);
    append_v2_frame(b24, 4, "APIC", uapic[..], etch::ID3V24_UNSYNC);

    var tag24: u8[..2048] = [];
    tag24.append("ID3");
    tag24.push(4);
    tag24.push(0);
    tag24.push(etch::ID3V2_FLAG_EXT_HDR);
    push_sync(tag24, b24.len as! u32);
    tag24.append(b24[..]);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..64] = [];
    assert(etch::id3v2_read_into(tag24[..], bag, meta, cov).ok());
    assert(meta.album_len == 128 && meta.title_len == 128);
    assert(meta.year_slice() == "2026-05-01");
    assert(meta.track_num == 3 && meta.track_total == 11);
    assert(meta.disc_num == 2 && meta.disc_total == 3);
    assert(meta.bpm == 128 && meta.comment_slice() == "LiveCut");
    assert(meta.artist_slice() == "Ki");
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Jpeg);
    assert(cov[..] == make_jpg()[..]);

    // Cover overflow: MUST keep all text fields & TagBag, clear cover, and still return Ok!
    var tiny_cov: u8[..4] = [0xAA, 0xBB];
    var ov_bag = etch::TagBag { .. };
    var ov_meta = etch::TagMeta { .. };
    assert(etch::id3v2_read_into(tag24[..], ov_bag, ov_meta, tiny_cov).ok());
    assert(!ov_meta.has_picture && ov_meta.picture_mime == etch::PictureMime.None);
    assert(tiny_cov.len == 0);
    assert(ov_meta.title_len == 128 && ov_meta.artist_slice() == "Ki");
    let bag_yr, ok_yr = ov_bag.get_text("TDRC");
    assert(ok_yr && bag_yr == "2026-05-01");

    // Partial tag returns NeedMore.
    var part_bag = etch::TagBag { .. };
    var part_meta = etch::TagMeta { .. };
    assert(etch::id3v2_read_into(tag24[..20], part_bag, part_meta, cov) == etch::Status.NeedMore);
}

fn test_id3v2_write_roundtrip() {
    var fbuf: u8[..64] = [];
    assert(etch::id3v2_append_text_frame("TIT2", "", fbuf));
    assert(fbuf.len == 0);
    assert(!etch::id3v2_append_text_frame("tit2", "x", fbuf));
    assert(!etch::id3v2_append_apic_frame("image\0jpeg", 3, "", make_jpg()[..], fbuf));
    assert(!etch::id3v2_append_apic_frame("image/jpeg", 3, "", "", fbuf));
    assert(fbuf.len == 0);

    var bag = etch::TagBag { .. };
    assert(bag.set_text("TPUB", "KometaRecords"));
    var meta = etch::TagMeta { .. };
    meta.set_title("Комета");
    meta.set_artist("Крем Сода");
    meta.set_album_artist("VA");
    meta.set_album("Комета EP");
    meta.set_station("STVOL.FM");
    meta.set_year("2026");
    meta.set_genre("Electronic");
    meta.set_comment("Mastered");
    meta.track_num = 3;
    meta.track_total = 11;
    meta.disc_num = 1;
    meta.disc_total = 2;
    meta.bpm = 124;

    let png = make_png();
    var out: u8[..1024] = [];
    out.append("PRE");
    let opts = etch::WriteOpts { id3_padding: 32, .. };
    // Empty encoder -> TENC must NOT be written.
    assert(etch::id3v2_write_v24(bag, meta, "", etch::PictureMime.Png, png[..], opts, out).ok());
    assert(out[..3] == "PRE");

    let hdr, hdr_ok = etch::id3v2_parse_header(out[3..]);
    assert(hdr_ok && hdr.major == 4 && hdr.total_size == out.len - 3);
    // Last 32 bytes must be zero padding.
    for i in 32 {
        assert(out[out.len - 32 + i] == 0);
    }

    var rt_bag = etch::TagBag { .. };
    var rt_meta = etch::TagMeta { .. };
    var rt_cov: u8[..128] = [];
    assert(etch::id3v2_read_into(out[3..], rt_bag, rt_meta, rt_cov).ok());
    assert(rt_meta.title_slice() == "Комета");
    assert(rt_meta.artist_slice() == "Крем Сода");
    assert(rt_meta.album_artist_slice() == "VA");
    assert(rt_meta.album_slice() == "Комета EP");
    assert(rt_meta.station_slice() == "STVOL.FM");
    assert(rt_meta.year_slice() == "2026");
    assert(rt_meta.genre_slice() == "Electronic");
    assert(rt_meta.comment_slice() == "Mastered");
    assert(rt_meta.track_num == 3 && rt_meta.track_total == 11);
    assert(rt_meta.disc_num == 1 && rt_meta.disc_total == 2);
    assert(rt_meta.bpm == 124);
    assert(rt_meta.encoder_len == 0);
    let _, has_tenc = rt_bag.get_text("TENC");
    assert(!has_tenc);
    let tpub, has_tpub = rt_bag.get_text("TPUB");
    assert(has_tpub && tpub == "KometaRecords");
    assert(rt_meta.has_picture && rt_meta.picture_mime == etch::PictureMime.Png && rt_cov[..] == png[..]);

    // Non-empty encoder writes TENC, and capacity overflow rolls back cleanly.
    var out2: u8[..512] = [];
    let opts2 = etch::WriteOpts { id3_padding: 0, .. };
    assert(etch::id3v2_write_v24(bag, meta, "goose-etch", etch::PictureMime.None, "", opts2, out2).ok());
    var bag2 = etch::TagBag { .. };
    var meta2 = etch::TagMeta { .. };
    assert(etch::id3v2_read_into(out2[..], bag2, meta2, rt_cov).ok());
    assert(meta2.encoder_slice() == "goose-etch");

    var tiny_out: u8[..40] = [];
    tiny_out.append("KEEP");
    assert(etch::id3v2_write_v24(bag, meta, "goose-etch", etch::PictureMime.Png, png[..], opts2, tiny_out) == etch::Status.BufferTooSmall);
    assert(tiny_out[..] == "KEEP");

    // Tag-level unsync (0x80) on v2.3 with embedded 0xFF 0x00 inside text + APIC.
    var ubody: u8[..256] = [];
    let utit: u8[5] = [3, 'U', 0xFF, 0x00, 'Z'];
    append_v2_frame(ubody, 3, "TIT2", utit[..]);
    var uapic: u8[..64] = [0];
    uapic.append("image/jpeg");
    uapic.push(0);
    uapic.push(etch::PIC_FRONT_COVER);
    uapic.push(0);
    let ruj: u8[14] = [0xFF, 0x00, 0xD8, 0xFF, 0x00, 0xE0, 0, 16, 'J', 'F', 'I', 'F', 0, 1];
    uapic.append(ruj[..]);
    append_v2_frame(ubody, 3, "APIC", uapic[..]);
    var utag: u8[..512] = [];
    utag.append("ID3");
    utag.push(3);
    utag.push(0);
    utag.push(etch::ID3V2_FLAG_UNSYNC);
    push_sync(utag, ubody.len as! u32);
    utag.append(ubody[..]);
    var ubag = etch::TagBag { .. };
    var umeta = etch::TagMeta { .. };
    var ucov: u8[..64] = [];
    assert(etch::id3v2_read_into(utag[..], ubag, umeta, ucov).ok());
    assert(umeta.has_picture && ucov[..] == make_jpg()[..]);
}

fn main() {
    test_id3v1();
    test_id3v2_header_and_v22();
    test_id3v2_v23_encodings_ext_unsync();
    test_id3v2_v24_unsync_fallback_overflow();
    test_id3v2_write_roundtrip();
    print("id3 tests ok\n");
}
