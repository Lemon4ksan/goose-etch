// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: core tests ok
import std;
import etch from "..";

fn test_types_and_meta() {
    assert(etch::Status.Ok.ok());
    assert(!etch::Status.NeedMore.ok());
    assert(!etch::Status.NeedRange.ok());

    assert(etch::PictureMime.Jpeg.mime_str() == "image/jpeg");
    assert(etch::PictureMime.Png.mime_str() == "image/png");
    assert(etch::PictureMime.Webp.mime_str() == "image/webp");
    assert(etch::PictureMime.Gif.mime_str() == "image/gif");
    assert(etch::PictureMime.Bmp.mime_str() == "image/bmp");
    assert(etch::PictureMime.Svg.mime_str() == "image/svg+xml");
    assert(etch::PictureMime.None.mime_str() == "");
    assert(etch::PictureMime.Other.mime_str() == "");

    assert(etch::PIC_OTHER == 0);
    assert(etch::PIC_FRONT_COVER == 3);
    assert(etch::PIC_PUBLISHER_LOGO == 20);
    assert(etch::META_TEXT_CAP == 128);
    assert(etch::META_YEAR_CAP == 16);

    // UTF-8 safe boundary truncation: 2-byte, 3-byte, and 4-byte scalars.
    let ru = "Привет"; // 6 * 2 = 12 bytes
    assert(etch::utf8_trunc_len(ru, 0) == 0);
    assert(etch::utf8_trunc_len(ru, -3) == 0);
    assert(etch::utf8_trunc_len(ru, 1) == 0);
    assert(etch::utf8_trunc_len(ru, 2) == 2);
    assert(etch::utf8_trunc_len(ru, 3) == 2);
    assert(etch::utf8_trunc_len(ru, 12) == 12);
    assert(etch::utf8_trunc_len(ru, 100) == 12);

    let emoji = "A😀B"; // 1 + 4 + 1 = 6 bytes
    assert(etch::utf8_trunc_len(emoji, 1) == 1);
    assert(etch::utf8_trunc_len(emoji, 2) == 1);
    assert(etch::utf8_trunc_len(emoji, 4) == 1);
    assert(etch::utf8_trunc_len(emoji, 5) == 5);

    var m = etch::TagMeta { .. };
    m.set_title("Комета");
    m.set_artist("Крем Сода");
    m.set_album("Комета EP");
    m.set_album_artist("VA");
    m.set_genre("Electronic");
    m.set_year("2026-01-01-extra-long-suffix");
    m.set_comment("Live");
    m.set_encoder("goose-etch");
    m.set_station("STVOL.FM");
    m.track_num = 3;
    m.track_total = 11;
    m.disc_num = 1;
    m.disc_total = 2;
    m.bpm = 124;
    m.sample_rate_hz = 96000;
    m.channels = 2;
    m.bit_depth = 24;
    m.bitrate_kbps = 1411;
    m.duration_ms = 245000;
    m.width = 1920;
    m.height = 1080;
    m.orientation = 6;
    m.picture_mime = etch::PictureMime.Jpeg;
    m.container = etch::ContainerKind.Mp4;
    m.media_kind = etch::MediaKind.Audio;
    m.has_picture = true;
    m.has_exif = true;
    m.has_gps = false;
    m.has_xmp = true;
    m.has_icc = true;
    m.found = true;

    assert(m.title_slice() == "Комета");
    assert(m.artist_slice() == "Крем Сода");
    assert(m.album_slice() == "Комета EP");
    assert(m.album_artist_slice() == "VA");
    assert(m.genre_slice() == "Electronic");
    assert(m.year_slice() == "2026-01-01-extra");
    assert(m.comment_slice() == "Live");
    assert(m.encoder_slice() == "goose-etch");
    assert(m.station_slice() == "STVOL.FM");
    assert(m.sample_rate_hz == 96000 && m.bit_depth == 24 && m.duration_ms == 245000);
    assert(m.width == 1920 && m.height == 1080 && m.orientation == 6);
    assert(m.has_exif && !m.has_gps && m.has_xmp && m.has_icc);

    m.clear();
    assert(!m.found && !m.has_picture && m.title_len == 0 && m.width == 0 && m.duration_ms == 0);
}

fn test_utf8_and_latin1() {
    assert(etch::is_valid_utf8(""));
    assert(etch::is_valid_utf8("Привет, мир! Ёлка 🎵"));
    const valid_d7ff:   u8[3] = [0xED, 0x9F, 0xBF];
    const valid_e000:   u8[3] = [0xEE, 0x80, 0x80];
    const valid_10ffff: u8[4] = [0xF4, 0x8F, 0xBF, 0xBF];
    assert(etch::is_valid_utf8(valid_d7ff));
    assert(etch::is_valid_utf8(valid_e000));
    assert(etch::is_valid_utf8(valid_10ffff));

    const overlong:   u8[2] = [0xC0, 0xAF];
    const surrogate:  u8[3] = [0xED, 0xA0, 0x80];
    const above_max:  u8[4] = [0xF4, 0x90, 0x80, 0x80];
    const stray_cont: u8[1] = [0x80];
    const trunc3:     u8[2] = [0xE2, 0x82];
    assert(!etch::is_valid_utf8(overlong));
    assert(!etch::is_valid_utf8(surrogate));
    assert(!etch::is_valid_utf8(above_max));
    assert(!etch::is_valid_utf8(stray_cont));
    assert(!etch::is_valid_utf8(trunc3));

    var out: u8[..16] = [];
    assert(etch::push_codepoint_utf8(0x1F600, out));
    assert(out[..] == "😀");
    out.clear();
    assert(!etch::push_codepoint_utf8(0x110000, out));

    // ISO-8859-1 -> UTF-8 and transactional rollback on overflow.
    const cafe_l1: u8[4] = ['C', 'a', 'f', 0xE9];
    out.clear();
    assert(etch::latin1_to_utf8(cafe_l1, out));
    assert(out[..] == "Café");

    var tiny: u8[..4] = ['X'];
    assert(!etch::latin1_to_utf8(cafe_l1, tiny));
    assert(tiny[..] == "X");
}

fn test_utf16() {
    var out: u8[..64] = [];

    // UTF-16LE with BOM + surrogate pair 😀 (U+1F600 -> D83D DE00) + NUL stop.
    const u16le_bom: u8[12] = [0xFF, 0xFE, 'A', 0x00, 0x3D, 0xD8, 0x00, 0xDE, 0x00, 0x00, 'Z', 0x00];
    assert(etch::utf16_to_utf8(u16le_bom, etch::Utf16Endian.Big, etch::Utf16Bom.Auto, out));
    assert(out[..] == "A😀");

    // UTF-16BE with BOM + Cyrillic "П" (U+041F) + '!'.
    const u16be_cyr: u8[6] = [0xFE, 0xFF, 0x04, 0x1F, 0x00, '!'];
    out.clear();
    assert(etch::utf16_to_utf8(u16be_cyr, etch::Utf16Endian.Little, etch::Utf16Bom.Auto, out));
    assert(out[..] == "П!");

    // BOM-less strict BE & LE.
    const u16be_raw: u8[4] = [0x00, 'H', 0x00, 'i'];
    out.clear();
    assert(etch::utf16_to_utf8(u16be_raw, etch::Utf16Endian.Big, etch::Utf16Bom.Omit, out));
    assert(out[..] == "Hi");

    const u16le_cyr: u8[4] = [0x1F, 0x04, 0x40, 0x04];
    out.clear();
    assert(etch::utf16_to_utf8(u16le_cyr, etch::Utf16Endian.Little, etch::Utf16Bom.Omit, out));
    assert(out[..] == "Пр");

    // Unpaired high surrogate -> U+FFFD.
    const bad_surr: u8[4] = [0xD8, 0x3D, 0x00, 'X'];
    out.clear();
    assert(etch::utf16_to_utf8(bad_surr, etch::Utf16Endian.Big, etch::Utf16Bom.Omit, out));
    assert(out[..] == "\xEF\xBF\xBDX");

    // UTF-8 -> UTF-16LE with BOM and NUL + round-trip back.
    var u16buf: u8[..32] = [];
    assert(etch::utf8_to_utf16("П😀", etch::Utf16Endian.Little, etch::Utf16Bom.Write, etch::Utf16Null.Write, u16buf));
    const exp_le: u8[10] = [0xFF, 0xFE, 0x1F, 0x04, 0x3D, 0xD8, 0x00, 0xDE, 0x00, 0x00];
    assert(u16buf[..] == exp_le);

    out.clear();
    assert(etch::utf16_to_utf8(u16buf[..], etch::Utf16Endian.Big, etch::Utf16Bom.Auto, out));
    assert(out[..] == "П😀");

    // Rejects invalid UTF-8 and rolls back on overflow.
    const bad_u8: u8[2] = [0xC0, 0xAF];
    u16buf.clear();
    u16buf.push(0x77);
    assert(!etch::utf8_to_utf16(bad_u8, etch::Utf16Endian.Big, etch::Utf16Bom.Omit, etch::Utf16Null.Omit, u16buf));
    assert(u16buf.len == 1 && u16buf[0] == 0x77);

    var tiny: u8[..3] = [0x55];
    assert(!etch::utf8_to_utf16("AB", etch::Utf16Endian.Little, etch::Utf16Bom.Omit, etch::Utf16Null.Omit, tiny));
    assert(tiny.len == 1 && tiny[0] == 0x55);
}

fn test_cp1251() {
    assert(etch::CP1251_TO_UNICODE[0x98 - 0x80] == 0xFFFD);
    assert(etch::CP1251_TO_UNICODE[0xA8 - 0x80] == 0x0401);
    assert(etch::CP1251_TO_UNICODE[0xB8 - 0x80] == 0x0451);
    assert(etch::CP1251_TO_UNICODE[0xCF - 0x80] == 0x041F);

    var out: u8[..64] = [];
    const privet_1251: u8[6] = [0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];
    assert(etch::cp1251_decode_to_utf8(privet_1251, out));
    assert(out[..] == "Привет");

    // 0x98 undefined byte maps to U+FFFD (EF BF BD).
    const undef_98: u8[1] = [0x98];
    out.clear();
    assert(etch::cp1251_decode_to_utf8(undef_98, out));
    assert(out[..] == "\xEF\xBF\xBD");

    // Latin-1-over-CP1251 mojibake for "Радио": C3 90 C3 A0 C3 A4 C3 A8 C3 AE.
    const radio_moji: u8[10] = [0xC3, 0x90, 0xC3, 0xA0, 0xC3, 0xA4, 0xC3, 0xA8, 0xC3, 0xAE];
    assert(etch::cp1251_looks_like_mojibake(radio_moji));
    out.clear();
    assert(etch::cp1251_normalize_text(radio_moji, out));
    assert(out[..] == "Радио");

    // Raw CP1251 normalized directly to UTF-8.
    out.clear();
    assert(etch::cp1251_normalize_text(privet_1251, out));
    assert(out[..] == "Привет");

    // European diacritics must never be misclassified as mojibake.
    assert(!etch::cp1251_looks_like_mojibake("Café"));
    assert(!etch::cp1251_looks_like_mojibake("Über"));
    assert(!etch::cp1251_looks_like_mojibake("Björk"));
    assert(!etch::cp1251_looks_like_mojibake("Röyksopp"));
    assert(!etch::cp1251_looks_like_mojibake("Sigur Rós"));

    out.clear();
    assert(etch::cp1251_normalize_text("Röyksopp", out));
    assert(out[..] == "Röyksopp");

    // Rollback on capacity overflow.
    var tiny: u8[..4] = ['Z'];
    assert(!etch::cp1251_normalize_text(privet_1251, tiny));
    assert(tiny[..] == "Z");
}

fn test_ascii_and_synchsafe() {
    assert(etch::ascii_lower('Z') == 'z');
    assert(etch::ascii_lower('a') == 'a');
    assert(etch::ascii_ieq("TiT2", "tit2"));
    assert(etch::ascii_ieq("metadata_block_picture", "METADATA_BLOCK_PICTURE"));
    assert(!etch::ascii_ieq("TIT2", "TIT"));
    assert(!etch::ascii_ieq("TIT2", "TIT3"));

    assert(etch::trim_before_nul("Rock\0Pop") == "Rock");
    assert(etch::trim_ascii_nul("  \tArtist \r\n\0trailing") == "Artist");
    assert(etch::trim_ascii_nul("\0\0") == "");
    assert(etch::trim_ascii_nul("  \r\n ") == "");

    let enc0, ok0 = etch::synchsafe_encode_u32(0);
    const exp_0: u8[4] = [0, 0, 0, 0];
    assert(ok0 && enc0 == exp_0);
    let enc1, ok1 = etch::synchsafe_encode_u32(257);
    const exp_257: u8[4] = [0x00, 0x00, 0x02, 0x01];
    assert(ok1 && enc1 == exp_257);
    let dec1, dok1 = etch::synchsafe_decode_u32(enc1[..]);
    assert(dok1 && dec1 == 257);

    let enc_max, ok_max = etch::synchsafe_encode_u32(0x0FFFFFFF);
    const exp_max: u8[4] = [0x7F, 0x7F, 0x7F, 0x7F];
    assert(ok_max && enc_max == exp_max);
    let dec_max, dok_max = etch::synchsafe_decode_u32(enc_max[..]);
    assert(dok_max && dec_max == 0x0FFFFFFF);

    let _, bad_enc = etch::synchsafe_encode_u32(0x10000000);
    assert(!bad_enc);
    const msb_set: u8[4] = [0x00, 0x80, 0x00, 0x01];
    let _, bad_dec = etch::synchsafe_decode_u32(msb_set);
    assert(!bad_dec);
    const short_3: u8[3] = [0x00, 0x00, 0x01];
    let _, bad_short = etch::synchsafe_decode_u32(short_3);
    assert(!bad_short);
}

fn test_endian_rw_patch() {
    var buf: u8[..32] = [];
    assert(etch::write_u16be(buf, 0x1234));
    assert(etch::write_u16le(buf, 0x5678));
    assert(etch::write_u24be(buf, 0x9ABCDE));
    assert(etch::write_u32be(buf, 0x11223344));
    assert(etch::write_u32le(buf, 0x55667788));
    assert(etch::write_u64be(buf, 0x0102030405060708));
    assert(etch::write_u64le(buf, 0x1112131415161718));
    assert(buf.len == 31);

    let v16b, ok1 = etch::read_u16be(buf[..], 0);
    let v16l, ok2 = etch::read_u16le(buf[..], 2);
    let v24b, ok3 = etch::read_u24be(buf[..], 4);
    let v32b, ok4 = etch::read_u32be(buf[..], 7);
    let v32l, ok5 = etch::read_u32le(buf[..], 11);
    let v64b, ok6 = etch::read_u64be(buf[..], 15);
    let v64l, ok7 = etch::read_u64le(buf[..], 23);
    assert(ok1 && v16b == 0x1234);
    assert(ok2 && v16l == 0x5678);
    assert(ok3 && v24b == 0x9ABCDE);
    assert(ok4 && v32b == 0x11223344);
    assert(ok5 && v32l == 0x55667788);
    assert(ok6 && v64b == 0x0102030405060708);
    assert(ok7 && v64l == 0x1112131415161718);

    assert(etch::patch_u16be(buf[..], 0, 0xABCD));
    assert(etch::patch_u16le(buf[..], 2, 0xBEEF));
    assert(etch::patch_u24be(buf[..], 4, 0x123456));
    assert(etch::patch_u32be(buf[..], 7, 0xCAFEBABE));
    assert(etch::patch_u32le(buf[..], 11, 0xDEADBEEF));
    assert(etch::patch_u64be(buf[..], 15, 0xAABBCCDDEEFF0011));
    assert(etch::patch_u64le(buf[..], 23, 0x8877665544332211));

    let p1, _ = etch::read_u16be(buf[..], 0);
    let p2, _ = etch::read_u16le(buf[..], 2);
    let p3, _ = etch::read_u24be(buf[..], 4);
    let p4, _ = etch::read_u32be(buf[..], 7);
    let p5, _ = etch::read_u32le(buf[..], 11);
    let p6, _ = etch::read_u64be(buf[..], 15);
    let p7, _ = etch::read_u64le(buf[..], 23);
    assert(p1 == 0xABCD && p2 == 0xBEEF && p3 == 0x123456);
    assert(p4 == 0xCAFEBABE && p5 == 0xDEADBEEF);
    assert(p6 == 0xAABBCCDDEEFF0011 && p7 == 0x8877665544332211);

    // Bounds checks fail closed.
    let _, oob1 = etch::read_u32be(buf[..], 28);
    let _, oob2 = etch::read_u16le(buf[..], -1);
    assert(!oob1 && !oob2);
    assert(!etch::patch_u32le(buf[..], 29, 1));
    assert(!etch::patch_u24be(buf[..], 0, 0x1000000));
    assert(!etch::write_u32be(buf, 1));
}

fn test_base64() {
    var enc: u8[..64] = [];
    assert(etch::b64_encode("", enc) && enc[..] == "");
    enc.clear();
    assert(etch::b64_encode("f", enc) && enc[..] == "Zg==");
    enc.clear();
    assert(etch::b64_encode("fo", enc) && enc[..] == "Zm8=");
    enc.clear();
    assert(etch::b64_encode("foo", enc) && enc[..] == "Zm9v");
    enc.clear();
    assert(etch::b64_encode("foobar", enc) && enc[..] == "Zm9vYmFy");

    var dec_buf: u8[..64] = [];
    assert(etch::b64_decode("Zm9v\r\nYmFy ", dec_buf) && dec_buf[..] == "foobar");
    dec_buf.clear();
    assert(etch::b64_decode("Zg==", dec_buf) && dec_buf[..] == "f");
    dec_buf.clear();
    assert(etch::b64_decode("Zm8=", dec_buf) && dec_buf[..] == "fo");

    // Streaming B64Decoder across arbitrary splits and whitespace.
    var sdec = etch::B64Decoder { .. };
    dec_buf.clear();
    assert(sdec.feed("Z", dec_buf));
    assert(sdec.feed("m\n", dec_buf));
    assert(sdec.feed("9v\tY", dec_buf));
    assert(sdec.feed("mFy", dec_buf));
    assert(sdec.finish(dec_buf));
    assert(dec_buf[..] == "foobar");

    // Streaming split inside padding and unpadded tail.
    sdec.reset();
    dec_buf.clear();
    assert(sdec.feed("M", dec_buf) && sdec.feed("Q=", dec_buf) && sdec.feed("=\r\n", dec_buf));
    assert(sdec.finish(dec_buf) && dec_buf[..] == "1");

    sdec.reset();
    dec_buf.clear();
    assert(sdec.feed("MDE", dec_buf) && sdec.finish(dec_buf) && dec_buf[..] == "01");

    // Reject malformed Base64 and roll back on overflow.
    dec_buf.clear();
    assert(!etch::b64_decode("M===", dec_buf));
    assert(!etch::b64_decode("MQ==AAAA", dec_buf));
    assert(!etch::b64_decode("MQ=", dec_buf));
    assert(!etch::b64_decode("Zm$v", dec_buf));

    var tiny: u8[..2] = ['X'];
    assert(!etch::b64_decode("Zm9v", tiny));
    assert(tiny[..] == "X");
}

fn test_crc32() {
    assert(etch::crc32_ieee("") == 0);
    assert(etch::crc32_ieee("123456789") == 0xCBF43926);

    var ieee_st = etch::CRC32_IEEE_INIT;
    ieee_st = etch::crc32_ieee_update(ieee_st, "1234");
    ieee_st = etch::crc32_ieee_update(ieee_st, "56789");
    assert(etch::crc32_ieee_finish(ieee_st) == 0xCBF43926);

    assert(etch::crc32_ogg("") == 0);
    assert(etch::crc32_ogg("OggS") == 0x5FB0A94F);
    assert(etch::crc32_ogg("123456789") == 0x89A1897F);

    var ogg_st = etch::CRC32_OGG_INIT;
    ogg_st = etch::crc32_ogg_update(ogg_st, "Ogg");
    ogg_st = etch::crc32_ogg_update(ogg_st, "S");
    assert(etch::crc32_ogg_finish(ogg_st) == 0x5FB0A94F);
}

fn test_tag_bag() {
    var bag = etch::TagBag { .. };
    assert(bag.count() == 0 && bag.pic_count() == 0);
    assert(!bag.set_text("", "empty-key-rejected"));

    assert(bag.set_text("TPE2", "Album Fallback"));
    assert(bag.set_text("TPE1", "Крем Сода"));
    assert(bag.set_text("TYER", "2020"));
    assert(bag.set_text("TDRC", "2026-05-01"));
    assert(bag.set_text("TIT2", "Комета"));
    assert(bag.set_text("TRCK", "3/11"));
    assert(bag.set_text("TPOS", "1/2"));
    assert(bag.set_text("BPM", "124"));
    assert(bag.count() == 8);

    // Case-insensitive lookup and in-place value growth/shrink/removal.
    let v_title, ok_t = bag.get_text("tit2");
    assert(ok_t && v_title == "Комета");

    assert(bag.set_text("tit2", "Комета (Extended Radio Edit)"));
    let v_long, ok_l = bag.get_text("TIT2");
    assert(ok_l && v_long == "Комета (Extended Radio Edit)");
    assert(bag.count() == 8);

    assert(bag.set_text("TIT2", "Комета"));
    assert(bag.remove_key("bpm"));
    assert(bag.count() == 7);
    let _, missing_bpm = bag.get_text("BPM");
    assert(!missing_bpm);
    assert(bag.key_at(0) == "TPE2" && bag.val_at(0) == "Album Fallback");
    assert(bag.key_at(5) == "TRCK" && bag.val_at(5) == "3/11");

    // Picture precedence: PIC_FRONT_COVER beats earlier PIC_BACK_COVER.
    assert(bag.set_picture(etch::PicMeta {
        mime:     etch::PictureMime.Png,
        pic_type: etch::PIC_BACK_COVER,
        width:    500,
        height:   500,
        data_off: 100,
        data_len: 2048,
    }));
    assert(bag.set_picture(etch::PicMeta {
        mime:     etch::PictureMime.Jpeg,
        pic_type: etch::PIC_FRONT_COVER,
        width:    1000,
        height:   1000,
        data_off: 2200,
        data_len: 4096,
    }));
    assert(bag.pic_count() == 2);

    let meta = bag.to_meta();
    assert(meta.found);
    assert(meta.title_slice() == "Комета");
    assert(meta.artist_slice() == "Крем Сода");
    assert(meta.album_artist_slice() == "Album Fallback");
    assert(meta.year_slice() == "2026-05-01");
    assert(meta.track_num == 3 && meta.track_total == 11);
    assert(meta.disc_num == 1 && meta.disc_total == 2);
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Jpeg);

    bag.clear_pictures();
    assert(bag.pic_count() == 0 && bag.count() == 7);
}

fn test_tag_bag_overflow_and_meta() {
    var bag = etch::TagBag { .. };
    var k: u8[..16] = [];
    for i in 64 {
        k.clear();
        k.push('K');
        k.push(('0' + (i / 10)) as! u8);
        k.push(('0' + (i % 10)) as! u8);
        assert(bag.set_text(k[..], "val"));
    }
    assert(bag.count() == 64);

    // Field-count overflow rolls back via defer without disturbing existing 64 fields.
    assert(!bag.set_text("EXTRA", "boom"));
    assert(bag.count() == 64);
    let v0, ok0 = bag.get_text("K00");
    assert(ok0 && v0 == "val");

    // Arena-capacity overflow rolls back cleanly.
    bag.clear();
    var big: u8[..12288] = [];
    for _ in 12200 {
        big.push('A');
    }
    assert(bag.set_text("BIG", big[..]));
    assert(!bag.set_text("SECOND", big[..200]));
    assert(bag.count() == 1);
    let big_v, ok_b = bag.get_text("BIG");
    assert(ok_b && big_v.len == 12200);

    // Picture-capacity overflow rolls back cleanly.
    for i in 8 {
        assert(bag.set_picture(etch::PicMeta {
            mime:     etch::PictureMime.Png,
            pic_type: i as! u8,
            data_len: 10,
            ..
        }));
    }
    assert(!bag.set_picture(etch::PicMeta { mime: etch::PictureMime.Jpeg, data_len: 10, .. }));
    assert(bag.pic_count() == 8);

    // Round-trip TagMeta -> TagBag -> TagMeta.
    var src = etch::TagMeta { .. };
    src.set_title("Test Title");
    src.set_artist("Test Artist");
    src.set_album("Test Album");
    src.set_year("2026");
    src.track_num = 5;
    src.track_total = 12;
    src.bpm = 128;
    src.has_picture = true;
    src.picture_mime = etch::PictureMime.Webp;
    assert(bag.from_meta(src));

    let rt = bag.to_meta();
    assert(rt.title_slice() == "Test Title");
    assert(rt.artist_slice() == "Test Artist");
    assert(rt.album_slice() == "Test Album");
    assert(rt.year_slice() == "2026");
    assert(rt.track_num == 5 && rt.track_total == 12 && rt.bpm == 128);
    assert(rt.has_picture && rt.picture_mime == etch::PictureMime.Webp);
}

fn main() {
    test_types_and_meta();
    test_utf8_and_latin1();
    test_utf16();
    test_cp1251();
    test_ascii_and_synchsafe();
    test_endian_rw_patch();
    test_base64();
    test_crc32();
    test_tag_bag();
    test_tag_bag_overflow_and_meta();
    print("core tests ok\n");
}
